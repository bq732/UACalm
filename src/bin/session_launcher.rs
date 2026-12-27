// No console window: in interactive self-elevation mode Task Scheduler starts this exe
// inside the user's session; a console-subsystem exe would flash a black console window.
// Logs are written to session-launcher.log (both task definitions pass /debug).
#![windows_subsystem = "windows"]

//! SessionLauncher.exe — hardened Rust reimplementation of Kidades/SessionLauncher.
//!
//! Started by the record's SYSTEM scheduled task (no trigger), whose action arguments end
//! with `"$(Arg0)"`:
//!   SessionLauncher.exe /admin /task /debug "$(Arg0)"
//!
//! SessionTrigger.exe (standard user) calls `IRegisteredTask::Run(<payload>)`; Task
//! Scheduler substitutes it for `$(Arg0)`, so the target is passed directly in the command
//! line — no spool file involved.
//!
//! Hardening rules:
//!   * the executable's own directory (the record directory) must be admin-only writable,
//!     and `record.ini` in it defines the admin account and the task names (no fixed
//!     install path, nothing sensitive is taken from the command line);
//!   * only `/admin /task [/debug]` plus exactly ONE positional payload argument;
//!   * the payload is "<relative target>|<expanded program path>|<expanded working dir>";
//!     the relative target must resolve to an existing `.exe` or `.lnk` that canonically
//!     stays inside the record's `启动目标` folder;
//!   * `.lnk` shortcuts are resolved by SessionLauncher itself (IShellLinkW, no cmd/ShellExecute):
//!     the resolved `.exe`, its direct parent directory, the shortcut itself and its working
//!     directory must be writable ONLY by SYSTEM / Administrators / TrustedInstaller
//!     (owner trusted, no write-like ACE for Anyone/Users/Authenticated Users/specific users);
//!   * environment variables are expanded by SessionTrigger (as the standard user) and passed
//!     along in $(Arg0); SessionLauncher never expands anything — any '%' in the received
//!     paths is rejected, and the paths must match the admin-authored shortcut (exact or
//!     %VAR% template match);
//!   * no SYSTEM / /creds launches; `/user` is not accepted.
//!
//! Flow: SYSTEM task -> (relaunch self into active session) -> trigger helper task ->
//! duplicate LauncherHelper's elevated token -> LoadUserProfile -> impersonate winlogon and
//! add the account's ACE to winsta0 + default desktop -> SetTokenInformation(TokenSessionId)
//! -> CreateEnvironmentBlock -> CreateProcessAsUser on the validated program.

use std::ffi::{c_void, OsString};
use std::io::Write;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::time::{Duration, Instant};

use session_launcher::record::RecordConfig;
use session_launcher::util::*;
use session_launcher::win::*;

const HELPER_NAME: &str = "LauncherHelper.exe";

fn main() {
    // Hard location gate + per-record config (record.ini drives mode / admin / task names).
    let cfg = match ensure_record_dir() {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "ERROR: {}", e);
            std::process::exit(2);
        }
    };

    let args: Vec<OsString> = std::env::args_os().skip(1).collect();

    let mut admin = false;
    let mut self_mode = false;
    let mut debug = false;
    let mut positional: Vec<String> = Vec::new();
    let mut bad: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let s = args[i].to_string_lossy().into_owned();
        if s.eq_ignore_ascii_case("/admin") {
            admin = true;
        } else if s.eq_ignore_ascii_case("/task") {
            // token-host mode is the only supported /admin method; flag accepted for compatibility
        } else if s.eq_ignore_ascii_case("/self") {
            self_mode = true;
        } else if s.eq_ignore_ascii_case("/debug") {
            debug = true;
        } else if s.eq_ignore_ascii_case("/?")
            || s.eq_ignore_ascii_case("-h")
            || s.eq_ignore_ascii_case("--help")
        {
            print_usage(is_system());
            return;
        } else if s.starts_with('/') || s.starts_with('-') {
            bad = Some(format!("unsupported option '{}'", s));
            break;
        } else {
            positional.push(s);
        }
        i += 1;
    }

    init_logger(debug);

    if let Some(msg) = bad {
        log(&format!("ERROR: {}", msg));
        print_usage(is_system());
        return;
    }

    // Interactive self-elevation mode: Task Scheduler starts THIS process with the logged-on
    // admin user's own elevated token (LogonType InteractiveToken + highest privileges).
    // There is no SYSTEM task and no helper; we launch the validated target directly.
    if cfg.is_interactive() {
        run_interactive(&cfg, self_mode, admin, &positional);
        return;
    }
    if self_mode {
        log("ERROR: /self is only valid for interactive-mode records; this record uses /admin /task.");
        return;
    }
    if !is_system() {
        log(&format!(
            "ERROR: not running as SYSTEM. This executable is only meant to be started by the '{}' scheduled task.",
            cfg.game_task
        ));
        return;
    }
    if !admin {
        log("ERROR: /admin is required. Only the token-host mode (/admin /task) is supported.");
        return;
    }

    // The target arrives as the single positional argument: SessionTrigger.exe passes it to
    // IRegisteredTask::Run(Arg0) and Task Scheduler substitutes it for "$(Arg0)" in the task
    // action arguments. Validate it strictly before doing anything else.
    if positional.len() != 1 {
        log(&format!(
            "ERROR: exactly one request argument is required (got {}). Start via SessionTrigger.exe; task arguments must end with \"$(Arg0)\".",
            positional.len()
        ));
        return;
    }
    // $(Arg0) carries: "<relative target>|<expanded program path>|<expanded working dir or empty>".
    // '|' cannot appear in Windows paths, so the payload is unambiguous. Environment variables
    // must already have been expanded by SessionTrigger (as PR); any '%' left here is refused.
    let parts: Vec<&str> = positional[0].split('|').collect();
    if parts.len() != 3 {
        log(&format!(
            "ERROR: malformed request payload '{}' (expected '<relative target>|<expanded program path>|<expanded working dir>'; use SessionTrigger.exe)",
            positional[0]
        ));
        return;
    }
    let (target_path, rel) = match resolve_target(parts[0]) {
        Ok(v) => v,
        Err(e) => {
            log(&format!("ERROR: rejected target '{}': {}", parts[0], e));
            return;
        }
    };
    let spec = match build_launch_from_request(&target_path, parts[1], parts[2]) {
        Ok(s) => s,
        Err(e) => {
            log(&format!("ERROR: {}", e));
            return;
        }
    };

    let cur_sess = current_session_id();
    let active = unsafe { WTSGetActiveConsoleSessionId() };
    log(&format!(
        "SessionLauncher starting: pid={} session={} active_console_session={} elevated={}",
        std::process::id(),
        cur_sess,
        active,
        current_elevated()
    ));
    log(&format!(
        "Requested target: '{}' -> {}",
        rel,
        display_path(&target_path)
    ));

    if !has_logged_on_user(active) {
        log("ERROR: No active logged-on console session found. Aborting launch as user.");
        return;
    }

    if cur_sess != active {
        // The SYSTEM task normally starts in session 0; re-launch ourselves as SYSTEM inside
        // the active console session so winsta0 / its desktop are reachable.
        log(&format!(
            "Not inside the active session (current={}, active={}); relaunching self as SYSTEM in the active session...",
            cur_sess, active
        ));
        let exe = match std::env::current_exe() {
            Ok(p) => p.into_os_string(),
            Err(e) => {
                log(&format!("ERROR: cannot resolve own exe path: {}", e));
                return;
            }
        };
        let mut relaunch_args: Vec<Vec<u16>> = Vec::new();
        relaunch_args.push(exe.encode_wide().collect());
        for a in &args {
            relaunch_args.push(a.encode_wide().collect());
        }
        let mut rl_exe: Vec<u16> = exe.encode_wide().collect();
        rl_exe.push(0);
        let mut rl_cmd = join_args(&relaunch_args);
        match spawn_in_session_as_system(Some(&rl_exe), &mut rl_cmd, active, CREATE_NO_WINDOW) {
            Ok(pid) => log(&format!(
                "Relaunched as SYSTEM inside active session {}. PID={}",
                active, pid
            )),
            Err(e) => log(&format!("ERROR: relaunch into active session failed: {}", e)),
        }
        return;
    }

    match launch_elevated(&spec, Some(cfg.admin_account.as_str()), &cfg.helper_task) {
        Ok(pid) => log(&format!(
            "Launched ELEVATED as the token-host account. PID={}",
            pid
        )),
        Err(e) => log(&format!("ERROR: {}", e)),
    }
    log("Done.");
}

// ---------------------------------------------------------------------------
// Token host discovery
// ---------------------------------------------------------------------------

struct Helper {
    pid: u32,
    token: HANDLE,
    account: String,
}

struct HelperToken {
    token: HANDLE,
    account: String,
}

/// Open a candidate helper's token and validate that it can be used as an elevated admin token.
/// On success returns the token handle opened with TOKEN_DUPLICATE | TOKEN_QUERY.
fn inspect_helper(pid: u32) -> Result<HelperToken, String> {
    unsafe {
        let hp = OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid);
        if hp.is_null() {
            return Err(format!("OpenProcess failed: {}", last_error_string()));
        }
        // Defence in depth: only the LauncherHelper.exe installed next to this executable
        // (this record's directory) may act as the token host — a same-named executable
        // elsewhere is ignored, so records can never grab each other's helper token.
        let image = process_image_path(hp).unwrap_or_default();
        let rdir = std::fs::canonicalize(exe_dir()).unwrap_or_else(|_| exe_dir());
        let expected = format!("{}\\{}", display_path(&rdir), HELPER_NAME);
        if !image.eq_ignore_ascii_case(&expected) {
            CloseHandle(hp);
            return Err(format!(
                "image path '{}' is not '{}'",
                image, expected
            ));
        }
        let mut tok: HANDLE = std::ptr::null_mut();
        let ok = OpenProcessToken(hp, TOKEN_DUPLICATE | TOKEN_QUERY, &mut tok);
        let err = last_error_string();
        CloseHandle(hp);
        if ok == 0 || tok.is_null() {
            return Err(format!("OpenProcessToken failed: {}", err));
        }

        let sid = token_user_sid_string(tok).unwrap_or_default();
        if sid == "S-1-5-18" || sid == "S-1-5-19" || sid == "S-1-5-20" {
            CloseHandle(tok);
            return Err(format!("token belongs to a built-in system account ({})", sid));
        }
        if !token_is_elevated(tok) {
            CloseHandle(tok);
            return Err(
                "token is not elevated — the helper task must be set to 'Run with highest privileges'"
                    .to_string(),
            );
        }
        match token_account_name(tok) {
            Some(a) => Ok(HelperToken {
                token: tok,
                account: a.name,
            }),
            None => {
                CloseHandle(tok);
                Err("cannot resolve the token's account name".to_string())
            }
        }
    }
}

/// Poll for an elevated, non-SYSTEM LauncherHelper.exe for up to `timeout`.
fn wait_for_helper(filter: Option<&str>, timeout: Duration) -> Option<Helper> {
    let deadline = Instant::now() + timeout;
    let mut skipped: Vec<u32> = Vec::new();

    loop {
        for p in snapshot_processes() {
            if !p.name.eq_ignore_ascii_case(HELPER_NAME) {
                continue;
            }
            match inspect_helper(p.pid) {
                Ok(ht) => {
                    if let Some(f) = filter {
                        if !ht.account.eq_ignore_ascii_case(f) {
                            if !skipped.contains(&p.pid) {
                                skipped.push(p.pid);
                                log(&format!(
                                    "Skipping LauncherHelper.exe pid={}: account '{}' does not match record.ini admin_account '{}'",
                                    p.pid, ht.account, f
                                ));
                            }
                            unsafe { CloseHandle(ht.token) };
                            continue;
                        }
                    }
                    return Some(Helper {
                        pid: p.pid,
                        token: ht.token,
                        account: ht.account,
                    });
                }
                Err(why) => {
                    if !skipped.contains(&p.pid) {
                        skipped.push(p.pid);
                        log(&format!(
                            "Skipping LauncherHelper.exe pid={}: {}",
                            p.pid, why
                        ));
                    }
                }
            }
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

// ---------------------------------------------------------------------------
// Elevated launch as the token-host account
// ---------------------------------------------------------------------------

fn launch_elevated(
    spec: &LaunchSpec,
    user_filter: Option<&str>,
    helper_task: &str,
) -> Result<u32, String> {
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    log(&format!("Target session: {}", session));

    // Trigger the helper task on demand (it has no trigger). The helper lives only ~3 s,
    // so poll immediately and retrigger once if it was not caught within the first window.
    let mut helper = None;
    for attempt in 0..2 {
        match run_scheduled_task(helper_task) {
            Ok(()) => log(&format!(
                "Triggered helper task '{}' (attempt {})",
                helper_task,
                attempt + 1
            )),
            Err(e) => log(&format!(
                "WARN: could not trigger helper task '{}': {}",
                helper_task, e
            )),
        }
        let wait = if attempt == 0 {
            Duration::from_secs(4)
        } else {
            Duration::from_secs(6)
        };
        if let Some(h) = wait_for_helper(user_filter, wait) {
            helper = Some(h);
            break;
        }
        if attempt == 0 {
            log("LauncherHelper.exe not seen yet; triggering the helper task again...");
        }
    }
    let helper = helper.ok_or_else(|| {
        format!(
            "Admin token host process (LauncherHelper.exe) not found. Check task '{}': \
             account = the admin account, 'Run whether user is logged on or not' + 'Do not store password' (S4U) \
             + 'Run with highest privileges'.",
            helper_task
        )
    })?;
    log(&format!(
        "Found token host: pid={} account={}",
        helper.pid, helper.account
    ));

    // 1. Duplicate the helper's (already elevated) primary token.
    let mut primary: HANDLE = std::ptr::null_mut();
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 0,
    };
    let ok = unsafe {
        DuplicateTokenEx(
            helper.token,
            MAXIMUM_ALLOWED,
            &sa as *const SECURITY_ATTRIBUTES as *mut SECURITY_ATTRIBUTES,
            SECURITY_IMPERSONATION,
            TOKEN_PRIMARY,
            &mut primary,
        )
    };
    let dup_err = last_error_string();
    unsafe { CloseHandle(helper.token) };
    if ok == 0 || primary.is_null() {
        return Err(format!("DuplicateTokenEx failed: {}", dup_err));
    }

    // 2. Read SIDs / account name from the duplicated token.
    let user_sid = match token_user_sid_string(primary) {
        Some(s) => s,
        None => {
            unsafe { CloseHandle(primary) };
            return Err("cannot read TokenUser SID".to_string());
        }
    };
    let logon_sid = token_logon_sid_string(primary);
    let user_name = token_account_name(primary)
        .map(|a| a.name)
        .unwrap_or_else(|| helper.account.clone());

    log("=== PERMISSION PATCH DATA ===");
    log(&format!("User SID:  {}", user_sid));
    log(&format!("Logon SID: {}", logon_sid.as_deref().unwrap_or("NULL")));

    // 3. Load (or create on first use) the admin account's profile.
    let mut wide_user = to_wide(&user_name);
    let mut pinfo: PROFILEINFOW = unsafe { zeroed() };
    pinfo.dwSize = size_of::<PROFILEINFOW>() as u32;
    pinfo.lpUserName = wide_user.as_mut_ptr();
    if unsafe { LoadUserProfileW(primary, &mut pinfo) } == 0 {
        log(&format!(
            "WARN: LoadUserProfileW('{}') failed: {}",
            user_name,
            last_error_string()
        ));
    } else {
        log(&format!("Loaded user profile: {}", user_name));
    }

    // 4. Patch winsta0 / default desktop DACLs (as winlogon of the target session).
    match open_winlogon_token(session) {
        Some(wl) => {
            if unsafe { ImpersonateLoggedOnUser(wl) } != 0 {
                let r = patch_desktop_acl(&user_sid);
                unsafe { RevertToSelf() };
                if let Err(e) = r {
                    log(&format!("Patch failed: {}", e));
                }
            } else {
                log("WARN: ImpersonateLoggedOnUser(winlogon) failed.");
            }
            unsafe { CloseHandle(wl) };
        }
        None => log("ERROR: Could not get Winlogon token. Patching aborted."),
    }

    // 5. Move the token into the active console session.
    let mut sess = session;
    if unsafe {
        SetTokenInformation(
            primary,
            TOKEN_SESSION_ID_CLASS,
            &mut sess as *mut u32 as *mut c_void,
            size_of::<u32>() as u32,
        )
    } == 0
    {
        let err = last_error_string();
        unsafe { CloseHandle(primary) };
        return Err(format!("SetTokenInformation(TokenSessionId) failed: {}", err));
    }

    // 6. Start the validated program elevated in the user's desktop.
    let mut env: *mut c_void = std::ptr::null_mut();
    if unsafe { CreateEnvironmentBlock(&mut env, primary, 0) } == 0 {
        env = std::ptr::null_mut();
    }
    let desktop = to_wide("winsta0\\default");
    let mut si: STARTUPINFOW = unsafe { zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    si.lpDesktop = desktop.as_ptr() as LPWSTR;

    // Everything CreateProcess may read must outlive the call.
    let app_wide: Vec<u16> = to_wide(&spec.exe);
    let mut cmdline_wide: Vec<u16> = spec.cmdline.clone();
    let workdir_wide: Vec<u16> = spec.workdir.as_deref().map(to_wide).unwrap_or_default();
    let flags: u32 = CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_CONSOLE;
    let workdir_ptr: LPCWSTR = if workdir_wide.is_empty() {
        std::ptr::null()
    } else {
        workdir_wide.as_ptr()
    };
    log(&format!("Launching program: {}", spec.exe));

    // Last-moment re-check: the program / working directory must still resolve to the same
    // admin-only-writable locations (guards against a writable ancestor being swapped for a
    // junction while the helper token was being acquired).
    if let Err(e) = revalidate_spec(spec) {
        log(&format!("Pre-launch re-validation failed: {}", e));
        unsafe {
            if !env.is_null() {
                DestroyEnvironmentBlock(env);
            }
            CloseHandle(primary);
        }
        return Err(format!("pre-launch re-validation failed: {}", e));
    }

    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
    let ok = unsafe {
        CreateProcessAsUserW(
            primary,
            app_wide.as_ptr(),
            cmdline_wide.as_mut_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            flags,
            env,
            workdir_ptr,
            &si,
            &mut pi,
        )
    };
    let err = last_error_string();
    let pid = pi.dwProcessId;
    unsafe {
        if ok != 0 {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if !env.is_null() {
            DestroyEnvironmentBlock(env);
        }
        CloseHandle(primary);
    }
    if ok == 0 {
        return Err(format!("CreateProcessAsUser failed: {}", err));
    }
    Ok(pid)
}

// ---------------------------------------------------------------------------
// winsta0 / desktop DACL patching
// ---------------------------------------------------------------------------

fn open_winlogon_token(session: u32) -> Option<HANDLE> {
    for p in snapshot_processes() {
        if !p.name.eq_ignore_ascii_case("winlogon.exe") {
            continue;
        }
        if process_session_id(p.pid) != Some(session) {
            continue;
        }
        unsafe {
            let hp = OpenProcess(PROCESS_QUERY_INFORMATION, 0, p.pid);
            if hp.is_null() {
                continue;
            }
            // Only a real SYSTEM winlogon.exe may be impersonated for the desktop DACL patch
            // (a same-named process started by a user must never be picked).
            let image = process_image_path(hp).unwrap_or_default().to_lowercase();
            if !image.ends_with("\\system32\\winlogon.exe") {
                CloseHandle(hp);
                continue;
            }
            let mut tok: HANDLE = std::ptr::null_mut();
            let ok = OpenProcessToken(hp, TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_IMPERSONATE, &mut tok);
            CloseHandle(hp);
            if ok != 0 && !tok.is_null() {
                if token_user_sid_string(tok).as_deref() == Some("S-1-5-18") {
                    return Some(tok);
                }
                CloseHandle(tok);
            }
        }
    }
    None
}

/// Grant the admin account's own SID access to the window station / desktop.
///
/// Hardening: only ONE ACE (for the fixed account SID) is added, and only if missing. We do NOT
/// add S-1-5-4 (INTERACTIVE) full control (would widen access for every interactive logon) nor
/// the per-logon-session SID (changes on every helper start, so old ACEs would pile up in the
/// DACL forever). The created process token carries the admin account SID, so this single ACE
/// is sufficient for it (and its children) to use winsta0\default.
fn patch_desktop_acl(user_sid: &str) -> Result<(), String> {
    patch_object("winsta0", true, user_sid, WINSTA_ALL_MASK_SDDL)?;
    patch_object("default", false, user_sid, DESKTOP_ALL_MASK_SDDL)?;
    Ok(())
}

fn patch_object(name: &str, is_winsta: bool, user_sid: &str, mask: &str) -> Result<(), String> {
    let wname = to_wide(name);
    let handle = unsafe {
        if is_winsta {
            OpenWindowStationW(wname.as_ptr(), 0, WINSTA_ACCESS_PATCH)
        } else {
            OpenDesktopW(wname.as_ptr(), 0, 0, DESKTOP_ACCESS_PATCH)
        }
    };
    if handle.is_null() {
        return Err(format!(
            "failed to open '{}': {}",
            name,
            last_error_string()
        ));
    }
    let res = patch_handle(handle, name, user_sid, mask);
    unsafe {
        if is_winsta {
            CloseWindowStation(handle);
        } else {
            CloseDesktop(handle);
        }
    }
    res
}

fn patch_handle(handle: HANDLE, name: &str, user_sid: &str, mask: &str) -> Result<(), String> {
    unsafe {
        // Read the current DACL as SDDL.
        let mut p_sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let rc = GetSecurityInfo(
            handle,
            SE_WINDOW_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut p_sd,
        );
        if rc != 0 {
            return Err(format!(
                "GetSecurityInfo('{}') failed: {}",
                name,
                win32_error_string(rc)
            ));
        }
        let mut p_sddl: LPWSTR = std::ptr::null_mut();
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            p_sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut p_sddl,
            std::ptr::null_mut(),
        );
        let err = last_error_string();
        LocalFree(p_sd as *mut c_void);
        if ok == 0 || p_sddl.is_null() {
            return Err(format!(
                "ConvertSecurityDescriptorToStringSecurityDescriptor('{}') failed: {}",
                name, err
            ));
        }
        let sddl = from_wide_ptr(p_sddl);
        LocalFree(p_sddl as *mut c_void);

        // Add exactly one inheritable ACE for the admin account SID (if not already there).
        // No S-1-5-4 / logon-SID ACEs: see patch_desktop_acl() for the rationale.
        let mut new_sddl = sddl.clone();
        let mut added = 0u32;
        if !sddl.contains(user_sid) {
            new_sddl.push_str(&format!("(A;OICI;{};;;{})", mask, user_sid));
            added += 1;
        }
        if added == 0 {
            log(&format!(
                "{}: DACL already contains the account ACE; no change.",
                name
            ));
            return Ok(());
        }

        // Convert back and apply.
        let wsddl = to_wide(&new_sddl);
        let mut p_new: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let mut new_size = 0u32;
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wsddl.as_ptr(),
            SDDL_REVISION_1,
            &mut p_new,
            &mut new_size,
        ) == 0
        {
            return Err(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptor('{}') failed: {}",
                name,
                last_error_string()
            ));
        }
        let mut present: BOOL = 0;
        let mut p_dacl: PACL = std::ptr::null_mut();
        let mut defaulted: BOOL = 0;
        let ok = GetSecurityDescriptorDacl(p_new, &mut present, &mut p_dacl, &mut defaulted);
        let err = last_error_string();
        if ok == 0 {
            LocalFree(p_new as *mut c_void);
            return Err(format!(
                "GetSecurityDescriptorDacl('{}') failed: {}",
                name, err
            ));
        }
        let rc = SetSecurityInfo(
            handle,
            SE_WINDOW_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            p_dacl,
            std::ptr::null_mut(),
        );
        LocalFree(p_new as *mut c_void);
        if rc != 0 {
            return Err(format!(
                "SetSecurityInfo('{}') failed: {}",
                name,
                win32_error_string(rc)
            ));
        }
        log(&format!(
            "{}: DACL patched ({} ACE(s) added).",
            name, added
        ));
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// SYSTEM launch into a session (used for: plain SYSTEM mode + self-relaunch)
// ---------------------------------------------------------------------------

fn spawn_in_session_as_system(
    app: Option<&[u16]>,
    cmdline: &mut [u16],
    session: u32,
    extra_flags: u32,
) -> Result<u32, String> {
    if session == u32::MAX {
        return Err("no active console session".to_string());
    }

    let mut sys_tok: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut sys_tok) } == 0
        || sys_tok.is_null()
    {
        return Err(format!(
            "OpenProcessToken(self) failed: {}",
            last_error_string()
        ));
    }
    let mut dup: HANDLE = std::ptr::null_mut();
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 0,
    };
    let ok = unsafe {
        DuplicateTokenEx(
            sys_tok,
            MAXIMUM_ALLOWED,
            &sa as *const SECURITY_ATTRIBUTES as *mut SECURITY_ATTRIBUTES,
            SECURITY_IMPERSONATION,
            TOKEN_PRIMARY,
            &mut dup,
        )
    };
    let dup_err = last_error_string();
    unsafe { CloseHandle(sys_tok) };
    if ok == 0 || dup.is_null() {
        return Err(format!("DuplicateTokenEx(self) failed: {}", dup_err));
    }

    let mut sess = session;
    if unsafe {
        SetTokenInformation(
            dup,
            TOKEN_SESSION_ID_CLASS,
            &mut sess as *mut u32 as *mut c_void,
            size_of::<u32>() as u32,
        )
    } == 0
    {
        let err = last_error_string();
        unsafe { CloseHandle(dup) };
        return Err(format!("SetTokenInformation(TokenSessionId) failed: {}", err));
    }

    let mut env: *mut c_void = std::ptr::null_mut();
    if unsafe { CreateEnvironmentBlock(&mut env, dup, 0) } == 0 {
        env = std::ptr::null_mut();
    }
    let desktop = to_wide("winsta0\\default");
    let mut si: STARTUPINFOW = unsafe { zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    si.lpDesktop = desktop.as_ptr() as LPWSTR;
    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
    let app_ptr = match app {
        Some(a) => a.as_ptr(),
        None => std::ptr::null(),
    };
    let ok = unsafe {
        CreateProcessAsUserW(
            dup,
            app_ptr,
            cmdline.as_mut_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            CREATE_UNICODE_ENVIRONMENT | extra_flags,
            env,
            std::ptr::null(),
            &si,
            &mut pi,
        )
    };
    let err = last_error_string();
    let pid = pi.dwProcessId;
    unsafe {
        if ok != 0 {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if !env.is_null() {
            DestroyEnvironmentBlock(env);
        }
        CloseHandle(dup);
    }
    if ok == 0 {
        return Err(format!("CreateProcessAsUser failed: {}", err));
    }
    Ok(pid)
}

// ---------------------------------------------------------------------------
// Interactive mode (/self): Task Scheduler already gave us the user's elevated token
// ---------------------------------------------------------------------------

fn account_name_matches(full: &str, want: &str) -> bool {
    let short = full.rsplit('\\').next().unwrap_or(full);
    full.eq_ignore_ascii_case(want) || short.eq_ignore_ascii_case(want)
}

fn run_interactive(cfg: &RecordConfig, self_mode: bool, admin_flag: bool, positional: &[String]) {
    if !self_mode {
        log("ERROR: interactive-mode record: this executable must be started by its scheduled task (/self \"$(Arg0)\").");
        return;
    }
    if admin_flag {
        log("ERROR: /admin is not used in interactive mode (/self only).");
        return;
    }
    // Must be the elevated token of the configured account (a plain double-click from an
    // unelevated shell must not run targets with the filtered token / wrong account).
    if !current_elevated() {
        log("ERROR: interactive launcher is not elevated; refusing (start it through the record's scheduled task with highest privileges).");
        return;
    }
    let acct = current_account_name().unwrap_or_default();
    if acct.is_empty() || !account_name_matches(&acct, &cfg.admin_account) {
        log(&format!(
            "ERROR: interactive launcher must run as '{}', but the current account is '{}'; refusing.",
            cfg.admin_account, acct
        ));
        return;
    }
    if positional.len() != 1 {
        log(&format!(
            "ERROR: exactly one request argument is required (got {}). Start via SessionTrigger.exe; task arguments must end with \"$(Arg0)\".",
            positional.len()
        ));
        return;
    }
    let parts: Vec<&str> = positional[0].split('|').collect();
    if parts.len() != 3 {
        log(&format!(
            "ERROR: malformed request payload '{}' (expected '<relative target>|<expanded program path>|<expanded working dir>'; use SessionTrigger.exe)",
            positional[0]
        ));
        return;
    }
    let (target_path, rel) = match resolve_target(parts[0]) {
        Ok(v) => v,
        Err(e) => {
            log(&format!("ERROR: rejected target '{}': {}", parts[0], e));
            return;
        }
    };
    let spec = match build_launch_from_request(&target_path, parts[1], parts[2]) {
        Ok(s) => s,
        Err(e) => {
            log(&format!("ERROR: {}", e));
            return;
        }
    };
    log(&format!(
        "SessionLauncher starting (interactive/self): pid={} session={} elevated={} account={}",
        std::process::id(),
        current_session_id(),
        current_elevated(),
        acct
    ));
    log(&format!(
        "Requested target: '{}' -> {}",
        rel,
        display_path(&target_path)
    ));
    if let Err(e) = revalidate_spec(&spec) {
        log(&format!("ERROR: pre-launch re-validation failed: {}", e));
        return;
    }
    match spawn_as_self(&spec) {
        Ok(pid) => log(&format!("Launched ELEVATED as the interactive user (self). PID={}", pid)),
        Err(e) => log(&format!("ERROR: {}", e)),
    }
    log("Done.");
}

/// Launch the validated program directly with our own (already elevated) token. The child
/// inherits the interactive logon session (DPAPI, network credentials, profile, desktop).
fn spawn_as_self(spec: &LaunchSpec) -> Result<u32, String> {
    let app_wide = to_wide(&spec.exe);
    let mut cmdline_wide = spec.cmdline.clone();
    let workdir_wide = spec.workdir.as_deref().map(to_wide).unwrap_or_default();
    let workdir_ptr: LPCWSTR = if workdir_wide.is_empty() {
        std::ptr::null()
    } else {
        workdir_wide.as_ptr()
    };
    // Build a proper environment block for our own (interactive) token.
    let mut env: *mut c_void = std::ptr::null_mut();
    let mut own_tok: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut own_tok) } != 0 {
        if unsafe { CreateEnvironmentBlock(&mut env, own_tok, 0) } == 0 {
            env = std::ptr::null_mut();
        }
        unsafe { CloseHandle(own_tok) };
    }
    let desktop = to_wide("winsta0\\default");
    let mut si: STARTUPINFOW = unsafe { zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    si.lpDesktop = desktop.as_ptr() as LPWSTR;
    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
    let ok = unsafe {
        CreateProcessW(
            app_wide.as_ptr(),
            cmdline_wide.as_mut_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_CONSOLE,
            env,
            workdir_ptr,
            &si,
            &mut pi,
        )
    };
    let err = last_error_string();
    let pid = pi.dwProcessId;
    unsafe {
        if !env.is_null() {
            DestroyEnvironmentBlock(env);
        }
        if ok != 0 {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
    if ok == 0 {
        return Err(format!("CreateProcess failed: {}", err));
    }
    Ok(pid)
}

// ---------------------------------------------------------------------------
// Usage
// ---------------------------------------------------------------------------

fn print_usage(system: bool) {
    let mut out = String::new();
    if !system {
        out.push_str("ERROR: You are NOT running as SYSTEM. This utility can only work when running under SYSTEM.\n");
        out.push_str("       Start it through the record's SYSTEM scheduled task (or SessionTrigger.exe).\n\n");
    }
    out.push_str("Usage:\n");
    out.push_str("  password mode   : SessionLauncher.exe /admin /task \"$(Arg0)\" [/debug]   (SYSTEM task)\n");
    out.push_str("  interactive mode: SessionLauncher.exe /self \"$(Arg0)\" [/debug]           (interactive task)\n\n");
    out.push_str("Notes:\n");
    out.push_str("  * There is no fixed install directory: the exe may live anywhere, but its own\n");
    out.push_str("    directory (the record directory) must be admin-only writable and must contain\n");
    out.push_str("    record.ini next to the exe (also admin-only writable), otherwise it refuses to run.\n");
    out.push_str("  * record.ini supplies the mode, the admin account, the helper task name and the game\n");
    out.push_str("    task name (never taken from command line arguments).\n");
    out.push_str("  * /self (interactive mode): the record's single task runs SessionLauncher.exe as the\n");
    out.push_str("    logged-on admin account with highest privileges and InteractiveToken; this process\n");
    out.push_str("    then checks that its own token is elevated and belongs to record.ini's admin_account\n");
    out.push_str("    and launches the target directly with CreateProcess (inherits its elevated token).\n\n");
    out.push_str("  * password mode: /admin /task duplicates the token of the helper task's\n");
    out.push_str("    LauncherHelper.exe, LoadUserProfile, patches the desktop ACL and starts the target.\n");
    out.push_str("  * The task's action arguments must end with  \"$(Arg0)\"  (quoted).\n");
    out.push_str("    SessionTrigger.exe (standard user) calls IRegisteredTask::Run(<payload>);\n");
    out.push_str("    Task Scheduler substitutes it for $(Arg0), so the target arrives directly on this\n");
    out.push_str("    command line. Its first field must be a path RELATIVE to the record's \"启动目标\"\n");
    out.push_str("    directory (e.g. 原神.lnk); only existing .exe / .lnk files resolving inside that\n");
    out.push_str("    folder are accepted.\n");
    out.push_str("  * Shortcuts (.lnk) are resolved by this program itself (IShellLinkW). The resolved\n");
    out.push_str("    .exe, its direct parent directory, the shortcut and its working directory must be\n");
    out.push_str("    writable ONLY by SYSTEM / Administrators / TrustedInstaller — otherwise refused.\n");
    out.push_str("  * $(Arg0) payload: \"<relative target>|<expanded exe>|<expanded workdir or empty>\".\n");
    out.push_str("    Environment variables are expanded by SessionTrigger.exe (as the standard user); this\n");
    out.push_str("    program never expands them and rejects any '%' left in the received paths.\n\n");
    out.push_str("Options:\n");
    out.push_str("  /debug            Append the log to session-launcher.log next to this exe.\n");
    let _ = write!(std::io::stdout(), "{}", out);
}

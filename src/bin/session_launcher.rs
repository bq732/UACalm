// No console window: in interactive self-elevation mode Task Scheduler starts this exe
// inside the user's session; a console-subsystem exe would flash a black console window.
// Logs are written to session-launcher.log (only fixed audit event names are persisted).
#![windows_subsystem = "windows"]

//! SessionLauncher.exe — hardened Rust reimplementation of Kidades/SessionLauncher.
//!
//! One shared executable in `<program dir>\runtime\`; the record is selected by `/record <id>`
//! and its configuration lives in `<program dir>\runtime\records\<id>.ini`.
//!
//! Started by the record's SYSTEM scheduled task (no trigger), whose action arguments end
//! with `"$(Arg0)"`:
//!   SessionLauncher.exe /admin /task /record <id> /debug "$(Arg0)"
//!
//! SessionTrigger.exe (standard user) calls `IRegisteredTask::Run(<payload>)`; Task
//! Scheduler substitutes it for `$(Arg0)`, so the target is passed directly in the command
//! line — no spool file involved.
//!
//! Hardening rules:
//!   * the executable's own directory must be `<install>\runtime` and admin-only writable,
//!     with `runtime\records\<id>.ini` (admin-only writable) defining the mode, admin account
//!     and task names (no fixed install path, nothing sensitive is taken from the command line);
//!   * the record id is strictly validated (`r` + hex) before any config lookup;
//!   * only `/admin /task /record <id> [/debug]` plus exactly ONE positional payload argument;
//!   * the payload is "<relative target>|<expanded program path>|<expanded working dir>";
//!     the relative target must resolve to an existing `.exe` or `.lnk` that canonically
//!     stays inside the named record folder;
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

fn parse_request(
    positional: &[String],
    target_dir: &std::path::Path,
) -> Option<(std::path::PathBuf, String, LaunchSpec)> {
    let parts: Vec<&str> = positional[0].split('|').collect();
    if parts.len() != 3 {
        log(&format!(
            "ERROR: malformed request payload '{}' (expected '<relative target>|<expanded program path>|<expanded working dir>'; use SessionTrigger.exe)",
            positional[0]
        ));
        return None;
    }
    let (target_path, rel) = match resolve_target_in(target_dir, parts[0]) {
        Ok(v) => v,
        Err(e) => {
            log(&format!("ERROR: rejected target '{}': {}", parts[0], e));
            return None;
        }
    };
    let spec = match build_launch_from_request(&target_path, parts[1], parts[2]) {
        Ok(s) => s,
        Err(e) => {
            log(&format!("ERROR: {}", e));
            return None;
        }
    };

    Some((target_path, rel, spec))
}

fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();

    let mut admin = false;
    let mut self_mode = false;
    let mut debug = false;
    let mut record_id: Option<String> = None;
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
        } else if s.eq_ignore_ascii_case("/record") {
            if i + 1 >= args.len() {
                bad = Some("/record requires a record id".to_string());
                break;
            }
            i += 1;
            let id = args[i].to_string_lossy().into_owned();
            if record_id.replace(id).is_some() {
                bad = Some("duplicate /record option".to_string());
                break;
            }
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

    // Hard location gate + per-record config (runtime\records\<id>.ini drives mode / admin /
    // task names). The record id comes from the admin-defined task action arguments.
    let Some(id) = record_id else {
        log("ERROR: /record <id> is required. Start through the record's scheduled task.");
        print_usage(is_system());
        return;
    };
    let (target_dir, cfg) = match load_record_config(&id) {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "ERROR: {}", e);
            std::process::exit(2);
        }
    };
    set_log_record(&cfg.id);

    // Interactive self-elevation mode: Task Scheduler starts THIS process with the logged-on
    // admin user's own elevated token (LogonType InteractiveToken + highest privileges).
    // There is no SYSTEM task and no helper; we launch the validated target directly.
    if cfg.is_interactive() {
        run_interactive(&cfg, &target_dir, self_mode, admin, &positional);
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
    let Some((target_path, rel, spec)) = parse_request(&positional, &target_dir) else {
        return;
    };
    if cfg.is_standard() {
        run_standard(&cfg, &spec, &rel, &target_path);
        return;
    }
    let cur_sess = current_session_id();
    let active = active_user_session();
    log(&format!(
        "SessionLauncher starting: pid={} session={} active_console_session={:?} elevated={}",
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

    let Some(active) = active else {
        log("ERROR: No active logged-on console session found. Aborting launch as user.");
        return;
    };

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
            Err(e) => log(&format!(
                "ERROR: relaunch into active session failed: {}",
                e
            )),
        }
        return;
    }

    match launch_elevated(&spec, Some(cfg.admin_account.as_str()), &cfg.helper_task, active) {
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
            return Err(format!("image path '{}' is not '{}'", image, expected));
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
            return Err(format!(
                "token belongs to a built-in system account ({})",
                sid
            ));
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
    session: u32,
) -> Result<u32, String> {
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
    log(&format!(
        "Logon SID: {}",
        logon_sid.as_deref().unwrap_or("NULL")
    ));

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
        return Err(format!(
            "SetTokenInformation(TokenSessionId) failed: {}",
            err
        ));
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
            let ok = OpenProcessToken(
                hp,
                TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_IMPERSONATE,
                &mut tok,
            );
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
        log(&format!("{}: DACL patched ({} ACE(s) added).", name, added));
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
        return Err(format!(
            "SetTokenInformation(TokenSessionId) failed: {}",
            err
        ));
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

fn run_interactive(
    cfg: &RecordConfig,
    target_dir: &std::path::Path,
    self_mode: bool,
    admin_flag: bool,
    positional: &[String],
) {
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
    let Some((target_path, rel, spec)) = parse_request(positional, target_dir) else {
        return;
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
        Ok(pid) => log(&format!(
            "Launched ELEVATED as the interactive user (self). PID={}",
            pid
        )),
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
// Standard-user elevation mode: the SYSTEM task starts this exe, which performs an
// S4U logon of the active session's user with Administrators added to that one token
// (SeTcbPrivilege), then starts the validated target with the token's full (linked)
// elevation token in the same session. No admin account, password or helper task.
// ---------------------------------------------------------------------------

struct StandardSession {
    session: u32,
    account: AccountName,
    logon_sid: Vec<u8>,
}

fn enable_privilege(name: &str) -> Result<(), String> {
    unsafe {
        let mut tok: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut tok,
        ) == 0
        {
            return Err(format!("OpenProcessToken failed: {}", last_error_string()));
        }
        let wname = to_wide(name);
        let mut luid = LUID::default();
        if LookupPrivilegeValueW(std::ptr::null(), wname.as_ptr(), &mut luid) == 0 {
            let e = last_error_string();
            CloseHandle(tok);
            return Err(format!("LookupPrivilegeValueW('{}') failed: {}", name, e));
        }
        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        let ok = AdjustTokenPrivileges(tok, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut());
        let err = win32_error_string(GetLastError());
        CloseHandle(tok);
        if ok == 0 {
            return Err(format!("AdjustTokenPrivileges('{}') failed: {}", name, err));
        }
        if GetLastError() == ERROR_NOT_ALL_ASSIGNED {
            return Err(format!("privilege '{}' is not held by this process", name));
        }
        Ok(())
    }
}

/// Pick an active WTS session whose logged-on user is in `allowed`, preferring the console.
/// Returns the user token's account, user SID and logon SID.
fn standard_session(allowed: &[String]) -> Result<StandardSession, String> {
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    let mut candidates: Vec<u32> = Vec::new();
    if has_logged_on_user(console) {
        candidates.push(console);
    }
    unsafe {
        let mut info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count: DWORD = 0;
        if WTSEnumerateSessionsW(std::ptr::null_mut(), 0, 1, &mut info, &mut count) != 0 {
            if !info.is_null() {
                let list = std::slice::from_raw_parts(info, count as usize);
                for s in list {
                    if s.State == WTS_ACTIVE
                        && s.SessionId != 0
                        && !candidates.contains(&s.SessionId)
                        && has_logged_on_user(s.SessionId)
                    {
                        candidates.push(s.SessionId);
                    }
                }
                WTSFreeMemory(info as *mut c_void);
            }
        }
    }
    if candidates.is_empty() {
        return Err("No active logged-on user session found.".into());
    }
    enable_privilege("SeTcbPrivilege")?;
    let mut last = String::from("no eligible session");
    for session in candidates {
        let mut tok: HANDLE = std::ptr::null_mut();
        if unsafe { WTSQueryUserToken(session, &mut tok) } == 0 || tok.is_null() {
            last = format!(
                "WTSQueryUserToken({}) failed: {}",
                session,
                last_error_string()
            );
            continue;
        }
        let sid = token_user_sid_string(tok);
        let account = token_account_name(tok);
        let logon = token_logon_sid_bytes(tok);
        unsafe { CloseHandle(tok) };
        let (Some(sid), Some(account), Some(logon_sid)) = (sid, account, logon) else {
            last = format!("cannot read the logged-on account of session {}", session);
            continue;
        };
        let allowed_now = allowed.iter().any(|s| s.eq_ignore_ascii_case(&sid));
        if !allowed_now {
            last = format!(
                "the user of session {} ({}) is not in this record's allowed list",
                session,
                account.full()
            );
            continue;
        }
        return Ok(StandardSession {
            session,
            account,
            logon_sid,
        });
    }
    Err(last)
}

struct LsaHandle(HANDLE);
impl Drop for LsaHandle {
    fn drop(&mut self) {
        unsafe {
            LsaDeregisterLogonProcess(self.0);
        }
    }
}

fn nt_status_text(st: i32) -> String {
    let code = unsafe { LsaNtStatusToWinError(st) };
    format!("0x{:08X} ({})", st as u32, win32_error_string(code))
}

fn lsa_string(text: &[u8]) -> LSA_STRING {
    LSA_STRING {
        Length: text.len() as u16,
        MaximumLength: text.len() as u16,
        Buffer: text.as_ptr() as *mut u8,
    }
}

fn lsa_connect() -> Result<LsaHandle, String> {
    let mut handle: HANDLE = std::ptr::null_mut();
    let mut mode = 0u32;
    let name = lsa_string(b"ElevatorManager");
    let st = unsafe { LsaRegisterLogonProcess(&name, &mut handle, &mut mode) };
    if st < 0 {
        return Err(format!(
            "LsaRegisterLogonProcess failed: {}",
            nt_status_text(st)
        ));
    }
    Ok(LsaHandle(handle))
}

fn lsa_package(lsa: &LsaHandle, name: &[u8]) -> Result<u32, String> {
    let mut id = 0u32;
    let s = lsa_string(name);
    let st = unsafe { LsaLookupAuthenticationPackage(lsa.0, &s, &mut id) };
    if st < 0 {
        return Err(format!(
            "LsaLookupAuthenticationPackage failed: {}",
            nt_status_text(st)
        ));
    }
    Ok(id)
}

/// S4U logon structure followed by its two UTF-16 strings, in one aligned buffer.
/// MSV1_0_S4U_LOGON and KERB_S4U_LOGON share the same layout (type/flags/two strings).
fn build_s4u(first: &str, second: &str) -> (Vec<u64>, usize) {
    let a: Vec<u16> = first.encode_utf16().collect();
    let b: Vec<u16> = second.encode_utf16().collect();
    let header = size_of::<MSV1_0_S4U_LOGON>();
    let len = header + (a.len() + b.len()) * 2;
    let mut buf = vec![0u64; len.div_ceil(8)];
    unsafe {
        let base = buf.as_mut_ptr() as *mut u8;
        let pa = base.add(header) as *mut u16;
        std::ptr::copy_nonoverlapping(a.as_ptr(), pa, a.len());
        let pb = pa.add(a.len());
        std::ptr::copy_nonoverlapping(b.as_ptr(), pb, b.len());
        let unicode = |p: *mut u16, n: usize| LSA_UNICODE_STRING {
            Length: (n * 2) as u16,
            MaximumLength: (n * 2) as u16,
            Buffer: p,
        };
        let h = base as *mut MSV1_0_S4U_LOGON;
        (*h).MessageType = 12; // MsV1_0S4ULogon / KerbS4ULogon
        (*h).Flags = 0;
        (*h).UserPrincipalName = unicode(pa, a.len());
        (*h).DomainName = unicode(pb, b.len());
    }
    (buf, len)
}

/// `DOMAIN\name` as a user principal name, for the Kerberos S4U package.
fn principal_name(acc: &AccountName) -> String {
    let sam = to_wide(&acc.full());
    let mut buf = [0u16; 512];
    let mut len = buf.len() as DWORD;
    let ok = unsafe {
        TranslateNameW(
            sam.as_ptr(),
            NAME_SAM_COMPATIBLE,
            NAME_USER_PRINCIPAL,
            buf.as_mut_ptr(),
            &mut len,
        )
    };
    if ok != 0 && len > 1 {
        from_wide_ptr(buf.as_ptr())
    } else {
        format!("{}@{}", acc.name, acc.domain)
    }
}

/// TOKEN_GROUPS buffer for LsaLogonUser's LocalGroups (entries begin at offset 8 on x64).
fn token_groups_buf(groups: &[(PSID, u32)]) -> Vec<u64> {
    let len = 8 + groups.len() * size_of::<SID_AND_ATTRIBUTES>();
    let mut buf = vec![0u64; len.div_ceil(8)];
    unsafe {
        let base = buf.as_mut_ptr() as *mut u8;
        *(base as *mut u32) = groups.len() as u32;
        let entries = base.add(8) as *mut SID_AND_ATTRIBUTES;
        for (i, (sid, attributes)) in groups.iter().enumerate() {
            *entries.add(i) = SID_AND_ATTRIBUTES {
                Sid: *sid,
                Attributes: *attributes,
            };
        }
    }
    buf
}

/// S4U logon of the given account with Administrators and the session's logon SID added
/// to the resulting token (the local Administrators group is never changed).
fn s4u_admin_token(acc: &AccountName, logon_sid: &[u8]) -> Result<HANDLE, String> {
    let lsa = lsa_connect()?;
    let computer = std::env::var("COMPUTERNAME").unwrap_or_default();
    let local = !acc.domain.is_empty() && acc.domain.eq_ignore_ascii_case(&computer);
    let (package, buf, len) = if local {
        let package = lsa_package(&lsa, b"MICROSOFT_AUTHENTICATION_PACKAGE_V1_0")?;
        let (b, l) = build_s4u(&acc.name, &acc.domain);
        (package, b, l)
    } else {
        let package = lsa_package(&lsa, b"Kerberos")?;
        let (b, l) = build_s4u(&principal_name(acc), "");
        (package, b, l)
    };

    let mut admins = [0u8; 68];
    let mut interactive = [0u8; 68];
    unsafe {
        let mut n = admins.len() as DWORD;
        if CreateWellKnownSid(
            WIN_BUILTIN_ADMINISTRATORS_RID,
            std::ptr::null_mut(),
            admins.as_mut_ptr() as PSID,
            &mut n,
        ) == 0
        {
            return Err(format!(
                "CreateWellKnownSid(Administrators) failed: {}",
                last_error_string()
            ));
        }
        let mut n = interactive.len() as DWORD;
        if CreateWellKnownSid(
            WIN_INTERACTIVE_RID,
            std::ptr::null_mut(),
            interactive.as_mut_ptr() as PSID,
            &mut n,
        ) == 0
        {
            return Err(format!(
                "CreateWellKnownSid(Interactive) failed: {}",
                last_error_string()
            ));
        }
    }
    let enabled = SE_GROUP_MANDATORY | SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT;
    let groups_first = [
        (admins.as_ptr() as PSID, enabled),
        (logon_sid.as_ptr() as PSID, enabled | SE_GROUP_LOGON_ID),
    ];
    // Batch and network logons lack INTERACTIVE; add it so the token matches a normal sign-in
    // for ACLs that grant INTERACTIVE.
    let groups_fallback = [
        (admins.as_ptr() as PSID, enabled),
        (logon_sid.as_ptr() as PSID, enabled | SE_GROUP_LOGON_ID),
        (interactive.as_ptr() as PSID, enabled),
    ];
    let buf_first = token_groups_buf(&groups_first);
    let buf_fallback = token_groups_buf(&groups_fallback);

    let mut source = TOKEN_SOURCE {
        SourceName: [0; 8],
        SourceIdentifier: LUID::default(),
    };
    for (dst, src) in source.SourceName.iter_mut().zip(*b"Elevator") {
        *dst = src as i8;
    }
    unsafe { AllocateLocallyUniqueId(&mut source.SourceIdentifier) };
    let origin = lsa_string(b"ElevatorManager");

    let mut last = String::new();
    for (logon_type, groups) in [
        (SECURITY_LOGON_TYPE_INTERACTIVE, &buf_first),
        (SECURITY_LOGON_TYPE_BATCH, &buf_fallback),
        (SECURITY_LOGON_TYPE_NETWORK, &buf_fallback),
    ] {
        let mut profile: *mut c_void = std::ptr::null_mut();
        let mut profile_len = 0u32;
        let mut logon_id = LUID::default();
        let mut token: HANDLE = std::ptr::null_mut();
        let mut quotas = QUOTA_LIMITS::default();
        let mut substatus = 0i32;
        let st = unsafe {
            LsaLogonUser(
                lsa.0,
                &origin,
                logon_type,
                package,
                buf.as_ptr() as *mut c_void,
                len as u32,
                groups.as_ptr() as *mut c_void,
                &source,
                &mut profile,
                &mut profile_len,
                &mut logon_id,
                &mut token,
                &mut quotas,
                &mut substatus,
            )
        };
        if !profile.is_null() {
            unsafe { LsaFreeReturnBuffer(profile) };
        }
        if st >= 0 && !token.is_null() {
            return Ok(token);
        }
        last = nt_status_text(st);
    }
    Err(format!("S4U logon for '{}' failed: {}", acc.full(), last))
}

/// With UAC on, a logon that includes Administrators returns the filtered token; the full
/// (elevated) token is linked to it.
fn full_admin_token(token: HANDLE) -> Result<HANDLE, String> {
    unsafe {
        let mut kind: i32 = 0;
        let mut len = 0u32;
        if GetTokenInformation(
            token,
            TOKEN_ELEVATION_TYPE_CLASS,
            &mut kind as *mut i32 as *mut c_void,
            size_of::<i32>() as u32,
            &mut len,
        ) != 0
            && kind == TOKEN_ELEVATION_TYPE_LIMITED
        {
            let mut linked = TOKEN_LINKED_TOKEN {
                LinkedToken: std::ptr::null_mut(),
            };
            if GetTokenInformation(
                token,
                TOKEN_LINKED_TOKEN_CLASS,
                &mut linked as *mut TOKEN_LINKED_TOKEN as *mut c_void,
                size_of::<TOKEN_LINKED_TOKEN>() as u32,
                &mut len,
            ) != 0
                && !linked.LinkedToken.is_null()
            {
                CloseHandle(token);
                return Ok(linked.LinkedToken);
            }
        }
        Ok(token)
    }
}

/// A primary copy of `token` bound to `session`.
fn primary_for_session(token: HANDLE, session: u32) -> Result<HANDLE, String> {
    unsafe {
        let mut primary: HANDLE = std::ptr::null_mut();
        let ok = DuplicateTokenEx(
            token,
            MAXIMUM_ALLOWED,
            std::ptr::null_mut(),
            SECURITY_IMPERSONATION,
            TOKEN_PRIMARY,
            &mut primary,
        );
        if ok == 0 || primary.is_null() {
            return Err(format!("DuplicateTokenEx failed: {}", last_error_string()));
        }
        let mut sess = session;
        if SetTokenInformation(
            primary,
            TOKEN_SESSION_ID_CLASS,
            &mut sess as *mut u32 as *mut c_void,
            size_of::<u32>() as u32,
        ) == 0
        {
            let err = last_error_string();
            CloseHandle(primary);
            return Err(format!("SetTokenInformation(TokenSessionId) failed: {}", err));
        }
        Ok(primary)
    }
}

fn launch_standard(spec: &LaunchSpec, session: &StandardSession) -> Result<u32, String> {
    let raw = s4u_admin_token(&session.account, &session.logon_sid)?;
    let full = full_admin_token(raw)?;
    let primary = match primary_for_session(full, session.session) {
        Ok(p) => {
            unsafe { CloseHandle(full) };
            p
        }
        Err(e) => {
            unsafe { CloseHandle(full) };
            return Err(e);
        }
    };
    if !token_is_elevated(primary) {
        unsafe { CloseHandle(primary) };
        return Err("S4U token is not elevated (filtered token and no linked token)".into());
    }
    if let Err(e) = revalidate_spec(spec) {
        unsafe { CloseHandle(primary) };
        return Err(format!("pre-launch re-validation failed: {}", e));
    }
    let mut env: *mut c_void = std::ptr::null_mut();
    if unsafe { CreateEnvironmentBlock(&mut env, primary, 0) } == 0 {
        env = std::ptr::null_mut();
    }
    let desktop = to_wide("winsta0\\default");
    let mut si: STARTUPINFOW = unsafe { zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    si.lpDesktop = desktop.as_ptr() as LPWSTR;
    let app_wide = to_wide(&spec.exe);
    let mut cmdline_wide = spec.cmdline.clone();
    let workdir_wide = spec.workdir.as_deref().map(to_wide).unwrap_or_default();
    let workdir_ptr: LPCWSTR = if workdir_wide.is_empty() {
        std::ptr::null()
    } else {
        workdir_wide.as_ptr()
    };
    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
    let ok = unsafe {
        CreateProcessAsUserW(
            primary,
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
        CloseHandle(primary);
        if ok != 0 {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
    if ok == 0 {
        return Err(format!("CreateProcessAsUser failed: {}", err));
    }
    Ok(pid)
}

fn run_standard(cfg: &RecordConfig, spec: &LaunchSpec, rel: &str, target_path: &std::path::Path) {
    log(&format!(
        "SessionLauncher starting: pid={} session={} mode=standard elevated={}",
        std::process::id(),
        current_session_id(),
        current_elevated()
    ));
    log(&format!(
        "Requested target: '{}' -> {}",
        rel,
        display_path(target_path)
    ));
    match standard_session(&cfg.allowed_sids) {
        Ok(s) => {
            log(&format!(
                "Standard-mode user: {} (session {})",
                s.account.full(),
                s.session
            ));
            match launch_standard(spec, &s) {
                Ok(pid) => log(&format!(
                    "Launched ELEVATED as the standard user with a one-off admin token. PID={}",
                    pid
                )),
                Err(e) => log(&format!("ERROR: {}", e)),
            }
        }
        Err(e) => log(&format!("ERROR: {}", e)),
    }
    log("Done.");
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
    out.push_str("Usage://n");
    out.push_str("  password mode   : SessionLauncher.exe /admin /task /record <id> \"$(Arg0)\" [/debug]   (SYSTEM task)\n");
    out.push_str("  standard mode   : SessionLauncher.exe /admin /task /record <id> \"$(Arg0)\" [/debug]   (SYSTEM task, S4U)\n");
    out.push_str("  interactive mode: SessionLauncher.exe /self /record <id> \"$(Arg0)\" [/debug]           (interactive task)\n\n");
    out.push_str("Notes://n");
    out.push_str(
        "  * There is no fixed install directory: the exe may live anywhere, but its own\n",
    );
    out.push_str(
        "    directory must be the shared runtime directory (\"runtime\") and admin-only\n",
    );
    out.push_str(
        "    writable, with admin-only-writable records\\<id>.ini (record configuration) and\n",
    );
    out.push_str(
        "    an admin-only-writable <install>\\records\\<name> target directory, otherwise\n",
    );
    out.push_str("    it refuses to run. The record id is validated (r + hex) before lookup.\n");
    out.push_str(
        "  * records\\<id>.ini supplies the mode, the admin account, the helper task name and the\n",
    );
    out.push_str("    game task name (never taken from command line arguments).\n");
    out.push_str(
        "  * /self (interactive mode): the record's single task runs SessionLauncher.exe as the\n",
    );
    out.push_str(
        "    logged-on admin account with highest privileges and InteractiveToken; this process\n",
    );
    out.push_str("    then checks that its own token is elevated and belongs to the record's admin_account\n");
    out.push_str("    and launches the target directly with CreateProcess (inherits its elevated token).\n\n");
    out.push_str("  * password mode: /admin /task duplicates the token of the helper task's\n");
    out.push_str(
        "    LauncherHelper.exe (started with /record <id>), LoadUserProfile, patches the desktop\n",
    );
    out.push_str("    ACL and starts the target.\n");
    out.push_str("  * standard mode: /admin /task performs a one-off S4U logon of the active session's\n");
    out.push_str(
        "    user (must be listed in the record's allowed_sids) with Administrators added to that\n",
    );
    out.push_str("    token, then starts the target as the user with the elevated token.\n");
    out.push_str("  * The task's action arguments must end with  \"$(Arg0)\"  (quoted).\n");
    out.push_str("    SessionTrigger.exe --record <id> <target> (standard user) calls\n");
    out.push_str(
        "    IRegisteredTask::Run(<payload>); Task Scheduler substitutes it for $(Arg0), so the\n",
    );
    out.push_str("    target arrives directly on this command line. Its first field must be a path\n");
    out.push_str(
        "    RELATIVE to the record directory (e.g. 原神.lnk); only existing .exe / .lnk files\n",
    );
    out.push_str("    resolving inside that folder are accepted.\n");
    out.push_str(
        "  * Shortcuts (.lnk) are resolved by this program itself (IShellLinkW). The resolved\n",
    );
    out.push_str(
        "    .exe, its direct parent directory, the shortcut and its working directory must be\n",
    );
    out.push_str(
        "    writable ONLY by SYSTEM / Administrators / TrustedInstaller — otherwise refused.\n",
    );
    out.push_str(
        "  * $(Arg0) payload: \"<relative target>|<expanded exe>|<expanded workdir or empty>\".\n",
    );
    out.push_str("    Environment variables are expanded by SessionTrigger.exe (as the standard user); this\n");
    out.push_str(
        "    program never expands them and rejects any '%' left in the received paths.\n\n",
    );
    out.push_str("Options://n");
    out.push_str("  /record <id>      Select the record (required; config runtime\\records\\<id>.ini).\n");
    out.push_str("  /debug            Append the log to session-launcher.log in the runtime directory.\n");
    let _ = write!(std::io::stdout(), "{}", out);
}

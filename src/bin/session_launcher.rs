// No console window: the global SYSTEM scheduled task starts this exe in session 0; a
// console-subsystem exe would flash a black console window.
// Logs are written to session-launcher.log (only fixed audit event names are persisted).
#![windows_subsystem = "windows"]

//! SessionLauncher.exe — UACalm's local session launcher.
//!
//! One shared executable in `<program dir>\runtime\`. All record configuration is read from
//! the private `<program dir>\records.json`; the record is named inside the authenticated
//! payload (record name + per-record launch key).
//!
//! Started by the global SYSTEM scheduled task (all password / automatic-elevation records
//! share it, parallel runs allowed), whose action arguments end with `"$(Arg0)"`:
//!   SessionLauncher.exe /admin /task "$(Arg0)"
//!
//! SessionTrigger.exe (allowed user) calls `IRegisteredTask::Run(<payload>)`; Task
//! Scheduler substitutes it for `$(Arg0)`, so the target is passed directly in the command
//! line — no spool file involved.
//!
//! Hardening rules:
//!   * the executable's own directory must be `<install>\runtime`; `<install>\records.json`
//!     must be private (admin-only read/write) and is the single configuration source for
//!     every record (mode, accounts, task names, allowed SIDs, launch key);
//!   * the payload must carry the record's per-record launch key (only readable by that
//!     record's allowed users), checked against records.json;
//!   * only `/admin /task [/debug]` plus exactly ONE positional payload argument;
//!   * the payload is "<record name>|<launch key>|<relative target>"; the relative target
//!     must resolve to an existing `.exe` or `.lnk` that canonically stays inside the named
//!     record folder;
//!   * `.lnk` shortcuts are resolved by SessionLauncher itself (raw stored target from the
//!     file + IShellLinkW for arguments/workdir, no cmd/ShellExecute): `%VAR%` templates are
//!     expanded with the interactive requesting user's token, WindowsApps/MSIX targets and app
//!     execution aliases are rejected (MSIX packages cannot run elevated without package
//!     identity), and the resolved `.exe`, its direct parent directory, the shortcut itself and
//!     its working directory must be writable ONLY by SYSTEM / Administrators / TrustedInstaller;
//!   * SessionTrigger never sends resolved paths or working directories, so a forged payload
//!     cannot introduce a program outside the admin-authored record targets;
//!   * no SYSTEM / /creds launches; `/user` is not accepted.
//!
//! Password mode: SYSTEM task -> (relaunch self into active session) -> trigger helper task ->
//! duplicate LauncherHelper's elevated token -> LoadUserProfile -> impersonate winlogon and
//! add the account's ACE to winsta0 + default desktop -> SetTokenInformation(TokenSessionId)
//! -> CreateEnvironmentBlock -> CreateProcessAsUser on the validated program.
//! Automatic mode uses an allowed active session without a helper task.

use std::ffi::{c_void, OsString};
use std::io::Write;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::time::{Duration, Instant};

use uacalm_runtime::record::RecordEntry;
use uacalm_runtime::util::*;
use uacalm_runtime::win::*;

const HELPER_NAME: &str = "LauncherHelper.exe";

fn parse_payload(request: &str) -> Option<(RecordEntry, std::path::PathBuf, String)> {
    // '|' cannot appear in record names or Windows paths.
    let parts: Vec<&str> = request.split('|').collect();
    if parts.len() != 3 {
        log("ERROR: malformed request payload. Use SessionTrigger.exe.");
        return None;
    }
    let (name, key, rel_in) = (parts[0], parts[1], parts[2]);
    let (install, rec) = match find_record_by_name(name) {
        Ok(v) => v,
        Err(e) => {
            log(&format!("ERROR: {}", e));
            return None;
        }
    };
    set_log_record(&rec.id);
    if key.len() != rec.launch_key.len() || !key.eq(&rec.launch_key) {
        log(&format!(
            "ERROR: launch key rejected for record '{}'",
            rec.name
        ));
        return None;
    }
    let target_dir = match record_target_dir(&install, &rec.name) {
        Ok(d) => d,
        Err(e) => {
            log(&format!("ERROR: rejected target: {}", e));
            return None;
        }
    };
    let (target_path, rel) = match resolve_target_in(&target_dir, rel_in) {
        Ok(v) => v,
        Err(e) => {
            log(&format!("ERROR: rejected target '{}': {}", rel_in, e));
            return None;
        }
    };
    Some((rec, target_path, rel))
}

/// Accept only the global task's command line, with optional debug logging.
fn task_args(args: &[OsString]) -> Option<(&str, bool)> {
    let [admin, task, rest @ ..] = args else {
        return None;
    };
    if !admin.eq_ignore_ascii_case("/admin") || !task.eq_ignore_ascii_case("/task") {
        return None;
    }
    let (payload, debug) = match rest {
        [payload] => (payload, false),
        [flag, payload] | [payload, flag] if flag.eq_ignore_ascii_case("/debug") => (payload, true),
        _ => return None,
    };
    let request = payload.to_str()?;
    (!request.is_empty() && !request.starts_with(['/', '-'])).then_some((request, debug))
}

#[test]
fn task_requires_both_flags_and_one_request() {
    let parse = |args: &[&str]| {
        let args: Vec<_> = args.iter().map(OsString::from).collect();
        task_args(&args).map(|(request, debug)| (request.to_owned(), debug))
    };
    assert_eq!(
        parse(&["/admin", "/task", "request"]),
        Some(("request".into(), false))
    );
    for args in [
        ["/ADMIN", "/TASK", "/debug", "request"],
        ["/admin", "/task", "request", "/debug"],
    ] {
        assert_eq!(parse(&args), Some(("request".into(), true)));
    }
    for args in [
        &["/admin", "request"][..],
        &["/task", "request"],
        &["/admin", "/task"],
        &["/admin", "/task", "/debug"],
        &["/admin", "/task", "/task", "request"],
        &["/admin", "/task", "request", "extra"],
        &["/admin", "/self", "request"],
    ] {
        assert!(parse(args).is_none(), "{args:?}");
    }
}

fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args.len() == 1
        && ["/?", "-h", "--help"]
            .iter()
            .any(|flag| args[0].eq_ignore_ascii_case(flag))
    {
        print_usage(is_system());
        return;
    }
    let Some((request, debug)) = task_args(&args) else {
        init_logger(false);
        log("ERROR: malformed task arguments. Expected /admin /task and one request.");
        print_usage(is_system());
        return;
    };
    init_logger(debug);
    let Some((rec, target_path, rel)) = parse_payload(request) else {
        return;
    };

    if !is_system() {
        log(&format!(
            "ERROR: not running as SYSTEM. This executable is only meant to be started by the '{}' scheduled task.",
            rec.game_task
        ));
        return;
    }
    if rec.is_standard() {
        run_standard(&rec, &rel, &target_path);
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
        match relaunch_in_session(&rl_exe, &mut rl_cmd, active) {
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

    let user_token = match session_user_token(active) {
        Ok(t) => t,
        Err(e) => {
            log(&format!("ERROR: {}", e));
            return;
        }
    };
    let spec = match resolve_launch_target(&target_path, user_token) {
        Ok(s) => {
            unsafe { CloseHandle(user_token) };
            s
        }
        Err(e) => {
            unsafe { CloseHandle(user_token) };
            log(&format!("ERROR: {}", e));
            return;
        }
    };
    match launch_elevated(&spec, &rec.admin_account, &rec.helper_task, active) {
        Ok(pid) => log(&format!(
            "Launched ELEVATED as the token-host account. PID={}",
            pid
        )),
        Err(e) => log(&format!("ERROR: {}", e)),
    }
    log("Done.");
}

/// Token of the logged-on user in `session`, used only to expand `%VAR%` in the
/// admin-authored shortcut as that user (not to launch the target).
fn session_user_token(session: u32) -> Result<HANDLE, String> {
    enable_privilege("SeTcbPrivilege")?;
    let mut tok: HANDLE = std::ptr::null_mut();
    if unsafe { WTSQueryUserToken(session, &mut tok) } == 0 || tok.is_null() {
        return Err(format!(
            "WTSQueryUserToken({}) failed: {}",
            session,
            last_error_string()
        ));
    }
    Ok(tok)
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
        // All password records share the helper installed next to this executable.
        // Ignore other installations. The caller also checks the account name.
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

// LauncherHelper already appends a startup event to the shared runtime log.
// Watch before Run so a fast start cannot fall in a check/subscribe gap.
// This is a wake-up hint only: never read a PID or identity from the log.
struct RuntimeChange(HANDLE);
#[link(name = "kernel32")]
extern "system" {
    fn FindFirstChangeNotificationW(path: *const u16, subtree: i32, filter: u32) -> HANDLE;
    fn FindNextChangeNotification(change: HANDLE) -> i32;
    fn FindCloseChangeNotification(change: HANDLE) -> i32;
}
impl Drop for RuntimeChange {
    fn drop(&mut self) {
        unsafe { FindCloseChangeNotification(self.0); }
    }
}
impl RuntimeChange {
    fn subscribe(dir: &std::path::Path) -> Option<Self> {
        let path = dir.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<_>>();
        let handle = unsafe { FindFirstChangeNotificationW(path.as_ptr(), 0, 0x19) };
        (!handle.is_null() && handle != INVALID_HANDLE_VALUE).then(|| Self(handle))
    }
    fn wait(&self, remaining: Duration) -> Result<bool, ()> {
        let ms = remaining.as_millis().clamp(1, 500) as u32;
        match unsafe { WaitForSingleObject(self.0, ms) } {
            0 if unsafe { FindNextChangeNotification(self.0) } != 0 => Ok(true),
            258 => Ok(false),
            _ => Err(()),
        }
    }
}

#[test]
fn runtime_change_wakes_on_log_append() {
    let dir = std::env::temp_dir().join(format!("runtime-wake-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("test.log");
    std::fs::write(&path, b"start").unwrap();
    let watch = RuntimeChange::subscribe(&dir).unwrap();
    for _ in 0..2 {
        std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(b".").unwrap();
        assert_eq!(watch.wait(Duration::from_millis(500)), Ok(true));
    }
    drop(watch);
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

fn wait_for_helper(account: &str, timeout: Duration, mut changes: Option<RuntimeChange>) -> Option<Helper> {
    let deadline = Instant::now() + timeout;
    let mut skipped: Vec<u32> = Vec::new();

    loop {
        for p in snapshot_processes() {
            if !p.name.eq_ignore_ascii_case(HELPER_NAME) {
                continue;
            }
            match inspect_helper(p.pid) {
                Ok(ht) => {
                    if !ht.account.eq_ignore_ascii_case(account) {
                        if !skipped.contains(&p.pid) {
                            skipped.push(p.pid);
                            log(&format!(
                                "Skipping LauncherHelper.exe pid={}: account '{}' does not match records.json admin_account '{}'",
                                p.pid, ht.account, account
                            ));
                        }
                        unsafe { CloseHandle(ht.token) };
                        continue;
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
        let remaining = deadline.saturating_duration_since(Instant::now());
        if let Some(watch) = &changes {
            if watch.wait(remaining).is_err() {
                changes = None;
            }
        } else {
            std::thread::sleep(remaining.min(Duration::from_millis(100)));
        }
    }
}

// ---------------------------------------------------------------------------
// Elevated launch as the token-host account
// ---------------------------------------------------------------------------

fn launch_elevated(
    spec: &LaunchSpec,
    admin_account: &str,
    helper_task: &str,
    session: u32,
) -> Result<u32, String> {
    let workdir_wide = to_wide(spec.effective_workdir()?);
    log(&format!("Target session: {}", session));

    // Trigger the helper task on demand (it has no trigger). The helper lives only ~3 s,
    // so check immediately, then wait for changes with a bounded fallback.
    let mut helper = None;
    for attempt in 0..2 {
        let changes = RuntimeChange::subscribe(&exe_dir());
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
        if let Some(h) = wait_for_helper(admin_account, wait, changes) {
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
    let flags: u32 = CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_CONSOLE;
    log(&format!("Launching program: {}", spec.exe));

    // Lock the program file before the final path/ACL re-check and keep the guard open
    // through CreateProcessAsUser: after opening with share mode READ only, nobody can
    // overwrite, delete or rename the executable before the child's image is mapped.
    let locked = match lock_validated_program(spec) {
        Ok(lock) => lock,
        Err(e) => {
            log(&format!("Pre-launch re-validation failed: {}", e));
            unsafe {
                if !env.is_null() {
                    DestroyEnvironmentBlock(env);
                }
                CloseHandle(primary);
            }
            return Err(format!("pre-launch re-validation failed: {}", e));
        }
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
            flags,
            env,
            workdir_wide.as_ptr(),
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
    drop(locked);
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
// Relaunch this executable in the active session.
// ---------------------------------------------------------------------------

fn relaunch_in_session(app: &[u16], cmdline: &mut [u16], session: u32) -> Result<u32, String> {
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
    let ok = unsafe {
        CreateProcessAsUserW(
            dup,
            app.as_ptr(),
            cmdline.as_mut_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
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
// Automatic elevation mode ("standard"): the SYSTEM task starts this exe. For an allowed
// user who is logged on:
//   * administrator: use the user's existing elevated token (the logon token itself when
//     it is already full, or its UAC-linked token when split) — a real interactive logon
//     token, so DPAPI, network credentials and the user profile work normally;
//   * standard user: perform a one-off S4U logon with Administrators and the logon SID
//     added to that token (SeTcbPrivilege). Such an S4U token has no password-derived
//     credentials, so DPAPI and similar operations are restricted.
// The validated target is then started in the same session. No admin account, password
// or per-record helper task is needed.
// ---------------------------------------------------------------------------

struct StandardSession {
    session: u32,
    account: AccountName,
    logon_sid: Vec<u8>,
    /// Owned elevated token of the logged-on administrator; None => S4U path.
    admin_token: Option<HANDLE>,
}
impl Drop for StandardSession {
    fn drop(&mut self) {
        if let Some(h) = self.admin_token.take() {
            unsafe { CloseHandle(h) };
        }
    }
}

/// Consume the session token `tok` (it is always closed or returned):
///   * administrator with a full/default elevated token: return that token;
///   * non-elevated token with a linked elevated token (UAC split administrator): return the
///     linked token (requires SeTcbPrivilege, already enabled by the SYSTEM launcher);
///   * anyone else (or on any query failure): close it and return None -> S4U path.
fn take_existing_admin_token(tok: HANDLE) -> Option<HANDLE> {
    unsafe {
        let mut kind: i32 = 0;
        let mut len = 0u32;
        if GetTokenInformation(
            tok,
            TOKEN_ELEVATION_TYPE_CLASS,
            &mut kind as *mut i32 as *mut c_void,
            size_of::<i32>() as u32,
            &mut len,
        ) == 0
        {
            CloseHandle(tok);
            return None;
        }
        if (kind == TOKEN_ELEVATION_TYPE_FULL || kind == TOKEN_ELEVATION_TYPE_DEFAULT)
            && token_is_elevated(tok)
        {
            return Some(tok);
        }
        // UAC-split administrator: return the linked elevated token (same user, elevated).
        // Try this for any non-elevated token because the session token's reported elevation
        // type can be Default even when a linked elevated token exists.
        let user_sid = token_user_sid_string(tok);
        let mut linked = TOKEN_LINKED_TOKEN {
            LinkedToken: std::ptr::null_mut(),
        };
        let got = GetTokenInformation(
            tok,
            TOKEN_LINKED_TOKEN_CLASS,
            &mut linked as *mut TOKEN_LINKED_TOKEN as *mut c_void,
            size_of::<TOKEN_LINKED_TOKEN>() as u32,
            &mut len,
        ) != 0
            && !linked.LinkedToken.is_null();
        let result = if got
            && user_sid.is_some()
            && user_sid == token_user_sid_string(linked.LinkedToken)
            && token_is_elevated(linked.LinkedToken)
        {
            Some(linked.LinkedToken)
        } else {
            if got {
                CloseHandle(linked.LinkedToken);
            }
            None
        };
        CloseHandle(tok);
        result
    }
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
        let (Some(sid), Some(account), Some(logon_sid)) = (sid, account, logon) else {
            unsafe { CloseHandle(tok) };
            last = format!("cannot read the logged-on account of session {}", session);
            continue;
        };
        let allowed_now = allowed.iter().any(|s| s.eq_ignore_ascii_case(&sid));
        if !allowed_now {
            unsafe { CloseHandle(tok) };
            last = format!(
                "the user of session {} ({}) is not in this record's allowed list",
                session,
                account.full()
            );
            continue;
        }
        // Keep the session token to derive the user's existing full admin token (if any).
        let admin_token = take_existing_admin_token(tok);
        return Ok(StandardSession {
            session,
            account,
            logon_sid,
            admin_token,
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
    let name = lsa_string(b"UACalm");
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
    let mut users = [0u8; 68];
    let mut authenticated = [0u8; 68];
    let mut interactive = [0u8; 68];
    let mut everyone = [0u8; 68];
    for (kind, buf, what) in [
        (WIN_BUILTIN_ADMINISTRATORS_RID, &mut admins, "Administrators"),
        (WIN_BUILTIN_USERS_RID, &mut users, "Users"),
        (WIN_AUTHENTICATED_USER_RID, &mut authenticated, "Authenticated Users"),
        (WIN_INTERACTIVE_RID, &mut interactive, "Interactive"),
        (WIN_WORLD_RID, &mut everyone, "Everyone"),
    ] {
        let mut n = buf.len() as DWORD;
        if unsafe { CreateWellKnownSid(kind, std::ptr::null_mut(), buf.as_mut_ptr() as PSID, &mut n) }
            == 0
        {
            return Err(format!(
                "CreateWellKnownSid({}) failed: {}",
                what,
                last_error_string()
            ));
        }
    }
    let enabled = SE_GROUP_MANDATORY | SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT;
    // A normal interactive token of this account carries these well-known groups. The S4U
    // token must carry them too, otherwise ACLs that grant read/execute only to
    // BUILTIN\Users (for example packaged apps under Program Files\WindowsApps) deny access.
    let groups = [
        (admins.as_ptr() as PSID, enabled),
        (users.as_ptr() as PSID, enabled),
        (authenticated.as_ptr() as PSID, enabled),
        (interactive.as_ptr() as PSID, enabled),
        (everyone.as_ptr() as PSID, enabled),
        (logon_sid.as_ptr() as PSID, enabled | SE_GROUP_LOGON_ID),
    ];
    let buf_groups = token_groups_buf(&groups);

    let mut source = TOKEN_SOURCE {
        SourceName: [0; 8],
        SourceIdentifier: LUID::default(),
    };
    for (dst, src) in source.SourceName.iter_mut().zip(*b"UACalm") {
        *dst = src as i8;
    }
    unsafe { AllocateLocallyUniqueId(&mut source.SourceIdentifier) };
    let origin = lsa_string(b"UACalm");

    let mut last = String::new();
    for logon_type in [
        SECURITY_LOGON_TYPE_INTERACTIVE,
        SECURITY_LOGON_TYPE_BATCH,
        SECURITY_LOGON_TYPE_NETWORK,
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
                buf_groups.as_ptr() as *mut c_void,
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
        // Existing logon-linked tokens already carry the session id; only write it when
        // needed so this works even if the duplicated token cannot adjust the session.
        let mut cur: u32 = 0;
        let mut cur_len = 0u32;
        if GetTokenInformation(
            primary,
            TOKEN_SESSION_ID_CLASS,
            &mut cur as *mut u32 as *mut c_void,
            size_of::<u32>() as u32,
            &mut cur_len,
        ) != 0
            && cur == session
        {
            return Ok(primary);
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

fn launch_standard(spec: &LaunchSpec, session: &mut StandardSession) -> Result<u32, String> {
    let workdir_wide = to_wide(spec.effective_workdir()?);
    // Administrators with an active logon get their real elevated token (DPAPI-capable,
    // normal credentials/profile); standard users fall back to a one-off S4U admin token.
    let (full, strategy) = match session.admin_token.take() {
        Some(tok) => (tok, "existing-admin"),
        None => {
            let raw = s4u_admin_token(&session.account, &session.logon_sid)?;
            (full_admin_token(raw)?, "s4u")
        }
    };
    log(&format!(
        "Launch token strategy: {} for {} (session {})",
        strategy,
        session.account.full(),
        session.session
    ));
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
        return Err(format!(
            "{} token is not elevated (filtered token and no linked token)",
            strategy
        ));
    }
    let _locked = match lock_validated_program(spec) {
        Ok(lock) => lock,
        Err(e) => {
            unsafe { CloseHandle(primary) };
            return Err(format!("pre-launch re-validation failed: {}", e));
        }
    };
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
            workdir_wide.as_ptr(),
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

fn run_standard(rec: &RecordEntry, rel: &str, target_path: &std::path::Path) {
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
    match standard_session(&rec.allowed_sids) {
        Ok(mut s) => {
            log(&format!(
                "Automatic-elevation user: {} (session {})",
                s.account.full(),
                s.session
            ));
            let user_token = match session_user_token(s.session) {
                Ok(t) => t,
                Err(e) => {
                    log(&format!("ERROR: {}", e));
                    return;
                }
            };
            let spec = match resolve_launch_target(target_path, user_token) {
                Ok(spec) => {
                    unsafe { CloseHandle(user_token) };
                    spec
                }
                Err(e) => {
                    unsafe { CloseHandle(user_token) };
                    log(&format!("ERROR: {}", e));
                    return;
                }
            };
            match launch_standard(&spec, &mut s) {
                Ok(pid) => log(&format!("Launched ELEVATED. PID={}", pid)),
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
        out.push_str("       Start it through the scheduled task (or SessionTrigger.exe).\n\n");
    }
    out.push_str("Usage:\n");
    out.push_str("  password / automatic : SessionLauncher.exe /admin /task \"$(Arg0)\" [/debug]   (global SYSTEM task)\n\n");
    out.push_str("Notes:\n");
    out.push_str(
        "  * There is no fixed install directory: the exe may live anywhere, but its own\n",
    );
    out.push_str(
        "    directory must be the shared \"runtime\" directory (admin-only writable), with\n",
    );
    out.push_str(
        "    admin-only-writable \"records\" and \"runtime\\keys\" directories, and a private\n",
    );
    out.push_str(
        "    \"records.json\" (admin-only readable AND writable) in the program directory.\n",
    );
    out.push_str(
        "  * records.json is the single configuration source for every record (mode, admin\n",
    );
    out.push_str(
        "    account, allowed users/SIDs, task names, launch key). Nothing is taken from\n",
    );
    out.push_str("    command-line options.\n");
    out.push_str("  * $(Arg0) payload: \"<record name>|<launch key>|<relative target>\".\n");
    out.push_str("    SessionTrigger.exe \"<record name>\\<relative target>\" passes it via IRegisteredTask::Run;\n");
    out.push_str(
        "    Task Scheduler substitutes it for $(Arg0), so it arrives directly on this line.\n",
    );
    out.push_str(
        "  * The launch key must match the record's key in records.json; each record's key\n",
    );
    out.push_str(
        "    file is readable only by its allowed users, so other users cannot trigger it.\n",
    );
    out.push_str(
        "  * The target field must be RELATIVE to records\\<record name>; only existing\n",
    );
    out.push_str("    .exe / .lnk files resolving inside that folder are accepted.\n");
    out.push_str("    Without a shortcut working directory, the validated EXE's folder is used.\n");
    out.push_str(
        "  * Shortcuts (.lnk) are resolved by this program itself using the interactive user's\n",
    );
    out.push_str(
        "    token for %VAR% expansion; WindowsApps/MSIX targets and app execution aliases are\n",
    );
    out.push_str(
        "    rejected. The resolved .exe, its direct parent directory, the shortcut and its\n",
    );
    out.push_str("    working directory must be writable ONLY by SYSTEM / Administrators /\n");
    out.push_str("    TrustedInstaller — otherwise refused.\n\n");
    out.push_str("  * /admin /task: password mode duplicates LauncherHelper.exe's elevated token and\n");
    out.push_str("    patches the desktop ACL; automatic-elevation mode looks up the active session\n");
    out.push_str("    of an allowed user: an administrator's existing elevated token (full or UAC\n");
    out.push_str("    linked token) is used as-is; a standard user gets a one-off S4U admin token.\n\n");
    out.push_str("Options:\n");
    out.push_str("  /debug            Include extra events in the shared session-launcher.log.\n");
    let _ = write!(std::io::stdout(), "{}", out);
}

//! High-level manager operations (create / update / repair / delete records, targets, ACLs).

use crate::accounts::{self, DenyRights};
use crate::sddl;
use crate::store::{self, Record, Store};
use crate::{identity, tscom};

use session_launcher::com;
use session_launcher::record::AUTHENTICATED_USERS_SID;
use session_launcher::util;
use session_launcher::win;

use std::ffi::c_void;
use std::io::Write as _;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};

const HELPER_EXE: &str = "LauncherHelper.exe";
const LAUNCHER_EXE: &str = "SessionLauncher.exe";
const TRIGGER_EXE: &str = "SessionTrigger.exe";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub struct CheckLine {
    pub ok: bool,
    pub text: String,
}

fn computer_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| ".".to_string())
}

// ---------------------------------------------------------------------------
// icacls / directories
// ---------------------------------------------------------------------------

fn run_icacls(args: &[&str]) -> Result<(), String> {
    let mut buf = [0u16; 32768];
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(p: *mut u16, n: u32) -> u32;
    }
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return Err("无法确认系统工具目录".into());
    }
    let exe = PathBuf::from(String::from_utf16_lossy(&buf[..n])).join("icacls.exe");
    let out = std::process::Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("spawn icacls failed: {}", e))?;
    if !out.status.success() {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "icacls {:?} failed (exit {:?}): {} {}",
            args,
            out.status.code(),
            stderr.trim(),
            stdout.trim()
        ));
    }
    Ok(())
}

/// Tighten a directory: owner Administrators, inheritance cut, SYSTEM/Administrators full,
/// Users read+execute. Verifies the result with the runtime's own ACL trust check.
pub fn tighten_dir(path: &Path) -> Result<(), String> {
    let p = path.to_string_lossy().into_owned();
    run_icacls(&[p.as_str(), "/setowner", "*S-1-5-32-544"])?;
    run_icacls(&[
        p.as_str(),
        "/inheritance:r",
        "/grant:r",
        "*S-1-5-18:(OI)(CI)F",
        "*S-1-5-32-544:(OI)(CI)F",
        "*S-1-5-32-545:(OI)(CI)RX",
    ])?;
    util::verify_admin_only_dir(path)
}

fn layout_dirs() -> [PathBuf; 3] {
    [store::records_dir(), store::runtime_root(), store::keys_dir()]
}

/// Inspect the installation without changing permissions.
pub fn check_layout() -> Result<(), String> {
    util::verify_admin_only_dir(&store::root())?;
    for dir in layout_dirs() {
        store::guard_path(&dir)?;
        if dir.try_exists().map_err(|e| e.to_string())? {
            util::verify_admin_only_dir(&dir)?;
        }
    }
    Ok(())
}

pub fn check_paths(r: &Record) -> Result<(), String> {
    check_layout()?;
    let p = r.record_dir();
    store::guard_path(&p)?;
    if p.try_exists().map_err(|e| e.to_string())? {
        util::verify_admin_only_dir(&p)?;
    }
    // The key file's ACL is checked by the health checks; repair rewrites it, so do not
    // block repair here when its ACL is wrong — only reject reparse points.
    store::guard_path(&r.key_path())?;
    Ok(())
}

pub fn ensure_layout() -> Result<(), String> {
    check_layout()?;
    for dir in layout_dirs() {
        if !dir.try_exists().map_err(|e| e.to_string())? {
            std::fs::create_dir(&dir).map_err(|e| e.to_string())?;
            tighten_dir(&dir)?;
        }
    }
    Ok(())
}

/// The three runtime executables embedded into ElevatorManager.exe at build time.
fn runtime_payload() -> [(&'static str, &'static [u8]); 3] {
    [
        (LAUNCHER_EXE, crate::runtime_blobs::SESSION_LAUNCHER),
        (HELPER_EXE, crate::runtime_blobs::LAUNCHER_HELPER),
        (TRIGGER_EXE, crate::runtime_blobs::SESSION_TRIGGER),
    ]
}

/// Sanity check that the embedded runtime payload is present (no external files needed).
pub fn check_runtime_payload() -> Result<(), String> {
    for (exe, bytes) in runtime_payload() {
        if bytes.len() < 4096 {
            return Err(format!(
                "管理端内置的运行时 '{}' 异常（{} 字节），请重新构建 ElevatorManager.exe",
                exe,
                bytes.len()
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// private store ACL, key files
// ---------------------------------------------------------------------------

/// Tighten a file to private (SYSTEM + Administrators full control; no untrusted read/write).
pub(crate) fn harden_private_file(path: &Path) -> Result<(), String> {
    let p = path.to_string_lossy().into_owned();
    run_icacls(&[p.as_str(), "/setowner", "*S-1-5-32-544"])?;
    run_icacls(&[
        p.as_str(),
        "/inheritance:r",
        "/grant:r",
        "*S-1-5-18:F",
        "*S-1-5-32-544:F",
    ])?;
    util::verify_private_file(path)
}

/// Tighten a capability key file: admin/SYSTEM full control + read-only for `allowed_sids`.
fn harden_key_file(path: &Path, allowed_sids: &[String]) -> Result<(), String> {
    let p = path.to_string_lossy().into_owned();
    run_icacls(&[p.as_str(), "/setowner", "*S-1-5-32-544"])?;
    let mut args: Vec<String> = vec![
        p.clone(),
        "/inheritance:r".into(),
        "/grant:r".into(),
        "*S-1-5-18:F".into(),
        "*S-1-5-32-544:F".into(),
    ];
    for sid in allowed_sids {
        args.push(format!("*{}:(R)", sid));
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_icacls(&refs)?;
    util::verify_key_file(path, allowed_sids)
}

pub(crate) fn new_launch_key() -> String {
    let mut b = [0u8; 32];
    crate::ffi::random_bytes(&mut b);
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

/// Atomically (re)write a record's capability key file (`runtime\keys\<name>.key`) with the
/// given key/task name and ACL limited to `allowed_sids`. The temp file is ACL-hardened while
/// still empty, then filled, verified and renamed over the destination.
pub(crate) fn write_key_file(record: &Record, key: &str, allowed_sids: &[String]) -> Result<(), String> {
    ensure_layout()?;
    let keys = store::keys_dir();
    util::verify_admin_only_dir(&keys)?;
    if let Some(reason) = session_launcher::record::name_error(&record.name) {
        return Err(reason.to_string());
    }
    if !session_launcher::record::valid_launch_key(key) {
        return Err("启动凭证格式无效".into());
    }
    let mut rnd = [0u8; 6];
    crate::ffi::random_bytes(&mut rnd);
    let tmp = keys.join(format!(
        ".tmp-{}-{}",
        std::process::id(),
        rnd.iter().map(|b| format!("{:02x}", b)).collect::<String>()
    ));
    let dst = record.key_path();
    let res = (|| -> Result<(), String> {
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)
            .map_err(|e| format!("create '{}': {}", tmp.display(), e))?;
        harden_key_file(&tmp, allowed_sids)?;
        let content = format!("key={}\ntask={}\n", key, record.game_task);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| format!("open '{}': {}", tmp.display(), e))?;
        f.write_all(content.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("write '{}': {}", tmp.display(), e))?;
        drop(f);
        util::verify_key_file(&tmp, allowed_sids)?;
        std::fs::rename(&tmp, &dst).map_err(|e| format!("rename to '{}': {}", dst.display(), e))?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return res;
    }
    util::verify_key_file(&dst, allowed_sids)
}

/// Remove a record's key file (missing file is fine).
pub(super) fn remove_key_file(record: &Record) -> Result<(), String> {
    let p = record.key_path();
    store::guard_path(&p)?;
    if p.try_exists().map_err(|e| e.to_string())? {
        std::fs::remove_file(&p).map_err(|e| format!("remove '{}': {}", p.display(), e))?;
    }
    Ok(())
}

/// Deploy (or refresh) the single shared runtime executables in `<program dir>\runtime`.
/// Files already identical to the embedded payload are left untouched (they may be in use).
pub(super) fn deploy_runtime() -> Result<(), String> {
    ensure_layout()?;
    let runtime = store::runtime_root();
    for (exe, bytes) in runtime_payload() {
        let dst = runtime.join(exe);
        let same = std::fs::read(&dst).is_ok_and(|b| b == bytes);
        if !same {
            store::write_atomic(&dst, bytes)
                .map_err(|e| format!("write '{}': {}", dst.display(), e))?;
        }
        util::verify_admin_only_file(&dst)?;
    }
    util::verify_admin_only_dir(&runtime)?;
    util::verify_admin_only_dir(&store::keys_dir())?;
    Ok(())
}

/// Ensure the record's target directory exists/tightened, refresh the shared runtime and write
/// the record's capability key file (`runtime\keys\<name>.key`).
fn deploy_record_files(record: &Record) -> Result<(), String> {
    let dir = record.record_dir();
    check_paths(record)?;
    if !dir.try_exists().map_err(|e| e.to_string())? {
        std::fs::create_dir(&dir).map_err(|e| e.to_string())?;
        tighten_dir(&dir)?;
    }
    deploy_runtime()?;
    util::verify_admin_only_dir(&dir)?;
    write_key_file(record, &record.launch_key, &record.allowed_sids)
}

// ---------------------------------------------------------------------------
// desktop DACL (winsta0 / default)
// ---------------------------------------------------------------------------

fn open_obj(is_winsta: bool, name: &str) -> Result<win::HANDLE, String> {
    let w = util::to_wide(name);
    let h = unsafe {
        if is_winsta {
            win::OpenWindowStationW(w.as_ptr(), 0, win::WINSTA_ACCESS_PATCH)
        } else {
            win::OpenDesktopW(w.as_ptr(), 0, 0, win::DESKTOP_ACCESS_PATCH)
        }
    };
    if h.is_null() {
        return Err(format!(
            "cannot open '{}': {}",
            name,
            util::last_error_string()
        ));
    }
    Ok(h)
}

fn close_obj(is_winsta: bool, h: win::HANDLE) {
    unsafe {
        if is_winsta {
            win::CloseWindowStation(h);
        } else {
            win::CloseDesktop(h);
        }
    }
}

fn get_obj_sddl(is_winsta: bool, name: &str) -> Result<String, String> {
    let h = open_obj(is_winsta, name)?;
    let res = (|| -> Result<String, String> {
        unsafe {
            let mut psd: win::PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let rc = win::GetSecurityInfo(
                h,
                win::SE_WINDOW_OBJECT,
                win::DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut psd,
            );
            if rc != 0 {
                return Err(format!(
                    "GetSecurityInfo('{}') failed: {}",
                    name,
                    util::win32_error_string(rc)
                ));
            }
            let mut p_sddl: win::LPWSTR = std::ptr::null_mut();
            let ok = win::ConvertSecurityDescriptorToStringSecurityDescriptorW(
                psd,
                win::SDDL_REVISION_1,
                win::DACL_SECURITY_INFORMATION,
                &mut p_sddl,
                std::ptr::null_mut(),
            );
            win::LocalFree(psd as *mut c_void);
            if ok == 0 || p_sddl.is_null() {
                return Err(format!(
                    "ConvertSDToString('{}') failed: {}",
                    name,
                    util::last_error_string()
                ));
            }
            let s = util::from_wide_ptr(p_sddl);
            win::LocalFree(p_sddl as *mut c_void);
            Ok(s)
        }
    })();
    close_obj(is_winsta, h);
    res
}

fn set_obj_sddl(is_winsta: bool, name: &str, sddl: &str) -> Result<(), String> {
    let h = open_obj(is_winsta, name)?;
    let res = (|| -> Result<(), String> {
        unsafe {
            let w = util::to_wide(sddl);
            let mut p_new: win::PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let mut size: u32 = 0;
            if win::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w.as_ptr(),
                win::SDDL_REVISION_1,
                &mut p_new,
                &mut size,
            ) == 0
            {
                return Err(format!(
                    "ConvertStringSD('{}') failed: {}",
                    name,
                    util::last_error_string()
                ));
            }
            let mut present: win::BOOL = 0;
            let mut p_dacl: win::PACL = std::ptr::null_mut();
            let mut defaulted: win::BOOL = 0;
            if win::GetSecurityDescriptorDacl(p_new, &mut present, &mut p_dacl, &mut defaulted) == 0
            {
                let e = util::last_error_string();
                win::LocalFree(p_new as *mut c_void);
                return Err(format!(
                    "GetSecurityDescriptorDacl('{}') failed: {}",
                    name, e
                ));
            }
            let rc = win::SetSecurityInfo(
                h,
                win::SE_WINDOW_OBJECT,
                win::DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                p_dacl,
                std::ptr::null_mut(),
            );
            win::LocalFree(p_new as *mut c_void);
            if rc != 0 {
                return Err(format!(
                    "SetSecurityInfo('{}') failed: {}",
                    name,
                    util::win32_error_string(rc)
                ));
            }
            Ok(())
        }
    })();
    close_obj(is_winsta, h);
    res
}

fn current_logon_sid() -> String {
    unsafe {
        let mut tok: win::HANDLE = std::ptr::null_mut();
        if win::OpenProcessToken(win::GetCurrentProcess(), win::TOKEN_QUERY, &mut tok) == 0
            || tok.is_null()
        {
            return String::new();
        }
        let sid = util::token_logon_sid_string(tok).unwrap_or_default();
        win::CloseHandle(tok);
        sid
    }
}

/// Remove every ACE belonging to `sid` from the current session's winsta0 and default desktop.
pub fn desktop_remove_sid_ace(sid: &str) -> Result<String, String> {
    let mut msgs = Vec::new();
    for (is_winsta, name) in [(true, "winsta0"), (false, "default")] {
        let cur = get_obj_sddl(is_winsta, name)?;
        let (new, removed) = sddl::remove_sid_aces(&cur, &[sid.to_string()], None);
        if removed > 0 {
            set_obj_sddl(is_winsta, name, &new)?;
            msgs.push(format!("{}: 移除 {} 条 ACE({})", name, removed, sid));
        }
    }
    if msgs.is_empty() {
        Ok("桌面 DACL 中没有该账户的 ACE".to_string())
    } else {
        Ok(msgs.join("；"))
    }
}

/// Clean old residue (S-1-5-4 and non-current S-1-5-5-* ACEs with our masks) from the current
/// session's winsta0 / default desktop.
pub fn desktop_cleanup_residue() -> Result<String, String> {
    let keep = current_logon_sid();
    if keep.is_empty() {
        return Err("无法识别当前登录会话，已停止清理桌面权限".into());
    }
    let mut msgs = Vec::new();
    for (is_winsta, name, mask) in [(true, "winsta0", 0x37fu32), (false, "default", 0x1ffu32)] {
        let cur = get_obj_sddl(is_winsta, name)?;
        let (new, removed) = sddl::remove_desktop_residue(&cur, mask, &keep);
        if removed > 0 {
            set_obj_sddl(is_winsta, name, &new)?;
            msgs.push(format!("{}: 移除 {} 条残留 ACE", name, removed));
        }
    }
    if msgs.is_empty() {
        Ok("桌面 DACL 没有旧残留".to_string())
    } else {
        Ok(msgs.join("；"))
    }
}

// ---------------------------------------------------------------------------
// scheduled tasks
// ---------------------------------------------------------------------------

fn game_task_args() -> &'static str {
    r#"/admin /task "$(Arg0)""#
}
fn interactive_task_args() -> &'static str {
    r#"/self "$(Arg0)""#
}
fn helper_task_args(id: &str) -> String {
    format!("/record {}", id)
}

/// This installation's global SYSTEM task shared by every password / standard-mode record.
pub fn register_global_game_task() -> Result<(), String> {
    let runtime = store::runtime_root();
    let exe = runtime.join(LAUNCHER_EXE);
    let task = store::global_game_task();
    let base = tscom::TaskSpec {
        name: task.clone(),
        exe: util::display_path(&exe),
        args: game_task_args().to_string(),
        workdir: util::display_path(&runtime),
        user_id: "SYSTEM".to_string(),
        logon_type: tscom::TASK_LOGON_SERVICE_ACCOUNT,
        password: None,
        description: "ElevatorManager global SYSTEM launcher (password/standard records of this installation)"
            .to_string(),
        exec_time_limit: "PT5M".to_string(),
        parallel: true,
    };
    // Try a couple of accepted names for LocalSystem.
    let mut last_err = String::new();
    for uid in ["SYSTEM", "NT AUTHORITY\\SYSTEM", "S-1-5-18"] {
        let s = tscom::TaskSpec {
            user_id: uid.to_string(),
            ..base.clone()
        };
        match tscom::register_task(&s) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = e,
        }
    }
    Err(format!("注册全局启动任务 ({}): {}", task, last_err))
}

/// Lock the global SYSTEM task: full control for SYSTEM/Administrators, run-only for
/// Authenticated Users (the per-record launch key authenticates every request).
pub fn lock_global_game_task_acl() -> Result<(), String> {
    lock_task_acl(
        &store::global_game_task(),
        &[AUTHENTICATED_USERS_SID.to_string()],
    )
}

/// Startup guard: create this installation's global SYSTEM task when it does not exist yet.
/// An existing task is left untouched; health checks and explicit repair report mismatches.
pub fn ensure_global_game_task() -> Result<bool, String> {
    let task = store::global_game_task();
    if tscom::task_exists(&task)? {
        return Ok(false);
    }
    register_global_game_task()?;
    lock_global_game_task_acl()?;
    Ok(true)
}

/// Explicitly delete this installation's global SYSTEM task (home page button). The task is
/// independent of records: deleting it never touches records, accounts or key files, and
/// deleting records never deletes the task.
pub fn clear_global_game_task() -> Result<String, String> {
    let task = store::global_game_task();
    if !tscom::task_exists(&task)? {
        return Ok(format!("全局 SYSTEM 启动任务 {} 不存在", task));
    }
    tscom::delete_task(&task)?;
    if tscom::task_exists(&task)? {
        return Err(format!("任务 {} 仍然存在", task));
    }
    Ok(format!(
        "已删除全局 SYSTEM 启动任务 {}（记录、账户与启动凭证未改动）",
        task
    ))
}

pub fn register_helper_task(record: &Record, password: &str) -> Result<(), String> {
    let runtime = store::runtime_root();
    let exe = runtime.join(HELPER_EXE);
    let spec = tscom::TaskSpec {
        name: record.helper_task.clone(),
        exe: util::display_path(&exe),
        args: helper_task_args(&record.id),
        workdir: util::display_path(&runtime),
        user_id: format!("{}\\{}", computer_name(), record.admin_account),
        logon_type: tscom::TASK_LOGON_PASSWORD,
        password: Some(password),
        description: format!("ElevatorManager token host for record {}", record.id),
        exec_time_limit: "PT1M".to_string(),
        parallel: false,
    };
    tscom::register_task(&spec).map_err(|e| format!("注册任务 A ({}): {}", record.helper_task, e))
}

/// Interactive self-elevation mode: one task, principal = the existing admin account,
/// "run only when user is logged on" (InteractiveToken, no password), highest privileges,
/// no triggers. Task Scheduler starts SessionLauncher.exe with the user's own elevated token;
/// SessionLauncher (/self) then launches the target directly.
pub fn register_interactive_task(record: &Record) -> Result<(), String> {
    let runtime = store::runtime_root();
    let exe = runtime.join(LAUNCHER_EXE);
    let mut candidates: Vec<String> =
        vec![format!("{}\\{}", computer_name(), record.admin_account)];
    if let Ok(sid) = accounts::local_sid(&record.admin_account) {
        candidates.push(sid);
    }
    if let Ok(Some(email)) = accounts::microsoft_principal(&record.admin_account) {
        if !email.is_empty() {
            candidates.push(format!("MicrosoftAccount\\{}", email));
        }
    }
    let mut last_err = String::new();
    for uid in candidates {
        let spec = tscom::TaskSpec {
            name: record.game_task.clone(),
            exe: util::display_path(&exe),
            args: interactive_task_args().to_string(),
            workdir: util::display_path(&runtime),
            user_id: uid.clone(),
            logon_type: tscom::TASK_LOGON_INTERACTIVE_TOKEN,
            password: None,
            description: format!(
                "ElevatorManager interactive self-launch task for record {}",
                record.id
            ),
            exec_time_limit: "PT1M".to_string(),
            parallel: false,
        };
        match tscom::register_task(&spec) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = format!("userId '{}': {}", uid, e),
        }
    }
    Err(format!(
        "注册免打扰任务 ({}) 失败: {}",
        record.game_task, last_err
    ))
}

/// Lock down a task's security descriptor:
///   * FULL control only for SYSTEM / Administrators (TrustedInstaller allowed);
///   * one run-only `0x1200a9` ACE per SID in `run_sids` (only "run", never modify);
///   * no other ACEs (in particular no write ACE for the task's user / creator);
///   * owner is set to Administrators where the Task Scheduler accepts it.
/// The DACL is read back and strictly verified. This prevents an unelevated process of the
/// same user from editing the task definition to launch arbitrary programs elevated.
pub fn lock_task_acl(task_name: &str, run_sids: &[String]) -> Result<(), String> {
    let mut dacl_p = String::from("D:P(A;;FA;;;SY)(A;;FA;;;BA)");
    let mut dacl_np = String::from("D:(A;;FA;;;SY)(A;;FA;;;BA)");
    for sid in run_sids {
        let ace = format!("(A;;0x1200a9;;;{})", sid);
        dacl_p.push_str(&ace);
        dacl_np.push_str(&ace);
    }
    let full = format!("O:BAG:SY{}", dacl_p);
    let full_np = format!("O:BAG:SY{}", dacl_np);
    let mut errs: Vec<String> = Vec::new();
    let mut last_issues: Vec<String> = Vec::new();
    let attempts: [(&str, i32); 6] = [
        (full.as_str(), tscom::TASK_DONT_ADD_PRINCIPAL_ACE),
        (dacl_p.as_str(), tscom::TASK_DONT_ADD_PRINCIPAL_ACE),
        (full.as_str(), 0),
        (dacl_p.as_str(), 0),
        (full_np.as_str(), 0),
        (dacl_np.as_str(), 0),
    ];
    for (text, flags) in attempts {
        match tscom::set_task_sd(task_name, text, flags) {
            Ok(()) => {
                let sd = tscom::get_task_sd_full(task_name)?;
                let mut issues = sddl::check_task_locked(&sd, run_sids);
                issues.extend(sddl::task_owner_issue(&sd));
                if issues.is_empty() {
                    return Ok(());
                }
                last_issues = issues;
            }
            Err(e) => {
                let kind = if text.starts_with("O:") {
                    "owner+dacl"
                } else {
                    "dacl"
                };
                errs.push(format!("{}: {}", kind, e));
            }
        }
    }
    Err(format!(
        "无法把任务 '{}' 的 ACL 收紧为仅 SYSTEM/Administrators 可写（{}） {}",
        task_name,
        last_issues.join("；"),
        errs.join(" | ")
    ))
}

/// Lock the record's launch task ACL: interactive records keep their own per-record task
/// (run-only for the allowed users = the admin account itself); password/standard records
/// use the shared global SYSTEM task (run-only for Authenticated Users; requests are
/// authenticated by the per-record launch key).
pub fn apply_game_task_acl(record: &Record) -> Result<(), String> {
    if record.interactive() {
        lock_task_acl(&record.game_task, &record.allowed_sids)
    } else {
        lock_global_game_task_acl()
    }
}

#[path = "lifecycle.rs"]
mod lifecycle;
pub use lifecycle::*;
pub fn scan_targets(record: &Record) -> Vec<String> {
    util::list_targets_in(&record.target_dir())
}

pub fn target_abs(record: &Record, rel: &str) -> Result<PathBuf, String> {
    let rel = util::check_rel_lexical(rel)?;
    let tdir = record.target_dir();
    let base = std::fs::canonicalize(&tdir)
        .map_err(|e| format!("cannot access '{}': {}", tdir.display(), e))?;
    let canon =
        std::fs::canonicalize(base.join(rel)).map_err(|e| format!("'{}' not found: {}", rel, e))?;
    let base_s = util::display_path(&base).to_lowercase();
    let canon_s = util::display_path(&canon).to_lowercase();
    if !canon_s.starts_with(&(base_s.trim_end_matches('\\').to_string() + "\\")) {
        return Err(format!("'{}' resolves outside 启动目标", rel));
    }
    Ok(canon)
}

/// Validate one target inside the record's 启动目标 using the same checks the runtime applies.
pub fn verify_target(record: &Record, rel: &str) -> Result<(), String> {
    let p = target_abs(record, rel)?;
    let ext = p
        .extension()
        .map(|x| x.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if ext != "exe" && ext != "lnk" {
        return Err(format!("'{}' 不是 .exe/.lnk", rel));
    }
    util::verify_admin_only_file(&p).map_err(|e| format!("{}", e))?;
    // deep check (resolve .lnk, check target exe + working dir ACLs)
    util::prepare_launch(&p).map(|_| ())
}

/// Open the named record folder in Explorer (creates + tightens it if missing).
pub fn open_target_dir(record: &Record) -> Result<String, String> {
    check_paths(record)?;
    let tdir = record.target_dir();
    if !tdir.is_dir() {
        std::fs::create_dir_all(&tdir).map_err(|e| format!("mkdir '{}': {}", tdir.display(), e))?;
        tighten_dir(&tdir)?;
    }
    let shown = util::display_path(&tdir);
    std::process::Command::new("explorer.exe")
        .arg(&shown)
        .spawn()
        .map_err(|e| format!("无法打开资源管理器: {}", e))?;
    Ok(shown)
}

fn desktop_dir_for_user(user: &str) -> Result<PathBuf, String> {
    let sid = accounts::local_sid(user)?;
    let profile = accounts::profile_path(&sid).ok_or_else(|| {
        format!(
            "账户 '{}' 没有资料目录（尚未登录过，或资料目录未创建）",
            user
        )
    })?;
    let desktop = PathBuf::from(profile).join("Desktop");
    if !desktop.is_dir() {
        return Err(format!(
            "账户 '{}' 的桌面目录不存在: {}",
            user,
            desktop.display()
        ));
    }
    Ok(desktop)
}

fn desktop_shortcut_name(rel: &str) -> String {
    let stem = Path::new(rel)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "启动".to_string());
    format!("{}.lnk", stem)
}

/// Path of the desktop shortcut that `create_desktop_shortcut` would create for `user`.
pub fn desktop_shortcut_path(record: &Record, rel: &str, user: &str) -> Result<PathBuf, String> {
    let _ = record;
    let rel = util::check_rel_lexical(rel)?;
    let desktop = desktop_dir_for_user(user.trim())?;
    Ok(desktop.join(desktop_shortcut_name(rel)))
}

/// Icon to use for the desktop shortcut: the target `.exe`'s own icon, or for a `.lnk` the
/// icon the shortcut sets (falling back to the executable the shortcut points at).
fn target_icon_info(target_abs: &Path) -> Result<(String, i32), String> {
    let ext = target_abs
        .extension()
        .map(|x| x.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if ext == "exe" {
        return Ok((util::display_path(target_abs), 0));
    }
    let lnk_s = util::display_path(target_abs);
    let sc = com::resolve_shortcut(&lnk_s)
        .map_err(|e| format!("无法解析快捷方式 '{}': {}", lnk_s, e))?;
    let icon = sc.icon_path.trim();
    if !icon.is_empty() {
        let expanded = util::expand_env_current(icon).unwrap_or_else(|_| icon.to_string());
        if !expanded.contains('%') {
            return Ok((expanded, sc.icon_index));
        }
    }
    let raw = sc.target.trim();
    if raw.is_empty() {
        return Err(format!(
            "快捷方式 '{}' 没有文件系统目标，无法取其图标",
            lnk_s
        ));
    }
    let expanded = util::expand_env_current(raw)?;
    if expanded.contains('%') {
        return Err(format!(
            "快捷方式 '{}' 的目标 '{}' 含无法展开的环境变量，无法取其图标",
            lnk_s, raw
        ));
    }
    let exe = std::fs::canonicalize(&expanded)
        .map_err(|e| format!("快捷方式目标 '{}' 不可访问: {}", expanded, e))?;
    Ok((util::display_path(&exe), 0))
}

/// Create (overwrite) a desktop shortcut for `user` (must be one of the record's allowed users)
/// that launches this record's SessionTrigger.exe with the relative target, but shows the
/// target's own icon.
pub fn create_desktop_shortcut(record: &Record, rel: &str, user: &str) -> Result<PathBuf, String> {
    check_paths(record)?;
    crate::identity::check(record)?;
    let user = user.trim();
    if !record
        .allowed_users
        .iter()
        .any(|u| u.trim().eq_ignore_ascii_case(user))
    {
        return Err(format!("'{}' 不是该记录的可提权用户", user));
    }
    let rel_clean = util::check_rel_lexical(rel)?.to_string();
    verify_target(record, &rel_clean)?;
    let target = target_abs(record, &rel_clean)?;
    let (icon_path, icon_index) = target_icon_info(&target)?;
    let runtime = store::runtime_root();
    let trigger = runtime.join(TRIGGER_EXE);
    if !trigger.is_file() {
        return Err(format!("触发器不存在: {}", trigger.display()));
    }
    let desktop = desktop_dir_for_user(user)?;
    let lnk_path = desktop.join(desktop_shortcut_name(&rel_clean));
    let lnk_s = util::display_path(&lnk_path);
    let trigger_s = util::display_path(&trigger);
    let workdir = util::display_path(&runtime);
    // Single argument "<record name>\<relative target>": the root segment names the record
    // directly (no `records\` prefix), and the remainder is relative to that record folder.
    let args = format!("\"{}\\{}\"", record.name, rel_clean);
    com::create_shortcut(&com::ShortcutSpec {
        lnk_path: &lnk_s,
        target: &trigger_s,
        args: &args,
        workdir: Some(&workdir),
        icon_path: Some(&icon_path),
        icon_index,
        description: Some(&format!("启动 {}（记录 {}）", rel_clean, record.name)),
    })?;
    Ok(lnk_path)
}

#[path = "permissions.rs"]
mod permissions;
pub use permissions::Watch;

#[path = "health.rs"]
mod health;
pub use health::{repair_plan, verify_record};
fn yn(b: bool) -> &'static str {
    if b {
        "是"
    } else {
        "否"
    }
}

/// Also used by the GUI to enumerate local accounts for pickers (name list).
pub fn list_local_users() -> Vec<String> {
    let mut out = accounts::local_user_names(true).unwrap_or_default();
    out.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_shortcut_name_rules() {
        assert_eq!(desktop_shortcut_name("原神.lnk"), "原神.lnk");
        assert_eq!(desktop_shortcut_name("工具\\解锁.exe"), "解锁.lnk");
        assert_eq!(desktop_shortcut_name("a b/c d.lnk"), "c d.lnk");
    }

    #[test]
    fn icon_info_for_exe_and_lnk() {
        // Minimal Windows images need not include Notepad. Only resolve paths,
        // never execute the inert target.
        let dir = std::env::temp_dir().join(format!(
            "el_icon_test_{}-{}",
            std::process::id(),
            store::now_unix()
        ));
        std::fs::create_dir(&dir).unwrap();
        let target = dir.join("示例 工具.exe");
        std::fs::write(&target, b"test fixture").unwrap();
        let expected = util::display_path(&target);
        let (p, i) = target_icon_info(&target).unwrap();
        assert_eq!((p, i), (expected.clone(), 0));
        let lnk = dir.join("a.lnk");
        let lnk_s = util::display_path(&lnk);
        com::create_shortcut(&com::ShortcutSpec {
            lnk_path: &lnk_s,
            target: &expected,
            args: "",
            workdir: None,
            icon_path: Some(r"C:\Windows\System32\shell32.dll"),
            icon_index: 7,
            description: None,
        })
        .unwrap();
        let (p, i) = target_icon_info(&lnk).unwrap();
        assert!(p.to_lowercase().ends_with("shell32.dll"));
        assert_eq!(i, 7);
        com::create_shortcut(&com::ShortcutSpec {
            lnk_path: &lnk_s,
            target: &expected,
            args: "",
            workdir: None,
            icon_path: None,
            icon_index: 0,
            description: None,
        })
        .unwrap();
        let (p, i) = target_icon_info(&lnk).unwrap();
        // TEMP may contain an 8.3 component that ShellLink expands on read.
        assert_eq!(
            std::fs::canonicalize(p).unwrap(),
            std::fs::canonicalize(&target).unwrap()
        );
        assert_eq!(i, 0);
        std::fs::remove_file(&target).unwrap();
        assert!(target_icon_info(&lnk).is_err());
        std::fs::remove_file(&lnk).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }
}

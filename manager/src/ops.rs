//! High-level manager operations (create / update / repair / delete records, targets, ACLs).

use crate::accounts::{self, DenyRights};
use crate::ffi;
use crate::sddl;
use crate::store::{self, Record, Store};
use crate::tscom;

use session_launcher::com;
use session_launcher::util;
use session_launcher::win;

use std::ffi::c_void;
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
    let out = std::process::Command::new("icacls.exe")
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
    let _ = run_icacls(&[p.as_str(), "/setowner", "*S-1-5-32-544"]);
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

/// Tighten a program directory (recursively change owner first, then cut inheritance and
/// grant only SYSTEM/Administrators full + Users RX) — same layout validated at runtime.
pub fn tighten_target_dir(dir: &Path) -> Result<(), String> {
    let p = dir.to_string_lossy().into_owned();
    run_icacls(&[p.as_str(), "/setowner", "*S-1-5-32-544", "/T", "/C", "/Q"])?;
    run_icacls(&[
        p.as_str(),
        "/inheritance:r",
        "/grant:r",
        "*S-1-5-18:(OI)(CI)F",
        "*S-1-5-32-544:(OI)(CI)F",
        "*S-1-5-32-545:(OI)(CI)RX",
    ])?;
    util::verify_admin_only_dir(dir)
}

/// Startup gate: the manager's own directory must be admin-only writable (the runtime exes
/// are copied from it into elevated-launch record directories, so a user-writable source
/// directory would be an escalation hole). Then create and tighten `records\`.
pub fn ensure_layout() -> Result<(), String> {
    let root = store::root();
    util::verify_admin_only_dir(&root).map_err(|e| {
        format!(
            "程序所在目录 '{}' 不是管理员独占可写目录（所有者须为 SYSTEM/Administrators/TrustedInstaller 且无其他账户的写权限）：{}。\n请把 ElevatorManager.exe 放到仅管理员可写的位置（例如 C:\\Program Files 下的某个文件夹，或收紧该文件夹 ACL）后重试。",
            root.display(),
            e
        )
    })?;
    store::ensure_dirs()?;
    tighten_dir(&store::records_dir())
        .map_err(|e| format!("无法收紧目录 '{}' 权限: {}", store::records_dir().display(), e))?;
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

fn deploy_record_files(record: &Record) -> Result<(), String> {
    let dir = record.record_dir();
    let tdir = record.target_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir '{}': {}", dir.display(), e))?;
    tighten_dir(&dir)?;
    std::fs::create_dir_all(&tdir).map_err(|e| format!("mkdir '{}': {}", tdir.display(), e))?;
    tighten_dir(&tdir)?;
    // Release the embedded runtime executables into the record directory.
    for (exe, bytes) in runtime_payload() {
        let dst = dir.join(exe);
        std::fs::write(&dst, bytes)
            .map_err(|e| format!("write '{}': {}", dst.display(), e))?;
        util::verify_admin_only_file(&dst)?;
    }
    let ini = dir.join(session_launcher::record::RECORD_FILE);
    std::fs::write(&ini, record.config().to_ini())
        .map_err(|e| format!("write '{}': {}", ini.display(), e))?;
    util::verify_admin_only_dir(&dir)?;
    util::verify_admin_only_file(&ini)?;
    Ok(())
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
        return Err(format!("cannot open '{}': {}", name, util::last_error_string()));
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
                return Err(format!("GetSecurityInfo('{}') failed: {}", name, util::win32_error_string(rc)));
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
                return Err(format!("ConvertSDToString('{}') failed: {}", name, util::last_error_string()));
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
                return Err(format!("ConvertStringSD('{}') failed: {}", name, util::last_error_string()));
            }
            let mut present: win::BOOL = 0;
            let mut p_dacl: win::PACL = std::ptr::null_mut();
            let mut defaulted: win::BOOL = 0;
            if win::GetSecurityDescriptorDacl(p_new, &mut present, &mut p_dacl, &mut defaulted) == 0 {
                let e = util::last_error_string();
                win::LocalFree(p_new as *mut c_void);
                return Err(format!("GetSecurityDescriptorDacl('{}') failed: {}", name, e));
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
                return Err(format!("SetSecurityInfo('{}') failed: {}", name, util::win32_error_string(rc)));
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
        if win::OpenProcessToken(win::GetCurrentProcess(), win::TOKEN_QUERY, &mut tok) == 0 || tok.is_null() {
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

const GAME_TASK_ARGS: &str = r#"/admin /task /debug "$(Arg0)""#;
const INTERACTIVE_TASK_ARGS: &str = r#"/self /debug "$(Arg0)""#;

pub fn register_helper_task(record: &Record, password: &str) -> Result<(), String> {
    let exe = record.record_dir().join(HELPER_EXE);
    let spec = tscom::TaskSpec {
        name: record.helper_task.clone(),
        exe: util::display_path(&exe),
        args: String::new(),
        workdir: util::display_path(&record.record_dir()),
        user_id: format!("{}\\{}", computer_name(), record.admin_account),
        logon_type: tscom::TASK_LOGON_PASSWORD,
        password: Some(password.to_string()),
        description: format!("ElevatorManager token host for record {}", record.id),
        exec_time_limit: "PT1M".to_string(),
    };
    tscom::register_task(&spec).map_err(|e| format!("注册任务 A ({}): {}", record.helper_task, e))
}

pub fn register_game_task(record: &Record) -> Result<(), String> {
    let exe = record.record_dir().join(LAUNCHER_EXE);
    let base = tscom::TaskSpec {
        name: record.game_task.clone(),
        exe: util::display_path(&exe),
        args: GAME_TASK_ARGS.to_string(),
        workdir: util::display_path(&record.record_dir()),
        user_id: "SYSTEM".to_string(),
        logon_type: tscom::TASK_LOGON_SERVICE_ACCOUNT,
        password: None,
        description: format!("ElevatorManager SYSTEM launcher for record {}", record.id),
        exec_time_limit: "PT5M".to_string(),
    };
    // Try a couple of accepted names for LocalSystem.
    let mut last_err = String::new();
    for uid in ["SYSTEM", "NT AUTHORITY\\SYSTEM", "S-1-5-18"] {
        let mut s = tscom::TaskSpec { user_id: uid.to_string(), ..base_clone(&base) };
        s.user_id = uid.to_string();
        match tscom::register_task(&s) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = e,
        }
    }
    Err(format!("注册任务 B ({}): {}", record.game_task, last_err))
}

/// Interactive self-elevation mode: one task, principal = the existing admin account,
/// "run only when user is logged on" (InteractiveToken, no password), highest privileges,
/// no triggers. Task Scheduler starts SessionLauncher.exe with the user's own elevated token;
/// SessionLauncher (/self) then launches the target directly.
pub fn register_interactive_task(record: &Record) -> Result<(), String> {
    let exe = record.record_dir().join(LAUNCHER_EXE);
    let mut candidates: Vec<String> = vec![format!("{}\\{}", computer_name(), record.admin_account)];
    if let Ok(sid) = accounts::account_sid(&record.admin_account) {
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
            args: INTERACTIVE_TASK_ARGS.to_string(),
            workdir: util::display_path(&record.record_dir()),
            user_id: uid.clone(),
            logon_type: tscom::TASK_LOGON_INTERACTIVE_TOKEN,
            password: None,
            description: format!(
                "ElevatorManager interactive self-launch task for record {}",
                record.id
            ),
            exec_time_limit: "PT1M".to_string(),
        };
        match tscom::register_task(&spec) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = format!("userId '{}': {}", uid, e),
        }
    }
    Err(format!("注册免打扰任务 ({}) 失败: {}", record.game_task, last_err))
}

fn base_clone(b: &tscom::TaskSpec) -> tscom::TaskSpec {
    tscom::TaskSpec {
        name: b.name.clone(),
        exe: b.exe.clone(),
        args: b.args.clone(),
        workdir: b.workdir.clone(),
        user_id: b.user_id.clone(),
        logon_type: b.logon_type,
        password: b.password.clone(),
        description: b.description.clone(),
        exec_time_limit: b.exec_time_limit.clone(),
    }
}

pub fn allowed_user_sids(record: &Record) -> (Vec<String>, Vec<String>) {
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    for u in &record.allowed_users {
        match accounts::account_sid(u.trim()) {
            Ok(s) => ok.push(s),
            Err(_) => bad.push(u.clone()),
        }
    }
    (ok, bad)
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
                let issues = sddl::check_task_locked(&sd, run_sids);
                if issues.is_empty() {
                    return Ok(());
                }
                last_issues = issues;
            }
            Err(e) => {
                let kind = if text.starts_with("O:") { "owner+dacl" } else { "dacl" };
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

/// Lock the record's runnable task to SYSTEM/Administrators full + the given allowed user
/// SIDs with run-only ACEs. `_remove_sids` is kept for call-site compatibility: the DACL is
/// always rebuilt from the full `add_sids` list, so removed users disappear automatically.
pub fn apply_game_task_acl(record: &Record, add_sids: &[String], _remove_sids: &[String]) -> Result<(), String> {
    if !tscom::task_exists(&record.game_task) {
        return Err(format!("任务 '{}' 不存在", record.game_task));
    }
    lock_task_acl(&record.game_task, add_sids)
}

// ---------------------------------------------------------------------------
// create / update / repair / delete
// ---------------------------------------------------------------------------

pub struct CreateRequest {
    pub name: String,
    /// true = create a new dedicated local admin account (password mode only)
    pub create_new_admin: bool,
    /// true = 免打扰白名单 (interactive self-elevation, single task, no new account)
    pub interactive: bool,
    pub admin_account: String,
    /// Only for existing account (password mode): password if known (None → reset to random)
    pub existing_password: Option<String>,
    pub allowed_users: Vec<String>,
    pub deny_interactive: bool,
    pub deny_network: bool,
    pub deny_remote_interactive: bool,
    pub deny_service: bool,
    pub hide_from_logon: bool,
}

struct Rollback {
    created_account: Option<String>,
    helper_task: Option<String>,
    game_task: Option<String>,
    dir: Option<PathBuf>,
}

impl Rollback {
    fn run(self) {
        if let Some(t) = &self.game_task {
            let _ = tscom::delete_task(t);
        }
        if let Some(t) = &self.helper_task {
            let _ = tscom::delete_task(t);
        }
        if let Some(d) = &self.dir {
            let _ = accounts::remove_dir_tree_no_follow(d);
        }
        if let Some(a) = &self.created_account {
            // undo the logon-screen hide entry that may have been written before the failure
            let _ = accounts::set_hidden_from_logon(a, false);
            let _ = accounts::delete(a);
        }
    }
}

pub fn create_record(store: &mut Store, req: CreateRequest) -> Result<Record, String> {
    ensure_layout()?;
    check_runtime_payload()?;
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err("记录名称不能为空".to_string());
    }
    let admin = req.admin_account.trim().to_string();
    if admin.is_empty() || admin.contains(['\\', '/', ' ', '"']) {
        return Err("管理员账户名不合法".to_string());
    }
    let interactive = req.interactive;
    let allowed_users: Vec<String> = if interactive {
        // Self-elevation mode: the only user who can trigger is the admin account itself.
        vec![admin.clone()]
    } else {
        req.allowed_users
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    };
    if !interactive {
        for u in &allowed_users {
            let (exists, _, _) = accounts::query(u)?;
            if !exists {
                return Err(format!("可提权用户 '{}' 不存在", u));
            }
        }
    } else {
        // Interactive mode: an existing administrator account (Microsoft account allowed,
        // no password is stored; the task only runs while this user is logged on).
        let (exists, enabled, is_admin) = accounts::query(&admin)?;
        if !exists {
            return Err(format!("账户 '{}' 不存在", admin));
        }
        if !enabled {
            return Err(format!("账户 '{}' 已禁用", admin));
        }
        if !is_admin {
            return Err(format!(
                "账户 '{}' 不在 Administrators 组；免打扰模式以该账户自己的提升令牌运行，需要它本身是管理员",
                admin
            ));
        }
    }

    let id = store::new_record_id(store);
    let (helper_task_name, game_task) = store::task_names(&id);
    let helper_task = if interactive {
        String::new()
    } else {
        helper_task_name.clone()
    };
    let record = Record {
        id: id.clone(),
        name: name.clone(),
        admin_account: admin.clone(),
        admin_created_by_tool: if interactive { false } else { req.create_new_admin },
        allowed_users: allowed_users.clone(),
        deny_interactive: if interactive { false } else { req.deny_interactive },
        deny_network: if interactive { false } else { req.deny_network },
        deny_remote_interactive: if interactive { false } else { req.deny_remote_interactive },
        deny_service: if interactive { false } else { req.deny_service },
        hide_from_logon: if interactive { false } else { req.hide_from_logon },
        helper_task: helper_task.clone(),
        game_task: game_task.clone(),
        mode: if interactive {
            "interactive".to_string()
        } else {
            "password".to_string()
        },
        created_at: store::now_string(),
    };

    // ---- admin account + password (password mode only) ----
    let mut rollback = Rollback {
        created_account: None,
        helper_task: None,
        game_task: None,
        dir: Some(record.record_dir()),
    };
    let mut password: Option<String> = None;
    if !interactive {
        if req.create_new_admin {
            let (exists, _, _) = accounts::query(&admin)?;
            if exists {
                return Err(format!("账户 '{}' 已存在；请选择“使用已有本地管理员账户”或换一个名字", admin));
            }
            let pw = accounts::gen_password();
            accounts::create(&admin, &pw)?;
            rollback.created_account = Some(admin.clone());
            if let Err(e) = accounts::add_to_administrators(&admin) {
                rollback.run();
                return Err(format!("加入 Administrators 失败: {}", e));
            }
            password = Some(pw);
        } else {
            let (exists, enabled, is_admin) = accounts::query(&admin)?;
            if !exists {
                return Err(format!("账户 '{}' 不存在", admin));
            }
            if !enabled {
                return Err(format!("账户 '{}' 已禁用", admin));
            }
            if !is_admin {
                return Err(format!("账户 '{}' 不在 Administrators 组，无法作为专用管理员账户", admin));
            }
            // Stored-password mode requires the account password; that is only acceptable for
            // a local account. A Microsoft account (MSA) password must not be handed to Task
            // Scheduler, and S4U (without password) breaks DPAPI for MSA.
            if accounts::is_microsoft_account(&admin)? {
                return Err(format!(
                    "账户 '{}' 是 Microsoft 账户，不能作为存储密码模式的管理员账户（不应保存微软账户密码；S4U 下 DPAPI 也不可用）。请改用“新建专用本地管理员”，或使用“免打扰白名单”模式（不保存密码，直接用当前登录的微软账户提升令牌）。",
                    admin
                ));
            }
            let pw = match &req.existing_password {
                Some(p) if !p.is_empty() => p.clone(),
                _ => {
                    let current = std::env::var("USERNAME").unwrap_or_default();
                    if admin.eq_ignore_ascii_case(&current) {
                        return Err("不能重置当前登录账户的密码：请填写该账户现有密码，或新建专用账户".to_string());
                    }
                    let p = accounts::gen_password();
                    accounts::set_password(&admin, &p)?;
                    p
                }
            };
            password = Some(pw);
        }
    }

    let finish = (|| -> Result<(), String> {
        if !interactive {
            // deny logon rights + hide (never applied to the user's own account in interactive mode)
            let rights = DenyRights {
                interactive: record.deny_interactive,
                network: record.deny_network,
                remote_interactive: record.deny_remote_interactive,
                service: record.deny_service,
            };
            if rights.interactive || rights.network || rights.remote_interactive || rights.service {
                accounts::apply_deny_rights(&admin, &rights)?;
            }
            if record.hide_from_logon {
                accounts::set_hidden_from_logon(&admin, true)?;
            }
        }
        // files
        deploy_record_files(&record)?;
        // tasks
        if interactive {
            register_interactive_task(&record)?;
            rollback.game_task = Some(game_task.clone());
        } else {
            register_helper_task(&record, password.as_deref().unwrap_or(""))?;
            rollback.helper_task = Some(helper_task.clone());
            lock_task_acl(&helper_task, &[])?;
            register_game_task(&record)?;
            rollback.game_task = Some(game_task.clone());
        }
        // task ACL (strict: SY/BA + run-only ACEs for the allowed users)
        let (sids, bad) = allowed_user_sids(&record);
        if !bad.is_empty() {
            return Err(format!("无法解析账户 SID: {}", bad.join(", ")));
        }
        apply_game_task_acl(&record, &sids, &[])?;
        Ok(())
    })();
    if let Err(e) = finish {
        rollback.run();
        return Err(e);
    }

    store.records.push(record.clone());
    store.save()?;
    Ok(record)
}

pub struct UpdateSettings {
    pub name: String,
    pub allowed_users: Vec<String>,
    pub deny_interactive: bool,
    pub deny_network: bool,
    pub deny_remote_interactive: bool,
    pub deny_service: bool,
    pub hide_from_logon: bool,
}

pub fn update_record(store: &mut Store, idx: usize, new: UpdateSettings) -> Result<Vec<String>, String> {
    let old = store.records.get(idx).cloned().ok_or_else(|| "记录不存在".to_string())?;
    let name = new.name.trim().to_string();
    if name.is_empty() {
        return Err("记录名称不能为空".to_string());
    }
    let mut msgs = Vec::new();
    let interactive = old.interactive();

    if interactive {
        // Interactive records: allowed users are fixed to the admin account itself, and the
        // account's logon settings are never modified. Only the display name can change.
        let mut rec = old.clone();
        rec.name = name.clone();
        rec.allowed_users = vec![old.admin_account.clone()];
        if old.name != name {
            msgs.push(format!("记录名称: '{}' -> '{}'", old.name, name));
        }
        store.records[idx] = rec;
        store.save()?;
        let dir = store.records[idx].record_dir();
        let ini = dir.join(session_launcher::record::RECORD_FILE);
        std::fs::write(&ini, store.records[idx].config().to_ini())
            .map_err(|e| format!("write '{}': {}", ini.display(), e))?;
        return Ok(msgs);
    }

    // validate new users
    let new_users: Vec<String> = new.allowed_users.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    for u in &new_users {
        let (exists, _, _) = accounts::query(u)?;
        if !exists {
            return Err(format!("可提权用户 '{}' 不存在", u));
        }
    }
    // ACL: rebuild from the full new list
    let mut add_sids = Vec::new();
    for u in &new_users {
        if let Ok(sid) = accounts::account_sid(u) {
            add_sids.push(sid);
        }
    }
    let mut remove_sids = Vec::new();
    for u in &old.allowed_users {
        if !new_users.iter().any(|n| n.eq_ignore_ascii_case(u)) {
            if let Ok(sid) = accounts::account_sid(u) {
                remove_sids.push(sid);
            }
        }
    }
    if add_sids != Vec::<String>::new() || !remove_sids.is_empty() {
        apply_game_task_acl(&old, &add_sids, &remove_sids)?;
        msgs.push(format!("已更新任务运行授权（{} 个用户）", add_sids.len()));
    }

    // deny rights
    let old_rights = DenyRights {
        interactive: old.deny_interactive,
        network: old.deny_network,
        remote_interactive: old.deny_remote_interactive,
        service: old.deny_service,
    };
    let new_rights = DenyRights {
        interactive: new.deny_interactive,
        network: new.deny_network,
        remote_interactive: new.deny_remote_interactive,
        service: new.deny_service,
    };
    let rights_changed = old_rights.interactive != new_rights.interactive
        || old_rights.network != new_rights.network
        || old_rights.remote_interactive != new_rights.remote_interactive
        || old_rights.service != new_rights.service;
    if rights_changed {
        accounts::apply_deny_rights(&old.admin_account, &new_rights)?;
        msgs.push("已更新账户拒绝登录权限".to_string());
    }
    if old.hide_from_logon != new.hide_from_logon {
        accounts::set_hidden_from_logon(&old.admin_account, new.hide_from_logon)?;
        msgs.push(if new.hide_from_logon { "已从登录界面隐藏" } else { "已取消登录界面隐藏" }.to_string());
    }

    if old.name != name {
        msgs.push(format!("记录名称: '{}' -> '{}'", old.name, name));
    }
    let mut rec = old.clone();
    rec.name = name;
    rec.allowed_users = new_users;
    rec.deny_interactive = new.deny_interactive;
    rec.deny_network = new.deny_network;
    rec.deny_remote_interactive = new.deny_remote_interactive;
    rec.deny_service = new.deny_service;
    rec.hide_from_logon = new.hide_from_logon;
    store.records[idx] = rec;
    store.save()?;
    let dir = store.records[idx].record_dir();
    let ini = dir.join(session_launcher::record::RECORD_FILE);
    std::fs::write(&ini, store.records[idx].config().to_ini())
        .map_err(|e| format!("write '{}': {}", ini.display(), e))?;
    Ok(msgs)
}

/// Re-apply everything for a record: regenerate admin password + re-register task A, re-register
/// task B, reapply ACLs/rights, refresh runtime files. Used by the GUI's "修复 / 重新应用" button.
pub fn repair_record(store: &mut Store, idx: usize) -> Result<Vec<String>, String> {
    ensure_layout()?;
    check_runtime_payload()?;
    let rec = store.records.get(idx).cloned().ok_or_else(|| "记录不存在".to_string())?;
    let mut msgs = Vec::new();
    let (exists, enabled, is_admin) = accounts::query(&rec.admin_account)?;
    if !exists {
        return Err(format!("管理员账户 '{}' 不存在", rec.admin_account));
    }
    if !enabled {
        return Err(format!("管理员账户 '{}' 已禁用", rec.admin_account));
    }
    if !is_admin {
        return Err(format!("管理员账户 '{}' 不在 Administrators 组", rec.admin_account));
    }
    let interactive = rec.interactive();
    if !interactive && accounts::is_microsoft_account(&rec.admin_account)? {
        return Err(format!(
            "管理员账户 '{}' 是 Microsoft 账户，不能用于存储密码模式/重置其密码；请删除该记录并改用“免打扰白名单”模式或“新建专用本地管理员”。",
            rec.admin_account
        ));
    }
    // runtime files
    deploy_record_files(&rec)?;
    msgs.push("已刷新记录目录文件与 record.ini".to_string());

    let (sids, bad) = allowed_user_sids(&rec);
    if !bad.is_empty() {
        return Err(format!("无法解析账户 SID: {}", bad.join(", ")));
    }

    if interactive {
        // Single interactive task; never reset the user's password or touch logon rights.
        register_interactive_task(&rec)?;
        msgs.push(format!("已重注册免打扰任务 ({})", rec.game_task));
        apply_game_task_acl(&rec, &sids, &[])?;
        msgs.push(format!("已收紧任务 ACL 并应用运行授权 ({} 个用户)", sids.len()));
    } else {
        // task A: new random password, reset account password, re-register
        let pw = accounts::gen_password();
        accounts::set_password(&rec.admin_account, &pw)?;
        register_helper_task(&rec, &pw)?;
        lock_task_acl(&rec.helper_task, &[])?;
        msgs.push(format!("已重新生成随机密码并重注册任务 A ({})", rec.helper_task));
        drop(pw);

        // rights + hide
        let rights = DenyRights {
            interactive: rec.deny_interactive,
            network: rec.deny_network,
            remote_interactive: rec.deny_remote_interactive,
            service: rec.deny_service,
        };
        if rights.interactive || rights.network || rights.remote_interactive || rights.service {
            accounts::apply_deny_rights(&rec.admin_account, &rights)?;
        }
        accounts::set_hidden_from_logon(&rec.admin_account, rec.hide_from_logon)?;

        // task B + ACL
        register_game_task(&rec)?;
        msgs.push(format!("已重注册任务 B ({})", rec.game_task));
        apply_game_task_acl(&rec, &sids, &[])?;
        msgs.push(format!("已重新应用运行授权 ({} 个用户)", sids.len()));
    }

    store.save()?;
    Ok(msgs)
}

pub fn delete_record(store: &mut Store, idx: usize, delete_profile: bool) -> Result<Vec<String>, String> {
    let rec = store.records.get(idx).cloned().ok_or_else(|| "记录不存在".to_string())?;
    let mut msgs = Vec::new();

    // 1. tasks
    let mut task_names: Vec<&str> = Vec::new();
    if rec.interactive() {
        task_names.push(&rec.game_task);
    } else {
        task_names.push(&rec.helper_task);
        task_names.push(&rec.game_task);
    }
    let mut deleted_any = false;
    for t in &task_names {
        if t.is_empty() || !tscom::task_exists(t) {
            continue;
        }
        match tscom::delete_task(t) {
            Ok(()) => deleted_any = true,
            Err(e) => msgs.push(format!("删除任务 '{}' 失败/忽略: {}", t, e)),
        }
    }
    if deleted_any {
        msgs.push(if rec.interactive() {
            "已删除免打扰任务".to_string()
        } else {
            "已删除两个计划任务".to_string()
        });
    }

    // 2. desktop DACL (password mode only: interactive mode never touched the desktop DACL)
    let refs = store.ref_count_admin_except(&rec.admin_account, &rec.id);
    let sid = accounts::account_sid(&rec.admin_account).unwrap_or_default();
    if !rec.interactive() && !sid.is_empty() {
        if refs == 0 {
            match desktop_remove_sid_ace(&sid) {
                Ok(m) => msgs.push(m),
                Err(e) => msgs.push(format!("清理桌面 DACL 失败: {}", e)),
            }
        } else {
            msgs.push(format!("管理员账户仍被其它 {} 条记录引用，保留桌面 DACL ACE", refs));
        }
    }

    // 3. record directory
    if rec.record_dir().exists() {
        accounts::remove_dir_tree_no_follow(&rec.record_dir())?;
        msgs.push(format!("已删除记录目录 '{}'", rec.record_dir().display()));
    }

    // 4. admin account
    if refs > 0 {
        msgs.push(format!(
            "管理员账户 '{}' 仍被其它 {} 条记录使用，保留该账户",
            rec.admin_account, refs
        ));
    } else if !rec.admin_created_by_tool {
        msgs.push(format!("管理员账户 '{}' 为已有账户，保留不删除", rec.admin_account));
    } else {
        match accounts::delete(&rec.admin_account) {
            Ok(()) => {
                msgs.push(format!("已删除专用管理员账户 '{}'", rec.admin_account));
                if delete_profile {
                    match accounts::delete_profile(&sid) {
                        Ok(Some(p)) => msgs.push(format!("已删除资料目录 '{}'", p)),
                        Ok(None) => msgs.push("资料目录不存在".to_string()),
                        Err(e) => msgs.push(format!("删除资料目录失败: {}", e)),
                    }
                } else {
                    msgs.push("资料目录已保留".to_string());
                }
            }
            Err(e) => msgs.push(format!("删除管理员账户失败: {}", e)),
        }
    }

    store.records.remove(idx);
    store.save()?;
    Ok(msgs)
}

// ---------------------------------------------------------------------------
// targets
// ---------------------------------------------------------------------------

fn walk_targets(base: &Path, dir: &Path, depth: usize, out: &mut Vec<String>) {
    if depth > 3 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() {
            walk_targets(base, &p, depth + 1, out);
        } else if ft.is_file() {
            let ext = p.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
            if ext == "exe" || ext == "lnk" {
                if let Ok(rel) = p.strip_prefix(base) {
                    out.push(rel.to_string_lossy().into_owned());
                }
            }
        }
    }
}

pub fn scan_targets(record: &Record) -> Vec<String> {
    let base = record.target_dir();
    let mut out = Vec::new();
    walk_targets(&base, &base, 0, &mut out);
    out.sort();
    out
}

pub fn target_abs(record: &Record, rel: &str) -> Result<PathBuf, String> {
    let rel = util::check_rel_lexical(rel)?;
    let tdir = record.target_dir();
    let base = std::fs::canonicalize(&tdir).map_err(|e| format!("cannot access '{}': {}", tdir.display(), e))?;
    let canon = std::fs::canonicalize(base.join(rel)).map_err(|e| format!("'{}' not found: {}", rel, e))?;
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
    let ext = p.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
    if ext != "exe" && ext != "lnk" {
        return Err(format!("'{}' 不是 .exe/.lnk", rel));
    }
    util::verify_admin_only_file(&p).map_err(|e| format!("{}", e))?;
    // deep check (resolve .lnk, check target exe + working dir ACLs)
    util::prepare_launch(&p).map(|_| ())
}

/// Open the record's `启动目标\` folder in Explorer (creates + tightens it if missing).
pub fn open_target_dir(record: &Record) -> Result<String, String> {
    let tdir = record.target_dir();
    if !tdir.is_dir() {
        std::fs::create_dir_all(&tdir)
            .map_err(|e| format!("mkdir '{}': {}", tdir.display(), e))?;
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
    let sid = accounts::account_sid(user)?;
    let profile = accounts::profile_path(&sid)
        .ok_or_else(|| format!("账户 '{}' 没有资料目录（尚未登录过，或资料目录未创建）", user))?;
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
        return Err(format!("快捷方式 '{}' 没有文件系统目标，无法取其图标", lnk_s));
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
    let user = user.trim();
    if !record
        .allowed_users
        .iter()
        .any(|u| u.trim().eq_ignore_ascii_case(user))
    {
        return Err(format!("'{}' 不是该记录的可提权用户", user));
    }
    let rel_clean = util::check_rel_lexical(rel)?.to_string();
    let target = target_abs(record, &rel_clean)?;
    let (icon_path, icon_index) = target_icon_info(&target)?;
    let trigger = record.record_dir().join(TRIGGER_EXE);
    if !trigger.is_file() {
        return Err(format!("触发器不存在: {}", trigger.display()));
    }
    let desktop = desktop_dir_for_user(user)?;
    let lnk_path = desktop.join(desktop_shortcut_name(&rel_clean));
    let lnk_s = util::display_path(&lnk_path);
    let trigger_s = util::display_path(&trigger);
    let workdir = util::display_path(&record.record_dir());
    // SessionTrigger takes exactly one argument; quote it so paths with spaces survive.
    let args = format!("\"{}\"", rel_clean);
    com::create_shortcut(&com::ShortcutSpec {
        lnk_path: &lnk_s,
        target: &trigger_s,
        args: &args,
        workdir: Some(&workdir),
        icon_path: Some(&icon_path),
        icon_index,
        description: Some(&format!("启动 {}", rel_clean)),
    })?;
    Ok(lnk_path)
}

/// One-click tighten of the ACL for whatever directory the target (or its shortcut target)
/// lives in. Returns a human readable summary.
pub fn tighten_target_acl(record: &Record, rel: &str) -> Result<String, String> {
    let p = target_abs(record, rel)?;
    let ext = p.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
    let mut dirs: Vec<PathBuf> = Vec::new();
    // A file copied into 启动目标 (Explorer / elevated shell / another admin tool…) keeps the
    // *copying user* as its owner. The owner implicitly holds WRITE_DAC, so the runtime's
    // trust check rejects it even though its DACL is admin-only. Always include this record's
    // own 启动目标 directory and re-own the whole subtree (icacls /setowner /T) so top-level
    // .lnk / .exe files and files in subfolders end up owned by Administrators.
    let own_tdir = record.target_dir();
    if own_tdir.is_dir() {
        dirs.push(own_tdir);
    }
    if ext == "exe" {
        if let Some(d) = p.parent() {
            dirs.push(d.to_path_buf());
        }
    } else {
        let lnk_s = util::display_path(&p);
        let sc = com::resolve_shortcut(&lnk_s).map_err(|e| format!("解析快捷方式失败: {}", e))?;
        let raw = sc.target.trim();
        if raw.is_empty() {
            return Err("快捷方式没有文件系统目标".to_string());
        }
        let expanded = util::expand_env_current(raw)?;
        let exe = std::fs::canonicalize(&expanded).map_err(|e| format!("目标 exe 不可访问 '{}': {}", expanded, e))?;
        if let Some(d) = exe.parent() {
            dirs.push(d.to_path_buf());
        }
        let wd = sc.workdir.trim();
        if !wd.is_empty() {
            let w = util::expand_env_current(wd)?;
            if let Ok(wc) = std::fs::canonicalize(&w) {
                if wc.is_dir() {
                    dirs.push(wc);
                }
            }
        }
    }
    if dirs.is_empty() {
        return Err("找不到需要收紧的目录".to_string());
    }
    dirs.sort();
    dirs.dedup();
    let mut msgs = Vec::new();
    for d in &dirs {
        tighten_target_dir(d)?;
        msgs.push(format!("已收紧 '{}'（所有者 Administrators，SYSTEM/Administrators 完全控制，Users 只读执行）", d.display()));
    }
    // Belt and braces for the target file itself (e.g. a nested shortcut whose parent was
    // not covered above).
    let target_s = util::display_path(&p);
    let _ = run_icacls(&[target_s.as_str(), "/setowner", "*S-1-5-32-544"]);
    util::verify_admin_only_file(&p)
        .map_err(|e| format!("收紧完成但目标仍不可信: {}", e))?;
    msgs.push(format!("目标 '{}' 已通过管理员独占校验", rel));
    msgs.push("提醒：其上级目录若仍可被普通用户写，请确保启动前复检（程序已内置启动前复检）".to_string());
    Ok(msgs.join("\n"))
}

// ---------------------------------------------------------------------------
// health check
// ---------------------------------------------------------------------------

pub fn verify_record(record: &Record) -> Vec<CheckLine> {
    let mut out = Vec::new();
    let mut push = |ok: bool, text: String| out.push(CheckLine { ok, text });

    // program directory (manager + runtime exes)
    let root = store::root();
    match util::verify_admin_only_dir(&root) {
        Ok(()) => push(true, format!("程序目录 '{}' 仅管理员可写", root.display())),
        Err(e) => push(false, format!("程序目录 ACL 异常: {}", e)),
    }

    // dir + ini + exes
    let dir = record.record_dir();
    if dir.is_dir() {
        push(true, format!("记录目录存在: {}", dir.display()));
        match util::verify_admin_only_dir(&dir) {
            Ok(()) => push(true, "记录目录仅管理员可写".to_string()),
            Err(e) => push(false, format!("记录目录 ACL 异常: {}", e)),
        }
    } else {
        push(false, format!("记录目录缺失: {}", dir.display()));
    }
    let ini = dir.join(session_launcher::record::RECORD_FILE);
    if ini.is_file() {
        match session_launcher::record::RecordConfig::load(&ini) {
            Ok(c) => {
                let same = c.admin_account.eq_ignore_ascii_case(&record.admin_account)
                    && c.helper_task == record.helper_task
                    && c.game_task == record.game_task
                    && c.mode.eq_ignore_ascii_case(&record.mode);
                push(same, if same { "record.ini 与记录一致".to_string() } else { "record.ini 内容与记录不一致（点“修复/重新应用”重写）".to_string() });
            }
            Err(e) => push(false, format!("record.ini 读取失败: {}", e)),
        }
    } else {
        push(false, "record.ini 缺失".to_string());
    }
    for (exe, bytes) in runtime_payload() {
        let p = dir.join(exe);
        match std::fs::read(&p) {
            Ok(b) if b == bytes => push(true, format!("{} 与内置版本一致", exe)),
            Ok(_) => push(false, format!("{} 与内置版本不一致（点“重新应用 / 修复”更新）", exe)),
            Err(_) => push(false, format!("{} 缺失", exe)),
        }
    }
    let tdir = record.target_dir();
    if tdir.is_dir() {
        match util::verify_admin_only_dir(&tdir) {
            Ok(()) => push(true, "启动目标目录仅管理员可写".to_string()),
            Err(e) => push(false, format!("启动目标 ACL 异常: {}", e)),
        }
        let targets = scan_targets(record);
        if targets.is_empty() {
            push(false, "启动目标中没有任何 .exe/.lnk".to_string());
        }
        for t in targets {
            match verify_target(record, &t) {
                Ok(()) => push(true, format!("目标 '{}' 校验通过", t)),
                Err(e) => push(false, format!("目标 '{}' 校验失败: {}", t, e)),
            }
        }
    } else {
        push(false, "启动目标目录缺失".to_string());
    }

    // account
    match accounts::query(&record.admin_account) {
        Ok((exists, enabled, is_admin)) => {
            push(exists, format!("管理员账户 '{}' {}", record.admin_account, if exists { "存在" } else { "不存在" }));
            if exists {
                push(enabled, if enabled { "账户已启用".to_string() } else { "账户被禁用".to_string() });
                push(is_admin, if is_admin { "账户在 Administrators 组".to_string() } else { "账户不在 Administrators 组".to_string() });
                if record.interactive() {
                    push(true, format!(
                        "免打扰白名单模式：可提权用户固定为管理员账户本身（{}）",
                        record.admin_account
                    ));
                } else {
                    match accounts::is_microsoft_account(&record.admin_account) {
                        Ok(true) => push(false, "管理员账户是 Microsoft 账户：存储密码模式不应保存微软账户密码（S4U 下 DPAPI 也不可用），请改用“新建专用本地管理员”或“免打扰白名单”模式".to_string()),
                        Ok(false) => push(true, "管理员账户为本地账户（可使用存储密码模式）".to_string()),
                        Err(e) => push(false, format!("无法判断管理员账户是否为 Microsoft 账户: {}", e)),
                    }
                    match accounts::read_deny_rights(&record.admin_account) {
                        Ok(r) => {
                            let ok = r.interactive == record.deny_interactive
                                && r.network == record.deny_network
                                && r.remote_interactive == record.deny_remote_interactive
                                && r.service == record.deny_service;
                            push(ok, format!("拒绝登录权限{}（当前: 本地{} 网络{} 远程{} 服务{}）",
                                if ok { "与记录一致" } else { "与记录不一致" },
                                yn(r.interactive), yn(r.network), yn(r.remote_interactive), yn(r.service)));
                        }
                        Err(e) => push(false, format!("读取账户权限失败: {}", e)),
                    }
                }
            }
        }
        Err(e) => push(false, format!("查询管理员账户失败: {}", e)),
    }

    // tasks
    let (sids, _) = allowed_user_sids(record);
    if record.interactive() {
        let has = tscom::task_exists(&record.game_task);
        push(has, format!("免打扰任务 '{}' {}", record.game_task, if has { "存在" } else { "缺失" }));
        if has {
            match tscom::get_task_principal(&record.game_task) {
                Ok((logon, user)) => {
                    let ok = logon == tscom::TASK_LOGON_INTERACTIVE_TOKEN;
                    push(ok, format!(
                        "任务运行方式{}（LogonType={}，用户 {}；要求 3=仅在用户登录时运行）",
                        if ok { "正确" } else { "不正确" },
                        logon,
                        user
                    ));
                }
                Err(e) => push(false, format!("读取任务 Principal 失败: {}", e)),
            }
            match tscom::get_task_sd_full(&record.game_task) {
                Ok(sd) => {
                    let issues = sddl::check_task_locked(&sd, &sids);
                    if issues.is_empty() {
                        push(true, format!("任务 ACL 已锁定（仅 SYSTEM/Administrators 可写；{} 个用户只读执行）", sids.len()));
                    } else {
                        push(false, format!("任务 ACL 问题: {}", issues.join("；")));
                    }
                    match sddl::task_owner_issue(&sd) {
                        Some(w) => push(false, w),
                        None => push(true, "任务所有者为 Administrators/SYSTEM".to_string()),
                    }
                }
                Err(e) => push(false, format!("读取任务安全描述符失败: {}", e)),
            }
        }
    } else {
        let has_a = tscom::task_exists(&record.helper_task);
        push(has_a, format!("任务 A '{}' {}", record.helper_task, if has_a { "存在" } else { "缺失" }));
        if has_a {
            match tscom::get_task_sd_full(&record.helper_task) {
                Ok(sd) => {
                    let issues = sddl::check_task_locked(&sd, &[]);
                    if issues.is_empty() {
                        push(true, "任务 A ACL 已锁定（仅 SYSTEM/Administrators 可写）".to_string());
                    } else {
                        push(false, format!("任务 A ACL 问题: {}", issues.join("；")));
                    }
                    match sddl::task_owner_issue(&sd) {
                        Some(w) => push(false, w),
                        None => push(true, "任务 A 所有者为 Administrators/SYSTEM".to_string()),
                    }
                }
                Err(e) => push(false, format!("读取任务 A 安全描述符失败: {}", e)),
            }
        }
        let has_b = tscom::task_exists(&record.game_task);
        push(has_b, format!("任务 B '{}' {}", record.game_task, if has_b { "存在" } else { "缺失" }));
        if has_b {
            match tscom::get_task_sd_full(&record.game_task) {
                Ok(sd) => {
                    let issues = sddl::check_task_locked(&sd, &sids);
                    if issues.is_empty() {
                        push(true, format!("任务 B ACL 已锁定（仅 SYSTEM/Administrators 可写；{} 个用户只读执行）", sids.len()));
                    } else {
                        push(false, format!("任务 B ACL 问题: {}", issues.join("；")));
                    }
                    match sddl::task_owner_issue(&sd) {
                        Some(w) => push(false, w),
                        None => push(true, "任务 B 所有者为 Administrators/SYSTEM".to_string()),
                    }
                }
                Err(e) => push(false, format!("读取任务 B 安全描述符失败: {}", e)),
            }
        }
    }
    out
}

fn yn(b: bool) -> &'static str {
    if b { "是" } else { "否" }
}

/// Also used by the GUI to enumerate local accounts for pickers (name list).
pub fn list_local_users() -> Vec<String> {
    let mut out = Vec::new();
    // list via net.exe (simple, reliable) — output format is locale dependent, so instead
    // probe profile dirs + common names is unreliable; use WMI-free approach:
    // use NetUserEnum through netapi32.
    #[link(name = "netapi32")]
    extern "system" {
        fn NetUserEnum(
            servername: *const u16,
            level: u32,
            filter: u32,
            bufptr: *mut *mut u8,
            prefmaxlen: u32,
            entriesread: *mut u32,
            totalentries: *mut u32,
            resume_handle: *mut u32,
        ) -> u32;
    }
    #[repr(C)]
    struct UserInfo0 {
        name: *const u16,
    }
    unsafe {
        let mut buf: *mut u8 = std::ptr::null_mut();
        let mut read: u32 = 0;
        let mut total: u32 = 0;
        let mut resume: u32 = 0;
        loop {
            let rc = NetUserEnum(
                std::ptr::null(),
                0,
                1, // FILTER_NORMAL_ACCOUNT
                &mut buf,
                0xFFFF_FFFF,
                &mut read,
                &mut total,
                &mut resume,
            );
            if rc == 0 || rc == 234 {
                if !buf.is_null() {
                    for i in 0..read as usize {
                        let item = &*(buf as *const UserInfo0).add(i);
                        if !item.name.is_null() {
                            out.push(util::from_wide_ptr(item.name));
                        }
                    }
                    ffi::NetApiBufferFree(buf as *mut c_void);
                }
                if rc == 0 {
                    break;
                }
            } else {
                break;
            }
        }
    }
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
        // exe target -> its own icon
        let (p, i) = target_icon_info(Path::new(r"C:\Windows\System32\notepad.exe")).unwrap();
        assert!(p.to_lowercase().ends_with("notepad.exe"));
        assert_eq!(i, 0);
        // .lnk with an explicit icon -> that icon; without -> icon of the exe it points at
        let dir = std::env::temp_dir().join(format!("el_icon_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let lnk = dir.join("a.lnk");
        let lnk_s = util::display_path(&lnk);
        com::create_shortcut(&com::ShortcutSpec {
            lnk_path: &lnk_s,
            target: r"C:\Windows\System32\notepad.exe",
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
            target: r"C:\Windows\System32\notepad.exe",
            args: "",
            workdir: None,
            icon_path: None,
            icon_index: 0,
            description: None,
        })
        .unwrap();
        let (p, i) = target_icon_info(&lnk).unwrap();
        assert!(p.to_lowercase().ends_with("notepad.exe"));
        assert_eq!(i, 0);
        let _ = std::fs::remove_file(&lnk);
        let _ = std::fs::remove_dir(&dir);
    }
}

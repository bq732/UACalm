//! Journal managed operations before any external change.
use super::*;
#[path = "login_policy.rs"]
mod login_policy;
pub use login_policy::{read_policy, LoginPolicy, PolicyEdit};
pub struct CreateRequest {
    pub name: String,
    /// true = create a new dedicated local admin account (password mode only)
    pub create_new_admin: bool,
    /// true = 免打扰白名单 (interactive self-elevation, single task, no new account)
    pub interactive: bool,
    /// true = 标准用户提权模式 (SYSTEM task + one-off S4U admin token for the allowed user)
    pub standard: bool,
    pub admin_account: String,
    /// Required for an existing account in password mode. Never reset it.
    pub existing_password: Option<zeroize::Zeroizing<String>>,
    pub allowed_users: Vec<String>,
    pub initial: LoginPolicy,
    pub policy: Option<PolicyEdit>,
}

fn require_password(p: Option<&str>) -> Result<&str, String> {
    p.filter(|s| !s.is_empty() && !s.contains('\0'))
        .ok_or_else(|| "已有账户必须输入当前密码，不会重置密码".into())
}
#[test]
fn empty_password_rejected() {
    assert!(require_password(None).is_err());
    assert!(require_password(Some("")).is_err());
    assert_eq!(require_password(Some(" ok ")).unwrap(), " ok ");
}
fn complete(store: &mut Store, mut rec: Record) -> Result<Record, String> {
    rec.pending.clear();
    rec.rename_to.clear();
    store.put(rec.clone())?;
    Ok(rec)
}
fn check_policy_target(rec: &Record) -> Result<(), String> {
    identity::admin(rec)?;
    if util::current_account_name()
        .and_then(|n| accounts::account_sid(&n).ok())
        .is_none_or(|s| s == rec.admin_sid)
    {
        return Err("无法确认账户身份或正在修改当前管理员的登录策略，已停止".into());
    }
    Ok(())
}

fn set_new_account_policy(rec: &Record, initial: LoginPolicy) -> Result<(), String> {
    check_policy_target(rec)?;
    // "拒绝本地登录" and "从登录界面隐藏" are one combined option: the hide flag follows
    // the deny-local-logon right.
    let initial = initial.synced();
    let current = login_policy::inspect(rec)?;
    if initial.rights != current.rights {
        accounts::apply_deny_rights(
            &rec.admin_sid,
            &current.rights,
            &initial.rights,
            &mut Vec::new(),
        )?;
    }
    if current.hidden != initial.hidden {
        accounts::set_hidden_from_logon(&rec.admin_account, initial.hidden)?;
    }
    if login_policy::inspect(rec)? != initial {
        return Err("新账户登录策略写入后复核失败。".into());
    }
    Ok(())
}

/// Tasks that belong exclusively to this record (the global SYSTEM task and its ACL are
/// managed separately).
fn record_owned_tasks(rec: &Record) -> Vec<&str> {
    if rec.interactive() {
        vec![rec.game_task.as_str()]
    } else if rec.standard() {
        Vec::new()
    } else {
        vec![rec.helper_task.as_str()]
    }
}

fn key_path_for_name(name: &str) -> PathBuf {
    store::key_path(name)
}

fn move_key_file(from_name: &str, to_name: &str) -> Result<(), String> {
    let src = key_path_for_name(from_name);
    let dst = key_path_for_name(to_name);
    store::guard_path(&src)?;
    store::guard_path(&dst)?;
    if src.try_exists().map_err(|e| e.to_string())? {
        std::fs::rename(&src, &dst).map_err(|e| {
            format!(
                "无法重命名启动凭证「{}」→「{}」：{}",
                src.display(),
                dst.display(),
                e
            )
        })?;
    }
    Ok(())
}

fn global_task_used_except(store: &Store, except_id: &str) -> bool {
    store
        .records
        .iter()
        .any(|r| r.id != except_id && !r.interactive())
}
fn remove_tasks(
    names: &[&str],
    exists: impl Fn(&str) -> Result<bool, String>,
    delete: impl Fn(&str) -> Result<(), String>,
) -> Result<(), String> {
    for name in names {
        if exists(name)? {
            delete(name)?;
            if exists(name)? {
                return Err(format!("任务 {} 仍然存在", name));
            }
        }
    }
    Ok(())
}
#[test]
fn failed_task_cleanup_stops() {
    assert!(remove_tasks(&["a", "b"], |_| Err("offline".into()), |_| panic!()).is_err());
    assert!(remove_tasks(&["a", "b"], |_| Ok(true), |_| Err("denied".into())).is_err());
    assert!(remove_tasks(&["a"], |_| Ok(true), |_| Ok(())).is_err());
    assert!(remove_tasks(&["a"], |_| Ok(false), |_| panic!()).is_ok());
}
pub const ACCOUNT_LIMIT: usize = 20;
pub fn new_account_error(name: &str) -> Option<&'static str> {
    if name.trim().is_empty() {
        Some("请填写管理员账户名")
    } else if name.encode_utf16().count() > ACCOUNT_LIMIT {
        Some("新建本地账户名不能超过 20 个字符，请缩短账户名。")
    } else if name.trim() != name || name.ends_with('.') {
        Some("账户名不能以句点结尾，首尾不能有空格。")
    } else if name
        .chars()
        .any(|c| c.is_control() || r#"\/"[]:|<>+=;,?*"#.contains(c))
    {
        Some("账户名含 Windows 不允许的字符，请使用汉字、字母、数字或短横线。")
    } else {
        None
    }
}
pub fn create_record(store: &mut Store, req: CreateRequest) -> Result<Record, String> {
    if req.interactive && req.standard {
        return Err("模式选项冲突".into());
    }
    if req.create_new_admin && !req.interactive && !req.standard {
        if let Some(message) = new_account_error(&req.admin_account) {
            return Err(message.into());
        }
    }
    if let Some(reason) = store.name_problem(&req.name, None) {
        return Err(reason.into());
    }
    let name = req.name;
    let standard = req.standard;
    let admin = if standard {
        String::new()
    } else {
        req.admin_account.trim().to_string()
    };
    if !standard && (admin.is_empty() || admin.contains(['\\', '/', '"'])) {
        return Err("管理员账户名不合法".to_string());
    }
    ensure_layout()?;
    check_runtime_payload()?;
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
    if standard && allowed_users.is_empty() {
        return Err("请填写可提权用户（使用本记录的标准用户账户）".into());
    }
    let id = store::new_record_id(store);
    let (helper_task_name, local_game_task) = store::task_names(&id);
    let game_task = if interactive {
        local_game_task
    } else {
        session_launcher::record::GLOBAL_GAME_TASK.to_string()
    };
    let helper_task = if interactive || standard {
        String::new()
    } else {
        helper_task_name.clone()
    };
    let launch_key = new_launch_key();
    let mut record = Record {
        admin_sid: String::new(),
        allowed_sids: Vec::new(),
        pending: "创建".into(),
        remove_profile: false,
        id: id.clone(),
        name: name.clone(),
        rename_to: String::new(),
        admin_account: admin.clone(),
        admin_created_by_tool: if interactive || standard {
            false
        } else {
            req.create_new_admin
        },
        allowed_users: allowed_users.clone(),
        helper_task: helper_task.clone(),
        game_task: game_task.clone(),
        mode: if interactive {
            "interactive".to_string()
        } else if standard {
            "standard".to_string()
        } else {
            "password".to_string()
        },
        created_at: store::now_string(),
        launch_key,
    };

    {
        let path = record.record_dir();
        store::guard_path(&path)?;
        if path.try_exists().map_err(|e| e.to_string())? {
            return Err(format!(
                "目录已存在，请更换记录名称或核对目录：{}",
                path.display()
            ));
        }
    }
    // ---- admin account + password (password mode only) ----
    let is_new = record.admin_created_by_tool;
    if standard {
        // Standard-user elevation: no admin account is created or touched. Every allowed
        // user must be an existing, enabled account (usually a standard user).
        for u in &allowed_users {
            let (ex, en, _is_admin) = accounts::query(u)?;
            if !(ex && en) {
                return Err(format!("可提权用户 {} 不存在或已被禁用", u));
            }
        }
        record.allowed_sids = identity::users(&allowed_users)?;
        if record.allowed_sids.len() != record.allowed_users.len() {
            return Err("可提权用户解析失败".into());
        }
    } else {
    let (exists, enabled, is_admin) = accounts::query(&admin)?;
    if is_new {
        if exists {
            return Err("账户已存在，请换用其他名称".into());
        }
    } else {
        if !(exists && enabled && is_admin) {
            return Err("请使用已启用的本地管理员账户".into());
        }
        if !interactive {
            if accounts::is_microsoft_account(&admin)? {
                return Err("存储密码模式不支持微软账户".into());
            }
            require_password(req.existing_password.as_ref().map(|p| p.as_str()))?;
        }
        record = identity::proposed(&record)?;
        if let Some(edit) = req.policy.as_ref() {
            login_policy::validate(&record, edit)?;
        }
    }
    }
    for task in record_owned_tasks(&record) {
        if tscom::task_exists(task)? {
            return Err(format!("已存在同名任务 {}", task));
        }
    }
    let prepared_sids = if is_new {
        identity::users(&allowed_users)?
    } else {
        Vec::new()
    };
    store.put(record.clone())?;
    let mut registered: Vec<String> = Vec::new();
    let mut created = false;
    let mut deployed = false;
    let mut key_written = false;
    let mut global_touched = false;
    let mut undo = login_policy::Undo::default();
    let result = (|| -> Result<Record, String> {
        let password = if is_new {
            let pw = zeroize::Zeroizing::new(accounts::gen_password());
            accounts::create(&admin, &pw)?;
            created = true;
            record.admin_sid = accounts::local_sid(&admin)?;
            record.allowed_sids = prepared_sids;
            store.put(record.clone())?;
            identity::admin(&record)?;
            accounts::add_to_administrators(&admin, &record.admin_sid)?;
            set_new_account_policy(&record, req.initial)?;
            Some(pw)
        } else {
            req.existing_password
        };
        identity::check(&record)?;
        std::fs::create_dir(record.record_dir()).map_err(|e| e.to_string())?;
        deployed = true;
        tighten_dir(&record.record_dir())?;
        key_written = true;
        deploy_record_files(&record)?;
        if interactive {
            register_interactive_task(&record)?;
            registered.push(record.game_task.clone());
        } else {
            if !standard {
                register_helper_task(
                    &record,
                    require_password(password.as_ref().map(|p| p.as_str()))?,
                )?;
                registered.push(record.helper_task.clone());
                lock_task_acl(&record.helper_task, &[])?;
            }
            global_touched = true;
            register_global_game_task()?;
            lock_global_game_task_acl()?;
        }
        apply_game_task_acl(&record)?;
        if !is_new && !interactive && !standard {
            if let Some(edit) = req.policy.as_ref() {
                undo.apply(&record, edit)?;
            }
        }
        complete(store, record.clone())
    })();
    match result {
        Ok(rec) => Ok(rec),
        Err(e) => {
            let policy_result = undo.rollback(&record);
            let cleanup = (|| -> Result<(), String> {
                let names: Vec<&str> = registered.iter().map(String::as_str).collect();
                remove_tasks(&names, tscom::task_exists, tscom::delete_task)?;
                if global_touched && !global_task_used_except(store, &record.id) {
                    remove_global_game_task_if_unused(store, &record.id)?;
                }
                if deployed {
                    accounts::remove_dir_tree_no_follow(&record.record_dir())?;
                }
                if key_written {
                    remove_key_file(&record)?;
                }
                if created {
                    identity::admin(&record)?;
                    accounts::set_hidden_from_logon(&admin, false)?;
                    accounts::delete(&admin)?;
                }
                policy_result?;
                store.forget(&record.id)
            })();
            Err(match cleanup {
                Ok(()) => format!("{}，已撤销创建", e),
                Err(f) => format!("{}；回滚未完成：{}。已保留待处理记录 {}", e, f, record.id),
            })
        }
    }
}

pub struct UpdateSettings {
    pub name: String,
    pub allowed_users: Vec<String>,
    pub policy: Option<PolicyEdit>,
}

pub fn update_record(
    store: &mut Store,
    idx: usize,
    new: UpdateSettings,
) -> Result<Vec<String>, String> {
    let old = store
        .records
        .get(idx)
        .cloned()
        .ok_or_else(|| "记录不存在".to_string())?;
    if let Some(reason) = store.name_problem(&new.name, Some(&old.id)) {
        return Err(reason.into());
    }
    check_paths(&old)?;
    identity::admin(&old)?;
    if !old.pending.is_empty() && !old.can_revoke_stale() {
        return Err("请先处理未完成的操作".into());
    }
    let mut rec = old.clone();
    rec.name = new.name;
    if rec.name != old.name {
        verify_directory_owner(&old)?;
        check_destination(&old, &rec)?;
    }
    if !rec.interactive() {
        rec.allowed_users = new.allowed_users;
        rec.allowed_sids = identity::users(&rec.allowed_users)?;
        for (name, sid) in old.allowed_users.iter().zip(&old.allowed_sids) {
            if let Some(i) = rec
                .allowed_users
                .iter()
                .position(|u| u.eq_ignore_ascii_case(name))
            {
                if rec.allowed_sids[i] != *sid {
                    return Err(format!("{} 的 SID 已变化，请先撤销旧授权", name));
                }
            }
        }
    }
    identity::check(&rec)?;
    let edit = new.policy.filter(PolicyEdit::dirty);
    let policy = edit.is_some();
    if !old.pending.is_empty() {
        // This narrow recovery path never adds a grant or changes the prior journal.
        if rec.name != old.name || policy || rec.allowed_users.len() >= old.allowed_users.len() {
            return Err(
                "维护未完成，只能移除已不存在或 SID 已变化的授权用户，其他设置请保持不变".into(),
            );
        }
        let mut removed = Vec::new();
        let mut kept = rec.allowed_users.iter().zip(&rec.allowed_sids).peekable();
        for (user, sid) in old.allowed_users.iter().zip(&old.allowed_sids) {
            if kept
                .peek()
                .is_some_and(|(name, id)| *name == user && *id == sid)
            {
                kept.next();
                continue;
            }
            if accounts::query(user)?.0 && accounts::local_sid(user)? == *sid {
                return Err(format!("「{user}」的原授权仍有效。请完成维护后再修改"));
            }
            removed.push(sid.clone());
        }
        if kept.next().is_some() || removed.is_empty() {
            return Err("恢复期间不可新增、替换或重新排序授权用户".into());
        }
        let _ = removed;
        store.check_unchanged()?;
        // Rotate the launch key so revoked users' old keys no longer work; write the key
        // file (with the reduced user ACL) first, then save the record. On a save failure
        // restore the old key file so the record stays consistent.
        let mut next = rec;
        next.launch_key = new_launch_key();
        write_key_file(&next, &next.launch_key, &next.allowed_sids)?;
        if let Err(e) = store.put(next) {
            let _ = write_key_file(&old, &old.launch_key, &old.allowed_sids);
            return Err(format!("撤销后清单保存失败，请核对清单后重试撤销。{e}"));
        }
        return Ok(vec![format!(
            "已撤销 {} 项失效授权，请继续原维护操作",
            removed.len()
        )]);
    }
    let key_rotate = old.allowed_sids != rec.allowed_sids || old.allowed_users != rec.allowed_users;
    if !key_rotate && !policy && rec.name == old.name && rec.allowed_users == old.allowed_users {
        return Ok(vec!["无变化，未写入".into()]);
    }
    if let Some(edit) = &edit {
        login_policy::validate(&rec, edit)?;
    }
    let mut pending = old.clone();
    pending.pending = "更新".into();
    if old.name != rec.name {
        pending.rename_to = rec.name.clone();
    }
    store.put(pending.clone())?;
    // Mark a step immediately before calling it: a failed call can have partial effects.
    // Never compensate for a later step that was not attempted.
    let mut attempted = Attempted::default();
    let changes = (|| -> Result<(), String> {
        if key_rotate {
            // Rotate the launch key and rewrite the key file's ACL for the new user list.
            // The key file is written under the OLD name here; a simultaneous rename moves it.
            rec.launch_key = new_launch_key();
            let mut at_old_name = old.clone();
            at_old_name.launch_key = rec.launch_key.clone();
            at_old_name.allowed_sids = rec.allowed_sids.clone();
            at_old_name.allowed_users = rec.allowed_users.clone();
            attempted.key = true;
            write_key_file(&at_old_name, &rec.launch_key, &rec.allowed_sids)?;
        }
        if let Some(edit) = &edit {
            let mut checkpoint = pending.clone();
            checkpoint.pending = "策略更新".into();
            store.put(checkpoint)?;
            attempted.policy.apply(&rec, edit)?;
        }
        if rec.name != old.name {
            move_directory(&old, &rec)?;
            attempted.moved = Some(rec.clone());
            move_key_file(&old.name, &rec.name)?;
        }
        store.put(rec.clone())
    })();
    if let Err(e) = changes {
        match restore_update(&old, attempted).and_then(|_| store.put(old)) {
            Ok(()) => return Err(format!("{}，已恢复原设置", e)),
            Err(f) => return Err(format!("{}，恢复未完成：{}。请重试修复", e, f)),
        }
    }
    Ok(vec![if policy {
        "已保存并复核此账户的系统登录策略"
    } else {
        "已保存变更"
    }
    .into()])
}
#[derive(Default)]
struct Attempted {
    key: bool,
    policy: login_policy::Undo,
    moved: Option<Record>,
}
fn restore_update(old: &Record, Attempted { key, policy, moved }: Attempted) -> Result<(), String> {
    let mut errs = vec![];
    if let Some(current) = &moved {
        if let Err(e) = move_directory(current, old) {
            errs.push(e);
        }
        if let Err(e) = move_key_file(&current.name, &old.name) {
            errs.push(e);
        }
    }
    if key {
        if let Err(e) = write_key_file(old, &old.launch_key, &old.allowed_sids) {
            errs.push(e);
        }
    }
    if let Err(e) = policy.rollback(old) {
        errs.push(e);
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join("；"))
    }
}
// Never merge two folders or take ownership of a pre-existing destination.
fn verify_directory_owner(r: &Record) -> Result<(), String> {
    let s = Store::load()?;
    let on_disk = s
        .records
        .iter()
        .find(|x| x.id == r.id)
        .ok_or_else(|| "清单中没有该记录，已停止操作".to_string())?;
    if on_disk.name != r.name && on_disk.name != r.rename_to {
        return Err("目录所属记录不符，已停止操作".into());
    }
    Ok(())
}
fn check_destination(old: &Record, new: &Record) -> Result<(), String> {
    let dir = new.record_dir();
    store::guard_path(&dir)?;
    if dir.try_exists().map_err(|e| e.to_string())? {
        let case_change = old.name.to_uppercase() == new.name.to_uppercase()
            && std::fs::canonicalize(old.record_dir()).map_err(|e| e.to_string())?
                == std::fs::canonicalize(&dir).map_err(|e| e.to_string())?;
        if !case_change {
            return Err(format!("目录已存在，不会覆盖：{}", dir.display()));
        }
    }
    Ok(())
}
fn move_directory(old: &Record, new: &Record) -> Result<(), String> {
    check_paths(old)?;
    check_destination(old, new)?;
    std::fs::rename(old.record_dir(), new.record_dir()).map_err(|e| {
        format!(
            "无法将记录目录「{}」改名为「{}」，请检查文件占用和目录权限。{e}",
            old.name, new.name
        )
    })
}
fn recover_rename(store: &mut Store, r: &mut Record) -> Result<(), String> {
    if r.rename_to.is_empty() {
        return Ok(());
    }
    store.check_unchanged()?;
    let mut dest = r.clone();
    dest.name = r.rename_to.clone();
    check_paths(&dest)?;
    if dest.record_dir().try_exists().map_err(|e| e.to_string())? {
        verify_directory_owner(r)?;
        move_directory(&dest, r)?;
        move_key_file(&dest.name, &r.name)?;
    } else {
        verify_directory_owner(r)?;
        let old_key = key_path_for_name(&r.name);
        let new_key = key_path_for_name(&dest.name);
        if !old_key.exists() && new_key.exists() {
            move_key_file(&dest.name, &r.name)?;
        }
    }
    r.rename_to.clear();
    store.put(r.clone())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Maintenance {
    Repair,
    Rebuild,
    Rotate,
}
pub fn maintain(
    store: &mut Store,
    idx: usize,
    op: Maintenance,
    password: &str,
) -> Result<String, String> {
    use Maintenance::*;
    let mut rec = store.records.get(idx).cloned().ok_or("记录不存在")?;
    if matches!(rec.pending.as_str(), "删除" | "创建") {
        return Err("请先清理未完成的记录".into());
    }
    if rec.rotation_resume().is_some() && op != Rotate {
        return Err("上次轮换未完成，请重新确认轮换".into());
    }
    if rec.pending == "任务重建" && !matches!(op, Rebuild | Rotate) {
        return Err("请重试全面修复".into());
    }
    ensure_layout()?;
    check_paths(&rec)?;
    identity::check(&rec)?;
    if op == Rotate && rec.standard() {
        return Err("标准用户提权模式不保存密码，没有可轮换的凭据".into());
    }
    if !rec.interactive() && !rec.standard() {
        if accounts::query(&rec.admin_account)? != (true, true, true) {
            return Err("需要启用的管理员账户".into());
        }
        if accounts::is_microsoft_account(&rec.admin_account)? {
            return Err("非本地账户，已阻止操作".into());
        }
    }
    if op == Rotate {
        if util::current_account_name()
            .and_then(|n| accounts::account_sid(&n).ok())
            .is_none_or(|s| s == rec.admin_sid)
        {
            return Err("不能轮换当前管理账户的密码，或无法核对当前身份".into());
        }
        identity::allow_rotation(
            rec.admin_created_by_tool,
            rec.interactive(),
            store.ref_count_admin_except(&rec.admin_account, &rec.id),
        )?;
        if rec.pending == "任务重建" && tscom::task_exists(&rec.helper_task)? {
            return Err("凭据任务仍存在，请重试全面修复，无需轮换密码".into());
        }
    }
    if op == Rebuild && !rec.interactive() && !rec.standard() {
        if rec.admin_created_by_tool {
            if !tscom::task_exists(&rec.helper_task)? {
                return Err("凭据任务不存在，请先执行专用账户密码轮换".into());
            }
        } else {
            require_password(Some(password))?;
        }
    }
    if matches!(op, Repair | Rebuild) {
        check_runtime_payload()?;
    }
    if op == Repair {
        for name in record_owned_tasks(&rec) {
            if !tscom::task_exists(name)? {
                if rec.admin_created_by_tool && name == rec.helper_task {
                    return Err("凭据任务不存在，请先核实账户归属并单独确认轮换".into());
                }
                return Err(format!("{} 已不存在，请重新执行全面修复", name));
            }
        }
        if !rec.interactive() && !tscom::task_exists(session_launcher::record::GLOBAL_GAME_TASK)? {
            return Err("全局启动任务已不存在，请重新执行全面修复".into());
        }
    }
    // A repair always observes Windows. Even interrupted older versions
    // cannot replay stale per-record settings over this shared account.
    let interrupted_policy = rec.pending == "策略更新";
    if matches!(op, Repair | Rebuild) && !rec.interactive() && !rec.standard() {
        if (rec.admin_created_by_tool || interrupted_policy)
            && util::current_account_name()
                .and_then(|n| accounts::account_sid(&n).ok())
                .is_none()
        {
            return Err("无法确认当前管理账户身份，已停止维护。".into());
        }
        login_policy::inspect(&rec)?;
    }
    if matches!(op, Repair | Rebuild) {
        recover_rename(store, &mut rec)?;
    }
    let deferred = matches!(rec.pending.as_str(), "更新" | "策略更新" | "修复") && op == Rebuild;
    // The checkpoint must precede any password mutation, even during recovery.
    // Retrying a failed rotation never stacks another checkpoint.
    rec.pending = match op {
        Rotate if rec.rotation_resume().is_some() => rec.pending,
        Rotate if rec.pending.is_empty() => "密码轮换".into(),
        Rotate => format!("密码轮换/{}", rec.pending),
        Rebuild if !deferred => "任务重建".into(),
        _ if rec.pending.is_empty() => "修复".into(),
        _ => rec.pending,
    };
    store.put(rec.clone())?;
    if matches!(op, Repair | Rebuild) {
        deploy_record_files(&rec)?;
    }
    if op == Rotate {
        identity::admin(&rec)?;
        let pw = zeroize::Zeroizing::new(accounts::gen_password());
        accounts::set_password(&rec.admin_account, &pw)?;
        register_helper_task(&rec, &pw)?;
        lock_task_acl(&rec.helper_task, &[])?;
        let resume = rec.rotation_resume().ok_or("轮换恢复标记异常")?.to_owned();
        if !resume.is_empty() {
            rec.pending = resume;
            store.put(rec)?;
            return Ok("凭据已同步，请继续执行「全面修复」完成此前的操作".into());
        }
    }
    if op == Rebuild {
        if rec.interactive() {
            register_interactive_task(&rec)?
        } else if rec.standard() {
            register_global_game_task()?;
            lock_global_game_task_acl()?;
        } else {
            if !rec.admin_created_by_tool {
                register_helper_task(&rec, password)?;
                lock_task_acl(&rec.helper_task, &[])?;
            }
            register_global_game_task()?;
            lock_global_game_task_acl()?;
        }
    }
    if matches!(op, Repair | Rebuild) {
        if !rec.interactive() && !rec.standard() && (op != Rebuild || rec.admin_created_by_tool) {
            lock_task_acl(&rec.helper_task, &[])?;
        }
        apply_game_task_acl(&rec)?;
    }
    complete(store, rec)?;
    if interrupted_policy && matches!(op, Repair | Rebuild) {
        return Ok("修复已完成。上次策略更新中断，已保留系统现值，请在管理员账户下核对。".into());
    }
    Ok(match op {
        Rotate => "已轮换专用账户密码并同步凭据任务",
        Rebuild => "已修复运行时、配置和权限，并重建任务。账户密码未更改。",
        Repair => "已修复运行时、配置和任务权限，未更改密码",
    }
    .into())
}

pub fn delete_record(
    store: &mut Store,
    idx: usize,
    delete_profile: bool,
) -> Result<Vec<String>, String> {
    let mut rec = store.records.get(idx).cloned().ok_or("记录不存在")?;
    check_paths(&rec)?;
    if !rec.rename_to.is_empty() {
        return Err("上次改名中断，请先执行全面修复".into());
    }
    let retry = rec.pending == "删除";
    let creating = rec.pending == "创建";
    if rec.record_dir().try_exists().map_err(|e| e.to_string())? && !creating && !retry {
        verify_directory_owner(&rec)?;
    }
    let standard = rec.standard();
    let refs = if standard {
        0
    } else {
        store.ref_count_admin_except(&rec.admin_account, &rec.id)
    };
    if rec.admin_created_by_tool && refs > 0 {
        return Err(format!(
            "专用账户仍被 {refs} 条记录引用，请先解除引用。已保留归属记录和账户"
        ));
    }
    let present = !standard && accounts::query(&rec.admin_account)?.0;
    if present {
        identity::admin(&rec)?;
    } else if !rec.admin_sid.is_empty() {
        accounts::confirm_local_sid_absent(&rec.admin_sid)?;
    } else if !retry && !creating && !standard {
        return Err("缺少账户 SID，无法核对".into());
    }
    let owned = rec.admin_created_by_tool && refs == 0 && !rec.admin_sid.is_empty();
    if owned
        && present
        && util::current_account_name()
            .and_then(|n| accounts::account_sid(&n).ok())
            .is_none_or(|s| s == rec.admin_sid)
    {
        return Err("当前管理账户不能被删除，或无法核对当前身份".into());
    }
    if !retry {
        rec.remove_profile = delete_profile && owned;
    }
    rec.pending = "删除".into();
    store.put(rec.clone())?;
    remove_tasks(
        &record_owned_tasks(&rec),
        tscom::task_exists,
        tscom::delete_task,
    )?;
    if !rec.interactive() {
        remove_global_game_task_if_unused(store, &rec.id)?;
    }
    if !rec.interactive() && !standard && refs == 0 && !rec.admin_sid.is_empty() {
        desktop_remove_sid_ace(&rec.admin_sid)?;
    }
    accounts::remove_dir_tree_no_follow(&rec.record_dir())?;
    remove_key_file(&rec)?;
    let mut msgs = vec!["已确认任务、记录目录和启动凭证不存在".into()];
    if owned {
        if present {
            identity::admin(&rec)?;
            accounts::set_hidden_from_logon(&rec.admin_account, false)?;
            accounts::delete(&rec.admin_account)?;
        }
        if accounts::query(&rec.admin_account)?.0 {
            return Err("未能确认账户删除".into());
        }
        accounts::confirm_local_sid_absent(&rec.admin_sid)?;
        if rec.remove_profile {
            accounts::delete_profile(&rec.admin_sid)?;
            msgs.push("已确认用户资料清理完成".into());
        }
        msgs.push("已确认专用账户不存在".into())
    } else if standard {
        msgs.push("标准用户提权模式不涉及账户，未改动任何账户".into())
    } else {
        msgs.push("已保留已有账户及其当前登录策略".into())
    }
    store.forget(&rec.id)?;
    Ok(msgs)
}

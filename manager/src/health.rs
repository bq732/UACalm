use super::*;
// A failed query must never be interpreted as a missing or outdated definition.
fn definition_issue(rec: &Record, helper: bool) -> Result<Option<String>, String> {
    let runtime = store::runtime_root();
    let global_task = store::global_game_task();
    let (name, exe, args, logon, expected): (&str, &str, String, i32, &str) = if helper {
        (
            rec.helper_task.as_str(),
            HELPER_EXE,
            helper_task_args(&rec.id),
            tscom::TASK_LOGON_PASSWORD,
            rec.admin_sid.as_str(),
        )
    } else if rec.interactive() {
        (
            rec.game_task.as_str(),
            LAUNCHER_EXE,
            interactive_task_args().to_string(),
            tscom::TASK_LOGON_INTERACTIVE_TOKEN,
            rec.admin_sid.as_str(),
        )
    } else {
        (
            global_task.as_str(),
            LAUNCHER_EXE,
            game_task_args().to_string(),
            tscom::TASK_LOGON_SERVICE_ACCOUNT,
            "S-1-5-18",
        )
    };
    if !tscom::task_exists(name)? {
        return Ok(Some(format!("{name} 不存在")));
    }
    let info = match tscom::inspect(name) {
        Err(e) if e == tscom::INVALID_ACTIONS => return Ok(Some(e)),
        other => other?,
    };
    let sid = if info.user.starts_with("S-1-") {
        info.user.clone()
    } else {
        accounts::account_sid(&info.user)?
    };
    if sid != expected || info.logon != logon || info.level != tscom::TASK_RUNLEVEL_HIGHEST {
        return Ok(Some(format!("{} 的账户、登录类型或权限级别不符", name)));
    }
    if !info
        .path
        .eq_ignore_ascii_case(&util::display_path(&runtime.join(exe)))
        || !info
            .workdir
            .eq_ignore_ascii_case(&util::display_path(&runtime))
        || info.args != args
    {
        return Ok(Some(format!(
            "{} 程序、参数或工作目录不符，需核对任务定义",
            name
        )));
    }
    Ok(None)
}
pub fn repair_plan(rec: &Record) -> Result<Maintenance, String> {
    let mut rebuild = rec.pending == "任务重建";
    if rec.is_password() {
        if let Some(reason) = definition_issue(rec, true)? {
            if rec.admin_created_by_tool {
                return Err(format!(
                    "凭据任务异常。{reason}。请核实账户及任务归属后单独确认轮换专用账户密码。"
                ));
            }
            rebuild = true;
        }
    }
    let issue = definition_issue(rec, false)?;
    Ok(if rebuild || issue.is_some() {
        Maintenance::Rebuild
    } else {
        Maintenance::Repair
    })
}
fn task_checks(rec: &Record, helper: bool) -> Result<(), String> {
    if let Some(e) = definition_issue(rec, helper)? {
        return Err(e);
    }
    let name = if helper {
        &rec.helper_task
    } else {
        &rec.game_task
    };
    let run_sids: Vec<String> = if helper {
        Vec::new()
    } else if rec.interactive() {
        rec.allowed_sids.clone()
    } else {
        vec![session_launcher::record::AUTHENTICATED_USERS_SID.to_string()]
    };
    let sd = tscom::get_task_sd_full(name)?;
    let mut issues = sddl::check_task_locked(&sd, &run_sids);
    issues.extend(sddl::task_owner_issue(&sd));
    if !issues.is_empty() {
        return Err(issues.join("；"));
    }
    Ok(())
}
pub fn verify_record(record: &Record) -> Vec<CheckLine> {
    let mut out = Vec::new();
    let mut push = |ok: bool, text: String| out.push(CheckLine { ok, text });

    // program directory (manager + shared runtime)
    let root = store::root();
    match util::verify_admin_only_dir(&root) {
        Ok(()) => push(true, format!("程序目录 '{}' 仅管理员可写", root.display())),
        Err(e) => push(false, format!("程序目录 ACL 异常: {}", e)),
    }

    // record target directory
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

    // shared runtime directory, keys directory, private records.json
    let runtime = store::runtime_root();
    match util::verify_admin_only_dir(&runtime) {
        Ok(()) => push(
            true,
            format!("共用运行目录 '{}' 仅管理员可写", runtime.display()),
        ),
        Err(e) => push(false, format!("共用运行目录 ACL 异常: {}", e)),
    }
    let keys = store::keys_dir();
    match util::verify_admin_only_dir(&keys) {
        Ok(()) => push(true, "启动凭证目录仅管理员可写".to_string()),
        Err(e) => push(false, format!("启动凭证目录 ACL 异常: {}", e)),
    }
    let store_file = store::store_path();
    match util::verify_private_file(&store_file) {
        Ok(()) => push(true, "records.json 仅管理员/SYSTEM 可读写".to_string()),
        Err(e) => push(false, format!("records.json 权限异常: {}", e)),
    }

    // this record's capability key file
    let key_file = record.key_path();
    if key_file.is_file() {
        match (util::verify_key_file(&key_file, &record.allowed_sids), std::fs::read_to_string(&key_file)) {
            (Ok(()), Ok(text)) => match util::parse_key_file(&text) {
                Ok(kf) => {
                    let same = kf.key == record.launch_key && kf.task == record.game_task;
                    push(
                        same,
                        if same {
                            "启动凭证文件与记录一致".to_string()
                        } else {
                            "启动凭证文件内容与记录不一致（请执行全面修复）".to_string()
                        },
                    );
                }
                Err(e) => push(false, format!("启动凭证文件内容无效: {}", e)),
            },
            (Err(e), _) => push(false, format!("启动凭证文件权限异常: {}", e)),
            (_, Err(e)) => push(false, format!("启动凭证文件无法读取: {}", e)),
        }
    } else {
        push(false, format!("启动凭证文件缺失: {}", key_file.display()));
    }

    // shared runtime executables
    for (exe, bytes) in runtime_payload() {
        let p = runtime.join(exe);
        match std::fs::read(&p) {
            Ok(b) if b == bytes && util::verify_admin_only_file(&p).is_ok() => {
                push(true, format!("共用运行时 {} 与内置版本一致", exe))
            }
            Ok(_) => push(
                false,
                format!("共用运行时 {} 内容或权限异常，请执行全面修复", exe),
            ),
            Err(e) => push(false, format!("共用运行时 {} 无法读取：{}", exe, e)),
        }
    }

    if record.standard() {
        push(
            true,
            "标准用户提权模式：以登录用户自身的一次性管理员令牌运行（不创建/不改动任何账户）".into(),
        );
        let sids = identity::users(&record.allowed_users);
        match sids {
            Ok(list) if list == record.allowed_sids => {
                push(true, "可提权用户 SID 与名单一致".into())
            }
            Ok(_) => push(false, "可提权用户的 SID 已变化，请重新保存或撤销授权".into()),
            Err(e) => push(false, format!("可提权用户异常：{}", e)),
        }
    } else {
        match accounts::query(&record.admin_account) {
            Ok((exists, enabled, is_admin)) => {
                push(
                    exists,
                    format!(
                        "管理员账户 '{}' {}",
                        record.admin_account,
                        if exists { "存在" } else { "不存在" }
                    ),
                );
                if exists {
                    push(
                        enabled,
                        if enabled {
                            "账户已启用".to_string()
                        } else {
                            "账户被禁用".to_string()
                        },
                    );
                    push(
                        is_admin,
                        if is_admin {
                            "账户在 Administrators 组".to_string()
                        } else {
                            "账户不在 Administrators 组".to_string()
                        },
                    );
                    if record.interactive() {
                        push(
                            true,
                            format!(
                                "免打扰白名单模式：可提权用户固定为管理员账户本身（{}）",
                                record.admin_account
                            ),
                        );
                    } else {
                        match accounts::is_microsoft_account(&record.admin_account) {
                            Ok(true) => push(false, "管理员账户是 Microsoft 账户：专用管理员账户（存储密码）模式请使用本地管理员账户，请改用“新建专用本地管理员”或“免打扰白名单”模式".to_string()),
                            Ok(false) => push(true, "管理员账户为本地账户（可使用专用管理员账户模式）".to_string()),
                            Err(e) => push(false, format!("无法判断管理员账户是否为 Microsoft 账户: {}", e)),
                        }
                        match read_policy(&record.admin_account, Some(&record.admin_sid)) {
                            Ok(state) => {
                                let r = state.before.rights;
                                push(true,format!("Windows 直接分配的拒绝登录策略 · 本地{}，网络{}，远程桌面{}，服务{}",yn(r.interactive),yn(r.network),yn(r.remote_interactive),yn(r.service)));
                                push(
                                    true,
                                    format!("登录界面隐藏状态 · {}", yn(state.before.hidden)),
                                );
                            }
                            Err(e) => push(false, format!("读取系统登录策略失败。{e}")),
                        }
                    }
                }
            }
            Err(e) => push(false, format!("查询管理员账户失败: {}", e)),
        }
    }

    // tasks
    match identity::check(record) {
        Ok(()) => push(true, "账户 SID 一致".into()),
        Err(e) => push(false, e),
    }
    if !record.pending.is_empty() {
        push(false, format!("{}尚未完成", record.pending))
    }
    if record.is_password() {
        for (helper, label) in [(true, "凭据任务"), (false, "全局 SYSTEM 任务")] {
            match task_checks(record, helper) {
                Ok(()) => push(true, format!("{}身份、操作、触发器与权限正常", label)),
                Err(e) => push(false, format!("{}异常：{}", label, e)),
            }
        }
    } else if record.standard() {
        match task_checks(record, false) {
            Ok(()) => push(true, "全局 SYSTEM 任务身份、操作、触发器与权限正常".into()),
            Err(e) => push(false, format!("全局 SYSTEM 任务异常：{}", e)),
        }
    } else {
        match task_checks(record, false) {
            Ok(()) => push(true, "免打扰任务身份、操作、触发器与权限正常".into()),
            Err(e) => push(false, format!("免打扰任务异常：{}", e)),
        }
    }
    out
}

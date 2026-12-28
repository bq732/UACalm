//! Isolated data tests. No Windows management APIs, command runner or scheduled-task implementation.
#![cfg(test)]
#![forbid(unsafe_code)]
#![allow(dead_code)]
extern crate self as session_launcher;
use std::{
    cell::RefCell,
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};
#[path = "../../src/identity.rs"]
mod identity;
#[path = "../../src/lifecycle.rs"]
mod lifecycle;
#[path = "../../../src/record.rs"]
pub mod record;
#[path = "../../src/store.rs"]
mod store;
use accounts::DenyRights;
use lifecycle::*;
use store::{Record, Store};

#[derive(Default)]
struct Model {
    accounts: HashMap<String, String>,
    tasks: HashMap<String, Vec<String>>,
    current: String,
    rights: HashMap<String, DenyRights>,
    hidden: HashMap<String, bool>,
    partial_failure: bool,
    read_error: bool,
    changes: Vec<String>,
    fail: Option<&'static str>,
}
thread_local! {
 static DB:RefCell<Model>=RefCell::new(Model::default());
 static HOME:PathBuf={
    static SERIAL:AtomicU32=AtomicU32::new(0);
    let d=std::env::var_os("TEMP").map(PathBuf::from).unwrap_or_else(std::env::temp_dir).join(format!("records-test-{}-{}-{}",std::process::id(),store::now_unix(),SERIAL.fetch_add(1,Ordering::Relaxed)));
    fs::create_dir(&d).unwrap();d
 };
}
fn db<T>(f: impl FnOnce(&mut Model) -> T) -> T {
    DB.with(|d| f(&mut d.borrow_mut()))
}
fn step(key: &str) -> Result<(), String> {
    db(|m| {
        m.changes.push(key.to_string());
        if m.fail == Some(key) {
            m.fail = None;
            Err(key.into())
        } else {
            Ok(())
        }
    })
}
fn fixture() -> Store {
    db(|m| {
        *m = Model::default();
        m.current = "operator".into();
        for (i, n) in ["operator", "owner", "one", "two"].iter().enumerate() {
            m.accounts
                .insert(n.to_string(), format!("S-1-5-21-{}", 100 + i));
        }
    });
    Store::load().unwrap()
}
fn sandbox_path(p: &Path) -> Result<(), String> {
    if !HOME.with(|d| p.starts_with(d) && p != d)
        || p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("not a fixture".into());
    }
    Ok(())
}
mod util {
    use super::*;
    pub fn display_path(_: &Path) -> String {
        HOME.with(|d| d.to_str().unwrap().to_owned())
    }
    pub fn current_account_name() -> Option<String> {
        Some(db(|m| m.current.clone()))
    }
    pub fn verify_admin_only_file(p: &Path) -> Result<(), String> {
        sandbox_path(p)?;
        if p.is_file() {
            Ok(())
        } else {
            Err("missing".into())
        }
    }
}
mod ffi {
    pub fn random_bytes(b: &mut [u8]) {
        static I: super::AtomicU32 = super::AtomicU32::new(0);
        b.copy_from_slice(&I.fetch_add(1, super::Ordering::Relaxed).to_le_bytes())
    }
}
mod accounts {
    use super::*;
    #[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DenyRights {
        pub interactive: bool,
        pub network: bool,
        pub remote_interactive: bool,
        pub service: bool,
    }
    pub fn query(n: &str) -> Result<(bool, bool, bool), String> {
        let yes = db(|m| m.accounts.contains_key(n));
        Ok((yes, yes, yes))
    }
    pub fn local_sid(n: &str) -> Result<String, String> {
        db(|m| m.accounts.get(n).cloned()).ok_or("absent".into())
    }
    pub fn account_sid(n: &str) -> Result<String, String> {
        local_sid(n)
    }
    pub fn confirm_local_sid_absent(sid: &str) -> Result<(), String> {
        step("scan-sid")?;
        if db(|m| m.accounts.values().any(|s| s == sid)) {
            Err("SID still present".into())
        } else {
            Ok(())
        }
    }
    pub fn gen_password() -> String {
        "TEST_VALUE".into()
    }
    pub fn create(n: &str, _: &str) -> Result<(), String> {
        step("create")?;
        db(|m| m.accounts.insert(n.into(), "S-1-5-21-777".into()));
        Ok(())
    }
    pub fn add_to_administrators(name: &str, expected_sid: &str) -> Result<(), String> {
        assert_eq!(local_sid(name)?, expected_sid);
        step("group")
    }
    pub fn set_password(_: &str, _: &str) -> Result<(), String> {
        step("password")
    }
    pub fn delete(n: &str) -> Result<(), String> {
        step("delete-account")?;
        db(|m| m.accounts.remove(n));
        Ok(())
    }
    pub fn delete_profile(_: &str) -> Result<(), String> {
        step("delete-profile")
    }
    pub fn remove_dir_tree_no_follow(p: &Path) -> Result<(), String> {
        sandbox_path(p)?;
        assert!(
            p.parent() == Some(store::records_dir().as_path())
                || p.parent() == Some(store::runtime_root().as_path())
        );
        step("remove-dir")?;
        if p.exists() {
            for name in [record::RECORD_FILE, "fixture.txt"] {
                let f = p.join(name);
                if f.is_file() {
                    fs::remove_file(f).unwrap()
                }
            }
            fs::remove_dir(p).map_err(|e| e.to_string())?
        }
        Ok(())
    }
    pub fn is_microsoft_account(_: &str) -> Result<bool, String> {
        Ok(false)
    }
    pub fn read_deny_rights(sid: &str) -> Result<DenyRights, String> {
        db(|m| {
            if m.read_error {
                Err("read failed".into())
            } else {
                Ok(m.rights.get(sid).copied().unwrap_or_default())
            }
        })
    }
    pub fn apply_deny_rights(
        sid: &str,
        before: &DenyRights,
        want: &DenyRights,
        changed: &mut Vec<usize>,
    ) -> Result<(), String> {
        if read_deny_rights(sid)? != *before {
            return Err("stale".into());
        }
        step("policy")?;
        db(|m| {
            let d = m.rights.entry(sid.into()).or_default();
            for (i, (field, value)) in [
                (&mut d.interactive, want.interactive),
                (&mut d.network, want.network),
                (&mut d.remote_interactive, want.remote_interactive),
                (&mut d.service, want.service),
            ]
            .into_iter()
            .enumerate()
            {
                if *field != value {
                    *field = value;
                    changed.push(i);
                    if std::mem::take(&mut m.partial_failure) {
                        return Err("partial write".into());
                    }
                }
            }
            Ok(())
        })
    }
    pub fn hidden_from_logon(name: &str) -> Result<bool, String> {
        Ok(db(|m| m.hidden.get(name).copied().unwrap_or(false)))
    }
    pub fn set_hidden_from_logon(name: &str, hidden: bool) -> Result<(), String> {
        step("visibility")?;
        db(|m| m.hidden.insert(name.into(), hidden));
        Ok(())
    }
}
mod tscom {
    use super::*;
    pub fn task_exists(t: &str) -> Result<bool, String> {
        step("query")?;
        Ok(db(|m| m.tasks.contains_key(t)))
    }
    pub fn delete_task(t: &str) -> Result<(), String> {
        step("delete-task")?;
        db(|m| m.tasks.remove(t));
        Ok(())
    }
}
fn ensure_layout() -> Result<(), String> {
    store::ensure_dirs()
}
fn check_runtime_payload() -> Result<(), String> {
    Ok(())
}
pub fn check_paths(r: &Record) -> Result<(), String> {
    sandbox_path(&r.record_dir())
}
fn tighten_dir(p: &Path) -> Result<(), String> {
    sandbox_path(p)
}
fn deploy_record_files(r: &Record) -> Result<(), String> {
    step("files")?;
    check_paths(r)?;
    store::write_atomic(&r.runtime_dir().join("fixture.txt"), b"inert")?;
    store::write_atomic(
        &r.runtime_dir().join(record::RECORD_FILE),
        r.config().to_ini().as_bytes(),
    )
}
fn register(t: &str) -> Result<(), String> {
    step("register")?;
    db(|m| m.tasks.insert(t.into(), vec![]));
    Ok(())
}
fn register_interactive_task(r: &Record) -> Result<(), String> {
    register(&r.game_task)
}
fn register_game_task(r: &Record) -> Result<(), String> {
    register(&r.game_task)
}
fn register_helper_task(r: &Record, _: &str) -> Result<(), String> {
    register(&r.helper_task)
}
fn lock_task_acl(t: &str, sids: &[String]) -> Result<(), String> {
    step("acl")?;
    db(|m| {
        *m.tasks.get_mut(t).ok_or("no task")? = sids.to_vec();
        Ok(())
    })
}
fn apply_game_task_acl(r: &Record, sids: &[String]) -> Result<(), String> {
    lock_task_acl(&r.game_task, sids)
}
fn revoke_task_grants(task: &str, sids: &[String]) -> Result<(), String> {
    step("revoke")?;
    db(|m| {
        m.tasks
            .get_mut(task)
            .ok_or("missing task")?
            .retain(|s| !sids.contains(s));
        Ok(())
    })
}
fn desktop_remove_sid_ace(_: &str) -> Result<(), String> {
    step("desktop")
}
fn request(mode: bool, new: bool) -> CreateRequest {
    static SERIAL: AtomicU32 = AtomicU32::new(1);
    CreateRequest {
        name: format!("测试记录{}", SERIAL.fetch_add(1, Ordering::Relaxed)),
        interactive: mode,
        create_new_admin: new,
        admin_account: if new { "dedicated" } else { "owner" }.into(),
        existing_password: if mode || new {
            None
        } else {
            Some(zeroize::Zeroizing::new("TEST_VALUE".to_owned()))
        },
        allowed_users: vec!["one".into()],
        initial: LoginPolicy::default(),
        policy: None,
    }
}
fn update(users: &[&str]) -> UpdateSettings {
    UpdateSettings {
        name: "修改记录".into(),
        allowed_users: users.iter().map(|s| s.to_string()).collect(),
        policy: None,
    }
}
fn network_change(name: &str) -> PolicyEdit {
    let mut edit = read_policy(name, None).unwrap();
    edit.value.rights.network = !edit.before.rights.network;
    edit
}
fn reset() {
    db(|m| m.changes.clear());
}
fn touched(key: &str) -> bool {
    db(|m| m.changes.iter().any(|c| c == key))
}
fn grants(r: &Record) -> Vec<String> {
    db(|m| m.tasks[&r.game_task].clone())
}
fn lifecycle_case(mode: bool, new: bool) {
    let mut s = fixture();
    let r = create_record(&mut s, request(mode, new)).unwrap();
    let ini = r.runtime_dir().join(record::RECORD_FILE);
    assert_eq!(db(|m| m.tasks.len()), if mode { 1 } else { 2 });
    assert_eq!(
        record::RecordConfig::load(&ini).unwrap().is_interactive(),
        mode
    );
    assert_eq!(grants(&r), r.allowed_sids);
    assert_eq!(
        r.allowed_users,
        if mode { vec!["owner"] } else { vec!["one"] }
    );
    assert!(!s.loaded.as_ref().unwrap().contains("TEST_VALUE"));
    reset();
    s = Store::load().unwrap();
    update_record(&mut s, 0, update(&["two"])).unwrap();
    assert_eq!(
        grants(&r),
        vec![accounts::local_sid(if mode { "owner" } else { "two" }).unwrap()]
    );
    assert_eq!(record::RecordConfig::load(&ini).unwrap().name, "修改记录");
    update_record(&mut s, 0, update(&[])).unwrap();
    assert_eq!(
        grants(&r),
        if mode {
            vec![r.admin_sid.clone()]
        } else {
            Vec::<String>::new()
        }
    );
    assert_eq!(Store::load().unwrap().records[0].allowed_sids, grants(&r));
    fs::write(&ini, "bad").unwrap();
    assert!(record::RecordConfig::load(&ini).is_err());
    maintain(&mut s, 0, Maintenance::Repair, "").unwrap();
    assert_eq!(record::RecordConfig::load(&ini).unwrap().id, r.id);
    assert_eq!(grants(&r), s.records[0].allowed_sids);
    assert!(!touched("password"));
    if !new {
        assert!(!touched("policy"));
        assert!(!touched("visibility"));
    }
    delete_record(&mut s, 0, true).unwrap();
    assert!(Store::load().unwrap().records.is_empty());
    assert!(!r.runtime_dir().exists());
    assert!(!store::records_dir().join("修改记录").exists());
    assert!(!r.record_dir().exists());
    assert!(db(|m| m.tasks.is_empty()));
    assert_eq!(accounts::query(&r.admin_account).unwrap().0, !new);
    assert_eq!(touched("delete-profile"), new);
}
#[test]
fn dedicated_lifecycle() {
    lifecycle_case(false, true)
}
#[test]
fn interactive_lifecycle() {
    lifecycle_case(true, false)
}
#[test]
fn existing_lifecycle() {
    lifecycle_case(false, false)
}
#[test]
fn interrupted_delete() {
    let mut s = fixture();
    let r = create_record(&mut s, request(false, true)).unwrap();
    db(|m| m.fail = Some("delete-task"));
    assert!(delete_record(&mut s, 0, false).is_err());
    assert!(r.record_dir().exists());
    assert!(!touched("delete-account"));
    let mut s = Store::load().unwrap();
    assert_eq!(s.records[0].pending, "删除");
    delete_record(&mut s, 0, true).unwrap();
    assert!(!touched("delete-profile"));
    assert!(s.records.is_empty())
}
#[test]
fn failed_group_assignment_rolls_back_before_policy_and_tasks() {
    let mut s = fixture();
    db(|m| m.fail = Some("group"));
    let e = create_record(&mut s, request(false, true)).unwrap_err();
    assert!(e.contains("已撤销创建"));
    assert!(touched("group") && touched("delete-account"));
    assert!(!touched("policy") && !touched("register") && !touched("files"));
    assert!(store::Store::load().unwrap().records.is_empty());
    assert!(db(
        |m| !m.accounts.contains_key("dedicated") && m.tasks.is_empty()
    ));
}
#[test]
fn interrupted_create() {
    let mut s = fixture();
    db(|m| m.fail = Some("acl"));
    assert!(create_record(&mut s, request(false, true)).is_err());
    assert!(Store::load().unwrap().records.is_empty());
    assert!(db(
        |m| m.tasks.is_empty() && !m.accounts.contains_key("dedicated")
    ));
}
#[test]
fn same_name_new_identity() {
    let mut s = fixture();
    let r = create_record(&mut s, request(false, true)).unwrap();
    db(|m| m.accounts.insert(r.admin_account, "S-1-5-21-2".into()));
    reset();
    assert!(maintain(&mut s, 0, Maintenance::Repair, "").is_err());
    assert!(delete_record(&mut s, 0, true).is_err());
    assert!(db(|m| m.changes.is_empty()))
}
#[test]
fn existing_password_mandatory() {
    let mut s = fixture();
    let mut q = request(false, false);
    q.existing_password = None;
    assert!(create_record(&mut s, q).is_err());
    assert!(db(|m| m.changes.is_empty()))
}
#[test]
fn rejected_grant_does_not_write_unreached_policy_or_config() {
    let mut s = fixture();
    let r = create_record(&mut s, request(false, false)).unwrap();
    reset();
    db(|m| m.fail = Some("acl"));
    let mut u = update(&["two"]);
    u.policy = Some(network_change(&r.admin_account));
    let ini = r.runtime_dir().join(record::RECORD_FILE);
    fs::write(&ini, "external-state").unwrap();
    assert!(update_record(&mut s, 0, u).is_err());
    assert_eq!(grants(&r), r.allowed_sids);
    assert!(!touched("policy"), "unreached policy was rewritten");
    assert_eq!(fs::read_to_string(&ini).unwrap(), "external-state");
}
#[test]
fn repair_must_not_change_current_operator_policy() {
    let mut s = fixture();
    let r = create_record(&mut s, request(false, true)).unwrap();
    db(|m| m.current = r.admin_account);
    reset();
    let result = maintain(&mut s, 0, Maintenance::Repair, "");
    assert!(
        !touched("policy") && !touched("visibility"),
        "must protect currently logged-in manager"
    );
    if result.is_err() {
        assert!(!touched("files"));
    }
}

#[test]
fn unattempted_login_policy_is_not_replayed_after_restart() {
    let mut s = fixture();
    let mut r = create_record(&mut s, request(false, false)).unwrap();
    r.pending = "更新".into();
    s.put(r).unwrap();
    reset();
    let mut s = Store::load().unwrap();
    maintain(&mut s, 0, Maintenance::Repair, "").unwrap();
    assert!(!touched("policy"));
    assert!(Store::load().unwrap().records[0].pending.is_empty())
}
#[test]
fn policy_recovery_observes_operator_state_but_never_writes_it() {
    let mut s = fixture();
    let mut r = create_record(&mut s, request(false, false)).unwrap();
    r.pending = "策略更新".into();
    s.put(r).unwrap();
    db(|m| m.current = "owner".into());
    reset();
    let mut s = Store::load().unwrap();
    maintain(&mut s, 0, Maintenance::Repair, "").unwrap();
    assert!(!touched("policy") && !touched("visibility"));
    assert!(Store::load().unwrap().records[0].pending.is_empty());
    let mut u = update(&["one"]);
    u.policy = Some(network_change("owner"));
    assert!(update_record(&mut s, 0, u).is_err());
    assert!(!touched("policy"));
}
#[test]
fn shared_owner_and_record_survive_until_references_are_removed() {
    let mut s = fixture();
    let r = create_record(&mut s, request(false, true)).unwrap();
    let mut q = request(false, false);
    q.admin_account = r.admin_account.clone();
    let second = create_record(&mut s, q).unwrap();
    reset();
    assert!(maintain(&mut s, 0, Maintenance::Rotate, "").is_err());
    assert!(delete_record(&mut s, 0, true).unwrap_err().contains("引用"));
    assert!(
        !touched("password")
            && !touched("delete-profile")
            && !touched("delete-account")
            && !touched("desktop")
    );
    let mut s = Store::load().unwrap();
    assert_eq!(s.records[0].id, r.id);
    assert_eq!(s.records[1].id, second.id);
    assert_eq!(grants(&second), second.allowed_sids);
    assert!(!touched("delete-task") && !touched("remove-dir"));
    delete_record(&mut s, 1, false).unwrap();
    assert!(accounts::query(&r.admin_account).unwrap().0);
    delete_record(&mut s, 0, false).unwrap();
    assert!(!accounts::query(&r.admin_account).unwrap().0);
    assert!(!touched("delete-profile"));
}
#[test]
fn failed_policy_update_leaves_ini_unchanged_and_reverts_grant() {
    let mut s = fixture();
    let r = create_record(&mut s, request(false, false)).unwrap();
    let ini = r.runtime_dir().join(record::RECORD_FILE);
    fs::write(&ini, "initial fixture").unwrap();
    reset();
    db(|m| m.fail = Some("policy"));
    let mut u = update(&["two"]);
    u.policy = Some(network_change(&r.admin_account));
    assert!(update_record(&mut s, 0, u).is_err());
    assert_eq!(fs::read_to_string(&ini).unwrap(), "initial fixture");
    assert_eq!(grants(&r), r.allowed_sids);
    assert!(Store::load().unwrap().records[0].pending.is_empty());
}
#[test]
fn query_failure_preserves_all_resources() {
    let mut s = fixture();
    let r = create_record(&mut s, request(true, false)).unwrap();
    reset();
    db(|m| m.fail = Some("query"));
    assert!(delete_record(&mut s, 0, false).is_err());
    assert_eq!(Store::load().unwrap().records[0].pending, "删除");
    assert!(r.record_dir().exists() && !touched("delete-task") && !touched("delete-account"));
    assert_eq!(grants(&r), r.allowed_sids)
}
#[test]
fn unknown_manager_identity_is_fail_closed() {
    let mut s = fixture();
    create_record(&mut s, request(false, true)).unwrap();
    reset();
    db(|m| m.current = "unknown".into());
    assert!(maintain(&mut s, 0, Maintenance::Repair, "").is_err());
    assert!(!touched("files") && !touched("policy") && !touched("visibility"));
    assert!(Store::load().unwrap().records[0].pending.is_empty())
}

#[test]
fn no_change_or_rename_does_not_touch_permissions() {
    let mut s = fixture();
    let r = create_record(&mut s, request(false, false)).unwrap();
    reset();
    let prior = s.loaded.clone();
    let mut u = update(&["one"]);
    u.name = r.name.clone();
    update_record(&mut s, 0, u).unwrap();
    assert_eq!(s.loaded, prior);
    update_record(&mut s, 0, update(&["one"])).unwrap();
    assert_eq!(grants(&r), r.allowed_sids);
    assert!(db(|m| m.changes.is_empty()));
}
#[test]
fn repair_failure_keeps_pending_without_secret_changes() {
    let mut s = fixture();
    let r = create_record(&mut s, request(true, false)).unwrap();
    reset();
    db(|m| m.fail = Some("files"));
    assert!(maintain(&mut s, 0, Maintenance::Repair, "").is_err());
    assert_eq!(Store::load().unwrap().records[0].pending, "修复");
    assert!(!touched("policy") && !touched("password") && !touched("acl"));
    let mut s = Store::load().unwrap();
    maintain(&mut s, 0, Maintenance::Repair, "").unwrap();
    assert_eq!(grants(&r), r.allowed_sids);
    assert!(Store::load().unwrap().records[0].pending.is_empty());
}
#[test]
fn recreated_grantee_is_not_automatically_reauthorized() {
    let mut s = fixture();
    let r = create_record(&mut s, request(false, false)).unwrap();
    reset();
    db(|m| m.accounts.insert("one".into(), "S-1-5-21-991".into()));
    assert!(update_record(&mut s, 0, update(&["one"])).is_err());
    assert_eq!(grants(&r), r.allowed_sids);
    assert!(!touched("acl"));
    update_record(&mut s, 0, update(&[])).unwrap();
    assert!(grants(&r).is_empty());
}
#[test]
fn shared_account_recovery_preserves_windows_policy() {
    let mut s = fixture();
    let mut r = create_record(&mut s, request(false, false)).unwrap();
    create_record(&mut s, request(true, false)).unwrap();
    r.pending = "策略更新".into();
    s.put(r).unwrap();
    reset();
    maintain(&mut s, 0, Maintenance::Repair, "").unwrap();
    assert!(!touched("policy") && !touched("visibility"));
    assert!(Store::load().unwrap().records[0].pending.is_empty());
}

fn saved_pair() -> Store {
    let mut s = fixture();
    create_record(&mut s, request(false, true)).unwrap();
    create_record(&mut s, request(true, false)).unwrap();
    s
}
#[test]
fn damaged_manifest_is_archived_and_last_stable_backup_restored() {
    let mut s = saved_pair();
    let p = store::store_path();
    let before = fs::read(&p).unwrap();
    s.records[0].name = "新版".into();
    s.save().unwrap();
    let damaged = b"{invalid";
    fs::write(&p, damaged).unwrap();
    assert!(Store::load().is_err());
    reset();
    store::recover().unwrap();
    assert_eq!(fs::read(&p).unwrap(), before);
    assert_eq!(Store::load().unwrap().records.len(), 2);
    let archives: Vec<_> = fs::read_dir(store::root())
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("records.json.bad-")
        })
        .collect();
    assert_eq!(archives.len(), 1);
    assert_eq!(fs::read(archives[0].path()).unwrap(), damaged);
    assert!(db(|m| m.changes.is_empty()));
}
#[test]
fn recovery_never_overwrites_valid_primary() {
    let _s = saved_pair();
    let p = store::store_path();
    let before = fs::read(&p).unwrap();
    assert!(store::recover().is_err());
    assert_eq!(fs::read(&p).unwrap(), before);
}
#[test]
fn unreadable_backup_preserves_broken_primary() {
    let _s = saved_pair();
    let p = store::store_path();
    fs::write(&p, b"bad primary").unwrap();
    fs::write(p.with_extension("json.bak"), [0xff, 0xfe]).unwrap();
    assert!(store::recover().is_err());
    assert_eq!(fs::read(&p).unwrap(), b"bad primary");
}
#[test]
fn missing_manifest_requires_explicit_recovery() {
    let _s = saved_pair();
    let p = store::store_path();
    let bak = fs::read(p.with_extension("json.bak")).unwrap();
    fs::remove_file(&p).unwrap();
    assert!(Store::load().is_err());
    store::recover().unwrap();
    assert_eq!(fs::read(p).unwrap(), bak);
    assert_eq!(Store::load().unwrap().records.len(), 1);
}
#[test]
fn two_writers_stale_update_does_not_replace_fresh_record() {
    let mut s = saved_pair();
    let mut stale = Store::load().unwrap();
    let mut latest = s.records[0].clone();
    latest.name = "工具 A = 验证 🧪".into();
    s.put(latest.clone()).unwrap();
    let stale_before = stale.records[0].name.clone();
    let mut lost = stale.records[0].clone();
    lost.name = "过期".into();
    assert!(stale.put(lost).is_err());
    assert_eq!(stale.records[0].name, stale_before);
    assert_eq!(Store::load().unwrap().records[0].name, latest.name);
}
#[test]
fn editing_windows_utf8_bom_preserves_snapshot_bytes() {
    let _s = saved_pair();
    let p = store::store_path();
    let with_bom = format!("\u{feff}{}", fs::read_to_string(&p).unwrap());
    fs::write(&p, &with_bom).unwrap();
    let mut reopened = Store::load().unwrap();
    assert_eq!(reopened.records.len(), 2);
    reopened.save().unwrap();
    assert_eq!(
        fs::read_to_string(p.with_extension("json.bak")).unwrap(),
        with_bom
    );
}
#[test]
fn rejected_format_leaves_disk_intact() {
    let mut s = fixture();
    s.version = 1;
    fs::write(store::store_path(), "external edit").unwrap();
    assert!(s.save().is_err());
    assert_eq!(s.version, 1);
}
#[test]
fn both_modes_reopen_and_delete_in_reverse_order() {
    let s = saved_pair();
    let first = s.records[0].clone();
    let second = s.records[1].clone();
    assert!(!first.interactive() && second.interactive());
    let mut reopened = Store::load().unwrap();
    delete_record(&mut reopened, 1, false).unwrap();
    let mut remaining = Store::load().unwrap();
    assert_eq!(remaining.records.len(), 1);
    assert_eq!(remaining.records[0].id, first.id);
    assert!(first.record_dir().exists() && !second.record_dir().exists());
    delete_record(&mut remaining, 0, false).unwrap();
    assert!(Store::load().unwrap().records.is_empty());
}

#[test]
fn unknown_version_cannot_be_silently_downgraded() {
    let mut s = fixture();
    s.version = 99;
    assert!(s.save().is_err());
    assert_eq!(s.version, 99);
    assert!(!store::store_path().exists());
}
#[test]
fn incompatible_layout_is_never_interpreted_as_named_folders() {
    let _s = fixture();
    let p = store::store_path();
    for invalid in [r#"{"records":[]}"#, r#"{"version":2,"records":[]}"#] {
        fs::write(&p, invalid).unwrap();
        assert!(Store::load().is_err());
        assert_eq!(fs::read_to_string(&p).unwrap(), invalid);
    }
}

#[test]
fn missing_manifest_recognizes_runtime_only_data() {
    let _ = fixture();
    fs::create_dir_all(store::runtime_root().join("r5566")).unwrap();
    assert!(Store::load().is_err());
}

// Scan the physical files, not just the in-memory Store. Fixtures never use real credentials.
fn assert_marker_absent(marker: &str) {
    let wide: Vec<_> = marker.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut dirs = vec![store::root()];
    let mut count = 0;
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            sandbox_path(&path).unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                dirs.push(path);
                continue;
            }
            assert!(kind.is_file());
            let bytes = fs::read(path).unwrap();
            for needle in [marker.as_bytes(), wide.as_slice()] {
                assert!(
                    !bytes.windows(needle.len()).any(|b| b == needle),
                    "synthetic marker persisted"
                );
            }
            count += 1;
        }
    }
    assert!(count > 0);
}
#[test]
fn private_input_absent_from_files_through_recovery_and_delete() {
    use std::hash::BuildHasher;
    let marker = format!(
        "测试-{:016x}",
        std::collections::hash_map::RandomState::new().hash_one(42u32)
    );
    let mut s = fixture();
    let mut req = request(false, false);
    req.existing_password = Some(zeroize::Zeroizing::new(marker.clone()));
    let r = create_record(&mut s, req).unwrap();
    assert!(r.runtime_dir().join(record::RECORD_FILE).is_file());
    assert_marker_absent(&marker);
    update_record(&mut s, 0, update(&["two"])).unwrap();
    assert!(store::store_path().with_extension("json.bak").is_file());
    assert_marker_absent(&marker);
    db(|m| m.fail = Some("files"));
    assert!(maintain(&mut s, 0, Maintenance::Repair, "").is_err());
    assert_marker_absent(&marker);
    let mut s = Store::load().unwrap();
    maintain(&mut s, 0, Maintenance::Repair, "").unwrap();
    assert_marker_absent(&marker);
    delete_record(&mut s, 0, false).unwrap();
    assert_marker_absent(&marker);
}

#[test]
fn comprehensive_repair_handles_missing_task_and_corrupt_files_in_one_pass() {
    let mut s = fixture();
    let mut r = create_record(&mut s, request(false, true)).unwrap();
    let ini = r.runtime_dir().join(record::RECORD_FILE);
    fs::write(&ini, "bad").unwrap();
    r.pending = "修复".into();
    s.put(r.clone()).unwrap();
    db(|m| m.tasks.remove(&r.game_task));
    reset();
    maintain(&mut s, 0, Maintenance::Rebuild, "").unwrap();
    assert_eq!(record::RecordConfig::load(&ini).unwrap().id, r.id);
    assert_eq!(grants(&r), r.allowed_sids);
    assert!(Store::load().unwrap().records[0].pending.is_empty());
    assert!(touched("files") && touched("register") && touched("acl"));
    assert!(!touched("password"));
}

#[test]
fn long_new_account_name_rejected_before_writes() {
    let mut s = fixture();
    let mut req = request(false, true);
    req.admin_account = "WDAGUtilityAccount-admin".into();
    let error = create_record(&mut s, req).unwrap_err();
    assert!(error.contains("20"));
    assert!(s.records.is_empty());
    assert!(db(|m| m.changes.is_empty()));
}

include!("review_cases.rs");

#[test]
fn system_is_authoritative_across_create_shared_save_repair_and_delete() {
    let mut s = fixture();
    let mut req = request(false, false);
    let mut policy = network_change("owner");
    policy.value.rights.service = true;
    req.policy = Some(policy);
    let r = create_record(&mut s, req).unwrap();
    assert!(touched("policy"));
    let another = create_record(&mut s, request(false, false)).unwrap();
    let mut edit = read_policy("owner", Some(&another.admin_sid)).unwrap();
    assert!(edit.before.rights.network && edit.before.rights.service);
    edit.value.rights.network = false;
    edit.value.rights.remote_interactive = true;
    let mut u = update(&["one"]);
    u.name = another.name;
    u.policy = Some(edit.clone());
    reset();
    update_record(&mut s, 1, u).unwrap();
    assert!(touched("policy") && !touched("acl"));
    assert_eq!(
        read_policy("owner", Some(&r.admin_sid)).unwrap().before,
        edit.value
    );
    let external = DenyRights {
        interactive: true,
        ..Default::default()
    };
    db(|m| {
        m.rights.insert(r.admin_sid.clone(), external);
        m.hidden.insert("owner".into(), true);
    });
    reset();
    let mut s = Store::load().unwrap();
    maintain(&mut s, 0, Maintenance::Repair, "").unwrap();
    delete_record(&mut s, 1, false).unwrap();
    delete_record(&mut s, 0, false).unwrap();
    assert!(!touched("policy") && !touched("visibility") && !touched("delete-account"));
    assert_eq!(accounts::read_deny_rights(&r.admin_sid).unwrap(), external);
    assert!(accounts::hidden_from_logon("owner").unwrap());
}
#[test]
fn changing_one_setting_cannot_overwrite_external_changes_or_replacement_user() {
    let mut s = fixture();
    let r = create_record(&mut s, request(false, false)).unwrap();
    let mut u = update(&["two"]);
    u.policy = Some(network_change("owner"));
    db(|m| m.rights.entry(r.admin_sid.clone()).or_default().service = true);
    reset();
    assert!(update_record(&mut s, 0, u).is_err());
    assert!(db(|m| m.changes.is_empty()));
    assert!(accounts::read_deny_rights(&r.admin_sid).unwrap().service);
    let mut q = request(false, false);
    q.policy = Some(network_change("owner"));
    db(|m| m.accounts.insert("owner".into(), "S-1-5-21-992".into()));
    assert!(create_record(&mut s, q).is_err());
    assert!(!touched("policy") && !touched("register"));
    assert!(read_policy("owner", Some(&r.admin_sid)).is_err());
}
#[test]
fn rollback_uses_live_state_after_partial_policy_write() {
    let mut s = fixture();
    let r = create_record(&mut s, request(false, false)).unwrap();
    let external = DenyRights {
        interactive: true,
        ..Default::default()
    };
    db(|m| {
        m.rights.insert(r.admin_sid.clone(), external);
        m.partial_failure = true;
    });
    let mut edit = network_change("owner");
    edit.value.rights.service = true;
    let mut u = update(&["two"]);
    u.policy = Some(edit);
    assert!(update_record(&mut s, 0, u).unwrap_err().contains("已恢复"));
    assert_eq!(accounts::read_deny_rights(&r.admin_sid).unwrap(), external);
    assert_eq!(grants(&r), r.allowed_sids);
    assert!(s.records[0].pending.is_empty());
}
#[test]
fn creation_failure_leaves_adopted_account_and_policy_intact() {
    let mut s = fixture();
    let mut req = request(false, false);
    let mut edit = network_change("owner");
    edit.value.rights.service = true;
    req.policy = Some(edit);
    db(|m| m.partial_failure = true);
    assert!(create_record(&mut s, req).is_err());
    assert!(s.records.is_empty() && db(|m| m.tasks.is_empty()));
    assert_eq!(
        read_policy("owner", None).unwrap().before,
        LoginPolicy::default()
    );
    assert!(!touched("delete-account"));
}
#[test]
fn restore_visibility_is_explicit_and_cannot_be_replayed_by_repair() {
    let mut s = fixture();
    let r = create_record(&mut s, request(false, false)).unwrap();
    db(|m| m.hidden.insert("owner".into(), true));
    let mut p = read_policy("owner", Some(&r.admin_sid)).unwrap();
    assert!(p.before.hidden);
    p.value.hidden = false;
    let mut u = update(&["one"]);
    u.policy = Some(p);
    reset();
    update_record(&mut s, 0, u).unwrap();
    assert!(!accounts::hidden_from_logon("owner").unwrap());
    assert!(touched("visibility") && !touched("policy"));
    db(|m| m.read_error = true);
    reset();
    assert!(maintain(&mut s, 0, Maintenance::Repair, "").is_err());
    assert!(!touched("files") && !touched("policy") && !touched("visibility"));
}
#[test]
fn stale_record_flags_are_never_displayed_or_replayed() {
    let mut s = fixture();
    let r = create_record(&mut s, request(false, true)).unwrap();
    let mut raw = serde_json::to_value(&s).unwrap();
    raw["records"][0]["deny_network"] = true.into();
    raw["records"][0]["hide_from_logon"] = true.into();
    fs::write(store::store_path(), serde_json::to_vec(&raw).unwrap()).unwrap();
    let mut s = Store::load().unwrap();
    reset();
    maintain(&mut s, 0, Maintenance::Repair, "").unwrap();
    let values = read_policy(&r.admin_account, Some(&r.admin_sid)).unwrap();
    assert_eq!(values.before, LoginPolicy::default());
    assert!(!touched("policy") && !touched("visibility"));
    let saved = fs::read_to_string(store::store_path()).unwrap();
    assert!(!saved.contains("deny_network") && !saved.contains("hide_from_logon"));
}

#[test]
fn name_rules_are_applied_before_create_or_edit() {
    let mut s = fixture();
    let first = create_record(&mut s, request(false, false)).unwrap();
    let too_long = "🚀".repeat(128);
    let saved = s.loaded.clone();
    reset();
    for invalid in [
        "",
        ".",
        "..",
        "bad ",
        " leading",
        "trailing.",
        "C:foo",
        r"a\b",
        "a/b",
        "a*",
        "a?",
        "a|",
        "a:stream",
        "<",
        ">",
        "a\"",
        "a\nb",
        "NUL.txt",
        "cOn",
        "Lpt².txt",
        "com1 .ini",
        "PRN",
        "aux",
        "CONOUT$",
        &too_long,
    ] {
        let mut c = request(true, false);
        c.name = invalid.to_string();
        assert!(create_record(&mut s, c).is_err(), "{invalid}");
        let mut u = update(&["one"]);
        u.name = invalid.to_string();
        assert!(update_record(&mut s, 0, u).is_err(), "{invalid}");
        let mut corrupt = s.clone();
        corrupt.records[0].name = invalid.into();
        assert!(corrupt.validate().is_err());
    }
    assert_eq!(s.loaded, saved);
    assert!(first.record_dir().is_dir() && db(|m| m.changes.is_empty()));
}

#[test]
fn records_are_empty_and_rename_preserves_files_and_stable_config() {
    let mut s = fixture();
    let mut req = request(false, false);
    req.name = "工具 A".into();
    let r = create_record(&mut s, req).unwrap();
    assert_eq!(r.target_dir(), store::records_dir().join("工具 A"));
    assert_eq!(fs::read_dir(r.record_dir()).unwrap().count(), 0);
    let ini = r.runtime_dir().join(record::RECORD_FILE);
    assert!(ini.is_file());
    let nested = Path::new("一级").join("二级");
    fs::create_dir_all(r.target_dir().join(&nested)).unwrap();
    fs::write(r.target_dir().join(&nested).join("note.txt"), "unchanged").unwrap();
    reset();
    for name in ["工具 a", "办公 = 工具 🧪", "新记录"] {
        let mut u = update(&["one"]);
        u.name = name.into();
        update_record(&mut s, 0, u).unwrap();
        let rec = &s.records[0];
        assert_eq!(rec.id, r.id);
        assert_eq!(rec.runtime_dir(), r.runtime_dir());
        assert_eq!(
            fs::canonicalize(rec.target_dir())
                .unwrap()
                .file_name()
                .unwrap(),
            name
        );
        assert_eq!(record::RecordConfig::load(&ini).unwrap().name, name);
        assert_eq!(
            fs::read_to_string(rec.target_dir().join(&nested).join("note.txt")).unwrap(),
            "unchanged"
        );
        assert_eq!(Store::load().unwrap().records[0].name, name);
    }
    assert!(db(|m| m.changes.is_empty()));
    assert!(!r.target_dir().exists());
}

#[test]
fn duplicate_and_preexisting_destinations_never_overwrite() {
    let mut s = fixture();
    let mut c = request(false, false);
    c.name = "Tool".into();
    let first = create_record(&mut s, c).unwrap();
    let second = create_record(&mut s, request(true, false)).unwrap();
    let external = store::records_dir().join("external");
    fs::create_dir(&external).unwrap();
    fs::write(external.join("note.txt"), "keep").unwrap();
    reset();
    for name in ["TOOL", "external"] {
        let mut q = request(true, false);
        q.name = name.into();
        assert!(create_record(&mut s, q).is_err());
        let mut u = update(&[]);
        u.name = name.into();
        assert!(update_record(&mut s, 1, u).is_err());
    }
    assert!(first.record_dir().is_dir() && second.record_dir().is_dir());
    assert_eq!(
        fs::read_to_string(external.join("note.txt")).unwrap(),
        "keep"
    );
    assert!(db(|m| m.changes.is_empty()));
}

#[test]
fn interrupted_rename_is_recovered_by_repair() {
    let mut s = fixture();
    let mut r = create_record(&mut s, request(false, false)).unwrap();
    r.pending = "更新".into();
    r.rename_to = "移动中".into();
    s.put(r.clone()).unwrap();
    let dest = store::records_dir().join(&r.rename_to);
    fs::rename(r.record_dir(), &dest).unwrap();
    let mut cfg = r.config();
    cfg.name = r.rename_to.clone();
    let ini = r.runtime_dir().join(record::RECORD_FILE);
    fs::write(&ini, cfg.to_ini()).unwrap();
    let mut s = Store::load().unwrap();
    assert!(delete_record(&mut s, 0, false).is_err());
    maintain(&mut s, 0, Maintenance::Repair, "").unwrap();
    assert_eq!(record::RecordConfig::load(&ini).unwrap().name, r.name);
    assert!(r.record_dir().is_dir() && !dest.exists());
    assert!(s.records[0].pending.is_empty() && s.records[0].rename_to.is_empty());
}

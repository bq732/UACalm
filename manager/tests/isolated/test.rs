//! Accounts, ACL changes and tasks are test doubles. Store tests use the local kernel mutex.
#![cfg(test)]
#![deny(unsafe_code)]
#![allow(dead_code)]
extern crate self as uacalm_runtime;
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
// Use the actual store's writer lock and random ID generation. Keep unsafe code
// confined to the imported production modules.
#[allow(unsafe_code)]
#[path = "../../src/ffi.rs"]
mod ffi;
#[allow(unsafe_code)]
#[path = "../../src/store.rs"]
mod store;
#[allow(unsafe_code)]
#[path = "../../../src/win.rs"]
pub mod win;
use accounts::DenyRights;
use lifecycle::*;
use store::{Record, Store};

#[derive(Default)]
struct Model {
    accounts: HashMap<String, String>,
    tasks: HashMap<String, Vec<String>>,
    key_readers: HashMap<String, Vec<String>>,
    current: String,
    rights: HashMap<String, DenyRights>,
    hidden: HashMap<String, bool>,
    partial_failure: bool,
    read_error: bool,
    changes: Vec<String>,
    fail: Option<&'static str>,
}
struct TempHome(PathBuf);
impl Drop for TempHome {
    fn drop(&mut self) {
        // Only the new directory that this test created, never a caller-supplied root.
        let _ = fs::remove_dir_all(&self.0);
    }
}
thread_local! {
    static DB: RefCell<Model> = RefCell::new(Model::default());
    static HOME: TempHome = {
        static SERIAL: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "records-test-{}-{}-{}",
            std::process::id(),
            store::now_unix(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        TempHome(dir)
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
    if !HOME.with(|d| p.starts_with(&d.0) && p != d.0)
        || p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("not a fixture".into());
    }
    Ok(())
}
mod util {
    use super::*;
    pub fn from_wide_ptr(_: *const u16) -> String {
        unreachable!("isolated account tests must not resolve real Windows SIDs")
    }
    pub fn display_path(_: &Path) -> String {
        HOME.with(|d| d.0.to_str().unwrap().to_owned())
    }
    pub fn current_account_name() -> Option<String> {
        Some(db(|m| m.current.clone()))
    }
    pub fn verify_private_file(p: &Path) -> Result<(), String> {
        sandbox_path(p)?;
        if p.is_file() {
            Ok(())
        } else {
            Err("missing".into())
        }
    }
}
mod ops {
    use super::*;
    pub fn check_layout() -> Result<(), String> {
        if db(|m| m.fail == Some("layout")) {
            return Err("test layout rejected".into());
        }
        Ok(())
    }
    pub fn harden_private_file(p: &Path) -> Result<(), String> {
        util::verify_private_file(p)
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
        assert_eq!(p.parent(), Some(store::records_dir().as_path()));
        step("remove-dir")?;
        if p.exists() {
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
    fs::create_dir_all(r.record_dir()).map_err(|e| e.to_string())?;
    store::write_atomic(&store::runtime_root().join("fixture.txt"), b"inert")?;
    write_key_file(r, &r.launch_key, &r.allowed_sids)
}
fn new_launch_key() -> String {
    static SERIAL: AtomicU32 = AtomicU32::new(1);
    format!("{:064x}", SERIAL.fetch_add(1, Ordering::Relaxed))
}
fn write_key_file(r: &Record, key: &str, sids: &[String]) -> Result<(), String> {
    let path = r.key_path();
    sandbox_path(&path)?;
    assert!(record::valid_launch_key(key));
    step("write-key")?;
    let content = format!("key={key}\ntask={}\n", r.game_task);
    store::write_atomic(&path, content.as_bytes())?;
    // The reader list follows the file through a rename. Track it by record ID.
    db(|m| m.key_readers.insert(r.id.clone(), sids.to_vec()));
    Ok(())
}
fn remove_key_file(r: &Record) -> Result<(), String> {
    let path = r.key_path();
    sandbox_path(&path)?;
    step("remove-key")?;
    if path.exists() {
        fs::remove_file(&path).map_err(|e| e.to_string())?;
    }
    db(|m| m.key_readers.remove(&r.id));
    Ok(())
}
fn register(t: &str) -> Result<(), String> {
    step("register")?;
    db(|m| m.tasks.insert(t.into(), vec![]));
    Ok(())
}
fn register_global_game_task() -> Result<(), String> {
    register(&store::global_game_task())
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
fn lock_global_game_task_acl() -> Result<(), String> {
    lock_task_acl(
        &store::global_game_task(),
        &[record::AUTHENTICATED_USERS_SID.into()],
    )
}
fn desktop_remove_sid_ace(_: &str) -> Result<(), String> {
    step("desktop")
}
fn request(mode: bool, new: bool) -> CreateRequest {
    static SERIAL: AtomicU32 = AtomicU32::new(1);
    CreateRequest {
        name: format!("测试记录{}", SERIAL.fetch_add(1, Ordering::Relaxed)),
        standard: mode,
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
    db(|m| m.key_readers[&r.id].clone())
}
fn assert_global_task() {
    db(|m| {
        assert_eq!(
            m.tasks[&store::global_game_task()],
            [record::AUTHENTICATED_USERS_SID]
        )
    });
}
fn assert_config(r: &Record) {
    let text = fs::read_to_string(store::store_path()).unwrap();
    let manifest = record::StoreFile::parse(&text).unwrap();
    let entry = manifest.by_name(&r.name).unwrap();
    assert_eq!(entry.id, r.id);
    assert_eq!(entry.mode, r.mode);
    assert_eq!(entry.allowed_sids, r.allowed_sids);
    assert_eq!(entry.allowed_sids, grants(r));
    assert_eq!(entry.launch_key, r.launch_key);
    assert_eq!(entry.game_task, store::global_game_task());
    assert_eq!(entry.validate().is_ok(), !r.allowed_sids.is_empty());
    assert_eq!(
        fs::read_to_string(r.key_path()).unwrap(),
        format!("key={}\ntask={}\n", entry.launch_key, entry.game_task)
    );
}
fn lifecycle_case(mode: bool, new: bool) {
    let mut s = fixture();
    let r = create_record(&mut s, request(mode, new)).unwrap();
    let task_count = if mode { 1 } else { 2 };
    assert_eq!(db(|m| m.tasks.len()), task_count);
    assert_eq!(
        db(|m| m.changes.iter().filter(|op| *op == "acl").count()),
        task_count
    );
    assert_global_task();
    assert_config(&r);
    assert_eq!(r.standard(), mode);
    assert_eq!(r.helper_task.is_empty(), mode);
    assert_eq!(r.admin_account.is_empty(), mode);
    assert_eq!(grants(&r), r.allowed_sids);
    assert_eq!(r.allowed_users, ["one"]);
    assert!(!s.loaded.as_ref().unwrap().contains("TEST_VALUE"));
    reset();
    s = Store::load().unwrap();
    update_record(&mut s, 0, update(&["two"])).unwrap();
    assert_eq!(grants(&r), [accounts::local_sid("two").unwrap()]);
    assert_eq!(s.records[0].name, "修改记录");
    assert_ne!(s.records[0].launch_key, r.launch_key);
    assert!(!r.key_path().exists());
    assert_config(&s.records[0]);
    let before_clear = s.records[0].clone();
    if mode {
        // Standard mode always requires at least one grantee.
        assert!(update_record(&mut s, 0, update(&[])).is_err());
        assert_eq!(s.records[0], before_clear);
    } else {
        update_record(&mut s, 0, update(&[])).unwrap();
        assert!(grants(&r).is_empty());
        assert_ne!(s.records[0].launch_key, before_clear.launch_key);
    }
    assert_eq!(Store::load().unwrap().records[0].allowed_sids, grants(&r));
    assert_config(&s.records[0]);
    let key_path = s.records[0].key_path();
    fs::write(&key_path, "bad").unwrap();
    maintain(&mut s, 0, Maintenance::Repair, "").unwrap();
    assert_config(&s.records[0]);
    assert_eq!(grants(&r), s.records[0].allowed_sids);
    assert!(!touched("password"));
    if !new {
        assert!(!touched("policy"));
        assert!(!touched("visibility"));
    }
    delete_record(&mut s, 0, true).unwrap();
    assert!(Store::load().unwrap().records.is_empty());
    assert!(!key_path.exists());
    assert!(store::runtime_root().join("fixture.txt").is_file());
    assert!(!store::records_dir().join("修改记录").exists());
    assert!(!r.record_dir().exists());
    assert_global_task();
    assert!(db(|m| m.tasks.len() == 1 && m.key_readers.is_empty()));
    if !mode {
        assert_eq!(accounts::query(&r.admin_account).unwrap().0, !new);
    } else {
        assert!(!touched("delete-account") && !touched("delete-task"));
    }
    assert_eq!(touched("delete-profile"), new);
}
#[test]
fn dedicated_lifecycle() {
    lifecycle_case(false, true)
}
#[test]
fn standard_lifecycle() {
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
    db(|m| m.fail = Some("write-key"));
    let mut u = update(&["two"]);
    u.policy = Some(network_change(&r.admin_account));
    let runtime = store::runtime_root().join("fixture.txt");
    fs::write(&runtime, "external-state").unwrap();
    assert!(update_record(&mut s, 0, u).is_err());
    assert_eq!(grants(&r), r.allowed_sids);
    assert!(!touched("policy"), "unreached policy was rewritten");
    assert_config(&r);
    assert_eq!(fs::read_to_string(&runtime).unwrap(), "external-state");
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
fn failed_policy_update_restores_key_and_reverts_grant() {
    let mut s = fixture();
    let r = create_record(&mut s, request(false, false)).unwrap();
    let initial_key = fs::read(r.key_path()).unwrap();
    reset();
    db(|m| m.fail = Some("policy"));
    let mut u = update(&["two"]);
    u.policy = Some(network_change(&r.admin_account));
    assert!(update_record(&mut s, 0, u).is_err());
    assert_eq!(fs::read(r.key_path()).unwrap(), initial_key);
    assert_config(&r);
    assert_eq!(grants(&r), r.allowed_sids);
    assert!(Store::load().unwrap().records[0].pending.is_empty());
}
#[test]
fn query_failure_preserves_all_resources() {
    let mut s = fixture();
    // Only password records have a per-record task to query before deletion.
    let r = create_record(&mut s, request(false, false)).unwrap();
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
    assert!(!touched("write-key") && !touched("acl"));
    update_record(&mut s, 0, update(&[])).unwrap();
    assert!(grants(&r).is_empty());
}
#[test]
fn shared_account_recovery_preserves_windows_policy() {
    let mut s = fixture();
    let mut r = create_record(&mut s, request(false, false)).unwrap();
    let second = create_record(&mut s, request(false, false)).unwrap();
    assert_eq!(second.admin_sid, r.admin_sid);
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

const WINDOW: store::WindowLayout = store::WindowLayout {
    width: 1222,
    height: 789,
    maximized: true,
};

#[test]
fn rejected_layout_prevents_preference_creation_and_replacement() {
    use store::ThemeMode::*;
    let mut s = fixture();
    db(|m| m.fail = Some("layout"));
    assert!(s.save_preferences(Dark, None).is_err());
    assert!(s.save_preferences(Auto, Some(WINDOW)).is_err());
    assert_eq!(s.theme, Auto);
    assert_eq!(s.window, None);
    assert!(fs::read_dir(store::root()).unwrap().next().is_none());

    db(|m| m.fail = None);
    create_record(&mut s, request(true, false)).unwrap();
    let before = fs::read(store::store_path()).unwrap();
    db(|m| m.fail = Some("layout"));
    assert!(s.save_preferences(Light, None).is_err());
    assert!(s.save_preferences(Dark, Some(WINDOW)).is_err());
    assert_eq!(s.theme, Auto);
    assert_eq!(s.window, None);
    assert_eq!(fs::read(store::store_path()).unwrap(), before);
}

#[test]
fn window_and_theme_share_a_manifest_without_changing_the_recovery_snapshot() {
    use store::ThemeMode::*;
    let mut s = fixture();
    assert_eq!(s.window, None);
    s.save_preferences(Auto, Some(WINDOW)).unwrap();
    let mut s = Store::load().unwrap();
    assert!(s.records.is_empty());
    assert_eq!(s.window, Some(WINDOW));
    let json: serde_json::Value = serde_json::from_str(s.loaded.as_ref().unwrap()).unwrap();
    assert_eq!(json["window"], serde_json::json!({"width":1222,"height":789,"maximized":true}));
    s.save_preferences(Dark, None).unwrap();
    create_record(&mut s, request(true, false)).unwrap();
    let mut s = Store::load().unwrap();
    assert_eq!(s.window, Some(WINDOW));
    assert_eq!(s.theme, Dark);
    let backup = store::store_path().with_extension("json.bak");
    let original = fs::read(&backup).unwrap();
    let restored = store::WindowLayout { maximized: false, ..WINDOW };
    s.save_preferences(s.theme, Some(restored)).unwrap();
    let saved = Store::load().unwrap();
    assert_eq!(saved.window, Some(restored));
    assert_eq!(saved.theme, Dark);
    s.save_preferences(Light, Some(WINDOW)).unwrap();
    let saved = Store::load().unwrap();
    assert_eq!(saved.window, Some(WINDOW));
    assert_eq!(saved.theme, Light);
    assert_eq!(saved.records, s.records);
    assert_eq!(fs::read(&backup).unwrap(), original);
}

#[test]
fn missing_or_malformed_window_does_not_block_records() {
    let s = saved_pair();
    let mut json = serde_json::to_value(&s).unwrap();
    assert!(json.get("window").is_none());
    assert_eq!(Store::load().unwrap().window, None);
    for value in [
        "null", "false", "123", "{}",
        r#"{"width":0,"height":800,"maximized":true}"#,
        r#"{"width":900,"height":-1,"maximized":false}"#,
        r#"{"width":900,"height":630,"maximized":2}"#,
    ] {
        json["window"] = serde_json::from_str(value).unwrap();
        fs::write(store::store_path(), json.to_string()).unwrap();
        let reopened = Store::load().unwrap();
        assert_eq!(reopened.window, None);
        assert_eq!(reopened.records, s.records);
    }
}

#[test]
fn theme_persists_before_first_record_and_survives_task_changes() {
    use store::ThemeMode::*;
    let mut s = fixture();
    assert_eq!(s.theme, Auto);
    s.save_preferences(Dark, None).unwrap();
    assert_eq!(fs::read_dir(store::root()).unwrap().count(), 1);
    let mut s = Store::load().unwrap();
    assert_eq!(s.theme, Dark);
    assert!(s.records.is_empty());
    let r = create_record(&mut s, request(true, false)).unwrap();
    let backup = store::store_path().with_extension("json.bak");
    let original = fs::read(&backup).unwrap();
    reset();
    for (mode, value) in [(Light, "light"), (Auto, "auto"), (Dark, "dark")] {
        s.save_preferences(mode, None).unwrap();
        let json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(store::store_path()).unwrap()).unwrap();
        assert_eq!(json["theme"], value);
        assert!(json["records"][0].get("theme").is_none());
        assert_eq!(Store::load().unwrap().theme, mode);
        assert_eq!(fs::read(&backup).unwrap(), original);
        assert_config(&r);
    }
    assert!(db(|m| m.changes.is_empty()));
    update_record(&mut s, 0, update(&["two"])).unwrap();
    assert_eq!(Store::load().unwrap().theme, Dark);
    delete_record(&mut s, 0, false).unwrap();
    assert_eq!(Store::load().unwrap().theme, Dark);
}

#[test]
fn rapid_theme_changes_preserve_the_snapshot_and_external_updates(){
    use store::ThemeMode::*;
    let mut s=saved_pair();
    let records=s.records.clone();
    let backup=store::store_path().with_extension("json.bak");
    let stable=fs::read(&backup).unwrap();
    for mode in [Light,Dark,Auto].into_iter().cycle().take(48){
        s.save_preferences(mode, None).unwrap();
        let after=Store::load().unwrap();
        assert_eq!(after.theme,mode);
        assert_eq!(after.records,records);
    }
    assert_eq!(fs::read(backup).unwrap(),stable);
    let mut external=Store::load().unwrap();
    external.save_preferences(Dark, None).unwrap();
    assert!(s.save_preferences(Light, None).is_err());
    assert_eq!(Store::load().unwrap().theme,Dark);
}

#[test]
fn saving_preferences_preserves_pending_records_and_extra_fields() {
    let mut s = saved_pair();
    s.records[0].pending = "修复".into();
    s.save().unwrap();
    let mut json = serde_json::to_value(&s).unwrap();
    json["records"][0]["extra"] = "keep".into();
    fs::write(store::store_path(), format!("\u{feff}{json}")).unwrap();
    let mut s = Store::load().unwrap();
    s.save_preferences(store::ThemeMode::Dark, None).unwrap();
    json["theme"] = "dark".into();
    s.save_preferences(s.theme, Some(WINDOW)).unwrap();
    json["window"] = serde_json::to_value(WINDOW).unwrap();
    let reread = Store::load().unwrap();
    let saved: serde_json::Value = serde_json::from_str(reread.loaded.as_ref().unwrap()).unwrap();
    assert_eq!(saved, json);
    assert_eq!(reread.records, s.records);
    for r in &s.records {
        assert_config(r);
    }
}

#[test]
fn saving_theme_rejects_external_task_changes() {
    use store::ThemeMode::*;
    let mut stale = saved_pair();
    let mut latest = Store::load().unwrap();
    update_record(&mut latest, 1, update(&["two"])).unwrap();
    assert!(stale.save_preferences(Light, None).is_err());
    assert!(stale.save_preferences(Auto, Some(WINDOW)).is_err());
    assert_eq!(stale.window, None);
    assert_eq!(stale.theme, Auto);
    assert_eq!(Store::load().unwrap().loaded, latest.loaded);
    assert_config(&latest.records[1]);
    latest.save_preferences(Light, None).unwrap();
    assert_eq!(Store::load().unwrap().theme, Light);
}

#[test]
fn missing_or_invalid_theme_defaults_to_auto_without_blocking_records() {
    let s = saved_pair();
    let mut json = serde_json::to_value(&s).unwrap();
    json.as_object_mut().unwrap().remove("theme");
    for value in ["", "null", "false", "123", "{}", r#""unsupported""#] {
        if !value.is_empty() {
            json["theme"] = serde_json::from_str(value).unwrap();
        }
        fs::write(store::store_path(), json.to_string()).unwrap();
        let reopened = Store::load().unwrap();
        assert_eq!(reopened.theme, store::ThemeMode::Auto);
        assert_eq!(reopened.records, s.records);
    }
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
    assert!(first.is_password() && second.standard());
    assert_eq!(first.game_task, second.game_task);
    assert_ne!(first.launch_key, second.launch_key);
    let mut reopened = Store::load().unwrap();
    delete_record(&mut reopened, 1, false).unwrap();
    let mut remaining = Store::load().unwrap();
    assert_eq!(remaining.records.len(), 1);
    assert_eq!(remaining.records[0].id, first.id);
    assert!(first.record_dir().exists() && !second.record_dir().exists());
    assert_config(&first);
    assert!(!second.key_path().exists());
    assert_global_task();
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
fn incomplete_records_are_rejected_without_rewriting_the_manifest() {
    let s = saved_pair();
    let path = store::store_path();
    let good = serde_json::to_value(&s).unwrap();
    for i in 0..s.records.len() {
        for field in good["records"][i].as_object().unwrap().keys() {
            let mut raw = good.clone();
            raw["records"][i].as_object_mut().unwrap().remove(field);
            let text = raw.to_string();
            fs::write(&path, &text).unwrap();
            assert!(Store::load().is_err(), "record {i}, missing {field}");
            assert_eq!(fs::read_to_string(&path).unwrap(), text);
        }
    }
    let mut missing_sid = s.clone();
    missing_sid.records[0].admin_sid.clear();
    missing_sid.records[0].allowed_sids.clear();
    assert!(missing_sid.validate().is_err());
    missing_sid.records[0].pending = "创建".into();
    assert!(missing_sid.validate().is_ok());
    missing_sid.records[0].pending = "删除".into();
    assert!(missing_sid.validate().is_ok());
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
    fs::create_dir_all(store::keys_dir()).unwrap();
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
    assert_config(&r);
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
    fs::write(r.key_path(), "bad").unwrap();
    r.pending = "修复".into();
    s.put(r.clone()).unwrap();
    db(|m| m.tasks.remove(&r.game_task));
    reset();
    maintain(&mut s, 0, Maintenance::Rebuild, "").unwrap();
    assert_config(&r);
    assert_global_task();
    assert_eq!(grants(&r), r.allowed_sids);
    assert!(Store::load().unwrap().records[0].pending.is_empty());
    assert!(touched("files") && touched("register"));
    assert_eq!(db(|m| m.changes.iter().filter(|op| *op == "acl").count()), 2);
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
    assert!(touched("policy") && !touched("write-key") && !touched("acl"));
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
    assert!(s.records.is_empty() && db(|m| m.tasks.len() == 1 && m.key_readers.is_empty()));
    assert_global_task();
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
    assert_eq!(r.record_dir(), store::records_dir().join("工具 A"));
    assert_eq!(fs::read_dir(r.record_dir()).unwrap().count(), 0);
    assert_config(&r);
    let nested = Path::new("一级").join("二级");
    fs::create_dir_all(r.record_dir().join(&nested)).unwrap();
    fs::write(r.record_dir().join(&nested).join("note.txt"), "unchanged").unwrap();
    reset();
    for name in ["工具 a", "办公 = 工具 🧪", "新记录"] {
        let mut u = update(&["one"]);
        u.name = name.into();
        update_record(&mut s, 0, u).unwrap();
        let rec = &s.records[0];
        assert_eq!(rec.id, r.id);
        assert_eq!(rec.launch_key, r.launch_key);
        assert_eq!(rec.game_task, r.game_task);
        assert_eq!(
            fs::canonicalize(rec.record_dir())
                .unwrap()
                .file_name()
                .unwrap(),
            name
        );
        assert_config(rec);
        assert_eq!(
            fs::read_to_string(rec.record_dir().join(&nested).join("note.txt")).unwrap(),
            "unchanged"
        );
        assert_eq!(Store::load().unwrap().records[0].name, name);
    }
    assert!(db(|m| m.changes.is_empty()));
    assert!(!r.record_dir().exists());
    assert!(!r.key_path().exists());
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
    let dest_key = store::key_path(&r.rename_to);
    fs::rename(r.key_path(), &dest_key).unwrap();
    let mut s = Store::load().unwrap();
    assert!(delete_record(&mut s, 0, false).is_err());
    maintain(&mut s, 0, Maintenance::Repair, "").unwrap();
    assert_config(&r);
    assert!(!dest_key.exists());
    assert!(r.record_dir().is_dir() && !dest.exists());
    assert!(s.records[0].pending.is_empty() && s.records[0].rename_to.is_empty());
}

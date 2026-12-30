//! Manager data store. There is no fixed install location: everything is relative to the
//! directory that holds `UACalm.exe`.
//!
//!   <program dir>\
//!       UACalm.exe   (single portable exe; the three runtime exes are embedded)
//!       records.json          (this store)
//!       records\<name>\       (user files only)
//!       runtime\              (ONE shared runtime for all records):
//!           SessionLauncher.exe / LauncherHelper.exe / SessionTrigger.exe
//!           session-launcher.log / launcher-helper.log
//!           keys\<name>.key   (per-record launch capability: key + task name, readable
//!                              only by that record's allowed users + admin/SYSTEM)
//!
//! `records.json` is the single configuration source for the runtime and is private
//! (admin/SYSTEM read+write only).
//! The program directory must be admin-only writable; `ops::ensure_layout` checks it.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub use uacalm_runtime::record::{helper_task_name, name_error};
use uacalm_runtime::record::{
    global_game_task_for, key_path as record_key_path, valid_launch_key, KEY_DIR, STORE_FORMAT,
};

/// Directory containing the running manager executable (verbatim prefix stripped).
pub fn root() -> PathBuf {
    static DIRECTORY: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    let dir = DIRECTORY.get_or_init(|| {
        std::env::current_exe()
            .ok()
            .map(|p| std::fs::canonicalize(&p).unwrap_or(p))
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .expect("无法确定程序目录，已停止")
    });
    PathBuf::from(uacalm_runtime::util::display_path(dir))
}
/// This installation's global SYSTEM task name (`Elevate-Game-<hash of program dir>`).
/// Per-installation so multiple deployments on one computer do not share or overwrite
/// each other's task when created, repaired, ensured at startup or deleted.
pub fn global_game_task() -> String {
    global_game_task_for(&root())
}
pub fn records_dir() -> PathBuf {
    root().join("records")
}
pub fn runtime_root() -> PathBuf {
    root().join("runtime")
}
/// Directory inside the shared runtime holding per-record capability key files.
pub fn keys_dir() -> PathBuf {
    runtime_root().join(KEY_DIR)
}
/// Capability key file of one record (`runtime\keys\<记录名>.key`).
pub fn key_path(name: &str) -> PathBuf {
    record_key_path(&runtime_root(), name)
}
pub fn store_path() -> PathBuf {
    root().join("records.json")
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub id: String,
    pub name: String,
    /// Reserved destination for rollback after an interrupted directory rename.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rename_to: String,
    pub admin_account: String,
    pub admin_sid: String,
    pub allowed_sids: Vec<String>,
    pub pending: String,
    pub remove_profile: bool,

    pub admin_created_by_tool: bool,
    pub allowed_users: Vec<String>,
    // Account-wide Windows settings are never loaded from or written to a record.
    pub helper_task: String,
    pub game_task: String,
    /// "password" (dedicated admin account, credential helper task + global SYSTEM task)
    /// or "standard" (automatic elevation: global SYSTEM task; an administrator's existing
    /// elevated token is used when available, otherwise a one-off S4U admin token).
    pub mode: String,
    pub created_at: String,
    /// Per-record random launch key (64 hex chars) stored in the private records.json and
    /// mirrored into runtime\keys\<name>.key (readable only by allowed users + admin/SYSTEM).
    pub launch_key: String,
}

impl Record {
    /// Remember which interrupted operation to resume after a password rotation.
    pub fn rotation_resume(&self) -> Option<&str> {
        match self.pending.as_str() {
            "密码轮换" => Some(""),
            other => other
                .strip_prefix("密码轮换/")
                .filter(|p| matches!(*p, "更新" | "策略更新" | "修复" | "任务重建")),
        }
    }

    pub fn can_revoke_stale(&self) -> bool {
        !self.admin_sid.is_empty()
            && !matches!(self.pending.as_str(), "" | "创建" | "删除")
            && !self.allowed_sids.is_empty()
    }

    /// Automatic-elevation mode: no admin account/password and no helper task. The global
    /// SYSTEM task launches as an allowed logged-on user: an administrator gets their
    /// existing elevated token; a standard user gets a one-off S4U admin token.
    pub fn standard(&self) -> bool {
        self.mode.eq_ignore_ascii_case("standard")
    }

    pub fn is_password(&self) -> bool {
        self.mode.eq_ignore_ascii_case("password")
    }
    pub fn record_dir(&self) -> PathBuf {
        records_dir().join(&self.name)
    }
    /// This record's capability key file (`runtime\keys\<记录名>.key`).
    pub fn key_path(&self) -> PathBuf {
        key_path(&self.name)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    #[default]
    Auto,
    Light,
    Dark,
}

impl ThemeMode {
    pub fn from_value(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "light" => Some(Self::Light),
            "dark" => Some(Self::Dark),
            _ => None,
        }
    }
}

// A malformed display preference must never prevent loading valid task records.
fn read_theme<'de, D: serde::Deserializer<'de>>(d: D) -> Result<ThemeMode, D::Error> {
    let value = serde_json::Value::deserialize(d)?;
    Ok(value
        .as_str()
        .and_then(ThemeMode::from_value)
        .unwrap_or_default())
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowLayout {
    pub width: u32,
    pub height: u32,
    pub maximized: bool,
}

fn read_window<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<WindowLayout>, D::Error> {
    let value = serde_json::Value::deserialize(d)?;
    Ok(serde_json::from_value::<WindowLayout>(value)
        .ok()
        .filter(|w| w.width > 0 && w.height > 0))
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Store {
    pub version: u32,
    #[serde(default, deserialize_with = "read_theme")]
    pub theme: ThemeMode,
    #[serde(default, deserialize_with = "read_window", skip_serializing_if = "Option::is_none")]
    pub window: Option<WindowLayout>,
    pub records: Vec<Record>,
    #[serde(skip)]
    pub loaded: Option<String>,
}

impl Default for Store {
    fn default() -> Self {
        Store {
            version: STORE_FORMAT,
            theme: ThemeMode::Auto,
            window: None,
            records: Vec::new(),
            loaded: None,
        }
    }
}

impl Store {
    pub fn load() -> Result<Store, String> {
        let p = store_path();
        if p.try_exists().map_err(err)? {
            guard_path(&p)?;
            ensure_private_file(&p)?;
        }
        match read_primary(&p) {
            Ok(Some(text)) => parse(text),
            Ok(None) => {
                let has_data = |dir: PathBuf| -> Result<bool, String> {
                    guard_path(&dir)?;
                    Ok(dir.try_exists().map_err(err)?
                        && fs::read_dir(dir).map_err(err)?.next().is_some())
                };
                if p.with_extension("json.bak").try_exists().map_err(err)?
                    || has_data(records_dir())?
                    || has_data(runtime_root())?
                {
                    Err("主清单缺失，检测到既有数据。请核对备份。".into())
                } else {
                    Ok(Self::default())
                }
            }
            Err(e) => Err(e),
        }
    }

    pub fn check_unchanged(&self) -> Result<(), String> {
        self.check_unchanged_at(&store_path())
    }

    /// Update only changed display preferences. Preserve unfamiliar record fields and
    /// the last recovery snapshot, even while a record has a pending operation.
    pub fn save_preferences(
        &mut self,
        mode: ThemeMode,
        window: Option<WindowLayout>,
    ) -> Result<(), String> {
        let window = window.or(self.window);
        if self.theme == mode && self.window == window {
            return Ok(());
        }
        self.validate()?;
        crate::ops::check_layout()?;
        self.check_unchanged()?;
        let mut json: serde_json::Value = match self.loaded.as_deref() {
            Some(text) => serde_json::from_str(text.strip_prefix('\u{feff}').unwrap_or(text))
                .map_err(err)?,
            None => serde_json::to_value(&*self).map_err(err)?,
        };
        if self.theme != mode {
            json["theme"] = serde_json::to_value(mode).map_err(err)?;
        }
        if self.window != window {
            json["window"] = serde_json::to_value(window).map_err(err)?;
        }
        let new = serde_json::to_string_pretty(&json).map_err(err)?;
        let path = store_path();
        write_atomic_prepared(&path, new.as_bytes(), |tmp| {
            // This file contains launch keys. Make it private while it is still empty.
            ensure_private_file(tmp)?;
            self.check_unchanged_at(&path)
        })?;
        self.theme = mode;
        self.window = window;
        self.loaded = Some(new);
        Ok(())
    }

    fn check_unchanged_at(&self, path: &Path) -> Result<(), String> {
        if read_primary(path)? != self.loaded {
            return Err(
                "清单已在外部变化，请保留输入并核对磁盘上的记录，再还原修改以重新加载".into(),
            );
        }
        Ok(())
    }

    pub fn name_problem(&self, name: &str, except: Option<&str>) -> Option<&'static str> {
        name_error(name).or_else(|| {
            let key = name.to_uppercase();
            self.records
                .iter()
                .any(|r| {
                    Some(r.id.as_str()) != except
                        && (r.name.to_uppercase() == key || r.rename_to.to_uppercase() == key)
                })
                .then_some("记录名称已被占用，请更换名称")
        })
    }
    pub fn save(&mut self) -> Result<(), String> {
        self.validate()?;
        commit(&store_path(), self)?;
        let p = store_path();
        ensure_private_file(&p)?;
        let bak = p.with_extension("json.bak");
        if bak.try_exists().map_err(err)? {
            ensure_private_file(&bak)?;
        }
        Ok(())
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.version != STORE_FORMAT {
            return Err("无法识别的清单版本".into());
        }
        let global_task = global_game_task();
        let mut names = std::collections::HashSet::new();
        let mut ids = std::collections::HashSet::new();
        for rec in &self.records {
            if let Some(reason) = name_error(&rec.name) {
                return Err(reason.into());
            }
            if !names.insert(rec.name.to_uppercase()) {
                return Err("记录名称重复".into());
            }
            if !rec.rename_to.is_empty()
                && (name_error(&rec.rename_to).is_some()
                    || !matches!(
                        rec.pending
                            .strip_prefix("密码轮换/")
                            .unwrap_or(&rec.pending),
                        "更新" | "策略更新"
                    )
                    || (rec.rename_to.to_uppercase() != rec.name.to_uppercase()
                        && !names.insert(rec.rename_to.to_uppercase())))
            {
                return Err("改名目标无效或与其他记录重名".into());
            }
            let id = &rec.id;
            let good_id = id.len() >= 2
                && id.len() <= 32
                && id.starts_with('r')
                && id[1..].bytes().all(|b| b.is_ascii_hexdigit());
            let key_ok = valid_launch_key(&rec.launch_key);
            let standard = rec.standard();
            if standard {
                let ok = rec.helper_task.is_empty()
                    && !rec.admin_created_by_tool
                    && rec.admin_account.is_empty()
                    && rec.admin_sid.is_empty()
                    && !rec.allowed_users.is_empty()
                    && rec.allowed_sids.len() == rec.allowed_users.len()
                    && rec.allowed_sids.iter().all(|s| sid_ok(s))
                    && rec.allowed_users.iter().all(|u| valid_account(u))
                    && rec.game_task.eq_ignore_ascii_case(&global_task)
                    && rec.pending != "密码轮换"
                    && !rec.pending.starts_with("密码轮换/");
                if !good_id
                    || !ids.insert(id.to_ascii_lowercase())
                    || !key_ok
                    || !ok
                    || !(matches!(
                        rec.pending.as_str(),
                        "" | "创建" | "删除" | "更新" | "修复" | "任务重建"
                    ))
                {
                    return Err(format!(
                        "记录 {:?} 的标识、模式、账户或任务字段异常，拒绝写入",
                        id
                    ));
                }
                continue;
            }
            // A newly managed account can lack its SID only before creation
            // completes or during cleanup of that interrupted creation.
            let valid_binding = if rec.admin_sid.is_empty() {
                rec.admin_created_by_tool
                    && matches!(rec.pending.as_str(), "创建" | "删除")
                    && rec.allowed_sids.is_empty()
            } else {
                sid_ok(&rec.admin_sid)
                    && rec.allowed_sids.len() == rec.allowed_users.len()
                    && rec.allowed_sids.iter().all(|s| sid_ok(s))
            };
            if !good_id
                || !valid_binding
                || !ids.insert(id.to_ascii_lowercase())
                || !key_ok
                || !rec.mode.eq_ignore_ascii_case("password")
                || helper_task_name(id) != rec.helper_task
                || !rec.game_task.eq_ignore_ascii_case(&global_task)
                || !valid_account(&rec.admin_account)
                || rec.allowed_users.iter().any(|u| !valid_account(u))
                || !(matches!(
                    rec.pending.as_str(),
                    "" | "创建" | "删除" | "更新" | "策略更新" | "修复" | "任务重建"
                ) || (rec.admin_created_by_tool && rec.rotation_resume().is_some()))
            {
                return Err(format!(
                    "记录 {:?} 的标识、模式、账户或任务字段异常，拒绝写入",
                    id
                ));
            }
        }
        Ok(())
    }

    /// Persist a prospective state before exposing it to the UI.
    pub fn replace(&mut self, next: Vec<Record>) -> Result<(), String> {
        let mut staged = self.clone();
        staged.records = next;
        staged.save()?;
        *self = staged;
        Ok(())
    }
    pub fn put(&mut self, rec: Record) -> Result<(), String> {
        let mut next = self.records.clone();
        if let Some(i) = self.find(&rec.id) {
            next[i] = rec
        } else {
            next.push(rec)
        }
        self.replace(next)
    }
    pub fn forget(&mut self, id: &str) -> Result<(), String> {
        let mut next = self.records.clone();
        next.retain(|r| r.id != id);
        self.replace(next)
    }

    pub fn find(&self, id: &str) -> Option<usize> {
        self.records.iter().position(|r| r.id == id)
    }

    /// How many other records reference this admin account name (case-insensitive).
    pub fn ref_count_admin_except(&self, account: &str, except_id: &str) -> usize {
        self.admin_references(account, except_id).count()
    }

    pub fn admin_references<'a>(
        &'a self,
        account: &'a str,
        except_id: &'a str,
    ) -> impl Iterator<Item = &'a Record> {
        let sid = self
            .find(except_id)
            .map(|i| self.records[i].admin_sid.as_str())
            .unwrap_or("");
        self.records.iter().filter(move |r| {
            !account.is_empty()
                && r.id != except_id
                && !r.standard()
                && (r.admin_account.eq_ignore_ascii_case(account)
                    || r.allowed_users
                        .iter()
                        .any(|n| n.eq_ignore_ascii_case(account))
                    || (!sid.is_empty()
                        && (r.admin_sid == sid || r.allowed_sids.iter().any(|s| s == sid))))
        })
    }
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn now_string() -> String {
    format!("{}", now_unix())
}

/// Generate a short ASCII record id (safe for task names / directory names).
pub fn new_record_id(store: &Store) -> String {
    let mut r = [0u8; 4];
    crate::ffi::random_bytes(&mut r);
    for _ in 0..10 {
        let id = format!(
            "r{:x}{}",
            now_unix() & 0xFFFFF,
            r.iter().map(|b| format!("{:02x}", b)).collect::<String>()
        );
        if store.find(&id).is_none() {
            return id;
        }
        crate::ffi::random_bytes(&mut r);
    }
    format!("r{}", now_unix())
}

#[cfg(test)]
#[allow(dead_code)]
pub fn ensure_dirs() -> Result<(), String> {
    for d in [records_dir(), runtime_root(), keys_dir()] {
        std::fs::create_dir_all(&d).map_err(|e| format!("mkdir '{}': {}", d.display(), e))?;
    }
    Ok(())
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
pub fn valid_text(s: &str) -> bool {
    !s.trim().is_empty() && !s.chars().any(char::is_control)
}
fn valid_account(s: &str) -> bool {
    valid_text(s) && !s.contains(['\\', '/', '"'])
}
fn sid_ok(s: &str) -> bool {
    s.starts_with("S-1-")
        && s[4..]
            .split('-')
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

pub fn guard_path(p: &Path) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    match fs::symlink_metadata(p) {
        Ok(m) if m.file_attributes() & 0x400 != 0 => {
            Err(format!("拒绝处理重解析点 {}", p.display()))
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {}", p.display(), e)),
    }
}
fn read_primary(p: &Path) -> Result<Option<String>, String> {
    guard_path(p)?;
    match fs::read_to_string(p) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("读取 {} 失败：{}", p.display(), e)),
    }
}
fn parse(text: String) -> Result<Store, String> {
    // Parse a single Windows UTF-8 signature, retaining exact bytes for backup and conflict checks.
    let json = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut s: Store = serde_json::from_str(json).map_err(|e| format!("清单解析失败：{}", e))?;
    s.validate()?;
    s.loaded = Some(text);
    Ok(s)
}

pub fn write_atomic(p: &Path, bytes: &[u8]) -> Result<(), String> {
    write_atomic_prepared(p, bytes, |_| Ok(()))
}
fn write_atomic_prepared(
    p: &Path,
    bytes: &[u8],
    prepare: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), String> {
    guard_path(p)?;
    let tmp = p.with_extension(format!("tmp-{}-{}", std::process::id(), now_unix()));
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp)
        .map_err(err)?;
    let result = prepare(&tmp)
        .and_then(|_| f.write_all(bytes).map_err(err))
        .and_then(|_| f.sync_all().map_err(err));
    drop(f);
    result
        .and_then(|_| fs::rename(&tmp, p).map_err(err))
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("保存 {} 失败：{}", p.display(), e)
        })
}
fn commit(p: &Path, s: &mut Store) -> Result<(), String> {
    s.check_unchanged_at(p)?;
    let new = serde_json::to_string_pretty(s).map_err(err)?;
    if let Some(old) = &s.loaded {
        let prior = parse(old.clone())?;
        // Keep the last stable snapshot throughout a multi-step operation.
        if prior.records.iter().all(|r| r.pending.is_empty()) {
            write_atomic(&p.with_extension("json.bak"), old.as_bytes())?;
        }
    }
    write_atomic(p, new.as_bytes())?;
    s.loaded = Some(new);
    Ok(())
}

pub fn backup() -> Result<Store, String> {
    let p = store_path().with_extension("json.bak");
    guard_path(&p)?;
    ensure_private_file(&p)?;
    parse(read_primary(&p)?.ok_or("无备份")?)
}

/// Tighten a store file to private (admin/SYSTEM read+write only) and verify it.
fn ensure_private_file(p: &Path) -> Result<(), String> {
    if uacalm_runtime::util::verify_private_file(p).is_ok() {
        return Ok(());
    }
    crate::ops::harden_private_file(p)?;
    uacalm_runtime::util::verify_private_file(p)
}
pub fn recover() -> Result<(), String> {
    if Store::load().is_ok() {
        return Err("当前主清单有效，请核对记录".into());
    }
    let s = backup()?;
    let p = store_path();
    guard_path(&p)?;
    if p.try_exists().map_err(err)? {
        let archive = p.with_extension(format!("json.bad-{}", now_unix()));
        if archive.try_exists().map_err(err)? {
            return Err("归档文件已存在，请稍后再试".into());
        }
        write_atomic(&archive, &fs::read(&p).map_err(err)?)?;
        ensure_private_file(&archive)?;
    }
    write_atomic(&p, s.loaded.unwrap().as_bytes())?;
    ensure_private_file(&p)
}

/// Cross-session exclusive writer lock backed by a named kernel mutex. The name is a fixed
/// prefix (`Global\UACalm-Writer-`) plus the installation path hash, so two manager
/// processes for the same installation conflict regardless of Windows session, while
/// different installation directories stay independent. No lock file is created or held.
pub struct WriterLock {
    handle: isize,
    #[allow(dead_code)]
    name: String,
}
impl Drop for WriterLock {
    fn drop(&mut self) {
        unsafe {
            uacalm_runtime::win::CloseHandle(self.handle as crate::ffi::HANDLE);
        }
    }
}

pub fn writer_lock_name() -> String {
    let task = global_game_task();
    let hash = task
        .strip_prefix("Elevate-Game-")
        .unwrap_or(task.as_str());
    format!("Global\\UACalm-Writer-{hash}")
}

pub fn writer_lock() -> Result<WriterLock, String> {
    lock_named(&writer_lock_name())
}

fn lock_named(name: &str) -> Result<WriterLock, String> {
    const ERROR_ALREADY_EXISTS: u32 = 183;
    let wname = crate::ffi::wide(name);
    let handle = unsafe { crate::ffi::CreateMutexW(std::ptr::null_mut(), 0, wname.as_ptr()) };
    if handle.is_null() {
        return Err(format!(
            "无法创建管理端全局锁 '{}': {}",
            name,
            std::io::Error::last_os_error()
        ));
    }
    let last = unsafe { uacalm_runtime::win::GetLastError() };
    if last == ERROR_ALREADY_EXISTS {
        unsafe {
            uacalm_runtime::win::CloseHandle(handle);
        }
        return Err(format!(
            "已有另一个管理端在运行：该安装目录的全局锁 '{}' 已被占用，请关闭其他管理端。",
            name
        ));
    }
    Ok(WriterLock {
        handle: handle as isize,
        name: name.to_string(),
    })
}
#[cfg(test)]
pub(crate) fn test_record(id: &str, name: &str, account: &str) -> Record {
    Record {
        id: id.into(),
        name: name.into(),
        rename_to: String::new(),
        admin_account: account.into(),
        admin_sid: "S-1-5-21-10".into(),
        allowed_sids: vec![],
        pending: String::new(),
        remove_profile: false,
        admin_created_by_tool: false,
        allowed_users: vec![],
        helper_task: helper_task_name(id),
        game_task: global_game_task(),
        mode: "password".into(),
        created_at: "1700000000".into(),
        launch_key: "ab".repeat(32),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Record {
        test_record("r123", "测试", "alice")
    }
    #[test]
    fn reject_invalid_manifest() {
        for s in ["{}", "null", r#"{"version":2,"records":[]}"#, "{"] {
            assert!(parse(s.into()).is_err())
        }
        let mut s = Store::default();
        s.records.push(sample());
        assert!(s.validate().is_ok());
        s.records.push(sample());
        assert!(s.validate().is_err());
        s.records.pop();
        s.records[0].id = "../x".into();
        assert!(s.validate().is_err());
        s.records[0] = sample();
        s.records[0].name = "a\nb".into();
        assert!(s.validate().is_err());
    }
    #[test]
    fn exclusive_lock() {
        let name = format!(
            "Local\\UACalm-Test-{}-{}",
            std::process::id(),
            now_unix()
        );
        let held = lock_named(&name).unwrap();
        assert!(lock_named(&name).is_err());
        drop(held);
        let again = lock_named(&name).unwrap();
        drop(again);
        let again = lock_named(&name).unwrap();
        drop(again);
    }
    #[test]
    fn referenced_admin_is_preserved() {
        let mut a = sample();
        a.admin_sid = "S-1-5-21-1".into();
        let mut b = sample();
        b.id = "r999".into();
        b.admin_account = "bob".into();
        b.allowed_sids.push(a.admin_sid.clone());
        let s = Store {
            records: vec![a, b],
            ..Default::default()
        };
        assert_eq!(s.ref_count_admin_except("alice", "r123"), 1);
    }
    #[test]
    fn recoverable_write_error() {
        let dir = std::env::temp_dir().join(format!("elev-write-failure-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let p = dir.join("records.json");
        let mut s = Store::default();
        commit(&p, &mut s).unwrap();
        let stable = s.loaded.clone();
        let bak = p.with_extension("json.bak");
        fs::create_dir(&bak).unwrap();
        s.records.push(sample());
        assert!(commit(&p, &mut s).is_err());
        assert_eq!(s.loaded, stable);
        assert_eq!(read_primary(&p).unwrap(), stable);
        fs::remove_dir(bak).unwrap();
        fs::remove_file(p).unwrap();
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn replacement_blocked_by_reader_is_retryable() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = std::env::temp_dir().join(format!(
            "store-sharing-{}-{}",
            std::process::id(),
            now_unix()
        ));
        fs::create_dir(&dir).unwrap();
        let p = dir.join("records.json");
        let mut s = Store::default();
        commit(&p, &mut s).unwrap();
        let original = s.loaded.clone();
        // Permit reads but deny replacement while a Windows consumer holds the file.
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&p)
            .unwrap();
        s.records.push(sample());
        assert!(commit(&p, &mut s).is_err());
        assert_eq!(s.loaded, original);
        assert_eq!(read_primary(&p).unwrap(), original);
        assert!(!fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().contains(".tmp-")));
        drop(reader);
        commit(&p, &mut s).unwrap();
        assert_eq!(
            parse(fs::read_to_string(&p).unwrap())
                .unwrap()
                .records
                .len(),
            1
        );
        assert_eq!(
            read_primary(&p.with_extension("json.bak")).unwrap(),
            original
        );
        fs::remove_file(p.with_extension("json.bak")).unwrap();
        fs::remove_file(p).unwrap();
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn stable_backup_and_conflicts() {
        let p = std::env::temp_dir().join(format!(
            "elev-store-{}-{}.json",
            std::process::id(),
            now_unix()
        ));
        let mut s = Store::default();
        commit(&p, &mut s).unwrap();
        let mut stale = s.clone();
        let mut rec = sample();
        rec.pending = "创建".into();
        s.records.push(rec);
        commit(&p, &mut s).unwrap();
        assert!(commit(&p, &mut stale).is_err());
        s.records[0].pending.clear();
        commit(&p, &mut s).unwrap();
        let bak = p.with_extension("json.bak");
        assert_eq!(read_primary(&bak).unwrap(), stale.loaded);
        fs::write(&p, "{").unwrap();
        assert!(commit(&p, &mut s).is_err());
        assert_eq!(fs::read_to_string(&p).unwrap(), "{");
        fs::remove_file(p).unwrap();
        fs::remove_file(bak).unwrap();
    }
}

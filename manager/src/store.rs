//! Manager data store. There is no fixed install location: everything is relative to the
//! directory that holds `ElevatorManager.exe`.
//!
//!   <program dir>\
//!       ElevatorManager.exe   (single portable exe; the three runtime exes are embedded)
//!       records.json          (this store)
//!       records\<id>\         (one per record; manager releases the runtime exes here)
//!
//! The program directory must be admin-only writable; `ops::ensure_layout` checks it.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use session_launcher::record::RecordConfig;

/// Directory containing the running manager executable (verbatim prefix stripped).
pub fn root() -> PathBuf {
    let dir = std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::canonicalize(&p).ok().or(Some(p)))
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    PathBuf::from(session_launcher::util::display_path(&dir))
}
pub fn records_dir() -> PathBuf {
    root().join("records")
}
pub fn store_path() -> PathBuf {
    root().join("records.json")
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Record {
    pub id: String,
    pub name: String,
    pub admin_account: String,
    #[serde(default)]
    pub admin_created_by_tool: bool,
    #[serde(default)]
    pub allowed_users: Vec<String>,
    #[serde(default)]
    pub deny_interactive: bool,
    #[serde(default)]
    pub deny_network: bool,
    #[serde(default)]
    pub deny_remote_interactive: bool,
    #[serde(default)]
    pub deny_service: bool,
    #[serde(default)]
    pub hide_from_logon: bool,
    pub helper_task: String,
    pub game_task: String,
    /// "password" (dedicated admin account, two tasks) or "interactive" (single interactive
    /// task, the logged-on admin user's own elevated token is used).
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub created_at: String,
}

fn default_mode() -> String {
    "password".to_string()
}

impl Record {
    pub fn interactive(&self) -> bool {
        self.mode.eq_ignore_ascii_case("interactive")
    }
    pub fn record_dir(&self) -> PathBuf {
        records_dir().join(&self.id)
    }
    pub fn target_dir(&self) -> PathBuf {
        self.record_dir().join("启动目标")
    }
    pub fn config(&self) -> RecordConfig {
        RecordConfig {
            id: self.id.clone(),
            name: self.name.clone(),
            admin_account: self.admin_account.clone(),
            helper_task: self.helper_task.clone(),
            game_task: self.game_task.clone(),
            mode: if self.mode.is_empty() {
                "password".to_string()
            } else {
                self.mode.clone()
            },
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Store {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub records: Vec<Record>,
}

fn default_version() -> u32 {
    1
}

impl Default for Store {
    fn default() -> Self {
        Store { version: 1, records: Vec::new() }
    }
}

impl Store {
    pub fn load() -> Result<Store, String> {
        let p = store_path();
        if !p.exists() {
            return Ok(Store::default());
        }
        let text = std::fs::read_to_string(&p).map_err(|e| format!("read '{}': {}", p.display(), e))?;
        serde_json::from_str(&text).map_err(|e| format!("parse '{}': {}", p.display(), e))
    }

    pub fn save(&self) -> Result<(), String> {
        let p = store_path();
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).map_err(|e| format!("mkdir '{}': {}", d.display(), e))?;
        }
        let text = serde_json::to_string_pretty(self).map_err(|e| format!("serialize: {}", e))?;
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, text).map_err(|e| format!("write '{}': {}", tmp.display(), e))?;
        if p.exists() {
            let _ = std::fs::copy(&p, p.with_extension("json.bak"));
        }
        std::fs::rename(&tmp, &p).map_err(|e| format!("replace '{}': {}", p.display(), e))?;
        Ok(())
    }

    pub fn find(&self, id: &str) -> Option<usize> {
        self.records.iter().position(|r| r.id == id)
    }

    /// How many other records reference this admin account name (case-insensitive).
    pub fn ref_count_admin_except(&self, account: &str, except_id: &str) -> usize {
        self.records
            .iter()
            .filter(|r| r.id != except_id && r.admin_account.eq_ignore_ascii_case(account))
            .count()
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
        if store.find(&id).is_none() && !records_dir().join(&id).exists() {
            return id;
        }
        crate::ffi::random_bytes(&mut r);
    }
    format!("r{}", now_unix())
}

pub fn task_names(id: &str) -> (String, String) {
    (format!("Elevate-{}-Helper", id), format!("Elevate-{}-Game", id))
}

pub fn ensure_dirs() -> Result<(), String> {
    let d = records_dir();
    std::fs::create_dir_all(&d).map_err(|e| format!("mkdir '{}': {}", d.display(), e))?;
    Ok(())
}

pub fn path_is_under(base: &Path, child: &Path) -> bool {
    let b: Vec<String> = base
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    let c: Vec<String> = child
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    c.len() > b.len() && b.iter().zip(c.iter()).all(|(x, y)| x == y)
}

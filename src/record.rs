//! Per-record configuration (`<id>.ini`) read by the three shared runtime executables.
//!
//! One runtime is shared by every record:
//!
//!   <program dir>\
//!       runtime\
//!           SessionLauncher.exe / LauncherHelper.exe / SessionTrigger.exe
//!           records\<id>.ini        per-record configuration (this file's subject)
//!       records\<name>\             user-supplied target files
//!
//!   * `mode=password`    (default) dedicated local admin account + stored-password task A
//!                        (LauncherHelper) + SYSTEM task B (SessionLauncher /admin /task);
//!   * `mode=interactive` single interactive user task (SessionLauncher /self), target is
//!                        launched directly with the user's own elevated token; `helper_task`
//!                        is empty/unused;
//!   * `mode=standard`    SYSTEM task B + one-off S4U admin token for the logged-on user
//!                        (must be in `allowed_sids`).
//!
//! The runtime checks the shared runtime directory and binds the config to the record id it
//! was asked for.
use std::path::{Path, PathBuf};

/// Directory under `runtime\` holding one `<id>.ini` per record.
pub const RECORD_CONFIG_DIR: &str = "records";

/// Validate a record id (also used as the config file stem): `r` + 1..=31 hex digits.
pub fn record_id_error(id: &str) -> Option<&'static str> {
    if id.len() < 2 || id.len() > 32 {
        return Some("记录 ID 长度无效");
    }
    if !id.starts_with('r') || !id[1..].bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some("记录 ID 格式无效");
    }
    None
}

/// Path of a record's configuration file under `runtime\`.
pub fn config_path(runtime: &Path, id: &str) -> PathBuf {
    runtime.join(RECORD_CONFIG_DIR).join(format!("{}.ini", id))
}

/// A single Win32 directory component, also safe to round-trip in record.ini.
pub fn name_error(name: &str) -> Option<&'static str> {
    if name.trim().is_empty() {
        return Some("请填写记录名称");
    }
    if name.trim() != name || name.ends_with('.') {
        return Some("名称首尾不能有空格，也不能以句点结尾");
    }
    if name
        .chars()
        .any(|c| c.is_control() || r#"\/:*?"<>|"#.contains(c))
    {
        return Some(r#"名称不能含控制字符或 \ / : * ? " < > |"#);
    }
    if name.encode_utf16().count() > 255 {
        return Some("记录名称过长，请缩短后再试");
    }
    let base = name
        .split('.')
        .next()
        .unwrap()
        .trim_end()
        .to_ascii_uppercase();
    if matches!(
        base.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) || base
        .strip_prefix("COM")
        .or_else(|| base.strip_prefix("LPT"))
        .is_some_and(|s| {
            matches!(
                s,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    {
        return Some("这是 Windows 保留的设备名，请更换记录名称");
    }
    None
}

pub const MODE_PASSWORD: &str = "password";
pub const MODE_INTERACTIVE: &str = "interactive";
pub const MODE_STANDARD: &str = "standard";

#[derive(Clone, Debug)]
pub struct RecordConfig {
    pub id: String,
    pub name: String,
    /// Dedicated / existing admin account that owns the elevated token (or, in interactive
    /// mode, the logged-on admin account whose elevated token runs the target).
    pub admin_account: String,
    /// Scheduled task that starts LauncherHelper.exe on demand (password mode only).
    pub helper_task: String,
    /// SYSTEM scheduled task (password mode) or the single interactive task (interactive mode)
    /// that SessionTrigger asks Task Scheduler to run.
    pub game_task: String,
    /// `password`, `interactive` or `standard`.
    pub mode: String,
    /// Standard mode: SIDs of the allowed standard users (who may have this record's target
    /// started elevated as themselves with Administrators added to a one-off S4U logon token).
    pub allowed_sids: Vec<String>,
}

impl RecordConfig {
    pub fn is_interactive(&self) -> bool {
        self.mode.eq_ignore_ascii_case(MODE_INTERACTIVE)
    }

    pub fn is_standard(&self) -> bool {
        self.mode.eq_ignore_ascii_case(MODE_STANDARD)
    }

    /// Parse a simple `key=value` file (UTF-8, `#` comments, unknown keys ignored).
    /// Missing keys stay empty/default; `load` rejects incomplete configs.
    pub fn parse(s: &str) -> RecordConfig {
        let mut c = RecordConfig {
            id: String::new(),
            name: String::new(),
            admin_account: String::new(),
            helper_task: String::new(),
            game_task: String::new(),
            mode: MODE_PASSWORD.to_string(),
            allowed_sids: Vec::new(),
        };
        for line in s.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let v = v.trim().to_string();
            match k.trim() {
                "id" if !v.is_empty() => c.id = v,
                "name" if !v.is_empty() => c.name = v,
                "admin_account" if !v.is_empty() => c.admin_account = v,
                "helper_task" if !v.is_empty() => c.helper_task = v,
                "game_task" if !v.is_empty() => c.game_task = v,
                "mode" if !v.is_empty() => c.mode = v,
                "allowed_sids" => {
                    c.allowed_sids = v
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
                _ => {}
            }
        }
        c
    }

    pub fn to_ini(&self) -> String {
        let mut out = format!(
            "id={}\nname={}\nmode={}\nadmin_account={}\nhelper_task={}\ngame_task={}\n",
            self.id, self.name, self.mode, self.admin_account, self.helper_task, self.game_task
        );
        if !self.allowed_sids.is_empty() {
            out.push_str(&format!("allowed_sids={}\n", self.allowed_sids.join(",")));
        }
        out
    }

    pub fn load(path: &Path) -> Result<RecordConfig, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read '{}': {}", path.display(), e))?;
        let c = RecordConfig::parse(&text);
        if !c.mode.eq_ignore_ascii_case(MODE_PASSWORD)
            && !c.mode.eq_ignore_ascii_case(MODE_INTERACTIVE)
            && !c.mode.eq_ignore_ascii_case(MODE_STANDARD)
        {
            return Err(format!(
                "'{}' has unknown mode '{}' (expected '{}', '{}' or '{}')",
                path.display(),
                c.mode,
                MODE_PASSWORD,
                MODE_INTERACTIVE,
                MODE_STANDARD
            ));
        }
        let interactive = c.is_interactive();
        let standard = c.is_standard();
        let mut missing = Vec::new();
        if c.id.is_empty() {
            missing.push("id");
        }
        if c.name.is_empty() {
            missing.push("name");
        }
        if !standard && c.admin_account.is_empty() {
            missing.push("admin_account");
        }
        if !interactive && !standard && c.helper_task.is_empty() {
            missing.push("helper_task");
        }
        if c.game_task.is_empty() {
            missing.push("game_task");
        }
        if standard && c.allowed_sids.is_empty() {
            missing.push("allowed_sids");
        }
        if !missing.is_empty() {
            return Err(format!(
                "'{}' is incomplete (missing: {}) — create the record with ElevatorManager.exe",
                path.display(),
                missing.join(", ")
            ));
        }
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ini_roundtrip_and_mode_default() {
        let c = RecordConfig::parse("id=r1\nname=n\nadmin_account=u\nhelper_task=h\ngame_task=g\n");
        assert_eq!(c.mode, MODE_PASSWORD);
        assert!(!c.is_interactive());
        let c2 = RecordConfig::parse(&c.to_ini());
        assert_eq!(c2.mode, MODE_PASSWORD);
        assert_eq!(c2.helper_task, "h");

        let i =
            RecordConfig::parse("id=r2\nname=n\nmode=interactive\nadmin_account=u\ngame_task=g\n");
        assert!(i.is_interactive());
        assert!(i.helper_task.is_empty());
        let i2 = RecordConfig::parse(&i.to_ini());
        assert!(i2.is_interactive());
        assert_eq!(i2.game_task, "g");
    }

    #[test]
    fn standard_mode_ini_roundtrip() {
        let text = "id=r3\nname=n\nmode=standard\ngame_task=g\nallowed_sids=S-1-5-21-1-1001,S-1-5-21-1-1002\n";
        let c = RecordConfig::parse(text);
        assert!(c.is_standard());
        assert!(!c.is_interactive());
        assert!(c.admin_account.is_empty());
        assert!(c.helper_task.is_empty());
        assert_eq!(c.allowed_sids.len(), 2);
        let back = RecordConfig::parse(&c.to_ini());
        assert!(back.is_standard());
        assert_eq!(back.allowed_sids, c.allowed_sids);
        // load() accepts a complete standard config and rejects one without allowed_sids
        let dir = std::env::temp_dir().join(format!("sl-rec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = config_path(&dir, "r3");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, c.to_ini()).unwrap();
        assert!(RecordConfig::load(&p).is_ok());
        std::fs::write(&p, "id=r3\nname=n\nmode=standard\ngame_task=g\n").unwrap();
        assert!(RecordConfig::load(&p).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_ids_are_strict() {
        assert!(record_id_error("r1a2b3c4").is_none());
        assert!(record_id_error("r1").is_none());
        for bad in ["", "r", "x1234", "r123g", "r../x", "r12/34", "R1234"] {
            assert!(record_id_error(bad).is_some(), "{bad}");
        }
        let p = config_path(Path::new(r"C://app//runtime"), "r1a2b3c4");
        assert_eq!(p, Path::new(r"C://app//runtime//records//r1a2b3c4.ini"));
    }
}

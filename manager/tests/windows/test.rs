//! Windows integration tests for library I/O. No tasks, account changes or token operations.
#![cfg(test)]
#![forbid(unsafe_code)]
use session_launcher::{
    com,
    record::{self, RecordEntry, StoreFile},
    util,
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

struct Temp(PathBuf);
impl Temp {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "数据检查 {name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        // Remove only known, regular fixture files, never recurse through a supplied path.
        for file in [
            record::STORE_FILE,
            "示例.lnk",
            "finished.txt",
            "session-launcher.log",
            "session-launcher.log.1",
            "session-launcher.log.2",
            "launcher-helper.log",
            "probe.exe",
        ] {
            let _ = fs::remove_file(self.0.join(file));
        }
        let _ = fs::remove_dir(self.0.join("指定 起始位置"));
        let _ = fs::remove_dir(&self.0);
    }
}
fn config(mode: &str) -> RecordEntry {
    let password = mode == record::MODE_PASSWORD;
    RecordEntry {
        id: "r123".into(),
        name: "文件 A = 校验".into(),
        admin_account: if password { "Example" } else { "" }.into(),
        admin_sid: if password { "S-1-5-21-101" } else { "" }.into(),
        allowed_users: vec!["Tester".into()],
        allowed_sids: vec!["S-1-5-21-102".into()],
        helper_task: if password { "Elevate-r123-Helper" } else { "" }.into(),
        game_task: record::global_game_task_for(Path::new(r"C:\Fixture")),
        mode: mode.into(),
        launch_key: "ab".repeat(32),
    }
}
fn manifest(entry: &RecordEntry) -> serde_json::Value {
    serde_json::json!({"version": record::STORE_FORMAT, "records": [entry]})
}
fn load_config(path: &Path) -> Result<RecordEntry, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let store = StoreFile::parse(&text)?;
    let rec = store.by_id("r123").ok_or("missing record")?;
    rec.validate()?;
    Ok(rec.clone())
}
fn check_marker(path: &Path, marker: &str) {
    let data = fs::read(path).unwrap();
    let wide: Vec<_> = marker.encode_utf16().flat_map(u16::to_le_bytes).collect();
    for search in [marker.as_bytes(), wide.as_slice()] {
        assert!(
            !data.windows(search.len()).any(|v| v == search),
            "test marker persisted in {}",
            path.display()
        );
    }
}
#[test]
fn shell_link_unicode_round_trip() {
    let tmp = Temp::new("链接");
    let file = tmp.0.join("示例.lnk");
    let target = std::env::current_exe().unwrap();
    let s = util::display_path(&file);
    let t = util::display_path(&target);
    let wd = util::display_path(&tmp.0);
    com::create_shortcut(&com::ShortcutSpec {
        lnk_path: &s,
        target: &t,
        args: "\"测试 参数\"",
        workdir: Some(&wd),
        icon_path: None,
        icon_index: 0,
        description: Some("仅解析"),
    })
    .unwrap();
    let link = com::resolve_shortcut(&s).unwrap();
    assert_eq!(
        fs::canonicalize(link.target).unwrap(),
        fs::canonicalize(target).unwrap()
    );
    assert_eq!(link.args, "\"测试 参数\"");
    assert_eq!(
        fs::canonicalize(link.workdir).unwrap(),
        fs::canonicalize(&tmp.0).unwrap()
    );
}
#[test]
fn incomplete_or_unknown_configs_rejected() {
    let tmp = Temp::new("格式");
    let path = tmp.0.join(record::STORE_FILE);
    for mode in [record::MODE_STANDARD, record::MODE_PASSWORD] {
        let good = manifest(&config(mode));
        fs::write(&path, good.to_string()).unwrap();
        assert_eq!(load_config(&path).unwrap().mode, mode);
        for field in [
            "id",
            "name",
            "mode",
            "game_task",
            "launch_key",
            "allowed_users",
            "allowed_sids",
            "admin_account",
            "admin_sid",
            "helper_task",
        ] {
            let mut broken = good.clone();
            let entry = &mut broken["records"][0];
            entry.as_object_mut().unwrap().remove(field).unwrap();
            fs::write(&path, broken.to_string()).unwrap();
            assert!(load_config(&path).is_err(), "{mode} / {field}");
        }
        if mode == record::MODE_STANDARD {
            for field in ["admin_account", "helper_task"] {
                let mut broken = good.clone();
                broken["records"][0][field] = "unexpected".into();
                fs::write(&path, broken.to_string()).unwrap();
                assert!(load_config(&path).is_err(), "{mode} / unexpected {field}");
            }
        }
    }
    fs::write(&path, manifest(&config("unknown")).to_string()).unwrap();
    assert!(load_config(&path).is_err());
    let mut old = manifest(&config(record::MODE_STANDARD));
    old["version"] = 2.into();
    fs::write(&path, old.to_string()).unwrap();
    assert!(load_config(&path).is_err());
}
#[test]
fn launch_key_file_matches_the_manifest() {
    let entry = config(record::MODE_STANDARD);
    let key = &entry.launch_key;
    let task = &entry.game_task;
    let parsed = util::parse_key_file(&format!("key={key}\r\ntask={task}\r\n")).unwrap();
    assert_eq!(parsed.key, *key);
    assert_eq!(parsed.task, *task);
    for invalid in [
        format!("task={task}"),
        format!("key={key}"),
        format!("key=bad\ntask={task}"),
        format!("key={key}\ntask=unexpected\\subtask"),
        format!("key={key}\ntask=Elevate-Game"),
        format!("key={key}\ntask=Elevate-r123-Game"),
    ] {
        assert!(util::parse_key_file(&invalid).is_err());
    }
}
// The only child entry point. It reads fixed fixture names and never runs a configured target.
#[test]
#[ignore = "started by the parent integration test"]
fn log_worker() {
    let root = util::exe_dir();
    assert!(root
        .canonicalize()
        .unwrap()
        .starts_with(std::env::temp_dir().canonicalize().unwrap()));
    assert_eq!(
        std::env::current_exe().unwrap().file_name().unwrap(),
        "probe.exe"
    );
    let cfg = load_config(&root.join(record::STORE_FILE)).unwrap();
    let expected = if std::env::var_os("FIXTURE_EXPLICIT_DIR").is_some() {
        root.join("指定 起始位置")
    } else {
        root.clone()
    };
    assert_eq!(
        std::env::current_dir().unwrap().canonicalize().unwrap(),
        expected.canonicalize().unwrap()
    );
    let marker = std::env::var("FIXTURE_MARKER").unwrap();
    assert!(!marker.is_empty());
    util::init_logger(cfg.is_standard());
    util::set_log_record(&cfg.id);
    util::helper_event(&cfg.id, true);
    for event in [
        "ERROR: rejected target",
        "ERROR: malformed",
        "ERROR:",
        "WARN:",
        "Shortcut",
        "Requested target",
        "Launching program",
        "unknown",
    ] {
        util::log(&format!("{event} {marker} {}", cfg.launch_key));
    }
    util::helper_event(&cfg.id, false);
    fs::write(
        root.join("finished.txt"),
        format!("{}|{}|{}", std::process::id(), cfg.mode, cfg.name),
    )
    .unwrap();
}
fn run_case(mode: &str, explicit: bool) {
    let tmp = Temp::new(mode);
    let root = &tmp.0;
    let config = config(mode);
    fs::write(root.join(record::STORE_FILE), manifest(&config).to_string()).unwrap();
    let exe = root.join("probe.exe");
    // Use a private copy so the real logger and rotation write only within this test directory.
    fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
    let log = root.join("session-launcher.log");
    fs::File::create(&log)
        .unwrap()
        .set_len(5 * 1024 * 1024)
        .unwrap();
    fs::write(root.join("session-launcher.log.1"), "previous").unwrap();
    fs::write(root.join("session-launcher.log.2"), "oldest").unwrap();
    use std::hash::BuildHasher;
    let marker = format!(
        "Synthetic-标记-{:016x}",
        std::collections::hash_map::RandomState::new().hash_one(42u32)
    );
    let mut command = Command::new(&exe);
    command.env_remove("FIXTURE_EXPLICIT_DIR");
    let workdir = if explicit {
        let dir = root.join("指定 起始位置");
        fs::create_dir(&dir).unwrap();
        command.env("FIXTURE_EXPLICIT_DIR", "1");
        Some(util::display_path(&dir))
    } else {
        None
    };
    let spec = util::LaunchSpec {
        exe: util::display_path(&exe.canonicalize().unwrap()),
        cmdline: Vec::new(),
        workdir,
    };
    let mut child = command
        .current_dir(spec.effective_workdir().unwrap())
        .args(["--exact", "log_worker", "--ignored", "--test-threads=1"])
        .env("FIXTURE_MARKER", &marker)
        .spawn()
        .unwrap();
    let pid = child.id();
    assert!(child.wait().unwrap().success());
    assert_eq!(
        fs::read_to_string(root.join("finished.txt")).unwrap(),
        format!("{}|{}|{}", pid, mode, config.name)
    );
    assert_eq!(
        fs::metadata(root.join("session-launcher.log.1"))
            .unwrap()
            .len(),
        5 * 1024 * 1024
    );
    assert_eq!(
        fs::read(root.join("session-launcher.log.2")).unwrap(),
        b"previous"
    );
    let events = fs::read_to_string(&log).unwrap();
    assert_eq!(
        events.lines().count(),
        if config.is_standard() { 7 } else { 4 }
    );
    assert!(events.contains("request.invalid") && events.contains("target.rejected"));
    assert_eq!(events.contains("shortcut.resolved"), config.is_standard());
    let helpers = fs::read_to_string(root.join("launcher-helper.log")).unwrap();
    assert!(helpers.contains("helper.start") && helpers.contains("helper.exit"));
    let suffix = format!("pid={pid} record={}", config.id);
    assert!(events
        .lines()
        .chain(helpers.lines())
        .all(|line| line.ends_with(&suffix)));
    assert!(!events.contains(&config.launch_key) && !helpers.contains(&config.launch_key));
    for file in fs::read_dir(root).unwrap() {
        let file = file.unwrap();
        if file.file_type().unwrap().is_file() && file.file_name() != "probe.exe" {
            check_marker(&file.path(), &marker);
        }
    }
}
#[test]
fn password_config_normal_log() {
    run_case(record::MODE_PASSWORD, false);
    run_case(record::MODE_PASSWORD, true);
}
#[test]
fn standard_config_debug_log() {
    run_case(record::MODE_STANDARD, false);
    run_case(record::MODE_STANDARD, true);
}

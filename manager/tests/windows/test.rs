//! Windows integration tests for library I/O. No tasks, account changes or token operations.
#![cfg(test)]
#![forbid(unsafe_code)]
use session_launcher::{com, record::RecordConfig, util};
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
            "test.ini",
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
        let _ = fs::remove_dir(&self.0);
    }
}
fn config(mode: &str) -> RecordConfig {
    RecordConfig {
        id: "r123".into(),
        name: "文件 A = 校验".into(),
        admin_account: "Example".into(),
        helper_task: if mode == "interactive" {
            String::new()
        } else {
            "sample-helper".into()
        },
        game_task: "sample-target".into(),
        mode: mode.into(),
    }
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
    let path = tmp.0.join("test.ini");
    for mode in ["interactive", "password"] {
        for field in ["id", "name", "admin_account", "game_task", "helper_task"] {
            if mode == "interactive" && field == "helper_task" {
                continue;
            }
            let broken = config(mode)
                .to_ini()
                .lines()
                .filter(|l| !l.starts_with(&format!("{field}=")))
                .collect::<Vec<_>>()
                .join("\n");
            fs::write(&path, broken).unwrap();
            assert!(RecordConfig::load(&path).is_err());
        }
    }
    fs::write(&path, config("unknown").to_ini()).unwrap();
    assert!(RecordConfig::load(&path).is_err());
}
// The only child entry point. It reads fixed fixture names and never runs a configured target.
#[test]
#[ignore = "started by the parent integration test"]
fn log_worker() {
    let root = util::exe_dir();
    assert_eq!(
        std::env::current_dir().unwrap().canonicalize().unwrap(),
        root.canonicalize().unwrap()
    );
    assert!(root
        .canonicalize()
        .unwrap()
        .starts_with(std::env::temp_dir().canonicalize().unwrap()));
    assert_eq!(
        std::env::current_exe().unwrap().file_name().unwrap(),
        "probe.exe"
    );
    let cfg = RecordConfig::load(&root.join("test.ini")).unwrap();
    let marker = std::env::var("FIXTURE_MARKER").unwrap();
    assert!(!marker.is_empty());
    util::init_logger(cfg.is_interactive());
    util::helper_event(true);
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
        util::log(&format!("{event} {marker}"));
    }
    util::helper_event(false);
    fs::write(
        root.join("finished.txt"),
        format!("{}|{}|{}", std::process::id(), cfg.mode, cfg.name),
    )
    .unwrap();
}
fn run_case(mode: &str) {
    let tmp = Temp::new(mode);
    let root = &tmp.0;
    let config = config(mode);
    fs::write(root.join("test.ini"), config.to_ini()).unwrap();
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
    let mut child = Command::new(exe)
        .current_dir(root)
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
        if config.is_interactive() { 7 } else { 4 }
    );
    assert!(events.contains("request.invalid") && events.contains("target.rejected"));
    assert_eq!(
        events.contains("shortcut.resolved"),
        config.is_interactive()
    );
    let helpers = fs::read_to_string(root.join("launcher-helper.log")).unwrap();
    assert!(helpers.contains("helper.start") && helpers.contains("helper.exit"));
    for file in fs::read_dir(root).unwrap().flatten() {
        if file.file_name() != "probe.exe" {
            check_marker(&file.path(), &marker);
        }
    }
}
#[test]
fn password_config_normal_log() {
    run_case("password");
}
#[test]
fn interactive_config_debug_log() {
    run_case("interactive");
}

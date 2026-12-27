//! Embeds the three runtime executables (SessionLauncher.exe / LauncherHelper.exe /
//! SessionTrigger.exe) into ElevatorManager.exe so the manager can release them into each
//! record directory by itself.
//!
//! Build order: the runtime binaries are a separate package in the same workspace, so they
//! must exist (and be up to date) in `target\release` BEFORE the manager is compiled:
//!
//!   cargo build --release --bins -p session-launcher
//!   cargo build --release -p elevator-manager
//!
//! The check below fails the build with that instruction if the binaries are missing or
//! older than the runtime sources.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::SystemTime;

const BINS: [(&str, &str, &str); 3] = [
    ("SESSION_LAUNCHER", "SessionLauncher.exe", "src/bin/session_launcher.rs"),
    ("LAUNCHER_HELPER", "LauncherHelper.exe", "src/bin/launcher_helper.rs"),
    ("SESSION_TRIGGER", "SessionTrigger.exe", "src/bin/session_trigger.rs"),
];

/// Sources shared by all three runtime binaries (the `session-launcher` library).
const LIB_SOURCES: [&str; 5] = [
    "src/lib.rs",
    "src/com.rs",
    "src/record.rs",
    "src/util.rs",
    "src/win.rs",
];

fn newest_mtime(paths: &[PathBuf]) -> SystemTime {
    let mut newest = SystemTime::UNIX_EPOCH;
    for p in paths {
        if let Ok(m) = std::fs::metadata(p).and_then(|m| m.modified()) {
            if m > newest {
                newest = m;
            }
        }
    }
    newest
}

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .expect("manager is inside the workspace root")
        .to_path_buf();
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));

    let target_dir = match std::env::var_os("CARGO_TARGET_DIR") {
        Some(v) => {
            let p = PathBuf::from(v);
            if p.is_absolute() {
                p
            } else {
                root.join(p)
            }
        }
        None => root.join("target"),
    };
    let release_dir = target_dir.join("release");

    let mut runtime_sources: Vec<PathBuf> = LIB_SOURCES.iter().map(|p| root.join(p)).collect();
    for (_, _, bin_src) in BINS {
        runtime_sources.push(root.join(bin_src));
    }

    let mut generated = String::new();
    let mut stamp = String::new();
    for (const_name, file, bin_src) in BINS {
        let exe = release_dir.join(file);
        println!("cargo:rerun-if-changed={}", exe.display());
        if !exe.is_file() {
            panic!(
                "缺少运行时二进制 '{}'。请先构建运行时再构建管理端：\n  cargo build --release --bins -p session-launcher\n  cargo build --release -p elevator-manager",
                exe.display()
            );
        }
        // Each binary only depends on the shared library sources + its own bin source.
        // (A change in another bin's source does not rebuild this exe, so checking against
        // every runtime source would be a false positive.)
        let mut own_sources: Vec<PathBuf> = LIB_SOURCES.iter().map(|p| root.join(p)).collect();
        own_sources.push(root.join(bin_src));
        let newest_src = newest_mtime(&own_sources);
        let meta = std::fs::metadata(&exe).expect("stat runtime exe");
        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        if mtime < newest_src {
            panic!(
                "运行时二进制 '{}' 比运行时源码旧。请先重新构建运行时：\n  cargo build --release --bins -p session-launcher\n  cargo build --release -p elevator-manager",
                exe.display()
            );
        }
        let len = meta.len();
        let since = mtime
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let _ = write!(&mut stamp, "{}:{}:{};", file, len, since);
        let _ = writeln!(
            &mut generated,
            "pub const {}: &[u8] = include_bytes!({:?});",
            const_name,
            exe.to_string_lossy()
        );
    }
    let _ = writeln!(&mut generated, "pub const STAMP: &str = {:?};", stamp);

    for p in &runtime_sources {
        println!("cargo:rerun-if-changed={}", p.display());
    }
    println!("cargo:rerun-if-changed=build.rs");

    std::fs::write(out_dir.join("runtime_blobs.rs"), generated).expect("write runtime_blobs.rs");
}

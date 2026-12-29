//! Embeds the three runtime executables (SessionLauncher.exe / LauncherHelper.exe /
//! SessionTrigger.exe) into UACalm.exe for deployment to the shared runtime directory.
//!
//! Build order: the runtime binaries are a separate package in the same workspace, so they
//! must exist (and be up to date) in `target\release` BEFORE the manager is compiled:
//!
//!   cargo build --release --bins -p uacalm-runtime
//!   cargo build --release -p uacalm
//!
//! The check below fails the build with that instruction if the binaries are missing or
//! older than the runtime sources.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const BINS: [(&str, &str, &str); 3] = [
    ("SESSION_LAUNCHER", "SessionLauncher.exe", "src/bin/session_launcher.rs"),
    ("LAUNCHER_HELPER", "LauncherHelper.exe", "src/bin/launcher_helper.rs"),
    ("SESSION_TRIGGER", "SessionTrigger.exe", "src/bin/session_trigger.rs"),
];

/// Sources shared by all three runtime binaries (the `uacalm-runtime` library).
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

fn embed_brand(root: &Path, out: &Path) {
    let icon = root.join("assets/uacalm.ico");
    println!("cargo:rerun-if-changed={}", icon.display());
    let ico = std::fs::read(icon).expect("read UACalm icon");
    std::fs::write(out.join("uacalm.ico"), &ico).expect("stage UACalm icon");

    // Use the same artwork for the custom title bar, without a runtime PNG decoder.
    let count = u16::from_le_bytes([ico[4], ico[5]]);
    let entry = ico[6..]
        .chunks_exact(16)
        .take(count as usize)
        .find(|e| e[..2] == [64, 64])
        .expect("UACalm icon needs a 64x64 PNG");
    let len = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
    let offset = u32::from_le_bytes(entry[12..16].try_into().unwrap()) as usize;
    let mut reader = png::Decoder::new(std::io::Cursor::new(&ico[offset..offset + len]))
        .read_info()
        .expect("decode title bar icon");
    let mut pixels = [0; 64 * 64 * 4];
    let frame = reader.next_frame(&mut pixels).expect("read title bar icon");
    assert_eq!((frame.width, frame.height), (64, 64));
    assert_eq!(frame.color_type, png::ColorType::Rgba);
    assert_eq!(frame.bit_depth, png::BitDepth::Eight);
    std::fs::write(out.join("uacalm.rgba"), pixels).expect("write title bar icon");

    let version = env!("CARGO_PKG_VERSION");
    let numbers = format!(
        "{},{},{},0",
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR"),
        env!("CARGO_PKG_VERSION_PATCH")
    );
    let resources = format!(
        r#"1 ICON "uacalm.ico"
1 VERSIONINFO
FILEVERSION {numbers}
PRODUCTVERSION {numbers}
FILEOS 0x40004
FILETYPE 1
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "FileDescription", "UACalm"
            VALUE "FileVersion", "{version}"
            VALUE "InternalName", "UACalm"
            VALUE "OriginalFilename", "UACalm.exe"
            VALUE "ProductName", "UACalm"
            VALUE "ProductVersion", "{version}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x409, 1200
    END
END
"#
    );
    std::fs::write(out.join("uacalm.rc"), resources).expect("write Windows resource script");
    let rc = find_msvc_tools::find_windows_sdk(&std::env::var("CARGO_CFG_TARGET_ARCH").unwrap())
        .and_then(|sdk| sdk.path().map(|p| p.join("rc.exe")).find(|p| p.is_file()))
        .unwrap_or_else(|| PathBuf::from("rc.exe"));
    let status = std::process::Command::new(rc)
        .current_dir(out)
        .args(["/nologo", "uacalm.rc"])
        .status()
        .expect("install the Windows SDK to build UACalm resources (rc.exe)");
    assert!(status.success(), "compiling UACalm resources failed");
    println!("cargo:rustc-link-arg={}", out.join("uacalm.res").display());
}

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .expect("manager is inside the workspace root")
        .to_path_buf();
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    embed_brand(&root, &out_dir);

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
                "缺少运行时二进制 '{}'。请先构建运行时再构建管理端：\n  cargo build --release --bins -p uacalm-runtime\n  cargo build --release -p uacalm",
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
                "运行时二进制 '{}' 比运行时源码旧。请先重新构建运行时：\n  cargo build --release --bins -p uacalm-runtime\n  cargo build --release -p uacalm",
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

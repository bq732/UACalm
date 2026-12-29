//! Verify Cargo's default output paths without building the standalone suites recursively.
use std::path::Path;
use std::process::Command;

#[test]
fn standalone_suites_share_the_repository_target() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let target = root.join("target");

    for suite in ["manager/tests/isolated", "manager/tests/windows"] {
        let dir = root.join(suite);
        // Cargo discovers configuration from the invocation directory.
        for cwd in [root, dir.as_path()] {
            let output = Command::new(env!("CARGO"))
                .current_dir(cwd)
                .env_remove("CARGO_TARGET_DIR")
                .env_remove("CARGO_BUILD_TARGET_DIR")
                .env_remove("CARGO_BUILD_BUILD_DIR")
                .args(["metadata", "--format-version=1", "--no-deps", "--frozen"])
                .arg("--manifest-path")
                .arg(dir.join("Cargo.toml"))
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{suite} from {cwd:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let meta: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            for key in ["target_directory", "build_directory"] {
                let path = Path::new(meta[key].as_str().unwrap());
                assert_eq!(path, target, "{suite} {key} from {cwd:?}");
            }
        }
    }
}

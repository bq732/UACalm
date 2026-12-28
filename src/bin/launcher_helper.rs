#![windows_subsystem = "windows"]
//! LauncherHelper.exe — short-lived token host (shared by every record in password mode).
//!
//! No scheduled-task trigger: SessionLauncher.exe (running as SYSTEM) starts the helper's
//! scheduled task on demand, duplicates this process's elevated primary token, and then the
//! helper exits by itself after 3 seconds.
//!
//! The helper task is registered by the manager as: account = record's admin account,
//! "Run whether user is logged on or not" with a stored random password (TASK_LOGON_PASSWORD),
//! "Run with highest privileges"; action arguments = `/record <id>`.
//!
//! Built as a Windows GUI-subsystem exe: it never needs a console window, and running it in
//! a user session (e.g. manually, or by any other means) must not flash a black console box.
//! The startup/exiting lines are written to `launcher-helper.log` in the shared runtime
//! directory next to the exe.

use session_launcher::util::{helper_event, load_record_config, set_log_record};
use session_launcher::win::Sleep;
use std::io::Write;

/// How long the helper stays alive after starting; must outlast SessionLauncher's
/// trigger -> poll -> DuplicateTokenEx window.
const LIFETIME_MS: u32 = 3_000;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 2 || !args[0].eq_ignore_ascii_case("/record") {
        let _ = writeln!(
            std::io::stderr(),
            "ERROR: usage: LauncherHelper.exe /record <id>"
        );
        std::process::exit(2);
    }
    let record_id = &args[1];
    // Startup gate: the shared runtime directory must be admin-only writable and hold
    // records\<id>.ini with the record's target directory.
    let cfg = match load_record_config(record_id) {
        Ok((_, cfg)) => cfg,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "ERROR: {}", e);
            std::process::exit(2);
        }
    };
    set_log_record(&cfg.id);

    helper_event(&cfg.id, true);
    unsafe { Sleep(LIFETIME_MS) };
    helper_event(&cfg.id, false);
}

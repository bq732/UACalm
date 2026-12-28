#![windows_subsystem = "windows"]
//! LauncherHelper.exe — short-lived token host.
//!
//! No scheduled-task trigger: SessionLauncher.exe (running as SYSTEM) starts the helper's
//! scheduled task on demand, duplicates this process's elevated primary token, and then the
//! helper exits by itself after 3 seconds.
//!
//! The helper task is registered by the manager as: account = record's admin account,
//! "Run whether user is logged on or not" with a stored random password (TASK_LOGON_PASSWORD),
//! "Run with highest privileges".
//!
//! Built as a Windows GUI-subsystem exe: it never needs a console window, and running it in
//! a user session (e.g. manually, or by any other means) must not flash a black console box.
//! The startup/exiting lines are written to `launcher-helper.log` next to the exe.

use session_launcher::util::{ensure_record_dir, helper_event};
use session_launcher::win::Sleep;
use std::io::Write;

/// How long the helper stays alive after starting; must outlast SessionLauncher's
/// trigger -> poll -> DuplicateTokenEx window.
const LIFETIME_MS: u32 = 3_000;

fn main() {
    // Startup gate: the program's own directory (the record directory) must be admin-only
    // writable and contain a valid record.ini.
    if let Err(e) = ensure_record_dir() {
        let _ = writeln!(std::io::stderr(), "ERROR: {}", e);
        std::process::exit(2);
    }

    helper_event(true);
    unsafe { Sleep(LIFETIME_MS) };
    helper_event(false);
}

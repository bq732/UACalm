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

use std::fs::OpenOptions;
use std::io::Write;

use session_launcher::util::{
    current_account_name, current_elevated, current_session_id, ensure_record_dir, exe_dir,
    is_system, now_hms,
};
use session_launcher::win::Sleep;

/// How long the helper stays alive after starting; must outlast SessionLauncher's
/// trigger -> poll -> DuplicateTokenEx window.
const LIFETIME_MS: u32 = 3_000;

fn append_log(line: &str) {
    let log_path = exe_dir().join("launcher-helper.log");
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_path) {
        let _ = f.write_all(line.as_bytes());
        let _ = f.flush();
    }
}

fn main() {
    // Startup gate: the program's own directory (the record directory) must be admin-only
    // writable and contain a valid record.ini.
    if let Err(e) = ensure_record_dir() {
        let _ = writeln!(std::io::stderr(), "ERROR: {}", e);
        std::process::exit(2);
    }

    let pid = std::process::id();
    let session = current_session_id();
    let user = current_account_name().unwrap_or_else(|| "?".to_string());
    let elevated = current_elevated();
    let system = is_system();

    let start = format!(
        "[{}] LauncherHelper started pid={} session={} user={} elevated={} system={} lifetime_ms={}\r\n",
        now_hms(),
        pid,
        session,
        user,
        elevated,
        system,
        LIFETIME_MS
    );
    let _ = writeln!(std::io::stdout(), "{}", start.trim_end());
    append_log(&start);

    // Stay alive just long enough for SessionLauncher.exe to grab the token, then exit.
    unsafe { Sleep(LIFETIME_MS) };

    let end = format!("[{}] LauncherHelper exiting pid={}\r\n", now_hms(), pid);
    let _ = writeln!(std::io::stdout(), "{}", end.trim_end());
    append_log(&end);
}

#![windows_subsystem = "windows"]
//! SessionTrigger.exe — general trigger for the standard user.
//!
//! Usage:
//!   SessionTrigger.exe <relative target under 启动目标>
//!   SessionTrigger.exe 原神.lnk
//!   SessionTrigger.exe 工具\notepad.exe
//!
//! What it does (no elevation, no password, writes NO files anywhere):
//!   1. refuses to run unless its own directory (the record directory, wherever it is) is
//!      admin-only writable and holds a valid `record.ini`;
//!   2. validates the argument as a plain *relative* path whose target is an existing
//!      `.exe` / `.lnk` canonically inside the record's `启动目标\` directory (next to
//!      this exe);
//!   3. calls the Task Scheduler COM API directly:
//!        Schedule.Service -> GetFolder("\") -> GetTask(record.ini's game_task)
//!        -> IRegisteredTask::Run(<payload>)
//!      Task Scheduler substitutes the payload into `$(Arg0)` inside the task's action
//!      arguments (`/admin /task /debug "$(Arg0)"`), so it is handed straight to
//!      SessionLauncher.exe's command line.
//!
//! No argument (or `/?`) shows the usage plus the currently available targets.

use std::ffi::OsString;
use std::io::Write;

use session_launcher::com;
use session_launcher::util::*;
use session_launcher::win::*;

fn show_box(text: &str, error: bool) {
    let t = to_wide(text);
    let cap = to_wide("SessionTrigger");
    let icon = if error {
        MB_ICONERROR
    } else {
        MB_ICONINFORMATION
    };
    unsafe { MessageBoxW(std::ptr::null_mut(), t.as_ptr(), cap.as_ptr(), MB_OK | icon) };
}

fn fail(code: i32, text: &str) -> ! {
    let _ = writeln!(std::io::stderr(), "{}", text);
    show_box(text, true);
    std::process::exit(code);
}

fn usage_text() -> String {
    let mut s = String::from(
        "用法: SessionTrigger.exe <启动目标 下的相对路径>\n例如: SessionTrigger.exe 原神.lnk\n",
    );
    let targets = list_targets();
    if targets.is_empty() {
        s.push_str("\n(启动目标 目录下目前没有 .exe / .lnk)");
    } else {
        s.push_str("\n当前可用目标:\n");
        for t in targets {
            s.push_str("  ");
            s.push_str(&t);
            s.push('\n');
        }
    }
    s
}

fn main() {
    // Hard location gate + per-record config (record.ini).
    let cfg = match ensure_record_dir() {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "ERROR: {}", e);
            std::process::exit(2);
        }
    };

    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args.len() != 1 {
        let text = usage_text();
        let _ = writeln!(std::io::stdout(), "{}", text);
        show_box(&text, false);
        std::process::exit(2);
    }
    let rel_in = args[0].to_string_lossy().into_owned();
    if rel_in.eq_ignore_ascii_case("/?")
        || rel_in.eq_ignore_ascii_case("-h")
        || rel_in.eq_ignore_ascii_case("--help")
    {
        let text = usage_text();
        let _ = writeln!(std::io::stdout(), "{}", text);
        return;
    }

    // Validate locally first; SessionLauncher.exe applies the same checks again on the
    // command line it receives through $(Arg0).
    let (target_path, rel) = match resolve_target(&rel_in) {
        Ok(v) => v,
        Err(e) => fail(3, &format!("目标无效: {}\n\n{}", e, usage_text())),
    };
    // Deep check: for .lnk resolve it and verify the program / its directory / its working
    // directory are admin-only writable (see SETUP.md). Fail here with a clear message
    // instead of letting the task start and silently refuse.
    match prepare_launch(&target_path) {
        Ok(spec) => {
            // Hand everything to the SYSTEM task through $(Arg0):
            //   "<relative target>|<expanded program path>|<expanded working dir or empty>"
            // Environment variables were expanded right here with PR's own environment.
            let payload = format!(
                "{}|{}|{}",
                rel,
                spec.exe,
                spec.workdir.unwrap_or_default()
            );
            match com::run_task_with_arg(&cfg.game_task, &payload) {
                Ok(()) => {
                    let _ = writeln!(
                        std::io::stdout(),
                        "已触发 '{}': {}",
                        cfg.game_task,
                        rel
                    );
                    std::process::exit(0);
                }
                Err(e) => fail(
                    4,
                    &format!(
                        "触发任务失败: {}\n\n请确认：1) 任务 '{}' 存在且参数以 \"$(Arg0)\" 结尾；\n2) 已通过管理端授予当前用户运行该任务的权限；\n3) 当前用户与授权用户名一致。",
                        e, cfg.game_task
                    ),
                ),
            }
        }
        Err(e) => fail(
            3,
            &format!(
                "目标未通过安全校验:\n{}\n\n请管理员按 SETUP.md 收紧该目录权限/修正快捷方式后重试。",
                e
            ),
        ),
    }
}

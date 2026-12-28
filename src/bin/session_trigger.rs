#![windows_subsystem = "windows"]
//! SessionTrigger.exe — general trigger for the standard user.
//!
//! Usage:
//!   SessionTrigger.exe --record <记录ID> <relative target under records/<name>>
//!   SessionTrigger.exe --record r1a2b3c4 原神.lnk
//!   SessionTrigger.exe --record r1a2b3c4 工具\notepad.exe
//!
//! The trigger is one shared executable in `<program dir>\runtime\`; the record id selects the
//! per-record configuration `<program dir>\runtime\records\<id>.ini` (task names, target name).
//!
//! What it does (no elevation, no password, writes NO files anywhere):
//!   1. refuses to run unless the shared runtime directory is admin-only writable and holds a
//!      valid `records\<id>.ini`;
//!   2. validates the argument as a plain *relative* path whose target is an existing
//!      `.exe` / `.lnk` canonically inside the record's `<program dir>\records\<name>` folder;
//!   3. calls the Task Scheduler COM API directly:
//!        Schedule.Service -> GetFolder("\") -> GetTask(<id>.ini game_task)
//!        -> IRegisteredTask::Run(<payload>)
//!      Task Scheduler substitutes the payload into `$(Arg0)` inside the task's action
//!      arguments (`/admin /task /record <id> "$(Arg0)"`), so it is handed straight to
//!      SessionLauncher.exe's command line.
//!
//! No argument (or `/?`) shows the usage; with `--record <id>` and no target the record's
//! currently available targets are listed.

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

fn usage_text(record: Option<&str>) -> String {
    let mut s = String::from(
        "用法: SessionTrigger.exe --record <记录ID> <相对于记录目录的路径>\n例如: SessionTrigger.exe --record r1a2b3c4 原神.lnk\n\n记录ID 可在管理端记录详情中查看。\n",
    );
    let Some(id) = record else { return s };
    match load_record_config(id) {
        Ok((dir, cfg)) => {
            s.push_str(&format!("\n记录「{}」({}) 当前可用目标:\n", cfg.name, cfg.id));
            let targets = list_targets_in(&dir);
            if targets.is_empty() {
                s.push_str("  (记录目录中目前没有 .exe / .lnk)");
            } else {
                for t in targets {
                    s.push_str("  ");
                    s.push_str(&t);
                    s.push('\n');
                }
            }
        }
        Err(e) => {
            s.push_str(&format!("\n无法读取记录 {}: {}\n", id, e));
        }
    }
    s
}

fn usage_exit(record: Option<&str>) -> ! {
    let text = usage_text(record);
    let _ = writeln!(std::io::stdout(), "{}", text);
    show_box(&text, false);
    std::process::exit(2);
}

fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let text_args: Vec<String> = args.iter().map(|a| a.to_string_lossy().into_owned()).collect();

    if text_args.len() == 1
        && (text_args[0].eq_ignore_ascii_case("/?")
            || text_args[0].eq_ignore_ascii_case("-h")
            || text_args[0].eq_ignore_ascii_case("--help"))
    {
        let text = usage_text(None);
        let _ = writeln!(std::io::stdout(), "{}", text);
        return;
    }

    // Expect: --record <id> <relative target>. A missing target lists the record's targets.
    if text_args
        .first()
        .is_none_or(|a| !a.eq_ignore_ascii_case("--record"))
    {
        usage_exit(None);
    }
    if text_args.len() == 2 {
        usage_exit(Some(&text_args[1]));
    }
    if text_args.len() != 3 {
        usage_exit(text_args.get(1).map(String::as_str));
    }
    let record_id = &text_args[1];
    let rel_in = text_args[2].clone();

    // Hard location gate + per-record config (runtime\records\<id>.ini).
    let (target_dir, cfg) = match load_record_config(record_id) {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "ERROR: {}", e);
            show_box(&format!("无法读取记录配置: {}\n\n{}", e, usage_text(None)), true);
            std::process::exit(2);
        }
    };

    // Validate locally first; SessionLauncher.exe applies the same checks again on the
    // command line it receives through $(Arg0).
    let (target_path, rel) = match resolve_target_in(&target_dir, &rel_in) {
        Ok(v) => v,
        Err(e) => fail(
            3,
            &format!("目标无效: {}\n\n{}", e, usage_text(Some(record_id))),
        ),
    };
    // Deep check: for .lnk resolve it and verify the program / its directory / its working
    // directory are admin-only writable (see SETUP.md). Fail here with a clear message
    // instead of letting the task start and silently refuse.
    match prepare_launch(&target_path) {
        Ok(spec) => {
            // Hand everything to the SYSTEM task through $(Arg0):
            //   "<relative target>|<expanded program path>|<expanded working dir or empty>"
            // Environment variables were expanded right here with the triggering user's environment.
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

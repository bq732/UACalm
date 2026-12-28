#![windows_subsystem = "windows"]
//! SessionTrigger.exe — shared general trigger for the standard user.
//!
//! Usage (working directory / shortcut "start in" = `<program dir>\records\<记录名>`):
//!   SessionTrigger.exe <relative target under records\<记录名>>
//!   SessionTrigger.exe 原神.lnk
//!   SessionTrigger.exe 工具\notepad.exe
//!
//! One shared executable in `<program dir>\runtime`. The record is selected by the base
//! directory the relative target is rooted at: the triggering process must start inside
//! exactly one real, admin-only record folder `<program dir>\records\<记录名>`. Desktop
//! shortcuts created by the manager set their working directory to that folder and pass
//! only the quoted relative target as the sole argument.
//!
//! What it does (no elevation, no password, writes NO files anywhere):
//!   1. verifies the shared runtime layout and that its current directory is a real
//!      record folder (`records\<记录名>`), then reads that record's key file
//!      `runtime\keys\<记录名>.key` (admin-only writable; readable only by its allowed users);
//!   2. validates the target as a plain *relative* path whose resolved `.exe` / `.lnk` stays
//!      inside `records\<记录名>\` (deep ACL checks);
//!   3. calls the Task Scheduler COM API directly:
//!        Schedule.Service -> GetFolder("\") -> GetTask(key file's task) -> Run(<payload>)
//!      The payload `<记录名>|<key>|<relative target>|<expanded exe>|<expanded workdir>` is
//!      substituted into the task action arguments (`"$(Arg0)"`). The key authenticates the
//!      request to SessionLauncher, which re-validates everything against the private
//!      `records.json`.
//!
//! No argument lists the current record's available targets; `/?` shows the usage.

use std::io::Write;
use std::path::Path;

use session_launcher::com;
use session_launcher::record::name_error;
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
    "用法: SessionTrigger.exe <相对于记录目录的路径>\n例如（当前目录 / 快捷方式起始位置为 records\\原神）:\n  SessionTrigger.exe 原神.lnk\n  SessionTrigger.exe 工具\\notepad.exe\n\n记录目录是当前工作目录（快捷方式的起始位置）必须指向的根路径，即 records\\<记录名>；无参数可列出该记录当前可用目标。".to_string()
}

fn list_text(name: &str, dir: &Path) -> Result<String, String> {
    if let Some(reason) = name_error(name) {
        return Err(reason.into());
    }
    let targets = list_targets_in(dir);
    let mut s = format!("记录「{}」当前可用目标:\n", name);
    if targets.is_empty() {
        s.push_str("  (记录目录中目前没有 .exe / .lnk)");
    } else {
        for t in targets {
            s.push_str("  ");
            s.push_str(&t);
            s.push('\n');
        }
    }
    Ok(s)
}

fn main() {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();

    if args.len() == 1
        && (args[0].eq_ignore_ascii_case("/?")
            || args[0].eq_ignore_ascii_case("-h")
            || args[0].eq_ignore_ascii_case("--help"))
    {
        let text = usage_text();
        let _ = writeln!(std::io::stdout(), "{}", text);
        return;
    }
    if args.len() > 1 {
        fail(2, &format!("参数数量不正确。\n\n{}", usage_text()));
    }

    // The base directory (shortcut "start in") selects the record: it must be exactly
    // `<program dir>\records\<记录名>`.
    let (install, name, target_dir) = match record_from_current_dir() {
        Ok(v) => v,
        Err(e) => fail(
            2,
            &format!("无法确定当前记录: {}\n\n{}", e, usage_text()),
        ),
    };

    if args.is_empty() {
        // In a record folder, no argument lists the record's available targets.
        let text = match list_text(&name, &target_dir) {
            Ok(t) => t,
            Err(e) => format!("无法读取记录: {}\n\n{}", e, usage_text()),
        };
        let _ = writeln!(std::io::stdout(), "{}", text);
        show_box(&text, false);
        std::process::exit(2);
    }
    let rel_in = args[0].clone();

    // Shared-layout gate + per-record capability key/task (readable only by allowed users).
    let (key_install, keyfile) = match read_key_file(&name) {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "ERROR: {}", e);
            show_box(&format!("无法读取记录凭证: {}\n\n{}", e, usage_text()), true);
            std::process::exit(2);
        }
    };
    if key_install != install {
        fail(2, "运行目录与记录目录不一致");
    }

    // Validate locally first; SessionLauncher applies the same checks again on the payload.
    let (target_path, rel) = match resolve_target_in(&target_dir, &rel_in) {
        Ok(v) => v,
        Err(e) => fail(3, &format!("目标无效: {}\n\n{}", e, usage_text())),
    };
    // Deep check: for .lnk resolve it and verify the program / its directory / its working
    // directory are admin-only writable (see SETUP.md). Fail here with a clear message
    // instead of letting the task start and silently refuse.
    match prepare_launch(&target_path) {
        Ok(spec) => {
            // Hand everything to the scheduled task through $(Arg0):
            //   "<record name>|<launch key>|<relative target>|<expanded exe>|<workdir or empty>"
            // The trigger runs with the triggering user's environment, so %VAR% is expanded
            // here; SessionLauncher never expands variables.
            let payload = format!(
                "{}|{}|{}|{}|{}",
                name,
                keyfile.key,
                rel,
                spec.exe,
                spec.workdir.unwrap_or_default()
            );
            match com::run_task_with_arg(&keyfile.task, &payload) {
                Ok(()) => {
                    let _ = writeln!(
                        std::io::stdout(),
                        "已触发 '{}': {}",
                        keyfile.task,
                        rel
                    );
                    std::process::exit(0);
                }
                Err(e) => fail(
                    4,
                    &format!(
                        "触发任务失败: {}\n\n请确认记录未被修改（任务 '{}' 存在且参数以 \"$(Arg0)\" 结尾），并检查管理端健康检查。",
                        e, keyfile.task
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

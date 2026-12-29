#![windows_subsystem = "windows"]
//! SessionTrigger.exe — shared general trigger for the standard user.
//!
//! Usage:
//!   SessionTrigger.exe <记录名>\<relative target under records\<记录名>>
//!   SessionTrigger.exe "系统工具\磁盘清理.lnk"
//!   SessionTrigger.exe "系统工具\便携版\磁盘检测.exe"
//!   SessionTrigger.exe "系统工具"             (lists that record's targets)
//!
//! One shared executable in `<program dir>\runtime`. The single argument is a relative
//! path whose root segment is the record name directly (no `records\` prefix); the
//! remainder is relative to `<program dir>\records\<记录名>\`. Desktop shortcuts created by
//! the manager use `<记录名>\<相对路径>` with working directory `runtime\`.
//!
//! What it does (no elevation, no password, writes NO files anywhere):
//!   1. verifies the shared runtime layout and reads the record's key file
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
//! `/?` shows the usage; a bare record name lists that record's available targets.

use std::io::Write;

use uacalm_runtime::com;
use uacalm_runtime::record::name_error;
use uacalm_runtime::util::*;
use uacalm_runtime::win::*;

fn show_box(text: &str, error: bool) {
    let t = to_wide(text);
    let cap = to_wide("UACalm");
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
    r#"SessionTrigger.exe "<记录名>\<相对于记录目录的路径>"

以「系统工具」记录为例，运行快捷方式或子目录中的程序
  SessionTrigger.exe "系统工具\磁盘清理.lnk"
  SessionTrigger.exe "系统工具\便携版\磁盘检测.exe"

只填记录名可列出当前可用目标
  SessionTrigger.exe "系统工具"

路径从记录名开始，无需添加 records\ 前缀。"#
        .to_string()
}

fn list_text(name: &str) -> Result<String, String> {
    if let Some(reason) = name_error(name) {
        return Err(reason.into());
    }
    let install = runtime_install_root()?;
    let dir = record_target_dir(&install, name)?;
    let targets = list_targets_in(&dir);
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

    if args.is_empty() {
        let text = usage_text();
        let _ = writeln!(std::io::stdout(), "{}", text);
        show_box(&text, false);
        std::process::exit(2);
    }
    if args.len() == 1
        && (args[0].eq_ignore_ascii_case("/?")
            || args[0].eq_ignore_ascii_case("-h")
            || args[0].eq_ignore_ascii_case("--help"))
    {
        let text = usage_text();
        let _ = writeln!(std::io::stdout(), "{}", text);
        return;
    }
    if args.len() != 1 {
        fail(2, &format!("参数数量不正确。\n\n{}", usage_text()));
    }

    let arg = args[0].trim();
    // Bare record name: list that record's available targets.
    if !arg.contains(['\\', '/']) {
        let text = match list_text(arg) {
            Ok(t) => t,
            Err(e) => format!("无法读取记录: {}\n\n{}", e, usage_text()),
        };
        let _ = writeln!(std::io::stdout(), "{}", text);
        show_box(&text, false);
        std::process::exit(2);
    }
    let (name, rel_in) = match split_record_target(arg) {
        Ok(v) => v,
        Err(e) => fail(2, &format!("目标参数无效: {}\n\n{}", e, usage_text())),
    };
    if let Some(reason) = name_error(&name) {
        fail(2, &format!("记录名无效: {}\n\n{}", reason, usage_text()));
    }

    // Shared-layout gate + per-record capability key/task (readable only by allowed users).
    let (install, keyfile) = match read_key_file(&name) {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "ERROR: {}", e);
            show_box(&format!("无法读取记录凭证: {}\n\n{}", e, usage_text()), true);
            std::process::exit(2);
        }
    };

    // Validate locally first; SessionLauncher applies the same checks again on the payload.
    let target_dir = match record_target_dir(&install, &name) {
        Ok(d) => d,
        Err(e) => fail(3, &format!("目标无效: {}\n\n{}", e, usage_text())),
    };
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

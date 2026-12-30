//! Single-writer operations. Windows calls and durable file writes never run
//! from inside egui. Only owned data crosses the thread boundary.
use super::*;
use std::{sync::mpsc, thread::JoinHandle};

type Finish = Box<dyn FnOnce(&mut App) + Send>;
#[derive(Clone, Copy)]
pub(super) enum Progress {
    Visible(&'static str),
    SaveTheme,
    CheckManifest,
}

impl From<&'static str> for Progress {
    fn from(label: &'static str) -> Self {
        Self::Visible(label)
    }
}

pub(super) struct Job {
    pub progress: Progress,
    result: mpsc::Receiver<(Store, Finish)>,
    worker: Option<JoinHandle<()>>,
}
impl Drop for Job {
    fn drop(&mut self) {
        // Only shutdown with a write outstanding needs to wait. Normal completion
        // has already published the result and transferred the store back.
        if let Some(t) = self.worker.take() {
            let _ = t.join();
        }
    }
}
impl App {
    pub(super) fn run_job<F, C>(&mut self, progress: impl Into<Progress>, work: F)
    where
        F: FnOnce(&mut Store) -> C + Send + 'static,
        C: FnOnce(&mut App) + Send + 'static,
    {
        if self.job.is_some() {
            return;
        }
        let (tx, result) = mpsc::channel::<(Store, Finish)>();
        let mut store = self.store.clone();
        let interrupted = self.watch.pause();
        let wake = self.wake.clone();
        let worker = std::thread::spawn(move || {
            if let Some(scan) = interrupted {
                let _ = scan.join();
            }
            let finish = work(&mut store);
            let _ = tx.send((store, Box::new(finish)));
            wake.send();
        });
        self.job = Some(Job {
            progress: progress.into(),
            result,
            worker: Some(worker),
        });
        self.wake.send();
    }

    pub(super) fn collect_job(&mut self) -> bool {
        let Some(job) = self.job.as_mut() else {
            return false;
        };
        let result = job.result.try_recv();
        if matches!(result, Err(mpsc::TryRecvError::Empty)) {
            return false;
        }
        job.worker.take();
        self.job = None;
        match result {
            Ok((store, finish)) => {
                if self.store.loaded != store.loaded {
                    self.search.clear()
                }
                self.store = store;
                finish(self);
            }
            Err(_) => {
                self.env_error = "后台操作中断，正在重新检查清单。".into();
                self.environment.retry();
            }
        }
        true
    }

    pub(super) fn confirm_operation(&mut self, dialog: Confirm) {
        let recoverable = self.writer.is_some() && self.recoverable;
        let restore = matches!(dialog, Confirm::Restore);
        let maintenance = matches!(dialog, Confirm::Maintain(..));
        self.run_job("正在执行操作", move |store| {
            let result = (|| -> Result<String, String> {
                match dialog {
                    Confirm::Discard(_) => unreachable!(),
                    Confirm::Restore => {
                        ops::check_layout()?;
                        if !recoverable {
                            return Err("当前无法恢复".into());
                        }
                        store::recover()?;
                        Ok("已恢复清单，请逐条核对".into())
                    }
                    Confirm::Maintain(id, op, pw) => {
                        let i = store.find(&id).ok_or("记录不存在")?;
                        ops::maintain(store, i, op, &pw)
                    }
                    Confirm::Desktop(id) => {
                        let r = &store.records[store.find(&id).ok_or("记录不存在")?];
                        identity::admin(r)?;
                        ops::desktop_remove_sid_ace(&r.admin_sid)
                    }
                    Confirm::ClearGlobalTask => ops::clear_global_game_task(),
                    Confirm::ClearLogs => {
                        ops::check_layout()?;
                        let runtime = store::runtime_root();
                        for base in ["session-launcher.log", "launcher-helper.log"] {
                            for suffix in ["", ".1", ".2"] {
                                let p = runtime.join(format!("{base}{suffix}"));
                                store::guard_path(&p)?;
                                if p.try_exists().map_err(|e| e.to_string())? {
                                    std::fs::remove_file(&p).map_err(|e| e.to_string())?;
                                }
                            }
                        }
                        Ok("已清理运行日志".into())
                    }
                }
            })();
            move |app: &mut App| {
                if maintenance {
                    if let Some(form) = app.edit.as_mut() {
                        form.policy = Default::default()
                    }
                }
                match result {
                    Ok(m) => {
                        if restore {
                            app.init()
                        }
                        app.notify(&m)
                    }
                    Err(e) => app.warn(&format!("未完成 · {e}")),
                }
                app.refresh_checks();
            }
        });
    }

    pub(super) fn create(&mut self, req: ops::CreateRequest) {
        self.run_job("正在创建记录", move |store| {
            let result = ops::create_record(store, req);
            move |app: &mut App| {
                match result {
                    Ok(rec) => {
                        app.filter.clear();
                        app.select(rec.id.clone());
                        app.page = 1;
                        app.notify(&format!(
                            "已创建「{}」。请将程序或快捷方式放入「启动目标」文件夹。",
                            rec.name
                        ));
                    }
                    Err(e) => app.warn(&format!("创建失败: {e}")),
                }
                app.invalidate_accounts();
            }
        });
    }

    pub(super) fn save_edit(&mut self, index: usize, req: ops::UpdateSettings) {
        self.run_job("正在保存记录", move |store| {
            let result = ops::update_record(store, index, req);
            move |app: &mut App| {
                match result {
                    Ok(msgs) => {
                        let r = &app.store.records[index];
                        app.policy_cache.remove(&r.admin_sid);
                        app.edit = Some(EditForm::from_record(r));
                        app.notify(&format!(
                            "已保存 '{}'：{}",
                            r.name,
                            if msgs.is_empty() {
                                "无变化".to_string()
                            } else {
                                msgs.join("；")
                            }
                        ));
                    }
                    Err(e) => app.warn(&format!("保存失败: {e}")),
                }
                app.refresh_checks();
            }
        })
    }

    pub(super) fn delete(&mut self, index: usize, delete_profile: bool) {
        self.run_job("正在删除记录", move |store| {
            let rec = store.records[index].clone();
            let result = ops::delete_record(store, index, delete_profile);
            move |app: &mut App| {
                match result {
                    Ok(msgs) => app.notify(&format!(
                        "已删除记录 '{}'：\n  {}",
                        rec.name,
                        msgs.join("\n  ")
                    )),
                    Err(e) => app.warn(&format!("删除失败: {e}")),
                }
                if app.store.find(&rec.id).is_none() {
                    app.selected = None;
                    app.edit = None
                } else {
                    app.page = 3
                }
                app.notices.clear(notice::Source::Check);
                app.diag.reset();
                if let Some(id) = &app.selected {
                    app.diag.select(id)
                }
                app.invalidate_accounts();
            }
        })
    }
}

#[test]
fn pending_write_is_serial_and_does_not_hold_the_ui_thread() {
    let mut app = App::empty();
    let (release, wait) = mpsc::channel();
    let (tx, rx) = mpsc::channel();
    app.wake = desktop::Wake::new(move || {
        let _ = tx.send(());
    });
    app.run_job("test", move |store| {
        wait.recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        store.loaded = Some("complete".into());
        |app: &mut App| app.page = 2
    });
    app.run_job("duplicate", |_| |_: &mut App| panic!("duplicate write"));
    assert!(app.modal_open());
    assert!(!app.collect_job());
    assert!(app.store.loaded.is_none());
    release.send(()).unwrap();
    while !app.collect_job() {
        rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap()
    }
    assert_eq!(app.store.loaded.as_deref(), Some("complete"));
    assert_eq!(app.page, 2);
    assert!(!app.modal_open());
}

#[test]
fn closing_while_busy_finishes_the_write_and_reissues_close() {
    let mut app = App::empty();
    let ctx = egui::Context::default();
    let (tx, rx) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    app.wake = desktop::Wake::new(move || {
        let _ = tx.send(());
    });
    app.run_job("test", move |_| {
        wait.recv_timeout(std::time::Duration::from_secs(4))
            .unwrap();
        |app: &mut App| app.page = 3
    });
    let mut input = egui::RawInput::default();
    input
        .viewports
        .get_mut(&egui::ViewportId::ROOT)
        .unwrap()
        .events
        .push(egui::ViewportEvent::Close);
    let mut out = ctx.run_ui(input, |ui| app.window_events(ui.ctx()));
    assert!(out.viewport_output[&egui::ViewportId::ROOT]
        .commands
        .contains(&egui::ViewportCommand::CancelClose));
    out.textures_delta.clear();
    assert!(app.close_pending);
    release.send(()).unwrap();
    while app.close_pending {
        rx.recv_timeout(std::time::Duration::from_secs(4)).unwrap();
        app.background(&ctx);
    }
    assert_eq!(app.page, 3);
    let mut out = ctx.run_ui(Default::default(), |_| {});
    assert!(out.viewport_output[&egui::ViewportId::ROOT]
        .commands
        .contains(&egui::ViewportCommand::Close));
    out.textures_delta.clear();
}

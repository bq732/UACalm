//! Timed refresh for non-filesystem state. Avoid resetting the active editor.
use super::*;
use std::{
    sync::mpsc,
    time::{Duration, Instant},
};

#[derive(Default)]
pub(super) struct Environment {
    next: Option<Instant>,
    users: Option<mpsc::Receiver<Vec<String>>>,
    deferred: bool,
}
impl Environment {
    pub(super) fn schedule(&mut self, ready: bool) {
        self.next = Some(Instant::now() + Duration::from_secs(if ready { 10 } else { 2 }));
    }
}

impl App {
    pub(super) fn poll_environment(&mut self, ctx: &egui::Context) {
        let Some(next) = self.environment.next else {
            return;
        };
        if let Some(rx) = &self.environment.users {
            match rx.try_recv() {
                Ok(users) => {
                    self.local_users = users;
                    self.environment.users = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => self.environment.users = None,
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if self.environment.deferred && !self.dirty() && !self.modal_open() {
            self.reload_manifest();
        }
        if Instant::now() >= next {
            if self.env_error.is_empty() {
                if self.environment.users.is_none() {
                    let (tx, rx) = mpsc::channel();
                    self.environment.users = Some(rx);
                    let ctx = ctx.clone();
                    std::thread::spawn(move || {
                        let _ = tx.send(ops::list_local_users());
                        ctx.request_repaint();
                    });
                }
            } else if !self.modal_open() {
                self.init();
            }
            self.environment.schedule(self.env_error.is_empty());
        }
        if let Some(next) = self.environment.next {
            ctx.request_repaint_after(next.saturating_duration_since(Instant::now()))
        }
    }
    pub(super) fn reload_manifest(&mut self) {
        if self.modal_open() {
            self.environment.deferred = true;
            return;
        }
        match ops::check_layout().and_then(|_| Store::load()) {
            Ok(latest) => self.apply_manifest(latest),
            Err(e) if self.dirty() => {
                if !self.environment.deferred {
                    self.warn(&format!(
                        "环境检查失败，已保留当前输入。请核对目录和清单。\n{e}"
                    ))
                }
                self.environment.deferred = true;
            }
            Err(e) => {
                self.env_error = e;
                self.environment.deferred = false;
                self.recoverable = ops::check_layout().is_ok() && store::backup().is_ok();
                self.watch = Default::default();
                self.environment.schedule(false);
            }
        }
    }
    pub(super) fn apply_manifest(&mut self, latest: Store) {
        if latest.loaded == self.store.loaded {
            self.environment.deferred = false;
            return;
        }
        if self.dirty() || self.modal_open() {
            if !self.environment.deferred {
                self.warn("清单在外部有更改，已保留你的输入。请先复制需要的内容，再还原修改或取消新建以读取最新清单。");
            }
            self.environment.deferred = true;
            return;
        }
        self.environment.deferred = false;
        let old = self.selected_record().cloned();
        self.appearance.apply_saved_mode(latest.theme);
        self.store = latest;
        let selected = self.selected_record().cloned();
        self.policy_cache.clear();
        if let Some(rec) = selected {
            if old.as_ref() != Some(&rec) {
                self.edit = Some(EditForm::from_record(&rec));
            }
            self.diag.refresh();
        } else if self.selected.is_some() {
            self.selected = None;
            self.edit = None;
            self.diag.reset();
            self.notices.clear(notice::Source::Check);
        }
    }
}
#[test]
fn external_updates_keep_page_and_clear_deleted_selection() {
    let mut app = App::empty();
    let record:Record=serde_json::from_str(r#"{"id":"r1","name":"A","admin_account":"LocalAdmin","helper_task":"Elevate-r1-Helper","game_task":"Elevate-r1-Game","admin_sid":"S-1-5-21-10"}"#).unwrap();
    app.store.records.push(record);
    app.select("r1".into());
    app.page = 2;
    let mut latest = app.store.clone();
    latest.loaded = Some("v2".into());
    latest.records[0].name = "B".into();
    latest.theme = store::ThemeMode::Dark;
    app.apply_manifest(latest);
    assert_eq!(app.appearance.mode(), store::ThemeMode::Dark);
    assert!(!app.appearance.take_changed());
    assert_eq!(app.edit.as_ref().unwrap().name, "B");
    assert_eq!(app.page, 2);
    app.apply_manifest(Store::default());
    assert_eq!(app.appearance.mode(), store::ThemeMode::Auto);
    assert!(app.selected.is_none() && app.edit.is_none());
}

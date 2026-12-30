//! Background work is driven by OS notifications, completions and deadlines,
//! independently of the window's redraw rate (including when minimized).
use super::*;
use crate::changes::{Changes, Listener};
use crate::store::{ThemeMode, WindowLayout};
use std::{
    sync::mpsc,
    time::{Duration, Instant},
};

const BACKSTOP: Duration = Duration::from_secs(60);
const ACCOUNTS: Duration = Duration::from_secs(30);

pub(super) enum Background {
    Idle,
    Repaint,
    Close,
}

#[derive(Default)]
pub(super) struct Environment {
    directory: Option<Listener>,
    settings: Option<Listener>,
    retry_dir: Option<Instant>,
    next: Option<Instant>,
    retry_at: Option<Instant>,
    failed: u32,
    users: Option<mpsc::Receiver<Vec<String>>>,
    users_due: Option<Instant>,
    deferred: bool,
    reload: bool,
    theme_due: Option<(Instant, ThemeMode)>,
    initial_window: Option<WindowLayout>,
    observed_window: Option<WindowLayout>,
    pending_window: Option<WindowLayout>,
    last_focus: Option<Instant>,
    active: bool,
}
impl Environment {
    pub fn retry(&mut self) {
        self.retry_at =
            Some(Instant::now() + Duration::from_secs((2u64 << self.failed.min(5)).min(60)));
        self.failed += 1;
    }
    pub fn theme_pending(&self) -> bool {
        self.theme_due.is_some()
    }
    pub fn preferences_pending(&self) -> bool {
        self.theme_pending() || self.pending_window.is_some()
    }
    fn discard_preferences(&mut self) {
        self.theme_due = None;
        self.pending_window = None;
    }
    fn events(&mut self, wake: &desktop::Wake) -> Changes {
        let now = Instant::now();
        let mut changes = Changes::default();
        if let Some(listener) = &self.directory {
            let batch = listener.take();
            if batch.disconnected {
                self.directory = None;
                self.retry_dir = Some(now + Duration::from_secs(2));
                changes.all();
            }
            changes.merge(batch);
        }
        let periodic = self.next.is_none_or(|t| now >= t);
        if self.directory.is_none()
            && self.retry_dir.is_none_or(|t| now >= t)
            && ops::dedicated(&store::root())
        {
            self.directory = Listener::start(Some(&store::root()), wake.clone());
            self.retry_dir = self
                .directory
                .is_none()
                .then_some(now + Duration::from_secs(2));
            if self.directory.is_none() {
                changes.all()
            }
        }
        if let Some(listener) = &self.settings {
            let batch = listener.take();
            if batch.disconnected {
                self.settings = None;
            }
            changes.merge(batch);
        }
        if periodic {
            if self.settings.is_none() {
                self.settings = Listener::start(None, wake.clone());
            }
            self.next = Some(now + BACKSTOP);
            changes.all();
        }
        changes
    }
}

impl App {
    #[cfg(test)]
    pub(super) fn enable_test_background(&mut self, ctx: &egui::Context) {
        let ctx = ctx.clone();
        self.wake = desktop::Wake::new(move || ctx.request_repaint());
        self.environment.active = true;
    }
    pub(super) fn init(&mut self) {
        self.environment.active = true;
        self.diag.wake = self.wake.clone();
        self.environment.retry_at = None;
        self.environment.users = None;
        self.local_users.clear();
        self.environment.reload = false;
        self.environment.deferred = false;
        self.environment.discard_preferences();
        self.policy_cache.clear();
        self.recoverable = false;
        self.selected = None;
        self.edit = None;
        self.new_form = None;
        self.confirm = None;
        self.shortcut_dialog = None;
        self.delete_dialog = None;
        self.diag.reset();
        self.store = Store::default();
        self.search.clear();
        let need_lock = self.writer.is_none();
        self.run_job("正在检查运行环境", move |_| {
            let mut writer = None;
            let mut recoverable = false;
            let result = (|| -> Result<_, String> {
                ops::check_layout()?;
                if need_lock {
                    writer = Some(store::writer_lock()?)
                }
                let loaded =
                    Store::load().inspect_err(|_| recoverable = store::backup().is_ok())?;
                let task = ops::ensure_global_game_task();
                Ok((loaded, task))
            })();
            move |app: &mut App| {
                if writer.is_some() {
                    app.writer = writer
                }
                app.recoverable = recoverable;
                match result {
                    Ok((store, task)) => {
                        app.env_error.clear();
                        app.environment.failed = 0;
                        app.environment.retry_at = None;
                        app.appearance.apply_saved_mode(store.theme);
                        app.store = store;
                        app.invalidate_accounts();
                        app.watch.queue(&Changes {
                            full: true,
                            ..Default::default()
                        });
                        match task {
                            Ok(true) => app.notify(&format!(
                                "已自动创建全局 SYSTEM 任务 {}。",
                                store::global_game_task()
                            )),
                            Ok(false) => {}
                            Err(e) => app.warn(&format!(
                                "自动创建全局 SYSTEM 任务 {} 失败：{}",
                                store::global_game_task(),
                                e
                            )),
                        }
                    }
                    Err(e) => {
                        app.env_error = e;
                        app.environment.retry();
                    }
                }
            }
        })
    }
    pub(super) fn resume_deferred(&self) -> bool {
        self.env_error.is_empty()
            && self.writer.is_some()
            && !self.modal_open()
            && !self.environment.theme_pending()
            && (self.environment.reload || self.environment.deferred && !self.dirty())
    }
    pub(super) fn deadline(&self) -> Option<Instant> {
        let env = &self.environment;
        if !env.active {
            return None;
        }
        let mut next = env.next;
        let mut add = |t: Option<Instant>| {
            if let Some(at) = t {
                next = Some(next.map_or(at, |n| n.min(at)))
            }
        };
        add(env.retry_dir);
        if self.job.is_none() {
            if self.env_error.is_empty() && self.writer.is_some() {
                add(self.watch.due());
                if env.users.is_none() {
                    add(env.users_due)
                }
                add(env.theme_due.map(|(at, _)| at));
            } else if !self.modal_open() {
                add(env.retry_at)
            }
        }
        next
    }

    pub(super) fn request_users(&mut self) {
        if self.environment.active {
            self.environment.users_due = Some(Instant::now());
            self.wake.send();
        }
    }
    fn account_page(&self) -> bool {
        self.new_form.is_some() || self.selected.is_some() && self.page == 0
    }
    pub(super) fn invalidate_accounts(&mut self) {
        self.environment.users_due = Some(Instant::now());
        if let Some(edit) = &mut self.edit {
            edit.policy.invalidate()
        }
        if let Some(form) = &mut self.new_form {
            form.policy.invalidate()
        }
        self.policy_cache.clear();
    }
    pub(super) fn focus_refresh(&mut self) {
        if !self.environment.active
            || self
                .environment
                .last_focus
                .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
        {
            return;
        }
        self.environment.last_focus = Some(Instant::now());
        if self.env_error.is_empty() {
            self.invalidate_accounts();
            self.diag.changed();
        } else {
            self.environment.retry_at = Some(Instant::now());
        }
        self.wake.send();
    }
    pub(super) fn can_save_preferences(&self) -> bool {
        self.writer.is_some() && self.env_error.is_empty() && !self.environment.deferred
    }
    pub(super) fn observe_window(&mut self, current: WindowLayout) {
        let writable = self.can_save_preferences();
        let env = &mut self.environment;
        let initial = *env.initial_window.get_or_insert(current);
        let previous = env.observed_window.replace(current);
        // Keep observing during protection so a later close or maximize cannot
        // accidentally include a resize made while writes were suspended.
        if !writable {
            env.discard_preferences();
            return;
        }
        let Some(previous) = previous else {
            if self.store.window.is_none() {
                env.pending_window = Some(initial);
            }
            return;
        };
        if current == previous {
            return;
        }
        let mut next = env.pending_window.or(self.store.window).unwrap_or(initial);
        if current.width != previous.width {
            next.width = current.width;
        }
        if current.height != previous.height {
            next.height = current.height;
        }
        if current.maximized != previous.maximized {
            next.maximized = current.maximized;
        }
        env.pending_window = (Some(next) != self.store.window).then_some(next);
    }
    pub(super) fn save_theme_setting(&mut self) {
        if self.can_save_preferences() {
            // Only the last explicit click in a burst needs durable storage.
            self.environment.theme_due = Some((
                Instant::now() + Duration::from_millis(160),
                self.appearance.mode(),
            ));
            self.wake.send();
        } else {
            self.environment.discard_preferences();
        }
    }
    fn flush_preferences(&mut self) {
        if !self.can_save_preferences() {
            self.environment.discard_preferences();
            return;
        }
        if self.job.is_some() {
            return;
        }
        let mode = self
            .environment
            .theme_due
            .take()
            .map_or(self.store.theme, |(_, mode)| mode);
        let window = if self.close_pending {
            self.environment.pending_window.take()
        } else {
            None
        };
        if self.store.theme == mode && window.is_none() {
            return;
        }
        self.run_job(jobs::Progress::SavePreferences, move |store| {
            let result = store.save_preferences(mode, window);
            move |app: &mut App| {
                if let Err(e) = result {
                    app.close_pending = false;
                    app.warn(&format!("保存界面设置失败：{e}"))
                }
            }
        });
    }
    fn reload_manifest(&mut self) {
        self.environment.reload = false;
        // A save also triggers a file notification. Don't flash a busy state on re-read.
        self.run_job(jobs::Progress::CheckManifest, move |_| {
            let result = ops::check_layout().and_then(|_| Store::load());
            let recoverable =
                result.is_err() && ops::check_layout().is_ok() && store::backup().is_ok();
            move |app: &mut App| match result {
                Ok(latest) => app.apply_manifest(latest),
                Err(e) if app.dirty() => {
                    if !app.environment.deferred {
                        app.warn(&format!(
                            "环境检查失败，已保留当前输入。请核对目录和清单。\n{e}"
                        ))
                    }
                    app.environment.deferred = true;
                }
                Err(e) => {
                    app.env_error = e;
                    app.environment.deferred = false;
                    app.recoverable = recoverable;
                    app.environment.retry();
                }
            }
        })
    }

    pub(super) fn background(&mut self, ctx: &egui::Context) -> Background {
        let finished = self.collect_job();
        if !self.can_save_preferences() {
            self.environment.discard_preferences();
        }
        if self.close_pending && self.job.is_none() {
            self.flush_preferences();
            if self.job.is_none() {
                self.close_pending = false;
                return Background::Close;
            }
        }
        if self.poll_changes(ctx) || finished {
            Background::Repaint
        } else {
            Background::Idle
        }
    }
    fn poll_changes(&mut self, ctx: &egui::Context) -> bool {
        if !self.environment.active {
            return false;
        }
        let mut repaint = false;
        let changes = self.environment.events(&self.wake);
        if changes.appearance {
            self.appearance.settings_changed();
            repaint = true;
        }
        if changes.accounts {
            self.invalidate_accounts();
            repaint = true
        }
        if !self.env_error.is_empty() || self.writer.is_none() {
            if changes.manifest() && !changes.full {
                self.environment.retry_at = Some(Instant::now())
            }
            if !self.modal_open()
                && self
                    .environment
                    .retry_at
                    .is_some_and(|t| Instant::now() >= t)
            {
                self.init();
            }
            return repaint;
        }
        self.watch.queue(&changes);
        self.environment.reload |= changes.manifest();
        if changes.health() {
            self.diag.changed();
        } else if let Some(rec) = self.selected_record() {
            let dir = rec.name.clone();
            self.diag.paths_changed(&dir, &changes.paths);
        }
        if let Some(rx) = &self.environment.users {
            match rx.try_recv() {
                Ok(users) => {
                    if users != self.local_users {
                        self.local_users = users;
                        repaint = true
                    }
                    self.environment.users = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => self.environment.users = None,
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if self.job.is_some() {
            return repaint;
        }
        if !self.account_page() {
            self.environment.users_due = None;
        }
        if self
            .environment
            .users_due
            .is_some_and(|t| Instant::now() >= t)
            && self.environment.users.is_none()
        {
            let (tx, rx) = mpsc::channel();
            self.environment.users = Some(rx);
            self.environment.users_due = self.account_page().then(|| Instant::now() + ACCOUNTS);
            let wake = self.wake.clone();
            std::thread::spawn(move || {
                let _ = tx.send(ops::list_local_users());
                wake.send();
            });
        }
        if self
            .environment
            .theme_due
            .is_some_and(|(t, _)| Instant::now() >= t)
        {
            self.flush_preferences();
        }
        if self.resume_deferred() {
            self.reload_manifest();
        }
        if self.job.is_some() {
            return repaint;
        }
        if let Some(report) = self.watch.poll(&self.wake) {
            repaint = true;
            let fixed = format!("已自动收紧 {} 个文件/目录的权限或所有权。", report.changed);
            if report.changed != 0 {
                self.refresh_checks()
            }
            if report.issues_changed {
                self.notices.clear(notice::Source::Files)
            }
            if !report.issues.is_empty() {
                let prefix = if report.changed == 0 {
                    String::new()
                } else {
                    format!("{fixed}\n")
                };
                self.notices.event(
                    notice::Source::Files,
                    true,
                    &format!("{prefix}以下项目需要核实\n{}", report.issues.join("\n")),
                );
            } else if report.changed != 0 {
                self.notify(&fixed)
            }
        }
        let selected = self
            .store
            .records
            .iter()
            .find(|r| Some(&r.id) == self.selected.as_ref());
        repaint | self.diag.tick(ctx, selected)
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
        if latest.window != self.store.window {
            self.environment.pending_window = None;
        }
        self.search.clear();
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
fn protected_preferences_do_not_leak_into_later_saves() {
    let mut app = App::empty();
    let initial = WindowLayout {
        width: 1200,
        height: 780,
        maximized: false,
    };
    let resized = WindowLayout {
        width: 1500,
        height: 900,
        ..initial
    };
    let zoomed = WindowLayout {
        maximized: true,
        ..resized
    };
    app.store.window = Some(initial);
    app.observe_window(initial);
    app.appearance.apply_saved_mode(ThemeMode::Dark);
    assert!(!app.can_save_preferences());
    app.observe_window(resized);
    app.save_theme_setting();
    assert!(!app.environment.preferences_pending());
    app.writer = Some(store::writer_lock().unwrap());
    app.env_error = "写入已暂停".into();
    assert!(!app.can_save_preferences());
    app.observe_window(zoomed);
    app.save_theme_setting();
    assert!(!app.environment.preferences_pending());
    app.env_error.clear();
    app.environment.deferred = true;
    assert!(!app.can_save_preferences());
    app.observe_window(resized);
    app.save_theme_setting();
    assert_eq!(app.appearance.mode(), ThemeMode::Dark);
    assert_eq!(app.store.theme, ThemeMode::Auto);
    assert_eq!(app.store.window, Some(initial));
    assert!(app.store.loaded.is_none());
    app.environment.deferred = false;
    assert!(app.can_save_preferences());
    app.observe_window(resized);
    assert!(!app.environment.preferences_pending());
    app.close_pending = true;
    app.flush_preferences();
    assert!(app.job.is_none());

    // Maximizing after recovery must preserve the original normal dimensions.
    app.observe_window(zoomed);
    assert_eq!(
        app.environment.pending_window,
        Some(WindowLayout {
            maximized: true,
            ..initial
        })
    );
    assert!(!app.environment.theme_pending());
    for _ in 0..120 {
        app.save_theme_setting();
    }
    assert!(app.environment.theme_pending());
    assert!(app.job.is_none());
    app.environment.deferred = true;
    app.flush_preferences();
    assert!(!app.environment.preferences_pending() && app.job.is_none());
    assert!(app.store.loaded.is_none());
}

#[test]
fn external_updates_keep_page_and_clear_deleted_selection() {
    let mut app = App::empty();
    let record = store::test_record("r1", "A", "LocalAdmin");
    app.store.records.push(record);
    app.select("r1".into());
    app.page = 2;
    let mut latest = app.store.clone();
    latest.loaded = Some("updated".into());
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

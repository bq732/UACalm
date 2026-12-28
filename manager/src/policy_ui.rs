//! Per-form Windows state. A reply belongs only to the account that requested it.
use super::*;
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct Panel {
    name: String,
    sid: Option<String>,
    requested: Option<Instant>,
    settle_until: Option<Instant>,
    job: Option<mpsc::Receiver<Result<ops::PolicyEdit, String>>>,
    state: Option<ops::PolicyEdit>,
    preview: Option<ops::PolicyEdit>,
    error: Option<String>,
}
impl Panel {
    pub fn preview(&mut self, r: &Record, cached: Option<&ops::PolicyEdit>) {
        self.switch(&r.admin_account, Some(&r.admin_sid));
        self.preview = cached
            .filter(|v| v.sid == r.admin_sid && !v.dirty())
            .cloned();
    }
    pub fn dirty(&self) -> bool {
        self.state.as_ref().is_some_and(ops::PolicyEdit::dirty)
    }
    pub fn current(&self) -> Option<ops::PolicyEdit> {
        if self.error.is_some() {
            return None;
        }
        self.state.clone()
    }
    pub fn ready(&self) -> bool {
        self.state.is_some() && self.error.is_none()
    }
    fn switch(&mut self, name: &str, sid: Option<&str>) {
        if self.name != name || self.sid.as_deref() != sid {
            *self = Self {
                name: name.to_string(),
                sid: sid.map(str::to_owned),
                settle_until: sid
                    .is_none()
                    .then(|| Instant::now() + Duration::from_millis(280)),
                ..Default::default()
            };
        }
    }
    fn accept(&mut self, result: Result<ops::PolicyEdit, String>) {
        self.preview = None;
        match result {
            Err(e) => {
                self.error = Some(e);
                if !self.dirty() {
                    self.state = None;
                }
            }
            Ok(latest) if self.dirty() => {
                if self.state.as_ref().is_some_and(|edit| {
                    edit.sid != latest.sid || edit.before != latest.before || !latest.editable
                }) {
                    self.error = Some("系统设置或账户身份已变化。请重新读取后再修改。".into());
                } else {
                    self.error = None;
                }
            }
            Ok(latest) => {
                self.state = Some(latest);
                self.error = None;
            }
        }
    }
    fn tick(&mut self, ctx: &egui::Context) {
        if let Some(until) = self.settle_until {
            let remaining = until.saturating_duration_since(Instant::now());
            if !remaining.is_zero() {
                ctx.request_repaint_after(remaining);
                return;
            }
            self.settle_until = None;
        }
        if let Some(rx) = &self.job {
            let result = match rx.try_recv() {
                Ok(r) => r,
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(100));
                    return;
                }
                Err(_) => Err("读取登录设置中断，请重试。".into()),
            };
            self.job = None;
            self.accept(result);
        }
        let interval = Duration::from_secs(4);
        ctx.request_repaint_after(interval);
        if self.requested.is_some_and(|t| t.elapsed() < interval) {
            return;
        }
        self.requested = Some(Instant::now());
        let name = self.name.clone();
        let sid = self.sid.clone();
        let ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();
        self.job = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(ops::read_policy(&name, sid.as_deref()));
            ctx.request_repaint();
        });
    }
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        name: &str,
        bound: Option<&str>,
        enabled: bool,
        store: &Store,
    ) {
        let name = name.trim();
        self.switch(name, bound);
        if name.is_empty() {
            muted(ui, "填写账户名后会读取 Windows 登录设置。");
            return;
        }
        self.tick(ui.ctx());
        ui.add_space(3.);
        let color = palette(ui).red;
        let mut reload = false;
        ui.horizontal_wrapped(|ui| {
            muted(
                ui,
                if self.dirty() {
                    "登录设置 · 尚未保存"
                } else if self.ready() || self.preview.is_some() {
                    "登录设置 · 来自 Windows"
                } else {
                    "登录设置 · 正在读取"
                },
            );
            reload = ui
                .small_button(if self.dirty() {
                    "放弃策略修改并重新读取"
                } else {
                    "重新读取"
                })
                .clicked();
        });
        if reload {
            *self = Self::default();
            ui.ctx().request_repaint();
            return;
        }
        if let Some(e) = &self.error {
            ui.add(egui::Label::new(RichText::new(e).color(color)).wrap());
        }
        let loaded = self.state.is_some();
        let mut blank = ops::PolicyEdit {
            sid: bound.unwrap_or_default().into(),
            before: Default::default(),
            value: Default::default(),
            editable: true,
        };
        let placeholder = self.preview.is_none() && !loaded;
        let edit = self
            .state
            .as_mut()
            .or(self.preview.as_mut())
            .unwrap_or(&mut blank);
        let count = store
            .records
            .iter()
            .filter(|r| {
                r.admin_sid == edit.sid
                    || (r.admin_sid.is_empty() && r.admin_account.eq_ignore_ascii_case(name))
            })
            .count();
        if count > usize::from(bound.is_some()) {
            ui.colored_label(
                color,
                format!("此账户已有 {count} 条关联记录，保存后会同时生效。"),
            );
        }
        if !edit.editable {
            muted(ui, "当前管理账户或身份无法核实，登录设置只读。");
        }
        ui.add_enabled_ui(
            loaded && enabled && edit.editable && self.error.is_none(),
            |ui| {
                check_group(ui, &mut edit.value.rights);
                ui.horizontal_wrapped(|ui| {
                    if placeholder {
                        muted(ui, "读取后显示登录界面设置。");
                    } else if edit.before.hidden {
                        let mut restore = !edit.value.hidden;
                        ui.checkbox(&mut restore, "恢复在登录界面显示（当前已隐藏）");
                        edit.value.hidden = !restore;
                    } else {
                        muted(ui, "登录界面未设置隐藏。");
                    }
                });
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn loaded(name: &str) -> ops::PolicyEdit {
        ops::PolicyEdit {
            sid: name.into(),
            before: Default::default(),
            value: Default::default(),
            editable: true,
        }
    }
    #[test]
    fn loading_and_loaded_controls_reserve_the_same_space() {
        let ctx = egui::Context::default();
        theme::install(&ctx, false);
        setup_fonts(&ctx);
        let mut panel = Panel::default();
        panel.switch("A", Some("S1"));
        panel.requested = Some(Instant::now());
        let mut top = None;
        for state in 0..3 {
            if state != 0 {
                let mut value = loaded("S1");
                value.before.hidden = state == 2;
                value.value = value.before;
                panel.accept(Ok(value));
            }
            let mut y = 0.;
            let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    ui.set_width(600.);
                    panel.show(ui, "A", Some("S1"), true, &Store::default());
                    y = ui.cursor().top();
                });
            });
            out.textures_delta.clear();
            if let Some(previous) = top {
                assert_eq!(previous, y);
            }
            top = Some(y);
        }
    }
    #[test]
    fn stale_account_cannot_reuse_a_draft_or_reply() {
        let mut p = Panel::default();
        p.switch("a", None);
        p.accept(Ok(loaded("A")));
        assert!(!p.dirty() && p.ready());
        p.state.as_mut().unwrap().value.rights.service = true;
        let (tx, rx) = mpsc::channel();
        p.job = Some(rx);
        p.switch("b", None);
        assert!(!p.ready() && !p.dirty());
        assert!(tx.send(Ok(loaded("A"))).is_err());
        p.accept(Err("failed".into()));
        assert!(p.current().is_none());
    }
    #[test]
    fn background_reload_preserves_edits_and_blocks_conflicts() {
        let mut p = Panel::default();
        let mut policy = loaded("A");
        p.accept(Ok(policy.clone()));
        p.state.as_mut().unwrap().value.rights.service = true;
        p.accept(Ok(policy.clone()));
        assert!(p.ready() && p.dirty());
        policy.before.rights.network = true;
        p.accept(Ok(policy));
        assert!(!p.ready() && p.dirty());
    }
}

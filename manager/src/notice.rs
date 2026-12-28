use super::*;
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Source {
    Action,
    Check,
    Files,
}

#[derive(Default)]
pub(super) struct Notices {
    queue: VecDeque<(bool, String, Source)>,
    since: Option<Instant>,
}
impl Notices {
    fn push(&mut self, warning: bool, text: &str) {
        self.event(Source::Action, warning, text);
    }
    pub(super) fn clear(&mut self, source: Source) {
        if self.queue.front().is_some_and(|item| item.2 == source) {
            self.since = None;
        }
        self.queue.retain(|item| item.2 != source);
    }
    pub(super) fn event(&mut self, source: Source, warning: bool, text: &str) {
        if source != Source::Action {
            self.clear(source);
        }
        if self
            .queue
            .iter()
            .any(|(w, s, _)| *w == warning && s == text)
        {
            return;
        }
        if warning {
            self.queue.retain(|(w, _, _)| *w);
            self.since = None;
        }
        self.queue.push_back((warning, text.to_owned(), source));
    }
    fn dismiss(&mut self) {
        self.queue.pop_front();
        self.since = None;
    }
    pub(super) fn show(&mut self, ctx: &egui::Context, hidden: bool) {
        if hidden {
            self.since = None;
            return;
        }
        let Some((warning, message, _)) = self.queue.front() else {
            return;
        };
        let mut close = false;
        let response = egui::Area::new(egui::Id::unique("notification"))
            .order(egui::Order::Foreground)
            .movable(false)
            .anchor(egui::Align2::RIGHT_BOTTOM, [-18., -18.])
            .show(ctx, |ui| {
                let pal = palette(ui);
                let color = if *warning { pal.red } else { pal.green };
                surface(ui)
                    .fill(pal.bg)
                    .stroke(egui::Stroke::new(1., color))
                    .show(ui, |ui| {
                        ui.set_width((ctx.content_rect().width() - 76.).clamp(160., 420.));
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(if *warning {
                                    "需要处理"
                                } else {
                                    "操作结果"
                                })
                                .color(color)
                                .strong(),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    close = ui.button("关闭").clicked();
                                },
                            );
                        });
                        egui::ScrollArea::vertical()
                            .id_salt(message)
                            .max_height(ctx.content_rect().height() * 0.38)
                            .show(ui, |ui| {
                                ui.add(egui::Label::new(message).wrap().selectable(true));
                            });
                    });
            })
            .response;
        if !warning {
            if response.contains_pointer() {
                self.since = None;
            }
            let elapsed = self.since.get_or_insert_with(Instant::now).elapsed();
            let left = Duration::from_secs(5).saturating_sub(elapsed);
            close |= left.is_zero();
            ctx.request_repaint_after(left);
        }
        if close {
            self.dismiss();
            ctx.request_repaint();
        }
    }
}
impl App {
    pub(super) fn notify(&mut self, text: &str) {
        self.notices.push(false, text);
    }
    pub(super) fn warn(&mut self, text: &str) {
        self.notices.push(true, text);
    }
}

#[test]
fn warning_is_visible_until_dismissed_and_not_repeated() {
    let mut n = Notices::default();
    n.push(false, "完成");
    n.push(true, "故障");
    n.push(true, "故障");
    n.push(false, "完成");
    let ctx = egui::Context::default();
    let mut out = ctx.run_ui(Default::default(), |_| n.show(&ctx, false));
    out.textures_delta.clear();
    assert_eq!(n.queue.len(), 2);
    assert!(n.since.is_none());
    n.dismiss();
    assert_eq!(n.queue[0].1, "完成");
}

#[test]
fn new_check_supersedes_previous_warning() {
    let mut n = Notices::default();
    n.event(Source::Check, true, "校验失败");
    n.event(Source::Files, true, "文件");
    n.event(Source::Check, false, "校验通过");
    assert_eq!(n.queue.len(), 2);
    assert_eq!(n.queue[0].1, "文件");
    assert_eq!(n.queue[1].1, "校验通过");
}

//! No Windows handles cross the thread boundary. Keep at most one job in flight.
use crate::{ops, store::Record};
use std::{
    collections::{HashMap, VecDeque},
    sync::mpsc,
    time::Duration,
};
fn target_error(error: &str) -> String {
    let reason = if error.contains("target rejected —") {
        "快捷方式指向的程序或其所在目录权限不安全。请核实下方路径和账户，外部文件不会自动修改。"
    } else if error.contains("working directory rejected") {
        "快捷方式的起始目录权限不安全。请检查「起始位置」，外部目录不会自动修改。"
    } else if error.contains("working directory") {
        "快捷方式的起始目录无效或无法访问，请检查「起始位置」。"
    } else if error.contains("is owned by untrusted") {
        "文件或目录的所有者不受信任。请由管理员核实来源后重新部署。"
    } else if error.contains("grants write-like") || error.contains("NULL DACL") {
        "文件或目录允许非管理员写入，请核实下方路径和账户。"
    } else if error.contains("shortcut") {
        "无法使用此快捷方式。请检查目标是否为可访问的本地 .exe 文件。"
    } else {
        "无法校验此启动目标。"
    };
    format!("{reason}\n{error}")
}
pub type Results = HashMap<String, Result<(), String>>;
#[derive(Default)]
pub struct Snapshot {
    pub checks: Vec<ops::CheckLine>,
    pub scan_error: Option<String>,
    pub names: Vec<String>,
    pub targets: Results,
}
struct Reply {
    epoch: u64,
    snap: Snapshot,
}
struct Job {
    result: mpsc::Receiver<Reply>,
    listing: mpsc::Receiver<(u64, Vec<String>)>,
}
#[derive(Default)]
pub struct Diagnostics {
    epoch: u64,
    active: Option<String>,
    recent: VecDeque<(String, Snapshot)>,
    queued: bool,
    manual: bool,
    pub notice: Option<(bool, String)>,
    job: Option<Job>,
    pub snap: Snapshot,
}
impl Diagnostics {
    pub fn reset(&mut self) {
        self.recent.clear();
        self.active = None;
        self.snap = Snapshot::default();
        self.manual = false;
        self.notice = None;
        self.refresh();
    }
    pub fn select(&mut self, id: &str) {
        if let Some(previous) = self.active.replace(id.into()) {
            self.recent
                .push_front((previous, std::mem::take(&mut self.snap)));
            self.recent.truncate(12);
        }
        self.snap = self
            .recent
            .iter()
            .position(|(key, _)| key == id)
            .and_then(|i| self.recent.remove(i))
            .map(|(_, snap)| snap)
            .unwrap_or_default();
        self.notice = None;
        self.manual = false;
        self.refresh();
    }
    // Form changes invalidate outstanding results. Directory notifications just queue
    // one follow-up pass so continuous writes cannot starve the UI.
    pub fn refresh(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.queued = true;
    }
    pub fn changed(&mut self) {
        self.queued = true;
    }
    pub fn requested(&mut self) {
        self.manual = true;
        self.refresh();
    }
    fn accept(&mut self, s: Snapshot) {
        let requested = std::mem::take(&mut self.manual);
        let errors = s
            .names
            .iter()
            .filter_map(|name| match s.targets.get(name) {
                Some(Err(e)) => Some(format!("{name}\n{e}")),
                _ => None,
            })
            .collect::<Vec<_>>();
        let changed = s.targets != self.snap.targets || s.scan_error != self.snap.scan_error;
        if requested || changed {
            self.notice = if let Some(e) = &s.scan_error {
                Some((true, format!("目录检查失败\n{e}")))
            } else if !errors.is_empty() {
                Some((
                    true,
                    format!(
                        "{} 个启动目标校验失败\n{}",
                        errors.len(),
                        errors.join("\n\n")
                    ),
                ))
            } else if requested
                || self.snap.scan_error.is_some()
                || self.snap.targets.values().any(Result::is_err)
            {
                Some((
                    false,
                    if s.names.is_empty() {
                        "当前没有启动目标。".into()
                    } else {
                        format!("{} 个启动目标全部通过校验。", s.names.len())
                    },
                ))
            } else {
                None
            };
        }
        self.snap = s;
    }
    pub fn busy(&self) -> bool {
        self.manual
    }
    pub fn tick(&mut self, ctx: &egui::Context, rec: Option<&Record>) {
        if let Some(job) = &self.job {
            match job.result.try_recv() {
                Ok(reply) => {
                    self.job = None;
                    if reply.epoch == self.epoch {
                        self.accept(reply.snap);
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.job = None;
                    if !self.queued {
                        self.accept(failed("检查中断，将自动重试。".into()));
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {
                    if let Ok((epoch, names)) = job.listing.try_recv() {
                        if epoch == self.epoch {
                            self.snap.names = names;
                            self.snap.scan_error = None;
                        }
                    }
                    ctx.request_repaint_after(Duration::from_millis(200));
                    return;
                }
            }
        }
        let Some(rec) = rec else { return };
        if !std::mem::take(&mut self.queued) {
            return;
        }
        let rec = rec.clone();
        let epoch = self.epoch;
        let (tx, result) = mpsc::channel();
        let (early, listing) = mpsc::channel();
        self.job = Some(Job { result, listing });
        let ctx = ctx.clone();
        ctx.request_repaint_after(Duration::from_millis(200));
        let previous = self.snap.names.clone();
        std::thread::spawn(move || {
            let snap = match ops::check_paths(&rec) {
                Err(error) => failed(error),
                Ok(()) => {
                    let names = ops::scan_targets(&rec);
                    if names != previous {
                        let _ = early.send((epoch, names.clone()));
                        ctx.request_repaint();
                    }
                    let targets = names
                        .iter()
                        .map(|n| {
                            (
                                n.clone(),
                                ops::verify_target(&rec, n).map_err(|e| target_error(&e)),
                            )
                        })
                        .collect::<Results>();
                    let mut checks = ops::verify_record(&rec);
                    let valid = targets.values().filter(|v| v.is_ok()).count();
                    checks.push(ops::CheckLine {
                        ok: valid > 0 && valid == names.len(),
                        text: if names.is_empty() {
                            "尚未添加启动目标，请在「启动目标」中打开文件夹添加程序".into()
                        } else {
                            format!("启动目标通过 {}/{}", valid, names.len())
                        },
                    });
                    for n in &names {
                        if let Some(Err(e)) = targets.get(n) {
                            checks.push(ops::CheckLine {
                                ok: false,
                                text: format!("{n}\n{e}"),
                            });
                        }
                    }
                    Snapshot {
                        checks,
                        names,
                        targets,
                        scan_error: None,
                    }
                }
            };
            let _ = tx.send(Reply { epoch, snap });
            ctx.request_repaint();
        });
    }
}
fn failed(text: String) -> Snapshot {
    Snapshot {
        scan_error: Some(text.clone()),
        checks: vec![ops::CheckLine { ok: false, text }],
        ..Default::default()
    }
}
#[test]
fn switching_restores_only_same_record_and_ignores_late_replies() {
    let (tx, result) = mpsc::channel();
    let (early, listing) = mpsc::channel();
    let mut d = Diagnostics::default();
    d.select("a");
    d.accept(Snapshot {
        names: vec!["a.exe".into()],
        ..Default::default()
    });
    let epoch = d.epoch;
    d.job = Some(Job { result, listing });
    d.select("b");
    early.send((epoch, vec!["stale".into()])).unwrap();
    let ctx = egui::Context::default();
    d.tick(&ctx, None);
    assert!(d.snap.names.is_empty());
    tx.send(Reply {
        epoch,
        snap: failed("stale".into()),
    })
    .unwrap();
    d.tick(&ctx, None);
    assert!(d.snap.scan_error.is_none());
    d.select("a");
    assert_eq!(d.snap.names, ["a.exe"]);
    assert!(d.queued && !d.busy());
}

#[test]
fn background_poll_preserves_status_and_queues_one_pass() {
    let (tx, result) = mpsc::channel();
    let (early, listing) = mpsc::channel();
    let mut d = Diagnostics {
        job: Some(Job { result, listing }),
        ..Default::default()
    };
    d.snap.checks.push(ops::CheckLine {
        ok: true,
        text: "ok".into(),
    });
    early.send((0, vec!["new.exe".into()])).unwrap();
    d.changed();
    d.changed();
    let ctx = egui::Context::default();
    d.tick(&ctx, None);
    assert!(d.snap.checks[0].ok && d.queued && !d.busy());
    assert_eq!(d.snap.names, ["new.exe"]);
    tx.send(Reply {
        epoch: 0,
        snap: failed("error".into()),
    })
    .unwrap();
    d.tick(&ctx, None);
    assert!(d.snap.scan_error.is_some() && d.queued);
}

#[test]
fn validation_shows_full_error_once_and_again_on_request() {
    let raw=format!("shortcut '{}' target rejected — its program directory must be writable only by Administrators/SYSTEM/TrustedInstaller: directory 'C:\\Test' grants write-like rights to untrusted principal Users", "长路径".repeat(65));
    let message = target_error(&raw);
    assert!(message.starts_with("快捷方式指向的程序"));
    assert!(message.ends_with(&raw));
    let mut d = Diagnostics::default();
    let failure = || Snapshot {
        names: vec!["x.lnk".into()],
        targets: HashMap::from([("x.lnk".into(), Err(message.clone()))]),
        ..Default::default()
    };
    d.accept(failure());
    assert!(d.notice.take().unwrap().1.ends_with(&raw));
    d.accept(failure());
    assert!(d.notice.is_none());
    d.requested();
    d.accept(failure());
    assert!(d.notice.take().unwrap().0);
}

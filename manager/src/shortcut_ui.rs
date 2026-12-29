//! Confirm overwrites explicitly. Look up each profile on open or refresh,
//! never in the frame loop. Recheck the selection just before applying it.
use super::*;
use std::path::PathBuf;

type Preview = Result<(PathBuf, bool), String>;

struct Row {
    user: String,
    preview: Preview,
    selected: bool,
}

pub(super) struct ShortcutDialog {
    record_id: String,
    rel: String,
    rows: Vec<Row>,
    overwrite: bool,
    notice: Option<String>,
}

fn preview(rec: &Record, rel: &str, user: &str) -> Preview {
    let path = ops::desktop_shortcut_path(rec, rel, user)?;
    let exists = path
        .try_exists()
        .map_err(|e| format!("无法检查桌面文件。{e}"))?;
    Ok((path, exists))
}

impl ShortcutDialog {
    pub(super) fn new(rec: &Record, rel: String) -> Self {
        let rows = rec
            .allowed_users
            .iter()
            .map(|user| Row {
                user: user.clone(),
                preview: preview(rec, &rel, user),
                selected: false,
            })
            .collect();
        Self {
            record_id: rec.id.clone(),
            rel,
            rows,
            overwrite: false,
            notice: None,
        }
    }

    fn counts(&self) -> (usize, usize) {
        let selected = self.rows.iter().filter(|r| r.selected && r.preview.is_ok());
        (
            selected.clone().count(),
            selected
                .filter(|r| matches!(r.preview, Ok((_, true))))
                .count(),
        )
    }

    fn ready(&self) -> bool {
        let (n, replacements) = self.counts();
        n > 0 && (replacements == 0 || self.overwrite)
    }

    fn reload(&mut self, rec: &Record) -> bool {
        let rel = self.rel.clone();
        self.recheck(|user| preview(rec, &rel, user))
    }

    fn recheck(&mut self, mut check: impl FnMut(&str) -> Preview) -> bool {
        let mut changed = false;
        for row in &mut self.rows {
            let current = check(&row.user);
            changed |= row.selected && current != row.preview;
            row.selected &= current.is_ok();
            row.preview = current;
        }
        if changed {
            self.overwrite = false;
            self.notice = Some("桌面位置或文件状态已变化。请重新核对后再创建。".into());
        }
        changed
    }
}

impl App {
    pub(super) fn show_shortcuts(&mut self, ctx: &egui::Context) {
        let Some(mut dlg) = self.shortcut_dialog.take() else {
            return;
        };
        let Some(index) = self.store.find(&dlg.record_id) else {
            return;
        };
        let rec = &self.store.records[index];
        let mut open = true;
        let mut reload = false;
        let mut create = false;
        let mut cancel = false;
        egui::Window::new("添加桌面快捷方式")
            .default_width(450.)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .open(&mut open)
            .show(ctx, |ui| {
                let pal = palette(ui);
                ui.set_width(450.);
                ui.add(egui::Label::new(RichText::new(&dlg.rel).strong()).truncate())
                    .on_hover_text(&dlg.rel);
                ui.horizontal(|ui| {
                    ui.label("选择要添加快捷方式的账户");
                    if ui.small_button("重新检查桌面").clicked() {
                        dlg.notice = None;
                        reload = true;
                    }
                });
                ui.separator();
                egui::ScrollArea::vertical()
                    .max_height(196.)
                    .show(ui, |ui| {
                        for row in &mut dlg.rows {
                            ui.push_id(&row.user, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    if ui
                                        .add_enabled(
                                            row.preview.is_ok(),
                                            egui::Checkbox::new(&mut row.selected, &row.user),
                                        )
                                        .changed()
                                    {
                                        dlg.overwrite = false;
                                        dlg.notice = None;
                                    }
                                    match &row.preview {
                                        Err(e) => {
                                            ui.add(
                                                egui::Label::new(RichText::new(e).color(pal.red))
                                                    .wrap(),
                                            );
                                        }
                                        Ok((file, exists)) => {
                                            ui.colored_label(
                                                if *exists { pal.red } else { pal.mute },
                                                if *exists {
                                                    "已有同名快捷方式"
                                                } else {
                                                    "可创建"
                                                },
                                            )
                                            .on_hover_text(file.display().to_string());
                                        }
                                    }
                                });
                            });
                        }
                    });
                let (n, replacements) = dlg.counts();
                if replacements > 0 {
                    ui.checkbox(
                        &mut dlg.overwrite,
                        RichText::new(format!("确认覆盖选中的 {replacements} 个同名快捷方式"))
                            .color(pal.red),
                    );
                }
                if let Some(message) = &dlg.notice {
                    egui::ScrollArea::vertical()
                        .id_salt("failures")
                        .max_height(110.)
                        .show(ui, |ui| {
                            ui.add(egui::Label::new(RichText::new(message).color(pal.red)).wrap());
                        });
                }
                ui.separator();
                ui.horizontal(|ui| {
                    let label = if replacements > 0 {
                        "创建并覆盖"
                    } else {
                        "创建"
                    };
                    create = ui
                        .add_enabled_ui(dlg.ready(), |ui| primary(ui, label))
                        .inner;
                    cancel = ui.button("取消").clicked();
                    muted(ui, format!("已选 {n} / {} 个账户", dlg.rows.len()));
                });
            });
        if !open || cancel {
            return;
        }
        if !reload && !create {
            self.shortcut_dialog = Some(dlg);
            return;
        }
        let rec = rec.clone();
        self.run_job("正在检查桌面快捷方式", move |_| {
            let rec = &rec;
            let changed = dlg.reload(rec);
            let mut done = None;
            if create && dlg.ready() && !changed {
                let mut lines = Vec::new();
                let mut failed = 0;
                for row in dlg.rows.iter_mut().filter(|r| r.selected) {
                    match ops::create_desktop_shortcut(rec, &dlg.rel, &row.user) {
                        Ok(path) => {
                            lines.push(format!("{} → {}", row.user, path.display()));
                            row.selected = false;
                            row.preview = Ok((path, true));
                        }
                        Err(e) => {
                            lines.push(format!("{} 创建失败。{e}", row.user));
                            failed += 1;
                        }
                    }
                }
                if failed == 0 {
                    done = Some(format!(
                        "已创建 {} 个桌面快捷方式。\n{}",
                        lines.len(),
                        lines.join("\n")
                    ));
                } else {
                    dlg.notice = Some(format!(
                        "成功 {} 个，失败 {failed} 个。可重试失败项。\n{}",
                        lines.len() - failed,
                        lines.join("\n")
                    ));
                    dlg.overwrite = false;
                }
            }

            move |app: &mut App| {
                if let Some(message) = done {
                    app.notify(&message)
                } else {
                    app.shortcut_dialog = Some(dlg)
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_selection_and_explicit_overwrite() {
        let mut dlg = ShortcutDialog {
            record_id: "r1".into(),
            rel: "目标".into(),
            rows: vec![
                Row {
                    user: "甲".into(),
                    selected: false,
                    preview: Ok(("示例.lnk".into(), true)),
                },
                Row {
                    user: "乙".into(),
                    selected: false,
                    preview: Err("无桌面".into()),
                },
            ],
            overwrite: false,
            notice: None,
        };
        assert!(!dlg.ready());
        dlg.rows[0].selected = true;
        assert!(!dlg.ready());
        dlg.overwrite = true;
        assert!(dlg.ready());
        dlg.rows[0].selected = false;
        assert!(!dlg.ready());
    }

    #[test]
    fn changes_to_selected_desktop_require_another_confirmation() {
        let mut dlg = ShortcutDialog {
            record_id: "r1".into(),
            rel: "示例".into(),
            rows: vec![Row {
                user: "甲".into(),
                selected: true,
                preview: Ok(("示例.lnk".into(), false)),
            }],
            overwrite: false,
            notice: None,
        };
        assert!(dlg.ready());
        assert!(dlg.recheck(|_| Ok(("示例.lnk".into(), true))));
        assert!(!dlg.ready());
        dlg.overwrite = true;
        assert!(!dlg.recheck(|_| Ok(("示例.lnk".into(), true))));
        assert!(dlg.ready());
        assert!(dlg.recheck(|_| Ok(("另一桌面/示例.lnk".into(), true))));
        assert!(!dlg.ready());
        assert!(dlg.recheck(|_| Err("桌面不可用".into())));
        assert!(!dlg.rows[0].selected);
        assert!(!dlg.ready());
    }
}

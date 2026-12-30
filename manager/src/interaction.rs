//! Navigation and validation are independent of Windows management calls.
use super::*;

/// Only translate the two directory diagnostics. Validation still happens in
/// check_layout, and the complete diagnostic is available in the details.
pub(super) fn directory_problem(error: &str) -> Option<&'static str> {
    let text = error.strip_prefix("directory '")?.rsplit_once("' ")?.1;
    if text.starts_with("is owned by untrusted principal ") {
        Some("目录所有者不符合要求。请使用由 Administrators、SYSTEM 或 TrustedInstaller 持有的专用目录。")
    } else if text.starts_with("grants write-like rights ") {
        Some("目录允许其他账户修改文件。请使用仅可信管理员可写的专用目录。")
    } else {
        None
    }
}

pub(super) fn account_picker(ui: &mut egui::Ui, field: &mut String, users: &[String]) {
    if users.is_empty() {
        return;
    }
    let selected = parse_users(field, users);
    ui.horizontal_wrapped(|ui| {
        muted(ui, "本机账户");
        for user in users {
            let added = selected.iter().any(|name| name.eq_ignore_ascii_case(user));
            if ui
                .add_enabled(!added, egui::Button::new(user).small().selected(added))
                .on_disabled_hover_text("已加入名单，可在上方文本框中移除")
                .clicked()
            {
                if !field.trim().is_empty() {
                    field.push_str(", ");
                }
                field.push_str(user);
            }
        }
    });
}

pub(super) enum Destination {
    /// 0 = 专用管理员账户，1 = 自动提权
    New(u8),
    Select(String),
    Overview,
    Close,
}

impl Destination {
    pub(super) fn button(&self) -> &'static str {
        match self {
            Self::New(_) => "放弃并新建",
            Self::Select(_) => "放弃并切换",
            Self::Overview => "放弃修改",
            Self::Close => "放弃并退出",
        }
    }
}

impl NewForm {
    pub(super) fn dirty(&self) -> bool {
        let base = Self::default();
        !self.name.is_empty()
            || self.create_new_admin != base.create_new_admin
            || self.admin_account != base.admin_account
            || !self.existing_pw.is_empty()
            || !self.allowed_users.is_empty()
            || self.initial != base.initial
            || self.policy.dirty()
    }

    pub(super) fn missing(&self) -> Option<&'static str> {
        if let Some(reason) = store::name_error(&self.name) {
            return Some(reason);
        }
        if self.standard {
            let has_user = self
                .allowed_users
                .split([',', ';', '\n', '、', '，', ' '])
                .any(|s| !s.trim().is_empty());
            return if has_user {
                None
            } else {
                Some("请填写可提权用户")
            };
        }
        let account = &self.admin_account;
        if account.trim().is_empty() {
            Some("请填写管理员账户名")
        } else if self.create_new_admin {
            ops::new_account_error(account)
        } else if self.existing_pw.is_empty() {
            Some("请填写已有账户的当前密码")
        } else if !self.policy.ready() {
            Some("请确认已读取该账户的系统登录设置")
        } else {
            None
        }
    }
}

impl App {
    pub(super) fn dirty(&self) -> bool {
        if let Some(f) = &self.new_form {
            // The initial card selects the mode. Do not retain a copy of any input password.
            return f.dirty();
        }
        self.selected_record()
            .zip(self.edit.as_ref())
            .is_some_and(|(record, form)| form.dirty(record))
    }

    pub(super) fn navigate(&mut self, dest: Destination, ctx: &egui::Context) {
        if matches!(&dest, Destination::Select(id) if self.selected.as_ref() == Some(id))
            || (matches!(dest, Destination::New(_)) && self.new_form.is_some())
        {
            return;
        }
        if self.dirty() {
            self.confirm = Some(Confirm::Discard(dest));
        } else {
            self.leave(dest, ctx);
        }
    }

    pub(super) fn leave(&mut self, dest: Destination, ctx: &egui::Context) {
        match dest {
            Destination::New(mode) => {
                self.start_form();
                if let Some(f) = &mut self.new_form {
                    f.standard = mode == 1;
                }
            }
            Destination::Select(id) => {
                self.select(id);
                ctx.request_repaint();
            }
            Destination::Overview => {
                self.new_form = None;
                self.selected = None;
                self.edit = None;
                self.notices.clear(notice::Source::Check);
                self.diag.reset();
            }
            Destination::Close => {
                self.new_form = None;
                self.edit = None;
                if self.environment.preferences_pending() {
                    self.close_pending = true;
                    self.wake.send();
                } else {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
    }

    pub(super) fn modal_open(&self) -> bool {
        self.job.is_some() || self.dialog_open()
    }

    pub(super) fn dialog_open(&self) -> bool {
        self.confirm.is_some()
            || self.delete_dialog.is_some()
            || self.shortcut_dialog.is_some()
    }

    pub(super) fn window_events(&mut self, ctx: &egui::Context) {
        let close = ctx.input(|i| i.viewport().close_requested());
        if close && !self.dirty() && (self.job.is_some() || self.environment.preferences_pending()) {
            self.close_pending = true;
            self.wake.send();
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            return;
        }
        if close && (self.modal_open() || self.dirty()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            if !self.modal_open() {
                self.confirm = Some(Confirm::Discard(Destination::Close));
            }
        }
        if self.modal_open()
            && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
        {
            self.confirm = None;
            self.delete_dialog = None;
            self.shortcut_dialog = None;
        }
    }
}

impl Maintenance {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Repair | Self::Rebuild => "全面修复",
            Self::Rotate => "轮换专用账户密码",
        }
    }

    pub(super) fn summary(self) -> &'static str {
        match self {
            Self::Repair => "更新运行时和配置，恢复任务权限。现有任务、密码和 Windows 登录策略保持不变。",
            Self::Rebuild => "任务缺失、定义不符或上次重建未完成。将重建该记录所需的任务（凭据任务 / 本实例全局 SYSTEM 任务），更新运行时和配置，恢复任务权限，保留 Windows 当前的登录策略。不会更改密码。",
            Self::Rotate => "专用账户将使用新的随机密码。旧密码无法恢复，操作中请勿关闭管理端。",
        }
    }
}

impl Confirm {
    pub(super) fn title(&self) -> &'static str {
        match self {
            Self::Discard(_) => "放弃未保存的修改？",
            Self::Maintain(_, op, _) => op.label(),
            Self::Restore => "从备份恢复清单",
            Self::Desktop(_) => "清理本账户桌面权限",
            Self::ClearLogs => "清理运行日志",
            Self::ClearGlobalTask => "删除全局 SYSTEM 任务",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_warning_is_different_from_a_locked_file() {
        let owner =
            directory_problem("directory 'sample' is owned by untrusted principal TestUser")
                .unwrap();
        assert!(owner.contains("所有者") && !owner.contains("TestUser"));
        assert!(directory_problem(
            "directory 'sample' grants write-like rights (0x02) to untrusted principal TestUser"
        )
        .is_some());
        assert_eq!(directory_problem("无法获得独占写入锁"), None);
    }

    fn editing() -> App {
        let mut app = App::empty();
        let record = store::test_record("r1", "测试记录", "LocalAdmin");
        app.store.records.push(record);
        app.select("r1".into());
        assert!(!app.dirty());
        app.edit.as_mut().unwrap().name = "编辑中".into();
        app.page = 2;
        app
    }

    #[test]
    fn repeat_selection_and_environment_update_preserve_unsaved_edits() {
        let ctx = egui::Context::default();
        let mut app = editing();
        app.navigate(Destination::Select("r1".into()), &ctx);
        assert!(!app.modal_open());
        assert_eq!(app.page, 2);
        let mut latest = app.store.clone();
        latest.records[0].name = "外部名称".into();
        latest.loaded = Some("new".into());
        app.apply_manifest(latest);
        assert_eq!(app.store.records[0].name, "测试记录");
        assert_eq!(app.page, 2);
        assert!(!app.modal_open());
        assert_eq!(app.edit.unwrap().name, "编辑中");
    }

    #[test]
    fn new_form_opens_only_after_discard() {
        let ctx = egui::Context::default();
        let mut app = editing();
        app.navigate(Destination::New(1), &ctx);
        assert!(app.new_form.is_none());
        let Some(Confirm::Discard(dest)) = app.confirm.take() else {
            panic!("missing confirmation")
        };
        app.leave(dest, &ctx);
        assert!(!app.dirty());
        assert!(app.new_form.as_ref().unwrap().standard);
        assert!(app.edit.is_none() && app.selected.is_none());
        app.new_form.as_mut().unwrap().name = "草稿".into();
        app.navigate(Destination::Select("r1".into()), &ctx);
        assert!(
            matches!(&app.confirm, Some(Confirm::Discard(Destination::Select(id))) if id == "r1")
        );
        assert_eq!(app.new_form.unwrap().name, "草稿");
    }

    #[test]
    fn window_close_can_be_cancelled_with_escape() {
        let ctx = egui::Context::default();
        let mut app = editing();
        let mut input = egui::RawInput::default();
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .events
            .push(egui::ViewportEvent::Close);
        let mut result = ctx.run_ui(input, |_| app.window_events(&ctx));
        result.textures_delta.clear();
        assert!(result.viewport_output[&egui::ViewportId::ROOT]
            .commands
            .iter()
            .any(|cmd| matches!(cmd, egui::ViewportCommand::CancelClose)));
        assert!(matches!(
            app.confirm,
            Some(Confirm::Discard(Destination::Close))
        ));
        let mut escape = egui::RawInput::default();
        escape.events.push(egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Default::default(),
        });
        let mut result = ctx.run_ui(escape, |_| app.window_events(&ctx));
        result.textures_delta.clear();
        assert!(!app.modal_open());
        assert_eq!(app.edit.unwrap().name, "编辑中");
    }

    #[test]
    fn new_record_validates_only_active_fields() {
        let mut form = NewForm::default();
        assert!(!form.dirty());
        assert_eq!(form.missing(), Some("请填写记录名称"));
        form.name = "记录".into();
        form.admin_account = " ".into();
        assert_eq!(form.missing(), Some("请填写管理员账户名"));
        form.admin_account = "测试".into();
        assert!(form.missing().is_none());
        form.create_new_admin = false;
        assert_eq!(form.missing(), Some("请填写已有账户的当前密码"));
        form.standard = true;
        form.allowed_users = "测试".into();
        assert!(form.missing().is_none());
    }
}

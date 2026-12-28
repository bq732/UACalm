//! A form is a short-lived snapshot of one local account, never a record default.
use super::*;

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct LoginPolicy {
    pub rights: DenyRights,
    pub hidden: bool,
}
impl LoginPolicy {
    /// The two settings are edited as one option ("拒绝本地登录并隐藏登录界面显示").
    /// When Windows reports them out of sync, the "deny local logon" right is authoritative:
    /// saving writes this normalized value so the hidden flag always follows the right.
    pub fn synced(mut self) -> Self {
        self.hidden = self.rights.interactive;
        self
    }
}
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PolicyEdit {
    pub sid: String,
    pub before: LoginPolicy,
    pub value: LoginPolicy,
    pub editable: bool,
}
impl PolicyEdit {
    pub fn dirty(&self) -> bool {
        self.value != self.before
    }
}
fn different_operator(sid: &str) -> bool {
    util::current_account_name()
        .and_then(|n| accounts::account_sid(&n).ok())
        .is_some_and(|operator| operator != sid)
}

fn read_value(name: &str, sid: &str) -> Result<LoginPolicy, String> {
    if sid.is_empty() || accounts::local_sid(name)? != sid {
        return Err("本机账户与记录的 SID 不一致，请核对账户。".into());
    }
    let rights = accounts::read_deny_rights(sid)?;
    let hidden = accounts::hidden_from_logon(name)?;
    if accounts::local_sid(name)? != sid {
        return Err("读取期间账户身份已变化，请重新核对。".into());
    }
    Ok(LoginPolicy { rights, hidden })
}
pub fn read_policy(name: &str, bound_sid: Option<&str>) -> Result<PolicyEdit, String> {
    let sid = match bound_sid {
        Some("") => return Err("缺少账户 SID，无法确认身份。".into()),
        Some(s) => s.to_owned(),
        None => {
            match accounts::query(name)? {
                (false, _, _) => return Err("未找到该本地账户。".into()),
                (true, true, true) => (),
                _ => return Err("请选择已启用的本地管理员账户。".into()),
            }
            accounts::local_sid(name)?
        }
    };
    let before = read_value(name, &sid)?;
    let editable = different_operator(&sid);
    Ok(PolicyEdit {
        sid,
        before,
        // The UI shows one combined option; if Windows currently has them out of sync,
        // present the derived value (deny local logon wins) so saving repairs the hidden flag.
        value: before.synced(),
        editable,
    })
}

pub(super) fn inspect(rec: &Record) -> Result<LoginPolicy, String> {
    read_value(&rec.admin_account, &rec.admin_sid)
}

pub(super) fn validate(rec: &Record, edit: &PolicyEdit) -> Result<(), String> {
    if rec.interactive() || rec.standard() || edit.sid != rec.admin_sid || edit.sid.is_empty() {
        return Err("登录策略与当前账户不匹配，请重新选择账户。".into());
    }
    if !edit.dirty() {
        return Ok(());
    }
    if !edit.editable || !different_operator(&rec.admin_sid) {
        return Err("无法核对操作身份或正在修改当前管理员的登录策略，已停止。".into());
    }
    if edit.value.hidden != edit.value.rights.interactive {
        return Err("登录界面隐藏状态必须与“拒绝本地登录”保持一致，请重新读取后再保存。".into());
    }
    if inspect(rec)? != edit.before {
        return Err("Windows 的账户设置在编辑期间发生变化，请重新读取后再保存。".into());
    }
    Ok(())
}

// Record precisely which rights we changed. Compensation never uses stale
// values from the manifest, nor does it reset the account's unrelated rights.
#[derive(Default)]
pub(super) struct Undo {
    rights: Option<(DenyRights, DenyRights)>,
    /// (original, written) — the hidden flag follows the deny-local-logon right in both ways.
    hidden: Option<(bool, bool)>,
}
impl Undo {
    pub(super) fn apply(&mut self, rec: &Record, edit: &PolicyEdit) -> Result<(), String> {
        validate(rec, edit)?;
        if !edit.dirty() {
            return Ok(());
        }
        let old = edit.before;
        let new = edit.value.synced();
        if old.rights != new.rights {
            let mut changed = Vec::new();
            let result =
                accounts::apply_deny_rights(&rec.admin_sid, &old.rights, &new.rights, &mut changed);
            if !changed.is_empty() {
                let mut done = old.rights;
                for index in changed {
                    copy_right(index, &new.rights, &mut done);
                }
                self.rights = Some((old.rights, done));
            }
            result?;
        }
        if old.hidden != new.hidden {
            identity::admin(rec)?;
            self.hidden = Some((old.hidden, new.hidden));
            accounts::set_hidden_from_logon(&rec.admin_account, new.hidden)?;
        }
        if inspect(rec)? != new {
            return Err("写入后系统返回的登录策略与选择不一致，请重新读取。".into());
        }
        Ok(())
    }
    pub(super) fn rollback(&self, rec: &Record) -> Result<(), String> {
        if let Some((original, written)) = self.rights {
            identity::admin(rec)?;
            if !different_operator(&rec.admin_sid) {
                return Err("无法安全恢复当前账户的登录策略。".into());
            }
            let current = accounts::read_deny_rights(&rec.admin_sid)?;
            let mut restore = current;
            for i in 0..4 {
                let mut probe = written;
                copy_right(i, &original, &mut probe);
                if probe != written {
                    copy_right(i, &original, &mut restore);
                }
            }
            if current != restore {
                accounts::apply_deny_rights(&rec.admin_sid, &current, &restore, &mut Vec::new())?;
                if accounts::read_deny_rights(&rec.admin_sid)? != restore {
                    return Err("回读已恢复的登录策略失败。".into());
                }
            }
        }
        if let Some((original, written)) = self.hidden {
            identity::admin(rec)?;
            let current = accounts::hidden_from_logon(&rec.admin_account)?;
            if current != original {
                if current != written {
                    return Err("登录界面显示状态在操作期间被其他程序更改，无法自动恢复。".into());
                }
                accounts::set_hidden_from_logon(&rec.admin_account, original)?;
                if accounts::hidden_from_logon(&rec.admin_account)? != original {
                    return Err("恢复登录界面显示状态失败。".into());
                }
            }
        }
        Ok(())
    }
}
fn copy_right(index: usize, from: &DenyRights, to: &mut DenyRights) {
    match index {
        0 => to.interactive = from.interactive,
        1 => to.network = from.network,
        2 => to.remote_interactive = from.remote_interactive,
        3 => to.service = from.service,
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_follows_deny_local_logon_right() {
        let visible_but_hidden = LoginPolicy {
            rights: DenyRights { interactive: false, ..Default::default() },
            hidden: true,
        };
        let synced = visible_but_hidden.synced();
        assert!(!synced.hidden && !synced.rights.interactive);

        let denied_but_visible = LoginPolicy {
            rights: DenyRights { interactive: true, ..Default::default() },
            hidden: false,
        };
        let synced = denied_but_visible.synced();
        assert!(synced.hidden && synced.rights.interactive);

        let consistent = LoginPolicy {
            rights: DenyRights { interactive: true, network: true, ..Default::default() },
            hidden: true,
        };
        assert_eq!(consistent.synced(), consistent);
    }
}

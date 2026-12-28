//! Stable account bindings. Names are for display and lookup only.
use crate::{accounts, store::Record};

use accounts::local_sid;
pub fn users(names: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for u in names {
        let sid = local_sid(u)?;
        if out.contains(&sid) {
            return Err(format!("重复授权账户 {}", u));
        }
        out.push(sid);
    }
    Ok(out)
}
pub fn proposed(rec: &Record) -> Result<Record, String> {
    let mut next = rec.clone();
    next.admin_sid = local_sid(&rec.admin_account)?;
    next.allowed_sids = users(&rec.allowed_users)?;
    Ok(next)
}
fn compare(a: &str, b: &str) -> Result<(), String> {
    if a.is_empty() {
        return Err("缺少账户 SID，无法确认身份".into());
    }
    if a != b {
        return Err("账户 SID 已变化，已阻止操作".into());
    }
    Ok(())
}
pub fn admin(r: &Record) -> Result<(), String> {
    if r.standard() {
        return Ok(());
    }
    compare(&r.admin_sid, &local_sid(&r.admin_account)?)
}
pub fn check(r: &Record) -> Result<(), String> {
    admin(r)?;
    if users(&r.allowed_users)? != r.allowed_sids {
        return Err("授权账户身份发生变化，已停止操作".into());
    }
    Ok(())
}
pub fn allow_rotation(managed: bool, interactive: bool, refs: usize) -> Result<(), String> {
    if !managed || interactive || refs > 0 {
        return Err("仅允许轮换本工具创建且未共享的专用本地账户密码".into());
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recreated_account_is_rejected() {
        assert!(compare("S-1-1", "S-1-2").is_err());
        assert!(compare("", "S-1-1").is_err());
        assert!(compare("S-1-1", "S-1-1").is_ok());
    }
    #[test]
    fn protected_accounts() {
        assert!(allow_rotation(false, false, 0).is_err());
        assert!(allow_rotation(true, false, 1).is_err());
        assert!(allow_rotation(true, true, 0).is_err());
        assert!(allow_rotation(true, false, 0).is_ok())
    }
}

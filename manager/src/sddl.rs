//! SDDL helpers: decode rights (hex or two-letter codes), split/rebuild ACE lists,
//! verify task ACLs and remove a dedicated account's desktop permissions.

pub const TASK_RUN_MASK: u32 = 0x1200a9; // Read & Execute

fn two_letter(code: &str) -> Option<u32> {
    Some(match code {
        "CC" => 0x1,
        "DC" => 0x2,
        "LC" => 0x4,
        "SW" => 0x8,
        "RP" => 0x10,
        "WP" => 0x20,
        "DT" => 0x40,
        "LO" => 0x80,
        "CR" => 0x100,
        "SD" => 0x10000,
        "RC" => 0x20000,
        "WD" => 0x40000,
        "WO" => 0x80000,
        "GA" => 0x10000000,
        "GR" => 0x80000000,
        "GW" => 0x40000000,
        "GX" => 0x20000000,
        "FA" => 0x1f01ff,
        "FR" => 0x120089,
        "FW" => 0x120116,
        "FX" => 0x1200a0,
        _ => return None,
    })
}

/// Decode the rights field of an ACE (hex `0x..` or two-letter codes).
pub fn decode_rights(s: &str) -> Option<u32> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).ok();
    }
    if s.is_empty() || s.len() % 2 != 0 {
        return None;
    }
    let mut mask = 0u32;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < s.len() {
        let code = std::str::from_utf8(&bytes[i..i + 2]).ok()?;
        mask |= two_letter(&code.to_ascii_uppercase())?;
        i += 2;
    }
    Some(mask)
}

/// Normalize SDDL SID aliases we care about.
pub fn norm_sid(s: &str) -> &str {
    match s {
        "AU" => "S-1-5-11",
        other => other,
    }
}

pub struct Ace {
    pub raw: String,
    pub fields: Vec<String>,
}

impl Ace {
    pub fn typ(&self) -> &str {
        self.fields.first().map(String::as_str).unwrap_or("")
    }
    pub fn rights_raw(&self) -> &str {
        self.fields.get(2).map(String::as_str).unwrap_or("")
    }
    /// Normalize the Authenticated Users alias returned by Task Scheduler.
    pub fn sid(&self) -> String {
        self.fields
            .get(5)
            .map(|s| norm_sid(s).to_string())
            .unwrap_or_default()
    }
    pub fn mask(&self) -> Option<u32> {
        decode_rights(self.rights_raw())
    }
}

pub struct ParsedSddl {
    pub prefix: String,
    pub aces: Vec<Ace>,
}

/// Split an SDDL string (DACL section) into prefix + ACE tokens. Parentheses inside ACEs do
/// not occur in valid SDDL, so a simple scan is enough.
pub fn parse(sddl: &str) -> ParsedSddl {
    let mut aces = Vec::new();
    let mut first: Option<usize> = None;
    let bytes = sddl.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'(' {
            if first.is_none() {
                first = Some(i);
            }
            if let Some(rel) = sddl[i..].find(')') {
                let end = i + rel;
                let raw = sddl[i..=end].to_string();
                let inner = &sddl[i + 1..end];
                aces.push(Ace {
                    fields: inner.split(';').map(|x| x.to_string()).collect(),
                    raw,
                });
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
    ParsedSddl {
        prefix: sddl[..first.unwrap_or(sddl.len())].to_string(),
        aces,
    }
}

pub fn rebuild(prefix: &str, aces: &[&Ace]) -> String {
    let mut out = String::from(prefix);
    for a in aces {
        out.push_str(&a.raw);
    }
    out
}

/// Remove only the allow entries of the given desktop account.
pub fn remove_sid_aces(sddl: &str, sid: &str) -> (String, usize) {
    let p = parse(sddl);
    let kept: Vec<_> = p
        .aces
        .iter()
        .filter(|a| {
            !(a.typ().eq_ignore_ascii_case("A")
                && a.fields.len() >= 6
                && a.sid().eq_ignore_ascii_case(sid))
        })
        .collect();
    let removed = p.aces.len() - kept.len();
    if removed == 0 {
        return (sddl.to_string(), 0);
    }
    (rebuild(&p.prefix, &kept), removed)
}

/// SIDs/aliases that are allowed full control on our tasks (SYSTEM / Administrators /
/// TrustedInstaller).
fn sid_is_privileged(sid: &str) -> bool {
    const TRUSTED: &[&str] = &[
        "SY",
        "BA",
        "TI",
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    ];
    TRUSTED.iter().any(|t| t.eq_ignore_ascii_case(sid))
}

/// Extract the owner field (`O:...`) from an SDDL string's prefix, if present.
pub fn sddl_owner(sddl: &str) -> Option<String> {
    let prefix = &parse(sddl).prefix;
    let idx = prefix.find("O:")?;
    let tail = &prefix[idx + 2..];
    let mut end = tail.len();
    for marker in ["G:", "D:", "S:"] {
        if let Some(p) = tail.find(marker) {
            if p < end {
                end = p;
            }
        }
    }
    if end == 0 {
        None
    } else {
        Some(tail[..end].to_string())
    }
}

/// None if the task's owner is SYSTEM / Administrators / TrustedInstaller.
pub fn task_owner_issue(sddl: &str) -> Option<String> {
    match sddl_owner(sddl) {
        Some(o) if sid_is_privileged(&o) => None,
        Some(o) => Some(format!(
            "任务所有者不是 Administrators/SYSTEM（当前 {}）",
            o
        )),
        None => Some("任务安全描述符缺少所有者信息".to_string()),
    }
}

/// Strict check for a locked-down task DACL: only SYSTEM/Administrators/TrustedInstaller
/// ACEs plus exactly one run-only `0x1200a9` ACE for each SID in `run_sids`.
pub fn check_task_locked(sddl: &str, run_sids: &[String]) -> Vec<String> {
    let mut issues = Vec::new();
    let p = parse(sddl);
    let mut run_found: Vec<String> = Vec::new();
    let (mut system, mut administrators) = (0, 0);
    for a in &p.aces {
        if !a.typ().eq_ignore_ascii_case("A") {
            issues.push(format!("任务 ACL 含非 Allow ACE: {}", a.raw));
            continue;
        }
        let sid = a.sid();
        if sid_is_privileged(&sid) {
            if a.mask() != Some(0x1f01ff) {
                issues.push("任务管理权限不完整".into())
            }
            match sid.as_str() {
                "SY" | "S-1-5-18" => system += 1,
                "BA" | "S-1-5-32-544" => administrators += 1,
                _ => issues.push("任务存在额外的管理权限项".into()),
            }
            continue;
        }
        let is_run_sid = run_sids.iter().any(|s| s.eq_ignore_ascii_case(&sid));
        if is_run_sid && a.mask() == Some(TASK_RUN_MASK) {
            if !run_found.iter().any(|x| x.eq_ignore_ascii_case(&sid)) {
                run_found.push(sid);
            } else {
                issues.push("重复运行权限".into())
            }
            continue;
        }
        issues.push(format!("任务 ACL 含意外 ACE: {}", a.raw));
    }
    if system != 1 || administrators != 1 {
        issues.push("SYSTEM 或管理员权限项缺失或重复".into())
    }
    for sid in run_sids {
        if !found_ok(&run_found, sid) {
            issues.push(format!("缺少 {} 的只读执行 ACE (0x1200a9)", sid));
        }
    }
    issues
}

fn found_ok(list: &[String], sid: &str) -> bool {
    list.iter().any(|x| x.eq_ignore_ascii_case(sid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_rights_variants() {
        assert_eq!(decode_rights("0x1200a9"), Some(0x1200a9));
        assert_eq!(decode_rights("CCDCLCSWRPWPDTLOCR"), Some(0x1ff));
        assert_eq!(decode_rights("CCDCLCSWRPWPDTLOCRSDRCWDWO"), Some(0xf01ff));
        assert_eq!(decode_rights("GAGXGWGR"), Some(0xf0000000));
        assert_eq!(decode_rights("0x37f"), Some(0x37f));
        assert_eq!(decode_rights("??"), None);
    }

    #[test]
    fn shared_task_allows_only_authenticated_users_to_run() {
        let admins = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)";
        let run = ["S-1-5-11".to_owned()];
        assert!(check_task_locked(admins, &[]).is_empty());
        for sid in ["AU", "S-1-5-11"] {
            let task = format!("{admins}(A;;0x1200a9;;;{sid})");
            assert!(check_task_locked(&task, &run).is_empty());
            assert!(!check_task_locked(&task, &[]).is_empty());
            assert!(!check_task_locked(&format!("{task}(A;;0x1200a9;;;AU)"), &run).is_empty());
        }
        for extra in [
            "",
            "(A;;0x1301bf;;;AU)",
            "(A;;0x1200a9;;;S-1-5-21-1-2-3-1003)",
        ] {
            assert!(!check_task_locked(&format!("{admins}{extra}"), &run).is_empty());
        }
    }

    #[test]
    fn locked_task_acl() {
        let sid = "S-1-5-21-1-2-3-1003".to_string();
        let good = format!("O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;{})", sid);
        assert!(!check_task_locked("O:BAG:SYD:", &[]).is_empty());
        assert_eq!(sddl_owner(&good).as_deref(), Some("BA"));
        assert!(task_owner_issue(&good).is_none());
        assert!(check_task_locked(&good, &[sid.clone()]).is_empty());
        // extra ACE for the user with full control must be reported
        let bad = format!(
            "O:BAG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{})(A;;0x1200a9;;;{})",
            sid, sid
        );
        assert!(!check_task_locked(&bad, &[sid.clone()]).is_empty());
        // owner is the user -> owner issue, DACL may still be fine
        let user_owned = format!(
            "O:S-1-5-21-1-2-3-1003G:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;{})",
            sid
        );
        assert!(task_owner_issue(&user_owned).is_some());
        assert!(check_task_locked(&user_owned, &[sid.clone()]).is_empty());
    }

    #[test]
    fn desktop_cleanup_only_removes_the_selected_accounts_allow_entries() {
        let sid = "S-1-5-21-1-2-3-1009";
        let others = format!("D:(D;;FW;;;{sid})(A;;FA;;;IU)(A;;FR;;;S-1-5-5-0-123)");
        let full = format!("{others}(A;OICI;0x37f;;;{sid})(A;;0x1ff;;;{sid})");
        assert_eq!(remove_sid_aces(&full, sid), (others.clone(), 2));
        assert_eq!(remove_sid_aces(&others, sid), (others, 0));
    }
}

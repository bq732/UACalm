//! SDDL helpers: decode rights (hex or two-letter codes), split/rebuild ACE lists,
//! add/remove our ACEs on task DACLs and window station / desktop DACLs.

pub const TASK_RUN_MASK: u32 = 0x1200a9; // Read & Execute
#[cfg(test)]
pub const TASK_FORBIDDEN_MASK: u32 =
    0x116 | 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x02000000 | 0x10000000 | 0x40000000;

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
        "IU" => "S-1-5-4",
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
    /// Normalized account SID field (field 5), `IU` mapped to `S-1-5-4`.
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

/// Remove allow-ACEs for the given SIDs (optionally restricted to a specific mask).
/// Returns (new_sddl, removed_count).
pub fn remove_sid_aces(sddl: &str, sids: &[String], mask: Option<u32>) -> (String, usize) {
    let p = parse(sddl);
    let mut kept: Vec<&Ace> = Vec::new();
    let mut removed = 0usize;
    for a in &p.aces {
        let mut drop_it = false;
        if a.typ().eq_ignore_ascii_case("A") && a.fields.len() >= 6 {
            let sid = a.sid();
            if sids.iter().any(|s| s.eq_ignore_ascii_case(&sid)) {
                let ok_mask = match mask {
                    Some(m) => a.mask() == Some(m),
                    None => true,
                };
                if ok_mask {
                    drop_it = true;
                }
            }
        }
        if drop_it {
            removed += 1;
        } else {
            kept.push(a);
        }
    }
    if removed == 0 {
        return (sddl.to_string(), 0);
    }
    (rebuild(&p.prefix, &kept), removed)
}

/// Accept only a complete, simple DACL with ordinary explicit allow entries.
/// A partial parse must never be written back during recovery.
#[allow(dead_code)]
pub fn without_stale_grants(sd: &str, remove: &[String]) -> Result<String, String> {
    let p = parse(sd);
    let entries: Vec<_> = p.aces.iter().collect();
    if !matches!(p.prefix.as_str(), "D:" | "D:P" | "D:AI" | "D:PAI")
        || p.aces.is_empty()
        || rebuild(&p.prefix, &entries) != sd
        || p.aces.iter().any(|a| {
            a.fields.len() != 6
                || a.typ() != "A"
                || !a.fields[1].is_empty()
                || a.sid().is_empty()
                || a.raw[1..].contains('(')
        })
        || remove
            .iter()
            .any(|sid| sid_is_privileged(sid) || !sid.starts_with("S-1-5-21-"))
    {
        return Err("任务权限结构异常，已停止撤销，请先核对权限".into());
    }
    Ok(remove_sid_aces(sd, remove, None).0)
}

/// Remove stale desktop residue: S-1-5-4 (IU) and S-1-5-5-* (except `keep_logon`) whose mask
/// equals `mask`.
pub fn remove_desktop_residue(sddl: &str, mask: u32, keep_logon: &str) -> (String, usize) {
    let p = parse(sddl);
    let mut kept: Vec<&Ace> = Vec::new();
    let mut removed = 0usize;
    for a in &p.aces {
        let mut drop_it = false;
        if a.typ().eq_ignore_ascii_case("A") && a.fields.len() >= 6 && a.mask() == Some(mask) {
            let sid = a.sid();
            if sid == "S-1-5-4" {
                drop_it = true;
            } else if sid.starts_with("S-1-5-5-") && !sid.eq_ignore_ascii_case(keep_logon) {
                drop_it = true;
            }
        }
        if drop_it {
            removed += 1;
        } else {
            kept.push(a);
        }
    }
    if removed == 0 {
        return (sddl.to_string(), 0);
    }
    (rebuild(&p.prefix, &kept), removed)
}

/// Set the run-only ACEs on a task DACL: remove `remove_sids`, then for every sid in
/// `add_sids` drop any existing Allow ACE (including an old over-broad 0x1301bf one) and
/// append exactly one `(A;;0x1200a9;;;SID)`. Returns new SDDL.
#[cfg(test)]
pub fn set_task_run_aces(sddl: &str, add_sids: &[String], remove_sids: &[String]) -> String {
    let (mut cur, _) = remove_sid_aces(sddl, remove_sids, None);
    for sid in add_sids {
        let (stripped, _) = remove_sid_aces(&cur, std::slice::from_ref(sid), None);
        cur = stripped;
        cur.push_str(&format!("(A;;0x{:x};;;{})", TASK_RUN_MASK, sid));
    }
    cur
}

/// Check the task DACL is sane for the allowed users: every allowed SID has a run-only ACE
/// (0x1200a9) and none of the allowed SIDs has write/delete bits. Returns human readable issues.
#[cfg(test)]
pub fn check_task_dacl(sddl: &str, allowed_sids: &[String]) -> Vec<String> {
    let mut issues = Vec::new();
    let p = parse(sddl);
    for a in &p.aces {
        if a.typ().eq_ignore_ascii_case("A") && a.fields.len() >= 6 {
            let sid = a.sid();
            if allowed_sids.iter().any(|s| s.eq_ignore_ascii_case(&sid)) {
                if let Some(m) = a.mask() {
                    if m & TASK_FORBIDDEN_MASK != 0 {
                        issues.push(format!("{} 的 ACE 含写/删除权限 (0x{:x})", sid, m));
                    }
                }
            }
        }
    }
    for sid in allowed_sids {
        let mut found_ok = false;
        for a in &p.aces {
            if a.typ().eq_ignore_ascii_case("A")
                && a.fields.len() >= 6
                && a.sid().eq_ignore_ascii_case(sid)
            {
                if a.mask() == Some(TASK_RUN_MASK) {
                    found_ok = true;
                }
            }
        }
        if !found_ok {
            issues.push(format!("缺少 {} 的只读执行 ACE (0x1200a9)", sid));
        }
    }
    issues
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
    fn recovery_subtracts_only_the_requested_grant() {
        let user = "S-1-5-21-1-2-3-1010".to_owned();
        let others = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;S-1-5-21-1-2-3-1011)";
        let full = format!("{others}(A;;FRFX;;;{user})");
        let removed = [user];
        assert_eq!(without_stale_grants(&full, &removed).unwrap(), others);
        assert_eq!(without_stale_grants(others, &removed).unwrap(), others);
        assert!(without_stale_grants(&full, &["S-1-5-18".into()]).is_err());
        for bad in [
            "D:",
            "D:(A;;FA;;;SY)trailing",
            "D:(D;;FA;;;SY)",
            "D:(A;ID;FA;;;BA)",
        ] {
            assert!(without_stale_grants(bad, &removed).is_err());
        }
    }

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
    fn task_acl_add_remove() {
        let sid = "S-1-5-21-1-2-3-1003".to_string();
        let base = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";
        let s = set_task_run_aces(base, &[sid.clone()], &[]);
        assert!(s.contains(&format!("(A;;0x1200a9;;;{})", sid)));
        assert!(check_task_dacl(&s, &[sid.clone()]).is_empty());
        // old over-broad ACE must be flagged
        let bad = format!("D:(A;;0x1301bf;;;{})(A;;0x1200a9;;;{})", sid, sid);
        assert!(!check_task_dacl(&bad, &[sid.clone()]).is_empty());
        // removing it
        let fixed = set_task_run_aces(&bad, &[sid.clone()], &[sid.clone()]);
        assert!(!fixed.contains("0x1301bf"));
        assert!(check_task_dacl(&fixed, &[sid.clone()]).is_empty());
        // adding a SID that still has an old broad ACE must replace it with the run-only ACE
        let old = format!("D:P(A;;FA;;;SY)(A;;0x1301bf;;;{})", sid);
        let normalized = set_task_run_aces(&old, &[sid.clone()], &[]);
        assert!(!normalized.contains("0x1301bf"));
        assert!(normalized.contains(&format!("(A;;0x1200a9;;;{})", sid)));
        assert!(check_task_dacl(&normalized, &[sid.clone()]).is_empty());
        // re-applying must not duplicate the ACE
        let again = set_task_run_aces(&normalized, &[sid.clone()], &[]);
        assert_eq!(again.matches(&format!(";;;{})", sid)).count(), 1);
    }

    #[test]
    fn desktop_residue() {
        let sddl = "D:(A;NP;0xf037f;;;S-1-5-5-0-210980949)(A;OICI;0x37f;;;S-1-5-21-1-2-3-1009)(A;OICI;0x37f;;;S-1-5-5-0-287731325)(A;OICI;0x37f;;;IU)";
        let (new, removed) = remove_desktop_residue(sddl, 0x37f, "S-1-5-5-0-210980949");
        assert_eq!(removed, 2);
        assert!(!new.contains("S-1-5-5-0-287731325"));
        assert!(!new.contains(";IU)"));
        assert!(new.contains(";S-1-5-21-1-2-3-1009)"));
        assert!(new.contains("S-1-5-5-0-210980949"));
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
    fn remove_sid_aces_matches_alias() {
        let s = "D:(A;OICI;CCDCLCSWRPWPDTLOCR;;;IU)(A;;CCDCLCSWRPWPDTLOCR;;;S-1-5-21-1-2-3-1009)";
        let (new, n) = remove_sid_aces(s, &["S-1-5-4".to_string()], Some(0x1ff));
        assert_eq!(n, 1);
        assert!(!new.contains(";IU)"));
        assert!(new.contains(";S-1-5-21-1-2-3-1009)"));
    }
}

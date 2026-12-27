//! Local account management: create/delete/reset password, Administrators membership,
//! deny-logon account rights (LSA), hide-from-sign-in (Winlogon SpecialAccounts), profile removal.

use crate::ffi::*;
use std::ffi::c_void;

const UF_SCRIPT: u32 = 0x0001;
const UF_PASSWD_CANT_CHANGE: u32 = 0x0040;
const UF_DONT_EXPIRE_PASSWD: u32 = 0x10000;
const UF_ACCOUNTDISABLE: u32 = 0x0002;

const NERR_SUCCESS: u32 = 0;
const ERROR_MORE_DATA: u32 = 234;

#[link(name = "netapi32")]
extern "system" {
    fn NetUserGetLocalGroups(
        servername: LPCWSTR,
        username: LPCWSTR,
        level: DWORD,
        flags: DWORD,
        bufptr: *mut *mut u8,
        prefmaxlen: DWORD,
        entriesread: *mut DWORD,
        totalentries: *mut DWORD,
    ) -> DWORD;
}

#[repr(C)]
struct LOCALGROUP_USERS_INFO_0 {
    name: LPWSTR,
}

/// USER_INFO_24 (lmaccess.h) — internet identity info, used to detect Microsoft accounts.
#[repr(C)]
struct USER_INFO_24 {
    internet_identity: i32,
    flags: u32,
    internet_provider_name: LPWSTR,
    internet_principal_name: LPWSTR,
    user_sid: PSID,
}

/// True if the local account is linked to a Microsoft account (MSA / "internet identity").
/// Such accounts must NOT be used with the stored-password task: the MSA password would have
/// to be handed to Task Scheduler, and S4U (no stored password) cannot decrypt DPAPI data
/// for them. Dedicated local admin accounts are the supported path.
pub fn is_microsoft_account(name: &str) -> Result<bool, String> {
    unsafe {
        let w = wide(name);
        let mut buf: *mut u8 = std::ptr::null_mut();
        let rc = NetUserGetInfo(std::ptr::null(), w.as_ptr(), 24, &mut buf);
        if rc != NERR_SUCCESS {
            return Err(format!("NetUserGetInfo(level 24, '{}') failed: code {}", name, rc));
        }
        let internet_identity = if buf.is_null() {
            false
        } else {
            (*(buf as *const USER_INFO_24)).internet_identity != 0
        };
        NetApiBufferFree(buf as *mut c_void);
        Ok(internet_identity)
    }
}

#[derive(Clone, Copy, Default, Debug)]
pub struct DenyRights {
    pub interactive: bool,
    pub network: bool,
    pub remote_interactive: bool,
    pub service: bool,
}

const DENY_RIGHTS: [(&str, fn(&DenyRights) -> bool); 4] = [
    ("SeDenyInteractiveLogonRight", |d| d.interactive),
    ("SeDenyNetworkLogonRight", |d| d.network),
    ("SeDenyRemoteInteractiveLogonRight", |d| d.remote_interactive),
    ("SeDenyServiceLogonRight", |d| d.service),
];

/// Localized name of the built-in Administrators group (resolved from S-1-5-32-544).
pub fn administrators_group_name() -> Option<String> {
    let sid = string_to_sid_bytes("S-1-5-32-544").ok()?;
    unsafe {
        let mut cch_name = 0u32;
        let mut cch_domain = 0u32;
        let mut sid_type = 0u32;
        LookupAccountSidW(
            std::ptr::null(),
            sid.as_ptr() as PSID,
            std::ptr::null_mut(),
            &mut cch_name,
            std::ptr::null_mut(),
            &mut cch_domain,
            &mut sid_type,
        );
        if cch_name == 0 {
            return None;
        }
        let mut name = vec![0u16; cch_name as usize];
        let mut domain = vec![0u16; cch_domain.max(1) as usize];
        if LookupAccountSidW(
            std::ptr::null(),
            sid.as_ptr() as PSID,
            name.as_mut_ptr(),
            &mut cch_name,
            domain.as_mut_ptr(),
            &mut cch_domain,
            &mut sid_type,
        ) == 0
        {
            return None;
        }
        Some(String::from_utf16_lossy(&name[..cch_name as usize]))
    }
}

fn last_err() -> String {
    std::io::Error::last_os_error().to_string()
}

/// `(exists, enabled, is_admin)`
pub fn query(name: &str) -> Result<(bool, bool, bool), String> {
    unsafe {
        let wname = wide(name);
        let mut buf: *mut u8 = std::ptr::null_mut();
        let rc = NetUserGetInfo(std::ptr::null(), wname.as_ptr(), 1, &mut buf);
        if rc != NERR_SUCCESS {
            if rc == 2221 { /* NERR_UserNotFound */
                return Ok((false, false, false));
            }
            return Err(format!("NetUserGetInfo('{}') failed: {}", name, rc));
        }
        let flags = if buf.is_null() { 0 } else { (*(buf as *const USER_INFO_1)).flags };
        NetApiBufferFree(buf as *mut c_void);
        let enabled = flags & UF_ACCOUNTDISABLE == 0;

        // Local group membership
        let mut groups: *mut u8 = std::ptr::null_mut();
        let mut read = 0u32;
        let mut total = 0u32;
        let mut is_admin = false;
        let rc2 = NetUserGetLocalGroups(
            std::ptr::null(),
            wname.as_ptr(),
            0,
            1, // LG_INCLUDE_INDIRECT
            &mut groups,
            0xFFFF_FFFF,
            &mut read,
            &mut total,
        );
        if rc2 == NERR_SUCCESS || rc2 == ERROR_MORE_DATA {
            if !groups.is_null() {
                let admin_group = administrators_group_name();
                for i in 0..read as usize {
                    let item = &*(groups as *const LOCALGROUP_USERS_INFO_0).add(i);
                    if !item.name.is_null() {
                        let g = session_launcher::util::from_wide_ptr(item.name);
                        if g.eq_ignore_ascii_case("Administrators")
                            || g == "管理员"
                            || admin_group
                                .as_deref()
                                .map(|a| g.eq_ignore_ascii_case(a))
                                .unwrap_or(false)
                        {
                            is_admin = true;
                        }
                    }
                }
                NetApiBufferFree(groups as *mut c_void);
            }
        }
        Ok((true, enabled, is_admin))
    }
}

/// Microsoft-account sign-in name (email) when the local account is linked to an MSA.
pub fn microsoft_principal(name: &str) -> Result<Option<String>, String> {
    unsafe {
        let w = wide(name);
        let mut buf: *mut u8 = std::ptr::null_mut();
        let rc = NetUserGetInfo(std::ptr::null(), w.as_ptr(), 24, &mut buf);
        if rc != NERR_SUCCESS {
            return Err(format!("NetUserGetInfo(level 24, '{}') failed: code {}", name, rc));
        }
        let out = if buf.is_null() {
            None
        } else {
            let info = &*(buf as *const USER_INFO_24);
            if info.internet_identity != 0 && !info.internet_principal_name.is_null() {
                Some(session_launcher::util::from_wide_ptr(info.internet_principal_name))
            } else {
                None
            }
        };
        NetApiBufferFree(buf as *mut c_void);
        Ok(out)
    }
}

pub fn account_sid(name: &str) -> Result<String, String> {
    lookup_account_sid(name)
}

/// Create a local user with password-never-expires / cannot-change-password flags.
pub fn create(name: &str, password: &str) -> Result<(), String> {
    unsafe {
        let wname = wide(name);
        let wpass = wide(password);
        let wcomment = wide("SessionLauncher dedicated admin (managed by ElevatorManager)");
        let info = USER_INFO_1 {
            name: wname.as_ptr() as LPWSTR,
            password: wpass.as_ptr() as LPWSTR,
            password_age: 0,
            priv_: 1, // USER_PRIV_USER
            home_dir: std::ptr::null_mut(),
            comment: wcomment.as_ptr() as LPWSTR,
            flags: UF_SCRIPT | UF_PASSWD_CANT_CHANGE | UF_DONT_EXPIRE_PASSWD,
            script_path: std::ptr::null_mut(),
        };
        let mut err: DWORD = 0;
        let rc = NetUserAdd(std::ptr::null(), 1, &info as *const USER_INFO_1 as *const c_void, &mut err);
        if rc != NERR_SUCCESS {
            return Err(format!("NetUserAdd('{}') failed: code {} (parm_err {})", name, rc, err));
        }
        Ok(())
    }
}

pub fn delete(name: &str) -> Result<(), String> {
    unsafe {
        let w = wide(name);
        let rc = NetUserDel(std::ptr::null(), w.as_ptr());
        if rc != NERR_SUCCESS {
            return Err(format!("NetUserDel('{}') failed: code {}", name, rc));
        }
        Ok(())
    }
}

pub fn set_password(name: &str, password: &str) -> Result<(), String> {
    unsafe {
        let wname = wide(name);
        let wpass = wide(password);
        let info = USER_INFO_1003 { password: wpass.as_ptr() as LPWSTR };
        let mut err: DWORD = 0;
        let rc = NetUserSetInfo(
            std::ptr::null(),
            wname.as_ptr(),
            1003,
            &info as *const USER_INFO_1003 as *const c_void,
            &mut err,
        );
        if rc != NERR_SUCCESS {
            return Err(format!("NetUserSetInfo('{}', password) failed: code {} (parm_err {})", name, rc, err));
        }
        Ok(())
    }
}

pub fn add_to_administrators(name: &str) -> Result<(), String> {
    let sid_str = account_sid(name)?;
    let sid = string_to_sid_bytes(&sid_str)?;
    unsafe {
        let wgroup = wide("Administrators");
        let sid_ptr = sid.as_ptr() as PSID;
        let arr: [PSID; 1] = [sid_ptr];
        let rc = NetLocalGroupAddMembers(
            std::ptr::null(),
            wgroup.as_ptr(),
            3,
            arr.as_ptr() as *const c_void,
            1,
        );
        if rc != NERR_SUCCESS && rc != 1378 /* ERROR_ALIAS_EXISTS */ {
            return Err(format!("NetLocalGroupAddMembers(Administrators, '{}') failed: code {}", name, rc));
        }
    }
    Ok(())
}

fn lsa_string(s: &str) -> (LSA_UNICODE_STRING, Vec<u16>) {
    let mut buf: Vec<u16> = s.encode_utf16().collect();
    let byte_len = (buf.len() * 2) as u16;
    let lus = LSA_UNICODE_STRING {
        length: byte_len,
        maximum_length: byte_len,
        buffer: buf.as_mut_ptr(),
    };
    (lus, buf)
}

fn open_policy() -> Result<HANDLE, String> {
    let mut attrs: LSA_OBJECT_ATTRIBUTES = unsafe { std::mem::zeroed() };
    attrs.length = std::mem::size_of::<LSA_OBJECT_ATTRIBUTES>() as u32;
    let mut policy: HANDLE = std::ptr::null_mut();
    let access: u32 = 0x0000_0800 /* POLICY_LOOKUP_NAMES */ | 0x0000_0010 /* POLICY_CREATE_ACCOUNT */;
    let st = unsafe { LsaOpenPolicy(std::ptr::null(), &attrs, access, &mut policy) };
    if st != 0 {
        let win = unsafe { LsaNtStatusToWinError(st) };
        return Err(format!("LsaOpenPolicy failed: NTSTATUS 0x{:08X} (win {})", st as u32, win));
    }
    Ok(policy)
}

/// Add/remove the four deny-logon account rights according to `want`.
pub fn apply_deny_rights(name: &str, want: &DenyRights) -> Result<(), String> {
    let sid_str = account_sid(name)?;
    let sid = string_to_sid_bytes(&sid_str)?;
    let policy = open_policy()?;
    let res = (|| -> Result<(), String> {
        for (right, selected) in DENY_RIGHTS.iter() {
            let (lus, _buf) = lsa_string(right);
            let st = unsafe {
                if selected(want) {
                    LsaAddAccountRights(policy, sid.as_ptr() as PSID, &lus as *const LSA_UNICODE_STRING, 1)
                } else {
                    LsaRemoveAccountRights(policy, sid.as_ptr() as PSID, 0, &lus as *const LSA_UNICODE_STRING, 1)
                }
            };
            if st != 0 {
                let win = unsafe { LsaNtStatusToWinError(st) };
                return Err(format!(
                    "{} '{}' for '{}' failed: NTSTATUS 0x{:08X} (win {})",
                    if selected(want) { "add" } else { "remove" },
                    right,
                    name,
                    st as u32,
                    win
                ));
            }
        }
        Ok(())
    })();
    unsafe { LsaClose(policy) };
    res
}

/// Read the four deny rights currently assigned to the account (true = assigned).
pub fn read_deny_rights(name: &str) -> Result<DenyRights, String> {
    #[link(name = "advapi32")]
    extern "system" {
        fn LsaEnumerateAccountRights(
            policy_handle: HANDLE,
            account_sid: PSID,
            user_rights: *mut *mut LSA_UNICODE_STRING,
            count_of_rights: *mut u32,
        ) -> i32;
        fn LsaFreeMemory(buffer: *mut c_void) -> i32;
    }
    let sid_str = account_sid(name)?;
    let sid = string_to_sid_bytes(&sid_str)?;
    let policy = open_policy()?;
    let mut out = DenyRights::default();
    let res = (|| -> Result<(), String> {
        let mut rights: *mut LSA_UNICODE_STRING = std::ptr::null_mut();
        let mut count: u32 = 0;
        let st = unsafe {
            LsaEnumerateAccountRights(policy, sid.as_ptr() as PSID, &mut rights, &mut count)
        };
        if st != 0 {
            // STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034) = no rights at all
            if st as u32 == 0xC000_0034 {
                return Ok(());
            }
            let win = unsafe { LsaNtStatusToWinError(st) };
            return Err(format!("LsaEnumerateAccountRights failed: 0x{:08X} (win {})", st as u32, win));
        }
        for i in 0..count as usize {
            let item = unsafe { &*rights.add(i) };
            if item.buffer.is_null() || item.length == 0 {
                continue;
            }
            let sl = unsafe { std::slice::from_raw_parts(item.buffer, (item.length / 2) as usize) };
            let s = String::from_utf16_lossy(sl);
            for (name, sel) in DENY_RIGHTS.iter() {
                if s.eq_ignore_ascii_case(name) {
                    let mut d = out;
                    if name.starts_with("SeDenyInteractive") { d.interactive = true; }
                    if name.starts_with("SeDenyNetwork") { d.network = true; }
                    if name.starts_with("SeDenyRemoteInteractive") { d.remote_interactive = true; }
                    if name.starts_with("SeDenyService") { d.service = true; }
                    let _ = sel;
                    out = d;
                }
            }
        }
        if !rights.is_null() {
            unsafe { LsaFreeMemory(rights as *mut c_void) };
        }
        Ok(())
    })();
    unsafe { LsaClose(policy) };
    res?;
    Ok(out)
}

const WINLOGON_USERLIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList";

pub fn set_hidden_from_logon(name: &str, hide: bool) -> Result<(), String> {
    unsafe {
        let wkey = wide(WINLOGON_USERLIST);
        let wval = wide(name);
        if hide {
            let zero: u32 = 0;
            let rc = RegSetKeyValueW(
                HKEY_LOCAL_MACHINE,
                wkey.as_ptr(),
                wval.as_ptr(),
                REG_DWORD,
                &zero as *const u32 as *const c_void,
                4,
            );
            if rc != 0 {
                return Err(format!("RegSetKeyValue(UserList\\{}) failed: win {}", name, rc));
            }
        } else {
            let rc = RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, wkey.as_ptr(), wval.as_ptr());
            if rc != 0 && rc != 2 /* ERROR_FILE_NOT_FOUND */ {
                return Err(format!("RegDeleteKeyValue(UserList\\{}) failed: win {}", name, rc));
            }
        }
    }
    Ok(())
}

pub fn profile_path(sid: &str) -> Option<String> {
    unsafe {
        let sub = format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{}", sid);
        let wsub = wide(&sub);
        let wval = wide("ProfileImagePath");
        let mut buf = vec![0u16; 1024];
        let mut size = (buf.len() * 2) as u32;
        let rc = RegGetValueW(
            HKEY_LOCAL_MACHINE,
            wsub.as_ptr(),
            wval.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
        );
        if rc != 0 || size <= 2 {
            return None;
        }
        Some(session_launcher::util::from_wide_slice(&buf))
    }
}

/// Delete a directory tree WITHOUT following junctions/symlinks (links are removed only).
pub fn remove_dir_tree_no_follow(path: &std::path::Path) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::NotFound {
                return Ok(());
            }
            return Err(format!("stat '{}': {}", path.display(), e));
        }
    };
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    let attrs = meta.file_attributes();
    let is_reparse = attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    let is_dir = attrs & FILE_ATTRIBUTE_DIRECTORY != 0;
    if is_reparse {
        // Junction / symlink: remove the link itself, never descend.
        return std::fs::remove_dir(path)
            .or_else(|_| std::fs::remove_file(path))
            .map_err(|e| format!("remove link '{}': {}", path.display(), e));
    }
    if is_dir {
        for e in std::fs::read_dir(path).map_err(|e| format!("readdir '{}': {}", path.display(), e))? {
            let e = e.map_err(|e| format!("readdir '{}': {}", path.display(), e))?;
            remove_dir_tree_no_follow(&e.path())?;
        }
        std::fs::remove_dir(path).map_err(|e| format!("rmdir '{}': {}", path.display(), e))
    } else {
        std::fs::remove_file(path).map_err(|e| format!("remove '{}': {}", path.display(), e))
    }
}

/// Remove the user profile directory (without following junctions) and its ProfileList entry.
pub fn delete_profile(sid: &str) -> Result<Option<String>, String> {
    let Some(path) = profile_path(sid) else {
        return Ok(None);
    };
    let p = std::path::PathBuf::from(&path);
    if !p.exists() {
        // still remove registry entry if present
        unsafe {
            let sub = format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{}", sid);
            let w = wide(&sub);
            RegDeleteTreeW(HKEY_LOCAL_MACHINE, w.as_ptr());
        }
        return Ok(Some(path));
    }
    // Safety: only remove paths under <SystemDrive>\Users
    let sysdrive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let users_root = format!("{}\\Users\\", sysdrive);
    if !p.to_string_lossy().to_lowercase().starts_with(&users_root.to_lowercase()) {
        return Err(format!("refusing to delete unexpected profile path '{}'", path));
    }
    remove_dir_tree_no_follow(&p)?;
    unsafe {
        let sub = format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{}", sid);
        let w = wide(&sub);
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, w.as_ptr());
    }
    Ok(Some(path))
}

const PW_UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const PW_LOWER: &[u8] = b"abcdefghijkmnpqrstuvwxyz";
const PW_DIGIT: &[u8] = b"23456789";
const PW_SYMBOL: &[u8] = b"!@#$%^&*-_=+";

/// 64-character random password containing all four character classes (meets Windows
/// complexity if enabled). Never logged or stored by the manager.
pub fn gen_password() -> String {
    let mut bytes = [0u8; 64];
    random_bytes(&mut bytes);
    let mut out = String::with_capacity(64);
    let pick = |set: &[u8], v: u8| set[(v as usize) % set.len()] as char;
    out.push(pick(PW_UPPER, bytes[0]));
    out.push(pick(PW_LOWER, bytes[1]));
    out.push(pick(PW_DIGIT, bytes[2]));
    out.push(pick(PW_SYMBOL, bytes[3]));
    let all: Vec<u8> = [
        &PW_UPPER[..],
        &PW_LOWER[..],
        &PW_DIGIT[..],
        &PW_SYMBOL[..],
    ]
    .concat();
    for b in &bytes[4..] {
        out.push(pick(&all, *b));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn password_shape() {
        let p = gen_password();
        assert_eq!(p.len(), 64);
        assert!(p.chars().any(|c| c.is_ascii_uppercase()));
        assert!(p.chars().any(|c| c.is_ascii_lowercase()));
        assert!(p.chars().any(|c| c.is_ascii_digit()));
        assert!(p.chars().any(|c| "!@#$%^&*-_=+".contains(c)));
        let q = gen_password();
        assert_ne!(p, q);
    }

    #[test]
    fn profile_path_of_current_user() {
        let user = std::env::var("USERNAME").expect("USERNAME");
        let sid = account_sid(&user).expect("account_sid");
        assert!(sid.starts_with("S-1-5-21-"), "unexpected sid: {}", sid);
        let p = profile_path(&sid).expect("profile_path");
        assert!(std::path::Path::new(&p).is_dir(), "profile dir missing: {}", p);
        assert!(std::path::Path::new(&p).join("Desktop").is_dir());
    }

    #[test]
    fn microsoft_account_probe_works() {
        let user = std::env::var("USERNAME").expect("USERNAME");
        // Must not crash regardless of whether the current account is local or an MSA.
        let msa = is_microsoft_account(&user).expect("is_microsoft_account");
        let _ = msa;
    }
}

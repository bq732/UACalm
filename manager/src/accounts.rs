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
const ERROR_MEMBER_IN_ALIAS: u32 = 1378;
const ERROR_NO_SUCH_MEMBER: u32 = 1387;
const LG_INCLUDE_INDIRECT: u32 = 1;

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
            return Err(format!(
                "NetUserGetInfo(level 24, '{}') failed: code {}",
                name, rc
            ));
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

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct DenyRights {
    pub interactive: bool,
    pub network: bool,
    pub remote_interactive: bool,
    pub service: bool,
}

const DENY_RIGHTS: [(&str, fn(&DenyRights) -> bool); 4] = [
    ("SeDenyInteractiveLogonRight", |d| d.interactive),
    ("SeDenyNetworkLogonRight", |d| d.network),
    ("SeDenyRemoteInteractiveLogonRight", |d| {
        d.remote_interactive
    }),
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

fn in_local_group(name: &str, group: &str, include_indirect: bool) -> Result<bool, String> {
    let wname = wide(name);
    let mut groups = std::ptr::null_mut();
    let (mut read, mut total) = (0, 0);
    unsafe {
        let rc = NetUserGetLocalGroups(
            std::ptr::null(),
            wname.as_ptr(),
            0,
            if include_indirect {
                LG_INCLUDE_INDIRECT
            } else {
                0
            },
            &mut groups,
            u32::MAX,
            &mut read,
            &mut total,
        );
        let result = if rc != NERR_SUCCESS {
            Err(format!(
                "无法核对「{name}」的本地组成员身份（NetUserGetLocalGroups 错误 {rc}）。"
            ))
        } else if read != 0 && groups.is_null() {
            Err("Windows 未返回本地组列表，无法确认成员身份。".into())
        } else {
            Ok((0..read as usize).any(|index| {
                let item = &*groups.cast::<LOCALGROUP_USERS_INFO_0>().add(index);
                !item.name.is_null()
                    && session_launcher::util::from_wide_ptr(item.name).eq_ignore_ascii_case(group)
            }))
        };
        if !groups.is_null() {
            NetApiBufferFree(groups.cast());
        }
        result
    }
}

/// `(exists, enabled, is_admin)`
pub fn query(name: &str) -> Result<(bool, bool, bool), String> {
    unsafe {
        let wname = wide(name);
        let mut buf: *mut u8 = std::ptr::null_mut();
        let rc = NetUserGetInfo(std::ptr::null(), wname.as_ptr(), 1, &mut buf);
        if rc != NERR_SUCCESS {
            if rc == 2221 {
                /* NERR_UserNotFound */
                return Ok((false, false, false));
            }
            return Err(format!("NetUserGetInfo('{}') failed: {}", name, rc));
        }
        let flags = if buf.is_null() {
            0
        } else {
            (*(buf as *const USER_INFO_1)).flags
        };
        NetApiBufferFree(buf as *mut c_void);
        let enabled = flags & UF_ACCOUNTDISABLE == 0;

        let group = administrators_group_name().ok_or("无法确认本机内置管理员组的名称。")?;
        let is_admin = in_local_group(name, &group, true)?;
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
            return Err(format!(
                "NetUserGetInfo(level 24, '{}') failed: code {}",
                name, rc
            ));
        }
        let out = if buf.is_null() {
            None
        } else {
            let info = &*(buf as *const USER_INFO_24);
            if info.internet_identity != 0 && !info.internet_principal_name.is_null() {
                Some(session_launcher::util::from_wide_ptr(
                    info.internet_principal_name,
                ))
            } else {
                None
            }
        };
        NetApiBufferFree(buf as *mut c_void);
        Ok(out)
    }
}

/// Resolve local SAM accounts without searching a same-named domain account.
pub fn local_sid(name: &str) -> Result<String, String> {
    #[repr(C)]
    struct UserInfo23 {
        name: LPWSTR,
        full: LPWSTR,
        comment: LPWSTR,
        flags: u32,
        sid: PSID,
    }
    let mut p = std::ptr::null_mut();
    let code = unsafe { NetUserGetInfo(std::ptr::null(), wide(name).as_ptr(), 23, &mut p) };
    if code != 0 || p.is_null() {
        return Err(format!("本地账户 {} 查询失败 ({})", name, code));
    }
    let sid = unsafe { (*(p as *const UserInfo23)).sid };
    let value = if sid.is_null() {
        None
    } else {
        sid_to_string(sid)
    };
    unsafe { NetApiBufferFree(p as *mut c_void) };
    value.ok_or_else(|| format!("无法确认账户 {} 的 SID", name))
}

pub fn account_sid(name: &str) -> Result<String, String> {
    lookup_account_sid(name)
}

/// Never use a partial picker list to decide that a user profile is orphaned.
pub fn local_user_names(normal_only: bool) -> Result<Vec<String>, String> {
    #[link(name = "netapi32")]
    extern "system" {
        fn NetUserEnum(
            server: LPCWSTR,
            level: DWORD,
            filter: DWORD,
            buf: *mut *mut u8,
            limit: DWORD,
            read: *mut DWORD,
            total: *mut DWORD,
            resume: *mut DWORD,
        ) -> DWORD;
    }
    #[repr(C)]
    struct UserInfo0 {
        name: LPCWSTR,
    }
    let mut names = Vec::new();
    let mut resume = 0;
    loop {
        let previous = resume;
        let mut buf = std::ptr::null_mut();
        let (mut read, mut total) = (0, 0);
        let rc = unsafe {
            NetUserEnum(
                std::ptr::null(),
                0,
                if normal_only { 2 } else { 0 },
                &mut buf,
                u32::MAX,
                &mut read,
                &mut total,
                &mut resume,
            )
        };
        let mut incomplete = buf.is_null() && read != 0;
        if !buf.is_null() {
            if matches!(rc, NERR_SUCCESS | ERROR_MORE_DATA) {
                for i in 0..read as usize {
                    let item = unsafe { &*buf.cast::<UserInfo0>().add(i) };
                    if item.name.is_null() {
                        incomplete = true;
                        break;
                    }
                    names.push(session_launcher::util::from_wide_ptr(item.name));
                }
            }
            unsafe { NetApiBufferFree(buf.cast()) };
        }
        if incomplete || (rc == ERROR_MORE_DATA && (read == 0 || previous == resume)) {
            return Err("本机账户列表不完整，已停止操作".into());
        }
        match rc {
            NERR_SUCCESS => return Ok(names),
            ERROR_MORE_DATA => continue,
            _ => return Err(format!("本机账户枚举失败 ({rc})")),
        }
    }
}

/// A lookup by the old name alone misses renamed accounts. Also require a
/// matching local machine SID prefix before accepting a missing account.
pub fn confirm_local_sid_absent(sid: &str) -> Result<(), String> {
    let (prefix, rid) = sid.rsplit_once('-').ok_or("无效账户 SID")?;
    if !prefix.starts_with("S-1-5-21-") || !rid.parse::<u32>().is_ok_and(|id| id.to_string() == rid)
    {
        return Err("无法确认本机用户 SID".into());
    }
    let mut local = false;
    for name in local_user_names(false)? {
        let current = local_sid(&name)?;
        if current == sid {
            return Err(format!(
                "原 SID 仍属于本机账户「{name}」，可能已改名。请先核实，未删除用户资料"
            ));
        }
        local |= current.rsplit_once('-').is_some_and(|(p, _)| p == prefix);
    }
    if !local {
        return Err("无法确认原 SID 属于本机，已停止清理".into());
    }
    Ok(())
}

/// Create a local user with password-never-expires / cannot-change-password flags.
pub fn create(name: &str, password: &str) -> Result<(), String> {
    unsafe {
        let wname = wide(name);
        let wpass = zeroize::Zeroizing::new(wide(password));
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
        let rc = NetUserAdd(
            std::ptr::null(),
            1,
            &info as *const USER_INFO_1 as *const c_void,
            &mut err,
        );
        if rc != NERR_SUCCESS {
            let detail = match rc {
                2202 => "账户名无效。请检查长度、特殊字符及结尾的句点。".to_owned(),
                2224 => "同名账户已存在，请换一个专用账户名。".to_owned(),
                _ => session_launcher::util::win32_error_string(rc),
            };
            return Err(format!(
                "无法创建本地账户「{name}」。{detail}（NetUserAdd 错误 {rc}，参数 {err}）"
            ));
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
        let wpass = zeroize::Zeroizing::new(wide(password));
        let info = USER_INFO_1003 {
            password: wpass.as_ptr() as LPWSTR,
        };
        let mut err: DWORD = 0;
        let rc = NetUserSetInfo(
            std::ptr::null(),
            wname.as_ptr(),
            1003,
            &info as *const USER_INFO_1003 as *const c_void,
            &mut err,
        );
        if rc != NERR_SUCCESS {
            return Err(format!(
                "NetUserSetInfo('{}', password) failed: code {} (parm_err {})",
                name, rc, err
            ));
        }
        Ok(())
    }
}

pub fn add_to_administrators(name: &str, expected_sid: &str) -> Result<(), String> {
    let group = administrators_group_name().ok_or("无法确认本机内置管理员组的名称。")?;
    add_local_member(name, expected_sid, &group)
}

fn add_local_member(name: &str, expected_sid: &str, group: &str) -> Result<(), String> {
    if local_sid(name)? != expected_sid {
        return Err(format!("账户「{name}」的 SID 已变化，已停止修改本地组。"));
    }
    // Level 0 consumes LOCALGROUP_MEMBERS_INFO_0 (binary SID). Level 3
    // would interpret the same pointer as a UTF-16 account name.
    let sid = string_to_sid_bytes(expected_sid)?;
    let member = LOCALGROUP_MEMBERS_INFO_0 {
        sid: sid.as_ptr() as PSID,
    };
    let rc =
        unsafe { NetLocalGroupAddMembers(std::ptr::null(), wide(group).as_ptr(), 0, &member, 1) };
    if !matches!(rc, NERR_SUCCESS | ERROR_MEMBER_IN_ALIAS) {
        let cause = match rc {
            ERROR_NO_SUCH_MEMBER => "Windows 无法识别该成员。请核对本地账户是否仍存在。".into(),
            _ => session_launcher::util::win32_error_string(rc),
        };
        return Err(format!("无法将账户「{name}」加入本地组「{group}」。{cause}（NetLocalGroupAddMembers 错误 {rc}）"));
    }
    // Read back direct membership even if Windows reported a duplicate.
    if !in_local_group(name, group, false)? || local_sid(name)? != expected_sid {
        return Err(format!(
            "无法确认账户「{name}」已加入本地组「{group}」，已停止创建。"
        ));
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

fn open_policy(write: bool) -> Result<HANDLE, String> {
    let mut attrs: LSA_OBJECT_ATTRIBUTES = unsafe { std::mem::zeroed() };
    attrs.length = std::mem::size_of::<LSA_OBJECT_ATTRIBUTES>() as u32;
    let mut policy: HANDLE = std::ptr::null_mut();
    let access = 0x0000_0800 /* POLICY_LOOKUP_NAMES */ | if write {0x10 /* POLICY_CREATE_ACCOUNT */} else {0};
    let st = unsafe { LsaOpenPolicy(std::ptr::null(), &attrs, access, &mut policy) };
    if st != 0 {
        let win = unsafe { LsaNtStatusToWinError(st) };
        return Err(format!(
            "LsaOpenPolicy failed: NTSTATUS 0x{:08X} (win {})",
            st as u32, win
        ));
    }
    Ok(policy)
}

/// Add/remove the four deny-logon account rights according to `want`.
pub fn apply_deny_rights(
    sid_str: &str,
    before: &DenyRights,
    want: &DenyRights,
    changed: &mut Vec<usize>,
) -> Result<(), String> {
    let sid = string_to_sid_bytes(sid_str)?;
    let current = read_deny_rights(sid_str)?;
    if current != *before {
        return Err("系统登录策略已变化，请重新读取后再保存。".into());
    }
    if current == *want {
        return Ok(());
    }
    let policy = open_policy(true)?;
    let res = (|| -> Result<(), String> {
        for (index, (right, selected)) in DENY_RIGHTS.iter().enumerate() {
            if selected(&current) == selected(want) {
                continue;
            }
            let (lus, _buf) = lsa_string(right);
            let st = unsafe {
                if selected(want) {
                    LsaAddAccountRights(
                        policy,
                        sid.as_ptr() as PSID,
                        &lus as *const LSA_UNICODE_STRING,
                        1,
                    )
                } else {
                    LsaRemoveAccountRights(
                        policy,
                        sid.as_ptr() as PSID,
                        0,
                        &lus as *const LSA_UNICODE_STRING,
                        1,
                    )
                }
            };
            if st != 0 {
                let win = unsafe { LsaNtStatusToWinError(st) };
                return Err(format!(
                    "{} '{}' for '{}' failed: NTSTATUS 0x{:08X} (win {})",
                    if selected(want) { "add" } else { "remove" },
                    right,
                    sid_str,
                    st as u32,
                    win
                ));
            }
            changed.push(index);
        }
        Ok(())
    })();
    unsafe { LsaClose(policy) };
    res
}

/// Read the four deny rights currently assigned to the account (true = assigned).
pub fn read_deny_rights(sid_str: &str) -> Result<DenyRights, String> {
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
    let sid = string_to_sid_bytes(sid_str)?;
    let policy = open_policy(false)?;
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
            return Err(format!(
                "LsaEnumerateAccountRights failed: 0x{:08X} (win {})",
                st as u32, win
            ));
        }
        for i in 0..count as usize {
            let item = unsafe { &*rights.add(i) };
            if item.buffer.is_null() || item.length == 0 {
                continue;
            }
            let sl = unsafe { std::slice::from_raw_parts(item.buffer, (item.length / 2) as usize) };
            let s = String::from_utf16_lossy(sl);
            if s.eq_ignore_ascii_case("SeDenyInteractiveLogonRight") {
                out.interactive = true;
            } else if s.eq_ignore_ascii_case("SeDenyNetworkLogonRight") {
                out.network = true;
            } else if s.eq_ignore_ascii_case("SeDenyRemoteInteractiveLogonRight") {
                out.remote_interactive = true;
            } else if s.eq_ignore_ascii_case("SeDenyServiceLogonRight") {
                out.service = true;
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

const WINLOGON_USERLIST: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList";

pub fn hidden_from_logon(name: &str) -> Result<bool, String> {
    let mut data = 0u32;
    let mut size = 4u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            wide(WINLOGON_USERLIST).as_ptr(),
            wide(name).as_ptr(),
            0x10,
            std::ptr::null_mut(),
            &mut data as *mut _ as *mut c_void,
            &mut size,
        )
    };
    match rc {
        0 => Ok(data == 0),
        2 | 3 => Ok(false),
        _ => Err(format!("无法读取登录界面状态，错误 {}", rc)),
    }
}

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
                return Err(format!(
                    "RegSetKeyValue(UserList\\{}) failed: win {}",
                    name, rc
                ));
            }
        } else {
            let rc = RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, wkey.as_ptr(), wval.as_ptr());
            if rc != 0 && rc != 2
            /* ERROR_FILE_NOT_FOUND */
            {
                return Err(format!(
                    "RegDeleteKeyValue(UserList\\{}) failed: win {}",
                    name, rc
                ));
            }
        }
    }
    Ok(())
}

pub fn profile_path(sid: &str) -> Option<String> {
    unsafe {
        let sub = format!(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{}",
            sid
        );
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
        for e in
            std::fs::read_dir(path).map_err(|e| format!("readdir '{}': {}", path.display(), e))?
        {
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
    #[link(name = "userenv")]
    extern "system" {
        fn DeleteProfileW(sid: *const u16, path: *const u16, computer: *const u16) -> i32;
    }
    if !sid.starts_with("S-1-5-21-") {
        return Err("拒绝删除非本地用户资料".into());
    }
    let original = profile_path(sid);
    let ok = unsafe { DeleteProfileW(wide(sid).as_ptr(), std::ptr::null(), std::ptr::null()) };
    if ok == 0 {
        let e = std::io::Error::last_os_error();
        if !matches!(e.raw_os_error(), Some(2 | 3)) || original.is_some() {
            return Err(format!("资料清理未完成：{}", e));
        }
    }
    Ok(original)
}

const PW_UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const PW_LOWER: &[u8] = b"abcdefghijkmnpqrstuvwxyz";
const PW_DIGIT: &[u8] = b"23456789";
const PW_SYMBOL: &[u8] = b"!@#$%^&*-_=+";

/// 64-character random password containing all four character classes (meets Windows
/// complexity if enabled). Never logged or stored by the manager.
pub fn gen_password() -> String {
    let mut bytes = zeroize::Zeroizing::new([0u8; 64]);
    random_bytes(&mut bytes[..]);
    let mut out = String::with_capacity(64);
    let pick = |set: &[u8], v: u8| set[(v as usize) % set.len()] as char;
    out.push(pick(PW_UPPER, bytes[0]));
    out.push(pick(PW_LOWER, bytes[1]));
    out.push(pick(PW_DIGIT, bytes[2]));
    out.push(pick(PW_SYMBOL, bytes[3]));
    let all: Vec<u8> = [&PW_UPPER[..], &PW_LOWER[..], &PW_DIGIT[..], &PW_SYMBOL[..]].concat();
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
        assert!(
            std::path::Path::new(&p).is_dir(),
            "profile dir missing: {}",
            p
        );
        assert!(std::path::Path::new(&p).join("Desktop").is_dir());
    }

    #[test]
    #[ignore = "requires a disposable, unprivileged local group in Windows Sandbox"]
    fn sandbox_local_group_member() {
        let tag = std::env::var("SANDBOX_TEST_TAG").unwrap();
        let suffix = tag.strip_prefix("MemberQa").unwrap();
        assert!(suffix.len() == 8 && suffix.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(
            crate::store::root(),
            std::path::Path::new(r"C:\Program Files").join(&tag)
        );
        let group = format!("{tag}Group");
        let name = format!("{tag}Test");
        assert_ne!(group, administrators_group_name().unwrap());
        assert_eq!(name.encode_utf16().count(), 20);
        assert!(!query(&name).unwrap().0);
        let password = zeroize::Zeroizing::new(gen_password());
        create(&name, &password).unwrap();
        let sid = local_sid(&name).unwrap();
        assert_eq!(query(&name).unwrap(), (true, true, false));
        assert!(add_local_member(&name, "S-1-0-0", &group).is_err());
        assert!(!in_local_group(&name, &group, false).unwrap());
        add_local_member(&name, &sid, &group).unwrap();
        assert!(in_local_group(&name, &group, false).unwrap());
        add_local_member(&name, &sid, &group).unwrap();
        assert_eq!(query(&name).unwrap(), (true, true, false));
        assert_eq!(local_sid(&name).unwrap(), sid);
        // The fixture independently reads back the SID, then removes both objects in finally.
    }

    #[test]
    #[ignore = "requires a disabled temporary standard account in Windows Sandbox"]
    fn sandbox_policy_fixture() {
        let tag = std::env::var("QA_LOGIN_TAG").unwrap();
        let suffix = tag.strip_prefix("LoginQa").unwrap();
        assert!(suffix.len() == 8 && suffix.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(
            crate::store::root(),
            std::path::Path::new(r"C:\Program Files").join(&tag)
        );
        let name = format!("{tag}Test");
        assert_eq!(query(&name).unwrap(), (true, false, false));
        let sid = local_sid(&name).unwrap();
        assert_eq!(sid, std::env::var("QA_LOGIN_SID").unwrap());
        let original = read_deny_rights(&sid).unwrap();
        assert_eq!(original, DenyRights::default());
        let test = DenyRights {
            interactive: true,
            network: true,
            remote_interactive: true,
            service: true,
        };
        let mut changed = Vec::new();
        let write = apply_deny_rights(&sid, &original, &test, &mut changed);
        let first = read_deny_rights(&sid).unwrap();
        let view = crate::ops::read_policy(&name, Some(&sid));
        let mut removed = Vec::new();
        apply_deny_rights(&sid, &first, &original, &mut removed).unwrap();
        assert_eq!(read_deny_rights(&sid).unwrap(), original);
        write.unwrap();
        assert_eq!(first, test);
        assert_eq!(view.unwrap().before.rights, test);
        assert_eq!(changed.len(), 4);
        assert_eq!(removed.len(), 4);
    }

    #[test]
    fn microsoft_account_probe_works() {
        let names = crate::ops::list_local_users();
        let user = names.first().expect("本机应当有内置本地账户");
        is_microsoft_account(user).expect("read local identity provider");
        let sid = local_sid(user).expect("read local SID");
        assert!(sid.starts_with("S-1-5-21-"));
        assert!(confirm_local_sid_absent(&sid)
            .unwrap_err()
            .contains("仍属于"));
        assert!(confirm_local_sid_absent("S-1-5-18").is_err());
        assert!(is_microsoft_account("invalid\\local\\name").is_err());
        assert!(local_sid("invalid\\local\\name").is_err());
    }
}

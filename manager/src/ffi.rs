//! Extra Win32 FFI used only by the manager (netapi32 / LSA / registry / bcrypt).
#![allow(non_snake_case, non_camel_case_types, dead_code)]

use std::ffi::c_void;

pub type BOOL = i32;
pub type DWORD = u32;
pub type HANDLE = *mut c_void;
pub type LPCWSTR = *const u16;
pub type LPWSTR = *mut u16;
pub type PSID = *mut c_void;

#[inline]
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

// ---------------------------------------------------------------------------
// kernel32 — cross-session named writer lock
// ---------------------------------------------------------------------------

#[link(name = "kernel32")]
extern "system" {
    pub fn CreateMutexW(
        lp_mutex_attributes: *mut c_void,
        b_initial_owner: BOOL,
        lp_name: LPCWSTR,
    ) -> HANDLE;
}

// ---------------------------------------------------------------------------
// netapi32 — local users / groups
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct USER_INFO_1 {
    pub name: LPWSTR,
    pub password: LPWSTR,
    pub password_age: DWORD,
    pub priv_: DWORD,
    pub home_dir: LPWSTR,
    pub comment: LPWSTR,
    pub flags: DWORD,
    pub script_path: LPWSTR,
}

#[repr(C)]
pub struct USER_INFO_1003 {
    pub password: LPWSTR,
}

#[repr(C)]
pub struct LOCALGROUP_MEMBERS_INFO_0 {
    pub sid: PSID,
}

#[link(name = "netapi32")]
extern "system" {
    pub fn NetUserAdd(
        servername: LPCWSTR,
        level: DWORD,
        buf: *const c_void,
        parm_err: *mut DWORD,
    ) -> DWORD;
    pub fn NetUserDel(servername: LPCWSTR, username: LPCWSTR) -> DWORD;
    pub fn NetUserSetInfo(
        servername: LPCWSTR,
        username: LPCWSTR,
        level: DWORD,
        buf: *const c_void,
        parm_err: *mut DWORD,
    ) -> DWORD;
    pub fn NetUserGetInfo(
        servername: LPCWSTR,
        username: LPCWSTR,
        level: DWORD,
        buf: *mut *mut u8,
    ) -> DWORD;
    pub fn NetApiBufferFree(buf: *mut c_void) -> DWORD;
    pub fn NetLocalGroupAddMembers(
        servername: LPCWSTR,
        groupname: LPCWSTR,
        level: DWORD,
        buf: *const LOCALGROUP_MEMBERS_INFO_0,
        totalentries: DWORD,
    ) -> DWORD;
}

// ---------------------------------------------------------------------------
// advapi32 — LSA account rights (deny logon), SID lookup, registry
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct LSA_UNICODE_STRING {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *mut u16,
}

#[repr(C)]
pub struct LSA_OBJECT_ATTRIBUTES {
    pub length: u32,
    pub root_directory: HANDLE,
    pub object_name: *mut LSA_UNICODE_STRING,
    pub attributes: u32,
    pub security_descriptor: *mut c_void,
    pub security_quality_of_service: *mut c_void,
}

pub const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
pub const REG_DWORD: u32 = 4;
pub const RRF_RT_REG_SZ: u32 = 2;
pub const RRF_RT_REG_DWORD: u32 = 4;

#[link(name = "advapi32")]
extern "system" {
    pub fn LsaOpenPolicy(
        system_name: *const LSA_UNICODE_STRING,
        object_attributes: *const LSA_OBJECT_ATTRIBUTES,
        desired_access: u32,
        policy_handle: *mut HANDLE,
    ) -> i32;
    pub fn LsaClose(object_handle: HANDLE) -> i32;
    pub fn LsaAddAccountRights(
        policy_handle: HANDLE,
        account_sid: PSID,
        user_rights: *const LSA_UNICODE_STRING,
        count_of_rights: u32,
    ) -> i32;
    pub fn LsaRemoveAccountRights(
        policy_handle: HANDLE,
        account_sid: PSID,
        all_privileges: u8,
        user_rights: *const LSA_UNICODE_STRING,
        count_of_rights: u32,
    ) -> i32;
    pub fn LsaNtStatusToWinError(status: i32) -> u32;
    pub fn ConvertSidToStringSidW(sid: PSID, string_sid: *mut LPWSTR) -> BOOL;
    pub fn ConvertStringSidToSidW(string_sid: LPCWSTR, sid: *mut PSID) -> BOOL;
    pub fn LookupAccountNameW(
        system_name: LPCWSTR,
        account_name: LPCWSTR,
        sid: PSID,
        cb_sid: *mut u32,
        domain_name: LPWSTR,
        cch_domain_name: *mut u32,
        sid_type: *mut u32,
    ) -> BOOL;
    pub fn LookupAccountSidW(
        system_name: LPCWSTR,
        sid: PSID,
        name: LPWSTR,
        cch_name: *mut u32,
        domain_name: LPWSTR,
        cch_domain_name: *mut u32,
        sid_type: *mut u32,
    ) -> BOOL;
    pub fn RegSetKeyValueW(
        hkey: isize,
        lp_sub_key: LPCWSTR,
        lp_value_name: LPCWSTR,
        dw_type: u32,
        lp_data: *const c_void,
        cb_data: u32,
    ) -> i32;
    pub fn RegDeleteKeyValueW(hkey: isize, lp_sub_key: LPCWSTR, lp_value_name: LPCWSTR) -> i32;
    pub fn RegGetValueW(
        hkey: isize,
        lp_sub_key: LPCWSTR,
        lp_value: LPCWSTR,
        dw_flags: u32,
        pdw_type: *mut u32,
        pv_data: *mut c_void,
        pcb_data: *mut u32,
    ) -> i32;
}

// ---------------------------------------------------------------------------
// bcrypt — random bytes for passwords / ids
// ---------------------------------------------------------------------------

#[link(name = "bcrypt")]
extern "system" {
    pub fn BCryptGenRandom(
        h_algorithm: *mut c_void,
        pb_buffer: *mut u8,
        cb_buffer: u32,
        dw_flags: u32,
    ) -> i32;
}

pub fn random_bytes(buf: &mut [u8]) {
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    unsafe {
        let _ = BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        );
    }
}

// ---------------------------------------------------------------------------
// shell32 — self elevation
// ---------------------------------------------------------------------------

#[link(name = "shell32")]
extern "system" {
    pub fn ShellExecuteW(
        hwnd: *mut c_void,
        lp_operation: LPCWSTR,
        lp_file: LPCWSTR,
        lp_parameters: LPCWSTR,
        lp_directory: LPCWSTR,
        n_show_cmd: i32,
    ) -> HANDLE;
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

pub fn sid_to_string(sid: PSID) -> Option<String> {
    unsafe {
        let mut p: LPWSTR = std::ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut p) == 0 || p.is_null() {
            return None;
        }
        let s = session_launcher::util::from_wide_ptr(p);
        session_launcher::win::LocalFree(p as *mut c_void);
        Some(s)
    }
}

pub fn string_to_sid_bytes(s: &str) -> Result<Vec<u8>, String> {
    unsafe {
        let w = wide(s);
        let mut sid: PSID = std::ptr::null_mut();
        if ConvertStringSidToSidW(w.as_ptr(), &mut sid) == 0 || sid.is_null() {
            return Err(format!(
                "ConvertStringSidToSid('{}') failed: {}",
                s,
                std::io::Error::last_os_error()
            ));
        }
        let len = session_launcher::win::GetLengthSid(sid) as usize;
        let bytes = if len > 0 {
            std::slice::from_raw_parts(sid as *const u8, len).to_vec()
        } else {
            Vec::new()
        };
        session_launcher::win::LocalFree(sid);
        if bytes.is_empty() {
            Err("empty SID".to_string())
        } else {
            Ok(bytes)
        }
    }
}

/// Resolve an account name (local or DOMAIN\user) to its SID string.
pub fn lookup_account_sid(name: &str) -> Result<String, String> {
    unsafe {
        let wname = wide(name);
        let mut cb_sid: u32 = 0;
        let mut cch_domain: u32 = 0;
        let mut sid_type: u32 = 0;
        LookupAccountNameW(
            std::ptr::null(),
            wname.as_ptr(),
            std::ptr::null_mut(),
            &mut cb_sid,
            std::ptr::null_mut(),
            &mut cch_domain,
            &mut sid_type,
        );
        if cb_sid == 0 {
            return Err(format!(
                "LookupAccountName('{}') failed: {}",
                name,
                std::io::Error::last_os_error()
            ));
        }
        let mut sid = vec![0u8; cb_sid as usize];
        let mut domain = vec![0u16; cch_domain.max(1) as usize];
        if LookupAccountNameW(
            std::ptr::null(),
            wname.as_ptr(),
            sid.as_mut_ptr() as PSID,
            &mut cb_sid,
            domain.as_mut_ptr(),
            &mut cch_domain,
            &mut sid_type,
        ) == 0
        {
            return Err(format!(
                "LookupAccountName('{}') failed: {}",
                name,
                std::io::Error::last_os_error()
            ));
        }
        sid_to_string(sid.as_mut_ptr() as PSID)
            .ok_or_else(|| "ConvertSidToString failed".to_string())
    }
}

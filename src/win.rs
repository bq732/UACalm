//! Minimal hand-written Win32 FFI bindings (no external crates).
//! Only the APIs needed by SessionLauncher / LauncherHelper are declared.
#![allow(non_snake_case, non_camel_case_types, dead_code, clippy::upper_case_acronyms)]

use std::ffi::c_void;

pub type HANDLE = *mut c_void;
pub type BOOL = i32;
pub type DWORD = u32;
pub type LPCWSTR = *const u16;
pub type LPWSTR = *mut u16;
pub type PSID = *mut c_void;
pub type PACL = *mut c_void;
pub type PSECURITY_DESCRIPTOR = *mut c_void;

pub const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;

// --- process access -------------------------------------------------------
pub const PROCESS_QUERY_INFORMATION: DWORD = 0x0400;
pub const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;

// --- token rights ---------------------------------------------------------
pub const TOKEN_DUPLICATE: DWORD = 0x0002;
pub const TOKEN_IMPERSONATE: DWORD = 0x0004;
pub const TOKEN_QUERY: DWORD = 0x0008;
pub const TOKEN_ALL_ACCESS: DWORD = 0x000F_01FF;
pub const MAXIMUM_ALLOWED: DWORD = 0x0200_0000;

// --- TOKEN_INFORMATION_CLASS ---------------------------------------------
pub const TOKEN_USER_CLASS: u32 = 1;
pub const TOKEN_GROUPS_CLASS: u32 = 2;
pub const TOKEN_SESSION_ID_CLASS: u32 = 12;
pub const TOKEN_ELEVATION_CLASS: u32 = 20;

// --- token type / impersonation level ------------------------------------
pub const TOKEN_PRIMARY: u32 = 1;
pub const SECURITY_IMPERSONATION: u32 = 2;

// --- group attributes -----------------------------------------------------
pub const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;

// --- security descriptors -------------------------------------------------
pub const SE_WINDOW_OBJECT: u32 = 7;
pub const DACL_SECURITY_INFORMATION: DWORD = 0x0000_0004;
pub const SDDL_REVISION_1: DWORD = 1;
/// READ_CONTROL | WRITE_DAC — enough to read and rewrite the DACL of winsta0 / desktop.
pub const WINSTA_ACCESS_PATCH: DWORD = 0x0004_0000 | 0x0002_0000;
pub const DESKTOP_ACCESS_PATCH: DWORD = 0x0004_0000 | 0x0002_0000;
/// WINSTA_ALL (0x37F) and DESKTOP_ALL (0x1FF) access masks used in the added ACEs.
pub const WINSTA_ALL_MASK_SDDL: &str = "0x37F";
pub const DESKTOP_ALL_MASK_SDDL: &str = "0x1FF";

// --- process creation flags ----------------------------------------------
pub const CREATE_NEW_CONSOLE: DWORD = 0x0000_0010;
pub const CREATE_UNICODE_ENVIRONMENT: DWORD = 0x0000_0400;
pub const CREATE_NO_WINDOW: DWORD = 0x0800_0000;
pub const WAIT_OBJECT_0: DWORD = 0x0000_0000;

// --- toolhelp -------------------------------------------------------------
pub const TH32CS_SNAPPROCESS: DWORD = 0x0000_0002;

// --- WTS_INFO_CLASS -------------------------------------------------------
pub const WTS_USER_NAME_CLASS: u32 = 5;
/// WTS_CONNECTSTATE_CLASS value for a session with a logged-on user and an active station.
pub const WTS_ACTIVE: u32 = 0;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WTS_SESSION_INFOW {
    pub SessionId: DWORD,
    pub pWinStationName: LPCWSTR,
    pub State: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SECURITY_ATTRIBUTES {
    pub nLength: DWORD,
    pub lpSecurityDescriptor: *mut c_void,
    pub bInheritHandle: BOOL,
}

#[repr(C)]
pub struct STARTUPINFOW {
    pub cb: DWORD,
    pub lpReserved: LPWSTR,
    pub lpDesktop: LPWSTR,
    pub lpTitle: LPWSTR,
    pub dwX: DWORD,
    pub dwY: DWORD,
    pub dwXSize: DWORD,
    pub dwYSize: DWORD,
    pub dwXCountChars: DWORD,
    pub dwYCountChars: DWORD,
    pub dwFillAttribute: DWORD,
    pub dwFlags: DWORD,
    pub wShowWindow: u16,
    pub cbReserved2: u16,
    pub lpReserved2: *mut u8,
    pub hStdInput: HANDLE,
    pub hStdOutput: HANDLE,
    pub hStdError: HANDLE,
}

#[repr(C)]
pub struct PROCESS_INFORMATION {
    pub hProcess: HANDLE,
    pub hThread: HANDLE,
    pub dwProcessId: DWORD,
    pub dwThreadId: DWORD,
}

#[repr(C)]
pub struct PROFILEINFOW {
    pub dwSize: DWORD,
    pub dwFlags: DWORD,
    pub lpUserName: LPWSTR,
    pub lpProfilePath: LPWSTR,
    pub lpDefaultPath: LPWSTR,
    pub lpServerName: LPWSTR,
    pub lpPolicyPath: LPWSTR,
    pub hProfile: HANDLE,
}

#[repr(C)]
pub struct PROCESSENTRY32W {
    pub dwSize: DWORD,
    pub cntUsage: DWORD,
    pub th32ProcessID: DWORD,
    pub th32DefaultHeapID: usize,
    pub th32ModuleID: DWORD,
    pub cntThreads: DWORD,
    pub th32ParentProcessID: DWORD,
    pub pcPriClassBase: i32,
    pub dwFlags: DWORD,
    pub szExeFile: [u16; 260],
}

#[repr(C)]
pub struct SYSTEMTIME {
    pub wYear: u16,
    pub wMonth: u16,
    pub wDayOfWeek: u16,
    pub wDay: u16,
    pub wHour: u16,
    pub wMinute: u16,
    pub wSecond: u16,
    pub wMilliseconds: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SID_AND_ATTRIBUTES {
    pub Sid: PSID,
    pub Attributes: DWORD,
}

#[repr(C)]
pub struct TOKEN_ELEVATION {
    pub TokenIsElevated: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ACE_HEADER {
    pub AceType: u8,
    pub AceFlags: u8,
    pub AceSize: u16,
}

#[repr(C)]
pub struct ACL_SIZE_INFORMATION {
    pub AceCount: DWORD,
    pub AclBytesInUse: DWORD,
    pub AclBytesFree: DWORD,
}

#[link(name = "kernel32")]
extern "system" {
    pub fn GetCurrentProcess() -> HANDLE;
    pub fn GetCurrentProcessId() -> DWORD;
    pub fn OpenProcess(dwDesiredAccess: DWORD, bInheritHandle: BOOL, dwProcessId: DWORD) -> HANDLE;
    pub fn QueryFullProcessImageNameW(
        hProcess: HANDLE,
        dwFlags: DWORD,
        lpExeName: LPWSTR,
        lpdwSize: *mut DWORD,
    ) -> BOOL;
    pub fn ProcessIdToSessionId(dwProcessId: DWORD, pSessionId: *mut DWORD) -> BOOL;
    pub fn WTSGetActiveConsoleSessionId() -> DWORD;
    pub fn CreateToolhelp32Snapshot(dwFlags: DWORD, th32ProcessID: DWORD) -> HANDLE;
    pub fn Process32FirstW(hSnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
    pub fn Process32NextW(hSnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
    pub fn LocalFree(hMem: *mut c_void) -> *mut c_void;
    pub fn CloseHandle(hObject: HANDLE) -> BOOL;
    pub fn Sleep(dwMilliseconds: DWORD);
    pub fn GetLocalTime(lpSystemTime: *mut SYSTEMTIME);
    pub fn CreateProcessW(
        lpApplicationName: LPCWSTR,
        lpCommandLine: LPWSTR,
        lpProcessAttributes: *mut SECURITY_ATTRIBUTES,
        lpThreadAttributes: *mut SECURITY_ATTRIBUTES,
        bInheritHandles: BOOL,
        dwCreationFlags: DWORD,
        lpEnvironment: *mut c_void,
        lpCurrentDirectory: LPCWSTR,
        lpStartupInfo: *const STARTUPINFOW,
        lpProcessInformation: *mut PROCESS_INFORMATION,
    ) -> BOOL;
    pub fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: DWORD) -> DWORD;
    pub fn GetExitCodeProcess(hProcess: HANDLE, lpExitCode: *mut DWORD) -> BOOL;
    pub fn ExpandEnvironmentStringsW(
        lpSrc: LPCWSTR,
        lpDst: LPWSTR,
        nSize: DWORD,
    ) -> DWORD;
    pub fn MultiByteToWideChar(
        CodePage: u32,
        dwFlags: DWORD,
        lpMultiByteStr: *const u8,
        cbMultiByte: i32,
        lpWideCharStr: LPWSTR,
        cchWideChar: i32,
    ) -> i32;
    pub fn CreateFileW(
        lpFileName: LPCWSTR,
        dwDesiredAccess: DWORD,
        dwShareMode: DWORD,
        lpSecurityAttributes: *mut SECURITY_ATTRIBUTES,
        dwCreationDisposition: DWORD,
        dwFlagsAndAttributes: DWORD,
        hTemplateFile: HANDLE,
    ) -> HANDLE;
    pub fn GetFinalPathNameByHandleW(
        hFile: HANDLE,
        lpszFilePath: LPWSTR,
        cchFilePath: DWORD,
        dwFlags: DWORD,
    ) -> DWORD;
    pub fn DeviceIoControl(
        hDevice: HANDLE,
        dwIoControlCode: DWORD,
        lpInBuffer: *mut c_void,
        nInBufferSize: DWORD,
        lpOutBuffer: *mut c_void,
        nOutBufferSize: DWORD,
        lpBytesReturned: *mut DWORD,
        lpOverlapped: *mut c_void,
    ) -> BOOL;
}

#[link(name = "advapi32")]
extern "system" {
    pub fn OpenProcessToken(
        ProcessHandle: HANDLE,
        DesiredAccess: DWORD,
        TokenHandle: *mut HANDLE,
    ) -> BOOL;
    pub fn DuplicateTokenEx(
        hExistingToken: HANDLE,
        dwDesiredAccess: DWORD,
        lpTokenAttributes: *mut SECURITY_ATTRIBUTES,
        ImpersonationLevel: u32,
        TokenType: u32,
        phNewToken: *mut HANDLE,
    ) -> BOOL;
    pub fn GetTokenInformation(
        TokenHandle: HANDLE,
        TokenInformationClass: u32,
        TokenInformation: *mut c_void,
        TokenInformationLength: DWORD,
        ReturnLength: *mut DWORD,
    ) -> BOOL;
    pub fn SetTokenInformation(
        TokenHandle: HANDLE,
        TokenInformationClass: u32,
        TokenInformation: *mut c_void,
        TokenInformationLength: DWORD,
    ) -> BOOL;
    pub fn GetLengthSid(pSid: PSID) -> DWORD;
    pub fn LookupAccountSidW(
        lpSystemName: LPCWSTR,
        lpSid: PSID,
        lpName: LPWSTR,
        cchName: *mut DWORD,
        lpReferencedDomainName: LPWSTR,
        cchReferencedDomainName: *mut DWORD,
        peUse: *mut DWORD,
    ) -> BOOL;
    pub fn ConvertSidToStringSidW(Sid: PSID, StringSid: *mut LPWSTR) -> BOOL;
    pub fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        StringSecurityDescriptor: LPCWSTR,
        StringSDRevision: DWORD,
        SecurityDescriptor: *mut PSECURITY_DESCRIPTOR,
        SecurityDescriptorSize: *mut DWORD,
    ) -> BOOL;
    pub fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        SecurityDescriptor: PSECURITY_DESCRIPTOR,
        RequestedStringSDRevision: DWORD,
        SecurityInformation: DWORD,
        StringSecurityDescriptor: *mut LPWSTR,
        StringSecurityDescriptorLen: *mut DWORD,
    ) -> BOOL;
    pub fn GetSecurityDescriptorDacl(
        pSecurityDescriptor: PSECURITY_DESCRIPTOR,
        lpbDaclPresent: *mut BOOL,
        pDacl: *mut PACL,
        lpbDaclDefaulted: *mut BOOL,
    ) -> BOOL;
    pub fn GetSecurityInfo(
        handle: HANDLE,
        ObjectType: u32,
        SecurityInfo: DWORD,
        ppsidOwner: *mut PSID,
        ppsidGroup: *mut PSID,
        ppDacl: *mut PACL,
        ppSacl: *mut PACL,
        ppSecurityDescriptor: *mut PSECURITY_DESCRIPTOR,
    ) -> DWORD;
    pub fn SetSecurityInfo(
        handle: HANDLE,
        ObjectType: u32,
        SecurityInfo: DWORD,
        psidOwner: PSID,
        psidGroup: PSID,
        pDacl: PACL,
        pSacl: PACL,
    ) -> DWORD;
    pub fn ImpersonateLoggedOnUser(hToken: HANDLE) -> BOOL;
    pub fn RevertToSelf() -> BOOL;
    pub fn GetAclInformation(
        pAcl: PACL,
        pAclInformation: *mut c_void,
        nAclInformationLength: DWORD,
        dwAclInformationClass: u32,
    ) -> BOOL;
    pub fn GetAce(pAcl: PACL, dwAceIndex: DWORD, pAce: *mut *mut c_void) -> BOOL;
    pub fn CreateProcessAsUserW(
        hToken: HANDLE,
        lpApplicationName: LPCWSTR,
        lpCommandLine: LPWSTR,
        lpProcessAttributes: *mut SECURITY_ATTRIBUTES,
        lpThreadAttributes: *mut SECURITY_ATTRIBUTES,
        bInheritHandles: BOOL,
        dwCreationFlags: DWORD,
        lpEnvironment: *mut c_void,
        lpCurrentDirectory: LPCWSTR,
        lpStartupInfo: *const STARTUPINFOW,
        lpProcessInformation: *mut PROCESS_INFORMATION,
    ) -> BOOL;
}

#[link(name = "userenv")]
extern "system" {
    pub fn CreateEnvironmentBlock(
        lpEnvironment: *mut *mut c_void,
        hToken: HANDLE,
        bInherit: BOOL,
    ) -> BOOL;
    pub fn DestroyEnvironmentBlock(lpEnvironment: *mut c_void) -> BOOL;
    pub fn LoadUserProfileW(hToken: HANDLE, lpProfileInfo: *mut PROFILEINFOW) -> BOOL;
    pub fn ExpandEnvironmentStringsForUserW(
        hToken: HANDLE,
        lpSrc: LPCWSTR,
        lpDst: LPWSTR,
        dwSize: DWORD,
    ) -> BOOL;
}

// --- generic rights / file access ----------------------------------------
pub const READ_CONTROL: DWORD = 0x0002_0000;
pub const FILE_READ_ATTRIBUTES: DWORD = 0x0000_0080;
pub const FILE_GENERIC_READ: DWORD = 0x0012_0089;
pub const FILE_SHARE_READ: DWORD = 0x0000_0001;
pub const FILE_SHARE_ALL: DWORD = 0x0000_0007;
pub const OPEN_EXISTING: DWORD = 0x0000_0003;
pub const FILE_FLAG_BACKUP_SEMANTICS: DWORD = 0x0200_0000;
pub const FILE_FLAG_OPEN_REPARSE_POINT: DWORD = 0x0020_0000;

// --- security info --------------------------------------------------------
pub const SE_FILE_OBJECT: u32 = 1;
pub const OWNER_SECURITY_INFORMATION: DWORD = 0x0000_0001;
pub const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
pub const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
pub const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
pub const INHERIT_ONLY_ACE: u8 = 0x08;

// --- MessageBox -----------------------------------------------------------
pub const MB_OK: u32 = 0x0000_0000;
pub const MB_ICONERROR: u32 = 0x0000_0010;
pub const MB_ICONINFORMATION: u32 = 0x0000_0040;

#[link(name = "user32")]
extern "system" {
    pub fn MessageBoxW(hWnd: *mut c_void, lpText: LPCWSTR, lpCaption: LPCWSTR, uType: u32) -> i32;
    pub fn OpenWindowStationW(
        lpszWinSta: LPCWSTR,
        fInherit: BOOL,
        dwDesiredAccess: DWORD,
    ) -> HANDLE;
    pub fn CloseWindowStation(hWinSta: HANDLE) -> BOOL;
    pub fn OpenDesktopW(
        lpszDesktop: LPCWSTR,
        dwFlags: DWORD,
        fInherit: BOOL,
        dwDesiredAccess: DWORD,
    ) -> HANDLE;
    pub fn CloseDesktop(hDesktop: HANDLE) -> BOOL;
}

#[link(name = "wtsapi32")]
extern "system" {
    pub fn WTSQuerySessionInformationW(
        hServer: HANDLE,
        SessionId: DWORD,
        WTSInfoClass: u32,
        ppBuffer: *mut *mut u16,
        pBytesReturned: *mut DWORD,
    ) -> BOOL;
    pub fn WTSFreeMemory(pMemory: *mut c_void);
    pub fn WTSEnumerateSessionsW(
        hServer: HANDLE,
        Reserved: DWORD,
        Version: DWORD,
        ppSessionInfo: *mut *mut WTS_SESSION_INFOW,
        pCount: *mut DWORD,
    ) -> BOOL;
    pub fn WTSQueryUserToken(SessionId: DWORD, phToken: *mut HANDLE) -> BOOL;
}

// --- standard-user elevation (S4U logon with Administrators added) --------
pub const SE_PRIVILEGE_ENABLED: DWORD = 0x0000_0002;
pub const SE_GROUP_MANDATORY: DWORD = 0x0000_0001;
pub const SE_GROUP_ENABLED_BY_DEFAULT: DWORD = 0x0000_0002;
pub const SE_GROUP_ENABLED: DWORD = 0x0000_0004;
pub const TOKEN_ADJUST_PRIVILEGES: DWORD = 0x0020;
pub const TOKEN_ADJUST_DEFAULT: DWORD = 0x0080;
pub const TOKEN_ADJUST_SESSIONID: DWORD = 0x0100;
pub const TOKEN_ASSIGN_PRIMARY: DWORD = 0x0001;
pub const TOKEN_ELEVATION_TYPE_CLASS: u32 = 18;
pub const TOKEN_LINKED_TOKEN_CLASS: u32 = 19;
pub const TOKEN_ELEVATION_TYPE_DEFAULT: i32 = 1;
pub const TOKEN_ELEVATION_TYPE_FULL: i32 = 2;
pub const TOKEN_ELEVATION_TYPE_LIMITED: i32 = 3;
pub const SECURITY_LOGON_TYPE_INTERACTIVE: i32 = 2;
pub const SECURITY_LOGON_TYPE_NETWORK: i32 = 3;
pub const SECURITY_LOGON_TYPE_BATCH: i32 = 4;
pub const WIN_BUILTIN_ADMINISTRATORS_RID: u32 = 26; // WinBuiltinAdministratorsSid
pub const WIN_BUILTIN_USERS_RID: u32 = 27; // WinBuiltinUsersSid
pub const WIN_AUTHENTICATED_USER_RID: u32 = 17; // WinAuthenticatedUserSid
pub const WIN_INTERACTIVE_RID: u32 = 11; // WinInteractiveSid
pub const WIN_WORLD_RID: u32 = 1; // WinWorldSid (Everyone)
pub const ERROR_NOT_ALL_ASSIGNED: DWORD = 1300;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LUID {
    pub LowPart: u32,
    pub HighPart: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LUID_AND_ATTRIBUTES {
    pub Luid: LUID,
    pub Attributes: DWORD,
}

#[repr(C)]
pub struct TOKEN_PRIVILEGES {
    pub PrivilegeCount: DWORD,
    pub Privileges: [LUID_AND_ATTRIBUTES; 1],
}

#[repr(C)]
pub struct LSA_STRING {
    pub Length: u16,
    pub MaximumLength: u16,
    pub Buffer: *mut u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LSA_UNICODE_STRING {
    pub Length: u16,
    pub MaximumLength: u16,
    pub Buffer: *mut u16,
}

#[repr(C)]
pub struct MSV1_0_S4U_LOGON {
    pub MessageType: u32, // MsV1_0S4ULogon = 12
    pub Flags: u32,
    pub UserPrincipalName: LSA_UNICODE_STRING,
    pub DomainName: LSA_UNICODE_STRING,
}

#[repr(C)]
pub struct KERB_S4U_LOGON {
    pub MessageType: u32, // KerbS4ULogon = 12
    pub Flags: u32,
    pub ClientUpn: LSA_UNICODE_STRING,
    pub ClientRealm: LSA_UNICODE_STRING,
}

#[repr(C)]
pub struct TOKEN_SOURCE {
    pub SourceName: [i8; 8],
    pub SourceIdentifier: LUID,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct QUOTA_LIMITS {
    pub PagedPoolLimit: usize,
    pub NonPagedPoolLimit: usize,
    pub MinimumWorkingSetSize: usize,
    pub MaximumWorkingSetSize: usize,
    pub PagefileLimit: usize,
    pub TimeLimit: i64,
}

#[repr(C)]
pub struct TOKEN_LINKED_TOKEN {
    pub LinkedToken: HANDLE,
}

#[link(name = "kernel32")]
extern "system" {
    pub fn GetLastError() -> DWORD;
}

#[link(name = "advapi32")]
extern "system" {
    pub fn AdjustTokenPrivileges(
        TokenHandle: HANDLE,
        DisableAllPrivileges: BOOL,
        NewState: *const TOKEN_PRIVILEGES,
        BufferLength: DWORD,
        PreviousState: *mut c_void,
        ReturnLength: *mut DWORD,
    ) -> BOOL;
    pub fn LookupPrivilegeValueW(
        lpSystemName: LPCWSTR,
        lpName: LPCWSTR,
        lpLuid: *mut LUID,
    ) -> BOOL;
    pub fn AllocateLocallyUniqueId(Luid: *mut LUID) -> BOOL;
    pub fn CreateWellKnownSid(
        WellKnownSidType: u32,
        DomainSid: PSID,
        pSid: PSID,
        cbSid: *mut DWORD,
    ) -> BOOL;
    pub fn LsaRegisterLogonProcess(
        LogonProcessName: *const LSA_STRING,
        LsaHandle: *mut HANDLE,
        SecurityMode: *mut u32,
    ) -> i32;
    pub fn LsaDeregisterLogonProcess(LsaHandle: HANDLE) -> i32;
    pub fn LsaLookupAuthenticationPackage(
        LsaHandle: HANDLE,
        PackageName: *const LSA_STRING,
        AuthenticationPackage: *mut u32,
    ) -> i32;
    pub fn LsaLogonUser(
        LsaHandle: HANDLE,
        OriginName: *const LSA_STRING,
        LogonType: i32,
        AuthenticationPackage: u32,
        AuthenticationInformation: *mut c_void,
        AuthenticationInformationLength: u32,
        LocalGroups: *mut c_void,
        SourceContext: *const TOKEN_SOURCE,
        ProfileBuffer: *mut *mut c_void,
        ProfileBufferLength: *mut u32,
        LogonId: *mut LUID,
        Token: *mut HANDLE,
        Quotas: *mut QUOTA_LIMITS,
        SubStatus: *mut i32,
    ) -> i32;
    pub fn LsaFreeReturnBuffer(Buffer: *mut c_void) -> i32;
    pub fn LsaNtStatusToWinError(Status: i32) -> u32;
}

#[link(name = "secur32")]
extern "system" {
    pub fn TranslateNameW(
        lpAccountName: LPCWSTR,
        AccountNameFormat: u32,
        DesiredNameFormat: u32,
        lpTranslatedName: *mut u16,
        pnSize: *mut DWORD,
    ) -> BOOL;
}
pub const NAME_SAM_COMPATIBLE: u32 = 2;
pub const NAME_USER_PRINCIPAL: u32 = 10;

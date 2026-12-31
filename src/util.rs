//! Shared helpers: wide strings, logging, command-line quoting, process / token / session queries.

use crate::win::*;
use std::ffi::c_void;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};

// ---------------------------------------------------------------------------
// String helpers
// ---------------------------------------------------------------------------

/// Encode a &str as UTF-16 with a trailing NUL.
pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Decode a NUL-terminated (or fixed-size) UTF-16 buffer.
pub fn from_wide_slice(s: &[u16]) -> String {
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    String::from_utf16_lossy(&s[..end])
}

/// Decode a UTF-16 string by pointer (stops at NUL).
pub fn from_wide_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *p.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}

pub fn last_error_string() -> String {
    std::io::Error::last_os_error().to_string()
}

pub fn win32_error_string(code: u32) -> String {
    std::io::Error::from_raw_os_error(code as i32).to_string()
}

// ---------------------------------------------------------------------------
// Paths / time
// ---------------------------------------------------------------------------

pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Local time "HH:MM:SS.mmm" (via GetLocalTime, no external crate).
pub fn now_hms() -> String {
    unsafe {
        let mut st: SYSTEMTIME = std::mem::zeroed();
        GetLocalTime(&mut st);
        format!(
            "{:02}:{:02}:{:02}.{:03}",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds
        )
    }
}

// ---------------------------------------------------------------------------
// Logger
// ---------------------------------------------------------------------------

static LOGGER: OnceLock<bool> = OnceLock::new();
static LOG_RECORD: OnceLock<String> = OnceLock::new();
const MAX_LOG: u64 = 5 * 1024 * 1024;
static LOCK: Mutex<()> = Mutex::new(());

pub fn init_logger(debug: bool) {
    let _ = LOGGER.set(debug);
}

/// Record id attached to subsequent audit log lines (validated hex id from the config).
pub fn set_log_record(id: &str) {
    let _ = LOG_RECORD.set(id.to_string());
}

fn log_suffix() -> String {
    match LOG_RECORD.get() {
        Some(id) => format!(" pid={} record={}", std::process::id(), id),
        None => format!(" pid={}", std::process::id()),
    }
}

fn plain_log_file(p: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    match std::fs::symlink_metadata(p) {
        Ok(m) => m.is_file() && m.file_attributes() & 0x400 == 0,
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

fn append_at(p: &Path, line: &str, limit: u64) -> std::io::Result<()> {
    if !plain_log_file(p) {
        return Ok(());
    }
    if p.metadata()
        .is_ok_and(|m| m.len() + line.len() as u64 + 1 > limit)
    {
        let old = p.with_extension("log.1");
        let older = p.with_extension("log.2");
        if !plain_log_file(&old) || !plain_log_file(&older) {
            return Ok(());
        }
        if old.try_exists()? {
            std::fs::rename(&old, &older)?;
        }
        std::fs::rename(p, &old)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(p)?;
    writeln!(f, "{}", line)
}

pub fn helper_event(record_id: &str, start: bool) {
    let event = if start { "helper.start" } else { "helper.exit" };
    let _ = append_at(
        &exe_dir().join("launcher-helper.log"),
        &format!(
            "[{}] {} pid={} record={}",
            now_hms(),
            event,
            std::process::id(),
            record_id
        ),
        MAX_LOG,
    );
}

// Write only fixed event names. Raw messages may include paths, SIDs or arguments.
fn audit_event(msg: &str, debug: bool) -> Option<&'static str> {
    let key = if msg.starts_with("ERROR: rejected target") {
        "target.rejected"
    } else if msg.contains("pre-launch re-validation failed")
        || msg.starts_with("Pre-launch re-validation failed")
    {
        "target.recheck.failed"
    } else if msg.starts_with("ERROR: malformed") {
        "request.invalid"
    } else if msg.starts_with("ERROR: No active") {
        "session.unavailable"
    } else if msg.starts_with("ERROR:") || msg.contains("failed") {
        "operation.failed"
    } else if msg.starts_with("WARN:") {
        "operation.warning"
    } else if msg.starts_with("Launched ELEVATED") {
        "launch.success"
    } else if msg.starts_with("SessionLauncher starting") {
        "launch.request"
    } else if debug && msg.starts_with("Shortcut") {
        "shortcut.resolved"
    } else if debug && msg.starts_with("Requested target") {
        "target.checked"
    } else if debug && msg.starts_with("Relaunched") {
        "session.ready"
    } else if debug && msg.starts_with("Launching program") {
        "launch.begin"
    } else if debug && msg == "Done." {
        "launch.end"
    } else {
        return None;
    };
    Some(key)
}
pub fn log(msg: &str) {
    let Some(&debug) = LOGGER.get() else { return };
    let Some(key) = audit_event(msg, debug) else {
        return;
    };
    let line = format!("[{}] {}{}", now_hms(), key, log_suffix());
    if let Ok(_lock) = LOCK.lock() {
        let _ = append_at(&exe_dir().join("session-launcher.log"), &line, MAX_LOG);
    }
}

#[test]
fn redaction_and_rotation() {
    assert_eq!(audit_event("ERROR: secret", true), Some("operation.failed"));
    assert_eq!(
        audit_event("ERROR: malformed task arguments", false),
        Some("request.invalid")
    );
    assert_eq!(audit_event("Shortcut password", false), None);
    assert_eq!(
        audit_event("Shortcut password", true),
        Some("shortcut.resolved")
    );
    let p = std::env::temp_dir().join(format!("rot-test-{}.log", std::process::id()));
    for i in 1..=5 {
        append_at(&p, &i.to_string(), 2).unwrap()
    }
    for (i, f) in [
        p.clone(),
        p.with_extension("log.1"),
        p.with_extension("log.2"),
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(
            std::fs::read_to_string(f).unwrap().trim(),
            (5 - i).to_string()
        );
        std::fs::remove_file(f).unwrap();
    }
}

// ---------------------------------------------------------------------------
// Command line quoting (CommandLineToArgvW rules)
// ---------------------------------------------------------------------------

/// Append one argument to a command line, quoting/escaping it if necessary.
pub fn quote_into(arg: &[u16], out: &mut Vec<u16>) {
    let needs_quotes = arg.is_empty()
        || arg
            .iter()
            .any(|&c| c == b' ' as u16 || c == b'\t' as u16 || c == b'"' as u16);
    if !needs_quotes {
        out.extend_from_slice(arg);
        return;
    }
    let quote = b'"' as u16;
    let backslash = b'\\' as u16;
    out.push(quote);
    let mut backslashes = 0usize;
    for &c in arg {
        if c == backslash {
            backslashes += 1;
        } else if c == quote {
            for _ in 0..(backslashes * 2 + 1) {
                out.push(backslash);
            }
            out.push(quote);
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push(backslash);
            }
            backslashes = 0;
            out.push(c);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push(backslash);
    }
    out.push(quote);
}

/// Join wide arguments into a NUL-terminated command line.
pub fn join_args(args: &[Vec<u16>]) -> Vec<u16> {
    let mut out = Vec::new();
    for (i, a) in args.iter().enumerate() {
        if i > 0 {
            out.push(b' ' as u16);
        }
        quote_into(a, &mut out);
    }
    out.push(0);
    out
}

// ---------------------------------------------------------------------------
// Processes / sessions
// ---------------------------------------------------------------------------

pub struct ProcEntry {
    pub pid: u32,
    pub name: String,
}

pub fn snapshot_processes() -> Vec<ProcEntry> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                out.push(ProcEntry {
                    pid: pe.th32ProcessID,
                    name: from_wide_slice(&pe.szExeFile),
                });
                pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

pub fn process_session_id(pid: u32) -> Option<u32> {
    let mut s = 0u32;
    if unsafe { ProcessIdToSessionId(pid, &mut s) } != 0 {
        Some(s)
    } else {
        None
    }
}

/// Full image path of a process handle (requires PROCESS_QUERY_LIMITED_INFORMATION).
pub fn process_image_path(h_process: HANDLE) -> Option<String> {
    unsafe {
        let mut buf = vec![0u16; 32768];
        let mut size = buf.len() as u32;
        if QueryFullProcessImageNameW(h_process, 0, buf.as_mut_ptr(), &mut size) == 0 {
            return None;
        }
        if size == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..size as usize]))
    }
}

pub fn current_session_id() -> u32 {
    process_session_id(unsafe { GetCurrentProcessId() }).unwrap_or(0)
}

/// User name owning the given session ("" if none / unknown).
pub fn session_user_name(session: u32) -> String {
    unsafe {
        let mut buf: *mut u16 = std::ptr::null_mut();
        let mut bytes = 0u32;
        if WTSQuerySessionInformationW(
            std::ptr::null_mut(),
            session,
            WTS_USER_NAME_CLASS,
            &mut buf,
            &mut bytes,
        ) == 0
        {
            return String::new();
        }
        let name = if buf.is_null() {
            String::new()
        } else {
            from_wide_ptr(buf)
        };
        WTSFreeMemory(buf as *mut c_void);
        name
    }
}

pub fn has_logged_on_user(session: u32) -> bool {
    if session == u32::MAX {
        return false;
    }
    !session_user_name(session).is_empty()
}

/// Session that should host the elevated target process: the physical console session when a
/// user is logged on there, otherwise the first WTS session in the Active state that has a
/// logged-on user (for example when the user signed in over Remote Desktop while the console
/// sits at the login screen). `None` when no interactive user session exists.
pub fn active_user_session() -> Option<u32> {
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    if has_logged_on_user(console) {
        return Some(console);
    }
    unsafe {
        let mut info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count: DWORD = 0;
        if WTSEnumerateSessionsW(std::ptr::null_mut(), 0, 1, &mut info, &mut count) == 0 {
            return None;
        }
        let mut found = None;
        if !info.is_null() {
            let list = std::slice::from_raw_parts(info, count as usize);
            for s in list {
                if s.State == WTS_ACTIVE && s.SessionId != 0 && has_logged_on_user(s.SessionId) {
                    found = Some(s.SessionId);
                    break;
                }
            }
            WTSFreeMemory(info as *mut c_void);
        }
        found
    }
}

// ---------------------------------------------------------------------------
// Tokens / SIDs
// ---------------------------------------------------------------------------

fn open_own_token(access: u32) -> Option<HANDLE> {
    let mut tok: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut tok) } != 0 && !tok.is_null() {
        Some(tok)
    } else {
        None
    }
}

/// True when the current process runs as NT AUTHORITY\SYSTEM (S-1-5-18).
pub fn is_system() -> bool {
    match open_own_token(TOKEN_QUERY) {
        Some(tok) => {
            let r = token_user_sid_string(tok).as_deref() == Some("S-1-5-18");
            unsafe { CloseHandle(tok) };
            r
        }
        None => false,
    }
}

pub fn current_elevated() -> bool {
    match open_own_token(TOKEN_QUERY) {
        Some(tok) => {
            let r = token_is_elevated(tok);
            unsafe { CloseHandle(tok) };
            r
        }
        None => false,
    }
}

pub fn current_account_name() -> Option<String> {
    let tok = open_own_token(TOKEN_QUERY)?;
    let r = token_account_name(tok).map(|a| a.full());
    unsafe { CloseHandle(tok) };
    r
}

pub struct AccountName {
    pub name: String,
    pub domain: String,
}

impl AccountName {
    pub fn full(&self) -> String {
        if self.domain.is_empty() {
            self.name.clone()
        } else {
            format!("{}\\{}", self.domain, self.name)
        }
    }
}

/// Copy of the token's user SID bytes (caller frees by dropping the Vec).
pub fn token_user_sid_bytes(token: HANDLE) -> Option<Vec<u8>> {
    unsafe {
        let mut len = 0u32;
        GetTokenInformation(token, TOKEN_USER_CLASS, std::ptr::null_mut(), 0, &mut len);
        if len == 0 {
            return None;
        }
        let mut buf = vec![0usize; (len as usize + 7) / 8];
        if GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            buf.as_mut_ptr() as *mut c_void,
            len,
            &mut len,
        ) == 0
        {
            return None;
        }
        // TOKEN_USER { SID_AND_ATTRIBUTES User; } — first field is the SID pointer.
        let sid_ptr = *(buf.as_ptr() as *const PSID);
        if sid_ptr.is_null() {
            return None;
        }
        let sid_len = GetLengthSid(sid_ptr) as usize;
        if sid_len == 0 {
            return None;
        }
        Some(std::slice::from_raw_parts(sid_ptr as *const u8, sid_len).to_vec())
    }
}

pub fn sid_to_string(sid: *const c_void) -> Option<String> {
    unsafe {
        let mut p: LPWSTR = std::ptr::null_mut();
        if ConvertSidToStringSidW(sid as PSID, &mut p) == 0 || p.is_null() {
            return None;
        }
        let s = from_wide_ptr(p);
        LocalFree(p as *mut c_void);
        Some(s)
    }
}

pub fn token_user_sid_string(token: HANDLE) -> Option<String> {
    token_user_sid_bytes(token).and_then(|b| sid_to_string(b.as_ptr() as *const c_void))
}

pub fn token_account_name(token: HANDLE) -> Option<AccountName> {
    let sid = token_user_sid_bytes(token)?;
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
        Some(AccountName {
            name: String::from_utf16_lossy(&name[..cch_name as usize]),
            domain: String::from_utf16_lossy(&domain[..cch_domain as usize]),
        })
    }
}

pub fn token_is_elevated(token: HANDLE) -> bool {
    unsafe {
        let mut elev: TOKEN_ELEVATION = std::mem::zeroed();
        let mut len = 0u32;
        if GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            &mut elev as *mut TOKEN_ELEVATION as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        ) == 0
        {
            return false;
        }
        elev.TokenIsElevated != 0
    }
}

/// Raw SID bytes of the token's logon SID (SE_GROUP_LOGON_ID group).
pub fn token_logon_sid_bytes(token: HANDLE) -> Option<Vec<u8>> {
    unsafe {
        let mut len = 0u32;
        GetTokenInformation(token, TOKEN_GROUPS_CLASS, std::ptr::null_mut(), 0, &mut len);
        if len == 0 {
            return None;
        }
        let mut buf = vec![0usize; (len as usize + 7) / 8];
        if GetTokenInformation(
            token,
            TOKEN_GROUPS_CLASS,
            buf.as_mut_ptr() as *mut c_void,
            len,
            &mut len,
        ) == 0
        {
            return None;
        }
        let base = buf.as_ptr() as *const u8;
        let count = *(base as *const u32) as usize;
        let groups = base.add(8) as *const SID_AND_ATTRIBUTES;
        for i in 0..count {
            let g = *groups.add(i);
            if (g.Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID && !g.Sid.is_null() {
                let n = GetLengthSid(g.Sid) as usize;
                if n > 0 {
                    return Some(std::slice::from_raw_parts(g.Sid as *const u8, n).to_vec());
                }
            }
        }
        None
    }
}

/// The logon SID (SE_GROUP_LOGON_ID group, "S-1-5-5-X-...") of the token.
pub fn token_logon_sid_string(token: HANDLE) -> Option<String> {
    unsafe {
        let mut len = 0u32;
        GetTokenInformation(token, TOKEN_GROUPS_CLASS, std::ptr::null_mut(), 0, &mut len);
        if len == 0 {
            return None;
        }
        let mut buf = vec![0usize; (len as usize + 7) / 8];
        if GetTokenInformation(
            token,
            TOKEN_GROUPS_CLASS,
            buf.as_mut_ptr() as *mut c_void,
            len,
            &mut len,
        ) == 0
        {
            return None;
        }
        let base = buf.as_ptr() as *const u8;
        let count = *(base as *const u32) as usize;
        // TOKEN_GROUPS { DWORD GroupCount; SID_AND_ATTRIBUTES Groups[]; } — Groups is
        // pointer-aligned, so it starts at offset 8 on x64.
        debug_assert_eq!(std::mem::size_of::<usize>(), 8);
        let groups = base.add(8) as *const SID_AND_ATTRIBUTES;
        for i in 0..count {
            let g = *groups.add(i);
            if (g.Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID {
                if let Some(s) = sid_to_string(g.Sid) {
                    return Some(s);
                }
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Record directory (no fixed location), target validation
// ---------------------------------------------------------------------------
//
// Task and shortcut paths stay stable when the user renames a record.
fn plain_entry(path: &Path, directory: bool) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    let md = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if md.file_attributes() & 0x400 != 0
        || (if directory {
            !md.is_dir()
        } else {
            !md.is_file()
        })
    {
        return Err(format!(
            "Unexpected file type or reparse point: {}",
            path.display()
        ));
    }
    if directory {
        verify_admin_only_dir(path)
    } else {
        verify_admin_only_file(path)
    }
}

/// Directory holding the running runtime executable (canonicalized).
fn runtime_dir() -> Result<PathBuf, String> {
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|e| e.to_string())?;
    exe.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "Missing runtime directory".into())
}

/// Verify the shared runtime layout (no store access): the exe's directory must be named
/// `runtime`, and `<install>`, `runtime`, `<install>\records`, `runtime\keys` must all be
/// admin-only writable, real directories (no reparse points). Returns `<install>`.
fn runtime_layout(runtime: &Path) -> Result<PathBuf, String> {
    use crate::record::KEY_DIR;
    if !runtime
        .file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case("runtime"))
    {
        return Err("Invalid runtime directory".into());
    }
    let install = runtime.parent().ok_or("Missing installation directory")?;
    let records = install.join("records");
    let keys = runtime.join(KEY_DIR);
    for dir in [install, runtime, &records, &keys] {
        plain_entry(dir, true)?;
    }
    Ok(install.to_path_buf())
}

/// Parse and validate the record store from `<install>\records.json`. The file must be
/// private (admin-only read AND write, no untrusted ACEs) — it holds the launch keys.
pub fn load_store() -> Result<(PathBuf, crate::record::StoreFile), String> {
    use crate::record::{StoreFile, STORE_FILE};
    let runtime = runtime_dir()?;
    let install = runtime_layout(&runtime)?;
    let store_path = install.join(STORE_FILE);
    plain_entry(&store_path, false)
        .map_err(|_| format!("records.json 必须仅管理员/SYSTEM 可读写: {}", store_path.display()))?;
    verify_private_file(&store_path)?;
    let text = std::fs::read_to_string(&store_path)
        .map_err(|e| format!("cannot read '{}': {e}", store_path.display()))?;
    let store = StoreFile::parse(&text)?;
    Ok((install, store))
}

fn check_entry(rec: &crate::record::RecordEntry) -> Result<(), String> {
    rec.validate()
}

/// Look up a record by its unique name (used by SessionLauncher; record name comes from the
/// authenticated payload). Validates the record and returns `<install>` and the record.
pub fn find_record_by_name(name: &str) -> Result<(PathBuf, crate::record::RecordEntry), String> {
    let (install, store) = load_store()?;
    let rec = store
        .by_name(name)
        .ok_or_else(|| format!("记录 '{}' 不存在", name))?
        .clone();
    check_entry(&rec)?;
    Ok((install, rec))
}

/// Look up a record by its id (used by LauncherHelper, started with `/record <id>`).
pub fn find_record_by_id(id: &str) -> Result<(PathBuf, crate::record::RecordEntry), String> {
    let (install, store) = load_store()?;
    let rec = store
        .by_id(id)
        .ok_or_else(|| format!("记录 ID '{}' 不存在", id))?
        .clone();
    check_entry(&rec)?;
    Ok((install, rec))
}

/// Target directory of a record (`<install>\records\<name>`), verified real + admin-only.
pub fn record_target_dir(install: &Path, name: &str) -> Result<PathBuf, String> {
    if let Some(reason) = crate::record::name_error(name) {
        return Err(reason.into());
    }
    let dir = install.join("records").join(name);
    plain_entry(&dir, true)?;
    Ok(dir)
}

/// Verify the shared layout without reading the private store (used by SessionTrigger to list
/// targets for a record). Returns `<install>`.
pub fn runtime_install_root() -> Result<PathBuf, String> {
    runtime_layout(&runtime_dir()?)
}

/// Contents of a record's capability key file (`runtime\keys\<name>.key`):
///   `key=<hex>` + `task=<task name>`
#[derive(Clone, Debug)]
pub struct KeyFile {
    pub key: String,
    pub task: String,
}

pub fn parse_key_file(text: &str) -> Result<KeyFile, String> {
    let mut key = String::new();
    let mut task = String::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("key=") {
            key = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("task=") {
            task = v.trim().to_string();
        }
    }
    if !crate::record::valid_launch_key(&key) {
        return Err("启动凭证文件内容无效".into());
    }
    if !crate::record::is_global_game_task(&task) {
        return Err("启动凭证文件中的任务名无效".into());
    }
    Ok(KeyFile { key, task })
}

/// Read a record's capability key file after verifying the shared layout and the file's
/// admin-only-writable ACL. Used by SessionTrigger (runs as the triggering user).
pub fn read_key_file(name: &str) -> Result<(PathBuf, KeyFile), String> {
    if let Some(reason) = crate::record::name_error(name) {
        return Err(reason.into());
    }
    let runtime = runtime_dir()?;
    let install = runtime_layout(&runtime)?;
    let path = crate::record::key_path(&runtime, name);
    plain_entry(&path, false)?;
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read key file '{}': {e}", path.display()))?;
    Ok((install, parse_key_file(&text)?))
}

/// Strip the `\\?\` verbatim prefix added by canonicalize() for display / CreateProcess.
pub fn display_path(p: &Path) -> String {
    let s = p.to_string_lossy().into_owned();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if rest.as_bytes().get(1) == Some(&b':') {
            return rest.to_string();
        }
    }
    s
}

/// Split the trigger's single argument `<记录名>\<相对路径>` into the record name and the
/// relative target under `records\<记录名>\`. The root segment is a bare record name (no
/// `records\` prefix, drive, leading slash, or `.`/`..`); the remainder is validated as a
/// plain relative path.
pub fn split_record_target(input: &str) -> Result<(String, String), String> {
    let t = input.trim();
    if t.is_empty() {
        return Err("target parameter is empty".into());
    }
    let (name, rest) = t.split_once(['\\', '/']).ok_or(
        "target parameter must be <record name>\\<relative target under the record folder>",
    )?;
    let name = name.trim();
    if name.is_empty() {
        return Err("record name is empty".into());
    }
    if let Some(reason) = crate::record::name_error(name) {
        return Err(reason.into());
    }
    let rel = check_rel_lexical(rest)?;
    Ok((name.to_string(), rel.to_string()))
}

/// Lexical validation of a target parameter: it must be a plain relative path
/// (no drive, root, '.', '..', ':' / alternate data stream, control characters, quotes).
pub fn check_rel_lexical(rel: &str) -> Result<&str, String> {
    let t = rel.trim();
    if t.is_empty() {
        return Err("target parameter is empty".to_string());
    }
    if t.contains(':') {
        return Err(
            "drive letters / ':' are not allowed — pass a path relative to record folder"
                .to_string(),
        );
    }
    if t.chars().any(|c| (c as u32) < 0x20 || c == '"') {
        return Err("invalid character in target parameter".to_string());
    }
    for comp in Path::new(t).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(
                "only a plain relative path is allowed (no leading slash, no '.' or '..')"
                    .to_string(),
            );
        }
    }
    Ok(t)
}

fn is_inside(base: &Path, child: &Path) -> bool {
    let b: Vec<String> = base
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    let c: Vec<String> = child
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    c.len() > b.len() && b.iter().zip(c.iter()).all(|(x, y)| x == y)
}

/// Validate `rel` (relative to the record's target directory) and resolve it to a real,
/// existing file that canonically stays inside that folder and is a `.exe` or `.lnk`.
/// Returns (canonical path, trimmed relative path as supplied).
pub fn resolve_target_in(tdir: &Path, rel: &str) -> Result<(PathBuf, String), String> {
    let rel = check_rel_lexical(rel)?;
    let tdir_s = display_path(tdir);
    let base =
        std::fs::canonicalize(tdir).map_err(|e| format!("cannot access '{}': {}", tdir_s, e))?;
    verify_admin_only_dir(&base).map_err(|e| {
        format!(
            "Record directory rejected (must be admin-only writable): {}",
            e
        )
    })?;
    let candidate = base.join(&rel);
    let canon = std::fs::canonicalize(&candidate)
        .map_err(|e| format!("'{}' not found under record folder: {}", rel, e))?;
    if !is_inside(&base, &canon) {
        return Err(format!(
            "'{}' resolves outside '{}' (links/junctions are not allowed)",
            rel, tdir_s
        ));
    }
    let meta = std::fs::metadata(&canon).map_err(|e| format!("cannot stat '{}': {}", rel, e))?;
    if !meta.is_file() {
        return Err(format!("'{}' is not a file", rel));
    }
    let ext = canon
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if ext != "exe" && ext != "lnk" {
        return Err(format!(
            "only programs (.exe) or shortcuts (.lnk) are allowed (got '.{}')",
            ext
        ));
    }
    Ok((canon, rel.to_string()))
}

pub fn list_targets_in(base: &Path) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, depth: usize, out: &mut Vec<String>) {
        if depth > 96 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                use std::os::windows::fs::MetadataExt;
                if e.metadata()
                    .is_ok_and(|md| md.file_attributes() & 0x400 == 0)
                {
                    walk(base, &p, depth + 1, out);
                }
            } else if ft.is_file() {
                let ext = p
                    .extension()
                    .map(|x| x.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                if (ext == "exe" || ext == "lnk") && is_inside(base, &p) {
                    if let Ok(rel) = p.strip_prefix(base) {
                        out.push(rel.to_string_lossy().into_owned());
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(&base, &base, 0, &mut out);
    out.sort();
    out
}

/// Ask Task Scheduler to start a task right now: runs `schtasks.exe /run /tn <task>`.
/// SessionLauncher uses it as SYSTEM for the helper task; SessionTrigger uses it as the
/// standard user for the record's game task (allowed once the task ACL grants run permission).
pub fn run_scheduled_task(task_name: &str) -> Result<(), String> {
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let schtasks = format!("{}\\System32\\schtasks.exe", system_root);
    let mut app_w = to_wide(&schtasks);

    let argv: Vec<Vec<u16>> = vec![
        schtasks.encode_utf16().collect(),
        "/run".encode_utf16().collect(),
        "/tn".encode_utf16().collect(),
        task_name.encode_utf16().collect(),
    ];
    let mut cmdline = join_args(&argv);

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        CreateProcessW(
            app_w.as_mut_ptr(),
            cmdline.as_mut_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            std::ptr::null_mut(),
            std::ptr::null(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(format!(
            "cannot start schtasks.exe: {}",
            last_error_string()
        ));
    }

    let wait = unsafe { WaitForSingleObject(pi.hProcess, 15_000) };
    let mut code = 0u32;
    let got = unsafe { GetExitCodeProcess(pi.hProcess, &mut code) };
    unsafe {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if wait != WAIT_OBJECT_0 || got == 0 {
        return Err(format!(
            "schtasks /run did not finish (wait={}, exit_code={})",
            wait, code
        ));
    }
    if code != 0 {
        return Err(format!(
            "schtasks /run /tn \"{}\" failed: exit code {} (0x{:08X})",
            task_name, code, code
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Launch target preparation + trust checks
// ---------------------------------------------------------------------------

/// Fully validated program to start (built before any token work happens).
pub struct LaunchSpec {
    /// Program path (display form) passed as lpApplicationName.
    pub exe: String,
    /// NUL-terminated command line: quoted exe + raw arguments from the shortcut (if any).
    pub cmdline: Vec<u16>,
    /// Explicit shortcut directory only. Leave the request field empty for the default.
    pub workdir: Option<String>,
}

impl LaunchSpec {
    /// The EXE's parent is checked by verify_admin_only_file, including at the final
    /// recheck. An explicit shortcut directory is validated separately.
    pub fn effective_workdir(&self) -> Result<&str, String> {
        if let Some(wd) = self.workdir.as_deref() {
            return Ok(wd);
        }
        Path::new(&self.exe)
            .parent()
            .filter(|dir| dir.is_absolute())
            .and_then(Path::to_str)
            .ok_or_else(|| format!("cannot determine program directory for '{}'", self.exe))
    }
}

fn is_local_absolute(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}
/// Expand `%VAR%` using the CURRENT process environment. SessionTrigger runs as the standard
/// user PR, so PR's system + user variables are used. SessionLauncher never calls this.
pub fn expand_env_current(s: &str) -> Result<String, String> {
    if !s.contains('%') {
        return Ok(s.to_string());
    }
    let src = to_wide(s);
    let mut buf = vec![0u16; 32768];
    let n = unsafe { ExpandEnvironmentStringsW(src.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 || n as usize > buf.len() {
        return Err(format!(
            "ExpandEnvironmentStringsW('{}') failed: {}",
            s,
            last_error_string()
        ));
    }
    Ok(from_wide_slice(&buf))
}

fn eq_path_str(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// Match an expanded path against a shortcut template that may contain `%VAR%` placeholders.
/// Each `%VAR%` is a wildcard; literal parts must appear in order (anchored at both ends
/// when the template does not start/end with a variable); comparison is case-insensitive.
pub fn template_matches(raw: &str, expanded: &str) -> bool {
    enum Piece {
        Lit(String),
        Wild,
    }
    let raw_l = raw.to_lowercase();
    let s = expanded.to_lowercase();
    let bytes = raw_l.as_bytes();
    let mut pieces: Vec<Piece> = Vec::new();
    let mut i = 0usize;
    let mut lit_start = 0usize;
    let mut wildcards = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let Some(rel) = raw_l[i + 1..].find('%') {
                let end = i + 1 + rel;
                if end > i + 1 {
                    pieces.push(Piece::Lit(raw_l[lit_start..i].to_string()));
                    pieces.push(Piece::Wild);
                    wildcards += 1;
                    i = end + 1;
                    lit_start = i;
                    continue;
                }
            }
        }
        i += 1;
    }
    if wildcards == 0 {
        return raw_l == s;
    }
    pieces.push(Piece::Lit(raw_l[lit_start..].to_string()));

    let mut pos = 0usize;
    let mut idx = 0usize;
    for p in &pieces {
        if let Piece::Lit(l) = p {
            if !l.is_empty() {
                if idx == 0 {
                    if !s[pos..].starts_with(l.as_str()) {
                        return false;
                    }
                    pos += l.len();
                } else if let Some(k) = s[pos..].find(l.as_str()) {
                    pos += k + l.len();
                } else {
                    return false;
                }
            }
        }
        idx += 1;
    }
    if !raw_l.ends_with('%') && pos != s.len() {
        return false;
    }
    true
}

/// Resolve a Windows app execution alias (e.g. the per-user
/// `...\Microsoft\WindowsApps\pwsh.exe` reparse point) to the real packaged executable
/// under `Program Files\WindowsApps`. The alias sits in a user-writable folder, so only
/// the resolved target is validated and launched.
fn app_exec_alias_target(path: &Path) -> Option<PathBuf> {
    let w = to_wide(&display_path(path));
    let handle = unsafe {
        CreateFileW(
            w.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_ALL,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut buf = vec![0u8; 16 * 1024];
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_GET_REPARSE_POINT,
            std::ptr::null_mut(),
            0,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    unsafe { CloseHandle(handle) };
    if ok == 0 || returned < 12 {
        return None;
    }
    let tag = u32::from_le_bytes(buf[0..4].try_into().ok()?);
    if tag != IO_REPARSE_TAG_APPEXECLINK {
        return None;
    }
    // After the 8-byte reparse header: version (u32) + NUL-separated UTF-16 strings.
    // The third string is the full packaged executable path.
    let data = &buf[8..returned as usize];
    if data.len() < 4 {
        return None;
    }
    let mut strings: Vec<String> = Vec::new();
    let mut cur: Vec<u16> = Vec::new();
    let mut i = 4;
    while i + 1 < data.len() {
        let unit = u16::from_le_bytes([data[i], data[i + 1]]);
        i += 2;
        if unit == 0 {
            if cur.is_empty() {
                break;
            }
            strings.push(String::from_utf16_lossy(&cur));
            cur.clear();
        } else {
            cur.push(unit);
        }
    }
    let exe = PathBuf::from(strings.get(2)?);
    exe.is_file().then_some(exe)
}

/// Resolve a program path for validation/launch. Returns the canonical executable and
/// whether an app execution alias was resolved to its packaged target.
pub fn resolve_program_path(path: &Path) -> Result<(PathBuf, bool), String> {
    match std::fs::canonicalize(path) {
        Ok(canon) => Ok((canon, false)),
        Err(original) => match app_exec_alias_target(path) {
            Some(real) => {
                let canon = std::fs::canonicalize(&real).map_err(|e| {
                    format!(
                        "app execution alias target '{}' not accessible: {}",
                        display_path(&real),
                        e
                    )
                })?;
                Ok((canon, true))
            }
            None => Err(format!(
                "'{}' not accessible: {}",
                display_path(path),
                original
            )),
        },
    }
}

/// Trigger-side preparation: resolve `target` (`.exe` or `.lnk` under record folder), expand
/// environment variables inside the shortcut with the CURRENT user's environment (PR),
/// and run the ACL trust checks. Returns what SessionTrigger hands to the task:
/// Arg0 = relative target, Arg1 = expanded program path, Arg2 = expanded working directory
/// (empty when the shortcut has none).
pub fn prepare_launch(target: &Path) -> Result<LaunchSpec, String> {
    let ext = target
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    if ext == "exe" {
        verify_admin_only_file(target)
            .map_err(|e| format!("program rejected (must be admin-only writable): {}", e))?;
        let exe_s = display_path(target);
        let exe_wide: Vec<u16> = exe_s.encode_utf16().collect();
        let cmdline = join_args(&[exe_wide]);
        log(&format!(
            "Program in record folder passed admin-only check: {}",
            exe_s
        ));
        return Ok(LaunchSpec {
            exe: exe_s,
            cmdline,
            workdir: None,
        });
    }

    // ---- .lnk ---------------------------------------------------------------
    verify_admin_only_file(target).map_err(|e| {
        format!(
            "shortcut rejected (record folder must be admin-only writable): {}",
            e
        )
    })?;
    let lnk_s = display_path(target);
    let sc = crate::com::resolve_shortcut(&lnk_s)
        .map_err(|e| format!("cannot resolve shortcut '{}': {}", lnk_s, e))?;

    let tgt_raw = sc.target.trim().to_string();
    if tgt_raw.is_empty() {
        return Err(format!(
            "shortcut '{}' has no file-system target (only real .exe programs are allowed)",
            lnk_s
        ));
    }
    // Expand environment variables as the current user (PR), then validate the real path.
    let tgt = expand_env_current(&tgt_raw)?;
    if tgt.contains('%') {
        return Err(format!(
            "environment variable in shortcut target '{}' cannot be expanded (result '{}')",
            tgt_raw, tgt
        ));
    }
    if !is_local_absolute(&tgt) {
        return Err(format!(
            "shortcut '{}' target '{}' is not a local absolute path (network/shell targets are not allowed)",
            lnk_s, tgt
        ));
    }
    let tp = PathBuf::from(&tgt);
    let ext_t = tp
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if ext_t != "exe" {
        return Err(format!(
            "shortcut '{}' target '{}' is not an .exe program",
            lnk_s, tgt
        ));
    }
    let (exe_c, alias) = resolve_program_path(&tp)
        .map_err(|e| format!("shortcut target '{}' not accessible: {}", tgt, e))?;
    let exe_s = display_path(&exe_c);
    if !is_local_absolute(&exe_s) {
        return Err(format!(
            "shortcut '{}' target '{}' is not a local path",
            lnk_s, exe_s
        ));
    }
    verify_admin_only_file(&exe_c).map_err(|e| {
        format!(
            "shortcut '{}' target rejected — its program directory must be writable only by Administrators/SYSTEM/TrustedInstaller: {}",
            lnk_s, e
        )
    })?;
    // The payload carries the expanded shortcut target (the alias path for app execution
    // aliases) so the launcher can bind it to the shortcut template before resolving it
    // to the validated packaged executable.
    let program = if alias { tgt.clone() } else { exe_s.clone() };

    // Working directory (explicit only): default (None) means "program directory".
    let wd_raw = sc.workdir.trim().to_string();
    let workdir = if wd_raw.is_empty() {
        None
    } else {
        let wd_lnk = expand_env_current(&wd_raw)?;
        if wd_lnk.contains('%') {
            return Err(format!(
                "environment variable in shortcut working directory '{}' cannot be expanded (result '{}')",
                wd_raw, wd_lnk
            ));
        }
        if !is_local_absolute(&wd_lnk) {
            return Err(format!(
                "shortcut '{}' working directory '{}' is not a local absolute path",
                lnk_s, wd_lnk
            ));
        }
        let wc = std::fs::canonicalize(PathBuf::from(&wd_lnk)).map_err(|e| {
            format!(
                "shortcut '{}' working directory '{}' not accessible: {}",
                lnk_s, wd_lnk, e
            )
        })?;
        if !wc.is_dir() {
            return Err(format!(
                "shortcut '{}' working directory '{}' is not a directory",
                lnk_s, wd_lnk
            ));
        }
        verify_admin_only_dir(&wc).map_err(|e| {
            format!(
                "shortcut '{}' working directory rejected (must be admin-only writable): {}",
                lnk_s, e
            )
        })?;
        Some(display_path(&wc))
    };

    // Command line: "exe" + raw arguments authored in the shortcut.
    let mut cmdline: Vec<u16> = Vec::new();
    let exe_wide: Vec<u16> = exe_s.encode_utf16().collect();
    quote_into(&exe_wide, &mut cmdline);
    let args = sc.args.trim();
    if !args.is_empty() {
        cmdline.push(b' ' as u16);
        cmdline.extend(args.encode_utf16());
    }
    cmdline.push(0);

    log(&format!(
        "Shortcut '{}' resolved to program '{}' (args: {}, workdir: {})",
        lnk_s,
        exe_s,
        if args.is_empty() { "none" } else { args },
        workdir.as_deref().unwrap_or("(program directory)")
    ));
    Ok(LaunchSpec {
        exe: program,
        cmdline,
        workdir,
    })
}

/// Launcher-side validation of what SessionTrigger passed through `$(Arg0)`:
///   target  : the `.exe` / `.lnk` inside record folder (Arg0's relative part)
///   exe_abs : program path, ALREADY expanded by SessionTrigger
///   wd_abs  : working directory, ALREADY expanded by SessionTrigger (empty = none)
///
/// SessionLauncher never expands environment variables: any `%` in exe_abs / wd_abs is
/// rejected outright. The paths are ACL-checked again here and must correspond to the
/// admin-authored target/shortcut (exact match, or template match against `%VAR%`).
pub fn build_launch_from_request(
    target: &Path,
    exe_abs: &str,
    wd_abs: &str,
) -> Result<LaunchSpec, String> {
    let exe_abs = exe_abs.trim();
    let wd_abs = wd_abs.trim();
    if exe_abs.is_empty() {
        return Err("missing expanded program path in request (Arg1 part is empty)".to_string());
    }
    if exe_abs.contains('%') {
        return Err(format!(
            "environment variable is not allowed here — the program path must already be expanded by SessionTrigger: '{}'",
            exe_abs
        ));
    }
    if wd_abs.contains('%') {
        return Err(format!(
            "environment variable is not allowed here — the working directory must already be expanded by SessionTrigger: '{}'",
            wd_abs
        ));
    }
    if !is_local_absolute(exe_abs) {
        return Err(format!(
            "program path '{}' is not a local absolute path",
            exe_abs
        ));
    }

    let ext = target
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    if ext == "exe" {
        verify_admin_only_file(target)
            .map_err(|e| format!("program rejected (must be admin-only writable): {}", e))?;
        let tc = std::fs::canonicalize(target)
            .map_err(|e| format!("target '{}' not accessible: {}", display_path(target), e))?;
        let tc_s = display_path(&tc);
        let ec = std::fs::canonicalize(PathBuf::from(exe_abs))
            .map_err(|e| format!("program path '{}' not accessible: {}", exe_abs, e))?;
        let ec_s = display_path(&ec);
        if !eq_path_str(&tc_s, &ec_s) {
            return Err(format!(
                "program path argument '{}' does not match the .exe target '{}'",
                exe_abs, tc_s
            ));
        }
        if !wd_abs.is_empty() {
            return Err(
                "unexpected working directory argument for a plain .exe target".to_string(),
            );
        }
        let exe_wide: Vec<u16> = tc_s.encode_utf16().collect();
        let cmdline = join_args(&[exe_wide]);
        log(&format!(
            "Program in record folder passed admin-only check: {}",
            tc_s
        ));
        return Ok(LaunchSpec {
            exe: tc_s,
            cmdline,
            workdir: None,
        });
    }

    // ---- .lnk ---------------------------------------------------------------
    verify_admin_only_file(target).map_err(|e| {
        format!(
            "shortcut rejected (record folder must be admin-only writable): {}",
            e
        )
    })?;
    let lnk_s = display_path(target);
    let sc = crate::com::resolve_shortcut(&lnk_s)
        .map_err(|e| format!("cannot resolve shortcut '{}': {}", lnk_s, e))?;

    let raw_t = sc.target.trim().to_string();
    if raw_t.is_empty() {
        return Err(format!(
            "shortcut '{}' has no file-system target (only real .exe programs are allowed)",
            lnk_s
        ));
    }

    // Validate the supplied expanded program path: .exe, exists, ACL trusted.
    let ep = PathBuf::from(exe_abs);
    let ext_e = ep
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if ext_e != "exe" {
        return Err(format!("program path '{}' is not an .exe program", exe_abs));
    }
    let (ec, _) = resolve_program_path(&ep)
        .map_err(|e| format!("program path '{}' not accessible: {}", exe_abs, e))?;
    let ec_s = display_path(&ec);
    if !is_local_absolute(&ec_s) {
        return Err(format!("program path '{}' is not a local path", ec_s));
    }
    verify_admin_only_file(&ec).map_err(|e| {
        format!(
            "program rejected — it must be writable only by Administrators/SYSTEM/TrustedInstaller: {}",
            e
        )
    })?;

    // Bind the expanded program path to the admin-authored shortcut.
    if raw_t.contains('%') {
        if !template_matches(&raw_t, exe_abs) {
            return Err(format!(
                "expanded program path '{}' does not match shortcut target template '{}'",
                exe_abs, raw_t
            ));
        }
    } else {
        if !is_local_absolute(&raw_t) {
            return Err(format!(
                "shortcut '{}' target '{}' is not a local absolute path",
                lnk_s, raw_t
            ));
        }
        let rt = PathBuf::from(&raw_t);
        let ext_r = rt
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if ext_r != "exe" {
            return Err(format!(
                "shortcut '{}' target '{}' is not an .exe program",
                lnk_s, raw_t
            ));
        }
        let (rc, _) = resolve_program_path(&rt)
            .map_err(|e| format!("shortcut target '{}' not accessible: {}", raw_t, e))?;
        let rc_s = display_path(&rc);
        if !eq_path_str(&rc_s, &ec_s) {
            return Err(format!(
                "program path argument '{}' does not match shortcut target '{}'",
                exe_abs, rc_s
            ));
        }
    }

    // Bind the working directory to the shortcut's own setting.
    let raw_w = sc.workdir.trim().to_string();
    let workdir = if raw_w.is_empty() {
        if !wd_abs.is_empty() {
            return Err("unexpected working directory argument (shortcut has none)".to_string());
        }
        None
    } else {
        if wd_abs.is_empty() {
            return Err(format!(
                "missing expanded working directory argument for shortcut working directory '{}'",
                raw_w
            ));
        }
        if !is_local_absolute(wd_abs) {
            return Err(format!(
                "working directory '{}' is not a local absolute path",
                wd_abs
            ));
        }
        let wc = std::fs::canonicalize(PathBuf::from(wd_abs))
            .map_err(|e| format!("working directory '{}' not accessible: {}", wd_abs, e))?;
        if !wc.is_dir() {
            return Err(format!("working directory '{}' is not a directory", wd_abs));
        }
        let wc_s = display_path(&wc);
        if raw_w.contains('%') {
            if !template_matches(&raw_w, &wc_s) {
                return Err(format!(
                    "expanded working directory '{}' does not match shortcut template '{}'",
                    wc_s, raw_w
                ));
            }
        } else {
            if !is_local_absolute(&raw_w) {
                return Err(format!(
                    "shortcut '{}' working directory '{}' is not a local absolute path",
                    lnk_s, raw_w
                ));
            }
            let rw = std::fs::canonicalize(PathBuf::from(&raw_w)).map_err(|e| {
                format!(
                    "shortcut '{}' working directory '{}' not accessible: {}",
                    lnk_s, raw_w, e
                )
            })?;
            if !rw.is_dir() {
                return Err(format!(
                    "shortcut '{}' working directory '{}' is not a directory",
                    lnk_s, raw_w
                ));
            }
            let rw_s = display_path(&rw);
            if !eq_path_str(&rw_s, &wc_s) {
                return Err(format!(
                    "working directory argument '{}' does not match shortcut working directory '{}'",
                    wd_abs, rw_s
                ));
            }
        }
        verify_admin_only_dir(&wc).map_err(|e| {
            format!(
                "working directory rejected (must be admin-only writable): {}",
                e
            )
        })?;
        Some(wc_s)
    };

    // Command line: "exe" + raw arguments authored in the shortcut.
    let mut cmdline: Vec<u16> = Vec::new();
    let exe_wide: Vec<u16> = ec_s.encode_utf16().collect();
    quote_into(&exe_wide, &mut cmdline);
    let args = sc.args.trim();
    if !args.is_empty() {
        cmdline.push(b' ' as u16);
        cmdline.extend(args.encode_utf16());
    }
    cmdline.push(0);

    log(&format!(
        "Shortcut '{}' resolved to program '{}' (args: {}, workdir: {})",
        lnk_s,
        ec_s,
        if args.is_empty() { "none" } else { args },
        workdir.as_deref().unwrap_or("(program directory)")
    ));
    Ok(LaunchSpec {
        exe: ec_s,
        cmdline,
        workdir,
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_rules() {
        assert!(check_rel_lexical(r"磁盘清理.lnk").is_ok());
        assert!(check_rel_lexical(r"便携版\磁盘检测.exe").is_ok());
        assert!(check_rel_lexical(r"sub/dir/a.lnk").is_ok());
        assert!(check_rel_lexical(r"..\evil.exe").is_err());
        assert!(check_rel_lexical(r"sub\..\..\evil.exe").is_err());
        assert!(check_rel_lexical(r"C:\Windows\System32\cmd.exe").is_err());
        assert!(check_rel_lexical(r"\abs\evil.lnk").is_err());
        assert!(check_rel_lexical(r"/abs/evil.lnk").is_err());
        assert!(check_rel_lexical(r"\\server\share\x.exe").is_err());
        assert!(check_rel_lexical(r"C:relative.exe").is_err());
        assert!(check_rel_lexical(r"a.exe:stream").is_err());
        assert!(check_rel_lexical(r".\x.exe").is_err());
        assert!(check_rel_lexical("  ").is_err());
        assert!(check_rel_lexical("a\"b.exe").is_err());
        assert!(check_rel_lexical("a\nb.exe").is_err());
        let (name, rel) = split_record_target(r"系统工具\便携版\磁盘检测.exe").unwrap();
        assert_eq!((name.as_str(), rel.as_str()), ("系统工具", r"便携版\磁盘检测.exe"));
        let (name, rel) = split_record_target(r"系统工具/磁盘清理.lnk").unwrap();
        assert_eq!((name.as_str(), rel.as_str()), ("系统工具", "磁盘清理.lnk"));
        assert!(split_record_target("系统工具").is_err());
        assert!(split_record_target(r"系统工具\").is_err());
        assert!(split_record_target(r"系统工具\..\evil.exe").is_err());
        assert!(split_record_target(r"\系统工具\x.exe").is_err());
        assert!(split_record_target(r"..\x.exe").is_err());
    }

    #[test]
    fn template_matching() {
        assert!(template_matches(
            r"D:\Games\A\app.exe",
            r"d:\games\a\app.exe"
        ));
        assert!(!template_matches(
            r"D:\Games\A\app.exe",
            r"D:\Games\B\app.exe"
        ));
        // variable at the start
        assert!(template_matches(
            r"%SystemRoot%\System32\cmd.exe",
            r"C:\WINDOWS\System32\cmd.exe"
        ));
        assert!(!template_matches(
            r"%SystemRoot%\System32\cmd.exe",
            r"C:\WINDOWS\System32\cmd.exe.bak"
        ));
        assert!(!template_matches(
            r"%SystemRoot%\System32\cmd.exe",
            r"C:\WINDOWS\System64\cmd.exe"
        ));
        // variable in the middle
        assert!(template_matches(
            r"D:\Apps\%APPHOME%\bin\app.exe",
            r"D:\Apps\My App\bin\app.exe"
        ));
        assert!(!template_matches(
            r"D:\Apps\%APPHOME%\bin\app.exe",
            r"E:\Apps\My App\bin\app.exe"
        ));
        // variable at the end
        assert!(template_matches(
            r"%APPHOME%\LauncherCore.exe",
            r"D:\Tools\LauncherCore.exe"
        ));
        assert!(!template_matches(
            r"%APPHOME%\LauncherCore.exe",
            r"D:\Tools\Other.exe"
        ));
        // two variables
        assert!(template_matches(
            r"%SystemDrive%\%DIRNAME%\tool.exe",
            r"C:\SomeDir\tool.exe"
        ));
    }

    #[test]
    fn working_directory_uses_final_exe_unless_shortcut_overrides_it() {
        let mut spec = LaunchSpec {
            exe: r"D:\应用 目录\bin\工具.exe".into(),
            cmdline: vec![],
            workdir: None,
        };
        assert_eq!(spec.effective_workdir().unwrap(), r"D:\应用 目录\bin");
        assert!(spec.workdir.is_none()); // No override in the trigger payload.
        spec.workdir = Some(r"C:\指定目录".into());
        assert_eq!(spec.effective_workdir().unwrap(), r"C:\指定目录");
        spec.workdir = None;
        spec.exe = r"D:\工具.exe".into();
        assert_eq!(spec.effective_workdir().unwrap(), r"D:\");
        spec.exe = "tool.exe".into();
        assert!(spec.effective_workdir().is_err());
    }

    #[test]
    fn program_lock_denies_write_and_delete_until_dropped() {
        let p = std::env::temp_dir().join(format!("sesslaunch-lock-{}.tmp", std::process::id()));
        std::fs::write(&p, b"fixture").unwrap();
        let shown = display_path(&p);
        let w = to_wide(&shown);
        let locked = open_read_lock(&shown).unwrap();
        for access in [0x4000_0000u32 /* GENERIC_WRITE */, 0x0001_0000 /* DELETE */] {
            let h = unsafe {
                CreateFileW(
                    w.as_ptr(),
                    access,
                    FILE_SHARE_ALL,
                    std::ptr::null_mut(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            };
            assert!(
                h.is_null() || h == INVALID_HANDLE_VALUE,
                "access 0x{access:08X} must fail while locked"
            );
        }
        // The locked handle resolves to the same normalized path.
        let mut buf = vec![0u16; 1024];
        let len = unsafe {
            GetFinalPathNameByHandleW(locked.handle, buf.as_mut_ptr(), buf.len() as DWORD, 0)
        };
        assert!(len > 0 && len as usize <= buf.len());
        let final_path = display_path(Path::new(&from_wide_slice(&buf[..len as usize])));
        // TEMP may use an 8.3 alias while the handle resolves to the long path.
        assert_eq!(
            std::fs::canonicalize(final_path).unwrap(),
            std::fs::canonicalize(&p).unwrap()
        );
        drop(locked);
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                0x4000_0000,
                FILE_SHARE_ALL,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        assert!(!h.is_null() && h != INVALID_HANDLE_VALUE);
        unsafe { CloseHandle(h) };
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn locked_program_can_still_be_created() {
        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let src = Path::new(&sysroot).join("System32").join("where.exe");
        let p = std::env::temp_dir().join(format!("sesslaunch-start-{}.exe", std::process::id()));
        std::fs::copy(&src, &p).unwrap();
        let shown = display_path(&p);
        let locked = open_read_lock(&shown).unwrap();
        let app = to_wide(&shown);
        let mut cmd = join_args(&[shown.encode_utf16().collect(), vec![0]]);
        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            CreateProcessW(
                app.as_ptr(),
                cmd.as_mut_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
                CREATE_NO_WINDOW,
                std::ptr::null_mut(),
                std::ptr::null(),
                &si,
                &mut pi,
            )
        };
        assert!(ok != 0, "CreateProcess with locked exe failed: {}", last_error_string());
        unsafe {
            WaitForSingleObject(pi.hProcess, 10_000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        drop(locked);
        std::fs::remove_file(&p).unwrap();
    }
}

// ---------------------------------------------------------------------------
// Trusted-path verification (ACL based)
// ---------------------------------------------------------------------------
//
// Threat: record folder is admin-only, but a .lnk may point to a program living in a
// directory the standard user can write (e.g. D:/... inherits Authenticated Users:(M)).
// An attacker running as PR could replace that program and trigger an elevated launch.
// Rule: the program file AND its direct parent directory must be owned by
// SYSTEM / Administrators / TrustedInstaller and grant no write-like rights to anyone else.

const TRUSTED_SIDS: &[&str] = &[
    "S-1-5-18",                                                       // NT AUTHORITY\SYSTEM
    "S-1-5-32-544",                                                   // BUILTIN\Administrators
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", // TrustedInstaller
];

/// Write / delete / take-ownership / generic rights that allow replacing or hijacking an object.
const DANGEROUS_WRITE_MASK: u32 = 0x0000_0002   // FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x0000_0004                               // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x0000_0010                               // FILE_WRITE_EA
    | 0x0000_0040                               // FILE_DELETE_CHILD
    | 0x0000_0100                               // FILE_WRITE_ATTRIBUTES
    | 0x0001_0000                               // DELETE
    | 0x0004_0000                               // WRITE_DAC
    | 0x0008_0000                               // WRITE_OWNER
    | 0x0200_0000                               // MAXIMUM_ALLOWED
    | 0x1000_0000                               // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE

fn sid_trusted(sid: &str) -> bool {
    TRUSTED_SIDS.iter().any(|t| t.eq_ignore_ascii_case(sid))
}

fn sid_ptr_account_name(psid: PSID) -> String {
    unsafe {
        let mut cch_name = 0u32;
        let mut cch_domain = 0u32;
        let mut sid_type = 0u32;
        LookupAccountSidW(
            std::ptr::null(),
            psid,
            std::ptr::null_mut(),
            &mut cch_name,
            std::ptr::null_mut(),
            &mut cch_domain,
            &mut sid_type,
        );
        if cch_name == 0 {
            return String::new();
        }
        let mut name = vec![0u16; cch_name as usize];
        let mut domain = vec![0u16; cch_domain.max(1) as usize];
        if LookupAccountSidW(
            std::ptr::null(),
            psid,
            name.as_mut_ptr(),
            &mut cch_name,
            domain.as_mut_ptr(),
            &mut cch_domain,
            &mut sid_type,
        ) == 0
        {
            return String::new();
        }
        let n = String::from_utf16_lossy(&name[..cch_name as usize]);
        let d = String::from_utf16_lossy(&domain[..cch_domain as usize]);
        if d.is_empty() {
            n
        } else {
            format!("{}\\{}", d, n)
        }
    }
}

const DANGEROUS_READ_MASK: u32 = 0x0000_0001  // FILE_READ_DATA
    | 0x0000_0008                              // FILE_READ_EA
    | 0x1000_0000                              // GENERIC_ALL
    | 0x8000_0000; // GENERIC_READ

fn check_object_admin_only(path: &Path, what: &str) -> Result<(), String> {
    check_object_access(path, what, None)
}

fn check_object_access(
    path: &Path,
    what: &str,
    allowed_read_sids: Option<&[String]>,
) -> Result<(), String> {
    let shown = display_path(path);
    unsafe {
        let w = to_wide(&shown);
        let h = CreateFileW(
            w.as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_ALL,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        );
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Err(format!(
                "cannot open {} '{}' for security check: {}",
                what,
                shown,
                last_error_string()
            ));
        }
        let mut owner: PSID = std::ptr::null_mut();
        let mut dacl: PACL = std::ptr::null_mut();
        let mut psd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let rc = GetSecurityInfo(
            h,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut psd,
        );
        CloseHandle(h);
        if rc != 0 || psd.is_null() {
            return Err(format!(
                "GetSecurityInfo({} '{}') failed: {}",
                what,
                shown,
                win32_error_string(rc)
            ));
        }
        let result = (|| -> Result<(), String> {
            let owner_sid = sid_to_string(owner as *const c_void).unwrap_or_default();
            if !sid_trusted(&owner_sid) {
                return Err(format!(
                    "{} '{}' is owned by untrusted principal {} ({})",
                    what,
                    shown,
                    sid_ptr_account_name(owner),
                    owner_sid
                ));
            }
            if dacl.is_null() {
                return Err(format!(
                    "{} '{}' has a NULL DACL (everyone has full access)",
                    what, shown
                ));
            }
            let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
            if GetAclInformation(
                dacl,
                &mut info as *mut ACL_SIZE_INFORMATION as *mut c_void,
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                ACL_SIZE_INFORMATION_CLASS,
            ) == 0
            {
                return Err(format!(
                    "GetAclInformation({} '{}') failed: {}",
                    what,
                    shown,
                    last_error_string()
                ));
            }
            for i in 0..info.AceCount {
                let mut pace: *mut c_void = std::ptr::null_mut();
                if GetAce(dacl, i, &mut pace) == 0 || pace.is_null() {
                    continue;
                }
                let hdr = *(pace as *const ACE_HEADER);
                if hdr.AceFlags & INHERIT_ONLY_ACE != 0 {
                    continue; // does not apply to this object itself
                }
                if hdr.AceType != ACCESS_ALLOWED_ACE_TYPE
                    && hdr.AceType != ACCESS_ALLOWED_CALLBACK_ACE_TYPE
                {
                    continue;
                }
                // ACCESS_ALLOWED_ACE { ACE_HEADER(4) Mask(4) SidStart }
                let mask = *((pace as *const u8).add(4) as *const u32);
                let sid_ptr = (pace as *const u8).add(8) as PSID;
                let sid = sid_to_string(sid_ptr as *const c_void).unwrap_or_default();
                let trusted = sid_trusted(&sid);
                if mask & DANGEROUS_WRITE_MASK != 0 && !trusted {
                    return Err(format!(
                        "{} '{}' grants write-like rights (0x{:08X}) to untrusted principal {} ({})",
                        what,
                        shown,
                        mask,
                        sid_ptr_account_name(sid_ptr),
                        sid
                    ));
                }
                if let Some(allowed) = allowed_read_sids {
                    if mask & DANGEROUS_READ_MASK != 0
                        && !trusted
                        && !allowed.iter().any(|a| a.eq_ignore_ascii_case(&sid))
                    {
                        return Err(format!(
                            "{} '{}' grants read access (0x{:08X}) to untrusted principal {} ({})",
                            what,
                            shown,
                            mask,
                            sid_ptr_account_name(sid_ptr),
                            sid
                        ));
                    }
                }
            }
            Ok(())
        })();
        LocalFree(psd as *mut c_void);
        result
    }
}

/// `file` itself and its direct parent directory must be writable only by trusted principals.
pub fn verify_admin_only_file(file: &Path) -> Result<(), String> {
    let parent = file
        .parent()
        .ok_or_else(|| format!("'{}' has no parent directory", display_path(file)))?;
    check_object_admin_only(file, "file")?;
    check_object_admin_only(parent, "directory")?;
    Ok(())
}

/// `dir` must be writable only by trusted principals.
pub fn verify_admin_only_dir(dir: &Path) -> Result<(), String> {
    check_object_admin_only(dir, "directory")
}

/// `file` must be readable AND writable only by trusted principals (records.json with keys).
pub fn verify_private_file(file: &Path) -> Result<(), String> {
    let parent = file
        .parent()
        .ok_or_else(|| format!("'{}' has no parent directory", display_path(file)))?;
    check_object_access(file, "file", Some(&[]))?;
    check_object_admin_only(parent, "directory")?;
    Ok(())
}

/// A capability key file: admin-only writable; readable only by trusted principals plus
/// `allowed_sids` (the record's allowed users).
pub fn verify_key_file(file: &Path, allowed_sids: &[String]) -> Result<(), String> {
    let parent = file
        .parent()
        .ok_or_else(|| format!("'{}' has no parent directory", display_path(file)))?;
    check_object_access(file, "key file", Some(allowed_sids))?;
    check_object_admin_only(parent, "directory")?;
    Ok(())
}

/// Final check immediately before `CreateProcessAsUser`: the validated paths must still
/// resolve to themselves (no junction/rename swap of a writable ancestor directory) and still
/// be admin-only writable.
pub fn revalidate_spec(spec: &LaunchSpec) -> Result<(), String> {
    let ep = PathBuf::from(&spec.exe);
    let ec = std::fs::canonicalize(&ep)
        .map_err(|e| format!("program path '{}' inaccessible: {}", spec.exe, e))?;
    let ec_s = display_path(&ec);
    if !eq_path_str(&ec_s, &spec.exe) {
        return Err(format!(
            "program path '{}' now resolves to '{}' (path changed before launch)",
            spec.exe, ec_s
        ));
    }
    verify_admin_only_file(&ec).map_err(|e| format!("program no longer trusted: {}", e))?;
    if let Some(wd) = &spec.workdir {
        let wc = std::fs::canonicalize(PathBuf::from(wd))
            .map_err(|e| format!("working directory '{}' inaccessible: {}", wd, e))?;
        let wc_s = display_path(&wc);
        if !eq_path_str(&wc_s, wd) {
            return Err(format!(
                "working directory '{}' now resolves to '{}' (path changed before launch)",
                wd, wc_s
            ));
        }
        if !wc.is_dir() {
            return Err(format!("working directory '{}' is not a directory", wd));
        }
        verify_admin_only_dir(&wc)
            .map_err(|e| format!("working directory no longer trusted: {}", e))?;
    }
    Ok(())
}

/// Read-only handle opened on the validated program without `FILE_SHARE_WRITE` or
/// `FILE_SHARE_DELETE`, so the executable cannot be overwritten, replaced or renamed while
/// the handle is alive (the same pattern run-admin-gate uses for its exe hold). Kept open
/// across the final path/ACL re-check and `CreateProcess*`: once the process is created
/// Windows keeps its image section mapped, so the file stays protected while it runs.
pub struct LockedProgram {
    handle: HANDLE,
}
// A kernel file handle is valid across threads; the handle only needs to outlive the call.
unsafe impl Send for LockedProgram {}
impl Drop for LockedProgram {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

/// Open `path` read-only with share mode READ only (denies write/delete/rename).
fn open_read_lock(path: &str) -> Result<LockedProgram, String> {
    let w = to_wide(path);
    let handle = unsafe {
        CreateFileW(
            w.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(format!(
            "cannot open '{}': {}",
            path,
            last_error_string()
        ));
    }
    Ok(LockedProgram { handle })
}

/// Lock the program file and revalidate everything immediately before launch:
///   * open `spec.exe` read-only with share mode READ only (denies write/delete/rename);
///   * resolve the path FROM THE HANDLE and require it to equal `spec.exe`;
///   * re-check program file/parent ACL and working directory as before.
/// The returned guard must stay alive until `CreateProcess*` returns.
pub fn lock_validated_program(spec: &LaunchSpec) -> Result<LockedProgram, String> {
    let locked = open_read_lock(&spec.exe)
        .map_err(|e| format!("program path '{}' cannot be locked: {}", spec.exe, e))?;
    let mut buf = vec![0u16; 32768];
    let len = unsafe {
        GetFinalPathNameByHandleW(
            locked.handle,
            buf.as_mut_ptr(),
            buf.len() as DWORD,
            0,
        )
    };
    if len == 0 || len as usize >= buf.len() {
        return Err(format!(
            "cannot resolve locked program path '{}': {}",
            spec.exe,
            last_error_string()
        ));
    }
    let final_path = from_wide_slice(&buf[..len as usize]);
    let final_display = display_path(Path::new(&final_path));
    if !eq_path_str(&final_display, &spec.exe) {
        return Err(format!(
            "program path '{}' is now '{}' (path changed before launch)",
            spec.exe, final_display
        ));
    }
    // Handle holds the file against replacement; revalidate ACL and working directory.
    revalidate_spec(spec)?;
    Ok(locked)
}

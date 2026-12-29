//! Restrict existing write permissions and repair untrusted ownership for files inside
//! the guarded installation tree. Never follow shortcuts, grant access, or reset the
//! ACL of an installation directory.
use super::*;
use std::{
    fs::{self, File, OpenOptions},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    ptr::null_mut,
    sync::mpsc,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
// FILE_WRITE_DATA, APPEND, WRITE_EA, DELETE_CHILD, WRITE_ATTRIBUTES,
// DELETE, WRITE_DAC, WRITE_OWNER, MAXIMUM_ALLOWED, GENERIC_ALL and GENERIC_WRITE.
const WRITE_MASK: u32 = 0x520d_0156;

#[repr(C)]
#[derive(Default)]
struct FileInfo {
    attributes: u32,
    times_volume_size: [u32; 9],
    links: u32,
    index: [u32; 2],
}
#[link(name = "kernel32")]
extern "system" {
    fn GetFileInformationByHandle(h: win::HANDLE, info: *mut FileInfo) -> i32;
}

fn trusted(sid: &str) -> bool {
    matches!(
        sid,
        "S-1-5-18"
            | "S-1-5-32-544"
            | "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
    )
}

fn pin(path: &Path, dir: bool, edit: bool) -> Result<File, String> {
    let file = OpenOptions::new()
        .access_mode(
            win::READ_CONTROL
                | win::FILE_READ_ATTRIBUTES
                | if edit { WRITE_DAC | WRITE_OWNER } else { 0 },
        )
        .custom_flags(OPEN_REPARSE_POINT | win::FILE_FLAG_BACKUP_SEMANTICS)
        // Keep the path stable. Require all data writers to close before a change.
        .share_mode(if edit { 1 } else { 3 })
        .open(path)
        .map_err(|e| e.to_string())?;
    let mut info = FileInfo::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(util::last_error_string());
    }
    if info.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 || (info.attributes & 0x10 != 0) != dir {
        return Err("已跳过重解析点或类型发生变化的路径".into());
    }
    if !dir && info.links != 1 {
        return Err("文件有多个硬链接或链接数未知，已跳过".into());
    }
    Ok(file)
}

struct Descriptor(win::PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe {
            win::LocalFree(self.0);
        }
    }
}

// The descriptor returned by GetSecurityInfo owns its ACEs. Edit just the access
// mask of ordinary allow entries in that private buffer, leaving all denies intact.
fn restrict(file: &File) -> Result<(bool, bool), String> {
    let h = file.as_raw_handle();
    let (mut owner, mut acl, mut sd) = (null_mut(), null_mut(), null_mut());
    unsafe {
        let rc = win::GetSecurityInfo(
            h,
            win::SE_FILE_OBJECT,
            win::OWNER_SECURITY_INFORMATION | win::DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut sd,
        );
        if rc != 0 {
            return Err(util::win32_error_string(rc));
        }
        let _sd = Descriptor(sd);
        if owner.is_null() || acl.is_null() {
            return Err("所有者或访问控制列表缺失，无法安全修复".into());
        }
        let owner_text = util::sid_to_string(owner).ok_or("无法读取所有者")?;
        let known_owner = trusted(&owner_text);
        let mut info: win::ACL_SIZE_INFORMATION = std::mem::zeroed();
        if win::GetAclInformation(
            acl,
            (&mut info as *mut win::ACL_SIZE_INFORMATION).cast(),
            std::mem::size_of_val(&info) as u32,
            win::ACL_SIZE_INFORMATION_CLASS,
        ) == 0
        {
            return Err(util::last_error_string());
        }
        let mut changed = false;
        for i in 0..info.AceCount {
            let mut raw = null_mut();
            if win::GetAce(acl, i, &mut raw) == 0 || raw.is_null() {
                return Err("无法读取文件权限项".into());
            }
            let header = *raw.cast::<win::ACE_HEADER>();
            if header.AceFlags & win::INHERIT_ONLY_ACE != 0 {
                continue;
            }
            match header.AceType {
                win::ACCESS_ALLOWED_ACE_TYPE | win::ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {}
                1 | 6 | 10 | 12 => continue, // Deny entries
                _ => return Err("文件含特殊权限项，已保留原权限".into()),
            }
            if header.AceSize < 16 {
                return Err("权限项长度无效".into());
            }
            let mask = raw.cast::<u32>().add(1);
            if *mask & WRITE_MASK == 0 {
                continue;
            }
            // SID is 8 bytes plus four bytes for each sub-authority.
            let sid = raw.cast::<u8>().add(8);
            if 16 + 4 * (*sid.add(1) as usize) > header.AceSize as usize {
                return Err("权限项 SID 长度无效".into());
            }
            if !trusted(&util::sid_to_string(sid.cast()).ok_or("无法识别授权账户")?) {
                *mask &= !WRITE_MASK;
                changed = true;
            }
        }
        // Inside the guarded installation tree every ancestor directory was verified
        // admin-only before scanning its children, so a file owned by a personal account
        // came from a copy/move and is safe to re-own for Administrators (never trust it
        // as-is). Files outside the tree are never touched here.
        let owner_fixed = !known_owner;
        if changed || owner_fixed {
            let mut admin_sid = if owner_fixed {
                Some(administrator_sid()?)
            } else {
                None
            };
            let flags = (if changed {
                win::DACL_SECURITY_INFORMATION
            } else {
                0
            }) | (if owner_fixed {
                win::OWNER_SECURITY_INFORMATION
            } else {
                0
            });
            let owner_ptr = admin_sid
                .as_mut()
                .map_or(null_mut(), |v| v.as_mut_ptr() as win::PSID);
            let dacl_ptr = if changed { acl } else { null_mut() };
            let rc = win::SetSecurityInfo(
                h,
                win::SE_FILE_OBJECT,
                flags,
                owner_ptr,
                null_mut(),
                dacl_ptr,
                null_mut(),
            );
            if rc != 0 {
                return Err(format!(
                    "无法修复文件所有者或权限（{owner_text}）：{}",
                    util::win32_error_string(rc)
                ));
            }
        }
        Ok((changed || owner_fixed, true))
    }
}

fn administrator_sid() -> Result<Vec<u32>, String> {
    let bytes = crate::ffi::string_to_sid_bytes("S-1-5-32-544")?;
    let mut words = vec![0u32; bytes.len().div_ceil(4)];
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), words.as_mut_ptr() as *mut u8, bytes.len());
    }
    Ok(words)
}

fn enable_privilege(name: &str) -> Result<(), String> {
    let wname = util::to_wide(name);
    unsafe {
        let mut token: win::HANDLE = null_mut();
        if win::OpenProcessToken(
            win::GetCurrentProcess(),
            win::TOKEN_ADJUST_PRIVILEGES | win::TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return Err(util::last_error_string());
        }
        let mut luid: win::LUID = std::mem::zeroed();
        if win::LookupPrivilegeValueW(std::ptr::null(), wname.as_ptr(), &mut luid) == 0 {
            let e = util::last_error_string();
            win::CloseHandle(token);
            return Err(e);
        }
        let tp = win::TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [win::LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: win::SE_PRIVILEGE_ENABLED,
            }],
        };
        let ok = win::AdjustTokenPrivileges(token, 0, &tp, 0, null_mut(), null_mut());
        let err = if ok == 0 {
            Some(util::last_error_string())
        } else if win::GetLastError() == win::ERROR_NOT_ALL_ASSIGNED {
            Some("当前令牌没有该特权".to_string())
        } else {
            None
        };
        win::CloseHandle(token);
        match err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

#[derive(Default)]
pub struct Report {
    pub changed: usize,
    pub issues_changed: bool,
    pub issues: Vec<String>,
}
fn check_file(p: &Path, report: &mut Report) -> Result<(), String> {
    let _pinned = pin(p, false, false)?;
    if util::verify_admin_only_file(p).is_ok() {
        return Ok(());
    }
    let file = pin(p, false, true)?;
    let (changed, _) = restrict(&file)?;
    report.changed += usize::from(changed);
    util::verify_admin_only_file(p)
}
fn visit(dir: &Path, report: &mut Report, stop: &AtomicBool, depth: u32) -> Result<(), String> {
    if depth > 96 {
        return Err("目录层级过深，已停止检查该分支".into());
    }
    let mut pinned = Some(pin(dir, true, false)?);
    if util::verify_admin_only_dir(dir).is_err() {
        if depth == 0 {
            // The installation root itself is never re-owned or re-ACL'd by the watcher.
            util::verify_admin_only_dir(dir)?;
        }
        drop(pinned.take());
        let edit = pin(dir, true, true)?;
        let (changed, _) = restrict(&edit)?;
        drop(edit);
        if changed {
            report.changed += 1;
        }
        pinned = Some(pin(dir, true, false)?);
        util::verify_admin_only_dir(dir)?;
    }
    let _pinned = pinned;
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let e = match entry {
            Ok(e) => e,
            Err(e) => {
                report.issues.push(format!("{} · {e}", dir.display()));
                continue;
            }
        };
        let path = e.path();
        if depth == 0 && e.file_name().eq_ignore_ascii_case("records.lock") {
            continue;
        }
        let result = match e.file_type() {
            Ok(t) if t.is_dir() => visit(&path, report, stop, depth + 1),
            Ok(t) if t.is_file() => check_file(&path, report),
            Ok(_) => Err("已跳过链接或特殊文件".into()),
            Err(e) => Err(e.to_string()),
        };
        if let Err(e) = result {
            if fs::symlink_metadata(&path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                continue;
            }
            report.issues.push(format!("{} · {e}", path.display()));
        }
    }
    Ok(())
}

pub(crate) fn dedicated(root: &Path) -> bool {
    let s = util::display_path(root).to_lowercase();
    if !s.as_bytes().get(1..3).is_some_and(|b| b == b":\\") || root.parent().is_none() {
        return false;
    }
    for key in [
        "SystemRoot",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "PUBLIC",
        "USERPROFILE",
    ] {
        if let Ok(value) = std::env::var(key) {
            let base = value.trim_end_matches('\\').to_lowercase();
            if s == base || (key == "SystemRoot" && s.starts_with(&(base + "\\"))) {
                return false;
            }
        }
    }
    !matches!(
        s.get(3..),
        Some("users" | "windows" | "program files" | "program files (x86)" | "programdata")
    )
}
use crate::{changes::Changes, desktop::Wake};
use std::collections::BTreeSet;

// Only enter a changed subtree after pinning the complete chain from the
// installation root. Fall back to a guarded tree walk on an uncertain parent.
fn targeted(
    root: &Path,
    relative: &Path,
    report: &mut Report,
    stop: &AtomicBool,
) -> Result<(), String> {
    use std::path::Component;
    if relative.as_os_str().eq_ignore_ascii_case("records.lock") {
        return Ok(());
    }
    let mut path = root.to_owned();
    let mut chain = Vec::new();
    for part in relative.components() {
        let Component::Normal(part) = part else {
            return Err("无效的变更路径".into());
        };
        if chain.len() >= 96 {
            return Err("目录层级过深".into());
        }
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
        chain.push(pin(&path, true, false)?);
        util::verify_admin_only_dir(&path)?;
        path.push(part);
    }
    if chain.is_empty() {
        return Err("缺少变更路径".into());
    }
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
        Ok(m) if m.is_dir() => visit(&path, report, stop, chain.len() as u32),
        Ok(_) => check_file(&path, report),
    }
}

fn scan(root: &Path, paths: BTreeSet<PathBuf>, stop: &AtomicBool) -> (bool, Report) {
    let mut report = Report::default();
    let _ = enable_privilege("SeRestorePrivilege");
    let _ = enable_privilege("SeTakeOwnershipPrivilege");
    if !dedicated(root) {
        report
            .issues
            .push("请在独立的本地应用目录运行管理端。系统目录和共享根目录不自动调整权限。".into());
    } else {
        if !paths.is_empty()
            && paths
                .iter()
                .all(|p| targeted(root, p, &mut report, stop).is_ok())
            && report.issues.is_empty()
        {
            return (false, report);
        }
        report.issues.clear();
        if let Err(e) = visit(root, &mut report, stop, 0) {
            report.issues.push(format!("{} · {e}", root.display()));
        }
    }
    report.issues.sort();
    (true, report)
}

struct Scan {
    stop: Arc<AtomicBool>,
    result: mpsc::Receiver<(bool, Report)>,
    worker: JoinHandle<()>,
}
#[derive(Default)]
pub struct Watch {
    job: Option<Scan>,
    pending: Changes,
    previous: Vec<String>,
    last: Option<Instant>,
}
impl Drop for Watch {
    fn drop(&mut self) {
        if let Some(worker) = self.pause() {
            let _ = worker.join();
        }
    }
}
impl Watch {
    // Transfer the wait to the write worker. It must observe all directory
    // handles released before modifying the installation.
    pub fn pause(&mut self) -> Option<JoinHandle<()>> {
        let job = self.job.take()?;
        job.stop.store(true, Ordering::Release);
        self.pending.all();
        Some(job.worker)
    }
    pub fn queue(&mut self, change: &Changes) {
        if change.full {
            self.pending.all()
        } else if !change.paths.is_empty() {
            self.pending.merge(Changes {
                paths: change.paths.clone(),
                ..Default::default()
            });
        }
    }
    pub fn due(&self) -> Option<Instant> {
        (self.job.is_none() && !self.pending.empty()).then(|| {
            self.last
                .map_or_else(Instant::now, |t| t + Duration::from_millis(45))
        })
    }
    pub fn poll(&mut self, wake: &Wake) -> Option<Report> {
        let mut finished = None;
        if let Some(job) = &self.job {
            let (full, mut report) = match job.result.try_recv() {
                Ok(v) => v,
                Err(mpsc::TryRecvError::Empty) => return None,
                Err(_) => (
                    true,
                    Report {
                        changed: 0,
                        issues_changed: true,
                        issues: vec!["权限检查中断，将自动重试。".into()],
                    },
                ),
            };
            self.job = None;
            if full {
                if report.issues != self.previous {
                    report.issues_changed = true;
                    self.previous = report.issues.clone()
                } else {
                    report.issues.clear()
                }
            } else if !self.previous.is_empty() {
                self.pending.all();
            }
            if report.changed != 0 || report.issues_changed {
                finished = Some(report)
            }
        }
        if self.due().is_some_and(|t| Instant::now() >= t) {
            let changes = std::mem::take(&mut self.pending);
            let root = store::root();
            let stop = Arc::<AtomicBool>::default();
            let cancelled = stop.clone();
            let wake = wake.clone();
            let (tx, result) = mpsc::channel();
            let worker = std::thread::spawn(move || {
                let report = scan(&root, changes.paths, &cancelled);
                let _ = tx.send(report);
                wake.send();
            });
            self.last = Some(Instant::now());
            self.job = Some(Scan {
                stop,
                result,
                worker,
            });
        }
        finished
    }
}

#[test]
fn skip_shared_locations() {
    for path in [
        r"C:\",
        r"C:\Windows",
        r"C:\Program Files",
        r"\\server\shared\test",
    ] {
        assert!(!dedicated(Path::new(path)));
    }
    assert!(dedicated(Path::new(r"C:\Program Files\SandboxQa")));
}

#[test]
#[ignore = "requires inert file fixtures inside Windows Sandbox"]
fn sandbox_file_permissions() {
    assert_eq!(std::env::var("USERNAME").unwrap(), "WDAGUtilityAccount");
    let root = store::root();
    assert_eq!(root, Path::new(r"C:\Program Files\PermissionFixture"));
    let path = root.join("loose.cfg");
    assert!(dedicated(&root));
    let _parent = pin(&root, true, false).unwrap();
    util::verify_admin_only_dir(&root).unwrap();
    let _file = pin(&path, false, false).unwrap();
    assert!(util::verify_admin_only_file(&path).is_err());
    let guard = pin(&path, false, true).unwrap();
    let (changed, owner) = restrict(&guard).unwrap();
    assert!(owner);
    assert!(changed);
    util::verify_admin_only_file(&path).unwrap();
    let report = scan(&root, BTreeSet::new(), &AtomicBool::new(false)).1;
    assert_eq!(report.changed, 3, "{:?}", report.issues);
    let second = scan(&root, BTreeSet::new(), &AtomicBool::new(false)).1;
    assert_eq!(second.changed, 0);
    assert_eq!(second.issues.len(), 2, "{:?}", second.issues);
    assert!(second.issues.iter().any(|s| s.contains("same.dll")));
    assert!(second.issues.iter().any(|s| s.contains("outside-junction")));
    let rec = store::test_record("r01", "目录测试", "Fixture");
    let issue = verify_target(&rec, "external.lnk").unwrap_err();
    assert!(
        issue.contains("target rejected") && issue.contains("outside.exe"),
        "{issue}"
    );
}

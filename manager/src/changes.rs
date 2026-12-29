//! Windows sends invalidations, never trusted paths or authorization decisions.
use crate::{desktop::Wake, ffi::wide};
use std::{
    collections::BTreeSet,
    fs::OpenOptions,
    os::windows::{ffi::OsStringExt, fs::OpenOptionsExt, io::AsRawHandle},
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
    thread::JoinHandle,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE},
    Storage::FileSystem::{
        ReadDirectoryChangesW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY,
    },
    System::{
        EventLog::*,
        Registry::*,
        Threading::*,
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
    },
};

#[derive(Default, Debug)]
pub struct Changes {
    pub full: bool,
    pub paths: BTreeSet<PathBuf>,
    pub appearance: bool,
    pub accounts: bool,
    pub tasks: bool,
    pub disconnected: bool,
}
impl Changes {
    pub fn empty(&self) -> bool {
        !self.full
            && self.paths.is_empty()
            && !self.appearance
            && !self.accounts
            && !self.tasks
            && !self.disconnected
    }
    pub fn all(&mut self) {
        self.full = true;
        self.paths.clear();
    }
    pub fn merge(&mut self, other: Self) {
        self.appearance |= other.appearance;
        self.accounts |= other.accounts;
        self.tasks |= other.tasks;
        self.disconnected |= other.disconnected;
        if self.full || other.full || self.paths.len() + other.paths.len() > 256 {
            self.all()
        } else {
            self.paths.extend(other.paths);
        }
    }
    pub fn manifest(&self) -> bool {
        self.full
            || self.paths.iter().any(|p| {
                ["records.json", "records", "runtime", r"runtime\keys"]
                    .iter()
                    .any(|n| p.as_os_str().eq_ignore_ascii_case(n))
            })
    }
    pub fn health(&self) -> bool {
        self.full
            || self.accounts
            || self.tasks
            || self.manifest()
            || self.paths.iter().any(|p| {
                let mut it = p.iter();
                it.next().is_some_and(|s| s.eq_ignore_ascii_case("runtime"))
                    && it.next().is_some_and(|s| {
                        s.eq_ignore_ascii_case("keys")
                            || Path::new(s)
                                .extension()
                                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
                    })
            })
    }
    // Pass only relative, ordinary components to the ACL worker. It pins every
    // ancestor and opens the leaf without following reparse points.
    fn decode(&mut self, mut data: &[u8]) {
        while !self.full {
            let Some(header) = data.get(..12) else {
                return self.all();
            };
            let offset = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
            let len = u32::from_le_bytes(header[8..12].try_into().unwrap()) as usize;
            if len == 0 || len % 2 != 0 || len > data.len() - 12 {
                return self.all();
            }
            let utf16 = data[12..12 + len]
                .chunks_exact(2)
                .map(|p| u16::from_le_bytes([p[0], p[1]]))
                .collect::<Vec<_>>();
            let path = PathBuf::from(std::ffi::OsString::from_wide(&utf16));
            if utf16.contains(&0)
                || utf16.contains(&(b':' as u16))
                || !path.components().all(|c| matches!(c, Component::Normal(_)))
            {
                return self.all();
            }
            self.paths.insert(path);
            if self.paths.len() > 256 {
                return self.all();
            }
            if offset == 0 {
                break;
            }
            if offset < 12 + len || offset >= data.len() {
                return self.all();
            }
            data = &data[offset..];
        }
    }
}

struct Event(HANDLE);
impl Event {
    fn new(manual: bool) -> Option<Self> {
        let h = unsafe { CreateEventW(std::ptr::null(), manual.into(), 0, std::ptr::null()) };
        (h != 0).then(|| Self(h))
    }
}
impl Drop for Event {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

type Inbox = Arc<Mutex<Changes>>;
fn publish(inbox: &Inbox, wake: &Wake, change: Changes) {
    let mut guard = inbox.lock().unwrap();
    let notify = guard.empty();
    guard.merge(change);
    drop(guard);
    if notify {
        wake.send()
    }
}
pub struct Listener {
    stop: Event,
    thread: Option<JoinHandle<()>>,
    inbox: Inbox,
}
impl Listener {
    pub fn take(&self) -> Changes {
        std::mem::take(&mut *self.inbox.lock().unwrap())
    }
    pub fn start(root: Option<&Path>, wake: Wake) -> Option<Self> {
        let stop = Event::new(true)?;
        let handle = stop.0;
        let inbox = Inbox::default();
        let out = inbox.clone();
        let root = root.map(Path::to_owned);
        let thread = std::thread::Builder::new()
            .name("windows-changes".into())
            .spawn(move || {
                if let Some(dir) = root {
                    directory(&dir, handle, &out, &wake);
                } else {
                    settings(handle, &out, &wake);
                }
                publish(
                    &out,
                    &wake,
                    Changes {
                        disconnected: true,
                        ..Default::default()
                    },
                );
            })
            .ok()?;
        Some(Self {
            stop,
            inbox,
            thread: Some(thread),
        })
    }
}
impl Drop for Listener {
    fn drop(&mut self) {
        unsafe {
            SetEvent(self.stop.0);
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn directory(root: &Path, stop: HANDLE, out: &Inbox, wake: &Wake) {
    let Ok(dir) = OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY)
        .share_mode(7)
        .custom_flags(
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OVERLAPPED,
        )
        .open(root)
    else {
        return;
    };
    let Some(done) = Event::new(true) else { return };
    let file = dir.as_raw_handle() as HANDLE;
    let handles = [stop, done.0];
    let mut buf = vec![0u32; 16384];
    let mut first = true;
    loop {
        // SAFETY: buffer, completion event and OVERLAPPED remain live and
        // unmoved until completion, including when stopping with I/O pending.
        unsafe {
            let mut io = OVERLAPPED {
                hEvent: done.0,
                ..std::mem::zeroed()
            };
            if ReadDirectoryChangesW(
                file,
                buf.as_mut_ptr().cast(),
                (buf.len() * 4) as u32,
                1,
                0x11f,
                std::ptr::null_mut(),
                &mut io,
                None,
            ) == 0
            {
                return;
            }
            // Reconcile changes during startup or a reconnect, after arming.
            if first {
                first = false;
                publish(
                    out,
                    wake,
                    Changes {
                        full: true,
                        ..Default::default()
                    },
                )
            }
            let mut bytes = 0;
            if WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) != 1 {
                CancelIoEx(file, &io);
                GetOverlappedResult(file, &io, &mut bytes, 1);
                return;
            }
            if GetOverlappedResult(file, &io, &mut bytes, 1) == 0 {
                return;
            }
            let mut changes = Changes::default();
            changes.decode(std::slice::from_raw_parts(
                buf.as_ptr().cast(),
                bytes as usize,
            ));
            publish(out, wake, changes);
        }
    }
}

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}
struct Subscription(EVT_HANDLE);
impl Drop for Subscription {
    fn drop(&mut self) {
        unsafe {
            EvtClose(self.0);
        }
    }
}
enum Source {
    Registry(Key, bool),
    Audit(Subscription, bool),
}
impl Source {
    fn registry(root: HKEY, path: &str, appearance: bool, event: HANDLE) -> Option<Self> {
        let mut key = 0;
        if unsafe { RegOpenKeyExW(root, wide(path).as_ptr(), 0, KEY_NOTIFY, &mut key) } != 0 {
            return None;
        }
        let src = Self::Registry(Key(key), appearance);
        src.arm(event).then_some(src)
    }
    fn arm(&self, event: HANDLE) -> bool {
        match self {
            Self::Registry(key, _) => unsafe {
                RegNotifyChangeKeyValue(
                    key.0,
                    1,
                    REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                    event,
                    1,
                ) == 0
            },
            _ => true,
        }
    }
    fn audit(tasks: bool, event: HANDLE) -> Option<Self> {
        // Existing audit records are optional. Never enable logging or change policy.
        let filter = if tasks {
            "*[System[(EventID>=4698 and EventID<=4702)]]"
        } else {
            "*[System[(EventID=4720 or EventID=4722 or EventID=4725 or EventID=4726 or EventID=4732 or EventID=4733 or EventID=4738 or EventID=4781 or EventID=4704 or EventID=4705)]]"
        };
        let h = unsafe {
            EvtSubscribe(
                0,
                event,
                wide("Security").as_ptr(),
                wide(filter).as_ptr(),
                0,
                std::ptr::null(),
                None,
                EvtSubscribeToFutureEvents,
            )
        };
        (h != 0).then(|| Self::Audit(Subscription(h), tasks))
    }
    fn update(&self, change: &mut Changes, event: HANDLE) -> bool {
        match self {
            Self::Registry(_, theme) => {
                if *theme {
                    change.appearance = true
                } else {
                    change.accounts = true
                }
                self.arm(event)
            }
            Self::Audit(sub, tasks) => {
                let mut events = [0isize; 32];
                loop {
                    let mut count = 0;
                    if unsafe {
                        EvtNext(
                            sub.0,
                            events.len() as u32,
                            events.as_mut_ptr(),
                            0,
                            0,
                            &mut count,
                        )
                    } == 0
                    {
                        return matches!(
                            std::io::Error::last_os_error().raw_os_error(),
                            Some(259 | 1460)
                        );
                    }
                    if count == 0 {
                        return true;
                    }
                    for &h in &events[..count as usize] {
                        unsafe {
                            EvtClose(h);
                        }
                    }
                    if *tasks {
                        change.tasks = true
                    } else {
                        change.accounts = true
                    }
                }
            }
        }
    }
}
fn settings(stop: HANDLE, out: &Inbox, wake: &Wake) {
    let mut sources = Vec::new();
    for n in 0..4 {
        let Some(event) = Event::new(false) else {
            continue;
        };
        let src = match n {
            0 => Source::registry(
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Themes",
                true,
                event.0,
            ),
            1 => Source::registry(
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                false,
                event.0,
            ),
            _ => Source::audit(n == 3, event.0),
        };
        if let Some(src) = src {
            sources.push((src, event))
        }
    }
    while !sources.is_empty() {
        let handles = std::iter::once(stop)
            .chain(sources.iter().map(|(_, e)| e.0))
            .collect::<Vec<_>>();
        let idx =
            unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, INFINITE) }
                as usize;
        if idx == 0 || idx > sources.len() {
            return;
        }
        let mut change = Changes::default();
        let (source, event) = &sources[idx - 1];
        if !source.update(&mut change, event.0) {
            sources.swap_remove(idx - 1);
        }
        if !change.empty() {
            publish(out, wake, change)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        sync::mpsc,
        time::{Duration, Instant},
    };

    fn packet(path: &str) -> Vec<u8> {
        let mut data = vec![0u8; 8];
        let units = path.encode_utf16().collect::<Vec<_>>();
        data.extend_from_slice(&((units.len() * 2) as u32).to_le_bytes());
        data.extend(units.into_iter().flat_map(u16::to_le_bytes));
        data
    }
    #[test]
    fn unknown_or_out_of_bounds_notifications_force_guarded_rescan() {
        for bytes in [
            vec![],
            vec![1; 6],
            packet(r"..\file"),
            packet(r"C:\file"),
            packet("x:y"),
            packet("a\0b"),
        ] {
            let mut change = Changes::default();
            change.decode(&bytes);
            assert!(change.full && change.paths.is_empty());
        }
        let mut change = Changes::default();
        for i in 0..257 {
            change.decode(&packet(&format!("test{i}.exe")))
        }
        assert!(change.full && change.paths.is_empty());
    }
    #[test]
    fn log_changes_only_queue_file_permissions() {
        let mut log = Changes::default();
        log.decode(&packet(r"runtime\session-launcher.log"));
        assert!(!log.manifest() && !log.health() && !log.paths.is_empty());
        log.decode(&packet(r"runtime\keys\文件.key"));
        assert!(!log.manifest() && log.health());
        log.decode(&packet("RECORDS.JSON"));
        assert!(log.manifest());
    }
    #[test]
    fn recursive_events_arrive_before_fallback() {
        let root = std::env::temp_dir().join(format!("uacalm-listen-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let parent = root.join("层");
        fs::create_dir(&parent).unwrap();
        let relative = Path::new(r"层\test.exe");
        let p = root.join(relative);
        let outside = root.with_extension("source");
        fs::write(&outside, b"before").unwrap();
        let (tx, rx) = mpsc::channel();
        let watch = Listener::start(
            Some(&root),
            Wake::new(move || {
                let _ = tx.send(());
            }),
        )
        .unwrap();
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(watch.take().full);
        let wait = || {
            let start = Instant::now();
            loop {
                rx.recv_timeout(Duration::from_secs(2).saturating_sub(start.elapsed()))
                    .unwrap();
                let changes = watch.take();
                assert!(!changes.full && !changes.disconnected);
                if changes.paths.contains(relative) {
                    break;
                }
            }
            println!("notification_us={}", start.elapsed().as_micros());
        };
        fs::rename(&outside, &p).unwrap();
        wait();
        fs::write(&p, b"more content").unwrap();
        wait();
        fs::rename(&p, &outside).unwrap();
        wait();
        drop(watch);
        fs::remove_file(&outside).unwrap();
        fs::remove_dir(&parent).unwrap();
        fs::remove_dir(&root).unwrap();
    }
    #[test]
    fn notifications_coalesce_until_consumed() {
        let (tx, rx) = mpsc::channel();
        let wake = Wake::new(move || tx.send(()).unwrap());
        let inbox = Inbox::default();
        for i in 0..50 {
            let mut change = Changes::default();
            change.decode(&packet(&format!("目录{i}")));
            publish(&inbox, &wake, change);
        }
        assert_eq!(rx.try_iter().count(), 1);
        assert_eq!(inbox.lock().unwrap().paths.len(), 50);
    }
}

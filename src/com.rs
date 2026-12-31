//! Minimal COM helper: activate the Task Scheduler service and call its dual-interface
//! methods by name through IDispatch::Invoke (no external crates, no type library).
#![allow(non_snake_case)]

use std::ffi::c_void;

pub type HRESULT = i32;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GUID {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

pub const IID_NULL: GUID = GUID {
    data1: 0,
    data2: 0,
    data3: 0,
    data4: [0; 8],
};
pub const IID_IDISPATCH: GUID = GUID {
    data1: 0x0002_0400,
    data2: 0,
    data3: 0,
    data4: [0xC0, 0, 0, 0, 0, 0, 0, 0x46],
};
/// CLSID_TaskScheduler {0F87369F-A4E5-4CFC-BD3E-73E6154572DD}
pub const CLSID_TASKSCHEDULER: GUID = GUID {
    data1: 0x0F87_369F,
    data2: 0xA4E5,
    data3: 0x4CFC,
    data4: [0xBD, 0x3E, 0x73, 0xE6, 0x15, 0x45, 0x72, 0xDD],
};

const COINIT_MULTITHREADED: u32 = 0x0;
const CLSCTX_INPROC_SERVER: u32 = 0x1;
const CLSCTX_LOCAL_SERVER: u32 = 0x4;
const RPC_E_CHANGED_MODE: HRESULT = 0x8001_0106u32 as i32;
const VT_BSTR: u16 = 8;
const VT_DISPATCH: u16 = 9;
const VT_UNKNOWN: u16 = 13;
const DISPATCH_METHOD: u16 = 1;
const DISPATCH_PROPERTYGET: u16 = 2;
const LOCALE_USER_DEFAULT: u32 = 0x0400;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Variant {
    vt: u16,
    r1: u16,
    r2: u16,
    r3: u16,
    data: [u64; 2],
}

impl Variant {
    fn empty() -> Variant {
        Variant {
            vt: 0,
            r1: 0,
            r2: 0,
            r3: 0,
            data: [0, 0],
        }
    }
    fn bstr(b: *mut u16) -> Variant {
        Variant {
            vt: VT_BSTR,
            r1: 0,
            r2: 0,
            r3: 0,
            data: [b as u64, 0],
        }
    }
    fn as_dispatch(&self) -> Option<*mut IDispatch> {
        if self.vt == VT_DISPATCH || self.vt == VT_UNKNOWN {
            let p = self.data[0] as *mut IDispatch;
            if !p.is_null() {
                return Some(p);
            }
        }
        None
    }
}

#[repr(C)]
pub struct DispParams {
    rgvarg: *const Variant,
    rgdispidNamedArgs: *const i32,
    cArgs: u32,
    cNamedArgs: u32,
}

#[repr(C)]
pub struct ExcepInfo {
    wCode: u16,
    wReserved: u16,
    bstrSource: *mut u16,
    bstrDescription: *mut u16,
    bstrHelpFile: *mut u16,
    dwHelpContext: u32,
    pvReserved: *mut c_void,
    pfnDeferredFillIn: *mut c_void,
    scode: i32,
}

#[repr(C)]
pub struct IDispatchVtbl {
    pub QueryInterface:
        unsafe extern "system" fn(*mut IDispatch, *const GUID, *mut *mut c_void) -> HRESULT,
    pub AddRef: unsafe extern "system" fn(*mut IDispatch) -> u32,
    pub Release: unsafe extern "system" fn(*mut IDispatch) -> u32,
    pub GetTypeInfoCount: unsafe extern "system" fn(*mut IDispatch, *mut u32) -> HRESULT,
    pub GetTypeInfo:
        unsafe extern "system" fn(*mut IDispatch, u32, u32, *mut *mut c_void) -> HRESULT,
    pub GetIDsOfNames: unsafe extern "system" fn(
        *mut IDispatch,
        *const GUID,
        *const *const u16,
        u32,
        u32,
        *mut i32,
    ) -> HRESULT,
    pub Invoke: unsafe extern "system" fn(
        *mut IDispatch,
        i32,
        *const GUID,
        u32,
        u16,
        *mut DispParams,
        *mut Variant,
        *mut ExcepInfo,
        *mut u32,
    ) -> HRESULT,
}

#[repr(C)]
pub struct IDispatch {
    pub vtbl: *const IDispatchVtbl,
}

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(pvReserved: *mut c_void, dwCoInit: u32) -> HRESULT;
    fn CoCreateInstance(
        rclsid: *const GUID,
        pUnkOuter: *mut c_void,
        dwClsContext: u32,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT;
}

#[link(name = "oleaut32")]
extern "system" {
    fn SysAllocStringLen(psz: *const u16, len: u32) -> *mut u16;
    fn SysFreeString(bstr: *mut u16);
}

fn hr_hex(hr: HRESULT) -> String {
    format!("HRESULT 0x{:08X}", hr as u32)
}

struct Bstr(*mut u16);
impl Bstr {
    fn from_str(s: &str) -> Bstr {
        let w: Vec<u16> = s.encode_utf16().collect();
        let b = unsafe { SysAllocStringLen(w.as_ptr(), w.len() as u32) };
        Bstr(b)
    }
}
impl Drop for Bstr {
    fn drop(&mut self) {
        unsafe {
            if !self.0.is_null() {
                SysFreeString(self.0);
            }
        }
    }
}

/// Owned IDispatch pointer, released on drop.
pub struct Dispatch(*mut IDispatch);
impl Dispatch {
    pub fn as_ptr(&self) -> *mut IDispatch {
        self.0
    }
}
impl Drop for Dispatch {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let vtbl = &*(*self.0).vtbl;
                (vtbl.Release)(self.0);
            }
        }
    }
}

thread_local! {
    static COM_INITIALIZED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Keeps COM initialized for the calling thread. COM is initialized once per thread and
/// deliberately never uninitialized: a per-call `CoUninitialize` guard can run before
/// temporaries in a caller's tail expression are dropped (e.g. a Task Scheduler object
/// returned from a `match` IIFE), releasing a COM object after its apartment is gone and
/// crashing the process. Leaving the thread's apartment initialized until process exit is
/// the standard safe lifetime for a GUI/short-lived tool.
pub struct ComGuard;
impl Drop for ComGuard {
    fn drop(&mut self) {}
}

pub fn init() -> Result<ComGuard, String> {
    let already = COM_INITIALIZED.with(|done| done.get());
    if already {
        return Ok(ComGuard);
    }
    let hr = unsafe { CoInitializeEx(std::ptr::null_mut(), COINIT_MULTITHREADED) };
    if hr >= 0 || hr == RPC_E_CHANGED_MODE {
        COM_INITIALIZED.with(|done| done.set(true));
        Ok(ComGuard)
    } else {
        Err(format!("CoInitializeEx failed: {}", hr_hex(hr)))
    }
}

/// Activate the Task Scheduler service object (CLSID_TaskScheduler) as IDispatch.
pub fn create_task_service() -> Result<Dispatch, String> {
    let mut p: *mut c_void = std::ptr::null_mut();
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_TASKSCHEDULER,
            std::ptr::null_mut(),
            CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER,
            &IID_IDISPATCH,
            &mut p,
        )
    };
    if hr < 0 || p.is_null() {
        return Err(format!(
            "CoCreateInstance(TaskScheduler) failed: {}",
            hr_hex(hr)
        ));
    }
    Ok(Dispatch(p as *mut IDispatch))
}

unsafe fn get_dispid(obj: *mut IDispatch, name: &str) -> Result<i32, String> {
    let vtbl = &*(*obj).vtbl;
    let name_w = crate::util::to_wide(name);
    let names: [*const u16; 1] = [name_w.as_ptr()];
    let mut dispid: i32 = -1;
    // LOCALE_USER_DEFAULT first, neutral fallback.
    let mut hr = (vtbl.GetIDsOfNames)(
        obj,
        &IID_NULL,
        names.as_ptr(),
        1,
        LOCALE_USER_DEFAULT,
        &mut dispid,
    );
    if hr < 0 {
        hr = (vtbl.GetIDsOfNames)(obj, &IID_NULL, names.as_ptr(), 1, 0, &mut dispid);
    }
    if hr < 0 || dispid < 0 {
        return Err(format!("GetIDsOfNames('{}') failed: {}", name, hr_hex(hr)));
    }
    Ok(dispid)
}

/// Core invoke: `natural_args` are in declaration order (we reverse them for DISPPARAMS).
unsafe fn invoke_variants(
    obj: *mut IDispatch,
    name: &str,
    natural_args: &[Variant],
) -> Result<Variant, String> {
    let vtbl = &*(*obj).vtbl;
    let dispid = get_dispid(obj, name)?;

    let mut reversed: Vec<Variant> = natural_args.iter().rev().cloned().collect();
    let mut dp = DispParams {
        rgvarg: if reversed.is_empty() {
            std::ptr::null()
        } else {
            reversed.as_mut_ptr()
        },
        rgdispidNamedArgs: std::ptr::null(),
        cArgs: reversed.len() as u32,
        cNamedArgs: 0,
    };
    let mut result = Variant::empty();
    let mut ei: ExcepInfo = std::mem::zeroed();
    let mut arg_err: u32 = 0;
    let hr = (vtbl.Invoke)(
        obj,
        dispid,
        &IID_NULL,
        LOCALE_USER_DEFAULT,
        DISPATCH_METHOD | DISPATCH_PROPERTYGET,
        &mut dp,
        &mut result,
        &mut ei,
        &mut arg_err,
    );
    if hr < 0 {
        let mut detail = String::new();
        if !ei.bstrDescription.is_null() {
            detail = crate::util::from_wide_ptr(ei.bstrDescription);
            SysFreeString(ei.bstrDescription);
        }
        if !ei.bstrSource.is_null() {
            SysFreeString(ei.bstrSource);
        }
        if !ei.bstrHelpFile.is_null() {
            SysFreeString(ei.bstrHelpFile);
        }
        let mut msg = format!("{}(...) failed: {}", name, hr_hex(hr));
        if arg_err != 0 {
            msg.push_str(&format!(" [bad arg index {}]", arg_err));
        }
        if !detail.is_empty() {
            msg.push_str(" — ");
            msg.push_str(&detail);
        }
        return Err(msg);
    }
    Ok(result)
}

/// Invoke a method whose arguments are all BSTR (passed as &str here).
pub fn invoke(obj: *mut IDispatch, name: &str, str_args: &[&str]) -> Result<Variant, String> {
    let bstrs: Vec<Bstr> = str_args.iter().map(|s| Bstr::from_str(s)).collect();
    let variants: Vec<Variant> = bstrs.iter().map(|b| Variant::bstr(b.0)).collect();
    let r = unsafe { invoke_variants(obj, name, &variants) };
    drop(bstrs); // free BSTRs only after Invoke returned
    r
}

/// Invoke a method that returns an object (IDispatch).
pub fn invoke_dispatch(
    obj: *mut IDispatch,
    name: &str,
    str_args: &[&str],
) -> Result<Dispatch, String> {
    let v = invoke(obj, name, str_args)?;
    match v.as_dispatch() {
        Some(p) => Ok(Dispatch(p)),
        None => Err(format!(
            "{}(...) did not return an object (vt={})",
            name, v.vt
        )),
    }
}

/// `ITaskService::Connect()` with no arguments; falls back to four empty VARIANTs.
pub fn connect(svc: *mut IDispatch) -> Result<(), String> {
    match invoke(svc, "Connect", &[]) {
        Ok(_) => Ok(()),
        Err(first) => {
            let empties = [Variant::empty(); 4];
            match unsafe { invoke_variants(svc, "Connect", &empties) } {
                Ok(_) => Ok(()),
                Err(_) => Err(first),
            }
        }
    }
}

/// High level: Task Scheduler task -> Run(Arg0) via $(Arg0) substitution in the task action.
/// Returns Ok(()) when the task was asked to start.
pub fn run_task_with_arg(task_name: &str, arg0: &str) -> Result<(), String> {
    let _com = init()?;
    let svc = create_task_service()?;
    connect(svc.as_ptr())?;
    let folder = invoke_dispatch(svc.as_ptr(), "GetFolder", &["\\"])
        .map_err(|e| format!("GetFolder('\\\\'): {}", e))?;
    let task = invoke_dispatch(folder.as_ptr(), "GetTask", &[task_name])
        .map_err(|e| format!("GetTask('{}'): {}", task_name, e))?;
    let running = invoke_dispatch(task.as_ptr(), "Run", &[arg0])
        .map_err(|e| format!("Run('{}'): {}", arg0, e))?;
    drop(running);
    Ok(())
}

// ---------------------------------------------------------------------------
// IShellLinkW / IPersistFile — resolve .lnk shortcuts (raw COM vtables, not IDispatch)
// ---------------------------------------------------------------------------

const CLSID_SHELLLINK: GUID = GUID {
    data1: 0x0002_1401,
    data2: 0,
    data3: 0,
    data4: [0xC0, 0, 0, 0, 0, 0, 0, 0x46],
};
const IID_ISHELLLINKW: GUID = GUID {
    data1: 0x0002_14F9,
    data2: 0,
    data3: 0,
    data4: [0xC0, 0, 0, 0, 0, 0, 0, 0x46],
};
const IID_IPERSISTFILE: GUID = GUID {
    data1: 0x0000_010B,
    data2: 0,
    data3: 0,
    data4: [0xC0, 0, 0, 0, 0, 0, 0, 0x46],
};
const STGM_READ: u32 = 0x0;

/// IShellLinkW vtable: IUnknown(0..2), then methods in shobjidl_core.h order (GetPath=3,
/// GetWorkingDirectory=8, GetArguments=10, GetShowCmd=14, GetIconLocation=16, ... SetPath=20).
#[repr(C)]
pub struct IShellLinkWVtbl {
    pub QueryInterface:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    pub AddRef: unsafe extern "system" fn(*mut c_void) -> u32,
    pub Release: unsafe extern "system" fn(*mut c_void) -> u32,
    pub GetPath: unsafe extern "system" fn(
        *mut c_void,
        *mut u16,
        i32,
        *mut c_void, // WIN32_FIND_DATAW*, unused
        u32,         // SLGP flags
    ) -> HRESULT, // 3
    _pad4_7: [usize; 4],
    pub GetWorkingDirectory: unsafe extern "system" fn(*mut c_void, *mut u16, i32) -> HRESULT, // 8
    pub SetWorkingDirectory: unsafe extern "system" fn(*mut c_void, *const u16) -> HRESULT,    // 9
    pub GetArguments: unsafe extern "system" fn(*mut c_void, *mut u16, i32) -> HRESULT,         // 10
    pub SetArguments: unsafe extern "system" fn(*mut c_void, *const u16) -> HRESULT,            // 11
    _pad12_13: [usize; 2], // GetHotkey / SetHotkey
    pub GetShowCmd: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT, // 14
    _pad15: usize, // SetShowCmd
    pub GetIconLocation:
        unsafe extern "system" fn(*mut c_void, *mut u16, i32, *mut i32) -> HRESULT, // 16
    pub SetIconLocation: unsafe extern "system" fn(*mut c_void, *const u16, i32) -> HRESULT, // 17
    _pad18_19: [usize; 2], // SetRelativePath / Resolve
    pub SetPath: unsafe extern "system" fn(*mut c_void, *const u16) -> HRESULT, // 20
}

/// IPersistFile vtable: IUnknown(0..2), GetClassID(3), IsDirty(4), Load(5), Save(6), ...
#[repr(C)]
pub struct IPersistFileVtbl {
    pub QueryInterface:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    pub AddRef: unsafe extern "system" fn(*mut c_void) -> u32,
    pub Release: unsafe extern "system" fn(*mut c_void) -> u32,
    _pad3_4: [usize; 2],
    pub Load: unsafe extern "system" fn(*mut c_void, *const u16, u32) -> HRESULT, // 5
    pub Save: unsafe extern "system" fn(*mut c_void, *const u16, i32) -> HRESULT, // 6
    _pad7_8: [usize; 2],
}

#[repr(C)]
struct ShellLinkRaw {
    vtbl: *const IShellLinkWVtbl,
}
#[repr(C)]
struct PersistFileRaw {
    vtbl: *const IPersistFileVtbl,
}

fn le_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn le_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn ansi_bytes_to_string(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    unsafe {
        let n = crate::win::MultiByteToWideChar(
            0,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            std::ptr::null_mut(),
            0,
        );
        if n <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut w = vec![0u16; n as usize];
        let m = crate::win::MultiByteToWideChar(
            0,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            w.as_mut_ptr(),
            n,
        );
        if m <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        w.truncate(m as usize);
        String::from_utf16_lossy(&w)
    }
}

fn ansi_z(b: &[u8], off: usize) -> String {
    let Some(s) = b.get(off..) else {
        return String::new();
    };
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    ansi_bytes_to_string(&s[..end])
}

fn utf16_z(b: &[u8], off: usize) -> String {
    let mut units = Vec::new();
    let mut i = off;
    while i + 1 < b.len() {
        let u = u16::from_le_bytes([b[i], b[i + 1]]);
        if u == 0 {
            break;
        }
        units.push(u);
        i += 2;
    }
    String::from_utf16_lossy(&units)
}

/// Read the literal target path stored in a `.lnk` file. `IShellLink::GetPath` may resolve
/// the stored IDList against the current account's known folders (for example AppData
/// becomes the SYSTEM profile when SessionLauncher runs as SYSTEM), while LinkInfo /
/// EnvironmentVariableDataBlock keep exactly what the administrator authored: the raw
/// `%VAR%` template when present, otherwise the stored absolute path.
pub fn parse_lnk_target(b: &[u8]) -> Option<String> {
    const LINK_CLSID: [u8; 16] = [
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x46,
    ];
    if b.len() < 0x4c || le_u32(b, 0)? != 0x4c || b.get(4..20)? != LINK_CLSID.as_slice() {
        return None;
    }
    let flags = le_u32(b, 20)?;
    let mut off = 0x4c;
    if flags & 0x1 != 0 {
        // HasLinkTargetIDList: u16 total size (including the terminal NUL).
        let n = le_u16(b, off)? as usize;
        off = off.checked_add(2)?.checked_add(n)?;
        if off > b.len() {
            return None;
        }
    }
    let mut local: Option<String> = None;
    if flags & 0x2 != 0 {
        let li_size = le_u32(b, off)? as usize;
        let li_hdr = le_u32(b, off + 4)? as usize;
        let li_flags = le_u32(b, off + 8)?;
        if li_size < 0x1c || off.checked_add(li_size)? > b.len() {
            return None;
        }
        let li = &b[off..off + li_size];
        if li_flags & 0x1 != 0 {
            // VolumeIDAndLocalBasePath.
            let base_at = |o: u32| o != 0 && (o as usize) < li.len();
            let (base, suffix) = if li_hdr >= 0x24 && base_at(le_u32(li, 28)?) {
                let bu = le_u32(li, 28)? as usize;
                let su = le_u32(li, 32)? as usize;
                (
                    utf16_z(li, bu),
                    if base_at(su as u32) {
                        utf16_z(li, su)
                    } else {
                        String::new()
                    },
                )
            } else {
                let ba = le_u32(li, 16)?;
                let sa = le_u32(li, 24)?;
                (
                    if base_at(ba) {
                        ansi_z(li, ba as usize)
                    } else {
                        String::new()
                    },
                    if base_at(sa) {
                        ansi_z(li, sa as usize)
                    } else {
                        String::new()
                    },
                )
            };
            if !base.is_empty() {
                local = Some(format!("{}{}", base, suffix));
            }
        }
        off += li_size;
    }
    // StringData: Name, RelativePath, WorkingDir, Arguments, IconLocation.
    let unicode = flags & 0x80 != 0;
    for bit in [0x4u32, 0x8, 0x10, 0x20, 0x40] {
        if flags & bit != 0 {
            let cnt = le_u16(b, off)? as usize;
            off = off.checked_add(2 + if unicode { cnt * 2 } else { cnt })?;
            if off > b.len() {
                return None;
            }
        }
    }
    // ExtraData: EnvironmentVariableDataBlock keeps the raw `%VAR%` target.
    let mut env: Option<String> = None;
    while off + 4 <= b.len() {
        let sz = le_u32(b, off)? as usize;
        if sz < 4 || off.checked_add(sz)? > b.len() {
            break;
        }
        if sz >= 8 && le_u32(b, off + 4)? == 0xA000_0001 && sz >= 8 + 260 + 520 {
            let blk = &b[off..off + sz];
            let uni = utf16_z(blk, 8 + 260);
            let ansi = ansi_z(blk, 8);
            let t = if uni.is_empty() { ansi } else { uni };
            if !t.is_empty() {
                env = Some(t);
                break;
            }
        }
        off += sz;
    }
    env.or(local)
}

pub struct ShortcutInfo {
    pub target: String,
    pub args: String,
    pub workdir: String,
    pub show_cmd: i32,
    pub icon_path: String,
    pub icon_index: i32,
}

/// Resolve a `.lnk` file to (target program path, arguments, working directory, icon).
pub fn resolve_shortcut(lnk_path: &str) -> Result<ShortcutInfo, String> {
    let _com = init()?;
    let mut p: *mut c_void = std::ptr::null_mut();
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_SHELLLINK,
            std::ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_ISHELLLINKW,
            &mut p,
        )
    };
    if hr < 0 || p.is_null() {
        return Err(format!("CoCreateInstance(ShellLink) failed: {}", hr_hex(hr)));
    }
    let sl = p as *mut ShellLinkRaw;
    let res = (|| -> Result<ShortcutInfo, String> {
        unsafe {
            let vtbl = &*(*sl).vtbl;
            let mut pf: *mut c_void = std::ptr::null_mut();
            let hr = (vtbl.QueryInterface)(sl as *mut c_void, &IID_IPERSISTFILE, &mut pf);
            if hr < 0 || pf.is_null() {
                return Err(format!(
                    "QueryInterface(IPersistFile) failed: {}",
                    hr_hex(hr)
                ));
            }
            let pf_raw = pf as *mut PersistFileRaw;
            let pf_vtbl = &*(*pf_raw).vtbl;
            let w = crate::util::to_wide(lnk_path);
            let hr = (pf_vtbl.Load)(pf, w.as_ptr(), STGM_READ);
            (pf_vtbl.Release)(pf);
            if hr < 0 {
                return Err(format!(
                    "IPersistFile::Load('{}') failed: {}",
                    lnk_path,
                    hr_hex(hr)
                ));
            }

            let mut buf = vec![0u16; 32768];
            let mut target = String::new();
            // SLGP_RAWPATH (0x4): get the raw target so environment variables stay unexpanded;
            // the caller expands them with the environment of the account that will run it.
            let hr = (vtbl.GetPath)(
                sl as *mut c_void,
                buf.as_mut_ptr(),
                buf.len() as i32,
                std::ptr::null_mut(),
                0x4,
            );
            if hr >= 0 {
                target = crate::util::from_wide_slice(&buf);
            }
            if target.is_empty() {
                // Fallback for links where the raw path is unavailable: default resolution.
                buf.fill(0);
                let hr = (vtbl.GetPath)(
                    sl as *mut c_void,
                    buf.as_mut_ptr(),
                    buf.len() as i32,
                    std::ptr::null_mut(),
                    0,
                );
                if hr >= 0 {
                    target = crate::util::from_wide_slice(&buf);
                }
            }
            // Prefer the literal target stored in the .lnk file: GetPath depends on the
            // current account for per-user IDList entries (e.g. AppData), so SYSTEM would
            // otherwise resolve another user's alias/path to its own profile.
            if let Ok(bytes) = std::fs::read(lnk_path) {
                if let Some(raw) = parse_lnk_target(&bytes) {
                    let raw = raw.trim().to_string();
                    if !raw.is_empty() {
                        target = raw;
                    }
                }
            }
            buf.fill(0);
            let hr = (vtbl.GetArguments)(sl as *mut c_void, buf.as_mut_ptr(), buf.len() as i32);
            let args = if hr >= 0 {
                crate::util::from_wide_slice(&buf)
            } else {
                String::new()
            };
            buf.fill(0);
            let hr = (vtbl.GetWorkingDirectory)(
                sl as *mut c_void,
                buf.as_mut_ptr(),
                buf.len() as i32,
            );
            let workdir = if hr >= 0 {
                crate::util::from_wide_slice(&buf)
            } else {
                String::new()
            };
            let mut show_cmd: i32 = 1;
            let _ = (vtbl.GetShowCmd)(sl as *mut c_void, &mut show_cmd);
            let mut icon_buf = vec![0u16; 32768];
            let mut icon_index: i32 = 0;
            let hr = (vtbl.GetIconLocation)(
                sl as *mut c_void,
                icon_buf.as_mut_ptr(),
                icon_buf.len() as i32,
                &mut icon_index,
            );
            let icon_path = if hr >= 0 {
                crate::util::from_wide_slice(&icon_buf)
            } else {
                String::new()
            };
            Ok(ShortcutInfo {
                target,
                args,
                workdir,
                show_cmd,
                icon_path,
                icon_index,
            })
        }
    })();
    unsafe {
        let vtbl = &*(*sl).vtbl;
        (vtbl.Release)(sl as *mut c_void);
    }
    res
}

pub struct ShortcutSpec<'a> {
    pub lnk_path: &'a str,
    pub target: &'a str,
    pub args: &'a str,
    pub workdir: Option<&'a str>,
    pub icon_path: Option<&'a str>,
    pub icon_index: i32,
    pub description: Option<&'a str>,
}

/// Create (or overwrite) a `.lnk` file pointing at `target` with the given arguments, working
/// directory and icon. Used for desktop shortcuts (icon = target exe / source shortcut icon).
pub fn create_shortcut(spec: &ShortcutSpec<'_>) -> Result<(), String> {
    let _com = init()?;
    let mut p: *mut c_void = std::ptr::null_mut();
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_SHELLLINK,
            std::ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_ISHELLLINKW,
            &mut p,
        )
    };
    if hr < 0 || p.is_null() {
        return Err(format!("CoCreateInstance(ShellLink) failed: {}", hr_hex(hr)));
    }
    let sl = p as *mut ShellLinkRaw;
    let res = (|| -> Result<(), String> {
        unsafe {
            let vtbl = &*(*sl).vtbl;
            let wtarget = crate::util::to_wide(spec.target);
            let hr = (vtbl.SetPath)(sl as *mut c_void, wtarget.as_ptr());
            if hr < 0 {
                return Err(format!("IShellLink::SetPath failed: {}", hr_hex(hr)));
            }
            let wargs = crate::util::to_wide(spec.args);
            let hr = (vtbl.SetArguments)(sl as *mut c_void, wargs.as_ptr());
            if hr < 0 {
                return Err(format!("IShellLink::SetArguments failed: {}", hr_hex(hr)));
            }
            if let Some(wd) = spec.workdir {
                let w = crate::util::to_wide(wd);
                let hr = (vtbl.SetWorkingDirectory)(sl as *mut c_void, w.as_ptr());
                if hr < 0 {
                    return Err(format!(
                        "IShellLink::SetWorkingDirectory failed: {}",
                        hr_hex(hr)
                    ));
                }
            }
            if let Some(ip) = spec.icon_path {
                let w = crate::util::to_wide(ip);
                let hr = (vtbl.SetIconLocation)(sl as *mut c_void, w.as_ptr(), spec.icon_index);
                if hr < 0 {
                    return Err(format!(
                        "IShellLink::SetIconLocation failed: {}",
                        hr_hex(hr)
                    ));
                }
            }
            if let Some(d) = spec.description {
                // SetDescription lives at slot 7 (inside _pad4_7) — not needed for correctness;
                // skip it rather than rely on an unused slot number here.
                let _ = d;
            }
            let mut pf: *mut c_void = std::ptr::null_mut();
            let hr = (vtbl.QueryInterface)(sl as *mut c_void, &IID_IPERSISTFILE, &mut pf);
            if hr < 0 || pf.is_null() {
                return Err(format!(
                    "QueryInterface(IPersistFile) failed: {}",
                    hr_hex(hr)
                ));
            }
            let pf_raw = pf as *mut PersistFileRaw;
            let pf_vtbl = &*(*pf_raw).vtbl;
            let wpath = crate::util::to_wide(spec.lnk_path);
            let hr = (pf_vtbl.Save)(pf, wpath.as_ptr(), 1);
            (pf_vtbl.Release)(pf);
            if hr < 0 {
                return Err(format!(
                    "IPersistFile::Save('{}') failed: {}",
                    spec.lnk_path,
                    hr_hex(hr)
                ));
            }
            Ok(())
        }
    })();
    unsafe {
        let vtbl = &*(*sl).vtbl;
        (vtbl.Release)(sl as *mut c_void);
    }
    res
}

#[cfg(test)]
mod shell_link_tests {
    use super::*;

    #[test]
    fn lnk_raw_target_comes_from_linkinfo_and_env_block() {
        let clsid: [u8; 16] = [
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x46,
        ];
        let mut b = vec![0u8; 0x4c];
        b[0..4].copy_from_slice(&0x4cu32.to_le_bytes());
        b[4..20].copy_from_slice(&clsid);
        b[20..24].copy_from_slice(&(0x2u32 | 0x20 | 0x80).to_le_bytes());
        let base = b"C:\\Tools\\app.exe";
        let li_size = (0x1c + base.len() + 1 + 1) as u32;
        let mut li = vec![0u8; li_size as usize];
        li[0..4].copy_from_slice(&li_size.to_le_bytes());
        li[4..8].copy_from_slice(&0x1cu32.to_le_bytes());
        li[8..12].copy_from_slice(&1u32.to_le_bytes());
        li[12..16].copy_from_slice(&0x1cu32.to_le_bytes());
        li[16..20].copy_from_slice(&0x1cu32.to_le_bytes());
        li[20..24].copy_from_slice(&0u32.to_le_bytes());
        li[24..28].copy_from_slice(&((0x1c + base.len() + 1) as u32).to_le_bytes());
        li[0x1c..0x1c + base.len()].copy_from_slice(base);
        b.extend_from_slice(&li);
        b.extend_from_slice(&2u16.to_le_bytes());
        b.extend_from_slice(&[b'a', 0, b'b', 0]);
        b.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_lnk_target(&b).as_deref(), Some(r"C:\Tools\app.exe"));

        let mut e = vec![0u8; 0x4c];
        e[0..4].copy_from_slice(&0x4cu32.to_le_bytes());
        e[4..20].copy_from_slice(&clsid);
        e[20..24].copy_from_slice(&0x200u32.to_le_bytes());
        let raw = r"%LOCALAPPDATA%\Microsoft\WindowsApps\pwsh.exe";
        let mut blk = vec![0u8; 8 + 260 + 520];
        let blk_len = blk.len() as u32;
        blk[0..4].copy_from_slice(&blk_len.to_le_bytes());
        blk[4..8].copy_from_slice(&0xA000_0001u32.to_le_bytes());
        blk[8..8 + raw.len()].copy_from_slice(raw.as_bytes());
        for (i, u) in raw.encode_utf16().enumerate() {
            blk[268 + i * 2..268 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        e.extend_from_slice(&blk);
        e.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_lnk_target(&e).as_deref(), Some(raw));
    }

    #[test]
    fn create_and_resolve_shortcut() {
        let dir = std::env::temp_dir().join(format!("sl_com_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let lnk = dir.join("t.lnk");
        let lnk_s = lnk.to_string_lossy().into_owned();
        create_shortcut(&ShortcutSpec {
            lnk_path: &lnk_s,
            target: r"C:\Windows\System32\notepad.exe",
            args: "\"系统工具\\磁盘清理.lnk\"",
            workdir: Some(r"C:\Windows\System32"),
            icon_path: Some(r"C:\Windows\System32\notepad.exe"),
            icon_index: 0,
            description: Some("test"),
        })
        .expect("create_shortcut");
        let sc = resolve_shortcut(&lnk_s).expect("resolve");
        assert!(sc.target.to_lowercase().ends_with("notepad.exe"));
        assert_eq!(sc.args, "\"系统工具\\磁盘清理.lnk\"");
        assert!(sc.workdir.to_lowercase().contains("system32"));
        assert!(sc.icon_path.to_lowercase().ends_with("notepad.exe"));
        assert_eq!(sc.icon_index, 0);
        let _ = std::fs::remove_file(&lnk);
        let _ = std::fs::remove_dir(&dir);
    }
}

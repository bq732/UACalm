//! Task Scheduler COM (IDispatch based) — create/delete tasks, read/write DACL.
#![allow(non_snake_case, non_camel_case_types)]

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

const IID_NULL: GUID = GUID {
    data1: 0,
    data2: 0,
    data3: 0,
    data4: [0; 8],
};
const IID_IDISPATCH: GUID = GUID {
    data1: 0x0002_0400,
    data2: 0,
    data3: 0,
    data4: [0xC0, 0, 0, 0, 0, 0, 0, 0x46],
};
const CLSID_TASKSCHEDULER: GUID = GUID {
    data1: 0x0F87_369F,
    data2: 0xA4E5,
    data3: 0x4CFC,
    data4: [0xBD, 0x3E, 0x73, 0xE6, 0x15, 0x45, 0x72, 0xDD],
};
/// IExecAction {4c3d624d-fd6b-49a3-b9b7-09cb3cd3f047} — not used: the action is configured
/// through IDispatch property puts ("Path" / "Arguments" / "WorkingDirectory") instead of
/// raw vtable calls.

const CLSCTX_INPROC_SERVER: u32 = 1;
const CLSCTX_LOCAL_SERVER: u32 = 4;
use session_launcher::com::init as co_init;
const DISPATCH_METHOD: u16 = 1;
const DISPATCH_PROPERTYGET: u16 = 2;
const DISPATCH_PROPERTYPUT: u16 = 4;
const DISPID_PROPERTYPUT: i32 = -3;
const LOCALE_USER_DEFAULT: u32 = 0x0400;

pub const VT_EMPTY: u16 = 0;
pub const VT_NULL: u16 = 1;
pub const VT_I4: u16 = 3;
pub const VT_BSTR: u16 = 8;
pub const VT_DISPATCH: u16 = 9;
pub const VT_BOOL: u16 = 11;
pub const VT_UNKNOWN: u16 = 13;

pub const TASK_LOGON_PASSWORD: i32 = 1;
pub const TASK_LOGON_SERVICE_ACCOUNT: i32 = 5;
pub const TASK_RUNLEVEL_HIGHEST: i32 = 1;
pub const TASK_CREATE_OR_UPDATE: i32 = 6;
pub const TASK_ACTION_EXEC: i32 = 0;
pub const TASK_INSTANCES_PARALLEL: i32 = 0;
pub const TASK_INSTANCES_IGNORE_NEW: i32 = 2;
/// Prevent Task Scheduler from adding an allow ACE for the context principal (taskschd.h).
pub const TASK_DONT_ADD_PRINCIPAL_ACE: i32 = 0x10;

#[repr(C)]
pub struct Variant {
    pub vt: u16,
    pub r1: u16,
    pub r2: u16,
    pub r3: u16,
    pub data: [u64; 2],
}

impl Variant {
    pub fn empty() -> Variant {
        Variant {
            vt: VT_EMPTY,
            r1: 0,
            r2: 0,
            r3: 0,
            data: [0, 0],
        }
    }
    pub fn null() -> Variant {
        Variant {
            vt: VT_NULL,
            r1: 0,
            r2: 0,
            r3: 0,
            data: [0, 0],
        }
    }
    pub fn i4(v: i32) -> Variant {
        let mut x = Variant::empty();
        x.vt = VT_I4;
        x.data[0] = v as u32 as u64;
        x
    }
    pub fn bool_(v: bool) -> Variant {
        let mut x = Variant::empty();
        x.vt = VT_BOOL;
        let b: i16 = if v { -1 } else { 0 };
        x.data[0] = b as u16 as u64;
        x
    }
    pub fn bstr(b: &Bstr) -> Variant {
        let mut x = Variant::empty();
        x.vt = VT_BSTR;
        x.data[0] = b.0 as u64;
        x
    }
    fn dispatch(p: *mut IDispatch) -> Variant {
        let mut x = Variant::empty();
        x.vt = VT_DISPATCH;
        x.data[0] = p as u64;
        x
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
    pub fn as_bstr(&self) -> Option<*mut u16> {
        if self.vt == VT_BSTR {
            let p = self.data[0] as *mut u16;
            if !p.is_null() {
                return Some(p);
            }
        }
        None
    }
    pub fn as_i4(&self) -> Option<i32> {
        if self.vt == VT_I4 {
            Some(self.data[0] as u32 as i32)
        } else {
            None
        }
    }
}

#[repr(C)]
struct DispParams {
    rgvarg: *const Variant,
    rgdispidNamedArgs: *const i32,
    cArgs: u32,
    cNamedArgs: u32,
}

#[repr(C)]
struct ExcepInfo {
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
struct IDispatchVtbl {
    QueryInterface:
        unsafe extern "system" fn(*mut IDispatch, *const GUID, *mut *mut c_void) -> HRESULT,
    AddRef: unsafe extern "system" fn(*mut IDispatch) -> u32,
    Release: unsafe extern "system" fn(*mut IDispatch) -> u32,
    GetTypeInfoCount: unsafe extern "system" fn(*mut IDispatch, *mut u32) -> HRESULT,
    GetTypeInfo: unsafe extern "system" fn(*mut IDispatch, u32, u32, *mut *mut c_void) -> HRESULT,
    GetIDsOfNames: unsafe extern "system" fn(
        *mut IDispatch,
        *const GUID,
        *const *const u16,
        u32,
        u32,
        *mut i32,
    ) -> HRESULT,
    Invoke: unsafe extern "system" fn(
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
struct IDispatch {
    vtbl: *const IDispatchVtbl,
}

#[link(name = "ole32")]
extern "system" {
    fn CoCreateInstance(
        rclsid: *const GUID,
        p_unk_outer: *mut c_void,
        cls_context: u32,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT;
}

#[link(name = "oleaut32")]
extern "system" {
    fn SysAllocStringLen(psz: *const u16, len: u32) -> *mut u16;
    fn SysStringLen(bstr: *const u16) -> u32;
    fn SysFreeString(bstr: *mut u16);
}

fn hr_hex(hr: HRESULT) -> String {
    format!("HRESULT 0x{:08X}", hr as u32)
}

/// Owned BSTR.
pub struct Bstr(pub *mut u16);
impl Bstr {
    pub fn new(s: &str) -> Bstr {
        let w = zeroize::Zeroizing::new(s.encode_utf16().collect::<Vec<u16>>());
        Bstr(unsafe { SysAllocStringLen(w.as_ptr(), w.len() as u32) })
    }
}
impl Drop for Bstr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // Bstr exclusively owns this SysAllocStringLen allocation. The length
            // is in UTF-16 units and includes embedded NULs, excluding the terminator.
            unsafe {
                use zeroize::Zeroize;
                let len = SysStringLen(self.0) as usize;
                std::slice::from_raw_parts_mut(self.0, len).zeroize();
                SysFreeString(self.0);
            }
        }
    }
}

/// Owned IDispatch (released on drop).
pub struct Dispatch(*mut IDispatch);

impl Dispatch {
    fn as_ptr(&self) -> *mut IDispatch {
        self.0
    }
    fn vtbl(&self) -> &IDispatchVtbl {
        unsafe { &*(*self.0).vtbl }
    }
    fn get_dispid(&self, name: &str) -> Result<i32, String> {
        let vtbl = self.vtbl();
        let nw = session_launcher::util::to_wide(name);
        let names: [*const u16; 1] = [nw.as_ptr()];
        let mut dispid: i32 = -1;
        let mut hr = unsafe {
            (vtbl.GetIDsOfNames)(
                self.0,
                &IID_NULL,
                names.as_ptr(),
                1,
                LOCALE_USER_DEFAULT,
                &mut dispid,
            )
        };
        if hr < 0 {
            hr = unsafe {
                (vtbl.GetIDsOfNames)(self.0, &IID_NULL, names.as_ptr(), 1, 0, &mut dispid)
            };
        }
        if hr < 0 || dispid < 0 {
            return Err(format!("GetIDsOfNames('{}') failed: {}", name, hr_hex(hr)));
        }
        Ok(dispid)
    }

    unsafe fn invoke_raw(
        &self,
        name: &str,
        natural_args: &[Variant],
        flags: u16,
        named_put: bool,
    ) -> Result<Variant, String> {
        let vtbl = self.vtbl();
        let dispid = self.get_dispid(name)?;
        let mut reversed: Vec<Variant> = Vec::new();
        if !named_put {
            for a in natural_args.iter().rev() {
                reversed.push(Variant {
                    vt: a.vt,
                    r1: a.r1,
                    r2: a.r2,
                    r3: a.r3,
                    data: [a.data[0], a.data[1]],
                });
            }
        } else {
            reversed = natural_args
                .iter()
                .map(|a| Variant {
                    vt: a.vt,
                    r1: a.r1,
                    r2: a.r2,
                    r3: a.r3,
                    data: [a.data[0], a.data[1]],
                })
                .collect();
        }
        let arg_err: i32 = DISPID_PROPERTYPUT;
        let dp = DispParams {
            rgvarg: if reversed.is_empty() {
                std::ptr::null()
            } else {
                reversed.as_ptr()
            },
            rgdispidNamedArgs: if named_put {
                &arg_err
            } else {
                std::ptr::null()
            },
            cArgs: reversed.len() as u32,
            cNamedArgs: if named_put { 1 } else { 0 },
        };
        let mut result = Variant::empty();
        let mut ei: ExcepInfo = std::mem::zeroed();
        let mut aerr: u32 = 0;
        let mut dp_mut = dp;
        let hr = (vtbl.Invoke)(
            self.0,
            dispid,
            &IID_NULL,
            LOCALE_USER_DEFAULT,
            flags | DISPATCH_METHOD,
            &mut dp_mut,
            &mut result,
            &mut ei,
            &mut aerr,
        );
        if hr < 0 {
            let mut detail = String::new();
            if !ei.bstrDescription.is_null() {
                detail = session_launcher::util::from_wide_ptr(ei.bstrDescription);
                SysFreeString(ei.bstrDescription);
            }
            if !ei.bstrSource.is_null() {
                SysFreeString(ei.bstrSource);
            }
            if !ei.bstrHelpFile.is_null() {
                SysFreeString(ei.bstrHelpFile);
            }
            let mut msg = format!("{}({:?}) failed: {}", name, natural_args.len(), hr_hex(hr));
            if ei.scode != 0 {
                msg.push_str(&format!(" [scode={}]", hr_hex(ei.scode)));
            }
            if aerr != 0 {
                msg.push_str(&format!(" [bad arg {}]", aerr));
            }
            if !detail.is_empty() {
                msg.push_str(" — ");
                msg.push_str(&detail);
            }
            return Err(msg);
        }
        Ok(result)
    }

    pub fn invoke(&self, name: &str, args: &[Variant]) -> Result<Variant, String> {
        unsafe { self.invoke_raw(name, args, DISPATCH_METHOD, false) }
    }

    pub fn get_prop(&self, name: &str) -> Result<Variant, String> {
        unsafe { self.invoke_raw(name, &[], DISPATCH_PROPERTYGET, false) }
    }

    pub fn get_dispatch(&self, name: &str) -> Result<Dispatch, String> {
        let v = self.get_prop(name)?;
        let p = v
            .as_dispatch()
            .ok_or_else(|| format!("property '{}' is not an object", name))?;
        Ok(Dispatch(p))
    }

    pub fn get_bstr(&self, name: &str) -> Result<String, String> {
        let v = self.get_prop(name)?;
        if let Some(p) = v.as_bstr() {
            let s = session_launcher::util::from_wide_ptr(p);
            unsafe { SysFreeString(p) };
            Ok(s)
        } else {
            Ok(String::new())
        }
    }

    fn put(&self, name: &str, val: Variant) -> Result<(), String> {
        unsafe { self.invoke_raw(name, &[val], DISPATCH_PROPERTYPUT, true) }.map(|_| ())
    }
    pub fn put_bstr(&self, name: &str, s: &str) -> Result<(), String> {
        let b = Bstr::new(s);
        self.put(name, Variant::bstr(&b))
    }
    pub fn put_i4(&self, name: &str, v: i32) -> Result<(), String> {
        self.put(name, Variant::i4(v))
    }
    pub fn put_bool(&self, name: &str, v: bool) -> Result<(), String> {
        self.put(name, Variant::bool_(v))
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

fn create_service() -> Result<Dispatch, String> {
    unsafe {
        let mut p: *mut c_void = std::ptr::null_mut();
        let hr = CoCreateInstance(
            &CLSID_TASKSCHEDULER,
            std::ptr::null_mut(),
            CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER,
            &IID_IDISPATCH,
            &mut p,
        );
        if hr < 0 || p.is_null() {
            return Err(format!(
                "CoCreateInstance(TaskScheduler) failed: {}",
                hr_hex(hr)
            ));
        }
        Ok(Dispatch(p as *mut IDispatch))
    }
}

fn connect(svc: &Dispatch) -> Result<(), String> {
    match svc.invoke("Connect", &[]) {
        Ok(_) => Ok(()),
        Err(e) => Err(format!("Connect: {}", e)),
    }
}

fn get_root_folder(svc: &Dispatch) -> Result<Dispatch, String> {
    let arg = Bstr::new("\\");
    let v = svc
        .invoke("GetFolder", &[Variant::bstr(&arg)])
        .map_err(|e| format!("GetFolder: {}", e))?;
    let p = v
        .as_dispatch()
        .ok_or_else(|| "GetFolder did not return an object".to_string())?;
    Ok(Dispatch(p))
}

#[derive(Clone)]
pub struct TaskSpec<'a> {
    pub name: String,
    pub exe: String,
    pub args: String,
    pub workdir: String,
    pub user_id: String,
    pub logon_type: i32,
    pub password: Option<&'a str>,
    pub description: String,
    pub exec_time_limit: String,
    /// true = allow concurrent instances (global SYSTEM launcher); false = ignore new.
    pub parallel: bool,
}

/// Register (create or update) a task. For TASK_LOGON_PASSWORD `password` is required;
/// for TASK_LOGON_SERVICE_ACCOUNT pass `None` (VT_NULL).
pub fn register_task(spec: &TaskSpec<'_>) -> Result<(), String> {
    let _g = co_init()?;
    let svc = create_service()?;
    connect(&svc)?;
    let folder = get_root_folder(&svc)?;

    // ITaskDefinition = svc.NewTask(0)
    let new_args = [Variant::i4(0)];
    let def_v = svc
        .invoke("NewTask", &new_args)
        .map_err(|e| format!("NewTask: {}", e))?;
    let def_p = def_v
        .as_dispatch()
        .ok_or_else(|| "NewTask returned no object".to_string())?;
    let def = Dispatch(def_p);

    // RegistrationInfo
    let reg = def.get_dispatch("RegistrationInfo")?;
    reg.put_bstr("Author", "ElevatorManager")?;
    reg.put_bstr("Description", &spec.description)?;
    drop(reg);

    // Principal
    let pri = def.get_dispatch("Principal")?;
    pri.put_bstr("UserId", &spec.user_id)?;
    pri.put_i4("LogonType", spec.logon_type)?;
    pri.put_i4("RunLevel", TASK_RUNLEVEL_HIGHEST)?;
    drop(pri);

    // Settings
    let set = def.get_dispatch("Settings")?;
    set.put_bool("AllowDemandStart", true)?;
    set.put_bool("DisallowStartIfOnBatteries", false)?;
    set.put_bool("StopIfGoingOnBatteries", false)?;
    set.put_bstr("ExecutionTimeLimit", &spec.exec_time_limit)?;
    set.put_i4(
        "MultipleInstances",
        if spec.parallel {
            TASK_INSTANCES_PARALLEL
        } else {
            TASK_INSTANCES_IGNORE_NEW
        },
    )?;
    set.put_bool("Enabled", true)?;
    set.put_bool("Hidden", false)?;
    set.put_bool("WakeToRun", false)?;
    set.put_bool("StartWhenAvailable", false)?;
    set.put_bool("RunOnlyIfIdle", false)?;
    set.put_bool("RunOnlyIfNetworkAvailable", false)?;
    drop(set);

    // Triggers.Clear()
    let trg = def.get_dispatch("Triggers")?;
    trg.invoke("Clear", &[])
        .map_err(|e| format!("Triggers.Clear: {}", e))?;
    drop(trg);

    // Actions.Create(TASK_ACTION_EXEC) -> IExecAction (configured through IDispatch properties)
    let acts = def.get_dispatch("Actions")?;
    let act_v = acts
        .invoke("Create", &[Variant::i4(TASK_ACTION_EXEC)])
        .map_err(|e| format!("Actions.Create: {}", e))?;
    let act_p = act_v
        .as_dispatch()
        .ok_or_else(|| "Actions.Create returned no object".to_string())?;
    {
        let act = Dispatch(act_p);
        act.put_bstr("Path", &spec.exe)
            .map_err(|e| format!("IExecAction.Path: {}", e))?;
        act.put_bstr("Arguments", &spec.args)
            .map_err(|e| format!("IExecAction.Arguments: {}", e))?;
        act.put_bstr("WorkingDirectory", &spec.workdir)
            .map_err(|e| format!("IExecAction.WorkingDirectory: {}", e))?;
    }
    drop(acts);

    // folder.RegisterTaskDefinition(name, def, 6, userId, password, logonType, sddl)
    let bname = Bstr::new(&spec.name);
    let buser = Bstr::new(&spec.user_id);
    let bpass = spec.password.map(Bstr::new);
    let sddl_v = Variant::null();
    let pass_v = match &bpass {
        Some(b) => Variant::bstr(b),
        None => Variant::null(),
    };
    let args = [
        Variant::bstr(&bname),
        Variant::dispatch(def.as_ptr()),
        Variant::i4(TASK_CREATE_OR_UPDATE),
        Variant::bstr(&buser),
        pass_v,
        Variant::i4(spec.logon_type),
        sddl_v,
    ];
    let res = folder
        .invoke("RegisterTaskDefinition", &args)
        .map_err(|e| format!("RegisterTaskDefinition('{}'): {}", spec.name, e));
    drop(def);
    drop(bname);
    drop(buser);
    drop(bpass);
    match res? {
        v => {
            // result (optional registered task) — release if dispatch
            if let Some(p) = v.as_dispatch() {
                drop(Dispatch(p));
            }
            Ok(())
        }
    }
}

fn get_task(folder: &Dispatch, name: &str) -> Result<Dispatch, String> {
    let bn = Bstr::new(name);
    let v = folder
        .invoke("GetTask", &[Variant::bstr(&bn)])
        .map_err(|e| format!("GetTask('{}'): {}", name, e))?;
    let p = v
        .as_dispatch()
        .ok_or_else(|| format!("GetTask('{}') returned no object", name))?;
    Ok(Dispatch(p))
}

fn missing(e: &str) -> bool {
    let code = e.split(" — ").next().unwrap_or("");
    code.ends_with("failed: HRESULT 0x80070002") || code.contains("[scode=HRESULT 0x80070002]")
}
pub fn task_exists(name: &str) -> Result<bool, String> {
    let _g = co_init()?;
    let svc = create_service()?;
    connect(&svc)?;
    let folder = get_root_folder(&svc)?;
    match get_task(&folder, name) {
        Ok(_) => Ok(true),
        Err(e) if missing(&e) => Ok(false),
        Err(e) => Err(e),
    }
}
#[test]
fn absence_is_not_access_denied() {
    assert!(missing("GetTask(1) failed: HRESULT 0x80070002"));
    assert!(missing(
        "failed: HRESULT 0x80020009 [scode=HRESULT 0x80070002]"
    ));
    assert!(!missing("failed: HRESULT 0x80070005 — contains 0x80070002"));
    assert!(!missing("connect failed"));
}
pub fn get_task_sd_info(name: &str, info: i32) -> Result<String, String> {
    let _g = co_init()?;
    let svc = create_service()?;
    connect(&svc)?;
    let folder = get_root_folder(&svc)?;
    let task = get_task(&folder, name)?;
    security(&task, info)
}
pub fn security(task: &Dispatch, info: i32) -> Result<String, String> {
    let v = task
        .invoke("GetSecurityDescriptor", &[Variant::i4(info)])
        .map_err(|e| format!("GetSecurityDescriptor: {}", e))?;
    if let Some(p) = v.as_bstr() {
        let s = session_launcher::util::from_wide_ptr(p);
        unsafe { SysFreeString(p) };
        Ok(s)
    } else {
        Err("GetSecurityDescriptor returned no BSTR".to_string())
    }
}

/// Owner + group + DACL (1 | 2 | 4 = 7).
pub fn get_task_sd_full(name: &str) -> Result<String, String> {
    get_task_sd_info(name, 7)
}

pub fn set_task_sd(name: &str, sddl: &str, flags: i32) -> Result<(), String> {
    let _g = co_init()?;
    let svc = create_service()?;
    connect(&svc)?;
    let folder = get_root_folder(&svc)?;
    let task = get_task(&folder, name)?;
    let bs = Bstr::new(sddl);
    task.invoke(
        "SetSecurityDescriptor",
        &[Variant::bstr(&bs), Variant::i4(flags)],
    )
    .map_err(|e| format!("SetSecurityDescriptor: {}", e))?;
    Ok(())
}

pub struct TaskInfo {
    pub user: String,
    pub logon: i32,
    pub level: i32,
    pub path: String,
    pub args: String,
    pub workdir: String,
}
fn number(obj: &Dispatch, key: &str) -> Result<i32, String> {
    obj.get_prop(key)?
        .as_i4()
        .ok_or_else(|| format!("无法读取任务属性 {}", key))
}
pub const INVALID_ACTIONS: &str = "任务操作数量或触发器与预期不符";
// One apartment and one scheduler connection per inspection pass. Drop
// the COM object before releasing the apartment on the same worker.
pub struct Reader {
    folder: Dispatch,
    _com: session_launcher::com::ComGuard,
}
impl Reader {
    pub fn open() -> Result<Self, String> {
        let guard = co_init()?;
        let svc = create_service()?;
        connect(&svc)?;
        Ok(Self {
            folder: get_root_folder(&svc)?,
            _com: guard,
        })
    }
    pub fn task(&self, name: &str) -> Result<Option<Dispatch>, String> {
        match get_task(&self.folder, name) {
            Ok(task) => Ok(Some(task)),
            Err(e) if missing(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }
}
pub fn inspect(task: &Dispatch) -> Result<TaskInfo, String> {
    inspect_definition(&task.get_dispatch("Definition")?)
}
fn inspect_definition(def: &Dispatch) -> Result<TaskInfo, String> {
    let pri = def.get_dispatch("Principal")?;
    let acts = def.get_dispatch("Actions")?;
    if number(&acts, "Count")? != 1 || number(&def.get_dispatch("Triggers")?, "Count")? != 0 {
        return Err(INVALID_ACTIONS.into());
    }
    let v = unsafe { acts.invoke_raw("Item", &[Variant::i4(1)], DISPATCH_PROPERTYGET, false) }?;
    let act = Dispatch(v.as_dispatch().ok_or("无法读取任务操作")?);
    Ok(TaskInfo {
        user: pri.get_bstr("UserId")?,
        logon: number(&pri, "LogonType")?,
        level: number(&pri, "RunLevel")?,
        path: act.get_bstr("Path")?,
        args: act.get_bstr("Arguments")?,
        workdir: act.get_bstr("WorkingDirectory")?,
    })
}
pub fn delete_task(name: &str) -> Result<(), String> {
    let _g = co_init()?;
    let svc = create_service()?;
    connect(&svc)?;
    let folder = get_root_folder(&svc)?;
    let bn = Bstr::new(name);
    match folder.invoke("DeleteTask", &[Variant::bstr(&bn), Variant::i4(0)]) {
        Ok(_) => Ok(()),
        Err(e) => {
            // tolerate "not found"
            if missing(&e) {
                Ok(())
            } else {
                Err(format!("DeleteTask('{}'): {}", name, e))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn com_connect_and_missing_task() {
        let _g = co_init().expect("co_init");
        let svc = create_service().expect("create_service");
        connect(&svc).expect("connect");
        let folder = get_root_folder(&svc).expect("GetFolder");
        // Looking up a nonexistent task should fail cleanly (not crash).
        assert!(get_task(&folder, "ElevatorManager-NoSuchTask-xyz").is_err());
        assert!(!task_exists("ElevatorManager-NoSuchTask-xyz")
            .expect("absence must be distinct from query failure"));
    }

    #[test]
    fn task_definition_action_properties() {
        let _g = co_init().expect("co_init");
        let svc = create_service().expect("create_service");
        connect(&svc).expect("connect");
        // In-memory task definition only (never registered).
        let def_v = svc.invoke("NewTask", &[Variant::i4(0)]).expect("NewTask");
        let def = Dispatch(def_v.as_dispatch().expect("task def"));
        let acts = def.get_dispatch("Actions").expect("Actions");
        let act_v = acts
            .invoke("Create", &[Variant::i4(TASK_ACTION_EXEC)])
            .expect("Create");
        let act = Dispatch(act_v.as_dispatch().expect("action"));
        act.put_bstr("Path", r"C:\Windows\System32\notepad.exe")
            .expect("Path");
        act.put_bstr("Arguments", "/a b").expect("Arguments");
        act.put_bstr("WorkingDirectory", r"C:\Windows")
            .expect("WorkingDirectory");
        assert!(act
            .get_bstr("Path")
            .unwrap()
            .to_lowercase()
            .ends_with("notepad.exe"));
        assert_eq!(act.get_bstr("Arguments").unwrap(), "/a b");
        assert!(act
            .get_bstr("WorkingDirectory")
            .unwrap()
            .to_lowercase()
            .contains("windows"));
    }

    #[test]
    fn task_definition_builds_all_parts() {
        let _g = co_init().expect("co_init");
        let svc = create_service().expect("create_service");
        connect(&svc).expect("connect");
        // In-memory task definition only (nothing is registered).
        let def_v = svc.invoke("NewTask", &[Variant::i4(0)]).expect("NewTask");
        let def = Dispatch(def_v.as_dispatch().expect("task def"));
        let reg = def
            .get_dispatch("RegistrationInfo")
            .expect("RegistrationInfo");
        reg.put_bstr("Author", "ElevatorManager").expect("Author");
        reg.put_bstr("Description", "test").expect("Description");
        let pri = def.get_dispatch("Principal").expect("Principal");
        let user = format!(
            "{}\\definitely_not_a_real_user",
            std::env::var("COMPUTERNAME").unwrap_or_default()
        );
        pri.put_bstr("UserId", &user).expect("UserId");
        pri.put_i4("LogonType", TASK_LOGON_PASSWORD)
            .expect("LogonType");
        pri.put_i4("RunLevel", TASK_RUNLEVEL_HIGHEST)
            .expect("RunLevel");
        let set = def.get_dispatch("Settings").expect("Settings");
        set.put_bool("AllowDemandStart", true)
            .expect("AllowDemandStart");
        set.put_bool("DisallowStartIfOnBatteries", false)
            .expect("DisallowStartIfOnBatteries");
        set.put_bool("StopIfGoingOnBatteries", false)
            .expect("StopIfGoingOnBatteries");
        set.put_bstr("ExecutionTimeLimit", "PT1M")
            .expect("ExecutionTimeLimit");
        set.put_i4("MultipleInstances", TASK_INSTANCES_IGNORE_NEW)
            .expect("MultipleInstances");
        set.put_bool("Enabled", true).expect("Enabled");
        let trg = def.get_dispatch("Triggers").expect("Triggers");
        trg.invoke("Clear", &[]).expect("Triggers.Clear");
        let acts = def.get_dispatch("Actions").expect("Actions");
        let av = acts
            .invoke("Create", &[Variant::i4(TASK_ACTION_EXEC)])
            .expect("Actions.Create");
        let act = Dispatch(av.as_dispatch().expect("action"));
        act.put_bstr("Path", r"C:\Windows\System32\notepad.exe")
            .expect("Path");
        act.put_bstr("Arguments", "").expect("Arguments");
        act.put_bstr("WorkingDirectory", r"C:\Windows")
            .expect("WorkingDirectory");
        let info = inspect_definition(&def).expect("read back definition");
        assert_eq!(info.logon, TASK_LOGON_PASSWORD);
        assert_eq!(info.path, r"C:\Windows\System32\notepad.exe");
    }
}

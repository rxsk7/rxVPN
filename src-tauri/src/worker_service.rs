//! On-demand, per-account SCM worker. Windows grants the account start/query only.
//! The elevated installer is separate from the worker's request protocol.
use crate::zapret_worker;
use rxvpn_core::winsys;
use std::{
    fs::File,
    io,
    os::windows::{
        io::{AsRawHandle, FromRawHandle},
        process::CommandExt,
    },
    path::Path,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST},
    System::{
        Services::*,
        Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    },
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn err() -> String {
    io::Error::last_os_error().to_string()
}
fn name(sid: &str) -> String {
    format!("rxvpn-v2-{sid}")
}
fn account() -> Result<String, String> {
    zapret_worker::account_sid().map_err(|e| e.to_string())
}
fn process(pid: u32) -> Result<File, String> {
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return Err(err());
    }
    Ok(unsafe { File::from_raw_handle(h) })
}

struct Service(SC_HANDLE);
impl Drop for Service {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}
fn open(sid: &str, access: u32) -> Result<Option<Service>, String> {
    let mgr = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if mgr.is_null() {
        return Err(err());
    }
    let mgr = Service(mgr);
    let h = unsafe { OpenServiceW(mgr.0, wide(&name(sid)).as_ptr(), access) };
    if !h.is_null() {
        return Ok(Some(Service(h)));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
        Ok(None)
    } else {
        Err(error.to_string())
    }
}
pub(super) fn installed() -> Result<bool, String> {
    Ok(open(&account()?, SERVICE_QUERY_STATUS)?.is_some())
}

fn image_command(exe: &Path, sid: &str) -> String {
    format!("\u{22}{}\u{22} --rxvpn-service {sid}", exe.display())
}
pub(super) fn start(id: &str, pid: u32, expected: &Path, allow_update: bool) -> Result<u32, String> {
    let sid = account()?;
    let h = open(&sid, SERVICE_START | SERVICE_QUERY_STATUS)?.ok_or("Service missing")?;
    use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};
    let image: String = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(format!(r"SYSTEM\CurrentControlSet\Services\{}", name(&sid)))
        .and_then(|k| k.get_value("ImagePath"))
        .map_err(|e| e.to_string())?;
    if !image.eq_ignore_ascii_case(&image_command(expected, &sid)) {
        if !allow_update {
            return Err(rxvpn_core::trs!("Службе rxVPN нужно обновление. Открой приложение, нажми «Подключить» и подтверди запрос Windows.").into());
        }
        elevate_setup("update")?;
    }
    let nonce = wide(id);
    let caller = wide(&pid.to_string());
    let args = [nonce.as_ptr(), caller.as_ptr()];
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if unsafe { StartServiceW(h.0, 2, args.as_ptr()) } != 0 {
            break;
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32)
            || Instant::now() >= deadline
        {
            return Err(e.to_string());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    loop {
        let mut st: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
        let mut needed = 0;
        if unsafe {
            QueryServiceStatusEx(
                h.0,
                SC_STATUS_PROCESS_INFO,
                (&mut st as *mut SERVICE_STATUS_PROCESS).cast(),
                std::mem::size_of_val(&st) as u32,
                &mut needed,
            )
        } == 0
        {
            return Err(err());
        }
        if st.dwCurrentState == SERVICE_RUNNING && st.dwProcessId != 0 {
            return Ok(st.dwProcessId);
        }
        if st.dwCurrentState == SERVICE_STOPPED
            || Instant::now() > deadline + Duration::from_secs(10)
        {
            return Err(format!("rxvpn service: {}", st.dwWin32ExitCode));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn sc(args: &[&str]) -> Result<(), String> {
    let exe = winsys::windows_exe(r"System32\sc.exe").ok_or("sc.exe")?;
    let result = std::process::Command::new(&exe)
        .current_dir(exe.parent().unwrap())
        .args(args)
        .creation_flags(0x08000000)
        .output()
        .map_err(|e| e.to_string())?;
    if result.status.success() {
        Ok(())
    } else {
        Err(format!("SCM: {}", result.status))
    }
}

fn configure(action: &str, caller: u32) -> Result<(), String> {
    let origin = process(caller)?;
    let sid = zapret_worker::process_sid(origin.as_raw_handle()).map_err(|e| e.to_string())?;
    let name = name(&sid);
    if action == "remove" {
        return sc(&["delete", &name]);
    }
    if action == "update" {
        let image = zapret_worker::protected_image()?;
        return sc(&["config", &name, "binPath=", &image_command(&image, &sid)]);
    }
    if action != "install" {
        return Err("Invalid action".into());
    }
    let image = zapret_worker::protected_image()?;
    sc(&[
        "create",
        &name,
        "binPath=",
        &image_command(&image, &sid),
        "start=",
        "demand",
        "DisplayName=",
        &format!("rxvpn TUN / zapret ({sid})"),
    ])?;
    // Deny remote network logons. Only administrators may configure or delete.
    let acl = format!("D:(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;LCRP;;;{sid})");
    if let Err(e) = sc(&["sdset", &name, &acl]) {
        let _ = sc(&["delete", &name]);
        return Err(e);
    }
    Ok(())
}

pub(super) fn setting(enabled: Option<bool>) -> Result<bool, String> {
    let current = installed()?;
    let Some(on) = enabled.filter(|v| *v != current) else {
        return Ok(current);
    };
    elevate_setup(if on { "install" } else { "remove" })?;
    Ok(on)
}

fn elevate_setup(action: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{
        System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE},
        UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW},
    };
    let path: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let params = wide(&format!(
        "--rxvpn-service-setup {action} {}",
        std::process::id()
    ));
    let verb = wide("runas");
    let mut launch: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    launch.cbSize = std::mem::size_of_val(&launch) as u32;
    launch.fMask = SEE_MASK_NOCLOSEPROCESS;
    launch.lpVerb = verb.as_ptr();
    launch.lpFile = path.as_ptr();
    launch.lpParameters = params.as_ptr();
    launch.nShow = 1;
    if unsafe { ShellExecuteExW(&mut launch) } == 0 || launch.hProcess.is_null() {
        return Err(err());
    }
    let child = unsafe { File::from_raw_handle(launch.hProcess) };
    let mut code = 0;
    if unsafe { WaitForSingleObject(child.as_raw_handle(), INFINITE) } != 0
        || unsafe { GetExitCodeProcess(child.as_raw_handle(), &mut code) } == 0
    {
        return Err(err());
    }
    if code != 0 {
        return Err(format!("SCM: {code}"));
    }
    Ok(())
}

unsafe extern "system" fn control(_: u32) {}
unsafe extern "system" fn service_main(argc: u32, argv: *mut *mut u16) {
    if argc != 3 || argv.is_null() {
        return;
    }
    let arguments = std::slice::from_raw_parts(argv, 3);
    let string = |p: *mut u16| -> Option<String> {
        if p.is_null() {
            return None;
        }
        let n = (0..256).find(|i| *p.add(*i) == 0)?;
        String::from_utf16(std::slice::from_raw_parts(p, n)).ok()
    };
    let Some(sid) = std::env::args().nth(2) else {
        return;
    };
    let handle = RegisterServiceCtrlHandlerW(wide(&name(&sid)).as_ptr(), Some(control));
    if handle.is_null() {
        return;
    }
    let mut status: SERVICE_STATUS = std::mem::zeroed();
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = SERVICE_RUNNING;
    SetServiceStatus(handle, &status);
    let result = (|| -> Result<(), String> {
        let id = string(arguments[1])
            .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or("nonce")?;
        let pid = string(arguments[2])
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or("pid")?;
        let caller = process(pid)?;
        if zapret_worker::process_sid(caller.as_raw_handle()).map_err(|e| e.to_string())? != sid {
            return Err("account mismatch".into());
        }
        zapret_worker::worker_body(&id, pid, true)
    })();
    status.dwCurrentState = SERVICE_STOPPED;
    status.dwWin32ExitCode = if result.is_ok() { 0 } else { 5 };
    SetServiceStatus(handle, &status);
}

pub(super) fn entry(args: &[String]) -> bool {
    if !matches!(
        args.get(1).map(String::as_str),
        Some("--rxvpn-service-setup" | "--rxvpn-service")
    ) {
        return false;
    }
    use windows_sys::Win32::System::LibraryLoader::{
        SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        std::process::exit(1);
    }
    match args.get(1).map(String::as_str) {
        Some("--rxvpn-service-setup") => {
            if !winsys::is_admin() || args.len() != 4 {
                std::process::exit(5);
            }
            let Ok(pid) = args[3].parse() else {
                std::process::exit(87);
            };
            if let Err(e) = configure(&args[2], pid) {
                winsys::message_box("rxvpn", &e);
                std::process::exit(1);
            }
        }
        Some("--rxvpn-service") if args.len() == 3 => {
            let mut service = wide(&name(&args[2]));
            let table = [
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: service.as_mut_ptr(),
                    lpServiceProc: Some(service_main),
                },
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: null_mut(),
                    lpServiceProc: None,
                },
            ];
            unsafe {
                StartServiceCtrlDispatcherW(table.as_ptr());
            }
        }
        _ => return false,
    }
    true
}

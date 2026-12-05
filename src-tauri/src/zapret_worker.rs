//! Architecture v2: elevated WinDivert worker and a bounded local protocol.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::IpAddr,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use crate::tun_worker::{TunProfile, TunState};
use rxvpn_core::{net, protect, runner, sysdns, tr, trs, winsys, xray, zapret};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, LocalFree, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, INVALID_HANDLE_VALUE,
    },
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SDDL_REVISION_1,
        },
        GetTokenInformation, TokenUser, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    },
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    },
    System::{
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        },
        LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32},
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId,
            GetNamedPipeClientSessionId, GetNamedPipeServerProcessId, GetNamedPipeServerSessionId,
            PeekNamedPipe, SetNamedPipeHandleState, PIPE_NOWAIT, PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_WAIT,
        },
        Threading::{
            GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
            PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};

const MAX_FRAME: usize = 12 * 1024 * 1024;
pub(crate) const FLAG: &str = "--zapret-worker-v2";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Request {
    Ready,
    Start {
        strategy: String,
        game_filter: bool,
        exclude: Option<Vec<IpAddr>>,
        iface: Option<u32>,
        hosts: Vec<String>,
        input: Option<zapret::StrategyInput>,
    },
    Status {
        run: u64,
    },
    Stop {
        run: u64,
    },
    DnsApply,
    DnsRefresh,
    DnsRestore,
    TunPrepare {
        kill_switch: bool,
        lists: bool,
        sidecar: bool,
    },
    TunStart(Box<TunProfile>),
    TunStatus {
        run: u64,
    },
    TunStop {
        run: u64,
    },
    TunRelease,
    TunProtected,
}

type Reply = Result<u64, String>;
pub(crate) type Client = Arc<Mutex<File>>;

pub(crate) fn tun_release(client: &Client) -> Result<(), String> {
    exchange(client, Request::TunRelease).map_err(|e| e.to_string())??;
    Ok(())
}

pub(crate) fn tun_prepare(
    client: &Client,
    kill_switch: bool,
    lists: bool,
    sidecar: bool,
) -> Result<(), String> {
    exchange(
        client,
        Request::TunPrepare {
            kill_switch,
            lists,
            sidecar,
        },
    )
    .map_err(|e| e.to_string())??;
    Ok(())
}

pub(crate) fn tun_protected(client: &Client) -> bool {
    matches!(exchange(client, Request::TunProtected), Ok(Ok(1)))
}

fn send<T: Serialize>(pipe: &mut File, value: &T) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    pipe.write_all(&(bytes.len() as u32).to_le_bytes())?;
    pipe.write_all(&bytes)
}

fn receive<T: DeserializeOwned>(pipe: &mut File) -> io::Result<T> {
    let mut length = [0; 4];
    pipe.read_exact(&mut length)?;
    let length = u32::from_le_bytes(length) as usize;
    if !(1..=MAX_FRAME).contains(&length) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; length];
    pipe.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn worker_path(root: &Path, bytes: &[u8]) -> PathBuf {
    root.join(format!("rxvpn-zapret-{}.exe", net::sha256_hex(bytes)))
}

fn pipe_name(id: &str) -> String {
    format!(r"\\.\pipe\rxvpn-zapret-v2-{id}")
}

fn process_path(pid: u32) -> io::Result<PathBuf> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut path = vec![0u16; 32768];
    let mut len = path.len() as u32;
    let found = unsafe { QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut len) };
    let result = if found == 0 {
        Err(io::Error::last_os_error())
    } else {
        use std::os::windows::ffi::OsStringExt;
        Ok(std::ffi::OsString::from_wide(&path[..len as usize]).into())
    };
    unsafe { CloseHandle(process) };
    result
}

pub(super) fn account_sid() -> io::Result<String> {
    process_sid(unsafe { GetCurrentProcess() })
}

pub(super) fn process_sid(process: windows_sys::Win32::Foundation::HANDLE) -> io::Result<String> {
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let guard = File::from_raw_handle(token);
        let mut len = 0;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut len);
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = vec![0usize; (len as usize).div_ceil(std::mem::size_of::<usize>())];
        if GetTokenInformation(
            guard.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            len,
            &mut len,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        let mut sid = null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut sid) == 0 {
            return Err(io::Error::last_os_error());
        }
        let len = (0..).find(|i| *sid.add(*i) == 0).unwrap();
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(sid, len));
        LocalFree(sid.cast());
        Ok(text)
    }
}

fn exchange(client: &Client, request: Request) -> io::Result<Reply> {
    let mut pipe = client.lock().unwrap_or_else(|e| e.into_inner());
    send(&mut pipe, &request)?;
    receive(&mut pipe)
}

pub(crate) enum DnsAction {
    Apply,
    Refresh,
    Restore,
}

pub(crate) fn dns(client: &Client, action: DnsAction) -> Result<(), String> {
    let request = match action {
        DnsAction::Apply => Request::DnsApply,
        DnsAction::Refresh => Request::DnsRefresh,
        DnsAction::Restore => Request::DnsRestore,
    };
    exchange(client, request).map_err(|e| e.to_string())??;
    Ok(())
}

fn same_session(pipe: &File) -> bool {
    let mut server = 0;
    let mut client = 0;
    unsafe {
        GetNamedPipeServerSessionId(pipe.as_raw_handle(), &mut server) != 0
            && GetNamedPipeClientSessionId(pipe.as_raw_handle(), &mut client) != 0
            && server == client
    }
}

pub(crate) fn ready(client: &Client) -> bool {
    matches!(exchange(client, Request::Ready), Ok(Ok(0)))
}

pub(crate) fn connect(service_only: bool) -> Result<Client, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    connect_to(&exe, service_only)
}

pub(super) fn connect_to(exe: &Path, service_only: bool) -> Result<Client, String> {
    let service = crate::worker_service::installed()?;
    if !service && service_only {
        return Err(trs!("Для автоподключения TUN и zapret установи службу в настройках rxVPN.").into());
    }
    if !service && !winsys::is_admin() && winsys::uac_enabled() == Some(false) {
        return Err(trs!("Windows не выдала права помощнику: UAC выключен, а окно rxvpn запущено с ограниченными правами. Для TUN и zapret включи UAC и перезагрузи Windows.").into());
    }
    let id: String = rxvpn_core::vps::plan::random(16)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let name: Vec<u16> = pipe_name(&id).encode_utf16().chain(Some(0)).collect();
    // Only this account and elevated local administrators may open the pipe.
    // No request is sent until the kernel reports the expected protected image.
    let sid = account_sid().map_err(|e| e.to_string())?;
    let acl: Vec<u16> = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            acl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error().to_string());
    }
    let attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let handle = unsafe {
        let handle = CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            16 * 1024,
            16 * 1024,
            0,
            &attrs,
        );
        let created = if handle == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(handle)
        };
        LocalFree(descriptor);
        created.map_err(|e| e.to_string())?
    };
    let pipe = unsafe { File::from_raw_handle(handle) };
    let root = protect::zapret_worker_dir().map_err(|e| e.to_string())?;
    // Keep the candidate open without write/delete sharing until the elevated
    // worker identifies itself. Reading bytes alone leaves a replacement race.
    let mut source = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(exe)
        .map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    source.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    let expected = worker_path(&root, &bytes);
    let root_lock = protect::lock_zapret_worker_dir(&root, false);
    let installed =
        root_lock.is_ok() && fs::read(&expected).is_ok_and(|candidate| candidate == bytes);
    let flags = format!("{FLAG} {id} {}", std::process::id());
    let service_pid = if service {
        Some(crate::worker_service::start(
            &id,
            std::process::id(),
            &expected,
            !service_only,
        )?)
    } else {
        winsys::run_as_admin_exe(if installed { &expected } else { exe }, &flags)?;
        None
    };
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        if unsafe { ConnectNamedPipe(pipe.as_raw_handle(), null_mut()) } != 0 {
            break;
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error().map(|x| x as u32) {
            Some(ERROR_PIPE_CONNECTED) => break,
            Some(ERROR_PIPE_LISTENING) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100))
            }
            _ => return Err(tr!("Повышенный процесс zapret не подключился: {error}")),
        }
    }
    let mut pid = 0;
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } == 0
        || !service_pid.map_or_else(
            || {
                same_session(&pipe)
                    && process_path(pid).is_ok_and(|path| {
                        path.to_string_lossy()
                            .eq_ignore_ascii_case(&expected.to_string_lossy())
                    })
            },
            |expected_pid| {
                let mut session = u32::MAX;
                expected_pid == pid
                    && unsafe { GetNamedPipeClientSessionId(pipe.as_raw_handle(), &mut session) }
                        != 0
                    && session == 0
            },
        )
    {
        return Err(trs!("Не удалось подтвердить личность повышенного процесса zapret.").into());
    }
    if unsafe { SetNamedPipeHandleState(pipe.as_raw_handle(), &PIPE_WAIT, null(), null()) } == 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    drop(source);
    Ok(Arc::new(Mutex::new(pipe)))
}

fn worker_job() -> io::Result<File> {
    unsafe {
        let handle = CreateJobObjectW(null(), null());
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = File::from_raw_handle(handle);
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            handle,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of_val(&info) as u32,
        ) == 0
            || AssignProcessToJobObject(handle, GetCurrentProcess()) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }
}

pub(super) fn protected_image() -> Result<PathBuf, String> {
    let bytes =
        fs::read(std::env::current_exe().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let root = protect::zapret_worker_dir().map_err(|e| e.to_string())?;
    let _lock = protect::lock_zapret_worker_dir(&root, true).map_err(|e| e.to_string())?;
    let expected = worker_path(&root, &bytes);
    install_image(&root, &expected, &bytes, &rxvpn_core::vps::plan::uuid_v4())?;
    Ok(expected)
}

fn install_image(root: &Path, expected: &Path, bytes: &[u8], id: &str) -> Result<(), String> {
    if !fs::read(expected).is_ok_and(|candidate| candidate == bytes) {
        let temporary = root.join(format!("install-{id}.tmp"));
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(|e| e.to_string())?;
        let written = out.write_all(&bytes).and_then(|_| out.sync_all());
        drop(out);
        let installed = written.and_then(|_| fs::rename(&temporary, expected));
        if let Err(error) = installed {
            let _ = fs::remove_file(&temporary);
            if !fs::read(expected).is_ok_and(|candidate| candidate == bytes) {
                return Err(error.to_string());
            }
        }
    }
    Ok(())
}

pub(super) fn worker_body(id: &str, caller: u32, service: bool) -> Result<(), String> {
    let current = std::env::current_exe().map_err(|e| e.to_string())?;
    let root = protect::zapret_worker_dir().map_err(|e| e.to_string())?;
    let _root_lock = protect::lock_zapret_worker_dir(&root, true).map_err(|e| e.to_string())?;
    let bytes = fs::read(&current).map_err(|e| e.to_string())?;
    let expected = worker_path(&root, &bytes);
    if !current
        .to_string_lossy()
        .eq_ignore_ascii_case(&expected.to_string_lossy())
    {
        install_image(&root, &expected, &bytes, id)?;
        std::process::Command::new(expected)
            .current_dir(&root)
            .args([FLAG, id, &caller.to_string()])
            .spawn()
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    let mut pipe = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        .open(pipe_name(id))
        .map_err(|e| e.to_string())?;
    let mut server = 0;
    if (!service && !same_session(&pipe))
        || unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server) } == 0
        || server != caller
    {
        return Err(trs!("Не удалось подтвердить сеанс rxvpn для zapret.").into());
    }
    // Join before spawning the engine so it inherits the job at creation time.
    let _job = worker_job().map_err(|e| e.to_string())?;
    use windows_sys::Win32::{
        Foundation::WAIT_OBJECT_0,
        System::Threading::{WaitForSingleObject, INFINITE, PROCESS_SYNCHRONIZE},
    };
    let origin = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, caller) };
    if origin.is_null() {
        return Err(io::Error::last_os_error().to_string());
    }
    let origin = unsafe { File::from_raw_handle(origin) };
    let dns = Arc::new(Mutex::new(DnsState::default()));
    let exit_dns = Arc::clone(&dns);
    let exit_root = root.clone();
    let tun = Arc::new(Mutex::new(TunState::default()));
    let exit_tun = Arc::clone(&tun);
    std::thread::spawn(move || {
        if unsafe { WaitForSingleObject(origin.as_raw_handle(), INFINITE) } == WAIT_OBJECT_0 {
            exit_tun
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .stop_on_pipe_loss();
            exit_dns
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .cleanup(&exit_root);
            std::process::exit(0);
        }
    });
    let mut running = None::<ZapretEngine>;
    let mut last_run = 0u64;
    while let Ok(request) = receive::<Request>(&mut pipe) {
        let mut tun = tun.lock().unwrap();
        let reply = (|| match request {
            Request::Ready => Ok(0),
            Request::Start {
                strategy,
                game_filter,
                exclude,
                iface,
                hosts,
                input,
            } => {
                if tun.protected() {
                    tun.reinject(None)?;
                }
                running.take();
                start(
                    &pipe,
                    &root,
                    &strategy,
                    game_filter,
                    exclude,
                    iface,
                    hosts,
                    input,
                )
                .and_then(|mut engine| {
                    tun.reinject(engine.reinject.as_ref())?;
                    last_run += 1;
                    engine.id = last_run;
                    running = Some(engine);
                    Ok(last_run)
                })
            }
            Request::Status { run } => {
                if let Some(engine) = running.as_mut().filter(|z| z.id == run) {
                    if engine.process.is_running() {
                        Ok(run)
                    } else {
                        running.take();
                        tun.reinject(None).map(|()| 0)
                    }
                } else {
                    Ok(0)
                }
            }
            Request::Stop { run } => {
                if running.as_ref().is_some_and(|engine| engine.id == run) {
                    let result = tun.reinject(None);
                    running.take();
                    result.map(|()| 0)
                } else {
                    Ok(0)
                }
            }
            Request::DnsApply | Request::DnsRefresh | Request::DnsRestore => {
                dns.lock().unwrap().handle(&root, request).map(|()| 0)
            }
            Request::TunPrepare {
                kill_switch,
                lists,
                sidecar,
            } => lock_session(&root).and_then(|()| {
                tun.prepare(&root, kill_switch, lists, sidecar)?;
                dns.lock()
                    .unwrap()
                    .handle(&root, Request::DnsRestore)
                    .map(|()| 0)
            }),
            Request::TunStart(profile) => lock_session(&root).and_then(|()| {
                last_run += 1;
                let reinject = running.as_ref().and_then(|z| z.reinject.as_ref());
                tun.start(&root, last_run, *profile, reinject)?;
                Ok(last_run)
            }),
            Request::TunStatus { run } => Ok(tun.status(run)),
            Request::TunStop { run } => {
                tun.stop(run);
                Ok(0)
            }
            Request::TunRelease => lock_session(&root).and_then(|()| tun.release().map(|()| 0)),
            Request::TunProtected => Ok(u64::from(tun.protected())),
        })();
        if send(&mut pipe, &reply).is_err() {
            break;
        }
    }
    dns.lock().unwrap().cleanup(&root);
    // A broken connection may mean the UI crashed. Leave the persistent
    // filters in place until the next explicit release or reconnect.
    tun.lock().unwrap().stop_on_pipe_loss();
    Ok(())
}

#[derive(Default)]
struct DnsState {
    owns_journal: bool,
    ifaces: Vec<(String, u32, Option<u32>)>,
}

fn dns_iface_key(iface: &sysdns::Iface) -> (String, u32, Option<u32>) {
    (iface.guid.to_ascii_lowercase(), iface.index, iface.v6_index)
}

impl DnsState {
    fn handle(&mut self, root: &Path, request: Request) -> Result<(), String> {
        lock_session(root)?;
        match request {
            Request::DnsRestore => {
                sysdns::restore(root)?;
                *self = Self::default();
            }
            Request::DnsApply => {
                sysdns::restore(root)?;
                self.ifaces.clear();
                let targets = sysdns::targets(xray::TUN_NAME, true)
                    .into_iter()
                    .map(sysdns::Iface::without_plaintext_fallback)
                    .collect();
                self.owns_journal = true;
                let saved = sysdns::apply(root, targets)?;
                self.ifaces = saved.ifaces.iter().map(dns_iface_key).collect();
            }
            Request::DnsRefresh => {
                if !self.owns_journal || !sysdns::pending(root) {
                    return Err(trs!("DoH: запись возврата DNS пропала").into());
                }
                let mut active = Vec::new();
                for iface in sysdns::targets(xray::TUN_NAME, true) {
                    let key = dns_iface_key(&iface);
                    if !self.ifaces.contains(&key) {
                        sysdns::add(root, iface.without_plaintext_fallback())?;
                    }
                    active.push(key);
                }
                self.ifaces = active;
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    fn cleanup(&mut self, root: &Path) {
        if self.owns_journal && sysdns::restore(root).is_ok() {
            *self = Self::default();
        }
    }
}

pub(crate) fn entry(args: &[String]) {
    let Some([id, caller]) = args.get(..2) else {
        return;
    };
    if !winsys::is_admin() || id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return;
    }
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        return;
    }
    let Ok(caller) = caller.parse::<u32>() else {
        return;
    };
    if let Err(error) = worker_body(id, caller, false) {
        winsys::message_box("rxvpn", &error);
    }
}

fn start(
    pipe: &File,
    root: &Path,
    strategy: &str,
    game_filter: bool,
    exclude: Option<Vec<IpAddr>>,
    iface: Option<u32>,
    hosts: Vec<String>,
    input: Option<zapret::StrategyInput>,
) -> Result<ZapretEngine, String> {
    if strategy.is_empty()
        || strategy.len() > 200
        || hosts.len() > 128
        || iface.is_some_and(|index| {
            exclude.is_none()
                || winsys::gateway_interface(xray::TUN_NAME) != Some(index)
                    && winsys::physical_interface(xray::TUN_NAME) != Some(index)
        })
        || exclude.as_ref().is_some_and(|ips| ips.len() > 256)
        || hosts.iter().any(|h| {
            h.len() > 253
                || !h
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        })
    {
        return Err(trs!("Недопустимые параметры стратегии zapret.").into());
    }
    lock_session(root)?;
    start_engine(
        pipe,
        root,
        strategy,
        game_filter,
        exclude,
        iface,
        hosts,
        input,
    )
}

struct ZapretEngine {
    id: u64,
    process: runner::EngineProcess,
    _lock: zapret::EngineLock,
    reinject: Option<rxvpn_core::killswitch::Reinject>,
}

fn lock_session(root: &Path) -> Result<(), String> {
    // This lock stays open for the process lifetime so two login sessions cannot
    // prepare the same files concurrently.
    static ENGINE_SESSION: Mutex<Option<File>> = Mutex::new(None);
    let mut session = ENGINE_SESSION.lock().unwrap();
    if session.is_none() {
        *session = Some(
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(root.join("engine.lock"))
                .map_err(|e| e.to_string())?,
        );
    }
    Ok(())
}

fn start_engine(
    pipe: &File,
    root: &Path,
    strategy: &str,
    game_filter: bool,
    exclude: Option<Vec<IpAddr>>,
    iface: Option<u32>,
    hosts: Vec<String>,
    input: Option<zapret::StrategyInput>,
) -> Result<ZapretEngine, String> {
    if let Some(name) = super::dpi_conflict() {
        return Err(tr!("Уже запущен {name} (другой zapret или GoodbyeDPI)."));
    }
    let run = root.join("run");
    let prepare = |dir: &Path, selected: &zapret::Strategy| match exclude {
        Some(exclude) => {
            zapret::prepare_hybrid(dir, selected, &run, &zapret::Hybrid { iface, exclude })
        }
        None => zapret::prepare(dir, selected, &run),
    };
    let args = if let Some(input) = input {
        let snapshot = root.join("custom-source");
        if snapshot.exists() {
            fs::remove_dir_all(&snapshot).map_err(|e| e.to_string())?;
        }
        let args = input
            .install(&snapshot, strategy, game_filter)
            .and_then(|selected| prepare(&snapshot, &selected));
        if snapshot.exists() {
            let _ = fs::remove_dir_all(&snapshot);
        }
        args?
    } else {
        let strategies = root.join("strategies");
        zapret::ensure_builtin(&strategies, super::unix_now())?;
        let scan = zapret::scan(&strategies, game_filter)?;
        let selected = scan
            .strategies
            .iter()
            .find(|candidate| candidate.name == strategy)
            .ok_or(trs!(
                "В повышенном процессе доступна только встроенная стратегия zapret."
            ))?;
        prepare(&strategies, selected)?
    };
    zapret::add_user_hosts(&run, &hosts);
    let engine = root.join("engine");
    if zapret::engine_check(&engine).is_err() {
        tauri::async_runtime::block_on(zapret::engine_download(&engine, None))?;
    }
    let (_, lock) = zapret::engine_lock(&engine)?;
    if unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error().to_string());
    }
    let process = runner::EngineProcess::start(
        &engine.join("winws.exe"),
        &args,
        &run,
        Duration::from_millis(1500),
        |_| {},
        || {},
    )?;
    let reinject = iface
        .and_then(winsys::iface_alias)
        .and_then(|alias| rxvpn_core::killswitch::interface_luid(&alias))
        .zip(zapret::wf_ports(&args))
        .map(|(luid, ports)| rxvpn_core::killswitch::Reinject {
            luid,
            tcp: ports.tcp,
            udp: ports.udp,
        });
    Ok(ZapretEngine {
        id: 0,
        process,
        _lock: lock,
        reinject,
    })
}

pub(crate) struct RemoteRun {
    client: Client,
    id: u64,
    alive: Arc<AtomicBool>,
    tun: bool,
}

impl RemoteRun {
    pub(crate) fn start(
        client: Client,
        strategy: String,
        game_filter: bool,
        exclude: Option<Vec<IpAddr>>,
        iface: Option<u32>,
        hosts: Vec<String>,
        input: Option<zapret::StrategyInput>,
        on_exit: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let id = exchange(
            &client,
            Request::Start {
                strategy,
                game_filter,
                exclude,
                iface,
                hosts,
                input,
            },
        )
        .map_err(|e| e.to_string())??;
        Ok(Self::watch(client, id, false, on_exit))
    }

    pub(crate) fn start_tun(
        client: Client,
        profile: TunProfile,
        on_exit: impl FnOnce() + Send + 'static,
    ) -> Result<Self, String> {
        let id = exchange(&client, Request::TunStart(Box::new(profile)))
            .map_err(|e| e.to_string())??;
        Ok(Self::watch(client, id, true, on_exit))
    }

    fn watch(client: Client, id: u64, tun: bool, on_exit: impl FnOnce() + Send + 'static) -> Self {
        let alive = Arc::new(AtomicBool::new(true));
        let watch = alive.clone();
        let pipe = client.clone();
        std::thread::spawn(move || {
            while watch.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(750));
                if watch.load(Ordering::SeqCst)
                    && !matches!(exchange(&pipe, if tun { Request::TunStatus { run: id } } else { Request::Status { run: id } }), Ok(Ok(value)) if value == id)
                    && watch.swap(false, Ordering::SeqCst)
                {
                    on_exit();
                    break;
                }
            }
        });
        Self {
            client,
            id,
            alive,
            tun,
        }
    }

    pub(crate) fn is_running(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    pub(crate) fn stop(&mut self) {
        if self.alive.swap(false, Ordering::SeqCst) {
            let request = if self.tun {
                Request::TunStop { run: self.id }
            } else {
                Request::Stop { run: self.id }
            };
            let _ = exchange(&self.client, request);
        }
    }
}

impl Drop for RemoteRun {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_requests_cannot_specify_adapter_or_address() {
        assert!(serde_json::from_str::<Request>(r#""DnsApply""#).is_ok());
        assert!(serde_json::from_str::<Request>(
            r#"{"DnsApply":{"adapter":12,"address":"192.0.2.53"}}"#
        )
        .is_err());
    }

    #[test]
    #[ignore = "requires a Windows Basic User token and UAC disabled"]
    fn restricted_worker_reports_unavailable_elevation() {
        assert!(!winsys::is_admin());
        assert_eq!(winsys::uac_enabled(), Some(false));
        let started = Instant::now();
        let result = connect_to(&std::env::current_exe().unwrap(), false);
        assert!(result.unwrap_err().contains("UAC"));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    #[ignore = "requires the packaged Windows exe and approval for its elevated worker"]
    fn packaged_worker_rejects_invalid_requests() {
        let exe = PathBuf::from(std::env::var_os("RXVPN_ARCH_V2_QA_EXE").unwrap());
        let client = connect_to(&exe, false).unwrap();
        assert!(ready(&client));
        assert!(matches!(
            exchange(&client, Request::DnsRefresh),
            Ok(Err(error)) if error == trs!("DoH: запись возврата DNS пропала")
        ));
        assert!(matches!(
            exchange(&client, Request::Status { run: 1 }),
            Ok(Ok(0))
        ));
        let invalid = Request::Start {
            strategy: String::new(),
            game_filter: false,
            exclude: None,
            iface: None,
            hosts: vec![],
            input: None,
        };
        assert!(matches!(exchange(&client, invalid), Ok(Err(error))
            if error == trs!("Недопустимые параметры стратегии zapret.")));
        let request = Request::Start {
            strategy: "qa-nonexistent-strategy".into(),
            game_filter: true,
            exclude: None,
            iface: None,
            hosts: vec![],
            input: None,
        };
        let result = exchange(&client, request);
        let conflict = super::super::dpi_conflict()
            .map(|name| tr!("Уже запущен {name} (другой zapret или GoodbyeDPI)."));
        assert!(
            matches!(&result, Ok(Err(error))
            if error == trs!("В повышенном процессе доступна только встроенная стратегия zapret.")
                || conflict.as_ref() == Some(error)),
            "{result:?}"
        );
    }
}

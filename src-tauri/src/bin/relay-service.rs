#![cfg_attr(windows, windows_subsystem = "windows")]
#[path = "../model.rs"] mod model;
#[path = "../config.rs"] mod config;
#[path = "../subscription.rs"] mod subscription;
#[path = "../engine.rs"] mod engine;
#[path = "../ipc.rs"] mod ipc;

#[cfg(not(windows))]
fn main() {}
#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--install") {
        if let Some(sid) = args.get(2) {
            if let Err(error) = windows::install(sid) { windows::show_error(&error); }
        }
    } else if let Err(error) = windows::dispatch() { windows::show_error(&error.to_string()); }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::{ffi::OsString, sync::Arc, time::Duration};
    use tokio::sync::{Mutex, watch};
    use windows_service::{define_windows_service, service::*, service_control_handler::{self, ServiceControlHandlerResult}, service_manager::*};
    define_windows_service!(ffi_service_main, service_main);
    pub fn dispatch() -> Result<(), windows_service::Error> {
        windows_service::service_dispatcher::start("RelayTunnel", ffi_service_main)
    }
    pub fn show_error(message: &str) {
        let text: Vec<u16> = message.encode_utf16().chain(Some(0)).collect();
        let title: Vec<u16> = "Relay".encode_utf16().chain(Some(0)).collect();
        unsafe { windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), 0x10); }
    }
    pub fn install(sid: &str) -> Result<(), String> {
        if !sid.starts_with("S-1-5-") || !sid.bytes().all(|c| c.is_ascii_digit() || c == b'S' || c == b'-') { return Err("Некорректный SID".into()); }
        let source = std::env::current_exe().map_err(|_| "Не найден установщик")?;
        let core = source.parent().unwrap().join("sing-box.exe");
        if !core.is_file() { return Err("Рядом со службой отсутствует sing-box.exe".into()); }
        let target = std::path::PathBuf::from(std::env::var_os("ProgramFiles").ok_or("Нет ProgramFiles")?).join("RelayTunnel");
        std::fs::create_dir_all(&target).map_err(|_| "Не удалось создать каталог службы")?;
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE).map_err(|_| "Нужны права администратора")?;
        if let Ok(service) = manager.open_service("RelayTunnel", ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE) {
            let state = service.query_status().map_err(|_| "Не удалось проверить службу")?.current_state;
            if state != ServiceState::Stopped && state != ServiceState::StopPending {
                service.stop().map_err(|_| "Не удалось остановить старую службу")?;
            }
            let mut stopped = false;
            for _ in 0..120 {
                if service.query_status().map_err(|_| "Не удалось проверить остановку службы")?.current_state == ServiceState::Stopped { stopped = true; break; }
                std::thread::sleep(Duration::from_millis(250));
            }
            if !stopped { return Err("Старая служба не остановилась за 30 секунд".into()); }
            service.delete().map_err(|_| "Не удалось обновить регистрацию службы")?;
        }
        let mut copied = false;
        for _ in 0..40 {
            if std::fs::copy(&source, target.join("relay-service.exe")).is_ok() { copied = true; break; }
            std::thread::sleep(Duration::from_millis(250));
        }
        if !copied { return Err("Не удалось заменить старую службу".into()); }
        std::fs::copy(core, target.join("sing-box.exe")).map_err(|_| "Не удалось установить ядро")?;
        let runtime = target.join("runtime");
        std::fs::create_dir_all(&runtime).map_err(|_| "Не удалось создать каталог конфигурации")?;
        let acl = std::process::Command::new("icacls.exe").arg(&runtime).args(["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"]).output().map_err(|_| "Ошибка прав каталога")?;
        if !acl.status.success() { return Err("Не удалось защитить конфигурацию".into()); }
        let info = ServiceInfo {
            name: "RelayTunnel".into(), display_name: "Relay Tunnel".into(), service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart, error_control: ServiceErrorControl::Normal,
            executable_path: target.join("relay-service.exe"), launch_arguments: vec![sid.into()],
            dependencies: vec![], account_name: None, account_password: None,
        };
        let mut created = None;
        for _ in 0..40 {
            if let Ok(service) = manager.create_service(&info, ServiceAccess::START) { created = Some(service); break; }
            std::thread::sleep(Duration::from_millis(250));
        }
        let service = created.ok_or("Не удалось зарегистрировать службу")?;
        service.start::<&str>(&[]).map_err(|_| "Не удалось запустить службу")?;
        Ok(())
    }
    fn service_main(_: Vec<OsString>) { let _ = run(); }
    fn run() -> Result<(), Box<dyn std::error::Error>> {
        let sid = std::env::args().nth(1).ok_or("Отсутствует SID")?;
        if !sid.starts_with("S-1-5-") || !sid.bytes().all(|c| c.is_ascii_digit() || c == b'S' || c == b'-') { return Err("Некорректный SID".into()); }
        let (stop_tx, stop_rx) = watch::channel(false);
        let handle = service_control_handler::register("RelayTunnel", move |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => { let _ = stop_tx.send(true); ServiceControlHandlerResult::NoError },
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;
        let status = |state, accepted| ServiceStatus { service_type: ServiceType::OWN_PROCESS, current_state: state, controls_accepted: accepted, exit_code: ServiceExitCode::Win32(0), checkpoint: 0, wait_hint: Duration::ZERO, process_id: None };
        handle.set_service_status(status(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN))?;
        let result = tokio::runtime::Runtime::new()?.block_on(serve(&sid, stop_rx));
        handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty()))?;
        result.map_err(Into::into)
    }
    fn pipe(sid: &str, first: bool) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, String> {
        use windows_sys::Win32::{Foundation::LocalFree, Security::{Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES}};
        let sddl: Vec<u16> = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})").encode_utf16().chain(Some(0)).collect();
        let mut descriptor = std::ptr::null_mut();
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut descriptor, std::ptr::null_mut()) } == 0 { return Err("Ошибка прав канала".into()); }
        let mut attributes = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: descriptor, bInheritHandle: 0 };
        let result = unsafe { tokio::net::windows::named_pipe::ServerOptions::new().first_pipe_instance(first).reject_remote_clients(true).create_with_security_attributes_raw(ipc::PIPE, &mut attributes as *mut _ as *mut _) };
        unsafe { LocalFree(descriptor); }
        result.map_err(|_| "Не удалось создать канал службы".into())
    }
    async fn serve(sid: &str, mut stop: watch::Receiver<bool>) -> Result<(), String> {
        let dir = std::env::current_exe().map_err(|_| "Нет пути службы")?.parent().unwrap().to_owned();
        engine::cleanup_tun().await;
        let _ = tokio::fs::remove_file(dir.join("runtime/session.json")).await;
        let engine = Arc::new(Mutex::new(engine::Engine::new(dir.join("sing-box.exe"), dir.join("runtime"))?));
        let snapshot = Arc::new(Mutex::new(engine.lock().await.status.clone()));
        let monitor_engine = engine.clone(); let monitor_snapshot = snapshot.clone(); let mut monitor_stop = stop.clone();
        let interrupt = Arc::new(tokio::sync::Notify::new());
        let wake = Arc::new(tokio::sync::Notify::new());
        let monitor_interrupt = interrupt.clone();
        let monitor_wake = wake.clone();
        let monitor = tokio::spawn(async move {
            loop {
                tokio::select! { _ = monitor_stop.changed() => break, _ = monitor_wake.notified() => {}, _ = tokio::time::sleep(Duration::from_secs(1)) => {} }
                let cancelled = monitor_interrupt.notified();
                let Ok(mut e) = monitor_engine.try_lock() else { continue; };
                e.tick(cancelled).await;
                *monitor_snapshot.lock().await = e.status.clone();
            }
        });
        let mut listener = pipe(sid, true)?;
        loop {
            tokio::select! { _ = stop.changed() => break, result = listener.connect() => { result.map_err(|_| "Ошибка подключения канала")?; } }
            let mut stream = listener; listener = pipe(sid, false)?;
            let e = engine.clone(); let state = snapshot.clone();
            let interrupt = interrupt.clone(); let wake = wake.clone();
            tokio::spawn(async move {
                let request = tokio::time::timeout(Duration::from_secs(10), ipc::read::<model::Request, _>(&mut stream)).await;
                let Ok(Ok(request)) = request else { return; };
                let error = match request {
                    model::Request::Status => None,
                    model::Request::Disconnect => {
                        interrupt.notify_waiters();
                        let mut engine = e.lock().await; engine.disconnect().await; *state.lock().await = engine.status.clone(); None
                    },
                    model::Request::Connect(plan) => {
                        state.lock().await.phase = "connecting".into();
                        let mut engine = e.lock().await;
                        let result = engine.connect(plan).await;
                        *state.lock().await = engine.status.clone();
                        if result.is_ok() { wake.notify_one(); }
                        result.err()
                    },
                };
                let reply = model::Reply { status: state.lock().await.clone(), error };
                let _ = ipc::write(&mut stream, &reply).await;
            });
        }
        monitor.abort(); let _ = monitor.await;
        engine.lock().await.disconnect().await;
        Ok(())
    }
}

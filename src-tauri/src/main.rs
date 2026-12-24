#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod config; mod engine; mod ipc; mod model; mod platform; mod store; mod subscription;
use model::*;
use serde_json::{json, Value};
use std::{path::PathBuf, sync::{Arc, atomic::{AtomicBool, Ordering}}, time::Duration};
use tauri::{Emitter, Manager};
use tokio::sync::Mutex;

struct AppState {
    data: Mutex<Data>, path: PathBuf, resources: PathBuf,
    logs: Mutex<Vec<(u64, String)>>, pending: AtomicBool, operation: Mutex<()>,
    status_changed: tokio::sync::Notify,
    testing: AtomicBool, quitting: AtomicBool,
}
impl AppState {
    async fn commit(&self, next: Data) -> Result<(), String> {
        store::save(&self.path, &next)?;
        *self.data.lock().await = next;
        self.pending.store(true, Ordering::Relaxed);
        Ok(())
    }
    async fn log(&self, message: String) {
        let mut logs = self.logs.lock().await;
        logs.push((now(), message));
        if logs.len() > 100 { logs.remove(0); }
    }
}
fn resources(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let root = app.path().resource_dir().map_err(|_| "Не найден каталог приложения")?;
    let bundled = root.join("resources");
    if bundled.join("sing-box.exe").exists() { return Ok(bundled); }
    let dev = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
    Ok(dev)
}
#[tauri::command]
async fn snapshot(state: tauri::State<'_, AppState>) -> Result<Value, String> {
    let d = state.data.lock().await;
    let subscriptions: Vec<Value> = d.subscriptions.iter().map(|s| json!({"id": s.id, "name": s.name, "updated_at": s.updated_at, "import": s.import, "count": d.servers.iter().filter(|server| server.subscription_id == s.id).count()})).collect();
    let servers: Vec<Value> = d.servers.iter().map(|s| json!({"id": s.id, "subscription_id": s.subscription_id, "name": s.name, "protocol": s.protocol, "latency_ms": s.latency_ms, "speed_mbps": s.speed_mbps, "available": s.available, "last_error": s.last_error})).collect();
    Ok(json!({"subscriptions": subscriptions, "servers": servers, "rules": d.rules, "settings": d.settings, "pending": state.pending.load(Ordering::Relaxed), "testing": state.testing.load(Ordering::Relaxed)}))
}
async fn refresh(state: &AppState, id: String) -> Result<ImportReport, String> {
    let current = state.data.lock().await.subscriptions.iter().find(|s| s.id == id).cloned().ok_or("Подписка не найдена")?;
    let (mut incoming, report) = subscription::fetch(&current.url, &id).await?;
    let _guard = state.operation.lock().await;
    let mut next = state.data.lock().await.clone();
    let sub = next.subscriptions.iter_mut().find(|s| s.id == id).ok_or("Подписка удалена")?;
    sub.updated_at = now();
    sub.import = report.clone();
    // IDs include the subscription and outbound configuration, excluding the display name.
    for server in &mut incoming {
        if let Some(previous) = next.servers.iter().find(|s| s.id == server.id) {
            server.available = previous.available;
            server.latency_ms = previous.latency_ms;
            server.speed_mbps = previous.speed_mbps;
            server.last_error.clone_from(&previous.last_error);
        }
    }
    next.servers.retain(|s| s.subscription_id != id); next.servers.extend(incoming);
    if next.settings.selected != "auto" && !next.servers.iter().any(|s| s.id == next.settings.selected) { next.settings.selected = "auto".into(); }
    state.commit(next).await?;
    state.log(format!("Подписка обновлена: {}, пропущено: {}", report.added, report.skipped)).await;
    for (reason, count) in &report.reasons { state.log(format!("{reason}: {count}")).await; }
    Ok(report)
}
#[tauri::command]
async fn add_subscription(state: tauri::State<'_, AppState>, name: String, url: String) -> Result<ImportReport, String> {
    let name = name.trim(); let url = url.trim();
    if name.is_empty() || name.len() > 120 { return Err("Введите название подписки".into()); }
    let id = uuid::Uuid::new_v4().to_string();
    let (servers, report) = subscription::fetch(url, &id).await?;
    let _guard = state.operation.lock().await;
    let mut next = state.data.lock().await.clone();
    if next.subscriptions.iter().any(|s| s.url == url) { return Err("Подписка уже добавлена".into()); }
    next.subscriptions.push(Subscription { id, name: name.into(), url: url.into(), updated_at: now(), import: report.clone() });
    next.servers.extend(servers); state.commit(next).await?;
    state.log(format!("Подписка добавлена: {}, пропущено: {}", report.added, report.skipped)).await;
    for (reason, count) in &report.reasons { state.log(format!("{reason}: {count}")).await; }
    Ok(report)
}
#[tauri::command]
async fn update_subscription(state: tauri::State<'_, AppState>, id: String) -> Result<ImportReport, String> { refresh(&state, id).await }
#[tauri::command]
async fn edit_subscription(state: tauri::State<'_, AppState>, id: String, name: Option<String>, remove: bool) -> Result<(), String> {
    let _guard = state.operation.lock().await;
    let mut next = state.data.lock().await.clone();
    if remove {
        next.subscriptions.retain(|s| s.id != id); next.servers.retain(|s| s.subscription_id != id);
        if !next.servers.iter().any(|s| s.id == next.settings.selected) { next.settings.selected = "auto".into(); }
    } else {
        let name = name.unwrap_or_default(); let name = name.trim();
        if name.is_empty() || name.len() > 120 { return Err("Введите название".into()); }
        next.subscriptions.iter_mut().find(|s| s.id == id).ok_or("Подписка не найдена")?.name = name.into();
    }
    state.commit(next).await
}
#[tauri::command]
async fn running_applications() -> Result<Vec<RunningApplication>, String> {
    let script = r#"
        [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
        $session = (Get-Process -Id $PID).SessionId
        $apps = @(Get-Process -ErrorAction Stop | Where-Object {
            $_.SessionId -eq $session -and $_.MainWindowHandle -ne 0 -and $_.Path -like '*.exe'
        } | Sort-Object Path -Unique | ForEach-Object {
            $name = $_.Product
            if (!$name) { $name = $_.ProcessName }
            [PSCustomObject]@{ name = $name; path = $_.Path }
        } | Sort-Object name)
        ConvertTo-Json -InputObject $apps -Compress
    "#;
    let mut command = engine::command(std::path::Path::new("powershell.exe"));
    command.args(["-NoProfile", "-NonInteractive", "-Command", script])
        .stdout(std::process::Stdio::piped());
    let error = "Не удалось получить список приложений";
    let output = tokio::time::timeout(Duration::from_secs(10), command.output()).await
        .map_err(|_| error)?.map_err(|_| error)?;
    if !output.status.success() { return Err(error.into()); }
    serde_json::from_slice(&output.stdout).map_err(|_| error.into())
}
#[derive(serde::Serialize, serde::Deserialize)]
struct RunningApplication { name: String, path: String }
#[tauri::command]
async fn page_html(address: String) -> Result<(String, String), String> {
    let allowed = |url: &url::Url| {
        matches!(url.scheme(), "http" | "https") && url.username().is_empty()
            && url.password().is_none() && url.domain().is_some_and(|host| host.contains('.'))
    };
    let url = url::Url::parse(&address).map_err(|_| "Проверьте ссылку.")?;
    if !allowed(&url) { return Err("Введите домен или HTTP(S)-ссылку без логина и пароля.".into()); }
    let error = "Не удалось загрузить страницу. Попробуйте импорт HAR.";
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= 5 || !allowed(attempt.url()) {
                attempt.stop()
            } else { attempt.follow() }
        }))
        .build().map_err(|_| error)?;
    let mut response = client.get(url).header("Accept", "text/html").send().await.map_err(|_| error)?;
    if !response.status().is_success() {
        return Err(format!("Страница вернула HTTP {}. Попробуйте импорт HAR.", response.status()));
    }
    if !response.headers().get("content-type").and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/html") || v.starts_with("application/xhtml+xml")) {
        return Err("Ссылка ведёт не на HTML-страницу.".into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| error)? {
        if body.len() + chunk.len() > 2 * 1024 * 1024 {
            return Err("HTML больше 2 МБ. Используйте HAR.".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok((response.url().to_string(), String::from_utf8_lossy(&body).into_owned()))
}

#[tauri::command]
async fn choose_application(window: tauri::WebviewWindow) -> Result<Option<String>, String> {
    let file = rfd::AsyncFileDialog::new()
        .set_parent(&window)
        .set_title("Выберите приложение")
        .add_filter("Приложения", &["exe"])
        .pick_file().await;
    file.map(|file| file.path().to_str().map(str::to_owned)
        .ok_or_else(|| "Не удалось прочитать путь к приложению".to_string())).transpose()
}
#[tauri::command]
fn check_rule(rule: Rule) -> Result<(), String> { validate_rule(&rule) }
#[tauri::command]
async fn save_rules(state: tauri::State<'_, AppState>, rules: Vec<Rule>, mode: String) -> Result<(), String> {
    if !["all", "selected"].contains(&mode.as_str()) { return Err("Некорректный режим".into()); }
    if rules.len() > 2000 { return Err("Слишком много правил".into()); }
    for rule in &rules { validate_rule(rule)?; }
    let _guard = state.operation.lock().await;
    let mut next = state.data.lock().await.clone(); next.settings.route_mode = mode; next.rules = rules; state.commit(next).await
}
#[tauri::command]
async fn save_settings(state: tauri::State<'_, AppState>, settings: Settings) -> Result<(), String> {
    if !["all", "selected"].contains(&settings.route_mode.as_str()) || !(1..=168).contains(&settings.refresh_hours) { return Err("Некорректные настройки".into()); }
    let _guard = state.operation.lock().await;
    let mut next = state.data.lock().await.clone();
    if settings.selected != "auto" && !next.servers.iter().any(|s| s.id == settings.selected) { return Err("Сервер не найден".into()); }
    let changed_start = settings.auto_start != next.settings.auto_start;
    if changed_start { platform::autostart(settings.auto_start)?; }
    let previous = next.settings.auto_start;
    let reconnect = settings.selected != next.settings.selected || settings.route_mode != next.settings.route_mode
        || settings.checks_via_vpn != next.settings.checks_via_vpn
        || settings.dns_ipv4_only != next.settings.dns_ipv4_only;
    next.settings = settings;
    if let Err(error) = store::save(&state.path, &next) { if changed_start { let _ = platform::autostart(previous); } return Err(error); }
    *state.data.lock().await = next;
    if reconnect { state.pending.store(true, Ordering::Relaxed); }
    Ok(())
}
fn icon(phase: &str) -> tauri::image::Image<'static> {
    let color = match phase { "connected" => [48, 190, 134], "connecting" | "reconnecting" => [238, 177, 67], "error" => [232, 86, 86], _ => [139, 145, 159] };
    let mut rgba = vec![0u8; 32 * 32 * 4];
    for y in 0..32i32 { for x in 0..32i32 {
        let moon = (x - 15).pow(2) + (y - 16).pow(2) <= 14 * 14
            && (x - 22).pow(2) + (y - 10).pow(2) > 12 * 12;
        let star = (x - 23).abs() * 5 + (y - 10).abs() * 4 <= 20;
        if moon || star {
            let offset = ((y * 32 + x) * 4) as usize; rgba[offset..offset + 3].copy_from_slice(&color); rgba[offset + 3] = 255;
        }
    } }
    tauri::image::Image::new_owned(rgba, 32, 32)
}
fn show(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        if window.is_minimized().unwrap_or(false) { let _ = window.unminimize(); }
        let _ = window.set_focus();
        #[cfg(windows)]
        if let Ok(hwnd) = window.hwnd() {
            unsafe { windows_sys::Win32::UI::WindowsAndMessaging::SetForegroundWindow(hwnd.0 as _); }
        }
    }
}
fn toggle_label(status: &Status) -> &'static str {
    if matches!(status.phase.as_str(), "connected" | "connecting" | "reconnecting") { "Отключить" } else { "Подключить" }
}
fn tray_menu(app: &tauri::AppHandle, status: &Status, data: &Data) -> tauri::Result<(tauri::menu::Menu<tauri::Wry>, tauri::menu::MenuItem<tauri::Wry>)> {
    use tauri::menu::{Menu, MenuItem, CheckMenuItem, Submenu};
    let menu = Menu::new(app)?;
    menu.append(&MenuItem::with_id(app, "open", "Открыть", true, None::<&str>)?)?;
    let toggle = MenuItem::with_id(app, "toggle", toggle_label(status), true, None::<&str>)?;
    menu.append(&toggle)?;
    let servers = Submenu::new(app, "Сервер", true)?;
    servers.append(&CheckMenuItem::with_id(app, "server:auto", "Автовыбор", true, data.settings.selected == "auto", None::<&str>)?)?;
    for sub in &data.subscriptions {
        let group = Submenu::new(app, &sub.name, true)?;
        for server in data.servers.iter().filter(|s| s.subscription_id == sub.id) {
            group.append(&CheckMenuItem::with_id(app, format!("server:{}", server.id), &server.name, true, server.id == data.settings.selected, None::<&str>)?)?;
        }
        servers.append(&group)?;
    }
    menu.append(&servers)?;
    menu.append(&MenuItem::with_id(app, "quit", "Выйти", true, None::<&str>)?)?;
    Ok((menu, toggle))
}
async fn connection(app: &tauri::AppHandle, enabled: bool) -> Result<Status, String> {
    let state = app.state::<AppState>();
    if enabled && ipc::call(Request::Status).await?.version != env!("CARGO_PKG_VERSION") {
        return Err("Обновите службу Nyx".into());
    }
    let request = if enabled {
        let d = state.data.lock().await; let mut plan = Plan::from(&*d);
        let app_path = std::env::current_exe().map_err(|_| "Не найден путь Nyx")?;
        plan.check_paths = [app_path, state.resources.join("sing-box.exe")]
            .iter().map(|path| path.to_string_lossy().trim_start_matches(r"\\?\").to_owned()).collect();
        Request::Connect(plan)
    } else { Request::Disconnect };
    let result = ipc::call(request).await;
    state.status_changed.notify_one();
    match &result {
        Ok(_) => { state.pending.store(false, Ordering::Relaxed); state.log(if enabled { "Подключено" } else { "Отключено" }.into()).await; },
        Err(error) => state.log(error.clone()).await,
    }
    result
}
#[tauri::command]
async fn set_connection(app: tauri::AppHandle, enabled: bool) -> Result<Status, String> { connection(&app, enabled).await }
#[tauri::command]
async fn install_service(app: tauri::AppHandle) -> Result<(), String> { platform::install_service(&app.state::<AppState>().resources.join("relay-service.exe")) }
#[tauri::command]
async fn get_logs(state: tauri::State<'_, AppState>) -> Result<Value, String> { Ok(json!(*state.logs.lock().await)) }
#[tauri::command]
async fn test_servers(app: tauri::AppHandle, ids: Vec<String>, speed: bool) -> Result<(), String> {
    let state = app.state::<AppState>();
    if !state.resources.join("sing-box.exe").is_file() { return Err("Не найден sing-box.exe".into()); }
    if state.testing.swap(true, Ordering::SeqCst) { return Err("Проверка уже выполняется".into()); }
    let result = async {
        let servers: Vec<Server> = state.data.lock().await.servers.iter().filter(|s| ids.contains(&s.id)).cloned().collect();
        let semaphore = Arc::new(tokio::sync::Semaphore::new(if speed { 1 } else { 4 }));
        let mut jobs = tokio::task::JoinSet::new();
        for server in servers {
            let sem = semaphore.clone(); let handle = app.clone();
            jobs.spawn(async move {
                let _permit = sem.acquire().await.map_err(|_| "Проверка отменена")?;
                let state = handle.state::<AppState>();
                let id = server.id.clone();
                let dir = state.path.parent().unwrap().join("probes").join(uuid::Uuid::new_v4().to_string());
                let result = engine::probe(state.resources.join("sing-box.exe"), dir, server, speed).await;
                let mut startup_error = None;
                let _guard = state.operation.lock().await;
                let mut next = state.data.lock().await.clone();
                if let Some(s) = next.servers.iter_mut().find(|s| s.id == id) {
                    match result {
                        Ok((latency, bandwidth)) => {
                            s.available = Some(true); s.last_error = None; s.latency_ms = Some(latency); if speed { s.speed_mbps = bandwidth; }
                            if speed && bandwidth.is_none() { state.log("Сервер доступен; измерить скорость не удалось".into()).await; let _ = handle.emit("operation-error", "Сервер доступен; измерить скорость не удалось"); }
                        },
                        Err(engine::EngineError::Network(error)) => { s.available = Some(false); s.last_error = Some(error); s.latency_ms = None; if speed { s.speed_mbps = None; } },
                        Err(engine::EngineError::Startup(error)) => {
                            s.available = None; s.latency_ms = None; s.speed_mbps = None;
                            s.last_error = Some(error.clone()); startup_error = Some(error);
                        },
                    }
                    store::save(&state.path, &next)?; *state.data.lock().await = next;
                }
                let _ = handle.emit("data-changed", ());
                if let Some(error) = startup_error { state.log(error.clone()).await; return Err(error); }
                Ok::<(), String>(())
            });
        }
        let mut error = None;
        while let Some(result) = jobs.join_next().await { match result { Ok(Ok(())) => {}, Ok(Err(e)) => error = Some(e), Err(_) => error = Some("Проверка прервана".into()) } }
        if let Some(error) = error { return Err(error); }
        Ok(())
    }.await;
    state.testing.store(false, Ordering::SeqCst);
    let _ = app.emit("data-changed", ());
    result
}
fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| show(app)))
        .invoke_handler(tauri::generate_handler![snapshot, add_subscription, update_subscription, edit_subscription, running_applications, choose_application, page_html, check_rule, save_rules, save_settings, set_connection, install_service, get_logs, test_servers])
        .on_window_event(|window, event| { if let tauri::WindowEvent::CloseRequested { api, .. } = event { api.prevent_close(); let _ = window.hide(); } })
        .setup(|app| {
            let dir = app.path().app_local_data_dir()?;
            std::fs::create_dir_all(&dir)?;
            let path = dir.join("settings.dat");
            let (mut data, error) = match store::load(&path) { Ok(data) => (data, None), Err(e) => (Data::default(), Some(e)) };
            // Never replace an unreadable settings file with an empty configuration.
            if let Some(error) = error { return Err(std::io::Error::other(error).into()); }
            if !data.settings.dns_ipv4_only && std::env::args_os().any(|arg| arg == "--dns-ipv4-only") {
                data.settings.dns_ipv4_only = true;
                store::save(&path, &data).map_err(std::io::Error::other)?;
            }
            let res = resources(app.handle()).map_err(std::io::Error::other)?;
            let auto_connect = data.settings.auto_connect || std::env::args_os().any(|arg| arg == "--connect");
            app.manage(AppState { data: Mutex::new(data), path, resources: res, logs: Mutex::new(vec![]), pending: AtomicBool::new(false), operation: Mutex::new(()), status_changed: tokio::sync::Notify::new(), testing: AtomicBool::new(false), quitting: AtomicBool::new(false) });
            let (menu, mut toggle) = tauri::async_runtime::block_on(async { tray_menu(app.handle(), &Status::default(), &*app.state::<AppState>().data.lock().await) })?;
            tauri::tray::TrayIconBuilder::with_id("relay").icon(icon("disconnected")).tooltip("Nyx · Отключено").menu(&menu).show_menu_on_left_click(false)
                .on_tray_icon_event(|tray, event| { if let tauri::tray::TrayIconEvent::Click { button: tauri::tray::MouseButton::Left, button_state: tauri::tray::MouseButtonState::Up, .. } = event { show(tray.app_handle()); } })
                .on_menu_event(|app, event| { match event.id.as_ref() {
                    "open" => show(app),
                    "toggle" => { let app = app.clone(); tauri::async_runtime::spawn(async move {
                        let connected = ipc::call(Request::Status).await.map(|s| ["connected", "connecting", "reconnecting"].contains(&s.phase.as_str())).unwrap_or(false);
                        if let Err(error) = connection(&app, !connected).await { let _ = app.emit("operation-error", error); show(&app); }
                    }); },
                    id if id.starts_with("server:") => {
                        let id = id.trim_start_matches("server:").to_owned();
                        let app = app.clone(); tauri::async_runtime::spawn(async move {
                            let result = async {
                                let mut settings = app.state::<AppState>().data.lock().await.settings.clone(); settings.selected = id;
                                save_settings(app.state::<AppState>(), settings).await?;
                                let status = ipc::call(Request::Status).await.ok();
                                if status.map(|s| ["connected", "connecting", "reconnecting"].contains(&s.phase.as_str())).unwrap_or(false) { connection(&app, true).await?; }
                                let _ = app.emit("data-changed", ());
                                Ok::<(), String>(())
                            }.await;
                            if let Err(error) = result { let _ = app.emit("operation-error", error); show(&app); }
                        });
                    },
                    "quit" => { let app = app.clone(); tauri::async_runtime::spawn(async move {
                        let state = app.state::<AppState>();
                        if state.quitting.swap(true, Ordering::SeqCst) { return; }
                        if let Err(error) = ipc::call(Request::Disconnect).await {
                            if error != "Служба Nyx недоступна" {
                                state.quitting.store(false, Ordering::SeqCst); let _ = app.emit("operation-error", error); show(&app); return;
                            }
                        }
                        app.exit(0);
                    }); },
                    _ => {}
                } }).build(app)?;
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                if auto_connect {
                    for _ in 0..30 {
                        if ipc::call(Request::Status).await.is_ok() { break; }
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    if let Err(e) = connection(&handle, true).await { handle.state::<AppState>().log(e).await; }
                }
                let mut previous = Status::default();
                let mut menu_key = String::new();
                loop {
                    let status = ipc::call(Request::Status).await.unwrap_or_else(|_| Status { phase: "disconnected".into(), service_ready: false, ..Status::default() });
                    let _ = handle.emit("status", &status);
                    if toggle_label(&status) != toggle_label(&previous) {
                        let _ = toggle.set_text(toggle_label(&status));
                    }
                    {
                        let state = handle.state::<AppState>(); let data = state.data.lock().await;
                        let key = format!("{}:{}:{}", data.settings.selected, data.subscriptions.iter().map(|s| format!("{}:{}", s.id, s.name)).collect::<Vec<_>>().join("|"), data.servers.iter().map(|s| format!("{}:{}", s.id, s.name)).collect::<Vec<_>>().join("|"));
                        if menu_key != key {
                            if let (Some(tray), Ok((menu, item))) = (handle.tray_by_id("relay"), tray_menu(&handle, &status, &data)) {
                                if tray.set_menu(Some(menu)).is_ok() { toggle = item; menu_key = key; }
                            }
                        }
                    }
                    if status != previous {
                        let label = match status.phase.as_str() { "connected" => "Подключено", "connecting" => "Подключение", "reconnecting" => "Переподключение", "error" => "Ошибка", _ => "Отключено" };
                        let server = { let state = handle.state::<AppState>(); let data = state.data.lock().await; data.servers.iter().find(|s| Some(&s.id) == status.server.as_ref()).map(|s| s.name.clone()).unwrap_or_default() };
                        if let Some(tray) = handle.tray_by_id("relay") { let _ = tray.set_icon(Some(icon(&status.phase))); let _ = tray.set_tooltip(Some(format!("Nyx · {label}{}", if server.is_empty() { String::new() } else { format!(" · {server}") }))); }
                        if let Some(error) = &status.error { if previous.error.as_ref() != Some(error) { handle.state::<AppState>().log(error.clone()).await; } }
                        previous = status.clone();
                    }
                    let interval = if status.phase == "connecting" { 150 } else { 1000 };
                    let state = handle.state::<AppState>();
                    tokio::select! {
                        _ = state.status_changed.notified() => {},
                        _ = tokio::time::sleep(Duration::from_millis(interval)) => {},
                    }
                }
            });
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    let state = handle.state::<AppState>();
                    let due = { let d = state.data.lock().await; d.subscriptions.iter().filter(|s| now().saturating_sub(s.updated_at) >= d.settings.refresh_hours * 3600).map(|s| s.id.clone()).collect::<Vec<_>>() };
                    for id in due { if let Err(error) = refresh(&state, id).await { state.log(error).await; } }
                    let _ = handle.emit("data-changed", ());
                }
            });
            Ok(())
        })
        .run(tauri::generate_context!()).expect("Не удалось запустить Nyx");
}

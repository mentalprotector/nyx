use crate::{config, model::*};
use serde_json::{json, Value};
use std::{collections::{HashMap, VecDeque}, path::PathBuf, process::Stdio, sync::Arc, time::{Duration, Instant}};
use tokio::{io::AsyncReadExt, process::{Child, Command}, sync::Mutex, task::{JoinHandle, JoinSet}, time::{sleep, timeout}};

#[derive(Debug)]
pub enum EngineError { Startup(String), Network(String) }
impl From<String> for EngineError { fn from(value: String) -> Self { Self::Startup(value) } }
impl From<&str> for EngineError { fn from(value: &str) -> Self { Self::Startup(value.into()) } }
impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self { Self::Startup(message) | Self::Network(message) => f.write_str(message) }
    }
}

fn redact(message: &str, plan: &Plan) -> String {
    fn values(value: &Value, output: &mut Vec<String>) {
        match value {
            Value::Object(fields) => for (key, value) in fields {
                if ["uuid", "password", "public_key", "short_id"].contains(&key.as_str()) || key.eq_ignore_ascii_case("authorization") {
                    if let Some(secret) = value.as_str().filter(|v| !v.is_empty()) { output.push(secret.to_owned()); }
                } else { values(value, output); }
            },
            Value::Array(items) => for value in items { values(value, output); },
            _ => {},
        }
    }
    let mut secrets = vec![];
    for server in &plan.servers { values(&server.outbound, &mut secrets); }
    secrets.sort_by_key(|v| std::cmp::Reverse(v.len()));
    let mut clean = message.to_owned();
    for secret in secrets {
        let encoded = serde_json::to_string(&secret).unwrap_or_default();
        clean = clean.replace(&secret, "[скрыто]");
        if encoded.len() > 2 { clean = clean.replace(&encoded[1..encoded.len() - 1], "[скрыто]"); }
    }
    clean.chars().filter(|c| !c.is_control() || *c == '\n').take(2000).collect()
}

const PROBE_URLS: [&str; 3] = [
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/",
    "https://www.google.com/generate_204",
];
const PROBE_HTTP_URLS: [&str; 1] = ["http://connectivitycheck.platform.hicloud.com/generate_204"];
const PROBE_TIMEOUT_MS: &str = "8000";
fn port() -> Result<u16, String> {
    std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map(|a| a.port()).map_err(|_| "Нет свободного порта".into())
}
pub fn command(path: &std::path::Path) -> Command {
    let mut c = Command::new(path);
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true);
    #[cfg(windows)] c.creation_flags(0x08000000);
    c
}
pub struct Engine {
    pub status: Status,
    core: PathBuf, directory: PathBuf, child: Option<Child>, plan: Option<Plan>,
    client: reqwest::Client, api: u16, secret: String, wanted: bool,
    failures: u32, retry_at: u64, health_failures: u32, fallback_offset: usize,
    owns_tun: bool, validation_pending: bool, health_check_at: Instant,
    stderr: Arc<Mutex<VecDeque<u8>>>, stderr_task: Option<JoinHandle<()>>,
    #[cfg(windows)] job: Option<WinJob>,
}
impl Engine {
    pub fn new(core: PathBuf, directory: PathBuf) -> Result<Self, String> {
        let client = reqwest::Client::builder().no_proxy().connect_timeout(Duration::from_secs(2)).timeout(Duration::from_secs(5)).build().map_err(|_| "Ошибка HTTP-клиента")?;
        Ok(Self { core, directory, child: None, plan: None, client, api: 0, secret: String::new(), wanted: false, failures: 0, retry_at: 0, health_failures: 0, fallback_offset: 0, owns_tun: false, validation_pending: false, health_check_at: Instant::now(), stderr: Arc::new(Mutex::new(VecDeque::new())), stderr_task: None, #[cfg(windows)] job: None, status: Status { phase: "disconnected".into(), service_ready: true, version: env!("CARGO_PKG_VERSION").into(), ..Status::default() } })
    }
    async fn api_get(&self, path: &str) -> Result<Value, String> {
        self.client.get(format!("http://127.0.0.1:{}{path}", self.api)).bearer_auth(&self.secret).send().await.map_err(|_| "Ядро не отвечает")?.error_for_status().map_err(|_| "Ошибка API ядра")?.json().await.map_err(|_| "Ошибка ответа ядра".into())
    }
    async fn select(&self, id: &str) -> Result<(), String> {
        self.client.put(format!("http://127.0.0.1:{}/proxies/proxy", self.api)).bearer_auth(&self.secret).json(&json!({"name": id})).send().await.map_err(|_| "Ошибка выбора сервера")?.error_for_status().map_err(|_| "Сервер не выбран")?;
        Ok(())
    }
    async fn delay(&self, id: &str) -> Result<u64, String> {
        let endpoint = format!("http://127.0.0.1:{}/proxies/{id}/delay", self.api);
        let mut last_status = None;
        for url in PROBE_URLS {
            let response = self.client.get(&endpoint).timeout(Duration::from_secs(10)).bearer_auth(&self.secret).query(&[("url", url), ("timeout", PROBE_TIMEOUT_MS)]).send().await.map_err(|error| format!("Сервер не отвечает: {}", error.without_url()))?;
            if response.status().is_success() {
                let result: Value = response.json().await.map_err(|error| format!("Ошибка ответа при проверке: {}", error.without_url()))?;
                return result["delay"].as_u64().ok_or("Нет доступа через сервер".into());
            }
            let status = response.status();
            if status.as_u16() != 503 && status.as_u16() != 504 {
                return Err(format!("Проверка сервера: HTTP {}", status.as_u16()));
            }
            last_status = Some(status.as_u16());
        }
        Err(format!("Проверка сервера: HTTP {}", last_status.unwrap_or(504)))
    }
    pub async fn connect(&mut self, plan: Plan) -> Result<Status, String> {
        if !self.core.is_file() { return Err("Не найден sing-box.exe".into()); }
        let api = port()?;
        let secret = uuid::Uuid::new_v4().to_string();
        let config = config::generate(&plan, api, &secret, None)?;
        self.stop_child().await;
        self.plan = Some(plan);
        self.wanted = true;
        self.failures = 0;
        self.fallback_offset = 0;
        match self.start_config(None, api, secret, config).await {
            Ok(()) => Ok(self.status.clone()),
            Err(error) => { self.stop_child().await; self.start_failed(&error); Err(error.to_string()) },
        }
    }
    fn start_failed(&mut self, error: &EngineError) {
        match error {
            EngineError::Network(message) => self.retry(message.clone()),
            EngineError::Startup(message) => {
                self.wanted = false; self.status.phase = "error".into();
                self.status.error = Some(message.clone()); self.status.retry_in = 0;
                self.status.server = None;
            },
        }
    }
    async fn finish_stderr(&mut self) {
        if let Some(mut task) = self.stderr_task.take() {
            if timeout(Duration::from_secs(1), &mut task).await.is_err() { task.abort(); }
        }
    }
    async fn start(&mut self, socks: Option<u16>) -> Result<(), EngineError> {
        if !self.core.is_file() { return Err(EngineError::Startup("Не найден sing-box.exe".into())); }
        let api = port()?;
        let secret = uuid::Uuid::new_v4().to_string();
        let config = config::generate(self.plan.as_ref().ok_or("Нет конфигурации")?, api, &secret, socks)?;
        self.start_config(socks, api, secret, config).await
    }
    async fn start_config(&mut self, socks: Option<u16>, api: u16, secret: String, config: Value) -> Result<(), EngineError> {
        self.status.phase = "connecting".into(); self.status.error = None;
        self.validation_pending = false;
        self.api = api; self.secret = secret;
        tokio::fs::create_dir_all(&self.directory).await.map_err(|_| "Не удалось создать каталог ядра")?;
        let path = self.directory.join("session.json");
        tokio::fs::write(&path, serde_json::to_vec(&config).unwrap()).await.map_err(|_| "Не удалось записать конфигурацию")?;
        self.stderr = Arc::new(Mutex::new(VecDeque::new()));
        let mut child = command(&self.core).arg("--disable-color").arg("run").arg("-c").arg(&path).current_dir(&self.directory).stderr(Stdio::piped()).spawn().map_err(|e| format!("Не удалось запустить sing-box: {e}"))?;
        let mut reader = child.stderr.take().ok_or("Не удалось открыть журнал ядра")?;
        let buffer = self.stderr.clone();
        self.stderr_task = Some(tokio::spawn(async move {
            let mut chunk = [0u8; 1024];
            while let Ok(length) = reader.read(&mut chunk).await {
                if length == 0 { break; }
                let mut output = buffer.lock().await;
                output.extend(&chunk[..length]);
                while output.len() > 8192 { output.pop_front(); }
            }
        }));
        self.child = Some(child);
        self.owns_tun = socks.is_none();
        #[cfg(windows)] { self.job = Some(WinJob::attach(self.child.as_ref().unwrap().raw_handle().ok_or("Нет дескриптора ядра")?)?); }
        let readiness = timeout(Duration::from_secs(8), async {
            loop {
                if let Some(exit) = self.child.as_mut().unwrap().try_wait().map_err(|_| "Ошибка процесса ядра")? {
                    self.finish_stderr().await;
                    let bytes = self.stderr.lock().await.iter().copied().collect::<Vec<_>>();
                    let detail = redact(String::from_utf8_lossy(&bytes).trim(), self.plan.as_ref().unwrap());
                    return Err(if detail.is_empty() { format!("Ядро завершилось с кодом {exit}") } else { format!("Ошибка запуска ядра: {detail}") });
                }
                if self.api_get("/version").await.is_ok() { return Ok(()); }
                sleep(Duration::from_millis(120)).await;
            }
        }).await.map_err(|_| "Ядро не запустилось за 8 секунд".to_string()).and_then(|r| r);
        if let Err(error) = readiness { self.stop_child().await; return Err(EngineError::Startup(error)); }
        let current = self.api_get("/proxies/proxy").await?;
        self.status.server = current["now"].as_str().map(str::to_owned);
        if socks.is_none() {
            self.status.server.clone().ok_or("Не выбран сервер")?;
            self.validation_pending = true;
            self.health_check_at = Instant::now() + Duration::from_secs(1);
        }
        self.status.phase = if self.validation_pending { "connecting" } else { "connected" }.into();
        self.status.error = None; self.status.retry_in = 0;
        self.health_failures = 0;
        Ok(())
    }
    async fn failover(&mut self) -> bool {
        let mut candidates = self.plan.as_ref().unwrap().servers.clone();
        candidates.sort_by_key(|s| (s.available == Some(false), s.latency_ms.unwrap_or(u64::MAX)));
        let current = self.status.server.clone();
        candidates.retain(|s| Some(&s.id) != current.as_ref());
        if candidates.is_empty() { return false; }
        let count = candidates.len();
        candidates.rotate_left(self.fallback_offset % count);
        self.fallback_offset = (self.fallback_offset + 5) % count;
        let mut checks = JoinSet::new();
        for server in candidates.into_iter().take(5) {
            let client = self.client.clone(); let api = self.api; let secret = self.secret.clone();
            checks.spawn(async move {
                let result = client.get(format!("http://127.0.0.1:{api}/proxies/{}/delay", server.id))
                    .timeout(Duration::from_secs(10)).bearer_auth(secret).query(&[("url", PROBE_URLS[0]), ("timeout", PROBE_TIMEOUT_MS)]).send().await
                    .map_err(|_| ())?.error_for_status().map_err(|_| ())?.json::<Value>().await.map_err(|_| ())?;
                result["delay"].as_u64().map(|_| server.id).ok_or(())
            });
        }
        while let Some(result) = checks.join_next().await {
            if let Ok(Ok(id)) = result {
                checks.abort_all();
                if self.select(&id).await.is_ok() { self.status.server = Some(id); return true; }
            }
        }
        false
    }
    fn retry(&mut self, error: String) {
        self.failures = (self.failures + 1).min(6);
        let seconds = (1u64 << self.failures).min(60);
        self.retry_at = now() + seconds;
        self.status.phase = "reconnecting".into(); self.status.error = Some(error); self.status.retry_in = seconds;
    }
    pub async fn tick(&mut self) {
        if !self.wanted { return; }
        if self.child.is_none() {
            self.status.retry_in = self.retry_at.saturating_sub(now());
            if now() >= self.retry_at {
                if let Err(error) = self.start(None).await { self.stop_child().await; self.start_failed(&error); }
            }
            return;
        }
        let exited = self.child.as_mut().unwrap().try_wait().map(|s| s.is_some()).unwrap_or(true);
        if exited { self.stop_child().await; self.retry("Ядро завершилось".into()); return; }
        if !self.validation_pending && Instant::now() < self.health_check_at { return; }
        let initial_check = self.validation_pending;
        self.validation_pending = false;
        self.health_check_at = Instant::now() + Duration::from_secs(5);
        let good = match self.status.server.clone() { Some(id) => self.delay(&id).await.is_ok(), None => false };
        if good { self.health_failures = 0; self.failures = 0; self.status.phase = "connected".into(); self.status.error = None; return; }
        self.health_failures += 1;
        if initial_check {
            if self.plan.as_ref().unwrap().settings.selected == "auto" && self.failover().await { self.health_failures = 0; self.status.phase = "connected".into(); return; }
            self.stop_child().await; self.retry("Нет доступа через выбранный сервер".into()); return;
        }
        if self.health_failures < 2 { return; }
        self.status.phase = "reconnecting".into();
        if self.plan.as_ref().unwrap().settings.selected == "auto" && self.failover().await { self.health_failures = 0; self.status.phase = "connected".into(); return; }
        self.stop_child().await; self.retry("Соединение потеряно".into());
    }
    async fn stop_child(&mut self) {
        let child = self.child.take();
        let owns_tun = self.owns_tun;
        let stop = async move { if let Some(mut child) = child { let _ = child.kill().await; let _ = child.wait().await; } };
        let cleanup = async move { if owns_tun { cleanup_tun().await; } };
        tokio::join!(stop, cleanup);
        self.finish_stderr().await;
        #[cfg(windows)] { self.job = None; }
        self.owns_tun = false;
        self.validation_pending = false;
        let _ = tokio::fs::remove_file(self.directory.join("session.json")).await;
    }
    pub async fn disconnect(&mut self) {
        self.wanted = false;
        self.stop_child().await;
        self.status = Status { phase: "disconnected".into(), service_ready: true, version: env!("CARGO_PKG_VERSION").into(), ..Status::default() };
    }
}
pub async fn cleanup_tun() {
    #[cfg(windows)] {
        let script = "$a = Get-NetAdapter -Name 'Relay' -ErrorAction SilentlyContinue; if ($a) { $ip = Get-NetIPAddress -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -eq '172.29.0.1' -or $_.IPAddress -eq 'fdfe:dcba:9876::1' }; if ($ip) { Get-NetRoute -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue; Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue } }";
        let _ = timeout(Duration::from_secs(8), command(std::path::Path::new("powershell.exe")).args(["-NoProfile", "-NonInteractive", "-Command", script]).status()).await;
    }
}
#[cfg(windows)]
struct WinJob(windows_sys::Win32::Foundation::HANDLE);
#[cfg(windows)]
unsafe impl Send for WinJob {}
#[cfg(windows)]
unsafe impl Sync for WinJob {}
#[cfg(windows)]
impl WinJob {
    fn attach(process: std::os::windows::io::RawHandle) -> Result<Self, String> {
        use windows_sys::Win32::System::JobObjects::*;
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() { return Err("Не удалось создать группу процессов ядра".into()); }
        let job = Self(handle);
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe { SetInformationJobObject(handle, JobObjectExtendedLimitInformation, &limits as *const _ as *const _, std::mem::size_of_val(&limits) as u32) != 0 && AssignProcessToJobObject(handle, process) != 0 };
        if !ok { return Err("Не удалось защитить процесс ядра от зависания".into()); }
        Ok(job)
    }
}
#[cfg(windows)]
impl Drop for WinJob { fn drop(&mut self) { unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0); } } }
fn probe_error_type(error: &reqwest::Error) -> &'static str {
    let detail = error.to_string().to_ascii_lowercase();
    if error.is_timeout() { "Проверка сервера: тайм-аут" }
    else if detail.contains("dns") || detail.contains("resolve") || detail.contains("name or service") || detail.contains("no such host") { "Проверка сервера: DNS" }
    else if detail.contains("tls") || detail.contains("certificate") { "Проверка сервера: TLS" }
    else if error.is_connect() { "Проверка сервера: соединение" }
    else { "Проверка сервера: ошибка сети" }
}
async fn probe_target(client: reqwest::Client, url: &'static str) -> Result<u64, String> {
    let started = Instant::now();
    client.head(url).send().await
        .map(|_| started.elapsed().as_millis().max(1) as u64)
        .map_err(|error| probe_error_type(&error).to_owned())
}
async fn probe_latency(socks: u16) -> Result<u64, String> {
    let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks}")).map_err(|_| "Ошибка прокси")?;
    let client = reqwest::Client::builder().proxy(proxy).connect_timeout(Duration::from_secs(8)).timeout(Duration::from_secs(8)).redirect(reqwest::redirect::Policy::none()).build().map_err(|_| "Ошибка HTTP-клиента")?;
    let mut checks = JoinSet::new();
    for url in PROBE_URLS.into_iter().chain(PROBE_HTTP_URLS) {
        checks.spawn(probe_target(client.clone(), url));
    }
    let mut errors = HashMap::<String, usize>::new();
    while let Some(result) = checks.join_next().await {
        match result {
            Ok(Ok(latency)) => { checks.abort_all(); return Ok(latency); },
            Ok(Err(error)) => *errors.entry(error).or_default() += 1,
            Err(_) => *errors.entry("Проверка сервера: ошибка сети".into()).or_default() += 1,
        }
    }
    errors.into_iter().max_by_key(|(_, count)| *count).map(|(error, _)| Err(error)).unwrap_or_else(|| Err("Проверка сервера: ошибка сети".into()))
}
fn is_local_port_conflict(error: &EngineError) -> bool {
    match error {
        EngineError::Startup(message) => {
            let message = message.to_ascii_lowercase();
            message.contains("address already in use")
                || message.contains("only one usage of each socket address")
                || message.contains("os error 10048")
        },
        EngineError::Network(_) => false,
    }
}
pub async fn probe(core: PathBuf, directory: PathBuf, server: Server, speed: bool) -> Result<(u64, Option<f64>), EngineError> {
    let id = server.id.clone();
    let mut engine = Engine::new(core, directory.clone())?;
    engine.plan = Some(Plan { servers: vec![server], rules: vec![], settings: Settings { selected: id.clone(), ..Settings::default() } });
    let result = async {
        let socks = 'start: {
            for attempt in 0..3 {
                let socks = port()?;
                match engine.start(Some(socks)).await {
                    Ok(()) => break 'start socks,
                    Err(error) if is_local_port_conflict(&error) && attempt < 2 => {
                        sleep(Duration::from_millis(50 * (attempt + 1))).await;
                    },
                    Err(error) => return Err(error),
                }
            }
            return Err(EngineError::Startup("Не удалось выделить порт для проверки".into()));
        };
        let latency = probe_latency(socks).await.map_err(EngineError::Network)?;
        let speed_value = if speed { async {
            let client = reqwest::Client::builder().proxy(reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks}")).map_err(|_| "Ошибка прокси")?).timeout(Duration::from_secs(25)).build().map_err(|_| "Ошибка HTTP-клиента")?;
            let start = Instant::now();
            let mut response = client.get("https://speed.cloudflare.com/__down?bytes=10000000").send().await.map_err(|_| "Ошибка измерения скорости")?.error_for_status().map_err(|_| "Сервис измерения скорости недоступен")?;
            let mut count = 0usize;
            while let Some(chunk) = response.chunk().await.map_err(|_| "Загрузка прервана")? { count += chunk.len(); if count > 10_500_000 { return Err("Неверный размер ответа".into()); } }
            if count < 9_000_000 { return Err("Неполная загрузка".into()); }
            Ok::<f64, String>(count as f64 * 8.0 / start.elapsed().as_secs_f64() / 1_000_000.0)
        }.await.ok()
        } else { None };
        Ok((latency, speed_value))
    }.await;
    engine.disconnect().await;
    let _ = tokio::fs::remove_dir_all(directory).await;
    result
}

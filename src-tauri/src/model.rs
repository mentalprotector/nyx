use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Serialize, Deserialize)]
pub struct Server {
    pub id: String,
    pub subscription_id: String,
    pub name: String,
    pub protocol: String,
    pub outbound: Value,
    pub latency_ms: Option<u64>,
    pub speed_mbps: Option<f64>,
    pub available: Option<bool>,
    #[serde(default)]
    pub last_error: Option<String>,
}
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ImportReport { pub added: usize, pub skipped: usize, pub reasons: std::collections::BTreeMap<String, usize> }
#[derive(Clone, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String, pub name: String, pub url: String, pub updated_at: u64,
    #[serde(default)]
    pub import: ImportReport,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Rule { pub id: String, pub kind: String, pub value: String, pub action: String }
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub dns_ipv4_only: bool, pub checks_via_vpn: bool, pub auto_connect: bool, pub auto_start: bool, pub selected: String,
    pub route_mode: String, pub refresh_hours: u64,
}
impl Default for Settings {
    fn default() -> Self { Self { dns_ipv4_only: false, checks_via_vpn: false, auto_connect: false, auto_start: false, selected: "auto".into(), route_mode: "all".into(), refresh_hours: 12 } }
}
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Data {
    pub subscriptions: Vec<Subscription>, pub servers: Vec<Server>, pub rules: Vec<Rule>, pub settings: Settings,
}
#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Status {
    pub phase: String, pub server: Option<String>, pub error: Option<String>,
    pub service_ready: bool, pub retry_in: u64,
    #[serde(default)]
    pub version: String,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Plan { #[serde(default)] pub check_paths: Vec<String>, pub servers: Vec<Server>, pub rules: Vec<Rule>, pub settings: Settings }
impl From<&Data> for Plan {
    fn from(d: &Data) -> Self { Self { check_paths: vec![], servers: d.servers.clone(), rules: d.rules.clone(), settings: d.settings.clone() } }
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "command", content = "payload", rename_all = "snake_case")]
pub enum Request { Connect(Plan), Disconnect, Status }
#[derive(Serialize, Deserialize)]
pub struct Reply { pub status: Status, pub error: Option<String> }
pub fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs() }
pub fn validate_rule(rule: &Rule) -> Result<(), String> {
    if !["direct", "proxy", "block"].contains(&rule.action.as_str()) { return Err("Неизвестное действие".into()); }
    match rule.kind.as_str() {
        "domain" => {
            let name = rule.value.trim_start_matches("*.");
            if name.is_empty() || name.contains(['/', ':', ' ', '\\']) || url::Host::parse(name).is_err() { return Err("Некорректный домен".into()); }
        },
        "ip" => { if rule.value.parse::<ipnet::IpNet>().is_err() && rule.value.parse::<std::net::IpAddr>().is_err() { return Err("Некорректный IP или подсеть".into()); } },
        "process" => { if !rule.value.to_lowercase().ends_with(".exe") || !std::path::Path::new(&rule.value).is_absolute() { return Err("Укажите полный путь к .exe".into()); } },
        _ => return Err("Неизвестный тип правила".into()),
    }
    Ok(())
}

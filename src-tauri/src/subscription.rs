use crate::model::*;
use base64::{engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD}, Engine};
use percent_encoding::percent_decode_str;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::Duration;
use url::Url;

fn decode(value: &str) -> String { percent_decode_str(value).decode_utf8_lossy().into_owned() }
fn unbase64(s: &str) -> Option<String> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    [STANDARD.decode(&s), STANDARD_NO_PAD.decode(&s), URL_SAFE_NO_PAD.decode(&s)].into_iter().find_map(|r| r.ok().and_then(|b| String::from_utf8(b).ok()))
}
pub fn validate_outbound(v: &Value) -> Result<(), String> {
    let protocol = v["type"].as_str().unwrap_or("");
    if !["vless", "hysteria2"].contains(&protocol) { return Err("Поддерживаются VLESS и Hysteria2".into()); }
    if v["server"].as_str().unwrap_or("").is_empty() || v["server_port"].as_u64().filter(|p| *p > 0 && *p <= 65535).is_none() { return Err("Некорректный адрес сервера".into()); }
    let fields = ["type", "tag", "server", "server_port", "uuid", "flow", "packet_encoding", "password", "tls", "transport", "obfs", "up_mbps", "down_mbps", "server_ports", "hop_interval"];
    if v.as_object().ok_or("Некорректный сервер")?.keys().any(|k| !fields.contains(&k.as_str())) { return Err("Неподдерживаемые параметры сервера".into()); }
    if protocol == "vless" && uuid::Uuid::parse_str(v["uuid"].as_str().unwrap_or("")).is_err() { return Err("Некорректный UUID".into()); }
    if protocol == "hysteria2" && v["password"].as_str().unwrap_or("").is_empty() { return Err("Отсутствует пароль Hysteria2".into()); }
    for (key, allowed) in [
        ("tls", vec!["enabled", "server_name", "insecure", "alpn", "utls", "reality"]),
        ("transport", vec!["type", "path", "headers", "service_name"]),
        ("obfs", vec!["type", "password"]),
    ] {
        if let Some(nested) = v.get(key) {
            if nested.as_object().ok_or("Некорректные параметры сервера")?.keys().any(|k| !allowed.contains(&k.as_str())) { return Err("Неподдерживаемые параметры сервера".into()); }
        }
    }
    for (key, allowed) in [("utls", vec!["enabled", "fingerprint"]), ("reality", vec!["enabled", "public_key", "short_id"])] {
        if let Some(nested) = v["tls"].get(key) {
            if nested.as_object().ok_or("Некорректный TLS")?.keys().any(|k| !allowed.contains(&k.as_str())) { return Err("Неподдерживаемый TLS".into()); }
        }
    }
    Ok(())
}
fn from_uri(line: &str) -> Result<(String, Value), String> {
    let u = Url::parse(line).map_err(|_| "Некорректная ссылка сервера")?;
    let host = u.host_str().ok_or("Отсутствует адрес сервера")?;
    let q: std::collections::HashMap<String, String> = u.query_pairs().into_owned().collect();
    let get = |key: &str| q.get(key).cloned().unwrap_or_default();
    let protocol = match u.scheme() { "vless" => "vless", "hy2" | "hysteria2" => "hysteria2", _ => return Err("Неподдерживаемый протокол".into()) };
    let mut v = json!({"type": protocol, "server": host.trim_matches(['[', ']']), "server_port": u.port().unwrap_or(443)});
    let mut tls = json!({"enabled": true});
    let sni = if get("sni").is_empty() { get("peer") } else { get("sni") };
    if !sni.is_empty() { tls["server_name"] = json!(sni); }
    if get("insecure") == "1" || get("allowInsecure") == "1" { tls["insecure"] = json!(true); }
    if !get("alpn").is_empty() { tls["alpn"] = json!(get("alpn").split(',').collect::<Vec<_>>()); }
    if protocol == "vless" {
        v["uuid"] = json!(decode(u.username()));
        if !get("flow").is_empty() { v["flow"] = json!(get("flow")); }
        if !get("encryption").is_empty() && get("encryption") != "none" { return Err("Неподдерживаемое шифрование VLESS".into()); }
        match get("security").as_str() {
            "reality" => { tls["reality"] = json!({"enabled": true, "public_key": get("pbk"), "short_id": get("sid")}); },
            "tls" => {}, "none" | "" => { tls["enabled"] = json!(false); },
            _ => return Err("Неподдерживаемый TLS".into()),
        }
        if !get("fp").is_empty() { tls["utls"] = json!({"enabled": true, "fingerprint": get("fp")}); }
        match get("type").as_str() {
            "" | "tcp" | "raw" => {},
            "ws" | "httpupgrade" => {
                let mut transport = json!({"type": get("type"), "path": get("path")});
                if !get("host").is_empty() { transport["headers"] = json!({"Host": get("host")}); }
                v["transport"] = transport;
            },
            "grpc" => { v["transport"] = json!({"type": "grpc", "service_name": get("serviceName")}); },
            _ => return Err("Неподдерживаемый транспорт VLESS".into()),
        }
    } else {
        let password = match u.password() { Some(p) => format!("{}:{}", decode(u.username()), decode(p)), None => decode(u.username()) };
        v["password"] = json!(password);
        if !get("obfs").is_empty() { v["obfs"] = json!({"type": get("obfs"), "password": get("obfs-password")}); }
    }
    v["tls"] = tls;
    validate_outbound(&v)?;
    let name = u.fragment().map(decode).filter(|s| !s.is_empty()).unwrap_or_else(|| host.to_owned());
    Ok((name, v))
}
pub fn parse(body: &str, subscription_id: &str) -> Result<(Vec<Server>, usize), String> {
    let decoded = if !body.contains("://") && !body.trim_start().starts_with(['{', '[']) { unbase64(body).unwrap_or_else(|| body.into()) } else { body.into() };
    let mut candidates = Vec::new();
    if let Ok(v) = serde_json::from_str::<Value>(&decoded) {
        let items = v.as_array().or_else(|| v["outbounds"].as_array()).ok_or("Нет списка outbounds")?;
        for item in items {
            if ["direct", "block", "selector", "urltest", "dns"].contains(&item["type"].as_str().unwrap_or("")) { continue; }
            candidates.push(validate_outbound(item).map(|_| (item["tag"].as_str().unwrap_or("Сервер").to_owned(), item.clone())));
        }
    } else {
        for line in decoded.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) { candidates.push(from_uri(line)); }
    }
    let mut servers = Vec::new();
    let mut skipped = 0;
    for candidate in candidates {
        match candidate {
            Ok((name, mut outbound)) => {
                outbound.as_object_mut().unwrap().remove("tag");
                let hash = Sha256::digest(format!("{subscription_id}:{}", outbound));
                let id = format!("s-{:x}", hash)[..26].to_owned();
                if servers.iter().any(|s: &Server| s.id == id) { continue; }
                servers.push(Server { id, subscription_id: subscription_id.into(), name, protocol: outbound["type"].as_str().unwrap().into(), outbound, latency_ms: None, speed_mbps: None, available: None });
            },
            Err(_) => skipped += 1,
        }
    }
    if servers.is_empty() { return Err("Нет поддерживаемых серверов. Нужны VLESS/Hysteria2: ссылки, Base64 или sing-box JSON".into()); }
    Ok((servers, skipped))
}
pub async fn fetch(url: &str, id: &str) -> Result<(Vec<Server>, usize), String> {
    let u = Url::parse(url).map_err(|_| "Некорректный URL подписки")?;
    if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some() { return Err("Нужен HTTPS URL подписки".into()); }
    let client = reqwest::Client::builder().https_only(true).user_agent("sing-box/Relay").connect_timeout(Duration::from_secs(8)).timeout(Duration::from_secs(20)).build().map_err(|_| "Ошибка HTTP-клиента")?;
    let mut response = client.get(u).send().await.map_err(|_| "Подписка недоступна")?;
    if !response.status().is_success() { return Err(format!("Подписка: HTTP {}", response.status().as_u16())); }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "Ошибка загрузки подписки")? {
        if bytes.len() + chunk.len() > 4 * 1024 * 1024 { return Err("Подписка больше 4 МБ".into()); }
        bytes.extend_from_slice(&chunk);
    }
    parse(std::str::from_utf8(&bytes).map_err(|_| "Некорректная кодировка подписки")?, id)
}

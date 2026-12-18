use crate::{model::*, subscription::validate_outbound};
use serde_json::{json, Value};

pub fn generate(plan: &Plan, api_port: u16, secret: &str, socks_port: Option<u16>) -> Result<Value, String> {
    if plan.servers.is_empty() { return Err("Добавьте подписку".into()); }
    if plan.servers.len() > 2000 || plan.rules.len() > 2000 { return Err("Превышено число серверов или правил".into()); }
    if !["all", "selected"].contains(&plan.settings.route_mode.as_str()) { return Err("Некорректный режим маршрутизации".into()); }
    let mut outbounds = vec![json!({"type": "direct", "tag": "direct"})];
    let mut ids = Vec::new();
    for server in &plan.servers {
        validate_outbound(&server.outbound)?;
        if !server.id.starts_with("s-") || server.id.len() > 80 || !server.id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') || ids.contains(&server.id) { return Err("Некорректный ID сервера".into()); }
        let mut outbound = server.outbound.clone();
        outbound["tag"] = json!(server.id);
        outbounds.push(outbound);
        ids.push(server.id.clone());
    }
    let preferred = plan.servers.iter().filter(|s| s.available != Some(false)).min_by_key(|s| s.latency_ms.unwrap_or(u64::MAX)).unwrap_or(&plan.servers[0]).id.clone();
    let selected = if plan.settings.selected == "auto" { preferred } else {
        if !ids.contains(&plan.settings.selected) { return Err("Выбранный сервер отсутствует в подписке".into()); }
        plan.settings.selected.clone()
    };
    outbounds.push(json!({"type": "selector", "tag": "proxy", "outbounds": ids, "default": selected, "interrupt_exist_connections": false}));
    let mut rules = vec![json!({"action": "sniff"}), json!({"protocol": "dns", "action": "hijack-dns"})];
    let mut dns_rules = Vec::new();
    if socks_port.is_none() && !plan.check_paths.is_empty() {
        let via = plan.settings.checks_via_vpn;
        rules.push(json!({"process_path": plan.check_paths, "action": "route", "outbound": if via { "proxy" } else { "direct" }}));
        dns_rules.push(json!({"process_path": plan.check_paths, "action": "route", "server": if via { "remote" } else { "local" }}));
    }
    for rule in &plan.rules {
        validate_rule(rule)?;
        let field = match rule.kind.as_str() { "domain" => "domain_suffix", "ip" => "ip_cidr", _ => "process_path" };
        let value = if rule.kind == "domain" { rule.value.trim_start_matches("*.").to_owned() } else { rule.value.clone() };
        let mut entry = json!({});
        entry[field] = json!([value]);
        if rule.action == "block" { entry["action"] = json!("reject"); }
        else { entry["action"] = json!("route"); entry["outbound"] = json!(rule.action); }
        rules.push(entry);
        if rule.kind == "domain" || rule.kind == "process" {
            let mut dns_rule = json!({});
            dns_rule[field] = json!([value]);
            if rule.action == "block" { dns_rule["action"] = json!("reject"); }
            else { dns_rule["action"] = json!("route"); dns_rule["server"] = json!(if rule.action == "direct" { "local" } else { "remote" }); }
            dns_rules.push(dns_rule);
        }
    }
    rules.push(json!({"ip_is_private": true, "action": "route", "outbound": "direct"}));
    let inbound = match socks_port {
        Some(port) => json!({"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": port}),
        None => json!({"type": "tun", "tag": "in", "interface_name": "Relay", "address": ["172.29.0.1/30", "fdfe:dcba:9876::1/126"], "auto_route": true, "strict_route": true, "stack": "mixed", "mtu": 1500}),
    };
    let default = if plan.settings.route_mode == "selected" { "direct" } else { "proxy" };
    Ok(json!({
        "log": {"level": "error", "timestamp": false},
        "dns": {"servers": [{"type": "udp", "tag": "local", "server": "1.1.1.1"}, {"type": "https", "tag": "remote", "server": "1.1.1.1", "detour": "proxy"}], "rules": dns_rules, "final": if default == "proxy" { "remote" } else { "local" }, "strategy": if plan.settings.dns_ipv4_only { "ipv4_only" } else { "prefer_ipv4" }},
        "inbounds": [inbound], "outbounds": outbounds,
        "route": {"rules": rules, "final": default, "auto_detect_interface": socks_port.is_none(), "default_domain_resolver": "local"},
        "experimental": {"clash_api": {"external_controller": format!("127.0.0.1:{api_port}"), "secret": secret}}
    }))
}

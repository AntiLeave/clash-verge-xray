use serde_json::{Map, Value as JsonValue, json};
use serde_yaml_ng::{Mapping, Value};

use crate::util::{get, get_bool, get_mapping, get_str, get_string, get_u64, string_list};

#[derive(Default)]
pub(crate) struct InboundPlan {
    pub inbounds: Vec<JsonValue>,
    pub tunnel_routes: Vec<(String, String)>,
    pub mixed_port: u16,
    pub socks_port: u16,
    pub http_port: u16,
}

pub(crate) fn build_inbounds(config: &Mapping, mixed_port_override: Option<u16>) -> (InboundPlan, Vec<String>) {
    let mut warnings = Vec::new();
    let mut plan = InboundPlan::default();
    let allow_lan = get_bool(config, "allow-lan").unwrap_or(false);
    let listen = listen_address(config, allow_lan);
    let users = authentication(config, &mut warnings);
    let sniffer = sniffing(config, false);

    let mixed_port = mixed_port_override
        .or_else(|| get_u64(config, "mixed-port").and_then(|port| u16::try_from(port).ok()))
        .unwrap_or(0);
    plan.mixed_port = mixed_port;
    if mixed_port > 0 {
        plan.inbounds.push(socks_inbound(
            "mixed",
            &listen,
            mixed_port,
            true,
            &users,
            sniffer.clone(),
        ));
    }

    let socks_port = get_u64(config, "socks-port")
        .and_then(|port| u16::try_from(port).ok())
        .unwrap_or(0);
    plan.socks_port = socks_port;
    if socks_port > 0 {
        plan.inbounds.push(socks_inbound(
            "socks",
            &listen,
            socks_port,
            true,
            &users,
            sniffer.clone(),
        ));
    }

    let http_port = get_u64(config, "port")
        .and_then(|port| u16::try_from(port).ok())
        .unwrap_or(0);
    plan.http_port = http_port;
    if http_port > 0 {
        plan.inbounds
            .push(http_inbound("http", &listen, http_port, &users, sniffer.clone()));
    }

    if let Some(listeners) = get(config, "listeners").and_then(Value::as_sequence) {
        for (index, listener) in listeners.iter().filter_map(Value::as_mapping).enumerate() {
            let Some(name) = get_str(listener, "name").or_else(|| get_str(listener, "type")) else {
                continue;
            };
            let Some(port) = get_u64(listener, "port").and_then(|port| u16::try_from(port).ok()) else {
                warnings.push(format!("listener {name:?} has no valid port; skipped"));
                continue;
            };
            let Some(kind) = get_str(listener, "type") else {
                continue;
            };
            let listen = get_str(listener, "listen").map_or_else(|| listen.clone(), ToOwned::to_owned);
            let tag = format!("listener:{index}:{name}");
            match kind.to_ascii_lowercase().as_str() {
                "mixed" => plan
                    .inbounds
                    .push(socks_inbound(&tag, &listen, port, true, &users, sniffer.clone())),
                "socks" => plan
                    .inbounds
                    .push(socks_inbound(&tag, &listen, port, true, &users, sniffer.clone())),
                "http" => plan
                    .inbounds
                    .push(http_inbound(&tag, &listen, port, &users, sniffer.clone())),
                other => warnings.push(format!("listener {name:?} uses unsupported type {other:?}; skipped")),
            }
        }
    }

    if let Some(tunnels) = get(config, "tunnels").and_then(Value::as_sequence) {
        for (index, tunnel) in tunnels.iter().filter_map(Value::as_mapping).enumerate() {
            let Some(address) = get_str(tunnel, "address") else {
                warnings.push(format!("tunnel {index} has no address; skipped"));
                continue;
            };
            let (listen, embedded_port) = split_endpoint(address);
            let port = get_u64(tunnel, "port")
                .and_then(|port| u16::try_from(port).ok())
                .or(embedded_port);
            let Some(port) = port else {
                warnings.push(format!("tunnel {address:?} has no valid port; skipped"));
                continue;
            };
            let target = get_str(tunnel, "target").unwrap_or("");
            let proxy = get_str(tunnel, "proxy").unwrap_or("DIRECT");
            let network = tunnel_network(get(tunnel, "network"));
            let (target_host, target_port) = split_endpoint(target);
            if target_host.is_empty() {
                warnings.push(format!("tunnel {address:?} has no target; skipped"));
                continue;
            }
            let target_port = target_port.unwrap_or(port);
            let tag = format!("tunnel:{index}");
            plan.inbounds.push(json!({
                "tag": tag,
                "listen": listen,
                "port": port,
                "protocol": "dokodemo-door",
                "settings": {
                    "network": network,
                    "address": target_host,
                    "port": target_port
                }
            }));
            plan.tunnel_routes.push((tag, proxy.to_owned()));
        }
    }

    (plan, warnings)
}

fn split_endpoint(value: &str) -> (String, Option<u16>) {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let host = rest[..end].to_owned();
        let port = rest[end + 1..].strip_prefix(':').and_then(|port| port.parse().ok());
        return (host, port);
    }
    if value.matches(':').count() == 1
        && let Some((host, port)) = value.split_once(':')
    {
        return (host.to_owned(), port.parse().ok());
    }
    (value.to_owned(), None)
}

fn tunnel_network(value: Option<&Value>) -> String {
    let mut networks = Vec::new();
    for item in string_list(value) {
        for part in item.split([',', '+']) {
            let part = part.trim().to_ascii_lowercase();
            if matches!(part.as_str(), "tcp" | "udp") && !networks.contains(&part) {
                networks.push(part);
            }
        }
    }
    if networks.is_empty() {
        "tcp".to_owned()
    } else {
        networks.join(",")
    }
}

pub(crate) fn build_tun(config: &Mapping, ipv6: bool, fake_ip: bool) -> Option<JsonValue> {
    let tun = get_mapping(config, "tun")?;
    if !get_bool(tun, "enable").unwrap_or(false) {
        return None;
    }

    let mut device = get_string(tun, "device").unwrap_or_default();
    if cfg!(target_os = "macos") && !device.starts_with("utun") {
        device = String::new();
    }
    if device.is_empty() {
        device = if cfg!(target_os = "macos") {
            "utun10".to_owned()
        } else {
            "Xray".to_owned()
        };
    }

    let mtu = get_u64(tun, "mtu")
        .and_then(|mtu| u32::try_from(mtu).ok())
        .unwrap_or(1500);
    let auto_route = get_bool(tun, "auto-route").unwrap_or(false);
    let auto_detect_interface = get_bool(tun, "auto-detect-interface").unwrap_or(false);
    let strict_route = get_bool(tun, "strict-route").unwrap_or(false);

    let mut gateway = string_list(get(tun, "gateway"));
    if gateway.is_empty() {
        gateway.push("10.0.0.1/16".to_owned());
        if ipv6 {
            gateway.push("fc00::1/64".to_owned());
        }
    }
    if !ipv6 {
        gateway.retain(|address| !address.contains(':'));
    }
    if gateway.is_empty() {
        gateway.push("10.0.0.1/16".to_owned());
    }

    let mut route_address = string_list(get(tun, "route-address"));
    if route_address.is_empty() && auto_route {
        route_address.push("0.0.0.0/0".to_owned());
        if ipv6 {
            route_address.push("::/0".to_owned());
        }
    }
    if !ipv6 {
        route_address.retain(|address| !address.contains(':'));
    }
    if route_address.is_empty() && auto_route {
        route_address.push("0.0.0.0/0".to_owned());
    }

    let dns = dns_bootstrap_servers(get_mapping(config, "dns"));
    let mut settings = Map::new();
    settings.insert("name".to_owned(), JsonValue::String(device));
    settings.insert("desc".to_owned(), JsonValue::String("Wintun".to_owned()));
    settings.insert("mtu".to_owned(), JsonValue::Number(mtu.into()));
    settings.insert("gateway".to_owned(), json!(gateway));
    settings.insert("dns".to_owned(), json!(dns));
    if !route_address.is_empty() {
        settings.insert("autoSystemRoutingTable".to_owned(), json!(route_address));
    }
    if auto_detect_interface || auto_route {
        settings.insert(
            "autoOutboundsInterface".to_owned(),
            JsonValue::String("auto".to_owned()),
        );
    }
    if auto_route {
        let leaks = if strict_route {
            vec!["allexceptlan"]
        } else {
            vec!["dns", "misconfigtun"]
        };
        settings.insert("autoSystemWfpBlockLeak".to_owned(), json!(leaks));
    }
    if cfg!(any(target_os = "linux", target_os = "freebsd")) && auto_route {
        settings.insert("autoSystemDnsToGateway".to_owned(), JsonValue::Bool(true));
    }

    let mut inbound = Map::new();
    inbound.insert("tag".to_owned(), JsonValue::String("tun".to_owned()));
    inbound.insert("protocol".to_owned(), JsonValue::String("tun".to_owned()));
    inbound.insert("settings".to_owned(), JsonValue::Object(settings));
    inbound.insert("sniffing".to_owned(), sniffing(config, fake_ip));
    Some(JsonValue::Object(inbound))
}

pub(crate) fn sniffing(config: &Mapping, fake_ip: bool) -> JsonValue {
    let sniffer = get_mapping(config, "sniffer");
    let mut enabled = sniffer.and_then(|sniffer| get_bool(sniffer, "enable")).unwrap_or(true);
    let mut dest_override: Vec<String> = Vec::new();
    if let Some(sniffer) = sniffer {
        if let Some(sniff) = get_mapping(sniffer, "sniff") {
            for protocol in ["http", "tls", "quic"] {
                if get_bool(sniff, protocol).unwrap_or(false) {
                    dest_override.push(protocol.to_owned());
                }
            }
        }
        if get_bool(sniffer, "override-destination") == Some(false) {
            enabled = true;
        }
    }
    if dest_override.is_empty() {
        dest_override = vec!["http".to_owned(), "tls".to_owned(), "quic".to_owned()];
    }
    if fake_ip && !dest_override.iter().any(|item| item == "fakedns") {
        dest_override.insert(0, "fakedns".to_owned());
    }
    let metadata_only = sniffer.and_then(|sniffer| get_bool(sniffer, "override-destination")) == Some(false);
    let mut sniffing = Map::new();
    sniffing.insert("enabled".to_owned(), JsonValue::Bool(enabled));
    sniffing.insert("destOverride".to_owned(), json!(dest_override));
    if metadata_only {
        sniffing.insert("metadataOnly".to_owned(), JsonValue::Bool(true));
    }
    JsonValue::Object(sniffing)
}

fn listen_address(config: &Mapping, allow_lan: bool) -> String {
    if let Some(bind) = get_str(config, "bind-address").filter(|bind| !bind.is_empty()) {
        if bind == "*" {
            return "0.0.0.0".to_owned();
        }
        return bind.to_owned();
    }
    if allow_lan {
        "0.0.0.0".to_owned()
    } else {
        "127.0.0.1".to_owned()
    }
}

fn authentication(config: &Mapping, warnings: &mut Vec<String>) -> Vec<(String, String)> {
    let Some(entries) = get(config, "authentication").and_then(Value::as_sequence) else {
        return Vec::new();
    };
    let mut users = Vec::new();
    for entry in entries.iter().filter_map(Value::as_str) {
        if let Some((user, password)) = entry.split_once(':') {
            users.push((user.to_owned(), password.to_owned()));
        } else {
            warnings.push(format!(
                "authentication entry {entry:?} is not in user:password form; skipped"
            ));
        }
    }
    users
}

fn socks_inbound(
    tag: &str,
    listen: &str,
    port: u16,
    udp: bool,
    users: &[(String, String)],
    sniffing: JsonValue,
) -> JsonValue {
    let mut settings = Map::new();
    if users.is_empty() {
        settings.insert("auth".to_owned(), JsonValue::String("noauth".to_owned()));
    } else {
        settings.insert("auth".to_owned(), JsonValue::String("password".to_owned()));
        settings.insert(
            "users".to_owned(),
            json!(
                users
                    .iter()
                    .map(|(user, pass)| json!({ "user": user, "pass": pass }))
                    .collect::<Vec<_>>()
            ),
        );
    }
    settings.insert("udp".to_owned(), JsonValue::Bool(udp));
    json!({
        "tag": tag,
        "listen": listen,
        "port": port,
        "protocol": "socks",
        "settings": settings,
        "sniffing": sniffing
    })
}

fn http_inbound(tag: &str, listen: &str, port: u16, users: &[(String, String)], sniffing: JsonValue) -> JsonValue {
    let mut settings = Map::new();
    if !users.is_empty() {
        settings.insert(
            "users".to_owned(),
            json!(
                users
                    .iter()
                    .map(|(user, pass)| json!({ "user": user, "pass": pass }))
                    .collect::<Vec<_>>()
            ),
        );
    }
    json!({
        "tag": tag,
        "listen": listen,
        "port": port,
        "protocol": "http",
        "settings": settings,
        "sniffing": sniffing
    })
}

fn push_bootstrap_server(servers: &mut Vec<String>, value: &str) {
    let Some(ip) = value.split(['#', ':']).next().filter(|ip| !ip.is_empty()) else {
        return;
    };
    if ip.parse::<std::net::IpAddr>().is_ok() && !servers.iter().any(|server| server == ip) {
        servers.push(ip.to_owned());
    }
}

fn dns_bootstrap_servers(dns: Option<&Mapping>) -> Vec<String> {
    let mut servers = Vec::new();
    if let Some(dns) = dns {
        for key in ["default-nameserver", "nameserver"] {
            let Some(values) = get(dns, key) else {
                continue;
            };
            for value in string_list(Some(values)) {
                push_bootstrap_server(&mut servers, &value);
            }
        }
    }
    if servers.is_empty() {
        servers = vec!["1.1.1.1".to_owned(), "8.8.8.8".to_owned()];
    }
    servers.truncate(2);
    servers
}

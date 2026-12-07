use serde_json::{Map, Value as JsonValue, json};
use serde_yaml_ng::Mapping;

use crate::{
    model::NodeMeta,
    provider::ProxyEntry,
    util::{
        get, get_bool, get_mapping, get_str, get_string, get_u64, mapping_to_json, proxy_type_name, string_list,
        yaml_to_json,
    },
};

pub(crate) struct Outbound {
    pub tag: String,
    pub config: JsonValue,
    pub meta: NodeMeta,
}

pub(crate) fn build_outbound(entry: &ProxyEntry, warnings: &mut Vec<String>) -> Option<Outbound> {
    let proxy = &entry.config;
    let kind = get_str(proxy, "type")?.to_ascii_lowercase();
    let tag = format!("proxy:{}", entry.name);
    let server = get_string(proxy, "server").unwrap_or_default();
    let port = get_u64(proxy, "port").and_then(|port| u16::try_from(port).ok());

    if server.is_empty() && !matches!(kind.as_str(), "direct" | "reject") {
        warnings.push(format!("proxy {:?} is missing a server address; skipped", entry.name));
        return None;
    }
    if port.is_none() && !matches!(kind.as_str(), "direct" | "reject") {
        warnings.push(format!("proxy {:?} is missing a valid port; skipped", entry.name));
        return None;
    }

    let mut stream = stream_settings(proxy, &kind, warnings);
    let (protocol, settings) = match kind.as_str() {
        "vless" => {
            let uuid = get_string(proxy, "uuid").unwrap_or_default();
            if uuid.is_empty() {
                warnings.push(format!("VLESS proxy {:?} has no uuid; skipped", entry.name));
                return None;
            }
            let mut user = Map::new();
            user.insert("id".to_owned(), JsonValue::String(uuid));
            user.insert(
                "encryption".to_owned(),
                JsonValue::String(get_string(proxy, "encryption").unwrap_or_else(|| "none".to_owned())),
            );
            if let Some(flow) = get_str(proxy, "flow").filter(|flow| !flow.is_empty()) {
                user.insert("flow".to_owned(), JsonValue::String(flow.to_owned()));
            }
            (
                "vless",
                json!({
                    "vnext": [{
                        "address": server,
                        "port": port.unwrap_or(0),
                        "users": [user]
                    }]
                }),
            )
        }
        "vmess" => {
            let uuid = get_string(proxy, "uuid").unwrap_or_default();
            if uuid.is_empty() {
                warnings.push(format!("VMess proxy {:?} has no uuid; skipped", entry.name));
                return None;
            }
            let alter_id = get_u64(proxy, "alterId").unwrap_or(0);
            let security = get_string(proxy, "cipher").unwrap_or_else(|| "auto".to_owned());
            (
                "vmess",
                json!({
                    "vnext": [{
                        "address": server,
                        "port": port.unwrap_or(0),
                        "users": [{
                            "id": uuid,
                            "alterId": alter_id,
                            "security": security
                        }]
                    }]
                }),
            )
        }
        "trojan" => {
            let password = get_string(proxy, "password").unwrap_or_default();
            (
                "trojan",
                json!({
                    "servers": [{
                        "address": server,
                        "port": port.unwrap_or(0),
                        "password": password
                    }]
                }),
            )
        }
        "ss" | "shadowsocks" => {
            let method = get_string(proxy, "cipher").unwrap_or_default();
            let password = get_string(proxy, "password").unwrap_or_default();
            (
                "shadowsocks",
                json!({
                    "servers": [{
                        "address": server,
                        "port": port.unwrap_or(0),
                        "method": method,
                        "password": password
                    }]
                }),
            )
        }
        "socks" | "socks5" => {
            let mut server_object = Map::new();
            server_object.insert("address".to_owned(), JsonValue::String(server));
            server_object.insert("port".to_owned(), JsonValue::Number(port.unwrap_or(0).into()));
            if let (Some(username), Some(password)) = (get_str(proxy, "username"), get_str(proxy, "password")) {
                server_object.insert("users".to_owned(), json!([{ "user": username, "pass": password }]));
            }
            ("socks", json!({ "servers": [server_object] }))
        }
        "http" | "https" => {
            let mut server_object = Map::new();
            server_object.insert("address".to_owned(), JsonValue::String(server));
            server_object.insert("port".to_owned(), JsonValue::Number(port.unwrap_or(0).into()));
            if let (Some(username), Some(password)) = (get_str(proxy, "username"), get_str(proxy, "password")) {
                server_object.insert("users".to_owned(), json!([{ "user": username, "pass": password }]));
            }
            ("http", json!({ "servers": [server_object] }))
        }
        "wireguard" => {
            let private_key = get_string(proxy, "private-key").unwrap_or_default();
            let public_key = get_string(proxy, "public-key").unwrap_or_default();
            let mut addresses = Vec::new();
            if let Some(ip) = get_str(proxy, "ip").filter(|ip| !ip.is_empty()) {
                addresses.push(if ip.contains('/') {
                    ip.to_owned()
                } else {
                    format!("{ip}/32")
                });
            }
            if let Some(ipv6) = get_str(proxy, "ipv6").filter(|ip| !ip.is_empty()) {
                addresses.push(if ipv6.contains('/') {
                    ipv6.to_owned()
                } else {
                    format!("{ipv6}/128")
                });
            }
            let keep_alive = get_u64(proxy, "persistent-keepalive").unwrap_or(0);
            let mtu = get_u64(proxy, "mtu").unwrap_or(1420);
            (
                "wireguard",
                json!({
                    "secretKey": private_key,
                    "address": addresses,
                    "peers": [{
                        "publicKey": public_key,
                        "endpoint": format!("{server}:{}", port.unwrap_or(0)),
                        "allowedIPs": ["0.0.0.0/0", "::/0"],
                        "keepAlive": keep_alive
                    }],
                    "mtu": mtu,
                    "workers": 2
                }),
            )
        }
        "hysteria2" | "hy2" => {
            let password = get_string(proxy, "password").unwrap_or_default();
            if let Some(object) = stream.as_object_mut() {
                object.insert("network".to_owned(), JsonValue::String("hysteria".to_owned()));
                object.insert(
                    "hysteriaSettings".to_owned(),
                    json!({
                        "version": 2,
                        "auth": password
                    }),
                );
            }
            (
                "hysteria",
                json!({
                    "version": 2,
                    "address": server,
                    "port": port.unwrap_or(0)
                }),
            )
        }
        "direct" => ("freedom", json!({})),
        "reject" => ("blackhole", json!({})),
        other => {
            warnings.push(format!(
                "proxy {:?} uses unsupported Xray type {other:?}; skipped",
                entry.name
            ));
            return None;
        }
    };

    let mut outbound = Map::new();
    outbound.insert("tag".to_owned(), JsonValue::String(tag.clone()));
    outbound.insert("protocol".to_owned(), JsonValue::String(protocol.to_owned()));
    outbound.insert("settings".to_owned(), settings);
    if let Some(stream) = stream.as_object().filter(|stream| !stream.is_empty()) {
        outbound.insert("streamSettings".to_owned(), JsonValue::Object(stream.clone()));
    }

    Some(Outbound {
        tag,
        config: JsonValue::Object(outbound),
        meta: NodeMeta {
            name: entry.name.clone(),
            proxy_type: proxy_type_name(&kind),
            provider_name: entry.provider_name.clone(),
            udp: get_bool(proxy, "udp").unwrap_or(true),
            xudp: get_bool(proxy, "xudp").unwrap_or(false),
            tfo: get_bool(proxy, "tfo").unwrap_or(false),
            mptcp: get_bool(proxy, "mptcp").unwrap_or(false),
            smux: get_bool(proxy, "smux").unwrap_or(false),
            icon: get_string(proxy, "icon"),
            test_url: None,
            id: None,
        },
    })
}

fn stream_settings(proxy: &Mapping, kind: &str, warnings: &mut Vec<String>) -> JsonValue {
    let mut stream = Map::new();
    let network = get_str(proxy, "network").unwrap_or("tcp").to_ascii_lowercase();
    match network.as_str() {
        "ws" => {
            stream.insert("network".to_owned(), JsonValue::String("ws".to_owned()));
            let mut ws = Map::new();
            if let Some(options) = get_mapping(proxy, "ws-opts") {
                if let Some(path) = get_str(options, "path") {
                    ws.insert("path".to_owned(), JsonValue::String(path.to_owned()));
                }
                if let Some(headers) = get_mapping(options, "headers") {
                    ws.insert("headers".to_owned(), mapping_to_json(headers));
                }
            } else {
                if let Some(path) = get_str(proxy, "ws-path") {
                    ws.insert("path".to_owned(), JsonValue::String(path.to_owned()));
                }
                if let Some(headers) = get_mapping(proxy, "ws-headers") {
                    ws.insert("headers".to_owned(), mapping_to_json(headers));
                }
            }
            if !ws.is_empty() {
                stream.insert("wsSettings".to_owned(), JsonValue::Object(ws));
            }
        }
        "grpc" => {
            stream.insert("network".to_owned(), JsonValue::String("grpc".to_owned()));
            let mut grpc = Map::new();
            if let Some(name) =
                get_mapping(proxy, "grpc-opts").and_then(|options| get_str(options, "grpc-service-name"))
            {
                grpc.insert("serviceName".to_owned(), JsonValue::String(name.to_owned()));
            }
            stream.insert("grpcSettings".to_owned(), JsonValue::Object(grpc));
        }
        "h2" => {
            stream.insert("network".to_owned(), JsonValue::String("h2".to_owned()));
            let mut http = Map::new();
            if let Some(options) = get_mapping(proxy, "h2-opts") {
                if let Some(path) = get_str(options, "path") {
                    http.insert("path".to_owned(), JsonValue::String(path.to_owned()));
                }
                let hosts = string_list(get(options, "host"));
                if !hosts.is_empty() {
                    http.insert("host".to_owned(), json!(hosts));
                }
            }
            stream.insert("httpSettings".to_owned(), JsonValue::Object(http));
        }
        "http" => {
            stream.insert("network".to_owned(), JsonValue::String("tcp".to_owned()));
            warnings.push(format!(
                "proxy {:?} uses HTTP/1.1 transport; mapped to raw TCP without header obfuscation",
                get_str(proxy, "name").unwrap_or_default()
            ));
        }
        "xhttp" => {
            stream.insert("network".to_owned(), JsonValue::String("xhttp".to_owned()));
            if let Some(options) = get_mapping(proxy, "xhttp-opts") {
                let mut xhttp = Map::new();
                for (source, target) in [("path", "path"), ("host", "host"), ("mode", "mode")] {
                    if let Some(value) = get(options, source) {
                        xhttp.insert(target.to_owned(), yaml_to_json(value));
                    }
                }
                if !xhttp.is_empty() {
                    stream.insert("xhttpSettings".to_owned(), JsonValue::Object(xhttp));
                }
            }
        }
        _ => {}
    }

    let reality = get_mapping(proxy, "reality-opts");
    let tls = get_bool(proxy, "tls").unwrap_or(kind == "trojan" || kind == "hysteria2");
    if let Some(reality_options) = reality {
        stream.insert("security".to_owned(), JsonValue::String("reality".to_owned()));
        let mut settings = Map::new();
        let server_name = get_str(proxy, "servername")
            .or_else(|| get_str(proxy, "sni"))
            .unwrap_or("");
        if !server_name.is_empty() {
            settings.insert("serverName".to_owned(), JsonValue::String(server_name.to_owned()));
        }
        if let Some(public_key) = get_str(reality_options, "public-key") {
            settings.insert("publicKey".to_owned(), JsonValue::String(public_key.to_owned()));
        }
        if let Some(short_id) = get_str(reality_options, "short-id") {
            settings.insert("shortId".to_owned(), JsonValue::String(short_id.to_owned()));
        }
        if let Some(fingerprint) = get_str(proxy, "client-fingerprint").or_else(|| get_str(proxy, "fingerprint")) {
            settings.insert("fingerprint".to_owned(), JsonValue::String(fingerprint.to_owned()));
        }
        stream.insert("realitySettings".to_owned(), JsonValue::Object(settings));
    } else if tls {
        stream.insert("security".to_owned(), JsonValue::String("tls".to_owned()));
        let mut settings = Map::new();
        let server_name = get_str(proxy, "servername")
            .or_else(|| get_str(proxy, "sni"))
            .filter(|name| !name.is_empty());
        if let Some(server_name) = server_name {
            settings.insert("serverName".to_owned(), JsonValue::String(server_name.to_owned()));
        }
        if get_bool(proxy, "skip-cert-verify").unwrap_or(false) {
            warnings.push(format!(
                "proxy {:?} uses skip-cert-verify, which current Xray releases reject; the certificate still has to be valid",
                get_str(proxy, "name").unwrap_or_default()
            ));
        }
        let alpn = string_list(get(proxy, "alpn"));
        if !alpn.is_empty() {
            settings.insert("alpn".to_owned(), json!(alpn));
        }
        if let Some(fingerprint) = get_str(proxy, "client-fingerprint").or_else(|| get_str(proxy, "fingerprint")) {
            settings.insert("fingerprint".to_owned(), JsonValue::String(fingerprint.to_owned()));
        }
        if !settings.is_empty() {
            stream.insert("tlsSettings".to_owned(), JsonValue::Object(settings));
        }
    }

    let mut sockopt = Map::new();
    if get_bool(proxy, "tfo").unwrap_or(false) {
        sockopt.insert("tcpFastOpen".to_owned(), JsonValue::Bool(true));
    }
    if get_bool(proxy, "mptcp").unwrap_or(false) {
        sockopt.insert("tcpMptcp".to_owned(), JsonValue::Bool(true));
    }
    if let Some(dialer) = get_str(proxy, "dialer-proxy").filter(|dialer| !dialer.is_empty()) {
        sockopt.insert("dialerProxy".to_owned(), JsonValue::String(format!("proxy:{dialer}")));
    }
    if !sockopt.is_empty() {
        stream.insert("sockopt".to_owned(), JsonValue::Object(sockopt));
    }

    JsonValue::Object(stream)
}

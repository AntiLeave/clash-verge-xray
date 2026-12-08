use serde_json::{Map, Value as JsonValue, json};
use serde_yaml_ng::{Mapping, Value};

use crate::{
    model::NodeMeta,
    provider::ProxyEntry,
    util::{
        get, get_bool, get_mapping, get_str, get_string, get_u64, mapping_to_json, proxy_type_name, string_list,
        yaml_to_json,
    },
};

pub(crate) struct Outbound {
    pub config: JsonValue,
    pub meta: NodeMeta,
    pub dialer_proxy: Option<String>,
}

pub(crate) fn build_outbound(
    entry: &ProxyEntry,
    ech_dns_server: Option<&str>,
    warnings: &mut Vec<String>,
) -> Option<Outbound> {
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

    let mut stream = stream_settings(proxy, &kind, ech_dns_server, warnings)?;
    let dialer_proxy = get_string(proxy, "dialer-proxy").filter(|dialer| !dialer.is_empty());
    let (protocol, settings) = match kind.as_str() {
        "vless" => {
            let uuid = get_string(proxy, "uuid").unwrap_or_default();
            if uuid.is_empty() {
                warnings.push(format!("VLESS proxy {:?} has no uuid; skipped", entry.name));
                return None;
            }
            let mut settings = Map::new();
            settings.insert("address".to_owned(), JsonValue::String(server));
            settings.insert("port".to_owned(), JsonValue::Number(port.unwrap_or(0).into()));
            settings.insert("id".to_owned(), JsonValue::String(uuid));
            settings.insert(
                "encryption".to_owned(),
                JsonValue::String(get_string(proxy, "encryption").unwrap_or_else(|| "none".to_owned())),
            );
            if let Some(flow) = get_str(proxy, "flow").filter(|flow| !flow.is_empty()) {
                settings.insert("flow".to_owned(), JsonValue::String(flow.to_owned()));
            }
            ("vless", JsonValue::Object(settings))
        }
        "vmess" => {
            let uuid = get_string(proxy, "uuid").unwrap_or_default();
            if uuid.is_empty() {
                warnings.push(format!("VMess proxy {:?} has no uuid; skipped", entry.name));
                return None;
            }
            let mut settings = Map::new();
            settings.insert("address".to_owned(), JsonValue::String(server));
            settings.insert("port".to_owned(), JsonValue::Number(port.unwrap_or(0).into()));
            settings.insert("id".to_owned(), JsonValue::String(uuid));
            settings.insert(
                "security".to_owned(),
                JsonValue::String(get_string(proxy, "cipher").unwrap_or_else(|| "auto".to_owned())),
            );
            ("vmess", JsonValue::Object(settings))
        }
        "trojan" => {
            let password = get_string(proxy, "password").unwrap_or_default();
            if password.is_empty() {
                warnings.push(format!("Trojan proxy {:?} has no password; skipped", entry.name));
                return None;
            }
            let mut settings = Map::new();
            settings.insert("address".to_owned(), JsonValue::String(server));
            settings.insert("port".to_owned(), JsonValue::Number(port.unwrap_or(0).into()));
            settings.insert("password".to_owned(), JsonValue::String(password));
            ("trojan", JsonValue::Object(settings))
        }
        "ss" | "shadowsocks" => {
            if get(proxy, "plugin").is_some() {
                warnings.push(format!(
                    "Shadowsocks proxy {:?} uses a plugin, which Xray does not support; skipped",
                    entry.name
                ));
                return None;
            }
            let method = get_string(proxy, "cipher").unwrap_or_default();
            let password = get_string(proxy, "password").unwrap_or_default();
            if method.is_empty() || password.is_empty() {
                warnings.push(format!(
                    "Shadowsocks proxy {:?} has no cipher or password; skipped",
                    entry.name
                ));
                return None;
            }
            let mut settings = Map::new();
            settings.insert("address".to_owned(), JsonValue::String(server));
            settings.insert("port".to_owned(), JsonValue::Number(port.unwrap_or(0).into()));
            settings.insert("method".to_owned(), JsonValue::String(method));
            settings.insert("password".to_owned(), JsonValue::String(password));
            ("shadowsocks", JsonValue::Object(settings))
        }
        "socks" | "socks5" => {
            let mut settings = Map::new();
            settings.insert("address".to_owned(), JsonValue::String(server));
            settings.insert("port".to_owned(), JsonValue::Number(port.unwrap_or(0).into()));
            if let (Some(username), Some(password)) = (get_str(proxy, "username"), get_str(proxy, "password")) {
                settings.insert("user".to_owned(), JsonValue::String(username.to_owned()));
                settings.insert("pass".to_owned(), JsonValue::String(password.to_owned()));
            }
            ("socks", JsonValue::Object(settings))
        }
        "http" | "https" => {
            let mut settings = Map::new();
            settings.insert("address".to_owned(), JsonValue::String(server));
            settings.insert("port".to_owned(), JsonValue::Number(port.unwrap_or(0).into()));
            if let (Some(username), Some(password)) = (get_str(proxy, "username"), get_str(proxy, "password")) {
                settings.insert("user".to_owned(), JsonValue::String(username.to_owned()));
                settings.insert("pass".to_owned(), JsonValue::String(password.to_owned()));
            }
            ("http", JsonValue::Object(settings))
        }
        "wireguard" => {
            let private_key = get_string(proxy, "private-key").unwrap_or_default();
            let public_key = get_string(proxy, "public-key").unwrap_or_default();
            if private_key.is_empty() || public_key.is_empty() {
                warnings.push(format!(
                    "WireGuard proxy {:?} has no private/public key; skipped",
                    entry.name
                ));
                return None;
            }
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
            let allowed_ips = string_list(get(proxy, "allowed-ips"));
            let allowed_ips = if allowed_ips.is_empty() {
                json!(["0.0.0.0/0", "::/0"])
            } else {
                json!(allowed_ips)
            };
            let mut peer = Map::new();
            peer.insert("publicKey".to_owned(), JsonValue::String(public_key));
            peer.insert(
                "endpoint".to_owned(),
                JsonValue::String(format_endpoint(&server, port.unwrap_or(0))),
            );
            peer.insert("allowedIPs".to_owned(), allowed_ips);
            peer.insert("keepAlive".to_owned(), JsonValue::Number(keep_alive.into()));
            if let Some(pre_shared_key) = get_str(proxy, "pre-shared-key").filter(|key| !key.is_empty()) {
                peer.insert("preSharedKey".to_owned(), JsonValue::String(pre_shared_key.to_owned()));
            }
            let mut settings = Map::new();
            settings.insert("secretKey".to_owned(), JsonValue::String(private_key));
            settings.insert("address".to_owned(), json!(addresses));
            settings.insert("peers".to_owned(), JsonValue::Array(vec![JsonValue::Object(peer)]));
            settings.insert("mtu".to_owned(), JsonValue::Number(mtu.into()));
            if let Some(reserved) = get(proxy, "reserved")
                .and_then(|value| value.as_sequence())
                .and_then(|values| {
                    values
                        .iter()
                        .map(Value::as_u64)
                        .map(|value| u8::try_from(value?).ok())
                        .collect::<Option<Vec<_>>>()
                })
            {
                if reserved.len() == 3 {
                    settings.insert("reserved".to_owned(), JsonValue::String(base64_encode(&reserved)));
                } else {
                    warnings.push(format!(
                        "WireGuard proxy {:?} has an invalid reserved value; skipped",
                        entry.name
                    ));
                    return None;
                }
            }
            let dns = string_list(get(proxy, "dns"));
            if !dns.is_empty() {
                settings.insert("remoteDNS".to_owned(), json!(dns));
            }
            ("wireguard", JsonValue::Object(settings))
        }
        "hysteria2" | "hy2" => {
            if get_str(proxy, "obfs").is_some_and(|obfs| !obfs.is_empty()) {
                warnings.push(format!(
                    "Hysteria2 proxy {:?} uses obfs, which Xray does not support; skipped",
                    entry.name
                ));
                return None;
            }
            let password = get_string(proxy, "password").unwrap_or_default();
            if password.is_empty() {
                warnings.push(format!("Hysteria2 proxy {:?} has no password; skipped", entry.name));
                return None;
            }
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
        "masque" => {
            warnings.push(format!(
                "MASQUE proxy {:?} uses key material that Xray cannot consume; skipped",
                entry.name
            ));
            return None;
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
    outbound.insert("tag".to_owned(), JsonValue::String(tag));
    outbound.insert("protocol".to_owned(), JsonValue::String(protocol.to_owned()));
    outbound.insert("settings".to_owned(), settings);
    if let Some(stream) = stream.as_object().filter(|stream| !stream.is_empty()) {
        outbound.insert("streamSettings".to_owned(), JsonValue::Object(stream.clone()));
    }

    Some(Outbound {
        config: JsonValue::Object(outbound),
        dialer_proxy,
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

#[allow(clippy::cognitive_complexity)]
fn stream_settings(
    proxy: &Mapping,
    kind: &str,
    ech_dns_server: Option<&str>,
    warnings: &mut Vec<String>,
) -> Option<JsonValue> {
    let mut stream = Map::new();
    let network = get_str(proxy, "network").unwrap_or("tcp").to_ascii_lowercase();
    match network.as_str() {
        "ws" => {
            let options = get_mapping(proxy, "ws-opts");
            if options.is_some_and(|options| get_bool(options, "v2ray-http-upgrade").unwrap_or(false)) {
                append_httpupgrade(&mut stream, options);
            } else {
                append_websocket(&mut stream, proxy, options);
            }
        }
        "httpupgrade" => {
            append_httpupgrade(
                &mut stream,
                get_mapping(proxy, "httpupgrade-opts").or_else(|| get_mapping(proxy, "ws-opts")),
            );
        }
        "grpc" => {
            stream.insert("network".to_owned(), JsonValue::String("grpc".to_owned()));
            let mut grpc = Map::new();
            if let Some(options) = get_mapping(proxy, "grpc-opts") {
                if let Some(name) = get_str(options, "grpc-service-name") {
                    grpc.insert("serviceName".to_owned(), JsonValue::String(name.to_owned()));
                }
                if let Some(authority) = get_str(options, "authority") {
                    grpc.insert("authority".to_owned(), JsonValue::String(authority.to_owned()));
                }
                if get_str(options, "grpc-mode").is_some_and(|mode| mode.eq_ignore_ascii_case("multi")) {
                    grpc.insert("multiMode".to_owned(), JsonValue::Bool(true));
                }
            }
            stream.insert("grpcSettings".to_owned(), JsonValue::Object(grpc));
        }
        "h2" | "http" | "quic" => {
            warnings.push(format!(
                "proxy {:?} uses the removed {:?} transport and was skipped",
                get_str(proxy, "name").unwrap_or_default(),
                network
            ));
            return None;
        }
        "xhttp" | "splithttp" => {
            stream.insert("network".to_owned(), JsonValue::String("xhttp".to_owned()));
            if let Some(options) = get_mapping(proxy, "xhttp-opts").or_else(|| get_mapping(proxy, "splithttp-opts")) {
                append_xhttp_settings(&mut stream, proxy, options, kind, ech_dns_server, warnings);
            }
        }
        "kcp" => {
            stream.insert("network".to_owned(), JsonValue::String("mkcp".to_owned()));
            if let Some(options) = get_mapping(proxy, "kcp-opts") {
                let mut kcp = Map::new();
                for (source, target) in [
                    ("mtu", "mtu"),
                    ("tti", "tti"),
                    ("uplink-capacity", "uplinkCapacity"),
                    ("downlink-capacity", "downlinkCapacity"),
                    ("cwnd-multiplier", "cwndMultiplier"),
                    ("max-sending-window", "maxSendingWindow"),
                    ("seed", "seed"),
                ] {
                    if let Some(value) = get(options, source) {
                        kcp.insert(target.to_owned(), yaml_to_json(value));
                    }
                }
                if !kcp.is_empty() {
                    stream.insert("kcpSettings".to_owned(), JsonValue::Object(kcp));
                }
            }
        }
        "tcp" | "raw" => {}
        other => {
            warnings.push(format!(
                "proxy {:?} uses unsupported transport {other:?} and was skipped",
                get_str(proxy, "name").unwrap_or_default()
            ));
            return None;
        }
    }

    let reality = get_mapping(proxy, "reality-opts");
    let tls = get_bool(proxy, "tls").unwrap_or(matches!(kind, "trojan" | "hysteria2" | "https"));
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
        if let Some(fingerprint) = get_str(proxy, "client-fingerprint").filter(|fingerprint| !fingerprint.is_empty()) {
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
        append_tls_client_settings(&mut settings, proxy, ech_dns_server, warnings);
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
    if !sockopt.is_empty() {
        stream.insert("sockopt".to_owned(), JsonValue::Object(sockopt));
    }

    Some(JsonValue::Object(stream))
}

fn append_tls_client_settings(
    settings: &mut Map<String, JsonValue>,
    proxy: &Mapping,
    ech_dns_server: Option<&str>,
    warnings: &mut Vec<String>,
) {
    if let Some(fingerprint) = get_str(proxy, "client-fingerprint").filter(|fingerprint| !fingerprint.is_empty()) {
        settings.insert("fingerprint".to_owned(), JsonValue::String(fingerprint.to_owned()));
    }
    if let Some(fingerprint) = get_str(proxy, "fingerprint").filter(|fingerprint| !fingerprint.is_empty()) {
        settings.insert(
            "pinnedPeerCertSha256".to_owned(),
            JsonValue::String(fingerprint.to_owned()),
        );
    }
    if let Some(name) = get_str(proxy, "name-cert-verify").filter(|name| !name.is_empty()) {
        settings.insert("verifyPeerCertByName".to_owned(), JsonValue::String(name.to_owned()));
    }
    if let Some(ech) = get_mapping(proxy, "ech-opts").filter(|ech| get_bool(ech, "enable").unwrap_or(false)) {
        if let Some(config) = get_str(ech, "config").filter(|config| !config.is_empty()) {
            settings.insert("echConfigList".to_owned(), JsonValue::String(config.to_owned()));
        } else {
            let query = get_str(ech, "query-server-name")
                .filter(|query| !query.is_empty())
                .or_else(|| get_str(proxy, "servername").or_else(|| get_str(proxy, "sni")));
            if let (Some(query), Some(dns)) = (query, ech_dns_server) {
                settings.insert("echConfigList".to_owned(), JsonValue::String(format!("{query}+{dns}")));
            } else {
                warnings.push(format!(
                    "proxy {:?} uses dynamic ECH discovery without a query name or DNS server; ignored",
                    get_str(proxy, "name").unwrap_or_default()
                ));
            }
        }
    }
    let certificate = get_str(proxy, "certificate").filter(|certificate| !certificate.is_empty());
    let private_key = get_str(proxy, "private-key").filter(|private_key| !private_key.is_empty());
    if certificate.is_some() || private_key.is_some() {
        let mut entry = Map::new();
        if let Some(certificate) = certificate {
            entry.insert(
                "certificate".to_owned(),
                JsonValue::Array(vec![JsonValue::String(certificate.to_owned())]),
            );
        }
        if let Some(private_key) = private_key {
            entry.insert(
                "key".to_owned(),
                JsonValue::Array(vec![JsonValue::String(private_key.to_owned())]),
            );
        }
        entry.insert("usage".to_owned(), JsonValue::String("encipherment".to_owned()));
        settings.insert(
            "certificates".to_owned(),
            JsonValue::Array(vec![JsonValue::Object(entry)]),
        );
    }
}

fn append_xhttp_settings(
    stream: &mut Map<String, JsonValue>,
    proxy: &Mapping,
    options: &Mapping,
    kind: &str,
    ech_dns_server: Option<&str>,
    warnings: &mut Vec<String>,
) {
    let mut xhttp = Map::new();
    for (source, target) in [
        ("path", "path"),
        ("host", "host"),
        ("mode", "mode"),
        ("no-grpc-header", "noGRPCHeader"),
        ("x-padding-bytes", "xPaddingBytes"),
        ("x-padding-obfs-mode", "xPaddingObfsMode"),
        ("x-padding-key", "xPaddingKey"),
        ("x-padding-header", "xPaddingHeader"),
        ("x-padding-placement", "xPaddingPlacement"),
        ("x-padding-method", "xPaddingMethod"),
        ("uplink-http-method", "uplinkHTTPMethod"),
        ("session-placement", "sessionIDPlacement"),
        ("session-key", "sessionIDKey"),
        ("session-table", "sessionIDTable"),
        ("session-length", "sessionIDLength"),
        ("seq-placement", "seqPlacement"),
        ("seq-key", "seqKey"),
        ("uplink-data-placement", "uplinkDataPlacement"),
        ("uplink-data-key", "uplinkDataKey"),
        ("uplink-chunk-size", "uplinkChunkSize"),
        ("sc-max-each-post-bytes", "scMaxEachPostBytes"),
        ("sc-min-posts-interval-ms", "scMinPostsIntervalMs"),
        ("extra", "extra"),
    ] {
        if let Some(value) = get(options, source) {
            xhttp.insert(target.to_owned(), yaml_to_json(value));
        }
    }
    if let Some(headers) = get_mapping(options, "headers") {
        xhttp.insert("headers".to_owned(), mapping_to_json(headers));
    }
    if let Some(reuse) = get_mapping(options, "reuse-settings") {
        let mut xmux = Map::new();
        for (source, target) in [
            ("max-concurrency", "maxConcurrency"),
            ("max-connections", "maxConnections"),
            ("c-max-reuse-times", "cMaxReuseTimes"),
            ("h-max-request-times", "hMaxRequestTimes"),
            ("h-max-reusable-secs", "hMaxReusableSecs"),
            ("h-keep-alive-period", "hKeepAlivePeriod"),
        ] {
            if let Some(value) = get(reuse, source) {
                xmux.insert(target.to_owned(), yaml_to_json(value));
            }
        }
        if !xmux.is_empty() {
            xhttp.insert("xmux".to_owned(), JsonValue::Object(xmux));
        }
    }
    if get(options, "max-receive-buffer-per-stream").is_some() {
        warnings.push(format!(
            "proxy {:?} uses xhttp-opts.max-receive-buffer-per-stream, which Xray does not support; ignored",
            get_str(proxy, "name").unwrap_or_default()
        ));
    }
    if let Some(download) = get_mapping(options, "download-settings") {
        append_xhttp_download_settings(&mut xhttp, proxy, options, download, kind, ech_dns_server, warnings);
    }
    if !xhttp.is_empty() {
        stream.insert("xhttpSettings".to_owned(), JsonValue::Object(xhttp));
    }
}

fn append_xhttp_download_settings(
    xhttp: &mut Map<String, JsonValue>,
    proxy: &Mapping,
    options: &Mapping,
    download: &Mapping,
    kind: &str,
    ech_dns_server: Option<&str>,
    warnings: &mut Vec<String>,
) {
    let name = get_str(proxy, "name").unwrap_or_default();
    if get_str(options, "mode").is_some_and(|mode| mode.eq_ignore_ascii_case("stream-one")) {
        warnings.push(format!(
            "proxy {name:?} uses xhttp-opts.download-settings with stream-one mode; ignored"
        ));
        return;
    }

    let mut synthetic = proxy.clone();
    synthetic.insert("network".into(), Value::String("xhttp".into()));
    synthetic.remove("dialer-proxy");
    for key in [
        "server",
        "port",
        "tls",
        "alpn",
        "ech-opts",
        "reality-opts",
        "skip-cert-verify",
        "name-cert-verify",
        "fingerprint",
        "certificate",
        "private-key",
        "servername",
        "client-fingerprint",
    ] {
        if let Some(value) = get(download, key) {
            synthetic.insert(key.into(), value.clone());
        }
    }
    for key in ["shadow-tls-opts", "restls-opts", "jls-opts"] {
        if get(download, key).is_some() {
            warnings.push(format!(
                "proxy {name:?} uses xhttp-opts.download-settings.{key}, which the Xray translator does not support; ignored"
            ));
        }
    }
    if get(download, "max-receive-buffer-per-stream").is_some() {
        warnings.push(format!(
            "proxy {name:?} uses xhttp-opts.download-settings.max-receive-buffer-per-stream, which Xray does not support; ignored"
        ));
    }

    let mut xhttp_options = get_mapping(proxy, "xhttp-opts")
        .or_else(|| get_mapping(proxy, "splithttp-opts"))
        .cloned()
        .unwrap_or_default();
    xhttp_options.remove("download-settings");
    for key in ["path", "host", "headers", "reuse-settings"] {
        if let Some(value) = get(download, key) {
            xhttp_options.insert(key.into(), value.clone());
        }
    }
    synthetic.insert("xhttp-opts".into(), Value::Mapping(xhttp_options));

    let Some(nested) = stream_settings(&synthetic, kind, ech_dns_server, warnings) else {
        return;
    };
    let Some(mut nested) = nested.as_object().cloned() else {
        return;
    };
    if let Some(server) = get_str(&synthetic, "server").filter(|server| !server.is_empty()) {
        nested.insert("address".to_owned(), JsonValue::String(server.to_owned()));
    }
    if let Some(port) = get(&synthetic, "port") {
        nested.insert("port".to_owned(), yaml_to_json(port));
    }
    xhttp.insert("downloadSettings".to_owned(), JsonValue::Object(nested));
}

pub(crate) fn set_dialer_proxy(outbound: &mut Map<String, JsonValue>, dialer: &str) {
    let stream = outbound
        .entry("streamSettings".to_owned())
        .or_insert_with(|| JsonValue::Object(Map::new()));
    if !stream.is_object() {
        *stream = JsonValue::Object(Map::new());
    }
    let Some(stream) = stream.as_object_mut() else {
        return;
    };
    let sockopt = stream
        .entry("sockopt".to_owned())
        .or_insert_with(|| JsonValue::Object(Map::new()));
    if let Some(sockopt) = sockopt.as_object_mut() {
        sockopt.insert("dialerProxy".to_owned(), JsonValue::String(dialer.to_owned()));
    }
}

fn append_websocket(stream: &mut Map<String, JsonValue>, proxy: &Mapping, options: Option<&Mapping>) {
    stream.insert("network".to_owned(), JsonValue::String("ws".to_owned()));
    let mut ws = Map::new();
    let path = options
        .and_then(|options| get_str(options, "path"))
        .or_else(|| get_str(proxy, "ws-path"));
    if let Some(path) = path {
        let max_early_data = options
            .and_then(|options| get_u64(options, "max-early-data"))
            .filter(|value| *value > 0);
        let path = match max_early_data {
            Some(max_early_data) => {
                let separator = if path.contains('?') { '&' } else { '?' };
                format!("{path}{separator}ed={max_early_data}")
            }
            None => path.to_owned(),
        };
        ws.insert("path".to_owned(), JsonValue::String(path));
    }
    if let Some(headers) = options
        .and_then(|options| get_mapping(options, "headers"))
        .or_else(|| get_mapping(proxy, "ws-headers"))
    {
        ws.insert("headers".to_owned(), mapping_to_json(headers));
    }
    if let Some(heartbeat) = options
        .and_then(|options| get_u64(options, "heartbeat-period"))
        .filter(|value| *value > 0)
    {
        ws.insert("heartbeatPeriod".to_owned(), JsonValue::Number(heartbeat.into()));
    }
    if !ws.is_empty() {
        stream.insert("wsSettings".to_owned(), JsonValue::Object(ws));
    }
}

fn format_endpoint(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::new();
    for chunk in bytes.chunks(3) {
        let value = (u32::from(chunk[0]) << 16)
            | (chunk.get(1).copied().map_or(0, |byte| u32::from(byte) << 8))
            | chunk.get(2).copied().map_or(0, u32::from);
        encoded.push(ALPHABET[((value >> 18) & 0x3f) as usize] as char);
        encoded.push(ALPHABET[((value >> 12) & 0x3f) as usize] as char);
        encoded.push(if chunk.len() > 1 {
            ALPHABET[((value >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        encoded.push(if chunk.len() > 2 {
            ALPHABET[(value & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    encoded
}

fn append_httpupgrade(stream: &mut Map<String, JsonValue>, options: Option<&Mapping>) {
    stream.insert("network".to_owned(), JsonValue::String("httpupgrade".to_owned()));
    let mut upgrade = Map::new();
    if let Some(options) = options {
        if let Some(path) = get_str(options, "path") {
            upgrade.insert("path".to_owned(), JsonValue::String(path.to_owned()));
        }
        if let Some(headers) = get_mapping(options, "headers") {
            let mut headers = mapping_to_json(headers);
            let mut host = None;
            if let Some(headers) = headers.as_object_mut()
                && let Some((key, value)) = headers
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case("host"))
                    .map(|(key, value)| (key.clone(), value.clone()))
            {
                host = value.as_str().map(ToOwned::to_owned);
                headers.remove(&key);
            }
            if let Some(host) = host {
                upgrade.insert("host".to_owned(), JsonValue::String(host));
            }
            if headers.as_object().is_some_and(|headers| !headers.is_empty()) {
                upgrade.insert("headers".to_owned(), headers);
            }
        }
        if let Some(host) = get_str(options, "host") {
            upgrade.insert("host".to_owned(), JsonValue::String(host.to_owned()));
        }
    }
    if !upgrade.is_empty() {
        stream.insert("httpupgradeSettings".to_owned(), JsonValue::Object(upgrade));
    }
}

mod dns;
mod error;
mod group;
mod inbound;
mod model;
mod provider;
mod proxy;
mod routing;
mod util;

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value as JsonValue, json};
use serde_yaml_ng::{Mapping, Value};

pub use error::{Result, TranslationError};
pub use model::{
    GroupMeta, NodeMeta, ProbeSlotMeta, ProviderMeta, RuleMeta, RuleProviderMeta, RuntimeMeta, SubscriptionInfo,
    TunMeta, XrayMetadata,
};
pub use provider::ProviderStore;

use crate::util::{get_bool, get_mapping, get_sequence, get_str, get_u64};

#[derive(Debug, Clone)]
pub struct TranslationOptions {
    pub api_listen: String,
    pub probe_port: Option<u16>,
    pub probe_ports: Vec<u16>,
    pub mixed_port_override: Option<u16>,
    pub group_selections: BTreeMap<String, String>,
}

impl Default for TranslationOptions {
    fn default() -> Self {
        Self {
            api_listen: "127.0.0.1:19090".to_owned(),
            probe_port: None,
            probe_ports: Vec::new(),
            mixed_port_override: None,
            group_selections: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Translation {
    pub config: JsonValue,
    pub metadata: XrayMetadata,
    pub warnings: Vec<String>,
}

pub fn translate(config: &Mapping, options: &TranslationOptions, store: &ProviderStore) -> Result<Translation> {
    let mut warnings = Vec::new();
    let mode = routing::mode(config);
    let ipv6 = get_bool(config, "ipv6").unwrap_or(false);
    let log_level = get_str(config, "log-level").unwrap_or("info").to_ascii_lowercase();
    let tun_enabled = get_mapping(config, "tun")
        .and_then(|tun| get_bool(tun, "enable"))
        .unwrap_or(false);

    let entries = provider::proxy_entries(config, store);
    let ech_dns_server = dns::ech_dns_server(config);
    let mut nodes = BTreeMap::new();
    let mut outbounds = Vec::new();

    for entry in &entries {
        if let Some(outbound) = proxy::build_outbound(entry, ech_dns_server.as_deref(), &mut warnings) {
            nodes.insert(entry.name.clone(), outbound.meta.clone());
            outbounds.push(outbound);
        }
    }

    let groups = group::build_groups(config, &entries, &outbounds, &mut warnings);
    let dialer_groups = apply_dialer_proxies(&mut outbounds, &groups, &options.group_selections, &mut warnings);

    let dns_plan = dns::build_dns(config, ipv6, tun_enabled, store, &mut warnings);
    let (inbound_plan, inbound_warnings) = inbound::build_inbounds(config, options.mixed_port_override);
    warnings.extend(inbound_warnings);

    let resolver = routing::TargetResolver {
        group_tags: &groups.group_tags,
        node_tags: &groups.node_tags,
        relay_groups: &groups.relay_groups,
    };
    let mut rules = routing::build_rules(
        config,
        store,
        &resolver,
        &mode,
        dns_plan.dns_outbound,
        &inbound_plan.tunnel_routes,
        &mut warnings,
    );
    let probe_ports = if options.probe_ports.is_empty() {
        vec![options.probe_port.unwrap_or(19091)]
    } else {
        options.probe_ports.clone()
    };
    let probe_slots = probe_ports
        .iter()
        .enumerate()
        .map(|(index, port)| ProbeSlotMeta {
            port: *port,
            balancer: if index == 0 {
                "probe".to_owned()
            } else {
                format!("probe:{index}")
            },
        })
        .collect::<Vec<_>>();
    let probe_rule_index = usize::from(dns_plan.dns_outbound);
    for (index, slot) in probe_slots.iter().enumerate() {
        let inbound_tag = if index == 0 {
            "probe".to_owned()
        } else {
            format!("probe:{index}")
        };
        rules.insert(
            (probe_rule_index + index).min(rules.len()),
            json!({
                "type": "field",
                "inboundTag": [inbound_tag],
                "balancerTag": slot.balancer
            }),
        );
    }

    let mut xray_outbounds = vec![
        json!({ "tag": "block", "protocol": "blackhole" }),
        json!({ "tag": "direct", "protocol": "freedom" }),
    ];
    if dns_plan.dns_outbound {
        xray_outbounds.push(json!({ "tag": "dns-out", "protocol": "dns" }));
    }
    xray_outbounds.extend(outbounds.into_iter().map(|outbound| outbound.config));
    xray_outbounds.extend(groups.relay_outbounds);

    let mut inbounds = inbound_plan.inbounds;
    for (index, slot) in probe_slots.iter().enumerate() {
        let tag = if index == 0 {
            "probe".to_owned()
        } else {
            format!("probe:{index}")
        };
        inbounds.push(json!({
            "tag": tag,
            "listen": "127.0.0.1",
            "port": slot.port,
            "protocol": "socks",
            "settings": { "auth": "noauth", "udp": false },
            "sniffing": { "enabled": true, "destOverride": ["http", "tls"] }
        }));
    }
    if let Some(tun) = inbound::build_tun(config, ipv6, dns_plan.fake_ip) {
        inbounds.insert(0, tun);
    }

    let mut root = Map::new();
    root.insert("log".to_owned(), json!({ "loglevel": xray_log_level(&log_level) }));
    root.insert(
        "api".to_owned(),
        json!({
            "tag": "api",
            "listen": options.api_listen,
            "services": ["RoutingService", "StatsService", "LoggerService"]
        }),
    );
    root.insert("stats".to_owned(), json!({}));
    root.insert(
        "policy".to_owned(),
        json!({
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true,
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true
            }
        }),
    );
    root.insert("inbounds".to_owned(), JsonValue::Array(inbounds));
    root.insert("outbounds".to_owned(), JsonValue::Array(xray_outbounds));
    let mut routing = Map::new();
    routing.insert(
        "domainStrategy".to_owned(),
        JsonValue::String("IPIfNonMatch".to_owned()),
    );
    routing.insert("rules".to_owned(), JsonValue::Array(rules));
    let mut balancers = groups.balancers;
    for slot in &probe_slots {
        balancers.push(json!({
            "tag": slot.balancer,
            "selector": ["proxy:"],
            "strategy": { "type": "random" }
        }));
    }
    routing.insert("balancers".to_owned(), JsonValue::Array(balancers));
    root.insert("routing".to_owned(), JsonValue::Object(routing));
    if let Some(observatory) = groups.observatory {
        root.insert("observatory".to_owned(), observatory);
    }
    if let Some(fakedns) = dns_plan.fakedns {
        root.insert("fakedns".to_owned(), fakedns);
    }
    if let Some(dns) = dns_plan.dns {
        root.insert("dns".to_owned(), dns);
    }

    let runtime = RuntimeMeta {
        mode,
        mixed_port: inbound_plan.mixed_port,
        socks_port: inbound_plan.socks_port,
        http_port: inbound_plan.http_port,
        allow_lan: get_bool(config, "allow-lan").unwrap_or(false),
        ipv6,
        log_level,
        tun: tun_meta(config),
    };

    let mut rule_providers = BTreeMap::new();
    for name in routing::rule_provider_names(config) {
        let payload_len = provider::rule_provider_payload(config, store, &name).map_or(0, |(_, payload)| payload.len());
        if let Some(meta) = provider::rule_provider_meta(config, store, &name, payload_len) {
            rule_providers.insert(name, meta);
        }
    }

    let metadata = XrayMetadata {
        runtime,
        nodes,
        groups: groups.groups,
        providers: provider::provider_metas(config, &entries),
        rule_providers,
        rules: routing::rule_metadata(config),
        node_tags: groups.node_tags,
        group_tags: groups.group_tags,
        dialer_groups,
        probe_slots,
        probe_port: probe_ports[0],
        probe_balancer: "probe".to_owned(),
    };

    Ok(Translation {
        config: JsonValue::Object(root),
        metadata,
        warnings,
    })
}

struct DialerContext<'a> {
    groups: &'a [GroupMeta],
    node_tags: &'a BTreeMap<String, String>,
    group_tags: &'a BTreeMap<String, String>,
    relay_groups: &'a std::collections::HashSet<String>,
    selections: &'a BTreeMap<String, String>,
}

fn apply_dialer_proxies(
    outbounds: &mut [proxy::Outbound],
    groups: &group::GroupsPlan,
    selections: &BTreeMap<String, String>,
    warnings: &mut Vec<String>,
) -> BTreeSet<String> {
    let context = DialerContext {
        groups: &groups.groups,
        node_tags: &groups.node_tags,
        group_tags: &groups.group_tags,
        relay_groups: &groups.relay_groups,
        selections,
    };
    let mut dialer_groups = BTreeSet::new();
    for outbound in outbounds {
        let Some(dialer) = outbound.dialer_proxy.take() else {
            continue;
        };
        let Some(tag) = resolve_dialer_tag(&dialer, &context, &mut dialer_groups, &mut BTreeSet::new(), warnings)
        else {
            warnings.push(format!(
                "proxy {:?} uses dialer-proxy {:?}, which has no Xray outbound; chaining is disabled",
                outbound.meta.name, dialer
            ));
            continue;
        };
        if tag == "block" {
            warnings.push(format!(
                "proxy {:?} uses dialer-proxy {:?}, which resolves to REJECT; chaining is disabled",
                outbound.meta.name, dialer
            ));
            continue;
        }
        if let Some(config) = outbound.config.as_object_mut() {
            proxy::set_dialer_proxy(config, &tag);
        }
    }
    dialer_groups
}

fn resolve_dialer_tag(
    target: &str,
    context: &DialerContext<'_>,
    dialer_groups: &mut BTreeSet<String>,
    visiting: &mut BTreeSet<String>,
    warnings: &mut Vec<String>,
) -> Option<String> {
    if let Some(tag) = context.node_tags.get(target) {
        return Some(tag.clone());
    }
    match target {
        "DIRECT" => return Some("direct".to_owned()),
        "REJECT" | "REJECT-DROP" => return Some("block".to_owned()),
        _ => {}
    }
    if !visiting.insert(target.to_owned()) {
        warnings.push(format!(
            "dialer-proxy group {target:?} contains a cycle; chaining is disabled"
        ));
        return None;
    }
    let result = if context.relay_groups.contains(target) {
        dialer_groups.insert(target.to_owned());
        context.group_tags.get(target).cloned()
    } else if let Some(group) = context.groups.iter().find(|group| group.name == target) {
        dialer_groups.insert(target.to_owned());
        let selected = context
            .selections
            .get(target)
            .filter(|member| group.members.iter().any(|candidate| candidate == *member));
        if context.selections.contains_key(target) && selected.is_none() {
            warnings.push(format!(
                "dialer-proxy group {target:?} has a stale selection; falling back to its first member"
            ));
        }
        let member = selected.or_else(|| group.members.first());
        if member.is_none() {
            warnings.push(format!(
                "dialer-proxy group {target:?} has no members; chaining is disabled"
            ));
        }
        if selected.is_none()
            && matches!(group.group_type.as_str(), "URLTest" | "Fallback" | "LoadBalance")
            && let Some(member) = member
        {
            warnings.push(format!(
                "dialer-proxy group {target:?} is dynamic; using its first member {member:?}"
            ));
        }
        member.and_then(|member| resolve_dialer_tag(member, context, dialer_groups, visiting, warnings))
    } else {
        None
    };
    visiting.remove(target);
    result
}

fn xray_log_level(level: &str) -> &'static str {
    match level {
        "silent" | "none" => "none",
        "error" => "error",
        "warning" | "warn" => "warning",
        "debug" => "debug",
        _ => "info",
    }
}

fn tun_meta(config: &Mapping) -> TunMeta {
    let tun = get_mapping(config, "tun");
    TunMeta {
        enable: tun.and_then(|tun| get_bool(tun, "enable")).unwrap_or(false),
        device: tun.and_then(|tun| get_str(tun, "device")).unwrap_or("Xray").to_owned(),
        stack: tun.and_then(|tun| get_str(tun, "stack")).unwrap_or("Mixed").to_owned(),
        auto_route: tun.and_then(|tun| get_bool(tun, "auto-route")).unwrap_or(false),
        auto_detect_interface: tun
            .and_then(|tun| get_bool(tun, "auto-detect-interface"))
            .unwrap_or(false),
        strict_route: tun.and_then(|tun| get_bool(tun, "strict-route")).unwrap_or(false),
        mtu: tun
            .and_then(|tun| get_u64(tun, "mtu"))
            .and_then(|mtu| u32::try_from(mtu).ok())
            .unwrap_or(1500),
        dns_hijack: tun
            .and_then(|tun| get_sequence(tun, "dns-hijack"))
            .map_or_default(|items| items.iter().filter_map(Value::as_str).map(ToOwned::to_owned).collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn translate_yaml(yaml: &str) -> Translation {
        translate_yaml_with_selections(yaml, &[])
    }

    fn translate_yaml_with_selections(yaml: &str, selections: &[(&str, &str)]) -> Translation {
        let config: Mapping = serde_yaml_ng::from_str(yaml).expect("test config should parse");
        let options = TranslationOptions {
            group_selections: selections
                .iter()
                .map(|(group, node)| ((*group).to_owned(), (*node).to_owned()))
                .collect(),
            ..Default::default()
        };
        translate(&config, &options, &ProviderStore::default()).expect("translation should succeed")
    }

    fn outbound<'a>(translation: &'a Translation, tag: &str) -> &'a JsonValue {
        translation
            .config
            .get("outbounds")
            .and_then(JsonValue::as_array)
            .and_then(|outbounds| {
                outbounds.iter().find(|outbound| {
                    outbound
                        .get("tag")
                        .and_then(JsonValue::as_str)
                        .is_some_and(|value| value == tag)
                })
            })
            .expect("outbound should exist")
    }

    #[test]
    fn vless_outbound_uses_the_flat_xray_format() {
        let translation = translate_yaml(
            r"
proxies:
  - name: node
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    flow: xtls-rprx-vision
    encryption: none
",
        );
        let settings = outbound(&translation, "proxy:node").get("settings").unwrap();
        assert_eq!(settings.get("address").and_then(JsonValue::as_str), Some("example.com"));
        assert_eq!(settings.get("port").and_then(JsonValue::as_u64), Some(443));
        assert_eq!(
            settings.get("id").and_then(JsonValue::as_str),
            Some("11111111-1111-1111-1111-111111111111")
        );
        assert_eq!(
            settings.get("flow").and_then(JsonValue::as_str),
            Some("xtls-rprx-vision")
        );
        assert_eq!(settings.get("encryption").and_then(JsonValue::as_str), Some("none"));
        assert!(settings.get("vnext").is_none());
    }

    #[test]
    fn xhttp_options_are_mapped_to_xray_fields() {
        let translation = translate_yaml(
            r"
proxies:
  - name: node
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    network: xhttp
    tls: true
    servername: example.com
    xhttp-opts:
      path: /api
      host: example.com
      mode: packet-up
      uplink-http-method: PUT
      x-padding-bytes: 64-128
      x-padding-obfs-mode: true
      x-padding-method: tokenish
      x-padding-placement: query
      x-padding-key: sig
      session-placement: header
      session-key: X-Auth-Token
      seq-placement: query
      seq-key: chunk
      no-grpc-header: true
      reuse-settings:
        max-connections: 4-8
        c-max-reuse-times: 10
",
        );
        let xhttp = outbound(&translation, "proxy:node")
            .pointer("/streamSettings/xhttpSettings")
            .expect("xhttp settings should exist");
        for (key, value) in [
            ("path", "/api"),
            ("host", "example.com"),
            ("mode", "packet-up"),
            ("uplinkHTTPMethod", "PUT"),
            ("xPaddingBytes", "64-128"),
            ("xPaddingMethod", "tokenish"),
            ("xPaddingPlacement", "query"),
            ("xPaddingKey", "sig"),
            ("sessionIDPlacement", "header"),
            ("sessionIDKey", "X-Auth-Token"),
            ("seqPlacement", "query"),
            ("seqKey", "chunk"),
        ] {
            assert_eq!(xhttp.get(key).and_then(JsonValue::as_str), Some(value), "{key}");
        }
        assert_eq!(xhttp.get("xPaddingObfsMode").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(xhttp.get("noGRPCHeader").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            xhttp.pointer("/xmux/maxConnections").and_then(JsonValue::as_str),
            Some("4-8")
        );
        assert_eq!(
            xhttp.pointer("/xmux/cMaxReuseTimes").and_then(JsonValue::as_u64),
            Some(10)
        );
    }

    #[test]
    fn probe_slots_create_isolated_inbounds_rules_and_balancers() {
        let config: Mapping = serde_yaml_ng::from_str("{}").expect("test config should parse");
        let options = TranslationOptions {
            probe_ports: vec![19091, 19092],
            ..Default::default()
        };
        let translation = translate(&config, &options, &ProviderStore::default()).expect("translation should succeed");
        assert_eq!(translation.metadata.probe_slots.len(), 2);
        assert_eq!(translation.metadata.probe_port, 19091);
        let inbounds = translation
            .config
            .get("inbounds")
            .and_then(JsonValue::as_array)
            .expect("inbounds should exist");
        assert!(
            inbounds
                .iter()
                .any(|inbound| inbound.get("tag").and_then(JsonValue::as_str) == Some("probe"))
        );
        assert!(
            inbounds
                .iter()
                .any(|inbound| inbound.get("tag").and_then(JsonValue::as_str) == Some("probe:1"))
        );
        let rules = translation
            .config
            .pointer("/routing/rules")
            .and_then(JsonValue::as_array)
            .expect("rules should exist");
        assert_eq!(rules.iter().filter(|rule| rule.get("inboundTag").is_some()).count(), 2);
        let balancers = translation
            .config
            .pointer("/routing/balancers")
            .and_then(JsonValue::as_array)
            .expect("balancers should exist");
        for tag in ["probe", "probe:1"] {
            assert!(
                balancers
                    .iter()
                    .any(|balancer| balancer.get("tag").and_then(JsonValue::as_str) == Some(tag))
            );
        }
    }

    #[test]
    fn xhttp_download_settings_are_mapped() {
        let translation = translate_yaml(
            r"
proxies:
  - name: node
    type: vless
    server: main.example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    network: xhttp
    tls: true
    servername: main.example.com
    xhttp-opts:
      path: /main
      host: main.example.com
      mode: packet-up
      download-settings:
        server: down.example.com
        port: 8443
        path: /down
        host: down.example.com
        tls: true
        servername: down.example.com
",
        );
        let download = outbound(&translation, "proxy:node")
            .pointer("/streamSettings/xhttpSettings/downloadSettings")
            .expect("download settings should exist");
        assert_eq!(
            download.get("address").and_then(JsonValue::as_str),
            Some("down.example.com")
        );
        assert_eq!(download.get("port").and_then(JsonValue::as_u64), Some(8443));
        assert_eq!(download.get("network").and_then(JsonValue::as_str), Some("xhttp"));
        assert_eq!(download.get("security").and_then(JsonValue::as_str), Some("tls"));
        assert_eq!(
            download.pointer("/xhttpSettings/path").and_then(JsonValue::as_str),
            Some("/down")
        );
        assert_eq!(
            download.pointer("/xhttpSettings/host").and_then(JsonValue::as_str),
            Some("down.example.com")
        );
        assert_eq!(
            download.pointer("/tlsSettings/serverName").and_then(JsonValue::as_str),
            Some("down.example.com")
        );
        assert!(download.pointer("/xhttpSettings/downloadSettings").is_none());
    }

    #[test]
    fn static_ech_config_is_mapped_to_tls_settings() {
        let translation = translate_yaml(
            r"
proxies:
  - name: node
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    ech-opts:
      enable: true
      config: AQIDBA==
",
        );
        assert_eq!(
            outbound(&translation, "proxy:node")
                .pointer("/streamSettings/tlsSettings/echConfigList")
                .and_then(JsonValue::as_str),
            Some("AQIDBA==")
        );
    }

    #[test]
    fn dynamic_ech_uses_the_configured_nameserver() {
        let translation = translate_yaml(
            r"
dns:
  nameserver:
    - https://doh.pub/dns-query
proxies:
  - name: node
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    ech-opts:
      enable: true
      query-server-name: cloudflarestaging.com
",
        );
        assert_eq!(
            outbound(&translation, "proxy:node")
                .pointer("/streamSettings/tlsSettings/echConfigList")
                .and_then(JsonValue::as_str),
            Some("cloudflarestaging.com+https://doh.pub/dns-query")
        );
    }

    #[test]
    fn dynamic_ech_uses_the_default_nameserver_when_dns_is_absent() {
        let translation = translate_yaml(
            r"
proxies:
  - name: node
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    ech-opts:
      enable: true
      query-server-name: cloudflarestaging.com
",
        );
        assert_eq!(
            outbound(&translation, "proxy:node")
                .pointer("/streamSettings/tlsSettings/echConfigList")
                .and_then(JsonValue::as_str),
            Some("cloudflarestaging.com+https://1.1.1.1/dns-query")
        );
    }

    #[test]
    fn tls_client_identity_and_pins_are_mapped() {
        let translation = translate_yaml(
            r"
proxies:
  - name: node
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    client-fingerprint: chrome
    fingerprint: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    name-cert-verify: example.com
    certificate: fake-certificate
    private-key: fake-key
",
        );
        let tls = outbound(&translation, "proxy:node")
            .pointer("/streamSettings/tlsSettings")
            .expect("tls settings should exist");
        assert_eq!(tls.get("fingerprint").and_then(JsonValue::as_str), Some("chrome"));
        assert_eq!(
            tls.get("pinnedPeerCertSha256").and_then(JsonValue::as_str),
            Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        );
        assert_eq!(
            tls.get("verifyPeerCertByName").and_then(JsonValue::as_str),
            Some("example.com")
        );
        assert_eq!(
            tls.pointer("/certificates/0/certificate/0").and_then(JsonValue::as_str),
            Some("fake-certificate")
        );
        assert_eq!(
            tls.pointer("/certificates/0/key/0").and_then(JsonValue::as_str),
            Some("fake-key")
        );
        assert_eq!(
            tls.pointer("/certificates/0/usage").and_then(JsonValue::as_str),
            Some("encipherment")
        );
    }

    #[test]
    fn dialer_proxy_group_resolves_to_its_selected_member() {
        let yaml = r"
proxies:
  - name: chain
    type: trojan
    server: chain.example.com
    port: 443
    password: secret
  - name: exit
    type: trojan
    server: exit.example.com
    port: 443
    password: secret
    dialer-proxy: Chain
proxy-groups:
  - name: Chain
    type: select
    proxies: [DIRECT, chain]
";
        let default_translation = translate_yaml(yaml);
        assert_eq!(
            outbound(&default_translation, "proxy:exit")
                .pointer("/streamSettings/sockopt/dialerProxy")
                .and_then(JsonValue::as_str),
            Some("direct")
        );
        assert!(default_translation.metadata.dialer_groups.contains("Chain"));

        let selected_translation = translate_yaml_with_selections(yaml, &[("Chain", "chain")]);
        assert_eq!(
            outbound(&selected_translation, "proxy:exit")
                .pointer("/streamSettings/sockopt/dialerProxy")
                .and_then(JsonValue::as_str),
            Some("proxy:chain")
        );
    }

    #[test]
    fn concrete_dialer_proxy_keeps_using_the_node_tag() {
        let translation = translate_yaml(
            r"
proxies:
  - name: chain
    type: trojan
    server: chain.example.com
    port: 443
    password: secret
  - name: exit
    type: trojan
    server: exit.example.com
    port: 443
    password: secret
    dialer-proxy: chain
",
        );
        assert_eq!(
            outbound(&translation, "proxy:exit")
                .pointer("/streamSettings/sockopt/dialerProxy")
                .and_then(JsonValue::as_str),
            Some("proxy:chain")
        );
        assert!(translation.metadata.dialer_groups.is_empty());
    }

    #[test]
    fn removed_h2_transport_skips_only_the_affected_proxy() {
        let translation = translate_yaml(
            r"
proxies:
  - name: h2-node
    type: vmess
    server: example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    network: h2
    h2-opts:
      path: /path
  - name: ok-node
    type: trojan
    server: example.org
    port: 443
    password: secret
",
        );
        assert!(
            translation
                .warnings
                .iter()
                .any(|warning| warning.contains("removed \"h2\" transport"))
        );
        assert!(
            translation
                .config
                .get("outbounds")
                .and_then(JsonValue::as_array)
                .is_some_and(|outbounds| outbounds
                    .iter()
                    .all(|outbound| { outbound.get("tag").and_then(JsonValue::as_str) != Some("proxy:h2-node") }))
        );
        assert_eq!(
            outbound(&translation, "proxy:ok-node")
                .get("protocol")
                .and_then(JsonValue::as_str),
            Some("trojan")
        );
    }

    #[test]
    fn tunnels_parse_combined_endpoints_and_network_arrays() {
        let translation = translate_yaml(
            r"
tunnels:
  - network: [tcp, udp]
    address: 127.0.0.1:17890
    target: '[::1]:53'
    proxy: DIRECT
",
        );
        let inbound = translation
            .config
            .get("inbounds")
            .and_then(JsonValue::as_array)
            .and_then(|inbounds| {
                inbounds
                    .iter()
                    .find(|inbound| inbound.get("tag").and_then(JsonValue::as_str) == Some("tunnel:0"))
            })
            .expect("tunnel inbound should exist");
        assert_eq!(inbound.get("listen").and_then(JsonValue::as_str), Some("127.0.0.1"));
        assert_eq!(inbound.get("port").and_then(JsonValue::as_u64), Some(17890));
        let settings = inbound.get("settings").unwrap();
        assert_eq!(settings.get("network").and_then(JsonValue::as_str), Some("tcp,udp"));
        assert_eq!(settings.get("address").and_then(JsonValue::as_str), Some("::1"));
        assert_eq!(settings.get("port").and_then(JsonValue::as_u64), Some(53));
    }

    #[test]
    fn groups_include_providers_and_apply_filters() {
        let translation = translate_yaml(
            r"
proxy-providers:
  provider:
    type: inline
    payload:
      - name: node1
        type: trojan
        server: example.com
        port: 443
        password: secret
      - name: node2
        type: trojan
        server: example.org
        port: 443
        password: secret
proxy-groups:
  - name: Proxy
    type: select
    include-all-providers: true
    filter: ^node1$
",
        );
        let balancer = translation
            .config
            .pointer("/routing/balancers")
            .and_then(JsonValue::as_array)
            .and_then(|balancers| {
                balancers
                    .iter()
                    .find(|balancer| balancer.get("tag").and_then(JsonValue::as_str) == Some("group:Proxy"))
            })
            .expect("group balancer should exist");
        assert_eq!(
            balancer.pointer("/selector/0").and_then(JsonValue::as_str),
            Some("proxy:node1")
        );
        assert_eq!(balancer.pointer("/selector/1"), None);
    }

    #[test]
    fn empty_groups_resolve_to_the_direct_outbound() {
        let translation = translate_yaml(
            r"
proxy-groups:
  - name: Empty
    type: select
    include-all-providers: true
rules:
  - MATCH,Empty
",
        );
        let rules = translation
            .config
            .pointer("/routing/rules")
            .and_then(JsonValue::as_array)
            .expect("routing rules should exist");
        assert!(
            rules
                .iter()
                .all(|rule| { rule.get("balancerTag").and_then(JsonValue::as_str) != Some("direct") })
        );
        assert!(
            translation
                .warnings
                .iter()
                .any(|warning| warning.contains("group \"Empty\" has no usable members"))
        );
    }

    #[test]
    fn inbound_port_rules_map_to_local_port() {
        let translation = translate_yaml(
            r"
mixed-port: 7890
rules:
  - IN-PORT,7890,DIRECT
",
        );
        let rule = translation
            .config
            .pointer("/routing/rules")
            .and_then(JsonValue::as_array)
            .and_then(|rules| {
                rules
                    .iter()
                    .find(|rule| rule.get("localPort").and_then(JsonValue::as_str) == Some("7890"))
            })
            .expect("IN-PORT rule should map to localPort");
        assert_eq!(rule.get("outboundTag").and_then(JsonValue::as_str), Some("direct"));
    }

    #[test]
    fn dns_uses_the_dns_ipv6_switch_and_expands_rule_set_policies() {
        let translation = translate_yaml(
            r"
ipv6: false
rule-providers:
  cn:
    type: inline
    behavior: domain
    payload:
      - example.com
dns:
  enable: true
  ipv6: true
  nameserver:
    - 8.8.8.8
  nameserver-policy:
    'rule-set:cn':
      - https://doh.pub/dns-query
",
        );
        assert_eq!(
            translation
                .config
                .pointer("/dns/queryStrategy")
                .and_then(JsonValue::as_str),
            Some("UseIP")
        );
        let servers = translation
            .config
            .pointer("/dns/servers")
            .and_then(JsonValue::as_array)
            .unwrap();
        let policy = servers
            .iter()
            .find(|server| server.get("address").and_then(JsonValue::as_str) == Some("https://doh.pub/dns-query"))
            .expect("policy server should exist");
        assert_eq!(
            policy.pointer("/domains/0").and_then(JsonValue::as_str),
            Some("domain:example.com")
        );
    }

    #[test]
    fn dns_fake_ip_range6_configures_the_ipv6_fake_pool() {
        let translation = translate_yaml(
            r"
ipv6: true
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.0/16
  fake-ip-range6: fc00::/64
",
        );
        assert_eq!(
            translation
                .config
                .pointer("/fakedns/1/ipPool")
                .and_then(JsonValue::as_str),
            Some("fc00::/64")
        );
        assert!(
            !translation
                .warnings
                .iter()
                .any(|warning| warning.contains("fake-ip-range6"))
        );
    }
}

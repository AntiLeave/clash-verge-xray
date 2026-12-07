mod dns;
mod error;
mod group;
mod inbound;
mod model;
mod provider;
mod proxy;
mod routing;
mod util;

use std::collections::BTreeMap;

use serde_json::{Map, Value as JsonValue, json};
use serde_yaml_ng::{Mapping, Value};

pub use error::{Result, TranslationError};
pub use model::{
    GroupMeta, NodeMeta, ProviderMeta, RuleMeta, RuleProviderMeta, RuntimeMeta, SubscriptionInfo, TunMeta, XrayMetadata,
};
pub use provider::ProviderStore;

use crate::util::{get_bool, get_mapping, get_sequence, get_str, get_u64};

#[derive(Debug, Clone)]
pub struct TranslationOptions {
    pub api_listen: String,
    pub probe_port: Option<u16>,
    pub mixed_port_override: Option<u16>,
}

impl Default for TranslationOptions {
    fn default() -> Self {
        Self {
            api_listen: "127.0.0.1:19090".to_owned(),
            probe_port: None,
            mixed_port_override: None,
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
    let mut nodes = BTreeMap::new();
    let mut outbounds = Vec::new();

    for entry in &entries {
        if let Some(outbound) = proxy::build_outbound(entry, &mut warnings) {
            nodes.insert(entry.name.clone(), outbound.meta.clone());
            outbounds.push(outbound);
        }
    }

    let groups = group::build_groups(config, &entries, &outbounds, &mut warnings);

    let dns_plan = dns::build_dns(config, ipv6, tun_enabled, &mut warnings);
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
    let probe_port = options.probe_port.unwrap_or(19091);
    let probe_rule = json!({
        "type": "field",
        "inboundTag": ["probe"],
        "balancerTag": "probe"
    });
    let probe_rule_index = usize::from(dns_plan.dns_outbound);
    rules.insert(probe_rule_index.min(rules.len()), probe_rule);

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
    inbounds.push(json!({
        "tag": "probe",
        "listen": "127.0.0.1",
        "port": probe_port,
        "protocol": "socks",
        "settings": { "auth": "noauth", "udp": false },
        "sniffing": { "enabled": true, "destOverride": ["http", "tls"] }
    }));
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
    balancers.push(json!({
        "tag": "probe",
        "selector": ["proxy:"],
        "strategy": { "type": "random" }
    }));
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
        let payload_len = provider::rule_provider_payload(config, store, &name)
            .map(|(_, payload)| payload.len())
            .unwrap_or(0);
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
        probe_port,
        probe_balancer: "probe".to_owned(),
    };

    Ok(Translation {
        config: JsonValue::Object(root),
        metadata,
        warnings,
    })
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
        device: tun
            .and_then(|tun| get_str(tun, "device"))
            .unwrap_or("verge-xray")
            .to_owned(),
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
            .map(|items| items.iter().filter_map(Value::as_str).map(ToOwned::to_owned).collect())
            .unwrap_or_default(),
    }
}

use std::collections::{BTreeMap, HashSet};

use serde_json::{Map, Value as JsonValue, json};
use serde_yaml_ng::{Mapping, Value};

use crate::{
    provider::{ProviderStore, rule_provider_payload},
    util::{get, get_bool, get_mapping, get_str, get_u64, normalize_domain_pattern, string_list},
};

#[derive(Default)]
struct InboundMatchers {
    by_type: BTreeMap<String, Vec<String>>,
    by_name: BTreeMap<String, String>,
}

impl InboundMatchers {
    fn add(&mut self, kind: &str, name: &str, tag: &str) {
        let tags = self.by_type.entry(kind.to_ascii_uppercase()).or_default();
        if !tags.iter().any(|existing| existing == tag) {
            tags.push(tag.to_owned());
        }
        self.by_name.entry(name.to_owned()).or_insert_with(|| tag.to_owned());
    }
}

fn inbound_matchers(config: &Mapping) -> InboundMatchers {
    let mut matchers = InboundMatchers::default();
    if get_u64(config, "mixed-port").is_some_and(|port| port > 0) {
        matchers.add("MIXED", "mixed", "mixed");
        matchers.add("SOCKS", "mixed", "mixed");
        matchers.add("HTTP", "mixed", "mixed");
    }
    if get_u64(config, "socks-port").is_some_and(|port| port > 0) {
        matchers.add("SOCKS", "socks", "socks");
    }
    if get_u64(config, "port").is_some_and(|port| port > 0) {
        matchers.add("HTTP", "http", "http");
    }
    if get_mapping(config, "tun").is_some_and(|tun| get_bool(tun, "enable").unwrap_or(false)) {
        matchers.add("TUN", "tun", "tun");
    }
    if let Some(listeners) = get(config, "listeners").and_then(Value::as_sequence) {
        for (index, listener) in listeners.iter().filter_map(Value::as_mapping).enumerate() {
            let Some(kind) = get_str(listener, "type") else {
                continue;
            };
            let name = get_str(listener, "name").unwrap_or(kind);
            matchers.add(kind, name, &format!("listener:{index}:{name}"));
        }
    }
    if let Some(tunnels) = get(config, "tunnels").and_then(Value::as_sequence) {
        for index in 0..tunnels.len() {
            matchers.add("TUNNEL", &format!("tunnel:{index}"), &format!("tunnel:{index}"));
        }
    }
    matchers.add("PROBE", "probe", "probe");
    matchers
}

#[derive(Debug, Clone)]
pub(crate) enum RuleTarget {
    Outbound(String),
    Balancer(String),
}

pub(crate) struct TargetResolver<'a> {
    pub group_tags: &'a BTreeMap<String, String>,
    pub node_tags: &'a BTreeMap<String, String>,
    pub relay_groups: &'a HashSet<String>,
}

impl TargetResolver<'_> {
    pub(crate) fn resolve(&self, target: &str) -> Option<RuleTarget> {
        match target {
            "DIRECT" => Some(RuleTarget::Outbound("direct".to_owned())),
            "REJECT" | "REJECT-DROP" => Some(RuleTarget::Outbound("block".to_owned())),
            _ => {
                if let Some(tag) = self.node_tags.get(target) {
                    return Some(RuleTarget::Outbound(tag.clone()));
                }
                if let Some(tag) = self.group_tags.get(target) {
                    if self.relay_groups.contains(target) || matches!(tag.as_str(), "direct" | "block") {
                        return Some(RuleTarget::Outbound(tag.clone()));
                    }
                    return Some(RuleTarget::Balancer(tag.clone()));
                }
                None
            }
        }
    }
}

pub(crate) fn build_rules(
    config: &Mapping,
    store: &ProviderStore,
    resolver: &TargetResolver<'_>,
    mode: &str,
    dns_outbound: bool,
    tunnel_routes: &[(String, String)],
    warnings: &mut Vec<String>,
) -> Vec<JsonValue> {
    let mut rules = Vec::new();

    if dns_outbound {
        rules.push(json!({
            "type": "field",
            "port": 53,
            "outboundTag": "dns-out"
        }));
    }

    for (inbound, proxy) in tunnel_routes {
        if let Some(target) = resolver.resolve(proxy) {
            let mut rule = Map::new();
            rule.insert("type".to_owned(), JsonValue::String("field".to_owned()));
            rule.insert("inboundTag".to_owned(), json!([inbound]));
            insert_target(&mut rule, target);
            rules.push(JsonValue::Object(rule));
        } else {
            warnings.push(format!("tunnel {inbound:?} targets unknown proxy {proxy:?}; skipped"));
        }
    }

    if mode.eq_ignore_ascii_case("global") {
        let mut rule = Map::new();
        rule.insert("type".to_owned(), JsonValue::String("field".to_owned()));
        rule.insert("network".to_owned(), JsonValue::String("tcp,udp".to_owned()));
        if let Some(target) = resolver.resolve("GLOBAL") {
            insert_target(&mut rule, target);
            rules.push(JsonValue::Object(rule));
        }
        return rules;
    }
    if mode.eq_ignore_ascii_case("direct") {
        let mut rule = Map::new();
        rule.insert("type".to_owned(), JsonValue::String("field".to_owned()));
        rule.insert("network".to_owned(), JsonValue::String("tcp,udp".to_owned()));
        rule.insert("outboundTag".to_owned(), JsonValue::String("direct".to_owned()));
        rules.push(JsonValue::Object(rule));
        return rules;
    }

    let Some(configured_rules) = get(config, "rules").and_then(Value::as_sequence) else {
        rules.push(json!({
            "type": "field",
            "network": "tcp,udp",
            "outboundTag": "direct"
        }));
        return rules;
    };

    let inbound_matchers = inbound_matchers(config);
    for rule in configured_rules.iter().filter_map(Value::as_str) {
        append_clash_rule(
            rule,
            resolver,
            store,
            config,
            &inbound_matchers,
            warnings,
            &mut rules,
            0,
        );
    }

    rules.push(json!({
        "type": "field",
        "network": "tcp,udp",
        "outboundTag": "direct"
    }));

    rules
}

fn append_clash_rule(
    rule: &str,
    resolver: &TargetResolver<'_>,
    store: &ProviderStore,
    config: &Mapping,
    inbound_matchers: &InboundMatchers,
    warnings: &mut Vec<String>,
    out: &mut Vec<JsonValue>,
    depth: usize,
) {
    if depth > 4 {
        warnings.push(format!("rule-set nesting is too deep at rule {rule:?}; skipped"));
        return;
    }
    let parts = rule.split(',').map(str::trim).collect::<Vec<_>>();
    if parts.len() < 2 {
        warnings.push(format!("rule {rule:?} is malformed; skipped"));
        return;
    }
    let kind = parts[0].to_ascii_uppercase();
    if kind == "MATCH" {
        let target = parts[1];
        if let Some(target) = resolver.resolve(target) {
            let mut object = Map::new();
            object.insert("type".to_owned(), JsonValue::String("field".to_owned()));
            object.insert("network".to_owned(), JsonValue::String("tcp,udp".to_owned()));
            insert_target(&mut object, target);
            out.push(JsonValue::Object(object));
        } else {
            warnings.push(format!("rule {rule:?} targets unknown proxy {target:?}; skipped"));
        }
        return;
    }

    if kind == "RULE-SET" {
        if parts.len() < 3 {
            warnings.push(format!("rule-set rule {rule:?} is malformed; skipped"));
            return;
        }
        let provider = parts[1];
        let target = parts[2];
        let Some((behavior, payload)) = rule_provider_payload(config, store, provider) else {
            warnings.push(format!("rule-set {provider:?} is unavailable or uses mrs; skipped"));
            return;
        };
        if payload.is_empty() {
            warnings.push(format!("rule-set {provider:?} has no usable rules; skipped"));
            return;
        }
        if behavior == "domain" {
            let domains = payload
                .iter()
                .map(|pattern| normalize_domain_pattern(pattern))
                .collect::<Vec<_>>();
            push_match(out, "domain", domains, target, resolver, warnings, rule);
        } else if behavior == "ipcidr" {
            let ips = payload
                .iter()
                .map(|cidr| cidr.trim().to_owned())
                .filter(|cidr| !cidr.is_empty())
                .collect::<Vec<_>>();
            push_match(out, "ip", ips, target, resolver, warnings, rule);
        } else {
            for payload_rule in payload {
                let nested = if payload_rule.split(',').count() >= 3 {
                    payload_rule
                } else {
                    format!("{payload_rule},{target}")
                };
                append_clash_rule(
                    &nested,
                    resolver,
                    store,
                    config,
                    inbound_matchers,
                    warnings,
                    out,
                    depth + 1,
                );
            }
        }
        return;
    }

    if matches!(kind.as_str(), "AND" | "OR" | "NOT" | "SUB-RULE") {
        warnings.push(format!(
            "logical rule {rule:?} is not supported by Xray routing; skipped"
        ));
        return;
    }

    let Some(target_name) = parts.get(2).copied() else {
        warnings.push(format!("rule {rule:?} has no target; skipped"));
        return;
    };
    let Some(target) = resolver.resolve(target_name) else {
        warnings.push(format!("rule {rule:?} targets unknown proxy {target_name:?}; skipped"));
        return;
    };
    let payload = parts[1];

    let mut object = Map::new();
    object.insert("type".to_owned(), JsonValue::String("field".to_owned()));
    match kind.as_str() {
        "DOMAIN" => {
            object.insert("domain".to_owned(), json!([format!("full:{payload}")]));
        }
        "DOMAIN-SUFFIX" => {
            object.insert("domain".to_owned(), json!([format!("domain:{payload}")]));
        }
        "DOMAIN-KEYWORD" => {
            object.insert("domain".to_owned(), json!([format!("keyword:{payload}")]));
        }
        "DOMAIN-REGEX" => {
            object.insert("domain".to_owned(), json!([format!("regexp:{payload}")]));
        }
        "DOMAIN-WILDCARD" => {
            let regex = payload.replace('.', "\\.").replace('*', ".*");
            object.insert("domain".to_owned(), json!([format!("regexp:^{regex}$")]));
        }
        "GEOSITE" => {
            object.insert("domain".to_owned(), json!([format!("geosite:{payload}")]));
        }
        "GEOIP" => {
            let payload = if payload.eq_ignore_ascii_case("lan") {
                "private"
            } else {
                payload
            };
            object.insert("ip".to_owned(), json!([format!("geoip:{payload}")]));
        }
        "SRC-GEOIP" => {
            let payload = if payload.eq_ignore_ascii_case("lan") {
                "private"
            } else {
                payload
            };
            object.insert("sourceIP".to_owned(), json!([format!("geoip:{payload}")]));
        }
        "IP-CIDR" | "IP-CIDR6" => {
            object.insert("ip".to_owned(), json!([payload]));
        }
        "SRC-IP-CIDR" => {
            object.insert("sourceIP".to_owned(), json!([payload]));
        }
        "DST-PORT" => {
            object.insert("port".to_owned(), JsonValue::String(payload.to_owned()));
        }
        "SRC-PORT" => {
            object.insert("sourcePort".to_owned(), JsonValue::String(payload.to_owned()));
        }
        "NETWORK" => {
            object.insert("network".to_owned(), JsonValue::String(payload.to_ascii_lowercase()));
        }
        "PROCESS-NAME" | "PROCESS-PATH" => {
            object.insert("process".to_owned(), json!([payload]));
        }
        "IN-PORT" => {
            object.insert("localPort".to_owned(), JsonValue::String(payload.to_owned()));
        }
        "IN-TYPE" => {
            let Some(tags) = inbound_matchers.by_type.get(&payload.to_ascii_uppercase()) else {
                warnings.push(format!(
                    "rule type IN-TYPE with value {payload:?} is not supported; skipped"
                ));
                return;
            };
            object.insert("inboundTag".to_owned(), json!(tags));
        }
        "IN-NAME" => {
            let Some(tag) = inbound_matchers.by_name.get(payload) else {
                warnings.push(format!(
                    "rule type IN-NAME with value {payload:?} is not supported; skipped"
                ));
                return;
            };
            object.insert("inboundTag".to_owned(), json!([tag]));
        }
        "IN-USER" => {
            warnings.push("rule type IN-USER is not supported; skipped".to_owned());
            return;
        }
        other => {
            warnings.push(format!("rule type {other} is not supported by Xray routing; skipped"));
            return;
        }
    }
    insert_target(&mut object, target);
    out.push(JsonValue::Object(object));
}

fn push_match(
    out: &mut Vec<JsonValue>,
    field: &str,
    values: Vec<String>,
    target_name: &str,
    resolver: &TargetResolver<'_>,
    warnings: &mut Vec<String>,
    rule: &str,
) {
    if values.is_empty() {
        return;
    }
    let Some(target) = resolver.resolve(target_name) else {
        warnings.push(format!("rule {rule:?} targets unknown proxy {target_name:?}; skipped"));
        return;
    };
    let mut object = Map::new();
    object.insert("type".to_owned(), JsonValue::String("field".to_owned()));
    object.insert(field.to_owned(), json!(values));
    insert_target(&mut object, target);
    out.push(JsonValue::Object(object));
}

pub(crate) fn insert_target(object: &mut Map<String, JsonValue>, target: RuleTarget) {
    match target {
        RuleTarget::Outbound(tag) => {
            object.insert("outboundTag".to_owned(), JsonValue::String(tag));
        }
        RuleTarget::Balancer(tag) => {
            object.insert("balancerTag".to_owned(), JsonValue::String(tag));
        }
    }
}

pub(crate) fn mode(config: &Mapping) -> String {
    let mode = get_str(config, "mode").unwrap_or("rule");
    if mode.eq_ignore_ascii_case("global") {
        "global".to_owned()
    } else if mode.eq_ignore_ascii_case("direct") {
        "direct".to_owned()
    } else {
        "rule".to_owned()
    }
}

pub(crate) fn rule_metadata(config: &Mapping) -> Vec<crate::model::RuleMeta> {
    let Some(rules) = get(config, "rules").and_then(Value::as_sequence) else {
        return Vec::new();
    };
    rules
        .iter()
        .filter_map(Value::as_str)
        .enumerate()
        .filter_map(|(index, rule)| {
            let parts = rule.split(',').map(str::trim).collect::<Vec<_>>();
            if parts.is_empty() {
                return None;
            }
            let kind = parts[0];
            let (payload, proxy) = if kind.eq_ignore_ascii_case("MATCH") {
                (String::new(), parts.get(1).copied().unwrap_or("").to_owned())
            } else {
                (
                    parts.get(1).copied().unwrap_or("").to_owned(),
                    parts.get(2).copied().unwrap_or("").to_owned(),
                )
            };
            Some(crate::model::RuleMeta {
                rule_type: crate::util::rule_type_name(kind),
                payload,
                proxy,
                size: i32::try_from(index).unwrap_or(i32::MAX),
            })
        })
        .collect()
}

pub(crate) fn dns_rule_present(rules: &[JsonValue]) -> bool {
    rules.iter().any(|rule| {
        rule.get("outboundTag")
            .and_then(JsonValue::as_str)
            .is_some_and(|tag| tag == "dns-out")
    })
}

pub(crate) fn group_names_from_rules(config: &Mapping) -> HashSet<String> {
    let mut names = HashSet::new();
    let Some(rules) = get(config, "rules").and_then(Value::as_sequence) else {
        return names;
    };
    for rule in rules.iter().filter_map(Value::as_str) {
        let parts = rule.split(',').map(str::trim).collect::<Vec<_>>();
        if let Some(target) = parts.get(2).or_else(|| parts.get(1)) {
            names.insert((*target).to_owned());
        }
    }
    names
}

pub(crate) fn provider_rules(config: &Mapping) -> BTreeMap<String, Vec<String>> {
    let mut result = BTreeMap::new();
    if let Some(providers) = get_mapping(config, "rule-providers") {
        for (name, provider) in providers {
            let Some(name) = name.as_str() else {
                continue;
            };
            let Some(provider) = provider.as_mapping() else {
                continue;
            };
            let payload = provider
                .get(Value::String("payload".to_owned()))
                .and_then(Value::as_sequence)
                .map_or_default(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.as_str().map(ToOwned::to_owned))
                        .collect()
                });
            result.insert(name.to_owned(), payload);
        }
    }
    result
}

pub(crate) fn rule_provider_names(config: &Mapping) -> Vec<String> {
    get_mapping(config, "rule-providers").map_or_default(|providers| {
        providers
            .keys()
            .filter_map(Value::as_str)
            .map(ToOwned::to_owned)
            .collect()
    })
}

pub(crate) fn string_sequence(value: Option<&Value>) -> Vec<String> {
    string_list(value)
}

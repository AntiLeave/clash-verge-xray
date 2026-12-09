use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::{Map, Value as JsonValue, json};
use serde_yaml_ng::{Mapping, Value};

use crate::{
    provider::{ProviderStore, rule_provider_payload},
    util::{get, get_bool, get_mapping, get_str, normalize_domain_pattern, string_list, yaml_to_json},
};

pub(crate) struct DnsPlan {
    pub dns: Option<JsonValue>,
    pub fakedns: Option<JsonValue>,
    pub fake_ip: bool,
    pub dns_outbound: bool,
}

pub(crate) fn ech_dns_server(config: &Mapping) -> Option<String> {
    let dns = get_mapping(config, "dns");
    let mut candidates = Vec::new();
    if let Some(dns) = dns {
        for key in ["nameserver", "default-nameserver"] {
            if let Some(value) = get(dns, key) {
                candidates.extend(normalize_servers(value));
            }
        }
    }
    candidates.extend(default_nameservers());
    candidates.into_iter().find_map(|server| ech_server(&server))
}

fn ech_server(server: &str) -> Option<String> {
    let server = server.trim();
    if server.is_empty() || matches!(server, "system" | "local" | "dhcp") {
        return None;
    }
    if let Some((scheme, _)) = server.split_once("://") {
        return matches!(scheme, "https" | "h2c" | "udp").then(|| server.to_owned());
    }
    if let Ok(address) = server.parse::<IpAddr>() {
        return Some(match address {
            IpAddr::V6(address) => format!("udp://[{address}]"),
            IpAddr::V4(address) => format!("udp://{address}"),
        });
    }
    Some(format!("udp://{server}"))
}

pub(crate) fn build_dns(
    config: &Mapping,
    ipv6: bool,
    tun_enabled: bool,
    store: &ProviderStore,
    warnings: &mut Vec<String>,
) -> DnsPlan {
    let dns_config = get_mapping(config, "dns");
    let Some(dns_config) = dns_config else {
        let mut plan = default_dns(ipv6);
        if let Some(dns) = plan.dns.as_mut().and_then(JsonValue::as_object_mut) {
            append_hosts(config, None, dns);
        }
        return plan;
    };
    let ipv6 = get_bool(dns_config, "ipv6").unwrap_or(ipv6);

    for key in [
        "fallback-filter",
        "proxy-server-nameserver",
        "direct-nameserver",
        "respect-rules",
        "fake-ip-filter-mode",
        "listen",
    ] {
        if get(dns_config, key).is_some() {
            warnings.push(format!("dns.{key} is not supported by the Xray translator; ignored"));
        }
    }
    if get(dns_config, "fallback").is_some_and(|value| !string_list(Some(value)).is_empty()) {
        warnings.push("dns.fallback is appended without Clash fallback filtering".to_owned());
    }

    let enable = get_bool(dns_config, "enable").unwrap_or(tun_enabled);
    if !enable {
        return DnsPlan {
            dns: None,
            fakedns: None,
            fake_ip: false,
            dns_outbound: false,
        };
    }

    let fake_ip = get_str(dns_config, "enhanced-mode").is_some_and(|mode| mode.eq_ignore_ascii_case("fake-ip"));

    let mut servers = Vec::new();
    let primary = get(dns_config, "nameserver").map_or_else(default_nameservers, normalize_servers);
    let fallback = get(dns_config, "fallback").map_or_default(normalize_servers);

    if fake_ip {
        if let Some(filter) = get(dns_config, "fake-ip-filter") {
            let filters = string_list(Some(filter))
                .into_iter()
                .map(|pattern| normalize_domain_pattern(&pattern))
                .collect::<Vec<_>>();
            if !filters.is_empty()
                && let Some(server) = primary.first()
            {
                servers.push(json!({
                    "address": server,
                    "domains": filters
                }));
            }
        }
        servers.push(JsonValue::String("fakedns".to_owned()));
    }

    for server in primary {
        if !servers.iter().any(|item| item == &JsonValue::String(server.clone())) {
            servers.push(JsonValue::String(server));
        }
    }
    for server in fallback {
        if !servers.iter().any(|item| item == &JsonValue::String(server.clone())) {
            servers.push(JsonValue::String(server));
        }
    }

    if let Some(policy) = get_mapping(dns_config, "nameserver-policy") {
        for (domains, value) in policy {
            let domains = policy_domains(config, store, domains, warnings);
            if domains.is_empty() {
                continue;
            }
            for server in normalize_servers(value) {
                servers.push(json!({
                    "address": server,
                    "domains": domains
                }));
            }
        }
    }

    let mut dns = Map::new();
    dns.insert("servers".to_owned(), JsonValue::Array(servers));
    dns.insert(
        "queryStrategy".to_owned(),
        JsonValue::String(if ipv6 { "UseIP" } else { "UseIPv4" }.to_owned()),
    );
    append_hosts(config, Some(dns_config), &mut dns);
    dns.insert("tag".to_owned(), JsonValue::String("dns".to_owned()));

    let fakedns = if fake_ip {
        let ip_pool =
            get_str(dns_config, "fake-ip-range").map_or_else(|| "198.18.0.0/16".to_owned(), ToOwned::to_owned);
        let ip_pool = cidr_network(&ip_pool, false, "fake-ip-range", warnings);
        if ipv6 {
            let ip_pool6 =
                get_str(dns_config, "fake-ip-range6").map_or_else(|| "2001:2::/48".to_owned(), ToOwned::to_owned);
            let ip_pool6 = cidr_network(&ip_pool6, true, "fake-ip-range6", warnings);
            Some(json!([
                { "ipPool": ip_pool, "poolSize": 32768 },
                { "ipPool": ip_pool6, "poolSize": 32768 }
            ]))
        } else {
            Some(json!({ "ipPool": ip_pool, "poolSize": 65535 }))
        }
    } else {
        None
    };

    DnsPlan {
        dns: Some(JsonValue::Object(dns)),
        fakedns,
        fake_ip,
        dns_outbound: true,
    }
}

fn append_hosts(config: &Mapping, dns_config: Option<&Mapping>, dns: &mut Map<String, JsonValue>) {
    if dns_config.is_some_and(|dns| !get_bool(dns, "use-hosts").unwrap_or(true)) {
        return;
    }
    let mut hosts = Map::new();
    for mapping in [
        dns_config.and_then(|dns| get_mapping(dns, "hosts")),
        get_mapping(config, "hosts"),
    ]
    .into_iter()
    .flatten()
    {
        for (domain, value) in mapping {
            let Some(domain) = domain.as_str() else {
                continue;
            };
            hosts.insert(domain.to_owned(), yaml_to_json(value));
        }
    }
    if !hosts.is_empty() {
        dns.insert("hosts".to_owned(), JsonValue::Object(hosts));
    }
}

fn policy_domains(config: &Mapping, store: &ProviderStore, domains: &Value, warnings: &mut Vec<String>) -> Vec<String> {
    match domains {
        Value::String(domain) => {
            if let Some(name) = domain.strip_prefix("rule-set:") {
                let Some((behavior, payload)) = rule_provider_payload(config, store, name) else {
                    warnings.push(format!("nameserver-policy rule-set {name:?} is unavailable; skipped"));
                    return Vec::new();
                };
                return payload
                    .iter()
                    .filter_map(|rule| {
                        if behavior == "domain" {
                            Some(normalize_domain_pattern(rule))
                        } else {
                            classical_domain_pattern(rule)
                        }
                    })
                    .collect();
            }
            vec![normalize_domain_pattern(domain)]
        }
        Value::Sequence(domains) => domains
            .iter()
            .flat_map(|domain| policy_domains(config, store, domain, warnings))
            .collect(),
        _ => Vec::new(),
    }
}

fn classical_domain_pattern(rule: &str) -> Option<String> {
    let mut parts = rule.split(',').map(str::trim);
    let kind = parts.next()?.to_ascii_uppercase();
    let payload = parts.next()?;
    if payload.is_empty() {
        return None;
    }
    match kind.as_str() {
        "DOMAIN" => Some(format!("full:{payload}")),
        "DOMAIN-SUFFIX" => Some(format!("domain:{payload}")),
        "DOMAIN-KEYWORD" => Some(format!("keyword:{payload}")),
        "DOMAIN-REGEX" => Some(format!("regexp:{payload}")),
        "GEOSITE" => Some(format!("geosite:{payload}")),
        _ => None,
    }
}

fn normalize_servers(value: &Value) -> Vec<String> {
    string_list(Some(value))
        .into_iter()
        .filter_map(|server| {
            let server = server.trim();
            if server.is_empty() {
                return None;
            }
            let server = server.split('#').next().unwrap_or(server);
            Some(server.to_owned())
        })
        .collect()
}

fn default_nameservers() -> Vec<String> {
    vec![
        "https://1.1.1.1/dns-query".to_owned(),
        "https://8.8.8.8/dns-query".to_owned(),
    ]
}

fn default_dns(ipv6: bool) -> DnsPlan {
    let dns = json!({
        "servers": default_nameservers(),
        "queryStrategy": if ipv6 { "UseIP" } else { "UseIPv4" },
        "tag": "dns"
    });
    DnsPlan {
        dns: Some(dns),
        fakedns: None,
        fake_ip: false,
        dns_outbound: true,
    }
}

fn cidr_network(cidr: &str, ipv6: bool, key: &str, warnings: &mut Vec<String>) -> String {
    let default = if ipv6 { "2001:2::/48" } else { "198.18.0.0/16" };
    let Some((address, prefix)) = cidr.split_once('/') else {
        warnings.push(format!("dns.{key} {cidr:?} is not a CIDR; using default"));
        return default.to_owned();
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        warnings.push(format!("dns.{key} {cidr:?} has an invalid prefix; using default"));
        return default.to_owned();
    };
    let Ok(address) = address.parse::<IpAddr>() else {
        warnings.push(format!("dns.{key} {cidr:?} has an invalid address; using default"));
        return default.to_owned();
    };
    match (address, ipv6) {
        (IpAddr::V4(address), false) => {
            let value = u32::from(address);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix.min(32))
            };
            format!("{}/{}", Ipv4Addr::from(value & mask), prefix.min(32))
        }
        (IpAddr::V6(address), true) => {
            let value = u128::from(address);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix.min(128))
            };
            format!("{}/{}", Ipv6Addr::from(value & mask), prefix.min(128))
        }
        _ => {
            warnings.push(format!(
                "dns.{key} {cidr:?} is not an IPv{} CIDR; using default",
                if ipv6 { 6 } else { 4 }
            ));
            default.to_owned()
        }
    }
}

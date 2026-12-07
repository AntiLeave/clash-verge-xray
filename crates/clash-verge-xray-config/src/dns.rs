use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::{Map, Value as JsonValue, json};
use serde_yaml_ng::{Mapping, Value};

use crate::util::{get, get_bool, get_mapping, get_str, normalize_domain_pattern, string_list, yaml_to_json};

pub(crate) struct DnsPlan {
    pub dns: Option<JsonValue>,
    pub fakedns: Option<JsonValue>,
    pub fake_ip: bool,
    pub dns_outbound: bool,
}

pub(crate) fn build_dns(config: &Mapping, ipv6: bool, tun_enabled: bool, warnings: &mut Vec<String>) -> DnsPlan {
    let dns_config = get_mapping(config, "dns");
    let Some(dns_config) = dns_config else {
        return default_dns(ipv6);
    };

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
    let primary = get(dns_config, "nameserver")
        .map(normalize_servers)
        .unwrap_or_else(default_nameservers);
    let fallback = get(dns_config, "fallback").map(normalize_servers).unwrap_or_default();

    if fake_ip {
        if let Some(filter) = get(dns_config, "fake-ip-filter") {
            let filters = string_list(Some(filter))
                .into_iter()
                .map(|pattern| normalize_domain_pattern(&pattern))
                .collect::<Vec<_>>();
            if !filters.is_empty() {
                if let Some(server) = primary.first() {
                    servers.push(json!({
                        "address": server,
                        "domains": filters
                    }));
                }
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
            let domains = match domains {
                Value::String(domain) => vec![normalize_domain_pattern(domain)],
                Value::Sequence(domains) => domains
                    .iter()
                    .filter_map(Value::as_str)
                    .map(normalize_domain_pattern)
                    .collect(),
                _ => continue,
            };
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
    let mut converted = Map::new();
    for hosts in [get_mapping(dns_config, "hosts"), get_mapping(config, "hosts")]
        .into_iter()
        .flatten()
    {
        for (domain, value) in hosts {
            let Some(domain) = domain.as_str() else {
                continue;
            };
            converted.insert(domain.to_owned(), yaml_to_json(value));
        }
    }
    if !converted.is_empty() {
        dns.insert("hosts".to_owned(), JsonValue::Object(converted));
    }
    dns.insert("tag".to_owned(), JsonValue::String("dns".to_owned()));

    let fakedns = if fake_ip {
        let ip_pool = get_str(dns_config, "fake-ip-range")
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| "198.18.0.0/16".to_owned());
        let ip_pool = cidr_network(&ip_pool, warnings);
        if ipv6 {
            Some(json!([
                { "ipPool": ip_pool, "poolSize": 32768 },
                { "ipPool": "2001:2::/48", "poolSize": 32768 }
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

fn cidr_network(cidr: &str, warnings: &mut Vec<String>) -> String {
    let Some((address, prefix)) = cidr.split_once('/') else {
        warnings.push(format!("fake-ip-range {cidr:?} is not a CIDR; using default"));
        return "198.18.0.0/16".to_owned();
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        warnings.push(format!("fake-ip-range {cidr:?} has an invalid prefix; using default"));
        return "198.18.0.0/16".to_owned();
    };
    let Ok(address) = address.parse::<IpAddr>() else {
        warnings.push(format!("fake-ip-range {cidr:?} has an invalid address; using default"));
        return "198.18.0.0/16".to_owned();
    };
    match address {
        IpAddr::V4(address) => {
            let value = u32::from(address);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix.min(32))
            };
            format!("{}/{}", Ipv4Addr::from(value & mask), prefix.min(32))
        }
        IpAddr::V6(address) => {
            let value = u128::from(address);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix.min(128))
            };
            format!("{}/{}", Ipv6Addr::from(value & mask), prefix.min(128))
        }
    }
}

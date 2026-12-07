use std::collections::BTreeMap;

use serde_yaml_ng::{Mapping, Value};

use crate::{
    model::{ProviderMeta, RuleProviderMeta, SubscriptionInfo},
    util::{get, get_mapping, get_str, get_string, string_list, yaml_string},
};

#[derive(Debug, Clone, Default)]
pub struct ProviderStore {
    pub proxy_providers: BTreeMap<String, Vec<Mapping>>,
    pub rule_providers: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone)]
pub(crate) struct ProxyEntry {
    pub name: String,
    pub config: Mapping,
    pub provider_name: Option<String>,
}

pub(crate) fn proxy_entries(config: &Mapping, store: &ProviderStore) -> Vec<ProxyEntry> {
    let mut entries = Vec::new();
    let mut seen = BTreeMap::<String, Option<String>>::new();

    if let Some(proxies) = get(config, "proxies").and_then(Value::as_sequence) {
        for proxy in proxies.iter().filter_map(Value::as_mapping) {
            push_entry(&mut entries, &mut seen, proxy, None);
        }
    }

    let Some(providers) = get_mapping(config, "proxy-providers") else {
        return entries;
    };
    for (name, provider) in providers {
        let Some(provider) = provider.as_mapping() else {
            continue;
        };
        let Some(name) = name.as_str() else {
            continue;
        };
        let payload = provider
            .get(Value::String("payload".to_owned()))
            .and_then(Value::as_sequence)
            .map(|items| items.iter().filter_map(Value::as_mapping).cloned().collect::<Vec<_>>())
            .or_else(|| store.proxy_providers.get(name).cloned())
            .unwrap_or_default();
        for proxy in payload {
            push_entry(&mut entries, &mut seen, &proxy, Some(name.to_owned()));
        }
    }

    entries
}

fn push_entry(
    entries: &mut Vec<ProxyEntry>,
    seen: &mut BTreeMap<String, Option<String>>,
    proxy: &Mapping,
    provider_name: Option<String>,
) {
    let Some(name) = get_string(proxy, "name") else {
        return;
    };
    if let Some(previous) = seen.get(&name) {
        if previous == &provider_name {
            return;
        }
        if let Some(index) = entries.iter().position(|entry: &ProxyEntry| entry.name == name) {
            entries.remove(index);
        }
    }
    seen.insert(name.clone(), provider_name.clone());
    entries.push(ProxyEntry {
        name,
        config: proxy.clone(),
        provider_name,
    });
}

pub(crate) fn provider_metas(config: &Mapping, entries: &[ProxyEntry]) -> BTreeMap<String, ProviderMeta> {
    let mut providers = BTreeMap::new();
    let Some(configured) = get_mapping(config, "proxy-providers") else {
        return providers;
    };
    for (name, provider) in configured {
        let Some(name) = name.as_str() else {
            continue;
        };
        let Some(provider) = provider.as_mapping() else {
            continue;
        };
        let proxies = entries
            .iter()
            .filter(|entry| entry.provider_name.as_deref() == Some(name))
            .map(|entry| entry.name.clone())
            .collect();
        providers.insert(
            name.to_owned(),
            ProviderMeta {
                name: name.to_owned(),
                vehicle_type: vehicle_type(get_str(provider, "type")),
                proxies,
                test_url: get_string(provider, "health-check")
                    .or_else(|| get_mapping(provider, "health-check").and_then(|m| get_string(m, "url")))
                    .unwrap_or_default(),
                updated_at: None,
                subscription_info: subscription_info(provider),
            },
        );
    }
    providers
}

pub(crate) fn rule_provider_meta(
    config: &Mapping,
    store: &ProviderStore,
    name: &str,
    payload_len: usize,
) -> Option<RuleProviderMeta> {
    let provider = get_mapping(config, "rule-providers")?
        .get(Value::String(name.to_owned()))?
        .as_mapping()?;
    let behavior = get_str(provider, "behavior").unwrap_or("classical");
    let format = get_str(provider, "format").unwrap_or("yaml");
    let provider_type = get_str(provider, "type").unwrap_or("http");
    let stored = store.rule_providers.get(name).map_or(0, Vec::len);
    Some(RuleProviderMeta {
        name: name.to_owned(),
        behavior: match behavior.to_ascii_lowercase().as_str() {
            "domain" => "Domain".to_owned(),
            "ipcidr" => "IPCIDR".to_owned(),
            _ => "Classical".to_owned(),
        },
        format: match format.to_ascii_lowercase().as_str() {
            "text" => "TextRule".to_owned(),
            "mrs" => "MrsRule".to_owned(),
            _ => "YamlRule".to_owned(),
        },
        provider_type: if provider_type.eq_ignore_ascii_case("file") {
            "Rule".to_owned()
        } else {
            "Rule".to_owned()
        },
        vehicle_type: vehicle_type(Some(provider_type)),
        rule_count: u32::try_from(payload_len.max(stored)).unwrap_or(u32::MAX),
        updated_at: String::new(),
    })
}

pub(crate) fn rule_provider_payload(
    config: &Mapping,
    store: &ProviderStore,
    name: &str,
) -> Option<(String, Vec<String>)> {
    let provider = get_mapping(config, "rule-providers")?
        .get(Value::String(name.to_owned()))?
        .as_mapping()?;
    let behavior = get_str(provider, "behavior").unwrap_or("classical").to_owned();
    let format = get_str(provider, "format").unwrap_or("yaml");
    if format.eq_ignore_ascii_case("mrs") {
        return None;
    }
    let payload = provider
        .get(Value::String("payload".to_owned()))
        .and_then(Value::as_sequence)
        .map(|items| items.iter().filter_map(yaml_string).collect::<Vec<_>>())
        .or_else(|| store.rule_providers.get(name).cloned())
        .unwrap_or_default();
    Some((behavior.to_ascii_lowercase(), payload))
}

fn vehicle_type(provider_type: Option<&str>) -> String {
    match provider_type.unwrap_or("http").to_ascii_lowercase().as_str() {
        "file" => "File".to_owned(),
        "inline" => "Inline".to_owned(),
        "compatible" => "Compatible".to_owned(),
        _ => "HTTP".to_owned(),
    }
}

fn subscription_info(provider: &Mapping) -> Option<SubscriptionInfo> {
    let info = get_mapping(provider, "subscription-info")?;
    Some(SubscriptionInfo {
        upload: get(info, "Upload").and_then(Value::as_i64).unwrap_or(0),
        download: get(info, "Download").and_then(Value::as_i64).unwrap_or(0),
        total: get(info, "Total").and_then(Value::as_i64).unwrap_or(0),
        expire: get(info, "Expire").and_then(Value::as_i64).unwrap_or(0),
    })
}

pub(crate) fn provider_names(config: &Mapping) -> Vec<String> {
    let Some(providers) = get_mapping(config, "proxy-providers") else {
        return Vec::new();
    };
    providers
        .keys()
        .filter_map(Value::as_str)
        .map(ToOwned::to_owned)
        .collect()
}

pub(crate) fn provider_proxy_names(config: &Mapping, store: &ProviderStore) -> BTreeMap<String, Vec<String>> {
    let mut result = BTreeMap::new();
    let Some(providers) = get_mapping(config, "proxy-providers") else {
        return result;
    };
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
            .map(|items| items.iter().filter_map(Value::as_mapping).cloned().collect::<Vec<_>>())
            .or_else(|| store.proxy_providers.get(name).cloned())
            .unwrap_or_default();
        let names = payload.iter().filter_map(|proxy| get_string(proxy, "name")).collect();
        result.insert(name.to_owned(), names);
    }
    result
}

pub(crate) fn provider_health_check_url(config: &Mapping, name: &str) -> Option<String> {
    let provider = get_mapping(config, "proxy-providers")?
        .get(Value::String(name.to_owned()))?
        .as_mapping()?;
    get_mapping(provider, "health-check").and_then(|health| get_string(health, "url"))
}

pub(crate) fn group_use_providers(group: &Mapping) -> Vec<String> {
    string_list(get(group, "use"))
}

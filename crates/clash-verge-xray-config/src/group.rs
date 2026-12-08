use std::collections::{BTreeMap, BTreeSet, HashSet};

use regex::Regex;
use serde_json::{Map, Value as JsonValue};
use serde_yaml_ng::{Mapping, Value};

use crate::{
    model::GroupMeta,
    provider::ProxyEntry,
    proxy::Outbound,
    util::{get, get_bool, get_str, get_string, proxy_type_name, string_list},
};

pub(crate) struct GroupsPlan {
    pub groups: Vec<GroupMeta>,
    pub balancers: Vec<JsonValue>,
    pub observatory: Option<JsonValue>,
    pub relay_outbounds: Vec<JsonValue>,
    pub node_tags: BTreeMap<String, String>,
    pub group_tags: BTreeMap<String, String>,
    pub relay_groups: HashSet<String>,
}

pub(crate) fn build_groups(
    config: &Mapping,
    entries: &[ProxyEntry],
    outbounds: &[Outbound],
    warnings: &mut Vec<String>,
) -> GroupsPlan {
    let usable_nodes = outbounds
        .iter()
        .map(|outbound| outbound.meta.name.clone())
        .collect::<BTreeSet<_>>();
    let mut node_tags = BTreeMap::new();
    let mut node_types = BTreeMap::new();
    let mut provider_nodes = BTreeMap::<String, Vec<String>>::new();
    for entry in entries {
        if !usable_nodes.contains(&entry.name) {
            continue;
        }
        node_tags.insert(entry.name.clone(), format!("proxy:{}", entry.name));
        node_types.insert(
            entry.name.clone(),
            proxy_type_name(get_str(&entry.config, "type").unwrap_or("unknown")),
        );
        if let Some(provider) = &entry.provider_name {
            provider_nodes
                .entry(provider.clone())
                .or_default()
                .push(entry.name.clone());
        }
    }
    let all_nodes = entries
        .iter()
        .filter(|entry| usable_nodes.contains(&entry.name))
        .map(|entry| entry.name.clone())
        .collect::<Vec<_>>();

    let group_configs = get(config, "proxy-groups")
        .and_then(Value::as_sequence)
        .map_or_default(|groups| {
            groups
                .iter()
                .filter_map(Value::as_mapping)
                .filter_map(|group| get_string(group, "name").map(|name| (name, group.clone())))
                .collect::<Vec<_>>()
        });
    let mut group_names = group_configs
        .iter()
        .map(|(name, _)| name.clone())
        .collect::<BTreeSet<_>>();

    let mut groups = Vec::new();
    let mut group_tags = BTreeMap::new();
    let mut relay_groups = HashSet::new();
    let mut members_by_group = BTreeMap::<String, Vec<String>>::new();
    let mut group_kinds = BTreeMap::<String, String>::new();

    for (name, group) in &group_configs {
        let kind = get_str(group, "type").unwrap_or("select").to_ascii_lowercase();
        let group_type = proxy_type_name(&kind);
        let members = resolve_members(
            group,
            &kind,
            &all_nodes,
            &group_names,
            &provider_nodes,
            &node_types,
            warnings,
        );
        if kind == "relay" {
            relay_groups.insert(name.clone());
        }
        members_by_group.insert(name.clone(), members.clone());
        group_kinds.insert(name.clone(), kind);
        group_tags.insert(name.clone(), format!("group:{name}"));
        groups.push(GroupMeta {
            name: name.clone(),
            group_type,
            members,
            test_url: get_string(group, "url").or_else(|| get_string(group, "test-url")),
            hidden: get_bool(group, "hidden").unwrap_or(false),
            icon: get_string(group, "icon"),
        });
    }

    if !group_names.contains("GLOBAL") {
        let members = all_nodes.clone();
        members_by_group.insert("GLOBAL".to_owned(), members.clone());
        group_kinds.insert("GLOBAL".to_owned(), "select".to_owned());
        group_tags.insert("GLOBAL".to_owned(), "group:GLOBAL".to_owned());
        group_names.insert("GLOBAL".to_owned());
        groups.push(GroupMeta {
            name: "GLOBAL".to_owned(),
            group_type: "Selector".to_owned(),
            members,
            test_url: None,
            hidden: false,
            icon: None,
        });
    }

    let outbound_by_name = outbounds
        .iter()
        .map(|outbound| (outbound.meta.name.clone(), outbound.config.clone()))
        .collect::<BTreeMap<_, _>>();

    let mut balancers = Vec::new();
    let mut relay_outbounds = Vec::new();
    let mut needs_observatory = false;
    let mut probe_url = None;

    for group in &groups {
        let kind = group_kinds.get(&group.name).map_or("select", String::as_str);
        if kind == "relay" {
            if let Some(outbounds) = build_relay_outbounds(group, &outbound_by_name, warnings) {
                relay_outbounds.extend(outbounds);
            } else {
                group_tags.insert(group.name.clone(), "block".to_owned());
            }
            continue;
        }

        let leaf_tags = expand_leaf_tags(
            &group.name,
            &members_by_group,
            &node_tags,
            &group_names,
            &mut HashSet::new(),
            warnings,
        );
        if leaf_tags.is_empty() {
            warnings.push(format!("group {:?} has no usable members; using direct", group.name));
            group_tags.insert(group.name.clone(), "direct".to_owned());
            continue;
        }

        let strategy = match kind {
            "url-test" | "fallback" => {
                needs_observatory = true;
                probe_url = probe_url.or_else(|| group.test_url.clone());
                serde_json::json!({ "type": "leastPing" })
            }
            "load-balance" => serde_json::json!({ "type": "roundRobin" }),
            _ => serde_json::json!({ "type": "random" }),
        };

        let mut balancer = Map::new();
        balancer.insert("tag".to_owned(), JsonValue::String(format!("group:{}", group.name)));
        balancer.insert("selector".to_owned(), serde_json::json!(leaf_tags));
        balancer.insert("strategy".to_owned(), strategy);
        balancers.push(JsonValue::Object(balancer));
    }

    let observatory = needs_observatory.then(|| {
        serde_json::json!({
            "subjectSelector": ["proxy:"],
            "probeUrl": probe_url.unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_owned()),
            "probeInterval": "10s",
            "enableConcurrency": true
        })
    });

    GroupsPlan {
        groups,
        balancers,
        observatory,
        relay_outbounds,
        node_tags,
        group_tags,
        relay_groups,
    }
}

fn resolve_members(
    group: &Mapping,
    kind: &str,
    all_nodes: &[String],
    group_names: &BTreeSet<String>,
    provider_nodes: &BTreeMap<String, Vec<String>>,
    node_types: &BTreeMap<String, String>,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let mut members = Vec::new();
    if let Some(proxies) = get(group, "proxies") {
        members.extend(string_list(Some(proxies)));
    }
    for provider in string_list(get(group, "use")) {
        if let Some(names) = provider_nodes.get(&provider) {
            members.extend(names.iter().cloned());
        } else {
            warnings.push(format!(
                "group {:?} references provider {provider:?} with no loaded proxies",
                get_str(group, "name").unwrap_or_default()
            ));
        }
    }
    if get_bool(group, "include-all-proxies").unwrap_or(false) {
        members.extend(all_nodes.iter().cloned());
    }
    if get_bool(group, "include-all-providers").unwrap_or(false) {
        for names in provider_nodes.values() {
            members.extend(names.iter().cloned());
        }
    }
    if get_bool(group, "include-all").unwrap_or(false) {
        members.extend(all_nodes.iter().cloned());
        members.extend(group_names.iter().cloned());
    }
    if let Some(exclude_types) = get(group, "exclude-type") {
        let excluded = string_list(Some(exclude_types))
            .into_iter()
            .map(|kind| proxy_type_name(&kind))
            .collect::<HashSet<_>>();
        members.retain(|name| node_types.get(name).is_none_or(|kind| !excluded.contains(kind)));
    }
    let excluded_proxies = string_list(get(group, "exclude-proxy"))
        .into_iter()
        .collect::<HashSet<_>>();
    members.retain(|name| !excluded_proxies.contains(name));
    members.retain(|name| {
        node_types.contains_key(name)
            || group_names.contains(name)
            || matches!(name.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP")
    });
    apply_filters(group, &mut members, warnings);
    if kind == "relay" {
        members.retain(|name| node_types.contains_key(name));
    }
    deduplicate(members)
}

fn apply_filters(group: &Mapping, members: &mut Vec<String>, warnings: &mut Vec<String>) {
    let name = get_str(group, "name").unwrap_or_default();
    for (key, exclude) in [("filter", false), ("exclude-filter", true)] {
        let Some(pattern) = get_str(group, key).filter(|pattern| !pattern.is_empty()) else {
            continue;
        };
        let regex = match Regex::new(pattern) {
            Ok(regex) => regex,
            Err(error) => {
                warnings.push(format!("group {name:?} has an invalid {key}: {error}; filter ignored"));
                continue;
            }
        };
        members.retain(|member| regex.is_match(member) != exclude);
    }
}

fn deduplicate(values: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    values
        .into_iter()
        .filter(|value| !value.is_empty() && seen.insert(value.clone()))
        .collect()
}

fn expand_leaf_tags(
    name: &str,
    members_by_group: &BTreeMap<String, Vec<String>>,
    node_tags: &BTreeMap<String, String>,
    group_names: &BTreeSet<String>,
    visiting: &mut HashSet<String>,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    if name == "DIRECT" {
        return vec!["direct".to_owned()];
    }
    if name == "REJECT" || name == "REJECT-DROP" {
        return vec!["block".to_owned()];
    }
    if let Some(tag) = node_tags.get(name) {
        return vec![tag.clone()];
    }
    if !group_names.contains(name) {
        return Vec::new();
    }
    if !visiting.insert(name.to_owned()) {
        warnings.push(format!("proxy group {name:?} contains a cycle; skipped"));
        return Vec::new();
    }
    let mut tags = Vec::new();
    if let Some(members) = members_by_group.get(name) {
        for member in members {
            tags.extend(expand_leaf_tags(
                member,
                members_by_group,
                node_tags,
                group_names,
                visiting,
                warnings,
            ));
        }
    }
    visiting.remove(name);
    deduplicate(tags)
}

fn build_relay_outbounds(
    group: &GroupMeta,
    outbound_by_name: &BTreeMap<String, JsonValue>,
    warnings: &mut Vec<String>,
) -> Option<Vec<JsonValue>> {
    if group.members.is_empty() {
        warnings.push(format!("relay group {:?} has no members; using block", group.name));
        return None;
    }
    let mut previous_tag: Option<String> = None;
    let last_index = group.members.len() - 1;
    let mut outbounds = Vec::new();
    for (index, member) in group.members.iter().enumerate() {
        let Some(source) = outbound_by_name.get(member) else {
            warnings.push(format!(
                "relay group {:?} contains {:?}, which is not a single proxy; relay disabled",
                group.name, member
            ));
            return None;
        };
        let mut outbound = source.clone();
        let tag = if index == last_index {
            format!("group:{}", group.name)
        } else {
            format!("relay:{}:{index}", group.name)
        };
        let object = outbound.as_object_mut()?;
        object.insert("tag".to_owned(), JsonValue::String(tag.clone()));
        if let Some(previous) = &previous_tag {
            set_dialer_proxy(object, previous);
        }
        previous_tag = Some(tag);
        outbounds.push(outbound);
    }
    Some(outbounds)
}

fn set_dialer_proxy(outbound: &mut Map<String, JsonValue>, dialer: &str) {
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

pub(crate) fn group_test_urls(config: &Mapping) -> BTreeMap<String, String> {
    let mut urls = BTreeMap::new();
    if let Some(groups) = get(config, "proxy-groups").and_then(Value::as_sequence) {
        for group in groups.iter().filter_map(Value::as_mapping) {
            let Some(name) = get_string(group, "name") else {
                continue;
            };
            if let Some(url) = get_string(group, "url").or_else(|| get_string(group, "test-url")) {
                urls.insert(name, url);
            }
        }
    }
    urls
}

pub(crate) fn group_health_checks(config: &Mapping) -> BTreeMap<String, (String, u32)> {
    let mut checks = BTreeMap::new();
    if let Some(groups) = get(config, "proxy-groups").and_then(Value::as_sequence) {
        for group in groups.iter().filter_map(Value::as_mapping) {
            let Some(name) = get_string(group, "name") else {
                continue;
            };
            let Some(url) = get_string(group, "url").or_else(|| get_string(group, "test-url")) else {
                continue;
            };
            let interval = get(group, "interval")
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok())
                .unwrap_or(300);
            checks.insert(name, (url, interval));
        }
    }
    checks
}

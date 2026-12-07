use serde_json::Value as JsonValue;
use serde_yaml_ng::{Mapping, Value};

pub(crate) fn get<'a>(mapping: &'a Mapping, key: &str) -> Option<&'a Value> {
    mapping.get(Value::String(key.to_owned()))
}

pub(crate) fn get_str<'a>(mapping: &'a Mapping, key: &str) -> Option<&'a str> {
    get(mapping, key).and_then(Value::as_str)
}

pub(crate) fn get_string(mapping: &Mapping, key: &str) -> Option<String> {
    get_str(mapping, key).map(ToOwned::to_owned)
}

pub(crate) fn get_bool(mapping: &Mapping, key: &str) -> Option<bool> {
    get(mapping, key).and_then(Value::as_bool)
}

pub(crate) fn get_u64(mapping: &Mapping, key: &str) -> Option<u64> {
    get(mapping, key).and_then(Value::as_u64)
}

pub(crate) fn get_i64(mapping: &Mapping, key: &str) -> Option<i64> {
    get(mapping, key).and_then(Value::as_i64)
}

pub(crate) fn get_mapping<'a>(mapping: &'a Mapping, key: &str) -> Option<&'a Mapping> {
    get(mapping, key).and_then(Value::as_mapping)
}

pub(crate) fn get_sequence<'a>(mapping: &'a Mapping, key: &str) -> Option<&'a Vec<Value>> {
    get(mapping, key).and_then(Value::as_sequence)
}

pub(crate) fn string_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Sequence(items)) => items.iter().filter_map(Value::as_str).map(ToOwned::to_owned).collect(),
        Some(Value::String(item)) => vec![item.clone()],
        _ => Vec::new(),
    }
}

pub(crate) fn yaml_to_json(value: &Value) -> JsonValue {
    match serde_json::to_value(value) {
        Ok(value) => value,
        Err(_) => JsonValue::Null,
    }
}

pub(crate) fn mapping_to_json(mapping: &Mapping) -> JsonValue {
    yaml_to_json(&Value::Mapping(mapping.clone()))
}

pub(crate) fn proxy_type_name(kind: &str) -> String {
    match kind.to_ascii_lowercase().as_str() {
        "ss" | "shadowsocks" => "Shadowsocks".to_owned(),
        "ssr" | "shadowsocksr" => "ShadowsocksR".to_owned(),
        "socks" | "socks5" => "Socks5".to_owned(),
        "http" | "https" => "Http".to_owned(),
        "vmess" => "Vmess".to_owned(),
        "vless" => "Vless".to_owned(),
        "trojan" => "Trojan".to_owned(),
        "hysteria" => "Hysteria".to_owned(),
        "hysteria2" | "hy2" => "Hysteria2".to_owned(),
        "wireguard" => "WireGuard".to_owned(),
        "tuic" => "Tuic".to_owned(),
        "ssh" => "Ssh".to_owned(),
        "snell" => "Snell".to_owned(),
        "direct" => "Direct".to_owned(),
        "reject" => "Reject".to_owned(),
        "relay" => "Relay".to_owned(),
        "select" => "Selector".to_owned(),
        "url-test" | "urltest" => "URLTest".to_owned(),
        "fallback" => "Fallback".to_owned(),
        "load-balance" | "loadbalance" => "LoadBalance".to_owned(),
        other => other.to_owned(),
    }
}

pub(crate) fn rule_type_name(kind: &str) -> String {
    match kind.to_ascii_uppercase().as_str() {
        "DOMAIN" => "Domain",
        "DOMAIN-SUFFIX" => "DomainSuffix",
        "DOMAIN-KEYWORD" => "DomainKeyword",
        "DOMAIN-REGEX" => "DomainRegex",
        "DOMAIN-WILDCARD" => "DomainWildcard",
        "GEOSITE" => "GeoSite",
        "GEOIP" => "GeoIP",
        "SRC-GEOIP" => "SrcGeoIP",
        "IP-ASN" => "IPASN",
        "SRC-IP-ASN" => "SrcIPASN",
        "IP-CIDR" | "IP-CIDR6" => "IPCIDR",
        "SRC-IP-CIDR" => "SrcIPCIDR",
        "IP-SUFFIX" => "IPSuffix",
        "SRC-IP-SUFFIX" => "SrcIPSuffix",
        "SRC-PORT" => "SrcPort",
        "DST-PORT" => "DstPort",
        "IN-PORT" => "InPort",
        "DSCP" => "DSCP",
        "IN-USER" => "InUser",
        "IN-NAME" => "InName",
        "IN-TYPE" => "InType",
        "PROCESS-NAME" => "ProcessName",
        "PROCESS-PATH" => "ProcessPath",
        "PROCESS-NAME-REGEX" => "ProcessNameRegex",
        "PROCESS-PATH-REGEX" => "ProcessPathRegex",
        "PROCESS-NAME-WILDCARD" => "ProcessNameWildcard",
        "PROCESS-PATH-WILDCARD" => "ProcessPathWildcard",
        "MATCH" => "Match",
        "RULE-SET" => "RuleSet",
        "NETWORK" => "Network",
        "UID" => "Uid",
        "SUB-RULE" => "SubRules",
        "AND" => "AND",
        "OR" => "OR",
        "NOT" => "NOT",
        other => other,
    }
    .to_owned()
}

pub(crate) fn normalize_domain_pattern(pattern: &str) -> String {
    let pattern = pattern.trim();
    if let Some(rest) = pattern.strip_prefix("+.") {
        return format!("domain:{rest}");
    }
    if let Some(rest) = pattern.strip_prefix("*.") {
        return format!("domain:{rest}");
    }
    if let Some(rest) = pattern.strip_prefix('.') {
        return format!("domain:{rest}");
    }
    if pattern.starts_with("geosite:") || pattern.starts_with("full:") || pattern.starts_with("keyword:") {
        return pattern.to_owned();
    }
    format!("domain:{pattern}")
}

pub(crate) fn yaml_string(value: &Value) -> Option<String> {
    match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

pub(crate) fn as_u16(value: Option<u64>) -> Option<u16> {
    value.and_then(|value| u16::try_from(value).ok())
}

pub(crate) fn as_u32(value: Option<u64>) -> Option<u32> {
    value.and_then(|value| u32::try_from(value).ok())
}

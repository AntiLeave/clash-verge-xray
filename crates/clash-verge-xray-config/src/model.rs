use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct XrayMetadata {
    pub runtime: RuntimeMeta,
    pub nodes: BTreeMap<String, NodeMeta>,
    /// Groups in declaration order; `GLOBAL` is appended when it exists.
    pub groups: Vec<GroupMeta>,
    pub providers: BTreeMap<String, ProviderMeta>,
    pub rule_providers: BTreeMap<String, RuleProviderMeta>,
    pub rules: Vec<RuleMeta>,
    /// Clash proxy name -> Xray outbound tag.
    pub node_tags: BTreeMap<String, String>,
    /// Clash group name -> Xray balancer tag or relay outbound tag.
    pub group_tags: BTreeMap<String, String>,
    /// Groups referenced by `dialer-proxy`; selecting a member changes outbound tags.
    pub dialer_groups: std::collections::BTreeSet<String>,
    pub probe_slots: Vec<ProbeSlotMeta>,
    pub probe_port: u16,
    pub probe_balancer: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProbeSlotMeta {
    pub port: u16,
    pub balancer: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeMeta {
    pub mode: String,
    pub mixed_port: u16,
    pub socks_port: u16,
    pub http_port: u16,
    pub allow_lan: bool,
    pub ipv6: bool,
    pub log_level: String,
    pub tun: TunMeta,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TunMeta {
    pub enable: bool,
    pub device: String,
    pub stack: String,
    pub auto_route: bool,
    pub auto_detect_interface: bool,
    pub strict_route: bool,
    pub mtu: u32,
    pub dns_hijack: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodeMeta {
    pub name: String,
    /// Clash-facing type name, e.g. `Vless`, `Vmess`, `Trojan`.
    pub proxy_type: String,
    pub provider_name: Option<String>,
    pub udp: bool,
    pub xudp: bool,
    pub tfo: bool,
    pub mptcp: bool,
    pub smux: bool,
    pub icon: Option<String>,
    pub test_url: Option<String>,
    pub id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GroupMeta {
    pub name: String,
    /// Clash-facing group type: `Selector`, `URLTest`, `Fallback`, `LoadBalance`, `Relay`.
    pub group_type: String,
    pub members: Vec<String>,
    pub test_url: Option<String>,
    pub hidden: bool,
    pub icon: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProviderMeta {
    pub name: String,
    pub vehicle_type: String,
    pub proxies: Vec<String>,
    pub test_url: String,
    pub updated_at: Option<String>,
    pub subscription_info: Option<SubscriptionInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionInfo {
    pub upload: i64,
    pub download: i64,
    pub total: i64,
    pub expire: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuleProviderMeta {
    pub name: String,
    pub behavior: String,
    pub format: String,
    pub provider_type: String,
    pub vehicle_type: String,
    pub rule_count: u32,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuleMeta {
    pub rule_type: String,
    pub payload: String,
    pub proxy: String,
    pub size: i32,
}

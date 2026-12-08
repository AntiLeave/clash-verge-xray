use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use chrono::Utc;
use clash_verge_xray_config::{GroupMeta, NodeMeta, ProbeSlotMeta, XrayMetadata};
use reqwest::{Client, Proxy as ReqwestProxy};
use serde::Serialize;
use serde_json::Value;
use tauri::ipc::InvokeResponseBody;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::{
    Error, Result,
    controller::Controller,
    models::{
        BaseConfig, ClashMode, Connections, CoreUpdaterChannel, DelayHistory, Groups, Log, LogLevel, Memory,
        MihomoVersion, ProviderType, Proxies, Proxy, ProxyDelay, ProxyProvider, ProxyProviders, ProxyType, Rule,
        RuleBehavior, RuleFormat, RuleProvider, RuleProviders, RuleType, Rules, SubScriptionInfo, Traffic, TunConfig,
        TunStack, VehicleType, WsConnectionId,
    },
};

#[derive(Default)]
struct RuntimeState {
    generation: u64,
    initialized: bool,
    overrides: HashMap<String, String>,
    principles: HashMap<String, Vec<String>>,
    delays: HashMap<String, Vec<DelayHistory>>,
    up_total: u64,
    down_total: u64,
}

#[derive(Default)]
struct ProbeSlotPool {
    generation: u64,
    available: Vec<ProbeSlotMeta>,
}

pub struct Mihomo {
    controller: Option<Arc<dyn Controller>>,
    state: Arc<Mutex<RuntimeState>>,
    ws_tasks: Arc<Mutex<HashMap<WsConnectionId, JoinHandle<()>>>>,
    probe_pool: Arc<tokio::sync::Mutex<ProbeSlotPool>>,
    probe_notify: Arc<tokio::sync::Notify>,
}

impl Mihomo {
    pub fn new(controller: Option<Arc<dyn Controller>>) -> Self {
        Self {
            controller,
            state: Arc::new(Mutex::new(RuntimeState::default())),
            ws_tasks: Arc::new(Mutex::new(HashMap::new())),
            probe_pool: Arc::new(tokio::sync::Mutex::new(ProbeSlotPool::default())),
            probe_notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn controller(&self) -> Result<&Arc<dyn Controller>> {
        self.controller
            .as_ref()
            .ok_or_else(|| Error::Controller("the Xray controller is not configured".to_owned()))
    }

    fn state(&self) -> MutexGuard<'_, RuntimeState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn metadata(&self) -> Arc<XrayMetadata> {
        self.controller
            .as_ref()
            .map_or_else(|| Arc::new(XrayMetadata::default()), |controller| controller.metadata())
    }

    pub fn dialer_groups(&self) -> BTreeSet<String> {
        self.metadata().dialer_groups.clone()
    }

    async fn acquire_probe_slot(&self) -> Result<(ProbeSlotMeta, u64)> {
        let controller = Arc::clone(self.controller()?);
        loop {
            let notified = self.probe_notify.notified();
            let mut pool = self.probe_pool.lock().await;
            let generation = controller.generation();
            if pool.generation != generation {
                let metadata = controller.metadata();
                pool.generation = generation;
                pool.available = metadata.probe_slots.clone();
                if pool.available.is_empty() {
                    pool.available.push(ProbeSlotMeta {
                        port: metadata.probe_port,
                        balancer: metadata.probe_balancer.clone(),
                    });
                }
            }
            if let Some(slot) = pool.available.pop() {
                return Ok((slot, generation));
            }
            drop(pool);
            notified.await;
        }
    }

    async fn release_probe_slot(&self, slot: ProbeSlotMeta, generation: u64) {
        let mut pool = self.probe_pool.lock().await;
        if pool.generation == generation {
            pool.available.push(slot);
        }
        self.probe_notify.notify_one();
    }

    async fn ensure_fresh(&self) -> Result<()> {
        let Some(controller) = &self.controller else {
            return Ok(());
        };
        let generation = controller.generation();
        {
            let state = self.state();
            if state.initialized && state.generation == generation {
                return Ok(());
            }
        }

        let metadata = controller.metadata();
        let tag_to_name = tag_to_name_map(&metadata);
        let mut overrides = HashMap::new();
        let mut principles = HashMap::new();
        for group in &metadata.groups {
            if !matches!(
                group.group_type.as_str(),
                "Selector" | "URLTest" | "Fallback" | "LoadBalance"
            ) {
                continue;
            }
            let Some(tag) = metadata.group_tags.get(&group.name) else {
                continue;
            };
            let Ok(response) = run_xray_api_json(controller, &["bi", "--json", tag]).await else {
                continue;
            };
            if let Some(target) = response
                .pointer("/balancer/override/target")
                .and_then(Value::as_str)
                .filter(|target| !target.is_empty())
                && let Some(name) = tag_to_name.get(target)
            {
                overrides.insert(group.name.clone(), name.clone());
            }
            if let Some(tags) = response
                .pointer("/balancer/principleTarget/tag")
                .and_then(Value::as_array)
            {
                let names = tags
                    .iter()
                    .filter_map(Value::as_str)
                    .filter_map(|tag| tag_to_name.get(tag).cloned())
                    .collect::<Vec<_>>();
                if !names.is_empty() {
                    principles.insert(group.name.clone(), names);
                }
            }
        }

        let mut state = self.state();
        state.generation = generation;
        state.initialized = true;
        state.overrides = overrides;
        state.principles = principles;
        Ok(())
    }

    fn now_for_group(&self, group: &GroupMeta, state: &RuntimeState) -> Option<String> {
        state
            .overrides
            .get(&group.name)
            .cloned()
            .or_else(|| {
                state
                    .principles
                    .get(&group.name)
                    .and_then(|values| values.first().cloned())
            })
            .or_else(|| group.members.first().cloned())
    }

    fn proxy_for_node(&self, node: &NodeMeta, state: &RuntimeState) -> Proxy {
        let history = state.delays.get(&node.name).cloned().unwrap_or_default();
        Proxy {
            name: node.name.clone(),
            proxy_type: proxy_type(&node.proxy_type, ProxyType::Unknown(node.proxy_type.clone())),
            udp: node.udp,
            xudp: node.xudp,
            tfo: node.tfo,
            mptcp: node.mptcp,
            smux: node.smux,
            alive: history.last().is_some_and(|entry| entry.delay > 0),
            history,
            icon: node.icon.clone(),
            test_url: node.test_url.clone(),
            id: node.id.clone(),
            provider_name: node.provider_name.clone().unwrap_or_default(),
            ..Proxy::default()
        }
    }

    fn proxy_for_group(&self, group: &GroupMeta, meta: &XrayMetadata, state: &RuntimeState) -> Proxy {
        let now = self.now_for_group(group, state);
        Proxy {
            name: group.name.clone(),
            all: Some(group.members.clone()),
            now,
            fixed: state.overrides.get(&group.name).cloned(),
            hidden: group.hidden.then_some(true),
            icon: group.icon.clone(),
            test_url: group.test_url.clone(),
            proxy_type: group_proxy_type(&group.group_type),
            alive: true,
            history: Vec::new(),
            provider_name: provider_for_group(group, meta),
            ..Proxy::default()
        }
    }

    fn proxy_for_name(&self, name: &str, meta: &XrayMetadata, state: &RuntimeState) -> Option<Proxy> {
        if name == "DIRECT" {
            return Some(builtin_proxy("DIRECT", ProxyType::Direct));
        }
        if name == "REJECT" {
            return Some(builtin_proxy("REJECT", ProxyType::Reject));
        }
        if let Some(group) = meta.groups.iter().find(|group| group.name == name) {
            return Some(self.proxy_for_group(group, meta, state));
        }
        meta.nodes.get(name).map(|node| self.proxy_for_node(node, state))
    }

    async fn run_api(&self, args: &[&str]) -> Result<String> {
        let controller = self.controller()?;
        run_xray_api(controller, args).await
    }

    async fn probe_node(&self, name: &str, test_url: &str, timeout_ms: u32) -> Result<u32> {
        let controller = Arc::clone(self.controller()?);
        let metadata = controller.metadata();
        let target = resolve_effective_node(name, &metadata, &self.state())
            .ok_or_else(|| Error::FailedResponse(format!("proxy {name:?} is not selectable")))?;
        let target_tag = metadata
            .node_tags
            .get(&target)
            .cloned()
            .or_else(|| match target.as_str() {
                "DIRECT" => Some("direct".to_owned()),
                "REJECT" | "REJECT-DROP" => Some("block".to_owned()),
                _ => None,
            })
            .ok_or_else(|| Error::FailedResponse(format!("proxy {name:?} has no Xray outbound")))?;

        let (slot, generation) = self.acquire_probe_slot().await?;
        let outcome = async {
            run_xray_api(&controller, &["bo", "-b", &slot.balancer, &target_tag]).await?;
            let result = probe_http(slot.port, test_url, timeout_ms, name).await;
            let _ = run_xray_api(&controller, &["bo", "-r", "-b", &slot.balancer]).await;
            result
        }
        .await;
        self.release_probe_slot(slot, generation).await;
        let delay = outcome?;
        self.record_delay(name, delay);
        Ok(delay)
    }

    fn record_delay(&self, name: &str, delay: u32) {
        let mut state = self.state();
        let history = state.delays.entry(name.to_owned()).or_default();
        history.push(DelayHistory {
            time: Utc::now().to_rfc3339(),
            delay: u16::try_from(delay).unwrap_or(u16::MAX),
        });
        if history.len() > 20 {
            history.drain(..history.len() - 20);
        }
    }

    // ------------------------------------------------------
    // |                    compatibility                   |
    // ------------------------------------------------------
    pub fn get_version(&self) -> Result<MihomoVersion> {
        let version = self
            .controller
            .as_ref()
            .map_or_else(String::new, |controller| controller.version());
        Ok(MihomoVersion {
            meta: false,
            version,
            ..MihomoVersion::default()
        })
    }

    pub fn flush_fakeip(&self) -> Result<()> {
        Ok(())
    }

    pub fn flush_dns(&self) -> Result<()> {
        Ok(())
    }

    pub fn get_connections(&self) -> Result<Connections> {
        let state = self.state();
        Ok(Connections {
            download_total: state.down_total,
            upload_total: state.up_total,
            connections: Some(Vec::new()),
            memory: 0,
            ..Connections::default()
        })
    }

    pub fn close_all_connections(&self) -> Result<()> {
        Ok(())
    }

    pub fn close_connection(&self, _connection_id: &str) -> Result<()> {
        Ok(())
    }

    pub async fn get_groups(&self) -> Result<Groups> {
        self.ensure_fresh().await?;
        let metadata = self.metadata();
        let state = self.state();
        Ok(Groups {
            proxies: metadata
                .groups
                .iter()
                .map(|group| self.proxy_for_group(group, &metadata, &state))
                .collect(),
        })
    }

    pub async fn get_group_by_name(&self, group_name: &str) -> Result<Proxy> {
        self.ensure_fresh().await?;
        let metadata = self.metadata();
        let state = self.state();
        metadata
            .groups
            .iter()
            .find(|group| group.name == group_name)
            .map(|group| self.proxy_for_group(group, &metadata, &state))
            .ok_or_else(|| Error::FailedResponse(format!("group {group_name:?} was not found")))
    }

    pub async fn delay_group(&self, group_name: &str, test_url: &str, timeout: u32) -> Result<HashMap<String, u32>> {
        self.ensure_fresh().await?;
        let metadata = self.metadata();
        let group = metadata
            .groups
            .iter()
            .find(|group| group.name == group_name)
            .ok_or_else(|| Error::FailedResponse(format!("group {group_name:?} was not found")))?;
        let members = group.members.clone();
        drop(metadata);
        let mut delays = HashMap::new();
        for member in members {
            if let Ok(delay) = self.probe_node(&member, test_url, timeout).await {
                delays.insert(member, delay);
            }
        }
        Ok(delays)
    }

    pub async fn get_proxy_providers(&self) -> Result<ProxyProviders> {
        self.ensure_fresh().await?;
        let metadata = self.metadata();
        let state = self.state();
        let mut providers = HashMap::new();
        for (name, provider) in &metadata.providers {
            let proxies = provider
                .proxies
                .iter()
                .filter_map(|proxy_name| metadata.nodes.get(proxy_name))
                .map(|node| self.proxy_for_node(node, &state))
                .collect();
            providers.insert(
                name.clone(),
                ProxyProvider {
                    name: name.clone(),
                    provider_type: ProviderType::Proxy,
                    vehicle_type: vehicle_type(&provider.vehicle_type),
                    proxies,
                    test_url: provider.test_url.clone(),
                    updated_at: provider.updated_at.clone(),
                    subscription_info: provider.subscription_info.as_ref().map(|info| SubScriptionInfo {
                        upload: info.upload,
                        download: info.download,
                        total: info.total,
                        expire: info.expire,
                    }),
                    ..ProxyProvider::default()
                },
            );
        }
        Ok(ProxyProviders { providers })
    }

    pub async fn get_proxy_provider_by_name(&self, provider_name: &str) -> Result<ProxyProvider> {
        self.get_proxy_providers()
            .await?
            .providers
            .remove(provider_name)
            .ok_or_else(|| Error::FailedResponse(format!("provider {provider_name:?} was not found")))
    }

    pub async fn update_proxy_provider(&self, provider_name: &str) -> Result<()> {
        self.controller()?
            .update_proxy_provider(provider_name)
            .await
            .map_err(controller_error)
    }

    pub async fn healthcheck_proxy_provider(&self, provider_name: &str) -> Result<()> {
        let metadata = self.metadata();
        let provider = metadata
            .providers
            .get(provider_name)
            .ok_or_else(|| Error::FailedResponse(format!("provider {provider_name:?} was not found")))?;
        let url = if provider.test_url.is_empty() {
            "https://www.gstatic.com/generate_204"
        } else {
            &provider.test_url
        };
        for proxy in &provider.proxies {
            let _ = self.probe_node(proxy, url, 5000).await;
        }
        Ok(())
    }

    pub async fn healthcheck_node_in_provider(
        &self,
        _provider_name: &str,
        proxy_name: &str,
        test_url: &str,
        timeout: u32,
    ) -> Result<ProxyDelay> {
        let delay = self.probe_node(proxy_name, test_url, timeout).await?;
        Ok(ProxyDelay { delay })
    }

    pub async fn get_proxies(&self) -> Result<Proxies> {
        self.ensure_fresh().await?;
        let metadata = self.metadata();
        let state = self.state();
        let mut proxies = HashMap::new();
        for node in metadata.nodes.values() {
            proxies.insert(node.name.clone(), self.proxy_for_node(node, &state));
        }
        for group in &metadata.groups {
            proxies.insert(group.name.clone(), self.proxy_for_group(group, &metadata, &state));
        }
        proxies.insert("DIRECT".to_owned(), builtin_proxy("DIRECT", ProxyType::Direct));
        proxies.insert("REJECT".to_owned(), builtin_proxy("REJECT", ProxyType::Reject));
        Ok(Proxies { proxies })
    }

    pub async fn get_proxy_by_name(&self, proxy_name: &str) -> Result<Proxy> {
        self.ensure_fresh().await?;
        let metadata = self.metadata();
        let state = self.state();
        self.proxy_for_name(proxy_name, &metadata, &state)
            .ok_or_else(|| Error::FailedResponse(format!("proxy {proxy_name:?} was not found")))
    }

    /// Points every selection group at its first member unless a selection is already in effect.
    pub async fn apply_default_selections(&self) -> Result<()> {
        self.ensure_fresh().await?;
        let metadata = self.metadata();
        for group in &metadata.groups {
            if group.group_type != "Selector" || self.state().overrides.contains_key(&group.name) {
                continue;
            }
            let Some(first) = group.members.first() else {
                continue;
            };
            if let Err(error) = self.select_node_for_group(&group.name, first).await {
                log::warn!("failed to apply default selection for group {}: {error}", group.name);
            }
        }
        Ok(())
    }

    pub async fn select_node_for_group(&self, group_name: &str, node: &str) -> Result<()> {
        self.ensure_fresh().await?;
        let metadata = self.metadata();
        let group_tag = metadata
            .group_tags
            .get(group_name)
            .cloned()
            .ok_or_else(|| Error::FailedResponse(format!("group {group_name:?} was not found")))?;
        let group = metadata.groups.iter().find(|group| group.name == group_name);
        if group.is_some_and(|group| group.group_type == "Relay") {
            return Err(Error::FailedResponse(format!(
                "relay group {group_name:?} does not support node selection"
            )));
        }
        let target_tag = {
            let state = self.state();
            let target = resolve_effective_node(node, &metadata, &state)
                .ok_or_else(|| Error::FailedResponse(format!("proxy {node:?} is not selectable")))?;
            metadata
                .node_tags
                .get(&target)
                .cloned()
                .or_else(|| match target.as_str() {
                    "DIRECT" => Some("direct".to_owned()),
                    "REJECT" | "REJECT-DROP" => Some("block".to_owned()),
                    _ => None,
                })
                .ok_or_else(|| Error::FailedResponse(format!("proxy {node:?} has no Xray outbound")))?
        };
        self.run_api(&["bo", "-b", &group_tag, &target_tag]).await?;
        self.state().overrides.insert(group_name.to_owned(), node.to_owned());
        Ok(())
    }

    pub async fn unfixed_proxy(&self, group_name: &str) -> Result<()> {
        self.ensure_fresh().await?;
        let metadata = self.metadata();
        let group_tag = metadata
            .group_tags
            .get(group_name)
            .cloned()
            .ok_or_else(|| Error::FailedResponse(format!("group {group_name:?} was not found")))?;
        self.run_api(&["bo", "-r", "-b", &group_tag]).await?;
        self.state().overrides.remove(group_name);
        Ok(())
    }

    pub async fn delay_proxy_by_name(&self, proxy_name: &str, test_url: &str, timeout: u32) -> Result<ProxyDelay> {
        let delay = self.probe_node(proxy_name, test_url, timeout).await?;
        Ok(ProxyDelay { delay })
    }

    pub fn get_rules(&self) -> Result<Rules> {
        let metadata = self.metadata();
        Ok(Rules {
            rules: metadata
                .rules
                .iter()
                .map(|rule| Rule {
                    rule_type: rule_type(&rule.rule_type),
                    index: rule.size,
                    payload: rule.payload.clone(),
                    proxy: rule.proxy.clone(),
                    size: 0,
                    ..Rule::default()
                })
                .collect(),
        })
    }

    pub fn get_rule_providers(&self) -> Result<RuleProviders> {
        let metadata = self.metadata();
        Ok(RuleProviders {
            providers: metadata
                .rule_providers
                .iter()
                .map(|(name, provider)| {
                    (
                        name.clone(),
                        RuleProvider {
                            behavior: rule_behavior(&provider.behavior),
                            format: rule_format(&provider.format),
                            name: name.clone(),
                            rule_count: provider.rule_count,
                            provider_type: ProviderType::Rule,
                            updated_at: provider.updated_at.clone(),
                            vehicle_type: vehicle_type(&provider.vehicle_type),
                            ..RuleProvider::default()
                        },
                    )
                })
                .collect(),
        })
    }

    pub async fn update_rule_provider(&self, provider_name: &str) -> Result<()> {
        self.controller()?
            .update_rule_provider(provider_name)
            .await
            .map_err(controller_error)
    }

    pub fn get_base_config(&self) -> Result<BaseConfig> {
        let metadata = self.metadata();
        let runtime = &metadata.runtime;
        Ok(BaseConfig {
            port: runtime.http_port,
            socks_port: runtime.socks_port,
            mixed_port: runtime.mixed_port,
            mode: clash_mode(&runtime.mode),
            allow_lan: runtime.allow_lan,
            log_level: log_level(&runtime.log_level),
            ipv6: runtime.ipv6,
            tun: TunConfig {
                enable: runtime.tun.enable,
                device: runtime.tun.device.clone(),
                stack: tun_stack(&runtime.tun.stack),
                dns_hijack: runtime.tun.dns_hijack.clone(),
                auto_route: runtime.tun.auto_route,
                auto_detect_interface: runtime.tun.auto_detect_interface,
                mtu: Some(runtime.tun.mtu),
                strict_route: Some(runtime.tun.strict_route),
                ..TunConfig::default()
            },
            sniffing: true,
            ..BaseConfig::default()
        })
    }

    pub async fn reload_config(&self, _force: bool, _config_path: &str) -> Result<()> {
        self.controller()?.reload_config().await.map_err(controller_error)
    }

    pub async fn patch_base_config(&self, data: &Value) -> Result<()> {
        self.controller()?
            .patch_base_config(data.clone())
            .await
            .map_err(controller_error)
    }

    pub async fn update_geo(&self) -> Result<()> {
        self.controller()?.update_geo().await.map_err(controller_error)
    }

    pub async fn restart(&self) -> Result<()> {
        self.controller()?.restart_core().await.map_err(controller_error)
    }

    pub async fn upgrade_core(&self, channel: CoreUpdaterChannel, force: bool) -> Result<()> {
        self.controller()?
            .upgrade_core(channel, force)
            .await
            .map_err(controller_error)
    }

    pub fn upgrade_ui(&self) -> Result<()> {
        Ok(())
    }

    pub async fn upgrade_geo(&self) -> Result<()> {
        self.controller()?.upgrade_geo().await.map_err(controller_error)
    }

    // ------------------------------------------------------
    // |                    event streams                   |
    // ------------------------------------------------------
    fn spawn_ws<F>(&self, task: F) -> WsConnectionId
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let id = Uuid::new_v4();
        let handle = tokio::spawn(task);
        match self.ws_tasks.lock() {
            Ok(mut tasks) => {
                tasks.insert(id, handle);
            }
            Err(poisoned) => {
                poisoned.into_inner().insert(id, handle);
            }
        }
        id
    }

    pub fn ws_traffic<F>(&self, on_message: F) -> Result<WsConnectionId>
    where
        F: Fn(String) + Send + 'static,
    {
        self.ws_traffic_checked(move |body| {
            if let InvokeResponseBody::Json(message) = body {
                on_message(message);
            }
            true
        })
    }

    pub(crate) fn ws_traffic_checked<F>(&self, on_message: F) -> Result<WsConnectionId>
    where
        F: Fn(InvokeResponseBody) -> bool + Send + 'static,
    {
        let controller = Arc::clone(self.controller()?);
        let state = Arc::clone(&self.state);
        Ok(self.spawn_ws(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            loop {
                interval.tick().await;
                if let Ok(traffic) = traffic_snapshot(&controller, &state).await
                    && !on_message(json_body(&traffic))
                {
                    break;
                }
            }
        }))
    }

    pub(crate) fn ws_memory_checked<F>(&self, on_message: F) -> Result<WsConnectionId>
    where
        F: Fn(InvokeResponseBody) -> bool + Send + 'static,
    {
        let controller = Arc::clone(self.controller()?);
        Ok(self.spawn_ws(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            loop {
                interval.tick().await;
                let Ok(response) = run_xray_api_json(&controller, &["statssys"]).await else {
                    continue;
                };
                let memory = Memory {
                    inuse: response.get("Alloc").and_then(Value::as_u64).unwrap_or(0),
                    oslimit: 0,
                };
                if !on_message(json_body(&memory)) {
                    break;
                }
            }
        }))
    }

    pub(crate) fn ws_connections_checked<F>(&self, on_message: F) -> Result<WsConnectionId>
    where
        F: Fn(InvokeResponseBody) -> bool + Send + 'static,
    {
        let state = Arc::clone(&self.state);
        Ok(self.spawn_ws(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            loop {
                interval.tick().await;
                let guard = match state.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                let connections = Connections {
                    download_total: guard.down_total,
                    upload_total: guard.up_total,
                    connections: Some(Vec::new()),
                    memory: 0,
                    ..Connections::default()
                };
                drop(guard);
                if !on_message(json_body(&connections)) {
                    break;
                }
            }
        }))
    }

    pub(crate) fn ws_connections_count_checked<F>(&self, on_message: F) -> Result<WsConnectionId>
    where
        F: Fn(InvokeResponseBody) -> bool + Send + 'static,
    {
        Ok(self.spawn_ws(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            loop {
                interval.tick().await;
                if !on_message(InvokeResponseBody::Json(r#"{"count":0}"#.to_owned())) {
                    break;
                }
            }
        }))
    }

    pub(crate) fn ws_logs_checked<F>(&self, _level: LogLevel, on_message: F) -> Result<WsConnectionId>
    where
        F: Fn(InvokeResponseBody) -> bool + Send + 'static,
    {
        let Some(mut receiver) = self
            .controller
            .as_ref()
            .and_then(|controller| controller.log_receiver())
        else {
            let _ = on_message(InvokeResponseBody::Json(
                serde_json::json!("Xray log streaming is not available").to_string(),
            ));
            return Ok(Uuid::new_v4());
        };
        Ok(self.spawn_ws(async move {
            while let Ok(line) = receiver.recv().await {
                let lower = line.to_ascii_lowercase();
                let log_type = if lower.contains("[error]") {
                    "error"
                } else if lower.contains("[warning]") {
                    "warning"
                } else if lower.contains("[debug]") {
                    "debug"
                } else {
                    "info"
                };
                let log = Log {
                    log_type: log_type.to_owned(),
                    payload: line,
                    ..Log::default()
                };
                if !on_message(json_body(&log)) {
                    break;
                }
            }
        }))
    }

    pub fn disconnect(&self, id: WsConnectionId, _force_timeout: Option<u64>) -> Result<()> {
        let task = match self.ws_tasks.lock() {
            Ok(mut tasks) => tasks.remove(&id),
            Err(poisoned) => poisoned.into_inner().remove(&id),
        };
        if let Some(task) = task {
            task.abort();
        }
        Ok(())
    }

    pub fn clear_all_ws_connections(&self) -> Result<()> {
        let tasks = match self.ws_tasks.lock() {
            Ok(mut tasks) => std::mem::take(&mut *tasks),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        };
        for (_, task) in tasks {
            task.abort();
        }
        Ok(())
    }

    pub fn update_external_host(&self, _host: Option<&str>) {}
    pub fn update_external_port(&self, _port: Option<u16>) {}
    pub fn update_secret(&self, _secret: Option<&str>) {}
    pub fn start_ws_connections_watcher(&self) {}
}

async fn traffic_snapshot(controller: &Arc<dyn Controller>, state: &Arc<Mutex<RuntimeState>>) -> Result<Traffic> {
    let response = run_xray_api_json(controller, &["statsquery", "-pattern", "inbound>>>"]).await?;
    let mut guard = match state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let mut up = 0u64;
    let mut down = 0u64;
    if let Some(rows) = response.get("stat").and_then(Value::as_array) {
        for row in rows {
            let name = row.get("name").and_then(Value::as_str).unwrap_or("");
            let value = row.get("value").and_then(Value::as_u64).unwrap_or(0);
            if name.ends_with("traffic>>>uplink") {
                up = up.saturating_add(value);
            } else if name.ends_with("traffic>>>downlink") {
                down = down.saturating_add(value);
            }
        }
    }
    let delta_up = up.saturating_sub(guard.up_total);
    let delta_down = down.saturating_sub(guard.down_total);
    guard.up_total = up;
    guard.down_total = down;
    Ok(Traffic {
        up: if up == 0 { 0 } else { delta_up },
        down: if down == 0 { 0 } else { delta_down },
        up_total: up,
        down_total: down,
        ..Traffic::default()
    })
}

async fn probe_http(port: u16, test_url: &str, timeout_ms: u32, name: &str) -> Result<u32> {
    let proxy_url = format!("socks5h://127.0.0.1:{port}");
    let client = Client::builder().proxy(ReqwestProxy::all(proxy_url)?).build()?;
    let url = if test_url.trim().is_empty() {
        "https://www.gstatic.com/generate_204"
    } else {
        test_url
    };
    let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms.max(1)));
    let mut samples = Vec::with_capacity(2);
    for attempt in 0..2 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let started = Instant::now();
        let result = tokio::time::timeout(remaining, async {
            let response = client.get(url).send().await?;
            if !response.status().is_success() && !response.status().is_redirection() {
                return Err(Error::FailedResponse(format!(
                    "proxy {name:?} returned HTTP {}",
                    response.status()
                )));
            }
            response.bytes().await?;
            Ok::<(), Error>(())
        })
        .await;
        match result {
            Ok(Ok(())) => {
                samples.push(u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX));
            }
            Ok(Err(error)) if attempt == 0 => return Err(error),
            Ok(Err(_)) => {}
            Err(_) if attempt == 0 => {
                return Err(Error::FailedResponse(format!("proxy {name:?} timed out")));
            }
            Err(_) => {}
        }
        if attempt == 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !remaining.is_zero() {
                tokio::time::sleep(remaining.min(Duration::from_millis(100))).await;
            }
        }
    }
    samples
        .into_iter()
        .min()
        .ok_or_else(|| Error::FailedResponse(format!("proxy {name:?} timed out")))
}

async fn run_xray_api(controller: &Arc<dyn Controller>, args: &[&str]) -> Result<String> {
    let binary = controller
        .xray_binary()
        .ok_or_else(|| Error::Controller("the Xray binary path is not configured".to_owned()))?;
    let listen = controller
        .api_listen()
        .ok_or_else(|| Error::Controller("the Xray API address is not configured".to_owned()))?;
    let mut command = tokio::process::Command::new(binary);
    command.arg("api");
    if let Some((command_name, rest)) = args.split_first() {
        command.arg(command_name);
        command.arg(format!("--server={listen}"));
        command.args(rest);
    } else {
        command.arg(format!("--server={listen}"));
    }
    #[cfg(windows)]
    command.creation_flags(0x0800_0000);
    let output = command.output().await?;
    if !output.status.success() {
        return Err(Error::Command(format!(
            "xray api failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

async fn run_xray_api_json(controller: &Arc<dyn Controller>, args: &[&str]) -> Result<Value> {
    let output = run_xray_api(controller, args).await?;
    serde_json::from_str(&output).map_err(Error::from)
}

fn controller_error(error: anyhow::Error) -> Error {
    Error::Controller(format!("{error:#}"))
}

fn json_body<T: Serialize>(value: &T) -> InvokeResponseBody {
    InvokeResponseBody::Json(serde_json::to_string(value).unwrap_or_else(|_| "{}".to_owned()))
}

fn tag_to_name_map(metadata: &XrayMetadata) -> HashMap<String, String> {
    let mut names = metadata
        .node_tags
        .iter()
        .map(|(name, tag)| (tag.clone(), name.clone()))
        .chain(
            metadata
                .group_tags
                .iter()
                .map(|(name, tag)| (tag.clone(), name.clone())),
        )
        .collect::<HashMap<_, _>>();
    names.insert("direct".to_owned(), "DIRECT".to_owned());
    names.insert("block".to_owned(), "REJECT".to_owned());
    names
}

fn resolve_effective_node(name: &str, metadata: &XrayMetadata, state: &RuntimeState) -> Option<String> {
    resolve_effective_node_at(name, metadata, state, 0)
}

fn resolve_effective_node_at(
    name: &str,
    metadata: &XrayMetadata,
    state: &RuntimeState,
    depth: usize,
) -> Option<String> {
    if depth > 8 {
        return None;
    }
    if name == "DIRECT" || name == "REJECT" || name == "REJECT-DROP" {
        return Some(name.to_owned());
    }
    if metadata.node_tags.contains_key(name) {
        return Some(name.to_owned());
    }
    let group = metadata.groups.iter().find(|group| group.name == name)?;
    let next = state
        .overrides
        .get(name)
        .cloned()
        .or_else(|| state.principles.get(name).and_then(|values| values.first().cloned()))
        .or_else(|| group.members.first().cloned())?;
    resolve_effective_node_at(&next, metadata, state, depth + 1)
}

fn provider_for_group(group: &GroupMeta, metadata: &XrayMetadata) -> String {
    metadata
        .providers
        .iter()
        .find(|(_, provider)| provider.proxies.iter().any(|name| group.members.contains(name)))
        .map_or_else(String::new, |(name, _)| name.clone())
}

fn builtin_proxy(name: &str, proxy_type: ProxyType) -> Proxy {
    Proxy {
        name: name.to_owned(),
        proxy_type,
        alive: true,
        ..Proxy::default()
    }
}

fn proxy_type(value: &str, fallback: ProxyType) -> ProxyType {
    serde_json::from_value(Value::String(value.to_owned())).unwrap_or(fallback)
}

fn group_proxy_type(value: &str) -> ProxyType {
    proxy_type(value, ProxyType::Selector)
}

fn clash_mode(value: &str) -> ClashMode {
    serde_json::from_value(Value::String(value.to_owned())).unwrap_or(ClashMode::Rule)
}

fn log_level(value: &str) -> LogLevel {
    serde_json::from_value(Value::String(value.to_owned())).unwrap_or(LogLevel::INFO)
}

fn tun_stack(value: &str) -> TunStack {
    serde_json::from_value(Value::String(value.to_owned())).unwrap_or(TunStack::Mixed)
}

fn vehicle_type(value: &str) -> VehicleType {
    match value {
        "File" => VehicleType::File,
        "Inline" => VehicleType::Inline,
        "Compatible" => VehicleType::Compatible,
        _ => VehicleType::HTTP,
    }
}

fn rule_type(value: &str) -> RuleType {
    serde_json::from_value(Value::String(value.to_owned())).unwrap_or(RuleType::Match)
}

fn rule_behavior(value: &str) -> RuleBehavior {
    match value {
        "Domain" => RuleBehavior::Domain,
        "IPCIDR" => RuleBehavior::IpCidr,
        _ => RuleBehavior::Classical,
    }
}

fn rule_format(value: &str) -> RuleFormat {
    match value {
        "TextRule" => RuleFormat::Text,
        "MrsRule" => RuleFormat::Mrs,
        _ => RuleFormat::Yaml,
    }
}

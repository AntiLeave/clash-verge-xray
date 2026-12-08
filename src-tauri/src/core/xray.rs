use std::{
    net::TcpListener,
    path::{Path, PathBuf},
    sync::{
        LazyLock,
        atomic::{AtomicU64, Ordering},
    },
};

use anyhow::{Context as _, Result};
use arc_swap::ArcSwap;
use clash_verge_xray_config::{ProviderStore, TranslationOptions, XrayMetadata};
use parking_lot::RwLock;
use serde_yaml_ng::{Mapping, Value};
use tauri::Manager as _;
use tokio::sync::broadcast;

use crate::{
    config::{Config, IProfiles},
    core::CoreManager,
    core::handle::Handle,
    utils::dirs,
};
use clash_verge_logging::{Type, logging};

use tauri_plugin_mihomo::Controller;

static METADATA: LazyLock<ArcSwap<XrayMetadata>> = LazyLock::new(|| ArcSwap::from_pointee(XrayMetadata::default()));
static CONFIG: LazyLock<RwLock<Option<serde_json::Value>>> = LazyLock::new(|| RwLock::new(None));
static API_LISTEN: LazyLock<RwLock<Option<String>>> = LazyLock::new(|| RwLock::new(None));
static PROBE_PORTS: LazyLock<RwLock<Vec<u16>>> = LazyLock::new(|| RwLock::new(Vec::new()));
static VERSION: LazyLock<RwLock<String>> = LazyLock::new(|| RwLock::new(String::from("Xray")));
static GENERATION: AtomicU64 = AtomicU64::new(1);
static LOGS: LazyLock<broadcast::Sender<String>> = LazyLock::new(|| broadcast::channel(512).0);

pub fn set_metadata(metadata: XrayMetadata) {
    METADATA.store(std::sync::Arc::new(metadata));
    GENERATION.fetch_add(1, Ordering::AcqRel);
}

pub fn metadata() -> std::sync::Arc<XrayMetadata> {
    METADATA.load_full()
}

pub fn set_config(config: serde_json::Value) {
    *CONFIG.write() = Some(config);
}

pub fn config() -> Option<serde_json::Value> {
    CONFIG.read().clone()
}

pub fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

pub fn set_api_listen(listen: String) {
    *API_LISTEN.write() = Some(listen);
}

pub fn api_listen() -> Option<String> {
    API_LISTEN.read().clone()
}

pub fn set_version(version: String) {
    *VERSION.write() = version;
}

pub fn version() -> String {
    VERSION.read().clone()
}

pub fn push_log(line: &str) {
    let _ = LOGS.send(line.to_owned());
    let version = line
        .strip_prefix("Xray ")
        .or_else(|| line.split_once("core: Xray ").map(|(_, rest)| rest));
    if let Some(version) = version
        && let Some(version) = version.split_whitespace().next()
        && version.chars().next().is_some_and(|ch| ch.is_ascii_digit())
    {
        set_version(version.to_owned());
    }
}

pub fn log_receiver() -> broadcast::Receiver<String> {
    LOGS.subscribe()
}

/// Copies the bundled Xray binary and its Windows data files into the writable app data
/// directory. TUN needs `wintun.dll` and the geo databases next to the executable, which is not
/// writable when the app is installed under Program Files.
pub async fn ensure_managed_core() -> Result<()> {
    let home = dirs::app_home_dir()?;
    let target_dir = home.join("xray-core");
    let binary_name = if cfg!(windows) { "xray.exe" } else { "xray" };
    let target = target_dir.join(binary_name);

    let Some(source) = bundled_xray_path() else {
        return Ok(());
    };
    tokio::fs::create_dir_all(&target_dir).await?;
    if should_copy(&source, &target) {
        tokio::fs::copy(&source, &target).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            tokio::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).await?;
        }
    }

    let mut candidates = Vec::new();
    if let Ok(resources) = dirs::app_resources_dir() {
        candidates.push(resources.clone());
        candidates.push(resources.join("sidecar"));
    }
    if let Some(parent) = source.parent() {
        candidates.push(parent.to_path_buf());
        candidates.push(parent.join("sidecar"));
        candidates.push(parent.join("resources"));
        candidates.push(parent.join("resources").join("sidecar"));
    }
    candidates.push(home.clone());
    candidates.push(home.join("sidecar"));
    #[cfg(debug_assertions)]
    candidates.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("sidecar"));

    for asset in ["wintun.dll", "geoip.dat", "geosite.dat"] {
        let destination = target_dir.join(asset);
        if let Some(source) = candidates.iter().map(|dir| dir.join(asset)).find(|path| path.is_file())
            && should_copy(&source, &destination)
        {
            tokio::fs::copy(&source, &destination).await?;
        }
    }
    Ok(())
}

fn should_copy(source: &Path, destination: &Path) -> bool {
    let Ok(source_meta) = std::fs::metadata(source) else {
        return false;
    };
    let Ok(destination_meta) = std::fs::metadata(destination) else {
        return true;
    };
    source_meta.modified().ok() > destination_meta.modified().ok()
}

fn bundled_xray_path() -> Option<PathBuf> {
    let app_handle = Handle::app_handle();
    if let Some(path) = app_handle
        .path()
        .resolve_external_bin("verge-xray")
        .into_iter()
        .find(|path| path.is_file())
    {
        return Some(path);
    }
    if let Ok(resources) = dirs::app_resources_dir() {
        for name in [
            "verge-xray.exe",
            "verge-xray",
            "sidecar/verge-xray.exe",
            "sidecar/verge-xray",
        ] {
            let path = resources.join(name);
            if path.is_file() {
                return Some(path);
            }
        }
    }
    #[cfg(debug_assertions)]
    {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let sidecar = manifest.join("sidecar");
        if let Ok(entries) = std::fs::read_dir(sidecar) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("verge-xray-") && !name.ends_with(".dll"))
                {
                    return Some(path);
                }
            }
        }
    }
    None
}

pub fn xray_binary_path() -> Option<PathBuf> {
    if let Ok(home) = dirs::app_home_dir() {
        for name in [
            "verge-xray.exe",
            "verge-xray",
            "xray-core/verge-xray.exe",
            "xray-core/xray.exe",
        ] {
            let path = home.join(name);
            if path.is_file() {
                return Some(path);
            }
        }
    }
    bundled_xray_path()
}

const PROBE_SLOT_COUNT: usize = 10;

pub fn ensure_ports() -> (String, Vec<u16>) {
    if let Some(listen) = api_listen() {
        let probe_ports = PROBE_PORTS.read().clone();
        if !probe_ports.is_empty() {
            return (listen, probe_ports);
        }
    }
    let api_port = free_port();
    let mut probe_ports = Vec::with_capacity(PROBE_SLOT_COUNT);
    let mut attempts = 0;
    while probe_ports.len() < PROBE_SLOT_COUNT && attempts < PROBE_SLOT_COUNT * 10 {
        attempts += 1;
        let port = free_port();
        if port != api_port && !probe_ports.contains(&port) {
            probe_ports.push(port);
        }
    }
    let listen = format!("127.0.0.1:{api_port}");
    set_api_listen(listen.clone());
    *PROBE_PORTS.write() = probe_ports.clone();
    (listen, probe_ports)
}

fn free_port() -> u16 {
    TcpListener::bind(("127.0.0.1", 0))
        .and_then(|listener| listener.local_addr())
        .map_or(19090, |address| address.port())
}

pub async fn api_reachable() -> bool {
    let Some(listen) = api_listen() else {
        return false;
    };
    tokio::time::timeout(
        std::time::Duration::from_millis(400),
        tokio::net::TcpStream::connect(listen),
    )
    .await
    .is_ok_and(|result| result.is_ok())
}

pub fn translation_options() -> TranslationOptions {
    let (api_listen, probe_ports) = ensure_ports();
    TranslationOptions {
        api_listen,
        probe_port: probe_ports.first().copied(),
        probe_ports,
        mixed_port_override: None,
        group_selections: Default::default(),
    }
}

pub fn translation_options_for(profiles: &IProfiles) -> TranslationOptions {
    let mut options = translation_options();
    options.group_selections = profiles
        .current
        .as_ref()
        .and_then(|uid| profiles.get_item(uid).ok())
        .and_then(|item| item.selected.as_deref())
        .into_iter()
        .flatten()
        .filter_map(|selected| Some((selected.name.as_ref()?.to_string(), selected.now.as_ref()?.to_string())))
        .collect();
    options
}

pub fn disable_tun(config: &mut serde_json::Value) {
    let Some(inbounds) = config.get_mut("inbounds").and_then(serde_json::Value::as_array_mut) else {
        return;
    };
    inbounds.retain(|inbound| inbound.get("protocol").and_then(serde_json::Value::as_str) != Some("tun"));
}

pub async fn write_config_file(config: &serde_json::Value) -> Result<PathBuf> {
    let path = dirs::app_home_dir()?.join("config.json");
    let content = serde_json::to_string_pretty(config)?;
    tokio::fs::write(&path, content).await?;
    Ok(path)
}

pub async fn load_providers(config: &Mapping) -> ProviderStore {
    let root = dirs::app_home_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut store = ProviderStore::default();
    if let Some(providers) = config
        .get(Value::String("proxy-providers".to_owned()))
        .and_then(Value::as_mapping)
    {
        for (name, provider) in providers {
            let (Some(name), Some(provider)) = (name.as_str(), provider.as_mapping()) else {
                continue;
            };
            let payload = match provider
                .get(Value::String("payload".to_owned()))
                .and_then(Value::as_sequence)
            {
                Some(payload) => payload
                    .iter()
                    .filter_map(Value::as_mapping)
                    .cloned()
                    .collect::<Vec<_>>(),
                None => {
                    let Some(path) = provider.get(Value::String("path".to_owned())).and_then(Value::as_str) else {
                        continue;
                    };
                    let path = resolve_path(&root, path);
                    let content = match tokio::fs::read_to_string(&path).await {
                        Ok(content) => content,
                        Err(_) => match fetch_provider(provider, &path).await {
                            Ok(content) => content,
                            Err(error) => {
                                logging!(
                                    warn,
                                    Type::Config,
                                    "failed to load Xray proxy provider {name}: {error:#}"
                                );
                                continue;
                            }
                        },
                    };
                    parse_proxy_provider(&content)
                }
            };
            if !payload.is_empty() {
                store.proxy_providers.insert(name.to_owned(), payload);
            }
        }
    }
    if let Some(providers) = config
        .get(Value::String("rule-providers".to_owned()))
        .and_then(Value::as_mapping)
    {
        for (name, provider) in providers {
            let (Some(name), Some(provider)) = (name.as_str(), provider.as_mapping()) else {
                continue;
            };
            if provider
                .get(Value::String("format".to_owned()))
                .and_then(Value::as_str)
                .is_some_and(|format| format.eq_ignore_ascii_case("mrs"))
            {
                continue;
            }
            let payload = match provider
                .get(Value::String("payload".to_owned()))
                .and_then(Value::as_sequence)
            {
                Some(payload) => payload
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect::<Vec<_>>(),
                None => {
                    let Some(path) = provider.get(Value::String("path".to_owned())).and_then(Value::as_str) else {
                        continue;
                    };
                    let path = resolve_path(&root, path);
                    let content = match tokio::fs::read_to_string(&path).await {
                        Ok(content) => content,
                        Err(_) => match fetch_provider(provider, &path).await {
                            Ok(content) => content,
                            Err(error) => {
                                logging!(
                                    warn,
                                    Type::Config,
                                    "failed to load Xray rule provider {name}: {error:#}"
                                );
                                continue;
                            }
                        },
                    };
                    parse_rule_provider(&content)
                }
            };
            if !payload.is_empty() {
                store.rule_providers.insert(name.to_owned(), payload);
            }
        }
    }
    store
}

fn resolve_path(root: &Path, path: &str) -> PathBuf {
    let path = Path::new(path);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

async fn fetch_provider(provider: &Mapping, path: &Path) -> Result<String> {
    let Some(url) = provider.get(Value::String("url".to_owned())).and_then(Value::as_str) else {
        anyhow::bail!("provider has no url");
    };
    let response = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()?
        .get(url)
        .send()
        .await?
        .error_for_status()?;
    let content = response.text().await?;
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    tokio::fs::write(path, &content).await?;
    Ok(content)
}

fn parse_proxy_provider(content: &str) -> Vec<Mapping> {
    match serde_yaml_ng::from_str::<Value>(content) {
        Ok(Value::Mapping(mapping)) => {
            if let Some(proxies) = mapping
                .get(Value::String("proxies".to_owned()))
                .and_then(Value::as_sequence)
            {
                return proxies.iter().filter_map(Value::as_mapping).cloned().collect();
            }
            if let Some(payload) = mapping
                .get(Value::String("payload".to_owned()))
                .and_then(Value::as_sequence)
            {
                return payload.iter().filter_map(Value::as_mapping).cloned().collect();
            }
            if mapping.contains_key(Value::String("name".to_owned()))
                && mapping.contains_key(Value::String("type".to_owned()))
            {
                return vec![mapping];
            }
            Vec::new()
        }
        Ok(Value::Sequence(sequence)) => sequence.iter().filter_map(Value::as_mapping).cloned().collect(),
        _ => Vec::new(),
    }
}

fn parse_rule_provider(content: &str) -> Vec<String> {
    match serde_yaml_ng::from_str::<Value>(content) {
        Ok(Value::Mapping(mapping)) => mapping
            .get(Value::String("payload".to_owned()))
            .and_then(Value::as_sequence)
            .map_or_default(|payload| {
                payload
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            }),
        Ok(Value::Sequence(sequence)) => sequence
            .iter()
            .filter_map(Value::as_str)
            .map(ToOwned::to_owned)
            .collect(),
        _ => content
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(ToOwned::to_owned)
            .collect(),
    }
}

pub struct XrayController;

#[async_trait::async_trait]
impl Controller for XrayController {
    fn xray_binary(&self) -> Option<PathBuf> {
        xray_binary_path()
    }

    fn api_listen(&self) -> Option<String> {
        api_listen()
    }

    fn metadata(&self) -> std::sync::Arc<XrayMetadata> {
        metadata()
    }

    fn version(&self) -> String {
        version()
    }

    fn generation(&self) -> u64 {
        generation()
    }

    fn log_receiver(&self) -> Option<broadcast::Receiver<String>> {
        Some(log_receiver())
    }

    async fn restart_core(&self) -> Result<()> {
        CoreManager::global().restart_core().await
    }

    async fn reload_config(&self) -> Result<()> {
        CoreManager::global().restart_core_during_config_update().await
    }

    async fn patch_base_config(&self, patch: serde_json::Value) -> Result<()> {
        let patch: Value =
            serde_json::from_str(&serde_json::to_string(&patch)?).context("failed to convert Clash config patch")?;
        let Some(patch) = patch.as_mapping() else {
            anyhow::bail!("Clash config patch must be an object");
        };
        let clash = Config::clash().await;
        clash.edit_draft(|draft| draft.patch_config(patch));
        clash.apply();
        CoreManager::global().update_config_checked().await
    }

    async fn update_proxy_provider(&self, name: &str) -> Result<()> {
        update_provider(name, "proxy-providers").await?;
        CoreManager::global().update_config_checked().await
    }

    async fn update_rule_provider(&self, name: &str) -> Result<()> {
        update_provider(name, "rule-providers").await?;
        CoreManager::global().update_config_checked().await
    }

    async fn upgrade_core(&self, _channel: tauri_plugin_mihomo::models::CoreUpdaterChannel, force: bool) -> Result<()> {
        crate::feat::upgrade_core(force).await?;
        Ok(())
    }

    async fn update_geo(&self) -> Result<()> {
        Ok(())
    }

    async fn upgrade_geo(&self) -> Result<()> {
        Ok(())
    }
}

async fn update_provider(name: &str, section: &str) -> Result<()> {
    let runtime = Config::runtime().await;
    let config = runtime
        .latest_arc()
        .config
        .clone()
        .context("runtime config is not available")?;
    let provider = config
        .get(Value::String(section.to_owned()))
        .and_then(Value::as_mapping)
        .and_then(|providers| providers.get(Value::String(name.to_owned())))
        .and_then(Value::as_mapping)
        .context("provider was not found")?;
    let Some(url) = provider.get(Value::String("url".to_owned())).and_then(Value::as_str) else {
        return Ok(());
    };
    let Some(path) = provider.get(Value::String("path".to_owned())).and_then(Value::as_str) else {
        return Ok(());
    };
    let path = resolve_path(&dirs::app_home_dir()?, path);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let response = reqwest::Client::new().get(url).send().await?;
    let content = response.error_for_status()?.text().await?;
    tokio::fs::write(path, content).await?;
    Ok(())
}

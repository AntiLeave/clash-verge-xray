use std::{path::PathBuf, sync::Arc};

use clash_verge_xray_config::XrayMetadata;

use crate::models::CoreUpdaterChannel;

#[async_trait::async_trait]
pub trait Controller: Send + Sync {
    fn xray_binary(&self) -> Option<PathBuf>;
    fn api_listen(&self) -> Option<String>;
    fn metadata(&self) -> Arc<XrayMetadata>;
    fn version(&self) -> String;
    fn generation(&self) -> u64;
    fn log_receiver(&self) -> Option<tokio::sync::broadcast::Receiver<String>>;

    async fn restart_core(&self) -> anyhow::Result<()>;
    async fn reload_config(&self) -> anyhow::Result<()>;
    async fn patch_base_config(&self, patch: serde_json::Value) -> anyhow::Result<()>;
    async fn update_proxy_provider(&self, name: &str) -> anyhow::Result<()>;
    async fn update_rule_provider(&self, name: &str) -> anyhow::Result<()>;
    async fn upgrade_core(&self, channel: CoreUpdaterChannel, force: bool) -> anyhow::Result<()>;
    async fn update_geo(&self) -> anyhow::Result<()>;
    async fn upgrade_geo(&self) -> anyhow::Result<()>;
}

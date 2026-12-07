use std::sync::Arc;

pub use controller::Controller;
pub use mihomo::Mihomo;
use tauri::{
    Manager, Runtime,
    plugin::{Builder as PluginBuilder, TauriPlugin},
};

mod commands;
mod controller;
mod error;
mod mihomo;
pub mod models;
mod stream;

pub use error::{Error, Result};

/// Extensions to [`tauri::App`], [`tauri::AppHandle`] and [`tauri::Window`] to access the Clash-compatible API.
pub trait MihomoExt<R: Runtime> {
    fn mihomo(&self) -> &Mihomo;
}

impl<R: Runtime, T: Manager<R>> MihomoExt<R> for T {
    fn mihomo(&self) -> &Mihomo {
        self.state::<Mihomo>().inner()
    }
}

pub struct Builder {
    controller: Option<Arc<dyn Controller>>,
}

impl Default for Builder {
    fn default() -> Self {
        Self { controller: None }
    }
}

impl Builder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn controller(mut self, controller: Arc<dyn Controller>) -> Self {
        self.controller = Some(controller);
        self
    }

    pub fn build<R: Runtime>(self) -> TauriPlugin<R> {
        let controller = self.controller;
        PluginBuilder::new("mihomo")
            .invoke_handler(tauri::generate_handler![
                commands::update_controller,
                commands::update_secret,
                commands::get_version,
                commands::flush_fakeip,
                commands::flush_dns,
                // connections
                commands::get_connections,
                commands::close_all_connections,
                commands::close_connection,
                // groups
                commands::get_groups,
                commands::get_group_by_name,
                commands::delay_group,
                // providers
                commands::get_proxy_providers,
                commands::get_proxy_provider_by_name,
                commands::update_proxy_provider,
                commands::healthcheck_proxy_provider,
                commands::healthcheck_node_in_provider,
                // proxies
                commands::get_proxies,
                commands::get_proxy_by_name,
                commands::select_node_for_group,
                commands::unfixed_proxy,
                commands::delay_proxy_by_name,
                // rules
                commands::get_rules,
                commands::get_rule_providers,
                commands::update_rule_provider,
                // runtime config
                commands::get_base_config,
                commands::reload_config,
                commands::patch_base_config,
                commands::update_geo,
                commands::restart,
                // upgrade
                commands::upgrade_core,
                commands::upgrade_ui,
                commands::upgrade_geo,
                // ws
                commands::ws_traffic,
                commands::ws_memory,
                commands::ws_connections,
                commands::ws_connections_count,
                commands::ws_logs,
                commands::ws_disconnect,
                commands::clear_all_ws_connections,
            ])
            .setup(move |app, _api| {
                let mihomo = Mihomo::new(controller);
                mihomo.start_ws_connections_watcher();
                app.manage(mihomo);
                Ok(())
            })
            .build()
    }
}

//! In-app Xray core upgrade.
//!
//! Downloads the official Xray release, verifies its digest, and replaces the managed core in
//! the app data directory. The running sidecar is stopped first because Windows locks a running
//! executable; it is restarted from the upgraded binary afterwards.

use std::{
    io::{Cursor, Read as _},
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result, anyhow, bail};
use clash_verge_logging::{Type, logging};
use sha2::{Digest as _, Sha256};
use zip::ZipArchive;

use crate::{
    core::{CoreManager, manager::RunningMode},
    utils::dirs,
};

const LATEST_RELEASE_API: &str = "https://api.github.com/repos/XTLS/Xray-core/releases/latest";
const PACKAGE_TIMEOUT_SECS: u64 = 300;
const MAX_PACKAGE_BYTES: usize = 96 * 1024 * 1024;

static UPGRADE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Debug, serde::Serialize, specta::Type)]
pub struct CoreUpgradeReport {
    /// False when the managed core was already at the latest version.
    pub upgraded: bool,
}

pub async fn upgrade_core(force: bool) -> Result<CoreUpgradeReport> {
    let _serialized = UPGRADE_LOCK.lock().await;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(PACKAGE_TIMEOUT_SECS))
        .user_agent("clash-verge-rev/xray")
        .build()?;
    let release = client
        .get(LATEST_RELEASE_API)
        .send()
        .await
        .context("failed to query the Xray release")?
        .error_for_status()
        .context("Xray release query was rejected")?
        .json::<serde_json::Value>()
        .await
        .context("failed to decode the Xray release response")?;

    let latest = release
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .map(|tag| tag.trim_start_matches('v').to_owned())
        .ok_or_else(|| anyhow!("Xray release has no tag"))?;
    let asset = release
        .get("assets")
        .and_then(serde_json::Value::as_array)
        .and_then(|assets| {
            assets
                .iter()
                .find(|asset| asset.get("name").and_then(serde_json::Value::as_str) == Some(release_asset_name()))
        })
        .ok_or_else(|| {
            anyhow!(
                "Xray release has no asset for {}-{}",
                std::env::consts::OS,
                std::env::consts::ARCH
            )
        })?;
    let download_url = asset
        .get("browser_download_url")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow!("Xray release asset has no download URL"))?;
    let asset_name = asset
        .get("name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("xray.zip");

    let target_dir = managed_core_dir()?;
    let binary = target_dir.join(if cfg!(windows) { "xray.exe" } else { "xray" });
    let installed = read_version(&binary);
    logging!(
        info,
        Type::Core,
        "Xray core upgrade: installed={installed:?}, latest={latest:?}"
    );
    if !force && installed.as_deref() == Some(latest.as_str()) {
        return Ok(CoreUpgradeReport { upgraded: false });
    }

    let digest = fetch_digest(&client, &format!("{download_url}.dgst"))
        .await
        .context("failed to fetch the Xray package digest")?;
    let package = download_package(&client, download_url).await?;
    verify_digest(&package, &digest)?;

    let was_running = !matches!(*CoreManager::global().get_running_mode(), RunningMode::NotRunning);
    if was_running {
        CoreManager::global()
            .stop_core()
            .await
            .context("failed to stop the Xray core before upgrading")?;
    }

    let result = extract_package(&package, &target_dir);
    if result.is_err()
        && was_running
        && let Err(error) = CoreManager::global().start_core().await
    {
        logging!(
            error,
            Type::Core,
            "failed to restart the Xray core after a failed upgrade: {error:#}"
        );
    }
    result?;

    if was_running {
        CoreManager::global()
            .start_core()
            .await
            .context("failed to restart the Xray core after upgrading")?;
    }
    logging!(info, Type::Core, "Xray core upgraded to {latest} from {asset_name}");
    Ok(CoreUpgradeReport { upgraded: true })
}

fn managed_core_dir() -> Result<PathBuf> {
    Ok(dirs::app_home_dir()?.join("xray-core"))
}

fn release_asset_name() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => "Xray-windows-64.zip",
        ("windows", "x86") => "Xray-windows-32.zip",
        ("windows", "aarch64") => "Xray-windows-arm64-v8a.zip",
        ("macos", "x86_64") => "Xray-macos-64.zip",
        ("macos", "aarch64") => "Xray-macos-arm64-v8a.zip",
        ("linux", "x86_64") => "Xray-linux-64.zip",
        ("linux", "x86") => "Xray-linux-32.zip",
        ("linux", "aarch64") => "Xray-linux-arm64-v8a.zip",
        ("linux", "arm") => "Xray-linux-arm32-v7a.zip",
        ("freebsd", "x86_64") => "Xray-freebsd-64.zip",
        _ => "Xray-windows-64.zip",
    }
}

fn read_version(binary: &Path) -> Option<String> {
    if !binary.is_file() {
        return None;
    }
    let output = std::process::Command::new(binary).arg("version").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    text.split_whitespace().nth(1).map(ToOwned::to_owned)
}

async fn fetch_digest(client: &reqwest::Client, url: &str) -> Result<String> {
    let text = client.get(url).send().await?.error_for_status()?.text().await?;
    text.lines()
        .find_map(|line| line.trim().strip_prefix("SHA2-256="))
        .map(str::trim)
        .map(ToOwned::to_owned)
        .ok_or_else(|| anyhow!("Xray digest file has no SHA2-256 entry"))
}

async fn download_package(client: &reqwest::Client, url: &str) -> Result<Vec<u8>> {
    let response = client.get(url).send().await?.error_for_status()?;
    if response
        .content_length()
        .is_some_and(|length| length as usize > MAX_PACKAGE_BYTES)
    {
        bail!("Xray package is unexpectedly large");
    }
    let bytes = response.bytes().await?;
    if bytes.len() > MAX_PACKAGE_BYTES {
        bail!("Xray package is unexpectedly large");
    }
    Ok(bytes.to_vec())
}

fn verify_digest(package: &[u8], expected: &str) -> Result<()> {
    let actual = hex_encode(&Sha256::digest(package));
    if !actual.eq_ignore_ascii_case(expected.trim()) {
        bail!("Xray package digest mismatch: expected {expected}, got {actual}");
    }
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn extract_package(package: &[u8], target_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(target_dir)?;
    let mut archive = ZipArchive::new(Cursor::new(package)).context("failed to open the Xray package")?;
    let mut found_binary = false;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let name = entry.name()?.into_owned();
        let Some(file_name) = name.rsplit('/').next() else {
            continue;
        };
        let destination = match file_name {
            "xray.exe" | "xray" => {
                found_binary = true;
                target_dir.join(if cfg!(windows) { "xray.exe" } else { "xray" })
            }
            "wintun.dll" | "geoip.dat" | "geosite.dat" | "LICENSE" | "LICENSE-Wintun" => target_dir.join(file_name),
            _ => continue,
        };
        let mut content = Vec::new();
        entry.read_to_end(&mut content)?;
        std::fs::write(&destination, content)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if destination
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name == "xray")
            {
                std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o755))?;
            }
        }
    }
    if !found_binary {
        bail!("Xray package did not contain the core binary");
    }
    Ok(())
}

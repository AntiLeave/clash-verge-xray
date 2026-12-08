use std::path::PathBuf;

use clash_verge_xray_config::{ProviderStore, TranslationOptions, translate};
use serde_yaml_ng::Mapping;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let input = PathBuf::from(args.next().ok_or("usage: translate <input.yaml> <output.json>")?);
    let output = PathBuf::from(args.next().ok_or("usage: translate <input.yaml> <output.json>")?);
    let yaml = std::fs::read_to_string(input)?;
    let config: Mapping = serde_yaml_ng::from_str(&yaml)?;
    let translation = translate(
        &config,
        &TranslationOptions {
            api_listen: "127.0.0.1:19090".to_owned(),
            probe_port: None,
            probe_ports: Default::default(),
            mixed_port_override: None,
            group_selections: Default::default(),
        },
        &ProviderStore::default(),
    )?;
    for warning in &translation.warnings {
        eprintln!("warning: {warning}");
    }
    std::fs::write(output, serde_json::to_string_pretty(&translation.config)?)?;
    Ok(())
}

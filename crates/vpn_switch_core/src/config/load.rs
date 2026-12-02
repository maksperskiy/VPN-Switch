use std::fs;
use std::path::Path;

use super::model::Config;
use super::validate::validate_config;
use crate::error::{VpnSwitchError, VpnSwitchResult};

pub fn parse_config_str(yaml: &str) -> VpnSwitchResult<Config> {
    let config: Config = serde_yaml::from_str(yaml).map_err(|e| {
        VpnSwitchError::validation(format!("failed to parse config YAML: {e}"))
    })?;
    validate_config(&config)?;
    Ok(config)
}

pub fn load_config(path: &Path) -> VpnSwitchResult<Config> {
    let yaml = fs::read_to_string(path).map_err(|e| {
        VpnSwitchError::new(
            crate::error::ErrorKind::Generic,
            format!("failed to read config {}: {e}", path.display()),
        )
        .with_hint("pass --config or create ~/.config/vpn-switch/config.yaml")
    })?;
    parse_config_str(&yaml)
}

pub fn save_config(path: &Path, config: &Config) -> VpnSwitchResult<()> {
    validate_config(config)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            VpnSwitchError::new(
                crate::error::ErrorKind::Generic,
                format!("failed to create {}: {e}", parent.display()),
            )
        })?;
    }
    let yaml = serde_yaml::to_string(config).map_err(|e| {
        VpnSwitchError::new(
            crate::error::ErrorKind::Generic,
            format!("failed to serialize config: {e}"),
        )
    })?;
    fs::write(path, yaml).map_err(|e| {
        VpnSwitchError::new(
            crate::error::ErrorKind::Generic,
            format!("failed to write config {}: {e}", path.display()),
        )
    })
}

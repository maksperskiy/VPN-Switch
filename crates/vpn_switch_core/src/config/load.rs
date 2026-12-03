use std::fs;
use std::path::Path;

use super::model::{Config, Settings, Uplink, UplinkKind};
use super::validate::validate_config;
use crate::error::{ErrorKind, VpnSwitchError, VpnSwitchResult};

pub fn parse_config_str(yaml: &str) -> VpnSwitchResult<Config> {
    let config: Config = serde_yaml::from_str(yaml)
        .map_err(|e| VpnSwitchError::validation(format!("failed to parse config YAML: {e}")))?;
    validate_config(&config)?;
    Ok(config)
}

pub fn load_config(path: &Path) -> VpnSwitchResult<Config> {
    let yaml = fs::read_to_string(path).map_err(|e| {
        VpnSwitchError::new(
            ErrorKind::Generic,
            format!("failed to read config {}: {e}", path.display()),
        )
        .with_hint("run: vpn-switch config init   (or pass --config)")
    })?;
    parse_config_str(&yaml)
}

/// Minimal starter config: default LAN/Wi-Fi uplinks, empty VPN list.
pub fn starter_config() -> Config {
    Config {
        version: 1,
        uplinks: vec![
            Uplink {
                id: "lan".into(),
                name: "Ethernet".into(),
                kind: UplinkKind::Ethernet,
                iface: None,
                routing_table: 50,
                enabled: true,
                groups: vec![],
            },
            Uplink {
                id: "wifi".into(),
                name: "Wi-Fi".into(),
                kind: UplinkKind::Wifi,
                iface: None,
                routing_table: 51,
                enabled: true,
                groups: vec![],
            },
        ],
        vpns: vec![],
        settings: Settings {
            default_uplink: "lan".into(),
            ..Settings::default()
        },
    }
}

/// Create `config.yaml` if missing (or overwrite when `force`).
/// When `from_example` is set and readable, copy that file instead of the starter.
pub fn init_config(path: &Path, force: bool, from_example: Option<&Path>) -> VpnSwitchResult<()> {
    if path.exists() && !force {
        return Err(VpnSwitchError::new(
            ErrorKind::Generic,
            format!("config already exists: {}", path.display()),
        )
        .with_hint("pass --force to overwrite, or use a different --config path"));
    }
    if let Some(example) = from_example {
        let yaml = fs::read_to_string(example).map_err(|e| {
            VpnSwitchError::new(
                ErrorKind::Generic,
                format!("read example {}: {e}", example.display()),
            )
        })?;
        // Validate before writing so we don't install a broken example.
        let _ = parse_config_str(&yaml)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                VpnSwitchError::new(
                    ErrorKind::Generic,
                    format!("failed to create {}: {e}", parent.display()),
                )
            })?;
        }
        fs::write(path, yaml).map_err(|e| {
            VpnSwitchError::new(
                ErrorKind::Generic,
                format!("failed to write config {}: {e}", path.display()),
            )
        })?;
        return Ok(());
    }
    save_config(path, &starter_config())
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn starter_config_validates() {
        validate_config(&starter_config()).expect("starter config should validate");
    }

    #[test]
    fn init_config_writes_once() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vpn-switch-init-{stamp}"));
        let path = dir.join("config.yaml");
        init_config(&path, false, None).expect("init");
        assert!(path.exists());
        let err = init_config(&path, false, None).expect_err("second init without force");
        assert!(err.message.contains("already exists"));
        init_config(&path, true, None).expect("force overwrite");
        let _ = fs::remove_dir_all(dir);
    }
}

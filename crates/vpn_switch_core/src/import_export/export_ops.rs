use crate::config::Config;
use crate::error::{ErrorKind, VpnSwitchError, VpnSwitchResult};

use super::text::entries_to_text;
use super::types::{ExportBody, ExportEnvelope, ExportFormat, ExportScope};

pub fn export_config(
    config: &Config,
    scope: ExportScope,
    vpn_id: Option<&str>,
    group_id: Option<&str>,
    format: ExportFormat,
) -> VpnSwitchResult<String> {
    match scope {
        ExportScope::Full => match format {
            ExportFormat::Yaml => serde_yaml::to_string(config).map_err(ser_err),
            ExportFormat::Json => serde_json::to_string_pretty(config).map_err(ser_json_err),
            ExportFormat::Text => Err(VpnSwitchError::validation(
                "text format requires --vpn and --group (group scope)",
            )),
        },
        ExportScope::Vpn => {
            let vpn_id = vpn_id.ok_or_else(|| {
                VpnSwitchError::validation("export vpn scope requires --vpn")
            })?;
            let vpn = config
                .vpns
                .iter()
                .find(|v| v.id == vpn_id)
                .ok_or_else(|| {
                    VpnSwitchError::new(ErrorKind::NotFound, format!("vpn '{vpn_id}' not found"))
                        .with_vpn(vpn_id)
                })?;
            let envelope = ExportEnvelope {
                vpn_switch_export: ExportBody {
                    version: 1,
                    scope: "vpn".into(),
                    vpn_id: Some(vpn_id.to_string()),
                    vpn: Some(vpn.clone()),
                    group: None,
                },
            };
            match format {
                ExportFormat::Yaml => serde_yaml::to_string(&envelope).map_err(ser_err),
                ExportFormat::Json => serde_json::to_string_pretty(&envelope).map_err(ser_json_err),
                ExportFormat::Text => Err(VpnSwitchError::validation(
                    "text format is only for group scope",
                )),
            }
        }
        ExportScope::Group => {
            let vpn_id = vpn_id.ok_or_else(|| {
                VpnSwitchError::validation("export group scope requires --vpn")
            })?;
            let group_id = group_id.ok_or_else(|| {
                VpnSwitchError::validation("export group scope requires --group")
            })?;
            let vpn = config
                .vpns
                .iter()
                .find(|v| v.id == vpn_id)
                .ok_or_else(|| {
                    VpnSwitchError::new(ErrorKind::NotFound, format!("vpn '{vpn_id}' not found"))
                        .with_vpn(vpn_id)
                })?;
            let group = vpn.groups.iter().find(|g| g.id == group_id).ok_or_else(|| {
                VpnSwitchError::new(ErrorKind::NotFound, format!("group '{group_id}' not found"))
                    .with_vpn(vpn_id)
                    .with_group(group_id)
            })?;
            match format {
                ExportFormat::Text => Ok(entries_to_text(&group.entries)),
                ExportFormat::Yaml | ExportFormat::Json => {
                    let envelope = ExportEnvelope {
                        vpn_switch_export: ExportBody {
                            version: 1,
                            scope: "group".into(),
                            vpn_id: Some(vpn_id.to_string()),
                            vpn: None,
                            group: Some(group.clone()),
                        },
                    };
                    if format == ExportFormat::Yaml {
                        serde_yaml::to_string(&envelope).map_err(ser_err)
                    } else {
                        serde_json::to_string_pretty(&envelope).map_err(ser_json_err)
                    }
                }
            }
        }
    }
}

fn ser_err(e: serde_yaml::Error) -> VpnSwitchError {
    VpnSwitchError::new(ErrorKind::Generic, format!("yaml serialize: {e}"))
}

fn ser_json_err(e: serde_json::Error) -> VpnSwitchError {
    VpnSwitchError::new(ErrorKind::Generic, format!("json serialize: {e}"))
}

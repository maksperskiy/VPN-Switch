//! Helpers for `vpn add` / `vpn set` / `vpn secrets` CLI.

use std::path::PathBuf;

use vpn_switch_core::config::{AnyconnectOpts, Source, UnderlayPref};
use vpn_switch_core::secrets::{secrets_read, AcSecrets};
use vpn_switch_core::types::{VpnAddRequest, VpnMetaUpdate, VpnView};
use vpn_switch_core::{Service, VpnSwitchError, VpnSwitchResult};

pub fn parse_bool_flag(s: &str) -> Result<bool, String> {
    match s.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => Err(format!("invalid bool '{other}', expected true|false")),
    }
}

pub fn parse_underlay(s: &str) -> Result<UnderlayPref, String> {
    match s.to_ascii_lowercase().as_str() {
        "auto" => Ok(UnderlayPref::Auto),
        "lan" => Ok(UnderlayPref::Lan),
        "wifi" => Ok(UnderlayPref::Wifi),
        other => Err(format!(
            "invalid underlay '{other}', expected auto|lan|wifi"
        )),
    }
}

pub fn parse_source(s: &str) -> Result<Source, String> {
    match s.to_ascii_lowercase().as_str() {
        "networkmanager" | "nm" => Ok(Source::NetworkManager),
        "cisco_anyconnect" | "anyconnect" | "cisco" => Ok(Source::CiscoAnyconnect),
        other => Err(format!(
            "invalid source '{other}', expected networkmanager|cisco_anyconnect"
        )),
    }
}

pub fn find_view<'a>(list: &'a [VpnView], id: &str) -> VpnSwitchResult<&'a VpnView> {
    list.iter()
        .find(|v| v.id == id)
        .ok_or_else(|| VpnSwitchError::validation(format!("vpn '{id}' not found")).with_vpn(id))
}

#[allow(clippy::too_many_arguments)]
pub fn add_vpn(
    service: &Service,
    id: String,
    name: String,
    source: Source,
    nm_connection: Option<String>,
    host: Option<String>,
    group: Option<String>,
    user: Option<String>,
    vpn_bin: Option<String>,
    script: Option<String>,
    password: Option<String>,
    keep_connected: bool,
    enabled: bool,
    table: Option<u32>,
) -> VpnSwitchResult<()> {
    let anyconnect = match source {
        Source::NetworkManager => None,
        Source::CiscoAnyconnect => Some(AnyconnectOpts {
            script: script.unwrap_or_default(),
            vpn_bin,
            host,
            group,
            user,
        }),
    };
    let req = VpnAddRequest {
        id,
        name,
        source,
        enabled,
        keep_connected,
        routing_table: table,
        nm_connection,
        anyconnect,
    };
    service.vpn_add(req, password.as_deref())
}

#[allow(clippy::too_many_arguments)]
pub fn set_vpn(
    service: &Service,
    id: &str,
    name: Option<String>,
    enabled: Option<bool>,
    keep_connected: Option<bool>,
    underlay: Option<UnderlayPref>,
    routing_table: Option<u32>,
    nm_connection: Option<String>,
    host: Option<String>,
    group: Option<String>,
    user: Option<String>,
    vpn_bin: Option<String>,
    script: Option<String>,
    allow_script_change: bool,
    password: Option<String>,
) -> VpnSwitchResult<()> {
    let list = service.vpn_list()?;
    let cur = find_view(&list, id)?;

    let mut update = VpnMetaUpdate {
        name: name.unwrap_or_else(|| cur.name.clone()),
        enabled: enabled.unwrap_or(cur.enabled),
        keep_connected: keep_connected.unwrap_or(cur.keep_connected),
        routing_table: routing_table.unwrap_or(cur.routing_table),
        nm_connection: cur.nm_connection.clone(),
        anyconnect: cur.anyconnect.clone(),
        allow_script_change,
        underlay: underlay.unwrap_or(cur.underlay),
    };

    match cur.source {
        Source::NetworkManager => {
            if let Some(c) = nm_connection {
                update.nm_connection = Some(c).filter(|s| !s.trim().is_empty());
            }
            update.anyconnect = None;
        }
        Source::CiscoAnyconnect => {
            let mut ac = update.anyconnect.take().unwrap_or_default();
            if let Some(h) = host {
                ac.host = Some(h).filter(|s| !s.is_empty());
            }
            if let Some(g) = group {
                ac.group = Some(g).filter(|s| !s.is_empty());
            }
            if let Some(u) = user {
                ac.user = Some(u).filter(|s| !s.is_empty());
            }
            if let Some(b) = vpn_bin {
                ac.vpn_bin = Some(b).filter(|s| !s.is_empty());
            }
            if let Some(s) = script {
                ac.script = s;
            }
            update.anyconnect = Some(ac);
            update.nm_connection = None;
        }
    }

    service.vpn_update_meta(id, update)?;

    if let Some(pass) = password {
        if !pass.trim().is_empty() {
            merge_and_write_secrets(service, id, None, None, None, Some(pass))?;
        }
    }
    Ok(())
}

fn merge_and_write_secrets(
    service: &Service,
    id: &str,
    host: Option<String>,
    group: Option<String>,
    user: Option<String>,
    password: Option<String>,
) -> VpnSwitchResult<()> {
    let mut secrets = secrets_read(service.config_path(), id).unwrap_or_default();
    if let Some(h) = host {
        secrets.host = Some(h).filter(|s| !s.is_empty());
    }
    if let Some(g) = group {
        secrets.group = Some(g).filter(|s| !s.is_empty());
    }
    if let Some(u) = user {
        secrets.user = Some(u).filter(|s| !s.is_empty());
    }
    let keep_password = match &password {
        None => true,
        Some(p) if p.is_empty() => true,
        Some(p) => {
            secrets.password = Some(p.clone());
            false
        }
    };
    if keep_password {
        // Preserve existing password when not explicitly replaced.
        service.vpn_secrets_write(id, secrets, true)
    } else {
        service.vpn_secrets_write(id, secrets, false)
    }
}

pub fn secrets_set(
    service: &Service,
    id: &str,
    host: Option<String>,
    group: Option<String>,
    user: Option<String>,
    password: Option<String>,
) -> VpnSwitchResult<()> {
    merge_and_write_secrets(service, id, host, group, user, password)
}

pub fn secrets_import_legacy(
    service: &Service,
    id: &str,
    from: Option<PathBuf>,
) -> VpnSwitchResult<AcSecrets> {
    service.vpn_secrets_import_legacy(id, from.as_deref(), true)
}

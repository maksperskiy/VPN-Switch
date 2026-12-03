use std::collections::HashSet;
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use regex::Regex;

use super::model::{AppMatch, Config, Entry, EntryType, Source};
use crate::error::{VpnSwitchError, VpnSwitchResult};

pub fn validate_config(config: &Config) -> VpnSwitchResult<()> {
    if config.version != 1 {
        return Err(VpnSwitchError::validation(format!(
            "unsupported config version {}; expected 1",
            config.version
        )));
    }

    let id_re = id_regex();
    let mut vpn_ids = HashSet::new();
    let mut uplink_ids = HashSet::new();
    let mut tables = HashSet::new();
    let [table_min, table_max] = config.settings.table_id_range;
    if table_min > table_max {
        return Err(VpnSwitchError::validation(
            "settings.table_id_range min must be <= max",
        ));
    }
    let [up_lo, up_hi] = config.settings.uplink_table_range;
    if up_lo > up_hi {
        return Err(VpnSwitchError::validation(
            "settings.uplink_table_range min must be <= max",
        ));
    }
    // Ranges may touch but tables must stay unique across VPN + uplink.
    let pref = config.settings.default_uplink.trim();
    if pref != "auto" && !pref.is_empty() && !config.uplinks.iter().any(|u| u.id == pref) {
        return Err(VpnSwitchError::validation(format!(
            "settings.default_uplink '{pref}' does not match any uplink id (or 'auto')"
        )));
    }

    for up in &config.uplinks {
        if !id_re.is_match(&up.id) {
            return Err(VpnSwitchError::validation(format!(
                "invalid uplink id '{}'",
                up.id
            )));
        }
        if !uplink_ids.insert(up.id.clone()) {
            return Err(VpnSwitchError::validation(format!(
                "duplicate uplink id '{}'",
                up.id
            )));
        }
        if up.routing_table < up_lo || up.routing_table > up_hi {
            return Err(VpnSwitchError::validation(format!(
                "uplink '{}' routing_table {} outside uplink_table_range [{up_lo}, {up_hi}]",
                up.id, up.routing_table
            )));
        }
        if !tables.insert(up.routing_table) {
            return Err(VpnSwitchError::validation(format!(
                "duplicate routing_table {} (uplink '{}')",
                up.routing_table, up.id
            )));
        }
        let mut group_ids = HashSet::new();
        for group in &up.groups {
            if !id_re.is_match(&group.id) {
                return Err(VpnSwitchError::validation(format!(
                    "invalid group id '{}' in uplink '{}'",
                    group.id, up.id
                )));
            }
            if !group_ids.insert(group.id.clone()) {
                return Err(VpnSwitchError::validation(format!(
                    "duplicate group id '{}' in uplink '{}'",
                    group.id, up.id
                )));
            }
            for entry in &group.entries {
                validate_entry(entry)?;
            }
        }
    }

    for vpn in &config.vpns {
        if !id_re.is_match(&vpn.id) {
            return Err(VpnSwitchError::validation(format!(
                "invalid vpn id '{}': must match ^[a-z][a-z0-9_-]*$",
                vpn.id
            ))
            .with_vpn(&vpn.id));
        }
        if !vpn_ids.insert(vpn.id.clone()) {
            return Err(
                VpnSwitchError::validation(format!("duplicate vpn id '{}'", vpn.id))
                    .with_vpn(&vpn.id),
            );
        }

        if vpn.routing_table < table_min || vpn.routing_table > table_max {
            return Err(VpnSwitchError::validation(format!(
                "routing_table {} for vpn '{}' outside table_id_range [{}, {}]",
                vpn.routing_table, vpn.id, table_min, table_max
            ))
            .with_vpn(&vpn.id));
        }
        if !tables.insert(vpn.routing_table) {
            return Err(VpnSwitchError::validation(format!(
                "duplicate routing_table {} (vpn '{}')",
                vpn.routing_table, vpn.id
            ))
            .with_vpn(&vpn.id));
        }

        match vpn.source {
            Source::NetworkManager => {
                if vpn
                    .nm_connection
                    .as_ref()
                    .map(|s| s.trim().is_empty())
                    .unwrap_or(true)
                {
                    return Err(VpnSwitchError::validation(format!(
                        "vpn '{}': nm_connection is required for source networkmanager",
                        vpn.id
                    ))
                    .with_vpn(&vpn.id));
                }
            }
            Source::CiscoAnyconnect => {
                let Some(ac) = &vpn.anyconnect else {
                    return Err(VpnSwitchError::validation(format!(
                        "vpn '{}': anyconnect block is required for source cisco_anyconnect",
                        vpn.id
                    ))
                    .with_vpn(&vpn.id));
                };
                // Empty script → built-in expect/printf driver (host/user/password at connect).
                crate::path_policy::validate_script_path(&ac.script)
                    .map_err(|e| e.with_vpn(&vpn.id))?;
                if let Some(bin) = ac
                    .vpn_bin
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    crate::path_policy::validate_vpn_bin(bin).map_err(|e| e.with_vpn(&vpn.id))?;
                }
            }
        }

        let mut group_ids = HashSet::new();
        for group in &vpn.groups {
            if !id_re.is_match(&group.id) {
                return Err(VpnSwitchError::validation(format!(
                    "invalid group id '{}' in vpn '{}'",
                    group.id, vpn.id
                ))
                .with_vpn(&vpn.id)
                .with_group(&group.id));
            }
            if !group_ids.insert(group.id.clone()) {
                return Err(VpnSwitchError::validation(format!(
                    "duplicate group id '{}' in vpn '{}'",
                    group.id, vpn.id
                ))
                .with_vpn(&vpn.id)
                .with_group(&group.id));
            }
            for entry in &group.entries {
                validate_entry(entry).map_err(|e| e.with_vpn(&vpn.id).with_group(&group.id))?;
            }
        }
    }

    Ok(())
}

pub fn validate_entry(entry: &Entry) -> VpnSwitchResult<()> {
    match entry.entry_type {
        EntryType::Ip => {
            if entry.app_match.is_some() {
                return Err(VpnSwitchError::validation(
                    "match is only valid for type: app",
                ));
            }
            IpAddr::from_str(&entry.value)
                .map_err(|_| VpnSwitchError::validation(format!("invalid ip '{}'", entry.value)))?;
        }
        EntryType::Cidr => {
            if entry.app_match.is_some() {
                return Err(VpnSwitchError::validation(
                    "match is only valid for type: app",
                ));
            }
            IpNet::from_str(&entry.value).map_err(|_| {
                VpnSwitchError::validation(format!("invalid cidr '{}'", entry.value))
            })?;
        }
        EntryType::Domain => {
            if entry.app_match.is_some() {
                return Err(VpnSwitchError::validation(
                    "match is only valid for type: app",
                ));
            }
            validate_domain(&entry.value)?;
        }
        EntryType::App => validate_app_entry(entry)?,
    }
    Ok(())
}

fn validate_app_entry(entry: &Entry) -> VpnSwitchResult<()> {
    let Some(kind) = entry.app_match else {
        return Err(VpnSwitchError::validation(
            "type: app requires match: binary|path|desktop",
        ));
    };
    let value = entry.value.trim();
    if value.is_empty() {
        return Err(VpnSwitchError::validation("app value must be non-empty"));
    }
    match kind {
        AppMatch::Path => {
            if !value.starts_with('/') {
                return Err(VpnSwitchError::validation(format!(
                    "app path '{value}' must be absolute"
                )));
            }
            if value.contains('\0') || value.contains('\n') {
                return Err(VpnSwitchError::validation(
                    "app path contains invalid chars",
                ));
            }
        }
        AppMatch::Binary | AppMatch::Desktop => {
            if value.len() > 128 {
                return Err(VpnSwitchError::validation("app value too long"));
            }
            // Allow spaces for desktop display names (e.g. "Google Chrome").
            if !value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-' | '+'))
            {
                return Err(VpnSwitchError::validation(format!(
                    "invalid app {} value '{value}'",
                    match kind {
                        AppMatch::Binary => "binary",
                        AppMatch::Desktop => "desktop",
                        AppMatch::Path => "path",
                    }
                )));
            }
        }
    }
    Ok(())
}

fn validate_domain(value: &str) -> VpnSwitchResult<()> {
    let value = value.trim();
    if value.is_empty() {
        return Err(VpnSwitchError::validation("domain must be non-empty"));
    }
    if value.starts_with("*.") || value.contains('*') {
        return Err(VpnSwitchError::validation(format!(
            "wildcard domain '{}' is not supported in MVP; use FQDN only",
            value
        )));
    }
    if value.contains("://") || value.contains('/') {
        return Err(VpnSwitchError::validation(format!(
            "domain '{}' must not include scheme or path",
            value
        )));
    }

    let labels: Vec<&str> = value.trim_end_matches('.').split('.').collect();
    if labels.len() < 2 {
        return Err(VpnSwitchError::validation(format!(
            "domain '{}' must be a FQDN with at least two labels",
            value
        )));
    }
    let label_re =
        Regex::new(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$").expect("label regex");
    for label in labels {
        if !label_re.is_match(label) {
            return Err(VpnSwitchError::validation(format!(
                "invalid domain label in '{}'",
                value
            )));
        }
    }
    Ok(())
}

fn id_regex() -> Regex {
    Regex::new(r"^[a-z][a-z0-9_-]*$").expect("id regex")
}

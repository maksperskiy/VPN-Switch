use serde::Serialize;

use crate::config::{AnyconnectOpts, Config, Source, Vpn};
use crate::error::{VpnSwitchError, VpnSwitchResult};
use crate::secrets::default_vpn_bin;

use super::traits::DiscoveredVpn;

#[derive(Debug, Clone, Default, Serialize)]
pub struct SyncReport {
    pub added: Vec<String>,
    pub skipped_existing: Vec<String>,
}

/// Add missing discovered connections as disabled drafts; never wipe groups.
pub fn sync_discovered(config: &mut Config, discovered: &[DiscoveredVpn]) -> VpnSwitchResult<SyncReport> {
    let mut report = SyncReport::default();
    let [lo, hi] = config.settings.table_id_range;

    for d in discovered {
        // Ignore NM stubs named after tunnel ifaces (tun0, cscotun0, …).
        if looks_like_tunnel_iface_name(&d.name) {
            continue;
        }
        let existing = config.vpns.iter().any(|v| match d.source {
            Source::NetworkManager => {
                v.source == Source::NetworkManager
                    && v.nm_connection
                        .as_deref()
                        .map(|n| n == d.name || d.uuid.as_deref() == Some(n))
                        .unwrap_or(false)
            }
            Source::CiscoAnyconnect => v.source == Source::CiscoAnyconnect,
        });
        if existing {
            report.skipped_existing.push(d.name.clone());
            continue;
        }

        let id = unique_slug(&d.name, &config.vpns);
        let table = next_table(config, lo, hi).ok_or_else(|| {
            VpnSwitchError::validation(format!(
                "no free routing_table in range [{lo}, {hi}] for discovered vpn '{}'",
                d.name
            ))
        })?;
        let mut vpn = Vpn {
            id: id.clone(),
            name: d.name.clone(),
            source: d.source,
            enabled: false,
            keep_connected: false,
            nm_connection: None,
            anyconnect: None,
            underlay: Default::default(),
            routing_table: table,
            groups: vec![],
        };
        match d.source {
            Source::NetworkManager => {
                vpn.nm_connection = Some(d.name.clone());
            }
            Source::CiscoAnyconnect => {
                vpn.anyconnect = Some(AnyconnectOpts {
                    script: String::new(), // user must fill
                    vpn_bin: Some(default_vpn_bin().into()),
                    host: None,
                    group: None,
                    user: None,
                });
            }
        }
        config.vpns.push(vpn);
        report.added.push(id);
    }
    Ok(report)
}

fn unique_slug(name: &str, existing: &[Vpn]) -> String {
    let base = slugify(name);
    if !existing.iter().any(|v| v.id == base) {
        return base;
    }
    for i in 2..1000 {
        let candidate = format!("{base}-{i}");
        if !existing.iter().any(|v| v.id == candidate) {
            return candidate;
        }
    }
    format!("{base}-x")
}

fn looks_like_tunnel_iface_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let base = n.split('@').next().unwrap_or(&n);
    let is_prefix = |p: &str| {
        base.strip_prefix(p)
            .is_some_and(|rest| rest.is_empty() || rest.chars().all(|c| c.is_ascii_digit()))
    };
    is_prefix("tun")
        || is_prefix("tap")
        || is_prefix("cscotun")
        || is_prefix("wg")
}

pub fn slugify(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    while s.contains("__") {
        s = s.replace("__", "_");
    }
    let s = s.trim_matches('_').to_string();
    if s.is_empty() {
        return "vpn".into();
    }
    if s.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("v_{s}")
    } else {
        s
    }
}

pub fn next_table(config: &Config, lo: u32, hi: u32) -> Option<u32> {
    let mut used: std::collections::HashSet<u32> =
        config.vpns.iter().map(|v| v.routing_table).collect();
    used.extend(config.uplinks.iter().map(|u| u.routing_table));
    (lo..=hi).find(|t| !used.contains(t))
}

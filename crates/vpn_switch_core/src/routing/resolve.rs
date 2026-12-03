use std::collections::HashMap;
use std::net::{SocketAddr, ToSocketAddrs};

use crate::config::{Entry, EntryType};
use crate::error::VpnSwitchResult;

/// Resolve domain entries via system getaddrinfo (`ToSocketAddrs`).
pub fn resolve_domains(
    entries: &[Entry],
) -> VpnSwitchResult<HashMap<String, Vec<std::net::IpAddr>>> {
    let mut map = HashMap::new();
    for entry in entries {
        if entry.entry_type != EntryType::Domain {
            continue;
        }
        if map.contains_key(&entry.value) {
            continue;
        }
        let ips = lookup_host(&entry.value);
        map.insert(entry.value.clone(), ips);
    }
    Ok(map)
}

pub fn lookup_host(host: &str) -> Vec<std::net::IpAddr> {
    let candidate = format!("{host}:0");
    match candidate.to_socket_addrs() {
        Ok(iter) => {
            let mut ips: Vec<_> = iter.map(|sa: SocketAddr| sa.ip()).collect();
            ips.sort();
            ips.dedup();
            ips
        }
        Err(_) => Vec::new(),
    }
}

/// Collect all domain entries from enabled groups of enabled vpns (or one vpn).
pub fn collect_domain_entries(config: &crate::config::Config, vpn_id: Option<&str>) -> Vec<Entry> {
    let mut out = Vec::new();
    for vpn in &config.vpns {
        if !vpn.enabled {
            continue;
        }
        if vpn_id.map(|id| id != vpn.id).unwrap_or(false) {
            continue;
        }
        for g in &vpn.groups {
            if !g.enabled {
                continue;
            }
            for e in &g.entries {
                if e.entry_type == EntryType::Domain {
                    out.push(e.clone());
                }
            }
        }
    }
    if vpn_id.is_none() {
        out.extend(collect_uplink_domain_entries(config, None));
    }
    out
}

/// Domain entries from enabled uplink groups (or one uplink).
pub fn collect_uplink_domain_entries(
    config: &crate::config::Config,
    uplink_id: Option<&str>,
) -> Vec<Entry> {
    let mut out = Vec::new();
    for up in &config.uplinks {
        if !up.enabled {
            continue;
        }
        if uplink_id.map(|id| id != up.id).unwrap_or(false) {
            continue;
        }
        for g in &up.groups {
            if !g.enabled {
                continue;
            }
            for e in &g.entries {
                if e.entry_type == EntryType::Domain {
                    out.push(e.clone());
                }
            }
        }
    }
    out
}

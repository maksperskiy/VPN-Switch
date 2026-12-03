//! LAN / Wi‑Fi uplink discovery, default selection, and failover.

use std::collections::HashMap;

use crate::config::{Config, UnderlayPref, Uplink, UplinkKind};
use crate::error::VpnSwitchResult;
use crate::process::CommandRunner;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UplinkLive {
    pub id: String,
    pub name: String,
    pub kind: UplinkKind,
    pub iface: Option<String>,
    pub up: bool,
    pub gateway: Option<String>,
    pub routing_table: u32,
    pub is_default_effective: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ReconcileReport {
    pub effective_default_uplink: Option<String>,
    pub effective_default_iface: Option<String>,
    pub actions: Vec<String>,
    pub warnings: Vec<String>,
}

/// List of currently UP non-loopback ifaces from `ip -o link show`.
pub fn list_link_operstate(runner: &dyn CommandRunner) -> VpnSwitchResult<HashMap<String, bool>> {
    let out = runner.run("ip", &["-o", "link", "show"])?;
    Ok(parse_link_operstate(&out.stdout))
}

pub fn parse_link_operstate(stdout: &str) -> HashMap<String, bool> {
    let mut map = HashMap::new();
    for line in stdout.lines() {
        let Some((_, rest)) = line.split_once(": ") else {
            continue;
        };
        let name = rest
            .split([':', '@'])
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if name.is_empty() || name == "lo" {
            continue;
        }
        let flags_up = line.contains(",UP,")
            || line.contains(",UP>")
            || line.contains("<UP,")
            || line.contains("state UP");
        map.insert(name, flags_up);
    }
    map
}

pub fn iface_matches_kind(iface: &str, kind: UplinkKind) -> bool {
    iface_matches_kind_strict(iface, kind)
}

pub fn pick_iface_for_uplink(
    up: &Uplink,
    link_up: &HashMap<String, bool>,
) -> Option<(String, bool)> {
    if let Some(name) = up
        .iface
        .as_ref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let is_up = link_up.get(name).copied().unwrap_or(false);
        return Some((name.to_string(), is_up));
    }
    // Prefer an UP iface of this kind; else any matching (down) for display.
    let mut down: Option<String> = None;
    for (name, is_up) in link_up {
        if !iface_matches_kind(name, up.kind) {
            continue;
        }
        if *is_up {
            return Some((name.clone(), true));
        }
        if down.is_none() {
            down = Some(name.clone());
        }
    }
    down.map(|n| (n, false))
}

pub fn gateway_for_iface(runner: &dyn CommandRunner, iface: &str) -> Option<String> {
    let out = runner.run("ip", &["route", "show", "dev", iface]).ok()?;
    parse_gateway(&out.stdout)
}

pub fn parse_gateway(route_show_dev: &str) -> Option<String> {
    for line in route_show_dev.lines() {
        let line = line.trim();
        if line.starts_with("default ") || line.starts_with("0.0.0.0/0 ") {
            let mut parts = line.split_whitespace();
            while let Some(tok) = parts.next() {
                if tok == "via" {
                    return parts.next().map(str::to_string);
                }
            }
        }
    }
    // fallback: any "via" on the iface table-less routes
    for line in route_show_dev.lines() {
        let mut parts = line.split_whitespace();
        while let Some(tok) = parts.next() {
            if tok == "via" {
                return parts.next().map(str::to_string);
            }
        }
    }
    None
}

pub fn live_uplinks(
    runner: &dyn CommandRunner,
    config: &Config,
) -> VpnSwitchResult<Vec<UplinkLive>> {
    let links = list_link_operstate(runner)?;
    let preferred = resolve_preferred_default(config, &links);
    let mut out = Vec::new();
    for up in &config.uplinks {
        if !up.enabled {
            continue;
        }
        let (iface, is_up) = pick_iface_for_uplink(up, &links)
            .map(|(i, u)| (Some(i), u))
            .unwrap_or((None, false));
        let gateway = iface
            .as_deref()
            .filter(|_| is_up)
            .and_then(|i| gateway_for_iface(runner, i));
        let is_default_effective = preferred
            .as_ref()
            .map(|(id, _)| id == &up.id)
            .unwrap_or(false);
        out.push(UplinkLive {
            id: up.id.clone(),
            name: up.name.clone(),
            kind: up.kind,
            iface,
            up: is_up,
            gateway,
            routing_table: up.routing_table,
            is_default_effective,
        });
    }
    Ok(out)
}

/// Pick (uplink_id, iface) for default: preference if UP, else any UP uplink (failover).
pub fn resolve_preferred_default(
    config: &Config,
    link_up: &HashMap<String, bool>,
) -> Option<(String, String)> {
    let pref = config.settings.default_uplink.trim();
    let enabled: Vec<&Uplink> = config.uplinks.iter().filter(|u| u.enabled).collect();
    if enabled.is_empty() {
        return None;
    }

    let try_up = |up: &Uplink| -> Option<(String, String)> {
        let (iface, is_up) = pick_iface_for_uplink(up, link_up)?;
        if is_up {
            Some((up.id.clone(), iface))
        } else {
            None
        }
    };

    if pref != "auto" && !pref.is_empty() {
        if let Some(up) = enabled.iter().find(|u| u.id == pref) {
            if let Some(hit) = try_up(up) {
                return Some(hit);
            }
        }
    }

    // Failover / auto: ethernet first then wifi then any.
    for kind in [UplinkKind::Ethernet, UplinkKind::Wifi] {
        for up in &enabled {
            if up.kind == kind {
                if let Some(hit) = try_up(up) {
                    return Some(hit);
                }
            }
        }
    }
    for up in &enabled {
        if let Some(hit) = try_up(up) {
            return Some(hit);
        }
    }
    None
}

/// Effective underlay iface for a VPN preference with failover.
pub fn resolve_underlay_iface(
    config: &Config,
    pref: UnderlayPref,
    link_up: &HashMap<String, bool>,
) -> Option<(String, String)> {
    let want_kind = match pref {
        UnderlayPref::Lan => Some(UplinkKind::Ethernet),
        UnderlayPref::Wifi => Some(UplinkKind::Wifi),
        UnderlayPref::Auto => None,
    };
    if let Some(kind) = want_kind {
        for up in config
            .uplinks
            .iter()
            .filter(|u| u.enabled && u.kind == kind)
        {
            if let Some((iface, true)) = pick_iface_for_uplink(up, link_up) {
                return Some((up.id.clone(), iface));
            }
        }
        // Failover to any other UP uplink
    }
    resolve_preferred_default(config, link_up)
}

/// Commands to pin default route to iface (failover-safe replace).
pub fn default_route_commands(iface: &str, gateway: Option<&str>) -> Vec<Vec<String>> {
    let mut cmd = vec![
        "ip".into(),
        "route".into(),
        "replace".into(),
        "default".into(),
    ];
    if let Some(gw) = gateway {
        cmd.push("via".into());
        cmd.push(gw.into());
    }
    cmd.push("dev".into());
    cmd.push(iface.into());
    cmd.push("proto".into());
    cmd.push("static".into());
    vec![cmd]
}

/// Host route so VPN endpoint traffic exits via underlay iface.
pub fn vpn_endpoint_host_route_commands(
    endpoint: &str,
    iface: &str,
    gateway: Option<&str>,
) -> Vec<Vec<String>> {
    let mut cmd = vec![
        "ip".into(),
        "route".into(),
        "replace".into(),
        endpoint.to_string(),
    ];
    if let Some(gw) = gateway {
        cmd.push("via".into());
        cmd.push(gw.into());
    }
    cmd.push("dev".into());
    cmd.push(iface.into());
    cmd.push("proto".into());
    cmd.push("static".into());
    vec![cmd]
}

pub fn reconcile_default(
    runner: &dyn CommandRunner,
    config: &Config,
    elevate_apply: impl FnOnce(&[Vec<String>]) -> VpnSwitchResult<()>,
) -> VpnSwitchResult<ReconcileReport> {
    let links = list_link_operstate(runner)?;
    let mut report = ReconcileReport::default();
    let Some((uid, iface)) = resolve_preferred_default(config, &links) else {
        report
            .warnings
            .push("no uplink with carrier — cannot set default".into());
        return Ok(report);
    };
    let gw = gateway_for_iface(runner, &iface);
    report.effective_default_uplink = Some(uid.clone());
    report.effective_default_iface = Some(iface.clone());
    let cmds = default_route_commands(&iface, gw.as_deref());
    report.actions.push(format!(
        "default via {} dev {iface} (uplink {uid})",
        gw.as_deref().unwrap_or("on-link")
    ));
    elevate_apply(&cmds)?;
    Ok(report)
}

pub fn ensure_default_uplinks(config: &mut Config) {
    if !config.uplinks.is_empty() {
        return;
    }
    config.uplinks = vec![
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
    ];
}

/// Fix over-broad ethernet matcher (pXsY without en).
pub fn iface_matches_kind_strict(iface: &str, kind: UplinkKind) -> bool {
    let n = iface.to_ascii_lowercase();
    match kind {
        UplinkKind::Ethernet => n.starts_with("en") || n.starts_with("eth") || n.starts_with("em"),
        UplinkKind::Wifi => n.starts_with("wl") || n.starts_with("wlan"),
    }
}

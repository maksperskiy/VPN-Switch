use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use serde::Serialize;

use crate::config::{Config, EntryType, Group};
use crate::error::VpnSwitchResult;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RoutingPlanSet {
    pub plans: Vec<RoutingPlan>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RoutingPlan {
    /// Owner id (VPN id or uplink id).
    pub vpn_id: String,
    pub table: u32,
    pub iface: Option<String>,
    /// Optional next-hop for uplink routes (`ip route … via <gw> dev …`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    pub routes: Vec<PlannedRoute>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedRoute {
    pub dst: String,
    pub via: String,
    pub from_entry: String,
}

/// Build a destination-based routing plan without touching the system.
///
/// `ifaces` maps vpn_id → interface name when known.
/// `resolved` maps domain → IP list (caller owns DNS / cache).
pub fn build_plan(
    config: &Config,
    ifaces: Option<&HashMap<String, String>>,
    resolved: &HashMap<String, Vec<IpAddr>>,
) -> VpnSwitchResult<RoutingPlanSet> {
    let mut plans = Vec::new();
    let mut all_nets: Vec<(String, IpNet)> = Vec::new();

    for vpn in &config.vpns {
        if !vpn.enabled {
            continue;
        }

        let iface = ifaces.and_then(|m| m.get(&vpn.id).cloned());
        let via = match &iface {
            Some(dev) => format!("dev {dev}"),
            None => "dev <unknown>".into(),
        };

        let mut warnings = Vec::new();
        // dst → first from_entry (dedup)
        let mut routes_map: BTreeMap<String, String> = BTreeMap::new();

        for group in &vpn.groups {
            if !group.enabled {
                continue;
            }
            for entry in &group.entries {
                let from = format!(
                    "{}:{}",
                    match entry.entry_type {
                        EntryType::Ip => "ip",
                        EntryType::Cidr => "cidr",
                        EntryType::Domain => "domain",
                        EntryType::App => "app",
                    },
                    entry.value
                );

                match entry.entry_type {
                    EntryType::Ip => match IpAddr::from_str(&entry.value) {
                        Ok(ip) => {
                            let dst = host_prefix(ip);
                            routes_map.entry(dst.clone()).or_insert(from);
                            if let Ok(net) = IpNet::from_str(&dst) {
                                all_nets.push((vpn.id.clone(), net));
                            }
                        }
                        Err(_) => warnings.push(format!("invalid ip skipped: {}", entry.value)),
                    },
                    EntryType::Cidr => match IpNet::from_str(&entry.value) {
                        Ok(net) => {
                            let dst = net.to_string();
                            routes_map.entry(dst).or_insert(from);
                            all_nets.push((vpn.id.clone(), net));
                        }
                        Err(_) => warnings.push(format!("invalid cidr skipped: {}", entry.value)),
                    },
                    EntryType::Domain => match resolved.get(&entry.value) {
                        Some(ips) if !ips.is_empty() => {
                            for ip in ips {
                                let dst = host_prefix(*ip);
                                routes_map.entry(dst.clone()).or_insert(from.clone());
                                if let Ok(net) = IpNet::from_str(&dst) {
                                    all_nets.push((vpn.id.clone(), net));
                                }
                            }
                        }
                        _ => warnings.push(format!(
                            "unresolved domain '{}'; no route added",
                            entry.value
                        )),
                    },
                    // App entries use cgroup/fwmark (see routing/app_plan.rs).
                    EntryType::App => {}
                }
            }
        }

        let routes = routes_map
            .into_iter()
            .map(|(dst, from_entry)| PlannedRoute {
                dst,
                via: via.clone(),
                from_entry,
            })
            .collect();

        plans.push(RoutingPlan {
            vpn_id: vpn.id.clone(),
            table: vpn.routing_table,
            iface,
            gateway: None,
            routes,
            warnings,
        });
    }

    let mut global_warnings = detect_overlaps(&all_nets);
    // also surface per-plan warnings at top level optionally — keep separate

    // Deduplicate overlap warnings
    let mut seen = HashSet::new();
    global_warnings.retain(|w| seen.insert(w.clone()));

    Ok(RoutingPlanSet {
        plans,
        warnings: global_warnings,
    })
}

/// Build uplink (LAN/Wi‑Fi) destination plans. `ifaces` / `gateways` keyed by uplink id.
pub fn build_uplink_plan(
    config: &Config,
    ifaces: &HashMap<String, String>,
    gateways: &HashMap<String, String>,
    resolved: &HashMap<String, Vec<IpAddr>>,
) -> VpnSwitchResult<RoutingPlanSet> {
    let mut plans = Vec::new();
    let mut all_nets: Vec<(String, IpNet)> = Vec::new();
    let mut global_warnings = Vec::new();

    for up in &config.uplinks {
        if !up.enabled {
            continue;
        }
        let Some(iface) = ifaces.get(&up.id).cloned() else {
            if !up.groups.is_empty() {
                global_warnings.push(format!(
                    "uplink '{}': iface down/missing — policy routes skipped (failover when up)",
                    up.id
                ));
            }
            continue;
        };
        let gateway = gateways.get(&up.id).cloned();
        let via = match &gateway {
            Some(gw) => format!("via {gw} dev {iface}"),
            None => format!("dev {iface}"),
        };
        let (routes, warnings, nets) = expand_group_routes(&up.id, &up.groups, &via, resolved);
        for n in nets {
            all_nets.push(n);
        }
        plans.push(RoutingPlan {
            vpn_id: up.id.clone(),
            table: up.routing_table,
            iface: Some(iface),
            gateway,
            routes,
            warnings,
        });
    }

    global_warnings.extend(detect_overlaps(&all_nets));
    let mut seen = HashSet::new();
    global_warnings.retain(|w| seen.insert(w.clone()));
    Ok(RoutingPlanSet {
        plans,
        warnings: global_warnings,
    })
}

fn expand_group_routes(
    owner: &str,
    groups: &[Group],
    via: &str,
    resolved: &HashMap<String, Vec<IpAddr>>,
) -> (Vec<PlannedRoute>, Vec<String>, Vec<(String, IpNet)>) {
    let mut warnings = Vec::new();
    let mut routes_map: BTreeMap<String, String> = BTreeMap::new();
    let mut all_nets = Vec::new();
    for group in groups {
        if !group.enabled {
            continue;
        }
        for entry in &group.entries {
            let from = format!(
                "{}:{}",
                match entry.entry_type {
                    EntryType::Ip => "ip",
                    EntryType::Cidr => "cidr",
                    EntryType::Domain => "domain",
                    EntryType::App => "app",
                },
                entry.value
            );
            match entry.entry_type {
                EntryType::Ip => match IpAddr::from_str(&entry.value) {
                    Ok(ip) => {
                        let dst = host_prefix(ip);
                        routes_map.entry(dst.clone()).or_insert(from);
                        if let Ok(net) = IpNet::from_str(&dst) {
                            all_nets.push((owner.to_string(), net));
                        }
                    }
                    Err(_) => warnings.push(format!("invalid ip skipped: {}", entry.value)),
                },
                EntryType::Cidr => match IpNet::from_str(&entry.value) {
                    Ok(net) => {
                        routes_map.entry(net.to_string()).or_insert(from);
                        all_nets.push((owner.to_string(), net));
                    }
                    Err(_) => warnings.push(format!("invalid cidr skipped: {}", entry.value)),
                },
                EntryType::Domain => match resolved.get(&entry.value) {
                    Some(ips) if !ips.is_empty() => {
                        for ip in ips {
                            let dst = host_prefix(*ip);
                            routes_map.entry(dst.clone()).or_insert(from.clone());
                            if let Ok(net) = IpNet::from_str(&dst) {
                                all_nets.push((owner.to_string(), net));
                            }
                        }
                    }
                    _ => warnings.push(format!(
                        "unresolved domain '{}'; no route added",
                        entry.value
                    )),
                },
                EntryType::App => {}
            }
        }
    }
    let routes = routes_map
        .into_iter()
        .map(|(dst, from_entry)| PlannedRoute {
            dst,
            via: via.to_string(),
            from_entry,
        })
        .collect();
    (routes, warnings, all_nets)
}

fn host_prefix(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => format!("{v6}/128"),
    }
}

fn nets_overlap(a: IpNet, b: IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

fn detect_overlaps(nets: &[(String, IpNet)]) -> Vec<String> {
    let mut warnings = Vec::new();
    for i in 0..nets.len() {
        for j in (i + 1)..nets.len() {
            let (vpn_a, net_a) = &nets[i];
            let (vpn_b, net_b) = &nets[j];
            if vpn_a == vpn_b {
                continue;
            }
            if nets_overlap(*net_a, *net_b) {
                warnings.push(format!(
                    "cidr overlap: {vpn_a}:{net_a} overlaps {vpn_b}:{net_b}"
                ));
            }
        }
    }
    warnings
}

//! App-based (cgroup + fwmark) routing plan — separate from destination IP/CIDR/domain plans.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Serialize;

use crate::config::{AppMatch, Config, EntryType};

/// Base for fwmark: `0x7600 + routing_table`.
pub const FWMARK_BASE: u32 = 0x7600;
/// Preference band for fwmark rules (below destination `10000+table`).
pub const APP_RULE_PREF_BASE: u32 = 9000;

pub fn fwmark_for_table(table: u32) -> u32 {
    FWMARK_BASE.saturating_add(table)
}

pub fn app_rule_pref(table: u32) -> u32 {
    APP_RULE_PREF_BASE.saturating_add(table)
}

pub fn cgroup_rel_path(target_id: &str) -> String {
    format!("vpn-switch/{target_id}")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppEntryRef {
    pub match_kind: AppMatch,
    pub value: String,
    pub group_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppTargetPlan {
    pub target_id: String,
    pub table: u32,
    pub fwmark: u32,
    pub pref: u32,
    pub apps: Vec<AppEntryRef>,
    /// argv lists for preview/apply (`cgroup` / `apps` / `ip`).
    pub commands: Vec<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppRoutingPlanSet {
    pub targets: Vec<AppTargetPlan>,
    pub warnings: Vec<String>,
}

/// Collect enabled app entries per VPN/uplink target. First claim wins on conflicts.
pub fn build_app_plan(config: &Config) -> AppRoutingPlanSet {
    let mut claimed: HashMap<String, String> = HashMap::new();
    let mut warnings = Vec::new();
    let mut by_target: BTreeMap<String, AppTargetPlan> = BTreeMap::new();

    // VPN targets first (plan: VPN order, then uplink).
    for vpn in &config.vpns {
        if !vpn.enabled {
            continue;
        }
        collect_apps_for_target(
            &vpn.id,
            vpn.routing_table,
            &vpn.groups,
            &mut claimed,
            &mut by_target,
            &mut warnings,
        );
    }
    for up in &config.uplinks {
        if !up.enabled {
            continue;
        }
        collect_apps_for_target(
            &up.id,
            up.routing_table,
            &up.groups,
            &mut claimed,
            &mut by_target,
            &mut warnings,
        );
    }

    let mut targets: Vec<_> = by_target.into_values().collect();
    for t in &mut targets {
        t.commands = commands_for_app_target(t);
    }

    AppRoutingPlanSet { targets, warnings }
}

fn collect_apps_for_target(
    target_id: &str,
    table: u32,
    groups: &[crate::config::Group],
    claimed: &mut HashMap<String, String>,
    by_target: &mut BTreeMap<String, AppTargetPlan>,
    warnings: &mut Vec<String>,
) {
    for group in groups {
        if !group.enabled {
            continue;
        }
        for entry in &group.entries {
            if entry.entry_type != EntryType::App {
                continue;
            }
            let Some(kind) = entry.app_match else {
                warnings.push(format!(
                    "app entry '{}': missing match — skipped",
                    entry.value
                ));
                continue;
            };
            let claim_key = format!("{kind:?}:{}", entry.value.to_ascii_lowercase());
            if let Some(prev) = claimed.get(&claim_key) {
                if prev != target_id {
                    warnings.push(format!(
                        "app conflict: {:?} '{}' already claimed by '{prev}', ignoring '{target_id}'",
                        kind, entry.value
                    ));
                    continue;
                }
            } else {
                claimed.insert(claim_key, target_id.to_string());
            }

            let plan = by_target
                .entry(target_id.to_string())
                .or_insert_with(|| AppTargetPlan {
                    target_id: target_id.to_string(),
                    table,
                    fwmark: fwmark_for_table(table),
                    pref: app_rule_pref(table),
                    apps: Vec::new(),
                    commands: Vec::new(),
                });
            plan.apps.push(AppEntryRef {
                match_kind: kind,
                value: entry.value.clone(),
                group_id: group.id.clone(),
            });
        }
    }
}

/// Privileged argv for one target: cgroup ensure + apps ensure (nft + fwmark rule).
pub fn commands_for_app_target(plan: &AppTargetPlan) -> Vec<Vec<String>> {
    vec![
        vec!["cgroup".into(), "ensure".into(), plan.target_id.clone()],
        vec![
            "apps".into(),
            "ensure".into(),
            plan.target_id.clone(),
            plan.table.to_string(),
            plan.fwmark.to_string(),
            plan.pref.to_string(),
        ],
    ]
}

pub fn commands_for_app_clear(plan: &AppTargetPlan) -> Vec<Vec<String>> {
    vec![
        vec![
            "apps".into(),
            "clear".into(),
            plan.target_id.clone(),
            plan.table.to_string(),
            plan.fwmark.to_string(),
            plan.pref.to_string(),
        ],
        // Leave cgroup dirs in place (PIDs may still exist); appsd manages membership.
    ]
}

/// Deduplicate target ids that have at least one app entry.
pub fn app_target_ids(config: &Config) -> HashSet<String> {
    build_app_plan(config)
        .targets
        .into_iter()
        .map(|t| t.target_id)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Entry, EntryType, Group, Settings, Source, Uplink, UplinkKind, Vpn};

    fn cfg_with_app() -> Config {
        Config {
            version: 1,
            uplinks: vec![Uplink {
                id: "wifi".into(),
                name: "Wi-Fi".into(),
                kind: UplinkKind::Wifi,
                iface: None,
                routing_table: 51,
                enabled: true,
                groups: vec![Group {
                    id: "apps".into(),
                    name: "Apps".into(),
                    enabled: true,
                    entries: vec![Entry {
                        entry_type: EntryType::App,
                        value: "Cursor".into(),
                        app_match: Some(AppMatch::Desktop),
                        comment: None,
                    }],
                }],
            }],
            vpns: vec![Vpn {
                id: "office".into(),
                name: "Office".into(),
                source: Source::NetworkManager,
                enabled: true,
                keep_connected: false,
                nm_connection: Some("Office".into()),
                anyconnect: None,
                underlay: Default::default(),
                routing_table: 100,
                groups: vec![],
            }],
            settings: Settings::default(),
        }
    }

    #[test]
    fn builds_fwmark_and_commands() {
        let set = build_app_plan(&cfg_with_app());
        assert_eq!(set.targets.len(), 1);
        let t = &set.targets[0];
        assert_eq!(t.target_id, "wifi");
        assert_eq!(t.fwmark, FWMARK_BASE + 51);
        assert_eq!(t.pref, APP_RULE_PREF_BASE + 51);
        assert_eq!(t.apps.len(), 1);
        assert_eq!(t.commands.len(), 2);
        assert_eq!(t.commands[0][0], "cgroup");
        assert_eq!(t.commands[1][0], "apps");
    }

    #[test]
    fn conflict_prefers_first_vpn_then_warns() {
        let mut cfg = cfg_with_app();
        cfg.vpns[0].groups.push(Group {
            id: "apps".into(),
            name: "Apps".into(),
            enabled: true,
            entries: vec![Entry {
                entry_type: EntryType::App,
                value: "Cursor".into(),
                app_match: Some(AppMatch::Desktop),
                comment: None,
            }],
        });
        let set = build_app_plan(&cfg);
        assert!(set.targets.iter().any(|t| t.target_id == "office"));
        assert!(!set.targets.iter().any(|t| t.target_id == "wifi"));
        assert!(set.warnings.iter().any(|w| w.contains("conflict")));
    }
}

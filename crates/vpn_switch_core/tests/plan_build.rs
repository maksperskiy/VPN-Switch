use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use vpn_switch_core::config::{
    parse_config_str, ConflictPolicy, Entry, EntryType, Group, Source, Vpn,
};
use vpn_switch_core::routing::build_plan;

fn vpn(id: &str, table: u32, entries: Vec<Entry>) -> Vpn {
    Vpn {
        id: id.into(),
        name: id.to_uppercase(),
        source: Source::NetworkManager,
        enabled: true,
        keep_connected: false,
        nm_connection: Some(id.into()),
        anyconnect: None,
        underlay: Default::default(),
        routing_table: table,
        groups: vec![Group {
            id: "core".into(),
            name: "Core".into(),
            enabled: true,
            entries,
        }],
    }
}

#[test]
fn expands_ip_cidr_and_domain() {
    let yaml = r#"
version: 1
vpns:
  - id: plonq
    name: PLONQ
    source: networkmanager
    nm_connection: "PLONQ vpn"
    routing_table: 100
    groups:
      - id: core
        name: Core
        entries:
          - type: ip
            value: "10.20.1.5"
          - type: cidr
            value: "10.20.0.0/16"
          - type: domain
            value: "jira.example.com"
"#;
    let cfg = parse_config_str(yaml).unwrap();
    let mut ifaces = HashMap::new();
    ifaces.insert("plonq".into(), "tun0".into());
    let mut resolved = HashMap::new();
    resolved.insert(
        "jira.example.com".into(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5))],
    );

    let set = build_plan(&cfg, Some(&ifaces), &resolved).unwrap();
    assert_eq!(set.plans.len(), 1);
    let plan = &set.plans[0];
    assert_eq!(plan.vpn_id, "plonq");
    assert_eq!(plan.table, 100);
    assert_eq!(plan.iface.as_deref(), Some("tun0"));
    let dsts: Vec<_> = plan.routes.iter().map(|r| r.dst.as_str()).collect();
    assert!(dsts.contains(&"10.20.1.5/32"));
    assert!(dsts.contains(&"10.20.0.0/16"));
    // domain resolves to same /32 as ip entry — deduped
    assert_eq!(plan.routes.len(), 2);
}

#[test]
fn skips_disabled_group() {
    let mut cfg = parse_config_str(
        r#"
version: 1
vpns:
  - id: plonq
    name: PLONQ
    source: networkmanager
    nm_connection: x
    routing_table: 100
    groups:
      - id: core
        name: Core
        enabled: false
        entries:
          - type: cidr
            value: "10.0.0.0/8"
"#,
    )
    .unwrap();
    let set = build_plan(&cfg, None, &HashMap::new()).unwrap();
    assert!(set.plans[0].routes.is_empty());
    cfg.vpns[0].groups[0].enabled = true;
    let set = build_plan(&cfg, None, &HashMap::new()).unwrap();
    assert_eq!(set.plans[0].routes.len(), 1);
}

#[test]
fn detects_cidr_overlap_warning() {
    let mut cfg = parse_config_str(
        r#"
version: 1
vpns:
  - id: a
    name: A
    source: networkmanager
    nm_connection: a
    routing_table: 100
    groups:
      - id: g
        name: G
        entries:
          - type: cidr
            value: "10.0.0.0/8"
  - id: b
    name: B
    source: networkmanager
    nm_connection: b
    routing_table: 101
    groups:
      - id: g
        name: G
        entries:
          - type: cidr
            value: "10.0.0.0/16"
"#,
    )
    .unwrap();
    cfg.settings.conflict_policy = ConflictPolicy::Warn;
    let set = build_plan(&cfg, None, &HashMap::new()).unwrap();
    assert!(!set.warnings.is_empty());
    assert!(set.warnings.iter().any(|w| w.contains("overlap")));
}

#[test]
fn unresolved_domain_adds_warning_not_route() {
    let cfg = parse_config_str(
        r#"
version: 1
vpns:
  - id: plonq
    name: PLONQ
    source: networkmanager
    nm_connection: x
    routing_table: 100
    groups:
      - id: core
        name: Core
        entries:
          - type: domain
            value: "missing.example.com"
"#,
    )
    .unwrap();
    let set = build_plan(&cfg, None, &HashMap::new()).unwrap();
    assert!(set.plans[0].routes.is_empty());
    assert!(!set.plans[0].warnings.is_empty());
}

#[test]
fn helper_builds_vpn_for_unit_isolation() {
    // sanity for local helper used by future tests
    let v = vpn(
        "x",
        100,
        vec![Entry {
            entry_type: EntryType::Ip,
            value: "1.2.3.4".into(),
            app_match: None,
            comment: None,
        }],
    );
    assert_eq!(v.groups[0].entries.len(), 1);
}

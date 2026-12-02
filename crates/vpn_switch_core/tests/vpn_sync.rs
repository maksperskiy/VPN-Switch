use vpn_switch_core::config::{Config, Settings, Source, Uplink, UplinkKind, Vpn};
use vpn_switch_core::providers::{next_table, slugify, sync_discovered, DiscoveredVpn};

#[test]
fn slugify_basic() {
    assert_eq!(slugify("PLONQ vpn"), "plonq_vpn");
    assert_eq!(slugify("123go"), "v_123go");
}

#[test]
fn sync_adds_disabled_drafts_without_wiping() {
    let mut cfg = Config {
        version: 1,
        vpns: vec![],
        uplinks: vec![],
        settings: Default::default(),
    };
    let discovered = vec![
        DiscoveredVpn {
            name: "PLONQ vpn".into(),
            uuid: Some("u1".into()),
            conn_type: "vpn".into(),
            source: Source::NetworkManager,
        },
        DiscoveredVpn {
            name: "PLONQ vpn".into(),
            uuid: Some("u1".into()),
            conn_type: "vpn".into(),
            source: Source::NetworkManager,
        },
    ];
    let report = sync_discovered(&mut cfg, &discovered).unwrap();
    assert_eq!(report.added.len(), 1);
    assert_eq!(cfg.vpns.len(), 1);
    assert!(!cfg.vpns[0].enabled);
    assert_eq!(cfg.vpns[0].nm_connection.as_deref(), Some("PLONQ vpn"));
    assert_eq!(cfg.vpns[0].routing_table, 100);

    // second sync skips existing
    let report2 = sync_discovered(&mut cfg, &discovered).unwrap();
    assert!(report2.added.is_empty());
    assert_eq!(report2.skipped_existing.len(), 2);
    assert_eq!(cfg.vpns.len(), 1);
}

#[test]
fn sync_errors_when_table_range_exhausted() {
    let mut cfg = Config {
        version: 1,
        vpns: vec![Vpn {
            id: "taken".into(),
            name: "Taken".into(),
            source: Source::NetworkManager,
            enabled: false,
            keep_connected: false,
            nm_connection: Some("Taken".into()),
            anyconnect: None,
            underlay: Default::default(),
            routing_table: 100,
            groups: vec![],
        }],
        uplinks: vec![],
        settings: Settings {
            table_id_range: [100, 100],
            ..Default::default()
        },
    };
    let discovered = vec![DiscoveredVpn {
        name: "OtherVPN".into(),
        uuid: Some("u2".into()),
        conn_type: "vpn".into(),
        source: Source::NetworkManager,
    }];
    let err = sync_discovered(&mut cfg, &discovered).unwrap_err();
    assert!(err.message.contains("no free routing_table"));
    assert_eq!(cfg.vpns.len(), 1);
}

#[test]
fn next_table_skips_uplink_tables() {
    let cfg = Config {
        version: 1,
        vpns: vec![],
        uplinks: vec![Uplink {
            id: "eth".into(),
            name: "Ethernet".into(),
            kind: UplinkKind::Ethernet,
            iface: Some("eth0".into()),
            enabled: true,
            routing_table: 100,
            groups: vec![],
        }],
        settings: Settings {
            table_id_range: [100, 102],
            ..Default::default()
        },
    };
    assert_eq!(next_table(&cfg, 100, 102), Some(101));
}

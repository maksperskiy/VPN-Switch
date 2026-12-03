use std::path::PathBuf;

use vpn_switch_core::config::{parse_config_str, Config, EntryType, Source};
use vpn_switch_core::ErrorKind;

fn example_yaml() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/config.example.yaml");
    std::fs::read_to_string(path).expect("read examples/config.example.yaml")
}

#[test]
fn parses_example_config() {
    let cfg = parse_config_str(&example_yaml()).expect("parse example");
    assert_eq!(cfg.version, 1);
    assert_eq!(cfg.vpns.len(), 2);
    assert_eq!(cfg.vpns[0].id, "office");
    assert_eq!(cfg.vpns[0].source, Source::NetworkManager);
    assert_eq!(cfg.vpns[0].nm_connection.as_deref(), Some("Office VPN"));
    assert_eq!(cfg.vpns[1].source, Source::CiscoAnyconnect);
    assert!(cfg.vpns[1].anyconnect.is_some());
    assert_eq!(cfg.settings.domain_refresh_sec, 300);
    assert_eq!(cfg.settings.table_id_range, [100, 199]);

    let entry = &cfg.vpns[0].groups[0].entries[0];
    assert_eq!(entry.entry_type, EntryType::Cidr);
    assert_eq!(entry.value, "10.20.0.0/16");
}

#[test]
fn rejects_bad_vpn_id() {
    let yaml = r#"
version: 1
vpns:
  - id: "BadId"
    name: X
    source: networkmanager
    nm_connection: "x"
    routing_table: 100
    groups: []
"#;
    let err = parse_config_str(yaml).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Validation);
}

#[test]
fn rejects_wildcard_domain() {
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
          - type: domain
            value: "*.example.com"
"#;
    let err = parse_config_str(yaml).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Validation);
    assert!(err.message.contains("wildcard") || err.message.contains("*."));
}

#[test]
fn rejects_missing_nm_connection() {
    let yaml = r#"
version: 1
vpns:
  - id: plonq
    name: PLONQ
    source: networkmanager
    routing_table: 100
    groups: []
"#;
    let err = parse_config_str(yaml).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Validation);
}

#[test]
fn rejects_duplicate_routing_table() {
    let yaml = r#"
version: 1
vpns:
  - id: a
    name: A
    source: networkmanager
    nm_connection: "a"
    routing_table: 100
    groups: []
  - id: b
    name: B
    source: networkmanager
    nm_connection: "b"
    routing_table: 100
    groups: []
"#;
    let err = parse_config_str(yaml).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Validation);
}

#[test]
fn applies_settings_defaults_when_omitted() {
    let yaml = r#"
version: 1
vpns:
  - id: plonq
    name: PLONQ
    source: networkmanager
    nm_connection: "PLONQ vpn"
    routing_table: 100
    groups: []
"#;
    let cfg: Config = parse_config_str(yaml).expect("parse");
    assert!(cfg.settings.strip_vpn_default_route);
    assert!(cfg.settings.apply_on_connect);
    assert_eq!(cfg.settings.domain_refresh_sec, 300);
    assert!(!cfg.vpns[0].keep_connected);
    assert_eq!(cfg.settings.reconnect_confirm_polls, 3);
    assert_eq!(cfg.settings.reconnect_backoff_start_sec, 5);
    assert_eq!(cfg.settings.reconnect_backoff_cap_sec, 300);
}

#[test]
fn parses_keep_connected() {
    let yaml = r#"
version: 1
vpns:
  - id: ibs
    name: IBS
    source: cisco_anyconnect
    keep_connected: true
    anyconnect:
      host: dmz.example
      user: u
      vpn_bin: /opt/cisco/anyconnect/bin/vpn
    routing_table: 101
    groups: []
settings:
  reconnect_confirm_polls: 2
  reconnect_backoff_start_sec: 10
  reconnect_backoff_cap_sec: 120
"#;
    let cfg = parse_config_str(yaml).expect("parse");
    assert!(cfg.vpns[0].keep_connected);
    assert_eq!(cfg.settings.reconnect_confirm_polls, 2);
    assert_eq!(cfg.settings.reconnect_backoff_start_sec, 10);
    assert_eq!(cfg.settings.reconnect_backoff_cap_sec, 120);
}

#[test]
fn rejects_unknown_version() {
    let yaml = r#"
version: 99
vpns: []
"#;
    let err = parse_config_str(yaml).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Validation);
}

#[test]
fn allows_enabled_anyconnect_without_script() {
    let yaml = r#"
version: 1
vpns:
  - id: ibs
    name: IBS
    source: cisco_anyconnect
    enabled: true
    anyconnect:
      host: dmz.example
      group: G
      user: u
      vpn_bin: /opt/cisco/anyconnect/bin/vpn
    routing_table: 101
    groups: []
"#;
    let cfg = parse_config_str(yaml).expect("builtin anyconnect");
    let ac = cfg.vpns[0].anyconnect.as_ref().unwrap();
    assert!(ac.script.is_empty());
    assert_eq!(ac.host.as_deref(), Some("dmz.example"));
}

#[test]
fn parses_app_entry_with_match() {
    let yaml = r#"
version: 1
vpns:
  - id: office
    name: Office
    source: networkmanager
    nm_connection: "Office"
    routing_table: 100
    groups:
      - id: apps
        name: Apps
        entries:
          - type: app
            match: desktop
            value: "Cursor"
          - type: app
            match: binary
            value: chrome
          - type: app
            match: path
            value: /usr/bin/firefox
"#;
    let cfg = parse_config_str(yaml).expect("parse app entries");
    let entries = &cfg.vpns[0].groups[0].entries;
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].entry_type, EntryType::App);
    assert_eq!(
        entries[0].app_match,
        Some(vpn_switch_core::config::AppMatch::Desktop)
    );
    assert_eq!(entries[0].value, "Cursor");
    assert_eq!(
        entries[1].app_match,
        Some(vpn_switch_core::config::AppMatch::Binary)
    );
    assert_eq!(
        entries[2].app_match,
        Some(vpn_switch_core::config::AppMatch::Path)
    );
}

#[test]
fn rejects_app_entry_without_match() {
    let yaml = r#"
version: 1
vpns:
  - id: office
    name: Office
    source: networkmanager
    nm_connection: "Office"
    routing_table: 100
    groups:
      - id: apps
        name: Apps
        entries:
          - type: app
            value: chrome
"#;
    let err = parse_config_str(yaml).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Validation);
}

#[test]
fn rejects_app_path_not_absolute() {
    let yaml = r#"
version: 1
vpns:
  - id: office
    name: Office
    source: networkmanager
    nm_connection: "Office"
    routing_table: 100
    groups:
      - id: apps
        name: Apps
        entries:
          - type: app
            match: path
            value: usr/bin/firefox
"#;
    let err = parse_config_str(yaml).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Validation);
    assert!(err.message.contains("absolute") || err.message.contains("path"));
}

use std::path::PathBuf;

use vpn_switch_core::config::parse_config_str;
use vpn_switch_core::import_export::{
    export_config, import_into_config, ExportFormat, ExportScope, ImportOptions, MergeMode,
};

fn example() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/config.example.yaml");
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn export_full_yaml_roundtrip_shape() {
    let cfg = parse_config_str(&example()).unwrap();
    let out = export_config(&cfg, ExportScope::Full, None, None, ExportFormat::Yaml).unwrap();
    assert!(out.contains("version: 1") || out.contains("version:1"));
    assert!(out.contains("office"));
}

#[test]
fn export_group_text() {
    let cfg = parse_config_str(&example()).unwrap();
    let out = export_config(
        &cfg,
        ExportScope::Group,
        Some("office"),
        Some("core"),
        ExportFormat::Text,
    )
    .unwrap();
    assert!(out.contains("10.20.0.0/16"));
    assert!(out.contains("jira.example.com"));
}

#[test]
fn import_group_envelope_merge() {
    let mut cfg = parse_config_str(&example()).unwrap();
    let yaml = r#"
vpn_switch_export:
  version: 1
  scope: group
  vpn_id: office
  group:
    id: core
    name: Core services
    enabled: true
    entries:
      - type: ip
        value: "10.20.9.9"
"#;
    let tmp = std::env::temp_dir().join("vpn-switch-test-config.yaml");
    let report = import_into_config(
        &mut cfg,
        yaml,
        ImportOptions {
            vpn_id: Some("office"),
            group_id: Some("core"),
            mode: MergeMode::Merge,
            strict: true,
            allow_script_change: false,
            config_path: &tmp,
        },
    )
    .unwrap();
    assert!(report.added_entries >= 1);
    let values: Vec<_> = cfg.vpns[0].groups[0]
        .entries
        .iter()
        .map(|e| e.value.as_str())
        .collect();
    assert!(values.contains(&"10.20.9.9"));
}

#[test]
fn import_text_list() {
    let mut cfg = parse_config_str(&example()).unwrap();
    let text = "# note\n10.30.0.0/16\nbad-host\n";
    let tmp = std::env::temp_dir().join("vpn-switch-test-config2.yaml");
    let report = import_into_config(
        &mut cfg,
        text,
        ImportOptions {
            vpn_id: Some("remote"),
            group_id: Some("apps"),
            mode: MergeMode::Merge,
            strict: false,
            allow_script_change: false,
            config_path: &tmp,
        },
    )
    .unwrap();
    assert_eq!(report.added_entries, 1);
    assert!(!report.warnings.is_empty());
}

#[test]
fn merge_import_rejects_new_vpn_with_script_without_flag() {
    let mut cfg = parse_config_str(&example()).unwrap();
    let yaml = r#"
version: 1
vpns:
  - id: evil
    name: Evil
    source: cisco_anyconnect
    enabled: false
    routing_table: 199
    anyconnect:
      script: /tmp/evil.sh
    groups: []
"#;
    let tmp = std::env::temp_dir().join("vpn-switch-test-import-script.yaml");
    let err = import_into_config(
        &mut cfg,
        yaml,
        ImportOptions {
            vpn_id: None,
            group_id: None,
            mode: MergeMode::Merge,
            strict: true,
            allow_script_change: false,
            config_path: &tmp,
        },
    )
    .unwrap_err();
    assert!(
        err.message.contains("allow-script-change"),
        "unexpected error: {}",
        err.message
    );
}

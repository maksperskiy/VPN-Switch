use vpn_switch_core::config::{Entry, EntryType, Group};
use vpn_switch_core::import_export::{merge_group_entries, ImportReport, MergeMode};
use vpn_switch_core::ErrorKind;

fn entry(entry_type: EntryType, value: &str) -> Entry {
    Entry {
        entry_type,
        value: value.to_string(),
        app_match: None,
        comment: None,
    }
}

fn empty_group() -> Group {
    Group {
        id: "core".into(),
        name: "Core".into(),
        enabled: true,
        entries: vec![],
    }
}

#[test]
fn merge_adds_new_entries() {
    let mut group = empty_group();
    group.entries.push(entry(EntryType::Cidr, "10.0.0.0/8"));

    let incoming = vec![
        entry(EntryType::Cidr, "10.0.0.0/8"),
        entry(EntryType::Ip, "10.1.2.3"),
        entry(EntryType::Domain, "jira.example.com"),
    ];

    let report =
        merge_group_entries(&mut group, &incoming, MergeMode::Merge, false).expect("merge");
    assert_eq!(report.added_entries, 2);
    assert_eq!(report.skipped_entries, 1);
    assert_eq!(group.entries.len(), 3);
}

#[test]
fn merge_non_strict_skips_invalid() {
    let mut group = empty_group();
    let incoming = vec![
        entry(EntryType::Ip, "not-an-ip"),
        entry(EntryType::Domain, "ok.example.com"),
    ];
    let report =
        merge_group_entries(&mut group, &incoming, MergeMode::Merge, false).expect("merge");
    assert_eq!(report.added_entries, 1);
    assert_eq!(report.skipped_entries, 1);
    assert!(!report.warnings.is_empty());
    assert_eq!(group.entries.len(), 1);
}

#[test]
fn merge_strict_fails_on_invalid() {
    let mut group = empty_group();
    let incoming = vec![entry(EntryType::Domain, "*.bad.com")];
    let err = merge_group_entries(&mut group, &incoming, MergeMode::Merge, true).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Validation);
    assert!(group.entries.is_empty());
}

#[test]
fn replace_mode_clears_then_adds() {
    let mut group = empty_group();
    group.entries.push(entry(EntryType::Ip, "1.1.1.1"));
    let incoming = vec![entry(EntryType::Cidr, "10.20.0.0/16")];
    let report: ImportReport =
        merge_group_entries(&mut group, &incoming, MergeMode::Replace, false).expect("replace");
    assert_eq!(report.mode, "replace");
    assert_eq!(group.entries.len(), 1);
    assert_eq!(group.entries[0].value, "10.20.0.0/16");
}

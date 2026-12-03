use serde::Serialize;

use crate::config::{validate_entry, Entry, EntryType, Group};
use crate::error::VpnSwitchResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeMode {
    Merge,
    Replace,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportReport {
    pub mode: String,
    pub scope: String,
    pub added_entries: u32,
    pub skipped_entries: u32,
    pub warnings: Vec<String>,
    pub backup: Option<String>,
}

pub fn merge_group_entries(
    target: &mut Group,
    incoming: &[Entry],
    mode: MergeMode,
    strict: bool,
) -> VpnSwitchResult<ImportReport> {
    let mut added = 0u32;
    let mut skipped = 0u32;
    let mut warnings = Vec::new();

    if mode == MergeMode::Replace {
        target.entries.clear();
    }

    for entry in incoming {
        if let Err(err) = validate_entry(entry) {
            if strict {
                return Err(err);
            }
            skipped += 1;
            warnings.push(format!(
                "skipped invalid: {}:{}",
                entry_key(entry),
                err.message
            ));
            continue;
        }

        if target.entries.iter().any(|e| {
            e.entry_type == entry.entry_type
                && e.value == entry.value
                && e.app_match == entry.app_match
        }) {
            skipped += 1;
            continue;
        }

        target.entries.push(entry.clone());
        added += 1;
    }

    Ok(ImportReport {
        mode: match mode {
            MergeMode::Merge => "merge".into(),
            MergeMode::Replace => "replace".into(),
        },
        scope: "group".into(),
        added_entries: added,
        skipped_entries: skipped,
        warnings,
        backup: None,
    })
}

fn entry_key(entry: &Entry) -> String {
    let t = match entry.entry_type {
        EntryType::Ip => "ip",
        EntryType::Cidr => "cidr",
        EntryType::Domain => "domain",
        EntryType::App => "app",
    };
    match (entry.entry_type, entry.app_match) {
        (EntryType::App, Some(m)) => format!("{t}:{:?}:{}", m, entry.value),
        _ => format!("{t}:{}", entry.value),
    }
}

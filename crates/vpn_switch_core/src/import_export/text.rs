use std::net::IpAddr;
use std::str::FromStr;

use crate::config::{validate_entry, Entry, EntryType};
use crate::error::{VpnSwitchError, VpnSwitchResult};

/// Parse text list into entries (CIDR if `/`, else IP, else domain).
pub fn parse_text_entries(data: &str, strict: bool) -> VpnSwitchResult<(Vec<Entry>, Vec<String>)> {
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    for (idx, raw) in data.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let entry = classify_text_line(line);
        match validate_entry(&entry) {
            Ok(()) => entries.push(entry),
            Err(e) => {
                let msg = format!(
                    "line {}: skipped invalid: {} ({})",
                    idx + 1,
                    line,
                    e.message
                );
                if strict {
                    return Err(VpnSwitchError::validation(msg));
                }
                warnings.push(msg);
            }
        }
    }
    Ok((entries, warnings))
}

pub fn entries_to_text(entries: &[Entry]) -> String {
    let mut out = String::new();
    for e in entries {
        if let Some(c) = &e.comment {
            out.push_str(&format!("# {c}\n"));
        }
        out.push_str(&e.value);
        out.push('\n');
    }
    out
}

fn classify_text_line(line: &str) -> Entry {
    if line.contains('/') {
        Entry {
            entry_type: EntryType::Cidr,
            value: line.to_string(),
            app_match: None,
            comment: None,
        }
    } else if IpAddr::from_str(line).is_ok() {
        Entry {
            entry_type: EntryType::Ip,
            value: line.to_string(),
            app_match: None,
            comment: None,
        }
    } else {
        Entry {
            entry_type: EntryType::Domain,
            value: line.to_string(),
            app_match: None,
            comment: None,
        }
    }
}

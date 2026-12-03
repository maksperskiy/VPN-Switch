use std::fs;
use std::path::Path;

use chrono_lite::backup_timestamp;

use crate::config::{validate_config, validate_entry, Config, Group, Vpn};
use crate::error::{ErrorKind, VpnSwitchError, VpnSwitchResult};

use super::merge::{merge_group_entries, ImportReport, MergeMode};
use super::text::parse_text_entries;
use super::types::ExportEnvelope;

pub struct ImportOptions<'a> {
    pub vpn_id: Option<&'a str>,
    pub group_id: Option<&'a str>,
    pub mode: MergeMode,
    pub strict: bool,
    pub allow_script_change: bool,
    pub config_path: &'a Path,
}

pub fn import_into_config(
    config: &mut Config,
    data: &str,
    opts: ImportOptions<'_>,
) -> VpnSwitchResult<ImportReport> {
    let trimmed = data.trim_start();
    if looks_like_text_list(trimmed) {
        return import_text(config, data, &opts);
    }

    // Try envelope YAML/JSON, else bare config
    if let Ok(env) = serde_yaml::from_str::<ExportEnvelope>(data) {
        return import_envelope(config, env, &opts);
    }
    if let Ok(env) = serde_json::from_str::<ExportEnvelope>(data) {
        return import_envelope(config, env, &opts);
    }
    if let Ok(incoming) = serde_yaml::from_str::<Config>(data) {
        return import_full(config, incoming, &opts);
    }
    if let Ok(incoming) = serde_json::from_str::<Config>(data) {
        return import_full(config, incoming, &opts);
    }

    // Last resort: text
    import_text(config, data, &opts)
}

fn looks_like_text_list(s: &str) -> bool {
    !s.starts_with('{')
        && !s.starts_with("version:")
        && !s.starts_with("vpn_switch_export:")
        && s.lines().any(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#') && !t.contains(':')
        })
}

fn import_text(
    config: &mut Config,
    data: &str,
    opts: &ImportOptions<'_>,
) -> VpnSwitchResult<ImportReport> {
    let vpn_id = opts
        .vpn_id
        .ok_or_else(|| VpnSwitchError::validation("text import requires --vpn"))?;
    let group_id = opts
        .group_id
        .ok_or_else(|| VpnSwitchError::validation("text import requires --group"))?;
    let (entries, mut warnings) = parse_text_entries(data, opts.strict)?;
    let backup = maybe_backup(config, opts)?;
    let group = find_group_mut(config, vpn_id, group_id)?;
    let mut report = merge_group_entries(group, &entries, opts.mode, opts.strict)?;
    report.warnings.append(&mut warnings);
    report.backup = backup;
    report.scope = "group".into();
    Ok(report)
}

fn import_envelope(
    config: &mut Config,
    env: ExportEnvelope,
    opts: &ImportOptions<'_>,
) -> VpnSwitchResult<ImportReport> {
    let body = env.vpn_switch_export;
    match body.scope.as_str() {
        "group" => {
            let group = body
                .group
                .ok_or_else(|| VpnSwitchError::validation("envelope scope=group missing group"))?;
            let vpn_id = opts
                .vpn_id
                .or(body.vpn_id.as_deref())
                .ok_or_else(|| {
                    VpnSwitchError::validation("group import needs --vpn or envelope vpn_id")
                })?
                .to_string();
            let group_id = opts
                .group_id
                .map(str::to_string)
                .unwrap_or_else(|| group.id.clone());
            import_group_object(config, &vpn_id, &group_id, group, opts)
        }
        "vpn" => {
            let vpn = body
                .vpn
                .ok_or_else(|| VpnSwitchError::validation("envelope scope=vpn missing vpn"))?;
            let target_id = opts
                .vpn_id
                .map(str::to_string)
                .unwrap_or_else(|| vpn.id.clone());
            import_vpn_object(config, &target_id, vpn, opts)
        }
        "full" => Err(VpnSwitchError::validation(
            "use bare config yaml for full import (version+vpns)",
        )),
        other => Err(VpnSwitchError::validation(format!(
            "unknown export scope '{other}'"
        ))),
    }
}

fn import_full(
    config: &mut Config,
    incoming: Config,
    opts: &ImportOptions<'_>,
) -> VpnSwitchResult<ImportReport> {
    if !opts.allow_script_change && script_paths_change(config, &incoming) {
        let kind = match opts.mode {
            MergeMode::Replace => "full replace",
            MergeMode::Merge => "full merge",
        };
        return Err(VpnSwitchError::validation(format!(
            "{kind} changes anyconnect.script; pass --allow-script-change"
        )));
    }
    validate_config(&incoming)?;
    let backup = maybe_backup(config, opts)?;
    match opts.mode {
        MergeMode::Replace => {
            *config = incoming;
            Ok(ImportReport {
                mode: "replace".into(),
                scope: "full".into(),
                added_entries: 0,
                skipped_entries: 0,
                warnings: vec![],
                backup,
            })
        }
        MergeMode::Merge => {
            let mut added = 0u32;
            let mut skipped = 0u32;
            let mut warnings = Vec::new();
            for v in incoming.vpns {
                if config.vpns.iter().any(|x| x.id == v.id) {
                    skipped += 1;
                    warnings.push(format!("skipped existing vpn '{}'", v.id));
                } else {
                    config.vpns.push(v);
                    added += 1;
                }
            }
            validate_config(config)?;
            Ok(ImportReport {
                mode: "merge".into(),
                scope: "full".into(),
                added_entries: added,
                skipped_entries: skipped,
                warnings,
                backup,
            })
        }
    }
}

fn import_vpn_object(
    config: &mut Config,
    target_id: &str,
    mut incoming: Vpn,
    opts: &ImportOptions<'_>,
) -> VpnSwitchResult<ImportReport> {
    if !opts.allow_script_change {
        match config.vpns.iter().find(|v| v.id == target_id) {
            Some(existing) => {
                if script_changed(existing, &incoming) {
                    return Err(VpnSwitchError::validation(
                        "vpn import changes anyconnect.script; pass --allow-script-change",
                    ));
                }
            }
            None => {
                if incoming
                    .anyconnect
                    .as_ref()
                    .is_some_and(|a| !a.script.trim().is_empty())
                {
                    return Err(VpnSwitchError::validation(
                        "vpn import introduces anyconnect.script; pass --allow-script-change",
                    ));
                }
            }
        }
    }
    incoming.id = target_id.to_string();
    let backup = maybe_backup(config, opts)?;
    match opts.mode {
        MergeMode::Replace => {
            if let Some(pos) = config.vpns.iter().position(|v| v.id == target_id) {
                config.vpns[pos] = incoming;
            } else {
                config.vpns.push(incoming);
            }
            validate_config(config)?;
            Ok(ImportReport {
                mode: "replace".into(),
                scope: "vpn".into(),
                added_entries: 0,
                skipped_entries: 0,
                warnings: vec![],
                backup,
            })
        }
        MergeMode::Merge => {
            if let Some(existing) = config.vpns.iter_mut().find(|v| v.id == target_id) {
                let mut added = 0u32;
                let mut skipped = 0u32;
                if !incoming.name.is_empty() {
                    existing.name = incoming.name;
                }
                for g in incoming.groups {
                    if let Some(eg) = existing.groups.iter_mut().find(|x| x.id == g.id) {
                        let r = merge_group_entries(eg, &g.entries, MergeMode::Merge, opts.strict)?;
                        added += r.added_entries;
                        skipped += r.skipped_entries;
                    } else {
                        existing.groups.push(g);
                        added += 1;
                    }
                }
                validate_config(config)?;
                Ok(ImportReport {
                    mode: "merge".into(),
                    scope: "vpn".into(),
                    added_entries: added,
                    skipped_entries: skipped,
                    warnings: vec![],
                    backup,
                })
            } else {
                config.vpns.push(incoming);
                validate_config(config)?;
                Ok(ImportReport {
                    mode: "merge".into(),
                    scope: "vpn".into(),
                    added_entries: 1,
                    skipped_entries: 0,
                    warnings: vec![],
                    backup,
                })
            }
        }
    }
}

fn import_group_object(
    config: &mut Config,
    vpn_id: &str,
    group_id: &str,
    mut incoming: Group,
    opts: &ImportOptions<'_>,
) -> VpnSwitchResult<ImportReport> {
    for e in &incoming.entries {
        if let Err(err) = validate_entry(e) {
            if opts.strict {
                return Err(err);
            }
        }
    }
    let backup = maybe_backup(config, opts)?;
    let vpn = find_vpn_mut(config, vpn_id)?;
    match opts.mode {
        MergeMode::Replace => {
            incoming.id = group_id.to_string();
            if let Some(pos) = vpn.groups.iter().position(|g| g.id == group_id) {
                vpn.groups[pos] = incoming;
            } else {
                vpn.groups.push(incoming);
            }
            Ok(ImportReport {
                mode: "replace".into(),
                scope: "group".into(),
                added_entries: 0,
                skipped_entries: 0,
                warnings: vec![],
                backup,
            })
        }
        MergeMode::Merge => {
            if let Some(eg) = vpn.groups.iter_mut().find(|g| g.id == group_id) {
                if !incoming.name.is_empty() {
                    eg.name = incoming.name;
                }
                let mut report =
                    merge_group_entries(eg, &incoming.entries, MergeMode::Merge, opts.strict)?;
                report.backup = backup;
                Ok(report)
            } else {
                incoming.id = group_id.to_string();
                vpn.groups.push(incoming);
                Ok(ImportReport {
                    mode: "merge".into(),
                    scope: "group".into(),
                    added_entries: 1,
                    skipped_entries: 0,
                    warnings: vec![],
                    backup,
                })
            }
        }
    }
}

fn maybe_backup(config: &Config, opts: &ImportOptions<'_>) -> VpnSwitchResult<Option<String>> {
    if opts.mode != MergeMode::Replace {
        return Ok(None);
    }
    let backup_dir = opts
        .config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("backups");
    fs::create_dir_all(&backup_dir)
        .map_err(|e| VpnSwitchError::new(ErrorKind::Generic, format!("backup dir: {e}")))?;
    let name = format!("config-{}.yaml", backup_timestamp());
    let path = backup_dir.join(&name);
    let yaml = serde_yaml::to_string(config)
        .map_err(|e| VpnSwitchError::new(ErrorKind::Generic, format!("backup serialize: {e}")))?;
    fs::write(&path, yaml)
        .map_err(|e| VpnSwitchError::new(ErrorKind::Generic, format!("backup write: {e}")))?;
    Ok(Some(path.display().to_string()))
}

fn find_vpn_mut<'a>(config: &'a mut Config, vpn_id: &str) -> VpnSwitchResult<&'a mut Vpn> {
    config
        .vpns
        .iter_mut()
        .find(|v| v.id == vpn_id)
        .ok_or_else(|| {
            VpnSwitchError::new(ErrorKind::NotFound, format!("vpn '{vpn_id}' not found"))
                .with_vpn(vpn_id)
        })
}

fn find_group_mut<'a>(
    config: &'a mut Config,
    vpn_id: &str,
    group_id: &str,
) -> VpnSwitchResult<&'a mut Group> {
    let vpn = find_vpn_mut(config, vpn_id)?;
    vpn.groups
        .iter_mut()
        .find(|g| g.id == group_id)
        .ok_or_else(|| {
            VpnSwitchError::new(ErrorKind::NotFound, format!("group '{group_id}' not found"))
                .with_vpn(vpn_id)
                .with_group(group_id)
        })
}

fn script_paths_change(old: &Config, new: &Config) -> bool {
    for nv in &new.vpns {
        if let Some(ov) = old.vpns.iter().find(|v| v.id == nv.id) {
            if script_changed(ov, nv) {
                return true;
            }
        } else if nv.anyconnect.as_ref().is_some_and(|a| !a.script.is_empty()) {
            return true;
        }
    }
    false
}

fn script_changed(old: &Vpn, new: &Vpn) -> bool {
    let o = old
        .anyconnect
        .as_ref()
        .map(|a| a.script.as_str())
        .unwrap_or("");
    let n = new
        .anyconnect
        .as_ref()
        .map(|a| a.script.as_str())
        .unwrap_or("");
    o != n && !n.is_empty()
}

/// Tiny timestamp helper without extra chrono dependency.
mod chrono_lite {
    pub fn backup_timestamp() -> String {
        use std::time::{SystemTime, UNIX_EPOCH};
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // YYYYMMDD-HHMMSS roughly via UTC secs — good enough for backup names
        format!("{secs}")
    }
}

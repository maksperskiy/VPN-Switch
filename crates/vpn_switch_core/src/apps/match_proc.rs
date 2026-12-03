//! Match running processes against `type: app` config entries.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::config::{AppMatch, Config};
use crate::routing::build_app_plan;
use crate::traffic::resolve_process;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppRule {
    pub target_id: String,
    pub match_kind: AppMatch,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct MatchInput<'a> {
    pub exe_path: Option<&'a str>,
    pub binary: Option<&'a str>,
    pub desktop_label: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClassifiedPid {
    pub pid: u32,
    pub target_id: String,
    pub exe: Option<String>,
    pub label: Option<String>,
    pub matched: AppRule,
}

/// Flatten enabled app rules with first-claim conflict resolution (same as `build_app_plan`).
pub fn collect_app_rules(config: &Config) -> Vec<AppRule> {
    let plan = build_app_plan(config);
    let mut out = Vec::new();
    for t in plan.targets {
        for a in t.apps {
            out.push(AppRule {
                target_id: t.target_id.clone(),
                match_kind: a.match_kind,
                value: a.value,
            });
        }
    }
    out
}

pub fn match_process(rules: &[AppRule], input: &MatchInput<'_>) -> Option<AppRule> {
    for rule in rules {
        let ok = match rule.match_kind {
            AppMatch::Path => input
                .exe_path
                .map(|p| paths_equal(p, &rule.value))
                .unwrap_or(false),
            AppMatch::Binary => {
                let bin = input.binary.or_else(|| {
                    input
                        .exe_path
                        .and_then(|p| Path::new(p).file_name())
                        .and_then(|n| n.to_str())
                });
                bin.map(|b| eq_ignore_ascii(b, &rule.value))
                    .unwrap_or(false)
            }
            AppMatch::Desktop => input
                .desktop_label
                .map(|l| eq_ignore_ascii(l, &rule.value))
                .unwrap_or(false),
        };
        if ok {
            return Some(rule.clone());
        }
    }
    None
}

/// Scan `/proc` and classify PIDs against config app rules.
pub fn classify_process(config: &Config) -> Vec<ClassifiedPid> {
    let rules = collect_app_rules(config);
    if rules.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir("/proc") else {
        return out;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let name = name.to_string_lossy();
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let (exe, label) = resolve_process(pid, None);
        let binary = exe
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|n| n.to_str())
            .map(str::to_string);
        let input = MatchInput {
            exe_path: exe.as_deref(),
            binary: binary.as_deref(),
            desktop_label: label.as_deref(),
        };
        if let Some(matched) = match_process(&rules, &input) {
            out.push(ClassifiedPid {
                pid,
                target_id: matched.target_id.clone(),
                exe,
                label,
                matched,
            });
        }
    }
    // Stable order for JSON
    out.sort_by_key(|c| (c.target_id.clone(), c.pid));
    out
}

/// Status map: target_id → list of classified PIDs (convenience for CLI).
pub fn status_by_target(config: &Config) -> HashMap<String, Vec<ClassifiedPid>> {
    let mut map: HashMap<String, Vec<ClassifiedPid>> = HashMap::new();
    for c in classify_process(config) {
        map.entry(c.target_id.clone()).or_default().push(c);
    }
    map
}

fn eq_ignore_ascii(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn paths_equal(a: &str, b: &str) -> bool {
    let a = a.trim_end_matches('/').trim_end_matches(" (deleted)");
    let b = b.trim_end_matches('/');
    a == b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_binary_path_desktop() {
        let rules = vec![
            AppRule {
                target_id: "wifi".into(),
                match_kind: AppMatch::Desktop,
                value: "Cursor".into(),
            },
            AppRule {
                target_id: "office".into(),
                match_kind: AppMatch::Binary,
                value: "chrome".into(),
            },
            AppRule {
                target_id: "lan".into(),
                match_kind: AppMatch::Path,
                value: "/usr/bin/firefox".into(),
            },
        ];
        assert_eq!(
            match_process(
                &rules,
                &MatchInput {
                    exe_path: Some("/usr/share/cursor/cursor"),
                    binary: Some("cursor"),
                    desktop_label: Some("Cursor"),
                }
            )
            .map(|r| r.target_id),
            Some("wifi".into())
        );
        assert_eq!(
            match_process(
                &rules,
                &MatchInput {
                    exe_path: Some("/opt/google/chrome/chrome"),
                    binary: Some("chrome"),
                    desktop_label: None,
                }
            )
            .map(|r| r.target_id),
            Some("office".into())
        );
        assert_eq!(
            match_process(
                &rules,
                &MatchInput {
                    exe_path: Some("/usr/bin/firefox"),
                    binary: Some("firefox"),
                    desktop_label: Some("Firefox Web Browser"),
                }
            )
            .map(|r| r.target_id),
            Some("lan".into())
        );
    }
}

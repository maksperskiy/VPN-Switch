//! Human-readable `--format table` renderers.

use vpn_switch_core::config::{Entry, Group};
use vpn_switch_core::doctor::DoctorReport;
use vpn_switch_core::routing::{ApplyReport, RoutingPlanSet};
use vpn_switch_core::types::{VpnStatus, VpnView};

pub fn doctor(report: &DoctorReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "doctor: {}",
        if report.ok { "OK" } else { "ISSUES" }
    ));
    lines.push(format!("{:<22} {:<6} {}", "CHECK", "STATUS", "DETAIL"));
    lines.push("-".repeat(72));
    for c in &report.checks {
        lines.push(format!(
            "{:<22} {:<6} {}",
            c.id,
            if c.ok { "ok" } else { "FAIL" },
            c.detail
        ));
    }
    lines.join("\n")
}

pub fn vpn_list(vpns: &[VpnView]) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "{:<14} {:<22} {:<16} {:<12} {:<8} {}",
        "ID", "NAME", "SOURCE", "STATUS", "TABLE", "IFACE"
    ));
    lines.push("-".repeat(90));
    for v in vpns {
        lines.push(format!(
            "{:<14} {:<22} {:<16} {:<12} {:<8} {}",
            trunc(&v.id, 14),
            trunc(&v.name, 22),
            v.source.as_str(),
            format!("{:?}", v.status).to_ascii_lowercase(),
            v.routing_table,
            v.iface.as_deref().unwrap_or("-")
        ));
    }
    if vpns.is_empty() {
        lines.push("(no VPNs — try: vpn-switch vpn sync --source all)".into());
    }
    lines.join("\n")
}

pub fn vpn_status(list: &[VpnStatus]) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "{:<14} {:<12} {:<12} {}",
        "ID", "STATUS", "IFACE", "WARNING"
    ));
    lines.push("-".repeat(60));
    for v in list {
        lines.push(format!(
            "{:<14} {:<12} {:<12} {}",
            trunc(&v.id, 14),
            format!("{:?}", v.status).to_ascii_lowercase(),
            v.iface.as_deref().unwrap_or("-"),
            v.warning.as_deref().unwrap_or("")
        ));
    }
    lines.join("\n")
}

pub fn groups(groups: &[Group]) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "{:<16} {:<24} {:<8} {}",
        "ID", "NAME", "ENABLED", "ENTRIES"
    ));
    lines.push("-".repeat(60));
    for g in groups {
        lines.push(format!(
            "{:<16} {:<24} {:<8} {}",
            trunc(&g.id, 16),
            trunc(&g.name, 24),
            g.enabled,
            g.entries.len()
        ));
    }
    lines.join("\n")
}

pub fn entries(entries: &[Entry]) -> String {
    let mut lines = Vec::new();
    lines.push(format!("{:<10} {:<40} {}", "TYPE", "VALUE", "COMMENT"));
    lines.push("-".repeat(70));
    for e in entries {
        let ty = match e.entry_type {
            vpn_switch_core::config::EntryType::Ip => "ip",
            vpn_switch_core::config::EntryType::Cidr => "cidr",
            vpn_switch_core::config::EntryType::Domain => "domain",
            vpn_switch_core::config::EntryType::App => "app",
        };
        let value = if let Some(m) = e.app_match {
            format!("{:?} {}", m, e.value)
        } else {
            e.value.clone()
        };
        lines.push(format!(
            "{:<10} {:<40} {}",
            ty,
            trunc(&value, 40),
            e.comment.as_deref().unwrap_or("")
        ));
    }
    lines.join("\n")
}

pub fn routes_preview(plan: &RoutingPlanSet) -> String {
    let mut lines = Vec::new();
    for w in &plan.warnings {
        lines.push(format!("warning: {w}"));
    }
    for p in &plan.plans {
        lines.push(format!(
            "## {}  table={}  iface={}{}",
            p.vpn_id,
            p.table,
            p.iface.as_deref().unwrap_or("-"),
            p.gateway
                .as_ref()
                .map(|g| format!("  gw={g}"))
                .unwrap_or_default()
        ));
        for w in &p.warnings {
            lines.push(format!("  warning: {w}"));
        }
        for r in &p.routes {
            lines.push(format!("  {}  {}  ({})", r.dst, r.via, r.from_entry));
        }
        for cmd in vpn_switch_core::routing::commands_for_apply(p) {
            lines.push(format!("  $ {}", cmd.join(" ")));
        }
    }
    if plan.plans.is_empty() {
        lines.push("(no plans)".into());
    }
    lines.join("\n")
}

pub fn apply_report(report: &ApplyReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "dry_run={}  commands={}",
        report.dry_run,
        report.commands.len()
    ));
    for w in &report.warnings {
        lines.push(format!("warning: {w}"));
    }
    for c in &report.commands {
        lines.push(format!("$ {c}"));
    }
    lines.join("\n")
}

pub fn routes_show(live: &serde_json::Value) -> String {
    serde_json::to_string_pretty(live).unwrap_or_else(|_| live.to_string())
}

fn trunc(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

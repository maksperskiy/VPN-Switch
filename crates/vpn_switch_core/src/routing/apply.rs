use serde::Serialize;

use super::plan::RoutingPlan;
use crate::error::{ErrorKind, VpnSwitchError, VpnSwitchResult};
use crate::process::CommandRunner;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplyReport {
    pub dry_run: bool,
    pub commands: Vec<String>,
    pub warnings: Vec<String>,
}

pub fn rule_priority(table: u32) -> u32 {
    10000 + table
}

/// Treat common RTNETLINK conflicts as success so re-apply is idempotent.
/// - `File exists` on `rule add` / `route add` when the object is already present
/// - missing-object errors on `… del`
pub fn ip_netlink_effectively_ok(status: i32, stderr: &str, argv: &[&str]) -> bool {
    if status == 0 {
        return true;
    }
    let err = stderr.to_ascii_lowercase();
    if err.contains("file exists") {
        return true;
    }
    let is_del = argv.iter().any(|a| *a == "del");
    if is_del
        && (err.contains("no such file")
            || err.contains("cannot find")
            || err.contains("no such process")
            || err.contains("not found")
            || err.contains("no such device")
            || err.contains("fib table does not exist"))
    {
        return true;
    }
    false
}

/// Build `ip` argv lists for installing a plan (table routes + per-dst rules).
pub fn commands_for_apply(plan: &RoutingPlan) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    let Some(iface) = plan.iface.as_deref() else {
        return cmds;
    };
    let pref = rule_priority(plan.table).to_string();
    let table = plan.table.to_string();
    let tag = format!("vpn-switch:{}", plan.vpn_id);

    for route in &plan.routes {
        let mut r = vec![
            "ip".into(),
            "route".into(),
            "replace".into(),
            route.dst.clone(),
        ];
        if let Some(gw) = plan.gateway.as_deref() {
            r.push("via".into());
            r.push(gw.into());
        }
        r.extend([
            "dev".into(),
            iface.into(),
            "table".into(),
            table.clone(),
            "proto".into(),
            "static".into(),
        ]);
        cmds.push(r);
        // `ip rule add to <dst> table <N> pref <P>`
        // Tagging: deterministic pref = 10000+table (see rule_priority).
        let _ = &tag;
        cmds.push(vec![
            "ip".into(),
            "rule".into(),
            "add".into(),
            "to".into(),
            route.dst.clone(),
            "table".into(),
            table.clone(),
            "pref".into(),
            pref.clone(),
        ]);
    }
    cmds
}

pub fn commands_for_clear(plan: &RoutingPlan) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    let pref = rule_priority(plan.table).to_string();
    let table = plan.table.to_string();

    for route in &plan.routes {
        cmds.push(vec![
            "ip".into(),
            "rule".into(),
            "del".into(),
            "to".into(),
            route.dst.clone(),
            "table".into(),
            table.clone(),
            "pref".into(),
            pref.clone(),
        ]);
        cmds.push(vec![
            "ip".into(),
            "route".into(),
            "del".into(),
            route.dst.clone(),
            "table".into(),
            table.clone(),
        ]);
    }
    cmds
}

pub fn execute_commands(
    runner: &dyn CommandRunner,
    commands: &[Vec<String>],
    dry_run: bool,
    warnings: Vec<String>,
) -> VpnSwitchResult<ApplyReport> {
    let rendered: Vec<String> = commands
        .iter()
        .map(|c| c.join(" "))
        .collect();

    if dry_run {
        return Ok(ApplyReport {
            dry_run: true,
            commands: rendered,
            warnings,
        });
    }

    let outs = runner.run_batch(commands)?;
    for (cmd, out) in commands.iter().zip(outs.iter()) {
        let argv: Vec<&str> = cmd.iter().map(String::as_str).collect();
        if ip_netlink_effectively_ok(out.status, &out.stderr, &argv) {
            continue;
        }
        let msg = out.stderr.trim();
        let kind = if msg.contains("Operation not permitted")
            || msg.contains("permission")
            || out.status == 2
        {
            ErrorKind::Privilege
        } else {
            ErrorKind::Generic
        };
        return Err(VpnSwitchError::new(
            kind,
            format!("`{}` failed: {msg}", cmd.join(" ")),
        )
        .with_hint("try pkexec/sudo or configure passwordless netadmin helper"));
    }

    Ok(ApplyReport {
        dry_run: false,
        commands: rendered,
        warnings,
    })
}

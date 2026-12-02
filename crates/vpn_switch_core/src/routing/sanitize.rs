use crate::error::VpnSwitchResult;
use crate::process::CommandRunner;

use super::apply::{execute_commands, ApplyReport};

/// Detect default routes via `iface` and delete them from main table (best-effort).
pub fn sanitize_default_route(
    runner: &dyn CommandRunner,
    iface: &str,
    dry_run: bool,
) -> VpnSwitchResult<ApplyReport> {
    let out = runner.run("ip", &["route", "show"])?;
    let cmds = default_route_del_commands(&out.stdout, iface);
    execute_commands(runner, &cmds, dry_run, Vec::new())
}

pub fn default_route_del_commands(ip_route_show: &str, iface: &str) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    for line in ip_route_show.lines() {
        let line = line.trim();
        if !is_full_tunnel_hijack(line, iface) {
            continue;
        }
        // `ip route del <line…>` — reconstruct from the show line
        let mut parts: Vec<String> = vec!["ip".into(), "route".into(), "del".into()];
        parts.extend(line.split_whitespace().map(str::to_string));
        cmds.push(parts);
    }
    cmds
}

/// `default` or the common OpenVPN/AnyConnect `/1` pair that steals all traffic.
fn is_full_tunnel_hijack(line: &str, iface: &str) -> bool {
    if !line.contains(&format!("dev {iface}")) {
        return false;
    }
    line.starts_with("default ")
        || line.starts_with("0.0.0.0/1 ")
        || line.starts_with("128.0.0.0/1 ")
        || line.starts_with("::/1 ")
        || line.starts_with("8000::/1 ")
}

pub fn has_default_via_iface(ip_route_show: &str, iface: &str) -> bool {
    ip_route_show
        .lines()
        .any(|line| is_full_tunnel_hijack(line.trim(), iface))
}

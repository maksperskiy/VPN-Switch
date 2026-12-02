use serde::Serialize;

use crate::error::VpnSwitchResult;
use crate::process::CommandRunner;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClientRoute {
    /// Destination prefix or host (first token of the route line).
    pub dst: String,
    pub via: Option<String>,
    pub iface: String,
    /// Original `ip route show` line (trimmed).
    pub raw: String,
}

/// List non-hijack routes in main table that use `iface` (VPN-client pushed).
pub fn list_iface_routes(
    runner: &dyn CommandRunner,
    iface: &str,
) -> VpnSwitchResult<Vec<ClientRoute>> {
    let out = runner.run("ip", &["route", "show"])?;
    Ok(parse_iface_routes(&out.stdout, iface))
}

pub fn parse_iface_routes(ip_route_show: &str, iface: &str) -> Vec<ClientRoute> {
    let mut routes = Vec::new();
    let needle = format!("dev {iface}");
    for line in ip_route_show.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if !line.contains(&needle) {
            continue;
        }
        // Skip full-tunnel hijacks (handled by sanitizer).
        if line.starts_with("default ")
            || line.starts_with("0.0.0.0/1 ")
            || line.starts_with("128.0.0.0/1 ")
            || line.starts_with("::/1 ")
            || line.starts_with("8000::/1 ")
        {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(dst) = parts.next() else {
            continue;
        };
        let mut via = None;
        let mut tokens = line.split_whitespace();
        while let Some(t) = tokens.next() {
            if t == "via" {
                via = tokens.next().map(str::to_string);
                break;
            }
        }
        routes.push(ClientRoute {
            dst: dst.to_string(),
            via,
            iface: iface.to_string(),
            raw: line.to_string(),
        });
    }
    routes
}

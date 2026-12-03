use std::collections::HashMap;

use serde::Serialize;

use crate::error::VpnSwitchResult;
use crate::process::CommandRunner;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LanMedia {
    Ethernet,
    Wifi,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PathHop {
    Lan { iface: String, media: LanMedia },
    Vpn { vpn_id: String, iface: String },
    Other { iface: String },
}

impl PathHop {
    pub fn label(&self) -> String {
        match self {
            PathHop::Lan { iface, media } => match media {
                LanMedia::Wifi => format!("Wi-Fi ({iface})"),
                LanMedia::Ethernet => format!("LAN ({iface})"),
                LanMedia::Unknown => format!("LAN ({iface})"),
            },
            PathHop::Vpn { vpn_id, iface } => format!("{vpn_id} ({iface})"),
            PathHop::Other { iface } => iface.clone(),
        }
    }

    pub fn is_wifi(&self) -> bool {
        matches!(
            self,
            PathHop::Lan {
                media: LanMedia::Wifi,
                ..
            }
        )
    }

    pub fn is_ethernet(&self) -> bool {
        matches!(
            self,
            PathHop::Lan {
                media: LanMedia::Ethernet | LanMedia::Unknown,
                ..
            }
        )
    }
}

/// Map remote destination to path hop using `ip route get`.
pub fn attribute_dst(
    runner: &dyn CommandRunner,
    dst: &str,
    vpn_ifaces: &HashMap<String, String>, // iface -> vpn_id
    lan_ifaces: &[String],
) -> VpnSwitchResult<PathHop> {
    let out = runner.run("ip", &["route", "get", dst])?;
    let iface = parse_route_get_dev(&out.stdout).unwrap_or_else(|| "unknown".into());
    Ok(classify_iface(&iface, vpn_ifaces, lan_ifaces))
}

pub fn classify_iface(
    iface: &str,
    vpn_ifaces: &HashMap<String, String>,
    lan_ifaces: &[String],
) -> PathHop {
    if let Some(vpn_id) = vpn_ifaces.get(iface) {
        return PathHop::Vpn {
            vpn_id: vpn_id.clone(),
            iface: iface.to_string(),
        };
    }
    if lan_ifaces.iter().any(|i| i == iface)
        || iface.starts_with("en")
        || iface.starts_with("eth")
        || iface.starts_with("wl")
        || iface.starts_with("br")
    {
        // Prefer Lan for underlay; bridges often host docker — still "other LAN-ish".
        if iface.starts_with("br") || iface.starts_with("docker") || iface.starts_with("veth") {
            return PathHop::Other {
                iface: iface.to_string(),
            };
        }
        let media = if iface.starts_with("wl") {
            LanMedia::Wifi
        } else if iface.starts_with("en") || iface.starts_with("eth") || iface.starts_with("em") {
            LanMedia::Ethernet
        } else {
            LanMedia::Unknown
        };
        return PathHop::Lan {
            iface: iface.to_string(),
            media,
        };
    }
    PathHop::Other {
        iface: iface.to_string(),
    }
}

/// Parse `dev X` from `ip route get` stdout.
pub fn parse_route_get_dev(stdout: &str) -> Option<String> {
    let line = stdout.lines().next()?.trim();
    let mut parts = line.split_whitespace();
    while let Some(tok) = parts.next() {
        if tok == "dev" {
            return parts.next().map(str::to_string);
        }
    }
    None
}

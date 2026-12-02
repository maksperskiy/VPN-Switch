use crate::config::{Source, Vpn};
use crate::error::{ErrorKind, VpnSwitchError, VpnSwitchResult};
use crate::process::CommandRunner;

use super::traits::{DiscoveredVpn, ProviderStatus, VpnProvider};

/// Real VPN profile types only. Bare `tun`/`tap` NM stubs (e.g. `tun0`, `cscotun0`)
/// are interface leftovers from clients — never sync them as separate VPNs.
const VPN_TYPES: &[&str] = &["vpn", "wireguard"];

pub struct NetworkManagerProvider<'a> {
    pub runner: &'a dyn CommandRunner,
}

impl<'a> NetworkManagerProvider<'a> {
    pub fn new(runner: &'a dyn CommandRunner) -> Self {
        Self { runner }
    }

    fn list_connections(&self) -> VpnSwitchResult<Vec<NmRow>> {
        let out = self.runner.run(
            "nmcli",
            &["-t", "-f", "NAME,UUID,TYPE,DEVICE", "connection", "show"],
        )?;
        if !out.success() {
            return Err(VpnSwitchError::new(
                ErrorKind::Generic,
                format!("nmcli connection show failed: {}", out.stderr.trim()),
            ));
        }
        Ok(parse_nmcli_connections(&out.stdout))
    }

    fn row_for_vpn(&self, vpn: &Vpn) -> VpnSwitchResult<NmRow> {
        let name = vpn.nm_connection.as_deref().ok_or_else(|| {
            VpnSwitchError::validation(format!(
                "vpn '{}': nm_connection required",
                vpn.id
            ))
            .with_vpn(&vpn.id)
        })?;
        let rows = self.list_connections()?;
        rows.into_iter()
            .find(|r| r.name == name || r.uuid == name)
            .ok_or_else(|| {
                VpnSwitchError::new(
                    ErrorKind::NotFound,
                    format!("NM connection '{name}' not found"),
                )
                .with_vpn(&vpn.id)
            })
    }
}

impl VpnProvider for NetworkManagerProvider<'_> {
    fn source(&self) -> Source {
        Source::NetworkManager
    }

    fn discover(&self) -> VpnSwitchResult<Vec<DiscoveredVpn>> {
        let rows = self.list_connections()?;
        Ok(rows
            .into_iter()
            .filter(|r| is_vpn_type(&r.conn_type))
            .map(|r| DiscoveredVpn {
                name: r.name,
                uuid: Some(r.uuid),
                conn_type: r.conn_type,
                source: Source::NetworkManager,
            })
            .collect())
    }

    fn connect(&self, vpn: &Vpn) -> VpnSwitchResult<()> {
        let name = required_nm(vpn)?;
        // Prevent NM/OpenVPN from installing a default route that steals all
        // traffic — vpn-switch owns split routes via policy routing.
        let modify = self.runner.run(
            "nmcli",
            &[
                "connection",
                "modify",
                "id",
                name,
                "ipv4.never-default",
                "yes",
                "ipv6.never-default",
                "yes",
            ],
        )?;
        if !modify.success() {
            let msg = modify.stderr.trim();
            let kind = if looks_like_permission(msg) {
                ErrorKind::Privilege
            } else {
                ErrorKind::Generic
            };
            return Err(VpnSwitchError::new(
                kind,
                format!("nmcli never-default modify failed: {msg}"),
            )
            .with_vpn(&vpn.id)
            .with_hint("cannot enable split-tunnel never-default; refusing to connect"));
        }
        let out = self
            .runner
            .run("nmcli", &["connection", "up", "id", name])?;
        if !out.success() {
            let msg = out.stderr.trim();
            let kind = if looks_like_auth(msg) {
                ErrorKind::ProviderAuth
            } else if looks_like_permission(msg) {
                ErrorKind::Privilege
            } else {
                ErrorKind::Generic
            };
            return Err(VpnSwitchError::new(
                kind,
                format!("nmcli up failed: {msg}"),
            )
            .with_vpn(&vpn.id));
        }
        Ok(())
    }

    fn disconnect(&self, vpn: &Vpn) -> VpnSwitchResult<()> {
        let name = required_nm(vpn)?;
        let out = self
            .runner
            .run("nmcli", &["connection", "down", "id", name])?;
        if !out.success() {
            return Err(VpnSwitchError::new(
                ErrorKind::Generic,
                format!("nmcli down failed: {}", out.stderr.trim()),
            )
            .with_vpn(&vpn.id));
        }
        Ok(())
    }

    fn status(&self, vpn: &Vpn) -> VpnSwitchResult<ProviderStatus> {
        match self.row_for_vpn(vpn) {
            Ok(row) => {
                if row.device.is_empty() || row.device == "--" {
                    Ok(ProviderStatus::Disconnected)
                } else {
                    Ok(ProviderStatus::Connected)
                }
            }
            Err(e) if e.kind == ErrorKind::NotFound => Ok(ProviderStatus::Disconnected),
            Err(e) => Err(e),
        }
    }

    fn iface(&self, vpn: &Vpn) -> VpnSwitchResult<Option<String>> {
        match self.row_for_vpn(vpn) {
            Ok(row) => {
                if row.device.is_empty() || row.device == "--" {
                    return Ok(None);
                }
                // NM often reports the underlay (eth/wlan) for OpenVPN while the
                // real tunnel is tunN — resolve via connection IPv4 address.
                if is_tunnel_iface(&row.device) {
                    return Ok(Some(row.device));
                }
                if let Some(tun) = self.iface_from_connection_addrs(vpn)? {
                    return Ok(Some(tun));
                }
                Ok(Some(row.device))
            }
            Err(e) if e.kind == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl NetworkManagerProvider<'_> {
    fn iface_from_connection_addrs(&self, vpn: &Vpn) -> VpnSwitchResult<Option<String>> {
        let name = required_nm(vpn)?;
        let out = self.runner.run(
            "nmcli",
            &["-g", "IP4.ADDRESS", "connection", "show", "id", name],
        )?;
        if !out.success() {
            return Ok(None);
        }
        let addrs: Vec<String> = out
            .stdout
            .lines()
            .flat_map(|l| l.split('|'))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.split('/').next().unwrap_or(s).to_string())
            .collect();
        if addrs.is_empty() {
            return Ok(None);
        }
        let link = self.runner.run("ip", &["-o", "addr", "show"])?;
        Ok(iface_owning_addrs(&link.stdout, &addrs))
    }
}

#[derive(Debug, Clone)]
struct NmRow {
    name: String,
    uuid: String,
    conn_type: String,
    device: String,
}

fn parse_nmcli_connections(stdout: &str) -> Vec<NmRow> {
    stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|line| {
            let parts: Vec<&str> = line.splitn(4, ':').collect();
            if parts.len() < 4 {
                return None;
            }
            Some(NmRow {
                name: unescape_nm(parts[0]),
                uuid: parts[1].to_string(),
                conn_type: parts[2].to_string(),
                device: parts[3].to_string(),
            })
        })
        .collect()
}

fn unescape_nm(s: &str) -> String {
    s.replace("\\:", ":")
}

fn is_vpn_type(t: &str) -> bool {
    let t = t.to_ascii_lowercase();
    // Exact match on known types, or anything with "vpn" — but never bare tun/tap.
    if t == "tun" || t == "tap" {
        return false;
    }
    VPN_TYPES.iter().any(|v| t == *v) || t.contains("vpn")
}

fn is_tunnel_iface(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("tun")
        || n.starts_with("tap")
        || n.starts_with("cscotun")
        || n.starts_with("wg")
        || n.starts_with("utun")
}

/// Pick tunnel iface that owns one of the given IPv4 addresses (`ip -o addr show`).
pub fn iface_owning_addrs(ip_addr_out: &str, addrs: &[String]) -> Option<String> {
    let mut fallback = None;
    for line in ip_addr_out.lines() {
        // `2: tun0    inet 192.168.71.188/24 …`
        let mut parts = line.split_whitespace();
        let _idx = parts.next()?;
        let iface = parts.next()?.trim_end_matches(':').to_string();
        let line_has_addr = addrs.iter().any(|a| line.contains(a));
        if !line_has_addr {
            continue;
        }
        if is_tunnel_iface(&iface) {
            return Some(iface);
        }
        if fallback.is_none() {
            fallback = Some(iface);
        }
    }
    fallback
}

fn required_nm(vpn: &Vpn) -> VpnSwitchResult<&str> {
    vpn.nm_connection
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            VpnSwitchError::validation(format!("vpn '{}': nm_connection required", vpn.id))
                .with_vpn(&vpn.id)
        })
}

fn looks_like_auth(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    m.contains("secret") || m.contains("password") || m.contains("auth")
}

fn looks_like_permission(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    m.contains("permission") || m.contains("not authorized") || m.contains("polkit")
}

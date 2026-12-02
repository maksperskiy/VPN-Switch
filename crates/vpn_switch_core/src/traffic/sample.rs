use crate::error::VpnSwitchResult;
use crate::process::CommandRunner;

use super::app_label::{parse_ss_users, resolve_process};
use super::types::{FlowProto, SocketFlow};

/// Sample established TCP (and optionally UDP) sockets via `ss` (with `-p` for apps).
pub fn sample_sockets(runner: &dyn CommandRunner) -> VpnSwitchResult<Vec<SocketFlow>> {
    let mut out = Vec::new();
    let tcp = runner.run("ss", &["-H", "-tanp", "state", "established"])?;
    if tcp.success() {
        out.extend(parse_ss_output(&tcp.stdout, FlowProto::Tcp));
    } else {
        // Fallback without -p (busybox / restricted).
        let tcp = runner.run("ss", &["-H", "-tan", "state", "established"])?;
        if tcp.success() {
            out.extend(parse_ss_output(&tcp.stdout, FlowProto::Tcp));
        }
    }
    let udp = runner.run("ss", &["-H", "-uanp"])?;
    if udp.success() {
        out.extend(
            parse_ss_output(&udp.stdout, FlowProto::Udp)
                .into_iter()
                .filter(|f| f.remote_port != 0 && f.remote_ip != "0.0.0.0" && f.remote_ip != "*"),
        );
    } else {
        let udp = runner.run("ss", &["-H", "-uan"])?;
        if udp.success() {
            out.extend(
                parse_ss_output(&udp.stdout, FlowProto::Udp)
                    .into_iter()
                    .filter(|f| {
                        f.remote_port != 0 && f.remote_ip != "0.0.0.0" && f.remote_ip != "*"
                    }),
            );
        }
    }
    Ok(out)
}

/// Parse `ss -H` lines. Supports:
/// - `0 0 10.0.0.1:1234 1.2.3.4:443`
/// - `ESTAB 0 0 10.0.0.1:1234 1.2.3.4:443 users:(("firefox",pid=1,fd=2))`
pub fn parse_ss_output(stdout: &str, proto: FlowProto) -> Vec<SocketFlow> {
    let mut flows = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let (local, remote, users) = if parts
            .last()
            .is_some_and(|t| t.starts_with("users:"))
        {
            if parts.len() < 3 {
                continue;
            }
            (
                parts[parts.len() - 3],
                parts[parts.len() - 2],
                parts.last().copied(),
            )
        } else {
            (parts[parts.len() - 2], parts[parts.len() - 1], None)
        };
        let Some((lip, lport)) = split_peer(local) else {
            continue;
        };
        let Some((rip, rport)) = split_peer(remote) else {
            continue;
        };
        if rip == "*" || rip == "0.0.0.0" || rip == "::" || rip == "[::]" {
            continue;
        }
        if is_loopback(&rip) && is_loopback(&lip) {
            continue;
        }

        let mut pid = None;
        let mut exe = None;
        let mut app_label = None;
        if let Some(u) = users {
            if let Some((comm, p)) = parse_ss_users(u) {
                pid = Some(p);
                let (e, label) = resolve_process(p, Some(&comm));
                exe = e;
                app_label = label.or(Some(comm));
            }
        }

        flows.push(SocketFlow {
            proto,
            remote_ip: rip,
            remote_port: rport,
            local_ip: lip,
            local_port: lport,
            pid,
            exe,
            app_label,
        });
    }
    flows
}

fn split_peer(s: &str) -> Option<(String, u16)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (addr, port) = rest.split_once("]:")?;
        let port: u16 = port.parse().ok()?;
        return Some((addr.to_string(), port));
    }
    let (addr, port) = s.rsplit_once(':')?;
    if addr.is_empty() || addr == "*" {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    Some((addr.to_string(), port))
}

fn is_loopback(ip: &str) -> bool {
    ip == "127.0.0.1" || ip == "::1" || ip.starts_with("127.")
}

use crate::error::{ErrorKind, VpnSwitchError, VpnSwitchResult};

/// Validate argv for privileged helper. `args[0]` must be `ip`.
///
/// Allowed:
/// - `ip route replace|del <dst> …`
/// - `ip route show` (optional)
/// - `ip rule add|del …`
/// - `ip rule list`
/// - `ip -o link show`
pub fn validate_ip_argv(args: &[&str]) -> VpnSwitchResult<()> {
    if args.is_empty() || args[0] != "ip" {
        return Err(deny("only the `ip` program is allowed"));
    }
    for a in args {
        if a.is_empty() || a.contains('\0') || a.contains('\n') || a.contains(';') || a.contains('|')
            || a.contains('&') || a.contains('`') || a.contains('$') || a.contains('>') || a.contains('<')
        {
            return Err(deny(format!("forbidden character in argument: {a:?}")));
        }
    }

    match args.get(1).copied() {
        Some("route") => validate_route(&args[2..]),
        Some("rule") => validate_rule(&args[2..]),
        Some("-o") => {
            // `ip -o link show`
            if args.get(2) == Some(&"link") && args.get(3) == Some(&"show") && args.len() == 4 {
                Ok(())
            } else {
                Err(deny("only `ip -o link show` is allowed for -o"))
            }
        }
        Some(other) => Err(deny(format!("subcommand `{other}` not allowed"))),
        None => Err(deny("missing ip subcommand")),
    }
}

fn validate_route(rest: &[&str]) -> VpnSwitchResult<()> {
    let Some(op) = rest.first().copied() else {
        return Err(deny("ip route: missing operation"));
    };
    match op {
        "show" => {
            if rest.len() == 1 {
                Ok(())
            } else {
                Err(deny("ip route show takes no extra args in helper"))
            }
        }
        "replace" | "del" => {
            if rest.len() < 2 {
                return Err(deny("ip route replace/del needs destination"));
            }
            let dst = rest[1];
            if !is_safe_dst(dst) && dst != "default" {
                return Err(deny(format!("unsafe destination: {dst}")));
            }
            // Allow only known tokens after dst
            let mut i = 2;
            while i < rest.len() {
                match rest[i] {
                    "dev" => {
                        let iface = rest.get(i + 1).ok_or_else(|| deny("dev needs iface"))?;
                        if !is_safe_iface(iface) {
                            return Err(deny(format!("unsafe iface: {iface}")));
                        }
                        i += 2;
                    }
                    "table" | "pref" | "metric" | "protocol" | "via" | "scope" | "proto" => {
                        let val = rest.get(i + 1).ok_or_else(|| deny(format!("{} needs value", rest[i])))?;
                        match rest[i] {
                            "table" | "pref" | "metric" => {
                                if !is_u32(val) {
                                    return Err(deny(format!("bad numeric {}: {val}", rest[i])));
                                }
                            }
                            "protocol" | "proto" => {
                                if *val != "vpn-switch" && *val != "static" && *val != "dhcp" && *val != "kernel"
                                {
                                    // still allow deleting lines that include proto dhcp etc from sanitizer
                                    if !is_safe_token(val) {
                                        return Err(deny(format!("bad protocol: {val}")));
                                    }
                                }
                            }
                            "via" => {
                                if !is_safe_dst(val) {
                                    return Err(deny(format!("bad via: {val}")));
                                }
                            }
                            "scope" => {
                                if !matches!(*val, "link" | "host" | "global" | "universe") {
                                    return Err(deny(format!("bad scope: {val}")));
                                }
                            }
                            _ => {}
                        }
                        i += 2;
                    }
                    other => {
                        // sanitizer may pass full `default via X dev Y proto Z` tokens already parsed;
                        // reject unknown bare tokens
                        return Err(deny(format!("unexpected route token: {other}")));
                    }
                }
            }
            Ok(())
        }
        other => Err(deny(format!("ip route op `{other}` not allowed"))),
    }
}

fn validate_rule(rest: &[&str]) -> VpnSwitchResult<()> {
    let Some(op) = rest.first().copied() else {
        return Err(deny("ip rule: missing operation"));
    };
    match op {
        "list" => {
            if rest.len() == 1 {
                Ok(())
            } else {
                Err(deny("ip rule list takes no args"))
            }
        }
        "add" | "del" => {
            // expect: to <dst> table <n> pref <n>
            if rest.len() != 7 {
                return Err(deny(
                    "ip rule add/del must be: to <dst> table <n> pref <n>",
                ));
            }
            if rest[1] != "to" || rest[3] != "table" || rest[5] != "pref" {
                return Err(deny("ip rule add/del argument order invalid"));
            }
            if !is_safe_dst(rest[2]) {
                return Err(deny(format!("unsafe rule dst: {}", rest[2])));
            }
            if !is_u32(rest[4]) || !is_u32(rest[6]) {
                return Err(deny("table/pref must be integers"));
            }
            Ok(())
        }
        other => Err(deny(format!("ip rule op `{other}` not allowed"))),
    }
}

fn is_safe_dst(s: &str) -> bool {
    // IPv4/IPv6/CIDR — conservative charset
    !s.is_empty()
        && s.len() <= 64
        && s
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':' || c == '/')
}

fn is_safe_iface(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 16
        && s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

fn is_safe_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

fn is_u32(s: &str) -> bool {
    s.parse::<u32>().is_ok()
}

fn deny(msg: impl Into<String>) -> VpnSwitchError {
    VpnSwitchError::new(ErrorKind::Validation, msg.into())
        .with_hint("vpn-switch-priv only allows whitelisted ip route/rule forms")
}

/// Resolve the `ip` binary path used by the helper.
pub fn resolve_ip_bin() -> &'static str {
    for p in ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"] {
        if std::path::Path::new(p).exists() {
            return p;
        }
    }
    "ip"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_route_replace() {
        validate_ip_argv(&[
            "ip", "route", "replace", "10.0.0.0/8", "dev", "tun0", "table", "100", "proto",
            "static",
        ])
        .unwrap();
    }

    #[test]
    fn allows_rule_add() {
        validate_ip_argv(&[
            "ip", "rule", "add", "to", "10.0.0.0/8", "table", "100", "pref", "10100",
        ])
        .unwrap();
    }

    #[test]
    fn rejects_shell_metachar() {
        assert!(validate_ip_argv(&["ip", "route", "show", ";", "rm", "-rf"]).is_err());
    }

    #[test]
    fn rejects_arbitrary_program() {
        assert!(validate_ip_argv(&["bash", "-c", "id"]).is_err());
    }

    #[test]
    fn rejects_nmcli() {
        assert!(validate_ip_argv(&["nmcli", "connection", "up", "x"]).is_err());
    }

    #[test]
    fn allows_default_del_shape_via_tokens() {
        // sanitizer builds: ip route del default via X dev Y — need allow via+dev after default
        validate_ip_argv(&[
            "ip", "route", "del", "default", "via", "10.0.0.1", "dev", "tun0",
        ])
        .unwrap();
    }
}

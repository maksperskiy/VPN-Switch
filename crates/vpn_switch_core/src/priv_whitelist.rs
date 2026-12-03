use crate::error::{ErrorKind, VpnSwitchError, VpnSwitchResult};

/// Validate argv for privileged helper.
///
/// Allowed:
/// - `ip route replace|del <dst> …`
/// - `ip route show`
/// - `ip rule add|del to <dst> table <n> pref <n>`
/// - `ip rule add|del fwmark <n> table <n> pref <n>`
/// - `ip rule list`
/// - `ip -o link show`
/// - `cgroup ensure <target_id>`
/// - `cgroup move <target_id> <pid>`
/// - `cgroup evacuate <target_id> <pid>`
/// - `apps ensure <target_id> <table> <fwmark> <pref>`
/// - `apps clear <target_id> <table> <fwmark> <pref>`
pub fn validate_priv_argv(args: &[&str]) -> VpnSwitchResult<()> {
    if args.is_empty() {
        return Err(deny("empty privileged argv"));
    }
    for a in args {
        if a.is_empty()
            || a.contains('\0')
            || a.contains('\n')
            || a.contains(';')
            || a.contains('|')
            || a.contains('&')
            || a.contains('`')
            || a.contains('$')
            || a.contains('>')
            || a.contains('<')
        {
            return Err(deny(format!("forbidden character in argument: {a:?}")));
        }
    }

    match args[0] {
        "ip" => validate_ip_body(&args[1..]),
        "cgroup" => validate_cgroup(&args[1..]),
        "apps" => validate_apps(&args[1..]),
        other => Err(deny(format!("program `{other}` not allowed"))),
    }
}

/// Backward-compatible alias: requires `args[0] == "ip"`.
pub fn validate_ip_argv(args: &[&str]) -> VpnSwitchResult<()> {
    if args.first().copied() != Some("ip") {
        return Err(deny("only the `ip` program is allowed"));
    }
    validate_priv_argv(args)
}

fn validate_ip_body(args: &[&str]) -> VpnSwitchResult<()> {
    match args.first().copied() {
        Some("route") => validate_route(&args[1..]),
        Some("rule") => validate_rule(&args[1..]),
        Some("-o") => {
            if args.get(1) == Some(&"link") && args.get(2) == Some(&"show") && args.len() == 3 {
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
                        let val = rest
                            .get(i + 1)
                            .ok_or_else(|| deny(format!("{} needs value", rest[i])))?;
                        match rest[i] {
                            "table" | "pref" | "metric" => {
                                if !is_u32(val) {
                                    return Err(deny(format!("bad numeric {}: {val}", rest[i])));
                                }
                            }
                            "protocol" | "proto" => {
                                if *val != "vpn-switch"
                                    && *val != "static"
                                    && *val != "dhcp"
                                    && *val != "kernel"
                                    && !is_safe_token(val)
                                {
                                    return Err(deny(format!("bad protocol: {val}")));
                                }
                            }
                            "via" => {
                                if !is_safe_dst(val) {
                                    return Err(deny(format!("bad via: {val}")));
                                }
                            }
                            "scope" if !matches!(*val, "link" | "host" | "global" | "universe") => {
                                return Err(deny(format!("bad scope: {val}")));
                            }
                            "scope" => {}
                            _ => {}
                        }
                        i += 2;
                    }
                    other => {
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
            // to <dst> table <n> pref <n>  OR  fwmark <n> table <n> pref <n>
            if rest.len() != 7 {
                return Err(deny(
                    "ip rule add/del must be: to <dst>|fwmark <n> table <n> pref <n>",
                ));
            }
            match rest[1] {
                "to" => {
                    if rest[3] != "table" || rest[5] != "pref" {
                        return Err(deny("ip rule to… argument order invalid"));
                    }
                    if !is_safe_dst(rest[2]) {
                        return Err(deny(format!("unsafe rule dst: {}", rest[2])));
                    }
                }
                "fwmark" => {
                    if rest[3] != "table" || rest[5] != "pref" {
                        return Err(deny("ip rule fwmark… argument order invalid"));
                    }
                    if !is_fwmark(rest[2]) {
                        return Err(deny(format!("bad fwmark: {}", rest[2])));
                    }
                }
                other => {
                    return Err(deny(format!(
                        "ip rule selector `{other}` not allowed (to|fwmark)"
                    )));
                }
            }
            if !is_u32(rest[4]) || !is_u32(rest[6]) {
                return Err(deny("table/pref must be integers"));
            }
            Ok(())
        }
        other => Err(deny(format!("ip rule op `{other}` not allowed"))),
    }
}

fn validate_cgroup(rest: &[&str]) -> VpnSwitchResult<()> {
    match rest.first().copied() {
        Some("ensure") if rest.len() == 2 => {
            if !is_safe_id(rest[1]) {
                return Err(deny(format!("unsafe cgroup target id: {}", rest[1])));
            }
            Ok(())
        }
        Some("move") | Some("evacuate") if rest.len() == 3 => {
            if !is_safe_id(rest[1]) {
                return Err(deny(format!("unsafe cgroup target id: {}", rest[1])));
            }
            if !is_u32(rest[2]) {
                return Err(deny(format!("bad pid: {}", rest[2])));
            }
            Ok(())
        }
        _ => Err(deny(
            "cgroup must be: ensure <id> | move <id> <pid> | evacuate <id> <pid>",
        )),
    }
}

fn validate_apps(rest: &[&str]) -> VpnSwitchResult<()> {
    match rest.first().copied() {
        Some("flush") if rest.len() == 1 => Ok(()),
        Some("ensure") | Some("clear") if rest.len() == 5 => {
            if !is_safe_id(rest[1]) {
                return Err(deny(format!("unsafe apps target id: {}", rest[1])));
            }
            if !is_u32(rest[2]) || !is_fwmark(rest[3]) || !is_u32(rest[4]) {
                return Err(deny("apps ensure/clear needs <id> <table> <fwmark> <pref>"));
            }
            Ok(())
        }
        _ => Err(deny(
            "apps must be: flush | ensure|clear <id> <table> <fwmark> <pref>",
        )),
    }
}

fn is_safe_dst(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':' || c == '/')
}

fn is_safe_iface(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 16
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

fn is_safe_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

fn is_safe_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn is_u32(s: &str) -> bool {
    s.parse::<u32>().is_ok()
}

fn is_fwmark(s: &str) -> bool {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).is_ok();
    }
    s.parse::<u32>().is_ok()
}

fn deny(msg: impl Into<String>) -> VpnSwitchError {
    VpnSwitchError::new(ErrorKind::Validation, msg.into())
        .with_hint("vpn-switch-priv only allows whitelisted ip/cgroup/apps forms")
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

pub fn resolve_nft_bin() -> &'static str {
    for p in ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"] {
        if std::path::Path::new(p).exists() {
            return p;
        }
    }
    "nft"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_route_replace() {
        validate_ip_argv(&[
            "ip",
            "route",
            "replace",
            "10.0.0.0/8",
            "dev",
            "tun0",
            "table",
            "100",
            "proto",
            "static",
        ])
        .unwrap();
    }

    #[test]
    fn allows_rule_add() {
        validate_ip_argv(&[
            "ip",
            "rule",
            "add",
            "to",
            "10.0.0.0/8",
            "table",
            "100",
            "pref",
            "10100",
        ])
        .unwrap();
    }

    #[test]
    fn allows_fwmark_rule() {
        validate_priv_argv(&[
            "ip", "rule", "add", "fwmark", "30259", "table", "51", "pref", "9051",
        ])
        .unwrap();
        validate_priv_argv(&[
            "ip", "rule", "add", "fwmark", "0x7633", "table", "51", "pref", "9051",
        ])
        .unwrap();
    }

    #[test]
    fn allows_cgroup_and_apps() {
        validate_priv_argv(&["cgroup", "ensure", "wifi"]).unwrap();
        validate_priv_argv(&["cgroup", "move", "wifi", "1234"]).unwrap();
        validate_priv_argv(&["apps", "ensure", "wifi", "51", "30259", "9051"]).unwrap();
        validate_priv_argv(&["apps", "clear", "wifi", "51", "30259", "9051"]).unwrap();
        validate_priv_argv(&["apps", "flush"]).unwrap();
    }

    #[test]
    fn rejects_shell_metachar() {
        assert!(validate_ip_argv(&["ip", "route", "show", ";", "rm", "-rf"]).is_err());
    }

    #[test]
    fn rejects_arbitrary_program() {
        assert!(validate_priv_argv(&["bash", "-c", "id"]).is_err());
    }

    #[test]
    fn rejects_nmcli() {
        assert!(validate_ip_argv(&["nmcli", "connection", "up", "x"]).is_err());
    }

    #[test]
    fn allows_default_del_shape_via_tokens() {
        validate_ip_argv(&[
            "ip", "route", "del", "default", "via", "10.0.0.1", "dev", "tun0",
        ])
        .unwrap();
    }
}

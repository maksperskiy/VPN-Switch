use std::path::Path;

use serde::Serialize;

use crate::config::{validate_config, Config};
use crate::error::VpnSwitchResult;
use crate::priv_runner::discover_helper_path;
use crate::process::CommandRunner;
use crate::routing::{build_plan, collect_domain_entries, resolve_domains};

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub checks: Vec<DoctorCheck>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub id: String,
    pub ok: bool,
    pub detail: String,
}

pub fn run_doctor(config: &Config, runner: &dyn CommandRunner) -> VpnSwitchResult<DoctorReport> {
    let mut checks = Vec::new();

    match validate_config(config) {
        Ok(()) => checks.push(DoctorCheck {
            id: "config".into(),
            ok: true,
            detail: "config ok".into(),
        }),
        Err(e) => checks.push(DoctorCheck {
            id: "config".into(),
            ok: false,
            detail: e.message,
        }),
    }

    checks.push(bin_check(runner, "nmcli"));
    checks.push(bin_check(runner, "ip"));
    checks.push(bin_check(runner, "pkexec"));

    let helper = discover_helper_path();
    checks.push(helper_check(&helper));

    let domains = collect_domain_entries(config, None);
    let resolved = resolve_domains(&domains).unwrap_or_default();
    match build_plan(config, None, &resolved) {
        Ok(set) => {
            if set.warnings.is_empty() {
                checks.push(DoctorCheck {
                    id: "cidr_overlap".into(),
                    ok: true,
                    detail: "no overlaps detected".into(),
                });
            } else {
                checks.push(DoctorCheck {
                    id: "cidr_overlap".into(),
                    ok: false,
                    detail: set.warnings.join("; "),
                });
            }
        }
        Err(e) => checks.push(DoctorCheck {
            id: "cidr_overlap".into(),
            ok: false,
            detail: e.message,
        }),
    }

    let cap = runner.run("ip", &["rule", "list"]);
    match cap {
        Ok(out) if out.success() => checks.push(DoctorCheck {
            id: "cap_net_admin".into(),
            ok: true,
            detail: "ip rule list ok (apply may still need pkexec helper)".into(),
        }),
        Ok(out) => checks.push(DoctorCheck {
            id: "cap_net_admin".into(),
            ok: false,
            detail: format!("ip rule list failed: {}", out.stderr.trim()),
        }),
        Err(e) => checks.push(DoctorCheck {
            id: "cap_net_admin".into(),
            ok: false,
            detail: e.message,
        }),
    }

    // Helper presence is soft: apply can still work if user is root / CAP_NET_ADMIN
    let ok = checks
        .iter()
        .filter(|c| c.id != "vpn-switch-priv" && c.id != "pkexec")
        .all(|c| c.ok);
    Ok(DoctorReport { ok, checks })
}

fn helper_check(path: &Path) -> DoctorCheck {
    if path.exists() {
        DoctorCheck {
            id: "vpn-switch-priv".into(),
            ok: true,
            detail: path.display().to_string(),
        }
    } else {
        DoctorCheck {
            id: "vpn-switch-priv".into(),
            ok: false,
            detail: format!(
                "{} not found (set VPN_SWITCH_PRIV or install helper next to vpn-switch)",
                path.display()
            ),
        }
    }
}

fn bin_check(runner: &dyn CommandRunner, name: &str) -> DoctorCheck {
    match runner.run("sh", &["-c", &format!("command -v {name}")]) {
        Ok(out) if out.success() => DoctorCheck {
            id: name.into(),
            ok: true,
            detail: out.stdout.trim().to_string(),
        },
        Ok(_) => DoctorCheck {
            id: name.into(),
            ok: false,
            detail: format!("{name} not found in PATH"),
        },
        Err(e) => DoctorCheck {
            id: name.into(),
            ok: false,
            detail: e.message,
        },
    }
}

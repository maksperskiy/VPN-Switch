use std::path::Path;

use serde::Serialize;

use crate::config::{validate_config, Config, Source};
use crate::error::VpnSwitchResult;
use crate::priv_runner::discover_helper_path;
use crate::process::CommandRunner;
use crate::routing::{build_plan, collect_domain_entries, resolve_domains};
use crate::secrets::{secrets_path, secrets_read};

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

pub fn run_doctor(
    config: &Config,
    config_path: &Path,
    runner: &dyn CommandRunner,
) -> VpnSwitchResult<DoctorReport> {
    let mut checks = Vec::new();

    match validate_config(config) {
        Ok(()) => checks.push(DoctorCheck {
            id: "config".into(),
            ok: true,
            detail: format!("config ok ({})", config_path.display()),
        }),
        Err(e) => checks.push(DoctorCheck {
            id: "config".into(),
            ok: false,
            detail: e.message,
        }),
    }

    checks.push(bin_check(runner, "nmcli"));
    checks.push(bin_check(runner, "ip"));
    checks.push(bin_check(runner, "nft"));
    checks.push(bin_check(runner, "pkexec"));
    checks.push(cgroup_v2_check());
    checks.push(appsd_check());

    let helper = discover_helper_path();
    checks.push(helper_check(&helper));
    checks.push(polkit_policy_check());

    for vpn in &config.vpns {
        if vpn.source != Source::CiscoAnyconnect {
            continue;
        }
        if !vpn.enabled {
            continue;
        }
        checks.push(secrets_check(config_path, &vpn.id));
    }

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

    // Helper / pkexec / secrets / appsd are soft: apply can work as root; secrets are advisory.
    let soft = [
        "vpn-switch-priv",
        "pkexec",
        "polkit_policy",
        "nft",
        "cgroup_v2",
        "vpn-switch-appsd",
    ];
    let ok = checks
        .iter()
        .filter(|c| !soft.contains(&c.id.as_str()) && !c.id.starts_with("secrets:"))
        .all(|c| c.ok);
    Ok(DoctorReport { ok, checks })
}

fn cgroup_v2_check() -> DoctorCheck {
    let controllers = Path::new("/sys/fs/cgroup/cgroup.controllers");
    if controllers.exists() {
        DoctorCheck {
            id: "cgroup_v2".into(),
            ok: true,
            detail: "/sys/fs/cgroup (cgroup v2)".into(),
        }
    } else {
        DoctorCheck {
            id: "cgroup_v2".into(),
            ok: false,
            detail: "cgroup v2 not detected at /sys/fs/cgroup (required for app routing)".into(),
        }
    }
}

fn appsd_check() -> DoctorCheck {
    match std::process::Command::new("systemctl")
        .args(["--user", "is-active", "vpn-switch-appsd.service"])
        .output()
    {
        Ok(out) if out.status.success() => DoctorCheck {
            id: "vpn-switch-appsd".into(),
            ok: true,
            detail: "user unit active".into(),
        },
        Ok(out) => {
            let status = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if status.is_empty() {
                "user unit not active — systemctl --user enable --now vpn-switch-appsd".into()
            } else {
                format!("user unit status: {status}")
            };
            DoctorCheck {
                id: "vpn-switch-appsd".into(),
                ok: false,
                detail,
            }
        }
        Err(_) => DoctorCheck {
            id: "vpn-switch-appsd".into(),
            ok: false,
            detail: "systemctl --user not available".into(),
        },
    }
}

fn secrets_check(config_path: &Path, vpn_id: &str) -> DoctorCheck {
    let id = format!("secrets:{vpn_id}");
    let path = secrets_path(config_path, vpn_id);
    match secrets_read(config_path, vpn_id) {
        Ok(sec) => {
            let password_set = sec
                .password
                .as_ref()
                .map(|p| !p.is_empty())
                .unwrap_or(false);
            if password_set {
                DoctorCheck {
                    id,
                    ok: true,
                    detail: format!("password_set=true ({})", path.display()),
                }
            } else {
                DoctorCheck {
                    id,
                    ok: false,
                    detail: format!(
                        "password_set=false — run: vpn-switch vpn secrets set {vpn_id} --password-stdin"
                    ),
                }
            }
        }
        Err(e) => DoctorCheck {
            id,
            ok: false,
            detail: e.message,
        },
    }
}

fn polkit_policy_check() -> DoctorCheck {
    const CANDIDATES: &[&str] = &[
        "/usr/share/polkit-1/actions/org.vpn_switch.priv.policy",
        "/usr/local/share/polkit-1/actions/org.vpn_switch.priv.policy",
    ];
    for path in CANDIDATES {
        if Path::new(path).exists() {
            return DoctorCheck {
                id: "polkit_policy".into(),
                ok: true,
                detail: (*path).into(),
            };
        }
    }
    DoctorCheck {
        id: "polkit_policy".into(),
        ok: false,
        detail: "org.vpn_switch.priv.policy not found under /usr/share/polkit-1/actions (install .deb or packaging/polkit)".into(),
    }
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

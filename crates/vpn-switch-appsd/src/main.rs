//! User daemon: keep matching PIDs in cgroups and ensure fwmark/nft rules for app routes.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use clap::Parser;
use tracing::{debug, info, warn};
use vpn_switch_core::apps::classify_process;
use vpn_switch_core::config::load_config;
use vpn_switch_core::priv_runner::HybridRunner;
use vpn_switch_core::process::CommandRunner;
use vpn_switch_core::routing::{commands_for_app_clear, AppTargetPlan};

#[derive(Debug, Parser)]
#[command(
    name = "vpn-switch-appsd",
    version,
    about = "App cgroup/fwmark routing daemon"
)]
struct Cli {
    /// Override config path (default: ~/.config/vpn-switch/config.yaml)
    #[arg(long)]
    config: Option<PathBuf>,

    /// Scan interval in milliseconds
    #[arg(long, default_value_t = 1500)]
    interval_ms: u64,

    /// Run a single classify+ensure cycle and exit
    #[arg(long, default_value_t = false)]
    once: bool,
}

fn default_config_path() -> PathBuf {
    dirs_fallback_home().join(".config/vpn-switch/config.yaml")
}

fn dirs_fallback_home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let config_path = cli.config.unwrap_or_else(default_config_path);

    let runner = HybridRunner::discover();
    let interval = Duration::from_millis(cli.interval_ms.max(200));
    let mut last_mtime: Option<SystemTime> = None;
    let mut known: HashMap<u32, String> = HashMap::new(); // pid → target
    let mut ensured_targets: HashSet<String> = HashSet::new();
    let mut last_plans: HashMap<String, AppTargetPlan> = HashMap::new();
    let mut warned_no_default: HashSet<String> = HashSet::new();

    info!(path = %config_path.display(), "vpn-switch-appsd starting");

    loop {
        let mtime = std::fs::metadata(&config_path)
            .and_then(|m| m.modified())
            .ok();
        let reload = match (mtime, last_mtime) {
            (Some(now), Some(prev)) => now != prev,
            (Some(_), None) => true,
            _ => last_mtime.is_none(),
        };
        if reload {
            last_mtime = mtime;
            ensured_targets.clear();
            // Drop nft marks so re-ensure does not stack duplicate cgroup rules.
            if let Err(e) = flush_nft(&runner) {
                warn!("nft flush failed: {e}");
            }
            info!("config reload");
        }

        match load_config(&config_path) {
            Ok(config) => {
                let plan = vpn_switch_core::routing::build_app_plan(&config);
                for w in &plan.warnings {
                    warn!("{w}");
                }
                ensure_rules(
                    &runner,
                    &plan.targets,
                    &mut ensured_targets,
                    &mut last_plans,
                );

                let classified = classify_process(&config);
                let mut seen: HashSet<u32> = HashSet::new();
                for c in &classified {
                    seen.insert(c.pid);
                    let need_move = known.get(&c.pid).map(|t| t != &c.target_id).unwrap_or(true);
                    if need_move {
                        if let Err(e) = move_pid(&runner, &c.target_id, c.pid) {
                            warn!(pid = c.pid, target = %c.target_id, "cgroup move failed: {e}");
                        } else {
                            debug!(pid = c.pid, target = %c.target_id, "moved into cgroup");
                            known.insert(c.pid, c.target_id.clone());
                        }
                    }
                }
                // Drop / evacuate PIDs that no longer match any app rule.
                let stale_pids: Vec<(u32, String)> = known
                    .iter()
                    .filter(|(pid, _)| !seen.contains(pid))
                    .map(|(pid, target)| (*pid, target.clone()))
                    .collect();
                for (pid, target) in stale_pids {
                    if path_alive(pid) {
                        if let Err(e) = evacuate_pid(&runner, &target, pid) {
                            warn!(pid, target = %target, "cgroup evacuate failed: {e}");
                        } else {
                            debug!(pid, target = %target, "evacuated from cgroup");
                        }
                    }
                    known.remove(&pid);
                }

                for t in &plan.targets {
                    if warned_no_default.contains(&t.target_id) {
                        continue;
                    }
                    if warn_if_no_default(&runner, t) {
                        warned_no_default.insert(t.target_id.clone());
                    }
                }
            }
            Err(e) => {
                warn!("config load failed: {}", e.message);
            }
        }

        if cli.once {
            break;
        }
        std::thread::sleep(interval);
    }
}

fn ensure_rules(
    runner: &HybridRunner,
    targets: &[AppTargetPlan],
    ensured: &mut HashSet<String>,
    last_plans: &mut HashMap<String, AppTargetPlan>,
) {
    let active: HashSet<String> = targets.iter().map(|t| t.target_id.clone()).collect();

    // Clear rules for targets that disappeared from config.
    let stale: Vec<_> = last_plans
        .keys()
        .filter(|id| !active.contains(*id))
        .cloned()
        .collect();
    for id in stale {
        if let Some(plan) = last_plans.remove(&id) {
            for cmd in commands_for_app_clear(&plan) {
                run_priv(runner, &cmd, &id, "clear");
            }
            info!(target = %id, "cleared app target removed from config");
        }
        ensured.remove(&id);
    }

    for t in targets {
        last_plans.insert(t.target_id.clone(), t.clone());
        if ensured.contains(&t.target_id) {
            continue;
        }
        let mut ok = true;
        for cmd in &t.commands {
            if !run_priv(runner, cmd, &t.target_id, "ensure") {
                ok = false;
            }
        }
        // Only skip retries when every step succeeded (pkexec/nft can flake).
        if ok {
            ensured.insert(t.target_id.clone());
        }
    }
}

fn run_priv(runner: &HybridRunner, cmd: &[String], target: &str, kind: &str) -> bool {
    let (prog, args) = match cmd.split_first() {
        Some(x) => x,
        None => return true,
    };
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match runner.run(prog, &arg_refs) {
        Ok(out) if out.success() => true,
        Ok(out) => {
            warn!(
                target = %target,
                "{kind} `{}` failed: {}",
                cmd.join(" "),
                out.stderr.trim()
            );
            false
        }
        Err(e) => {
            warn!(
                target = %target,
                "{kind} `{}` error: {}",
                cmd.join(" "),
                e.message
            );
            false
        }
    }
}

fn flush_nft(runner: &HybridRunner) -> Result<(), String> {
    let out = runner.run("apps", &["flush"]).map_err(|e| e.message)?;
    if out.success() {
        Ok(())
    } else {
        Err(out.stderr.trim().to_string())
    }
}

fn move_pid(runner: &HybridRunner, target: &str, pid: u32) -> Result<(), String> {
    let pid_s = pid.to_string();
    let out = runner
        .run("cgroup", &["move", target, &pid_s])
        .map_err(|e| e.message)?;
    if out.success() {
        Ok(())
    } else {
        Err(out.stderr.trim().to_string())
    }
}

fn evacuate_pid(runner: &HybridRunner, target: &str, pid: u32) -> Result<(), String> {
    let pid_s = pid.to_string();
    let out = runner
        .run("cgroup", &["evacuate", target, &pid_s])
        .map_err(|e| e.message)?;
    if out.success() {
        Ok(())
    } else {
        Err(out.stderr.trim().to_string())
    }
}

fn path_alive(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

/// Returns true if a warning was emitted (no default).
fn warn_if_no_default(runner: &HybridRunner, t: &AppTargetPlan) -> bool {
    let table = t.table.to_string();
    let Ok(out) = runner.run("ip", &["route", "show", "table", &table]) else {
        return false;
    };
    if out.stdout.lines().any(|l| {
        let l = l.trim();
        l.starts_with("default ") || l == "default"
    }) {
        return false;
    }
    warn!(
        target = %t.target_id,
        table = t.table,
        "routing table has no default route — app traffic may fail until uplink/VPN routes are applied"
    );
    true
}

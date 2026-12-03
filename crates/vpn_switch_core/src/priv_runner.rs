use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{ErrorKind, VpnSwitchError, VpnSwitchResult};
use crate::path_policy::{helper_beside_exe, is_allowed_helper_path};
use crate::priv_whitelist::validate_priv_argv;
use crate::process::{CommandOutput, CommandRunner, SystemRunner};

thread_local! {
    /// Per-thread elevate override so background sanitize cannot disable pkexec for connect.
    static ELEVATE_OVERRIDE: Cell<Option<bool>> = const { Cell::new(None) };
}

/// Runs user-level commands directly; for `ip` netadmin ops tries direct then `pkexec` helper.
#[derive(Debug)]
pub struct HybridRunner {
    helper: PathBuf,
    use_pkexec: bool,
}

impl HybridRunner {
    pub fn new(helper: PathBuf) -> Self {
        Self {
            helper,
            use_pkexec: true,
        }
    }

    pub fn discover() -> Self {
        Self::new(discover_helper_path())
    }

    pub fn helper_path(&self) -> &Path {
        &self.helper
    }

    pub fn helper_exists(&self) -> bool {
        self.helper.exists()
    }

    fn elevate_allowed(&self) -> bool {
        ELEVATE_OVERRIDE.with(|c| c.get().unwrap_or(true))
    }

    fn run_direct(&self, program: &str, args: &[&str]) -> VpnSwitchResult<CommandOutput> {
        SystemRunner.run(program, args)
    }

    fn helper_base_cmd(&self) -> VpnSwitchResult<Command> {
        if !self.helper.exists() {
            return Err(VpnSwitchError::new(
                ErrorKind::Privilege,
                format!(
                    "privileged helper not found at {}",
                    self.helper.display()
                ),
            )
            .with_hint(
                "build/install helper: cargo build -p vpn-switch-priv (same dir as GUI), or /usr/libexec/vpn-switch-priv",
            ));
        }
        let cmd = if self.use_pkexec && which_pkexec().is_some() {
            let mut c = Command::new("pkexec");
            c.arg(&self.helper);
            c
        } else {
            Command::new(&self.helper)
        };
        Ok(cmd)
    }

    fn run_via_helper(&self, program: &str, args: &[&str]) -> VpnSwitchResult<CommandOutput> {
        let mut full = Vec::with_capacity(1 + args.len());
        full.push(program.to_string());
        full.extend(args.iter().map(|s| (*s).to_string()));
        let refs: Vec<&str> = full.iter().map(String::as_str).collect();
        validate_priv_argv(&refs)?;

        let mut cmd = self.helper_base_cmd()?;
        cmd.arg("--").arg(program).args(args);

        let output = cmd.output().map_err(|e| {
            let kind = if e.kind() == std::io::ErrorKind::PermissionDenied {
                ErrorKind::Privilege
            } else {
                ErrorKind::Generic
            };
            VpnSwitchError::new(kind, format!("failed to run helper: {e}"))
        })?;

        Ok(CommandOutput {
            status: output.status.code().unwrap_or(1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn run_via_helper_batch(
        &self,
        commands: &[Vec<String>],
    ) -> VpnSwitchResult<Vec<CommandOutput>> {
        for cmd in commands {
            let refs: Vec<&str> = cmd.iter().map(String::as_str).collect();
            validate_priv_argv(&refs)?;
        }

        let mut c = self.helper_base_cmd()?;
        c.arg("--batch");
        for cmd in commands {
            c.arg("--");
            c.args(cmd);
        }

        let output = c.output().map_err(|e| {
            VpnSwitchError::new(
                ErrorKind::Generic,
                format!("failed to run helper batch: {e}"),
            )
        })?;

        let status = output.status.code().unwrap_or(1);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        if status != 0 {
            return Err(VpnSwitchError::new(
                if looks_like_privilege_text(&stderr) {
                    ErrorKind::Privilege
                } else {
                    ErrorKind::Generic
                },
                format!("helper batch failed: {}", stderr.trim()),
            )
            .with_hint("install polkit policy or run with sufficient privileges"));
        }

        // Batch succeeded as a unit — synthesize ok outputs.
        Ok(commands
            .iter()
            .map(|_| CommandOutput {
                status: 0,
                stdout: String::new(),
                stderr: String::new(),
            })
            .collect())
    }
}

impl CommandRunner for HybridRunner {
    fn run(&self, program: &str, args: &[&str]) -> VpnSwitchResult<CommandOutput> {
        if !is_priv_program(program) {
            return self.run_direct(program, args);
        }

        if program == "ip" && is_read_only_ip(args) {
            return self.run_direct(program, args);
        }

        // cgroup/apps are always via helper (need root for /sys/fs/cgroup + nft).
        if program == "cgroup" || program == "apps" {
            if !self.elevate_allowed() {
                return Ok(CommandOutput {
                    status: 1,
                    stdout: String::new(),
                    stderr: "elevation disabled".into(),
                });
            }
            return self.run_via_helper(program, args);
        }

        let direct = self.run_direct(program, args)?;
        if direct.success() || !looks_like_privilege_failure(&direct) {
            return Ok(direct);
        }

        if !self.elevate_allowed() {
            return Ok(direct);
        }

        let elevated = self.run_via_helper(program, args)?;
        if !elevated.success() && looks_like_privilege_failure(&elevated) {
            return Err(VpnSwitchError::new(
                ErrorKind::Privilege,
                format!("ip via pkexec failed: {}", elevated.stderr.trim()),
            )
            .with_hint("install polkit policy or run with sufficient privileges"));
        }
        Ok(elevated)
    }

    fn run_batch(&self, commands: &[Vec<String>]) -> VpnSwitchResult<Vec<CommandOutput>> {
        if commands.is_empty() {
            return Ok(vec![]);
        }

        let all_priv = commands.iter().all(|c| {
            c.first()
                .map(|s| is_priv_program(s.as_str()))
                .unwrap_or(false)
        });
        if !all_priv {
            let mut outs = Vec::with_capacity(commands.len());
            for cmd in commands {
                let (prog, args) = cmd.split_first().ok_or_else(|| {
                    VpnSwitchError::new(ErrorKind::Generic, "empty command in batch")
                })?;
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                outs.push(self.run(prog, &arg_refs)?);
            }
            return Ok(outs);
        }

        let mut outs = Vec::with_capacity(commands.len());
        let mut i = 0;
        while i < commands.len() {
            let prog = commands[i][0].as_str();
            let args: Vec<&str> = commands[i][1..].iter().map(String::as_str).collect();
            if prog == "ip" && is_read_only_ip(&args) {
                outs.push(self.run_direct("ip", &args)?);
                i += 1;
                continue;
            }
            if prog == "cgroup" || prog == "apps" {
                if !self.elevate_allowed() {
                    outs.push(CommandOutput {
                        status: 1,
                        stdout: String::new(),
                        stderr: "elevation disabled".into(),
                    });
                    i += 1;
                    continue;
                }
                // Elevate remaining mutating priv commands in one pkexec.
                let rest = self.run_via_helper_batch(&commands[i..])?;
                outs.extend(rest);
                return Ok(outs);
            }
            let direct = self.run_direct(prog, &args)?;
            if direct.success() || !looks_like_privilege_failure(&direct) {
                outs.push(direct);
                i += 1;
                continue;
            }
            if !self.elevate_allowed() {
                outs.push(direct);
                while outs.len() < commands.len() {
                    outs.push(CommandOutput {
                        status: 1,
                        stdout: String::new(),
                        stderr: "elevation disabled".into(),
                    });
                }
                return Ok(outs);
            }
            let rest = self.run_via_helper_batch(&commands[i..])?;
            outs.extend(rest);
            return Ok(outs);
        }
        Ok(outs)
    }

    fn set_elevate(&self, allow: bool) {
        ELEVATE_OVERRIDE.with(|c| c.set(Some(allow)));
    }
}

fn is_priv_program(program: &str) -> bool {
    matches!(program, "ip" | "cgroup" | "apps")
}

fn is_read_only_ip(args: &[&str]) -> bool {
    matches!(
        (args.first().copied(), args.get(1).copied()),
        (Some("route"), Some("show"))
            | (Some("route"), Some("get"))
            | (Some("rule"), Some("list"))
            | (Some("-o"), Some("link"))
            | (Some("-o"), Some("addr"))
    )
}

fn looks_like_privilege_failure(out: &CommandOutput) -> bool {
    looks_like_privilege_text(&format!("{} {}", out.stderr, out.stdout)) || out.status == 2
}

fn looks_like_privilege_text(msg: &str) -> bool {
    let msg = msg.to_ascii_lowercase();
    msg.contains("operation not permitted")
        || msg.contains("permission denied")
        || msg.contains("not permitted")
}

pub fn discover_helper_path() -> PathBuf {
    if let Ok(p) = std::env::var("VPN_SWITCH_PRIV") {
        let candidate = PathBuf::from(&p);
        if is_allowed_helper_path(&candidate) {
            return candidate;
        }
        tracing::warn!(
            path = %p,
            "VPN_SWITCH_PRIV ignored (not an allowed helper path)"
        );
    }
    for candidate in crate::path_policy::helper_candidates() {
        if is_allowed_helper_path(&candidate) {
            return candidate;
        }
    }
    for candidate in HELPER_FIXED_DISCOVERY {
        let p = PathBuf::from(candidate);
        if is_allowed_helper_path(&p) {
            return p;
        }
    }
    if let Some(p) = which("vpn-switch-priv") {
        if is_allowed_helper_path(&p) {
            return p;
        }
        tracing::warn!(
            path = %p.display(),
            "vpn-switch-priv on PATH ignored (not an allowed helper path)"
        );
    }
    // Prefer beside-exe path in errors (`…/vpn-switch-priv`) over bare name.
    helper_beside_exe().unwrap_or_else(|| PathBuf::from("vpn-switch-priv"))
}

const HELPER_FIXED_DISCOVERY: &[&str] = &[
    "/usr/libexec/vpn-switch-priv",
    "/usr/local/libexec/vpn-switch-priv",
];

fn which(name: &str) -> Option<PathBuf> {
    let out = Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {name}"))
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if p.is_empty() {
        None
    } else {
        Some(PathBuf::from(p))
    }
}

fn which_pkexec() -> Option<PathBuf> {
    which("pkexec")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elevate_override_is_thread_local() {
        let runner = HybridRunner::new(PathBuf::from("/usr/libexec/vpn-switch-priv"));
        runner.set_elevate(false);
        assert!(!runner.elevate_allowed());

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = HybridRunner::new(PathBuf::from("/usr/libexec/vpn-switch-priv"));
            tx.send(r.elevate_allowed()).unwrap();
        });
        assert!(rx.recv().unwrap());
        runner.set_elevate(true);
        assert!(runner.elevate_allowed());
    }
}

use std::process::Command;
use std::time::Duration;

use crate::error::{ErrorKind, VpnSwitchError, VpnSwitchResult};

/// Safety net so a wedged Cisco `vpn status` / nmcli cannot freeze the GUI worker forever.
pub const DEFAULT_CMD_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn success(&self) -> bool {
        self.status == 0
    }
}

/// Abstraction over OS process execution for providers/routing (and tests).
pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[&str]) -> VpnSwitchResult<CommandOutput>;

    /// Run multiple commands. Default: sequential `run`.
    /// `HybridRunner` elevates once via `pkexec … --batch` when needed.
    fn run_batch(&self, commands: &[Vec<String>]) -> VpnSwitchResult<Vec<CommandOutput>> {
        let mut outs = Vec::with_capacity(commands.len());
        for cmd in commands {
            let (prog, args) = cmd
                .split_first()
                .ok_or_else(|| VpnSwitchError::new(ErrorKind::Generic, "empty command in batch"))?;
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            outs.push(self.run(prog, &arg_refs)?);
        }
        Ok(outs)
    }

    /// When false, privileged `ip` ops must not invoke pkexec (background maintenance).
    fn set_elevate(&self, _allow: bool) {}
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> VpnSwitchResult<CommandOutput> {
        run_system(program, args, DEFAULT_CMD_TIMEOUT)
    }
}

fn run_system(program: &str, args: &[&str], timeout: Duration) -> VpnSwitchResult<CommandOutput> {
    let secs = timeout.as_secs().max(1);
    // GNU/coreutils `timeout`: exit 124 when the child is killed on timeout.
    // Avoid a bare `--` separator — some timeout builds treat it as the command.
    let output = Command::new("timeout")
        .arg(format!("{secs}s"))
        .arg(program)
        .args(args)
        .output()
        .or_else(|_| Command::new(program).args(args).output())
        .map_err(|e| {
            let kind = if e.kind() == std::io::ErrorKind::PermissionDenied {
                ErrorKind::Privilege
            } else {
                ErrorKind::Generic
            };
            VpnSwitchError::new(kind, format!("failed to run `{program}`: {e}"))
        })?;

    let status = output.status.code().unwrap_or(1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if status == 124 {
        return Err(VpnSwitchError::new(
            ErrorKind::Generic,
            format!("command timed out after {secs}s: {program}"),
        ));
    }
    Ok(CommandOutput {
        status,
        stdout,
        stderr,
    })
}

/// Queued responses for unit tests (`(program, args_joined) -> output` or FIFO).
#[derive(Debug, Default)]
pub struct ScriptedRunner {
    pub calls: std::sync::Mutex<Vec<(String, Vec<String>)>>,
    responses: std::sync::Mutex<Vec<VpnSwitchResult<CommandOutput>>>,
}

impl ScriptedRunner {
    pub fn new(responses: Vec<VpnSwitchResult<CommandOutput>>) -> Self {
        Self {
            calls: std::sync::Mutex::new(Vec::new()),
            responses: std::sync::Mutex::new(responses),
        }
    }

    pub fn ok(stdout: &str) -> VpnSwitchResult<CommandOutput> {
        Ok(CommandOutput {
            status: 0,
            stdout: stdout.to_string(),
            stderr: String::new(),
        })
    }

    pub fn fail(status: i32, stderr: &str) -> VpnSwitchResult<CommandOutput> {
        Ok(CommandOutput {
            status,
            stdout: String::new(),
            stderr: stderr.to_string(),
        })
    }
}

impl CommandRunner for ScriptedRunner {
    fn run(&self, program: &str, args: &[&str]) -> VpnSwitchResult<CommandOutput> {
        self.calls.lock().expect("calls").push((
            program.to_string(),
            args.iter().map(|s| (*s).to_string()).collect(),
        ));
        let mut q = self.responses.lock().expect("responses");
        if q.is_empty() {
            return Err(VpnSwitchError::new(
                ErrorKind::Generic,
                format!("ScriptedRunner: no response queued for `{program}`"),
            ));
        }
        q.remove(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripted_runner_returns_queued_output() {
        let runner = ScriptedRunner::new(vec![ScriptedRunner::ok("hello")]);
        let out = runner.run("echo", &["hello"]).unwrap();
        assert_eq!(out.stdout, "hello");
        assert_eq!(runner.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn system_runner_times_out_wedged_commands() {
        let err = run_system("sleep", &["5"], Duration::from_secs(1)).unwrap_err();
        assert!(
            err.message.contains("timed out"),
            "expected timeout error, got: {}",
            err.message
        );
    }
}

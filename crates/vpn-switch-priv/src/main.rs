//! Privileged helper: re-validates argv against whitelist, then execs `ip`.
//!
//! Invoked as:
//!   `pkexec vpn-switch-priv -- ip route replace …`
//!   `pkexec vpn-switch-priv --batch -- ip route del … -- ip rule add …`
//! or without pkexec when already root.

use std::process::{Command, ExitCode, Stdio};

use vpn_switch_core::priv_whitelist::{resolve_ip_bin, validate_ip_argv};
use vpn_switch_core::routing::ip_netlink_effectively_ok;

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--") {
        args.remove(0);
    }
    if args.is_empty() {
        eprintln!("usage: vpn-switch-priv [--batch] -- ip <route|rule> …");
        return ExitCode::from(2);
    }

    let batch = args.first().map(String::as_str) == Some("--batch");
    if batch {
        args.remove(0);
        if args.first().map(String::as_str) == Some("--") {
            args.remove(0);
        }
        return run_batch(&args);
    }

    run_one(&args)
}

fn run_batch(args: &[String]) -> ExitCode {
    // Split on bare `--` into individual commands.
    let mut cmds: Vec<Vec<String>> = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    for a in args {
        if a == "--" {
            if !cur.is_empty() {
                cmds.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(a.clone());
        }
    }
    if !cur.is_empty() {
        cmds.push(cur);
    }
    if cmds.is_empty() {
        eprintln!("vpn-switch-priv --batch: no commands");
        return ExitCode::from(2);
    }

    for cmd in &cmds {
        let code = run_one(cmd);
        if code != ExitCode::from(0) {
            return code;
        }
    }
    ExitCode::from(0)
}

fn run_one(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!("usage: vpn-switch-priv -- ip <route|rule> …");
        return ExitCode::from(2);
    }

    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Err(e) = validate_ip_argv(&refs) {
        eprintln!("vpn-switch-priv denied: {}", e.message);
        if let Some(h) = e.hint {
            eprintln!("hint: {h}");
        }
        return ExitCode::from(2);
    }

    let ip_args = &args[1..];
    let ip_bin = resolve_ip_bin();
    match Command::new(ip_bin)
        .args(ip_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(out) => {
            let status = out.status.code().unwrap_or(1);
            let stderr = String::from_utf8_lossy(&out.stderr);
            if ip_netlink_effectively_ok(status, &stderr, &refs) {
                return ExitCode::from(0);
            }
            if !stderr.trim().is_empty() {
                eprint!("{stderr}");
            }
            let stdout = String::from_utf8_lossy(&out.stdout);
            if !stdout.trim().is_empty() {
                eprint!("{stdout}");
            }
            ExitCode::from(status as u8)
        }
        Err(err) => {
            eprintln!("vpn-switch-priv: exec {ip_bin} failed: {err}");
            ExitCode::from(1)
        }
    }
}

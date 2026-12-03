//! Privileged helper: re-validates argv against whitelist, then execs `ip` / nft / cgroup ops.
//!
//! Invoked as:
//!   `pkexec vpn-switch-priv -- ip route replace …`
//!   `pkexec vpn-switch-priv --batch -- ip route del … -- ip rule add …`
//!   `pkexec vpn-switch-priv -- cgroup ensure wifi`
//!   `pkexec vpn-switch-priv -- apps ensure wifi 51 30259 9051`
//! or without pkexec when already root.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use vpn_switch_core::priv_whitelist::{resolve_ip_bin, resolve_nft_bin, validate_priv_argv};
use vpn_switch_core::routing::ip_netlink_effectively_ok;

const CGROUP_ROOT: &str = "/sys/fs/cgroup/vpn-switch";
const NFT_TABLE: &str = "vpn_switch_apps";
const NFT_CHAIN: &str = "output";

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--") {
        args.remove(0);
    }
    if args.is_empty() {
        eprintln!("usage: vpn-switch-priv [--batch] -- ip|cgroup|apps …");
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
        eprintln!("usage: vpn-switch-priv -- ip|cgroup|apps …");
        return ExitCode::from(2);
    }

    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Err(e) = validate_priv_argv(&refs) {
        eprintln!("vpn-switch-priv denied: {}", e.message);
        if let Some(h) = e.hint {
            eprintln!("hint: {h}");
        }
        return ExitCode::from(2);
    }

    match refs[0] {
        "ip" => run_ip(&refs),
        "cgroup" => match run_cgroup(&refs[1..]) {
            Ok(()) => ExitCode::from(0),
            Err(msg) => {
                eprintln!("vpn-switch-priv cgroup: {msg}");
                ExitCode::from(1)
            }
        },
        "apps" => match run_apps(&refs[1..]) {
            Ok(()) => ExitCode::from(0),
            Err(msg) => {
                eprintln!("vpn-switch-priv apps: {msg}");
                ExitCode::from(1)
            }
        },
        _ => ExitCode::from(2),
    }
}

fn run_ip(args: &[&str]) -> ExitCode {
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
            if ip_netlink_effectively_ok(status, &stderr, args) {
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

fn run_cgroup(args: &[&str]) -> Result<(), String> {
    match args {
        ["ensure", id] => {
            ensure_cgroup(id)?;
            Ok(())
        }
        ["move", id, pid] => {
            ensure_cgroup(id)?;
            write_pid_to_cgroup(&cgroup_path(id), pid)?;
            Ok(())
        }
        ["evacuate", id, pid] => {
            // Move PID back to the parent vpn-switch root (or cgroup root).
            let parent = PathBuf::from(CGROUP_ROOT);
            if parent.is_dir() {
                write_pid_to_cgroup(&parent, pid)?;
            } else {
                write_pid_to_cgroup(Path::new("/sys/fs/cgroup"), pid)?;
            }
            let _ = id;
            Ok(())
        }
        _ => Err("invalid cgroup argv".into()),
    }
}

fn cgroup_path(id: &str) -> PathBuf {
    PathBuf::from(CGROUP_ROOT).join(id)
}

fn ensure_cgroup(id: &str) -> Result<(), String> {
    let root = Path::new(CGROUP_ROOT);
    fs::create_dir_all(root).map_err(|e| format!("mkdir {}: {e}", root.display()))?;
    let path = cgroup_path(id);
    fs::create_dir_all(&path).map_err(|e| format!("mkdir {}: {e}", path.display()))?;
    Ok(())
}

fn write_pid_to_cgroup(dir: &Path, pid: &str) -> Result<(), String> {
    let procs = dir.join("cgroup.procs");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .open(&procs)
        .map_err(|e| format!("open {}: {e}", procs.display()))?;
    f.write_all(pid.as_bytes())
        .map_err(|e| format!("write {}: {e}", procs.display()))?;
    Ok(())
}

fn run_apps(args: &[&str]) -> Result<(), String> {
    match args {
        ["flush"] => {
            ensure_nft_table_chain()?;
            flush_nft_chain()?;
            Ok(())
        }
        ["ensure", id, table, fwmark, pref] => {
            ensure_cgroup(id)?;
            ensure_nft_table_chain()?;
            // appsd flushes the chain on config reload before re-ensure; per-target
            // ensure only adds the mark rule + fwmark ip rule.
            add_nft_cgroup_mark(id, fwmark)?;
            add_fwmark_rule(fwmark, table, pref)?;
            Ok(())
        }
        ["clear", id, table, fwmark, pref] => {
            let _ = id;
            // Best-effort: delete fwmark rule; nft rule cleanup is via apps flush on reload.
            let _ = del_fwmark_rule(fwmark, table, pref);
            Ok(())
        }
        _ => Err("invalid apps argv".into()),
    }
}

fn flush_nft_chain() -> Result<(), String> {
    let script = format!("flush chain inet {NFT_TABLE} {NFT_CHAIN}\n");
    match run_nft_script(&script) {
        Ok(()) => Ok(()),
        Err(e) if e.to_ascii_lowercase().contains("no such file") => Ok(()),
        Err(e) if e.to_ascii_lowercase().contains("does not exist") => Ok(()),
        Err(e) => Err(e),
    }
}

fn ensure_nft_table_chain() -> Result<(), String> {
    let nft = resolve_nft_bin();
    // Create table (ignore exists).
    let _ = Command::new(nft)
        .args(["add", "table", "inet", NFT_TABLE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    // Chain with output hook. Use -f - with a tiny script to avoid shell metachar in argv
    // for complex braces — write to temp and `nft -f`.
    let script = format!(
        "table inet {NFT_TABLE} {{\n  chain {NFT_CHAIN} {{\n    type filter hook output priority -150; policy accept;\n  }}\n}}\n"
    );
    run_nft_script(&script)?;
    Ok(())
}

fn add_nft_cgroup_mark(target_id: &str, fwmark: &str) -> Result<(), String> {
    let mark = parse_mark(fwmark)?;
    let path = format!("vpn-switch/{target_id}");
    // level 2 = vpn-switch / <id>
    let script = format!(
        "add rule inet {NFT_TABLE} {NFT_CHAIN} socket cgroupv2 level 2 \"{path}\" meta mark set {mark}\n"
    );
    // Delete existing rules for this path first (best-effort via full chain rebuild is appsd's job).
    // Here: try add; duplicate rules are ok for marking.
    run_nft_script(&script)?;
    Ok(())
}

fn run_nft_script(script: &str) -> Result<(), String> {
    let nft = resolve_nft_bin();
    let mut child = Command::new(nft)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn nft: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|e| format!("nft stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("nft wait: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Idempotent: already exists / file exists
    if stderr.to_ascii_lowercase().contains("file exists")
        || stderr.to_ascii_lowercase().contains("already exists")
    {
        return Ok(());
    }
    Err(format!("nft failed: {}", stderr.trim()))
}

fn parse_mark(s: &str) -> Result<u32, String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|e| format!("bad fwmark: {e}"))
    } else {
        s.parse::<u32>().map_err(|e| format!("bad fwmark: {e}"))
    }
}

fn add_fwmark_rule(fwmark: &str, table: &str, pref: &str) -> Result<(), String> {
    let ip = resolve_ip_bin();
    let mark = parse_mark(fwmark)?.to_string();
    let status = Command::new(ip)
        .args(["rule", "add", "fwmark", &mark, "table", table, "pref", pref])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("ip rule add: {e}"))?;
    let stderr = String::from_utf8_lossy(&status.stderr);
    let argv = [
        "ip",
        "rule",
        "add",
        "fwmark",
        mark.as_str(),
        "table",
        table,
        "pref",
        pref,
    ];
    if ip_netlink_effectively_ok(status.status.code().unwrap_or(1), &stderr, &argv) {
        Ok(())
    } else {
        Err(format!("ip rule add fwmark failed: {}", stderr.trim()))
    }
}

fn del_fwmark_rule(fwmark: &str, table: &str, pref: &str) -> Result<(), String> {
    let ip = resolve_ip_bin();
    let mark = parse_mark(fwmark)?.to_string();
    let status = Command::new(ip)
        .args(["rule", "del", "fwmark", &mark, "table", table, "pref", pref])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("ip rule del: {e}"))?;
    let stderr = String::from_utf8_lossy(&status.stderr);
    let argv = [
        "ip",
        "rule",
        "del",
        "fwmark",
        mark.as_str(),
        "table",
        table,
        "pref",
        pref,
    ];
    if ip_netlink_effectively_ok(status.status.code().unwrap_or(1), &stderr, &argv) {
        Ok(())
    } else {
        Err(format!("ip rule del fwmark failed: {}", stderr.trim()))
    }
}

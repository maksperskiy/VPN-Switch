use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use regex::Regex;

use crate::config::{Source, Vpn};
use crate::error::{ErrorKind, VpnSwitchError, VpnSwitchResult};
use crate::path_policy::{validate_script_path, validate_vpn_bin};
use crate::process::CommandRunner;
use crate::secrets::{default_vpn_bin, merge_connect_params, secrets_read, AcConnectParams};

use super::traits::{DiscoveredVpn, ProviderStatus, VpnProvider};

pub struct AnyConnectProvider<'a> {
    pub runner: &'a dyn CommandRunner,
    /// Parent of secrets/ (usually dir of config.yaml). None → home `.config/vpn-switch`.
    pub config_path: Option<PathBuf>,
}

impl<'a> AnyConnectProvider<'a> {
    pub fn new(runner: &'a dyn CommandRunner) -> Self {
        Self {
            runner,
            config_path: None,
        }
    }

    pub fn with_config_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_path = Some(path.into());
        self
    }

    fn config_path_ref(&self) -> PathBuf {
        self.config_path.clone().unwrap_or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".config/vpn-switch/config.yaml")
        })
    }

    fn script_opt(vpn: &Vpn) -> Option<&str> {
        vpn.anyconnect
            .as_ref()
            .map(|a| a.script.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    fn run_script(
        &self,
        vpn: &Vpn,
        action: &str,
    ) -> VpnSwitchResult<crate::process::CommandOutput> {
        let script = Self::script_opt(vpn).ok_or_else(|| {
            VpnSwitchError::validation(format!("vpn '{}': anyconnect.script required", vpn.id))
                .with_vpn(&vpn.id)
        })?;
        validate_script_path(script).map_err(|e| e.with_vpn(&vpn.id))?;
        self.runner.run(script, &[action])
    }

    fn vpn_bin(vpn: &Vpn) -> VpnSwitchResult<String> {
        let bin = vpn
            .anyconnect
            .as_ref()
            .and_then(|a| a.vpn_bin.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_vpn_bin())
            .to_string();
        validate_vpn_bin(&bin)?;
        Ok(bin)
    }

    fn load_params(&self, vpn: &Vpn) -> VpnSwitchResult<AcConnectParams> {
        let opts = vpn.anyconnect.as_ref().ok_or_else(|| {
            VpnSwitchError::validation(format!("vpn '{}': anyconnect block required", vpn.id))
                .with_vpn(&vpn.id)
        })?;
        let secrets = secrets_read(&self.config_path_ref(), &vpn.id)?;
        merge_connect_params(opts, &secrets).map_err(|e| e.with_vpn(&vpn.id))
    }

    fn builtin_connect(&self, vpn: &Vpn) -> VpnSwitchResult<()> {
        ensure_vpnagentd();
        let params = self.load_params(vpn)?;
        tracing::info!(
            host = %params.host,
            group = %params.group,
            user = %params.user,
            "anyconnect builtin connect"
        );
        if expect_available() {
            connect_with_expect(&params)?;
        } else {
            tracing::warn!("expect not found; using printf fallback for AnyConnect prompts");
            connect_with_printf(&params)?;
        }
        let _ = self.runner.run(&params.vpn_bin, &["status"]);
        Ok(())
    }

    fn builtin_disconnect(&self, vpn: &Vpn) -> VpnSwitchResult<()> {
        interrupt_hanging_connect(vpn);
        let bin = Self::vpn_bin(vpn)?;
        let out = self.runner.run(&bin, &["disconnect"])?;
        if !out.success() {
            return Err(VpnSwitchError::new(
                ErrorKind::Generic,
                format!("anyconnect disconnect failed: {}", out.stderr.trim()),
            )
            .with_vpn(&vpn.id));
        }
        Ok(())
    }

    fn builtin_status(&self, vpn: &Vpn) -> VpnSwitchResult<ProviderStatus> {
        let bin = Self::vpn_bin(vpn)?;
        // Prefer bounded status: a wedged `vpn status` during posture previously
        // froze GUI Refresh/VpnUp with no timeout.
        let output = std::process::Command::new("timeout")
            .args(["15", &bin, "status"])
            .output()
            .or_else(|_| std::process::Command::new(&bin).arg("status").output())
            .map_err(|e| {
                VpnSwitchError::new(ErrorKind::Generic, format!("anyconnect status failed: {e}"))
                    .with_vpn(&vpn.id)
            })?;
        if output.status.code() == Some(124) {
            return Ok(ProviderStatus::Connecting);
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        Ok(parse_anyconnect_status(&stdout, &stderr))
    }
}

impl VpnProvider for AnyConnectProvider<'_> {
    fn source(&self) -> Source {
        Source::CiscoAnyconnect
    }

    fn discover(&self) -> VpnSwitchResult<Vec<DiscoveredVpn>> {
        let out = self.runner.run(default_vpn_bin(), &["state"]);
        match out {
            Ok(_) => Ok(vec![DiscoveredVpn {
                name: "Cisco AnyConnect".into(),
                uuid: None,
                conn_type: "cisco_anyconnect".into(),
                source: Source::CiscoAnyconnect,
            }]),
            Err(_) => Ok(vec![]),
        }
    }

    fn connect(&self, vpn: &Vpn) -> VpnSwitchResult<()> {
        if Self::script_opt(vpn).is_some() {
            let out = self.run_script(vpn, "connect")?;
            if !out.success() {
                return Err(map_ac_error(vpn, &out.stderr));
            }
            return Ok(());
        }
        self.builtin_connect(vpn).map_err(|e| {
            if e.kind == ErrorKind::Validation {
                e
            } else {
                map_ac_error(vpn, &e.message)
            }
        })
    }

    fn disconnect(&self, vpn: &Vpn) -> VpnSwitchResult<()> {
        if Self::script_opt(vpn).is_some() {
            interrupt_hanging_connect(vpn);
            let out = self.run_script(vpn, "disconnect")?;
            if !out.success() {
                return Err(VpnSwitchError::new(
                    ErrorKind::Generic,
                    format!("anyconnect disconnect failed: {}", out.stderr.trim()),
                )
                .with_vpn(&vpn.id));
            }
            return Ok(());
        }
        self.builtin_disconnect(vpn)
    }

    fn status(&self, vpn: &Vpn) -> VpnSwitchResult<ProviderStatus> {
        if Self::script_opt(vpn).is_some() {
            let out = self.run_script(vpn, "status")?;
            return Ok(parse_anyconnect_status(&out.stdout, &out.stderr));
        }
        self.builtin_status(vpn)
    }

    fn iface(&self, vpn: &Vpn) -> VpnSwitchResult<Option<String>> {
        if !matches!(self.status(vpn)?, ProviderStatus::Connected) {
            return Ok(None);
        }
        let out = self.runner.run("ip", &["-o", "link", "show"])?;
        Ok(pick_anyconnect_iface(&out.stdout))
    }
}

pub fn parse_anyconnect_status(stdout: &str, stderr: &str) -> ProviderStatus {
    let text = format!("{stdout}\n{stderr}");
    let lower = text.to_ascii_lowercase();

    if Regex::new(r"(?i)state:\s*connected")
        .ok()
        .is_some_and(|re| re.is_match(&text))
    {
        return ProviderStatus::Connected;
    }
    if lower.contains(">> state: connected") || lower.contains("state = connected") {
        return ProviderStatus::Connected;
    }
    if lower.contains("disconnected") || lower.contains("not connected") {
        return ProviderStatus::Disconnected;
    }
    if lower.contains("connecting") {
        return ProviderStatus::Connecting;
    }
    if lower.contains("error") || lower.contains("failed") {
        return ProviderStatus::Error(text.lines().next().unwrap_or("error").trim().to_string());
    }
    ProviderStatus::Disconnected
}

pub fn pick_anyconnect_iface(ip_link_out: &str) -> Option<String> {
    let mut names = Vec::new();
    for line in ip_link_out.lines() {
        let Some((_, rest)) = line.split_once(": ") else {
            continue;
        };
        let name = rest
            .split([':', '@'])
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if name.is_empty() {
            continue;
        }
        names.push(name);
    }

    names
        .iter()
        .find(|n| n.starts_with("cscotun"))
        .cloned()
        .or_else(|| {
            names
                .into_iter()
                .rev()
                .find(|n| n.starts_with("tun") && !n.starts_with("tunl"))
        })
}

/// Stdin lines for the printf AnyConnect fallback (connect / optional group / user / password).
pub fn printf_connect_answers(params: &AcConnectParams) -> Vec<String> {
    let mut answers = vec![format!("connect {}", params.host)];
    if !params.group.trim().is_empty() {
        answers.push(params.group.clone());
    }
    answers.push(params.user.clone());
    answers.push(params.password.clone());
    answers
}

fn expect_available() -> bool {
    Command::new("expect")
        .arg("-v")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn vpnagentd_running() -> bool {
    Command::new("pgrep")
        .args(["-x", "vpnagentd"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn ensure_vpnagentd() {
    if vpnagentd_running() {
        return;
    }
    let agent = Path::new("/opt/cisco/anyconnect/bin/vpnagentd");
    if !agent.is_file() {
        return;
    }
    tracing::info!("starting vpnagentd (timeout 10s)");
    let status = Command::new("timeout")
        .args(["10", "sudo"])
        .arg(agent)
        .status();
    match status {
        Ok(s) if s.success() => {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        Ok(s) => {
            tracing::warn!(
                code = ?s.code(),
                "vpnagentd start via sudo timed out or failed"
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "could not run timeout/sudo for vpnagentd");
        }
    }
    if !vpnagentd_running() {
        tracing::warn!("vpnagentd still not running after start attempt; connect may fail");
    }
}

fn build_expect_script(params: &AcConnectParams) -> String {
    let vpn_bin_b64 = b64_encode(params.vpn_bin.as_bytes());
    let host_b64 = b64_encode(params.host.as_bytes());
    let group_b64 = b64_encode(params.group.as_bytes());
    let user_b64 = b64_encode(params.user.as_bytes());
    let pass_b64 = b64_encode(params.password.as_bytes());
    format!(
        r#"
set timeout 90
log_user 0
set vpn_bin [binary decode base64 "{vpn_bin_b64}"]
set host    [binary decode base64 "{host_b64}"]
set group   [binary decode base64 "{group_b64}"]
set user    [binary decode base64 "{user_b64}"]
set pass    [binary decode base64 "{pass_b64}"]
spawn $vpn_bin -s
expect {{
  -re "VPN>" {{}}
  -re "Ready to connect" {{}}
  timeout {{ puts stderr "timeout waiting for VPN prompt"; exit 1 }}
}}
send -- "connect $host\r"
expect {{
  -re {{[Gg]roup: *\[}} {{
    send -- "$group\r"
    exp_continue
  }}
  -re {{[Uu]sername:}} {{
    send -- "$user\r"
    exp_continue
  }}
  -re {{[Pp]assword:}} {{
    send -- "$pass\r"
    exp_continue
  }}
  -re {{[Aa]ccept|[Cc]ontinue|[Tt]rust}} {{
    puts stderr "certificate trust prompt rejected; trust the portal certificate in AnyConnect UI first"
    exit 6
  }}
  -re {{yes \(y\)/no \(n\)}} {{
    puts stderr "certificate trust prompt rejected; trust the portal certificate in AnyConnect UI first"
    exit 6
  }}
  -re {{[Ll]ogin failed|[Aa]uthentication failed|[Ll]ogin error}} {{
    puts stderr "authentication failed"
    exit 2
  }}
  -re {{Connection attempt has failed|[Ll]ogin denied}} {{
    puts stderr "connection failed"
    exit 3
  }}
  -re {{state: Connected}} {{
    puts "\nOK: Connected"
  }}
  -re {{\nVPN>}} {{
    puts stderr "stopped at VPN prompt without Connected state"
    catch {{send -- "exit\r"}}
    exit 4
  }}
  timeout {{
    puts stderr "timeout during connect"
    exit 5
  }}
  eof {{
    # vpn -s often exits before printing Connected; caller verifies via status.
  }}
}}
catch {{send -- "exit\r"}}
expect eof
"#
    )
}

fn vpn_bin_reports_connected(vpn_bin: &str) -> bool {
    // Bound hang risk when vpnagentd is wedged ("VPN Service is not available").
    let output = Command::new("timeout")
        .args(["15", vpn_bin, "status"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .or_else(|_| {
            Command::new(vpn_bin)
                .arg("status")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
        });
    match output {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            matches!(
                parse_anyconnect_status(&stdout, &stderr),
                ProviderStatus::Connected
            )
        }
        Err(_) => false,
    }
}

/// Port of IBS expect connect without putting secrets in the process environment.
fn connect_with_expect(params: &AcConnectParams) -> VpnSwitchResult<()> {
    let script = build_expect_script(params);

    let mut child = Command::new("expect")
        .arg("-")
        .env_remove("AC_PASS")
        .env_remove("AC_HOST")
        .env_remove("AC_GROUP")
        .env_remove("AC_USER")
        .env_remove("AC_VPN_BIN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| VpnSwitchError::new(ErrorKind::Generic, format!("spawn expect: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes()).map_err(|e| {
            VpnSwitchError::new(ErrorKind::Generic, format!("write expect script: {e}"))
        })?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| VpnSwitchError::new(ErrorKind::Generic, format!("expect wait: {e}")))?;
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    if !output.status.success() {
        let msg = if stderr.trim().is_empty() {
            stdout
        } else {
            stderr
        };
        return Err(VpnSwitchError::new(
            ErrorKind::Generic,
            format!("anyconnect expect failed: {}", msg.trim()),
        ));
    }
    let saw_ok = stdout.to_ascii_lowercase().contains("ok: connected")
        || stderr.to_ascii_lowercase().contains("ok: connected");
    if saw_ok || vpn_bin_reports_connected(&params.vpn_bin) {
        return Ok(());
    }
    Err(VpnSwitchError::new(
        ErrorKind::Generic,
        "anyconnect expect finished without Connected state",
    ))
}

fn connect_with_printf(params: &AcConnectParams) -> VpnSwitchResult<()> {
    // Bound hang risk when expect is missing (e.g. cert prompts with no reader).
    let mut child = Command::new("timeout")
        .args(["90", &params.vpn_bin, "-s"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .or_else(|_| {
            Command::new(&params.vpn_bin)
                .arg("-s")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
        })
        .map_err(|e| {
            VpnSwitchError::new(ErrorKind::Generic, format!("spawn {}: {e}", params.vpn_bin))
        })?;

    let answers = printf_connect_answers(params);
    if let Some(mut stdin) = child.stdin.take() {
        for line in &answers {
            writeln!(stdin, "{line}").map_err(|e| {
                VpnSwitchError::new(ErrorKind::Generic, format!("write vpn stdin: {e}"))
            })?;
        }
    }

    let output = child
        .wait_with_output()
        .map_err(|e| VpnSwitchError::new(ErrorKind::Generic, format!("vpn -s wait: {e}")))?;
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let text = format!("{stdout}\n{stderr}");
    let lower = text.to_ascii_lowercase();
    if looks_like_cert_trust_prompt(&lower) {
        return Err(VpnSwitchError::new(
            ErrorKind::Generic,
            "certificate trust prompt rejected; trust the portal certificate in AnyConnect UI first",
        ));
    }
    if lower.contains("login failed") || lower.contains("authentication failed") {
        return Err(VpnSwitchError::new(
            ErrorKind::ProviderAuth,
            format!("anyconnect connect failed: {}", stderr.trim()),
        ));
    }
    // GNU timeout exits 124 on timeout.
    if output.status.code() == Some(124) {
        return Err(VpnSwitchError::new(
            ErrorKind::Timeout,
            "anyconnect printf connect timed out after 90s",
        ));
    }
    if !output.status.success()
        && !lower.contains("state: connected")
        && !lower.contains(">> state: connected")
    {
        return Err(VpnSwitchError::new(
            ErrorKind::Generic,
            format!("anyconnect connect failed: {}", text.trim()),
        ));
    }
    Ok(())
}

fn looks_like_cert_trust_prompt(lower: &str) -> bool {
    (lower.contains("trust") || lower.contains("accept") || lower.contains("continue"))
        && (lower.contains("certificate")
            || lower.contains("cert ")
            || lower.contains("security")
            || lower.contains("yes (y)/no (n)"))
}

/// Best-effort kill of AnyConnect posture / hung connect script (bypasses CommandRunner
/// so unit tests and ScriptedRunner queues are unaffected).
fn interrupt_hanging_connect(vpn: &Vpn) {
    let _ = Command::new("pkill").args(["-f", "aciseposture"]).output();
    if let Some(script) = AnyConnectProvider::script_opt(vpn) {
        let pat = format!("{script} connect");
        let _ = Command::new("pkill").args(["-f", &pat]).output();
    }
    let _ = Command::new("pkill")
        .args(["-f", "/opt/cisco/anyconnect/bin/vpn -s"])
        .output();
}

fn map_ac_error(vpn: &Vpn, stderr: &str) -> VpnSwitchError {
    let m = stderr.to_ascii_lowercase();
    let kind = if m.contains("login")
        || m.contains("password")
        || m.contains("credential")
        || m.contains("auth")
    {
        ErrorKind::ProviderAuth
    } else if m.contains("timeout") || m.contains("timed out") {
        ErrorKind::Timeout
    } else {
        ErrorKind::Generic
    };
    let mut err = VpnSwitchError::new(
        kind,
        format!("anyconnect connect failed: {}", stderr.trim()),
    )
    .with_vpn(&vpn.id);
    if kind == ErrorKind::ProviderAuth {
        err = err.with_hint("check secrets file / AnyConnect host,user, password");
    }
    err
}

fn b64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let mut n = (chunk[0] as u32) << 16;
        if chunk.len() > 1 {
            n |= (chunk[1] as u32) << 8;
        }
        if chunk.len() > 2 {
            n |= chunk[2] as u32;
        }
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printf_includes_group_without_auto_yes() {
        let params = AcConnectParams {
            vpn_bin: default_vpn_bin().into(),
            host: "vpn.example".into(),
            group: "Employees".into(),
            user: "alice".into(),
            password: "s3cret".into(),
        };
        let answers = printf_connect_answers(&params);
        assert_eq!(
            answers,
            vec![
                "connect vpn.example".to_string(),
                "Employees".into(),
                "alice".into(),
                "s3cret".into(),
            ]
        );
    }

    #[test]
    fn expect_script_has_no_pass_env_and_rejects_trust() {
        let params = AcConnectParams {
            vpn_bin: default_vpn_bin().into(),
            host: "vpn.example".into(),
            group: String::new(),
            user: "alice".into(),
            password: "s3cret".into(),
        };
        let script = build_expect_script(&params);
        assert!(script.contains("log_user 0"));
        assert!(!script.contains("$env(AC_"));
        assert!(!script.contains("AC_PASS"));
        assert!(script.contains("binary decode base64"));
        assert!(script.contains("certificate trust prompt rejected"));
        // vpn -s may EOF before printing Connected; caller verifies via status.
        assert!(script.contains("eof {"));
        assert!(!script.contains("unexpected EOF without Connected state"));
        assert!(!script.contains(r#"send -- "y\r""#));
    }

    #[test]
    fn detects_cert_trust_in_printf_output() {
        assert!(looks_like_cert_trust_prompt(
            "please accept the security certificate yes (y)/no (n)"
        ));
        assert!(!looks_like_cert_trust_prompt("state: connected"));
    }

    #[test]
    fn status_ignores_bare_connected_substring() {
        assert_eq!(
            parse_anyconnect_status("info: previously connected yesterday", ""),
            ProviderStatus::Disconnected
        );
    }
}

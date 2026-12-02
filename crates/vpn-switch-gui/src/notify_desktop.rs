//! Best-effort desktop notifications via `notify-send` (no hard dependency).

use std::process::Command;

pub fn notify(summary: &str, body: &str) {
    let result = Command::new("notify-send")
        .arg("--app-name=VPN Switch")
        .arg("--urgency=normal")
        .arg(summary)
        .arg(body)
        .output();
    match result {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            tracing::debug!(
                "notify-send failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Err(e) => {
            tracing::debug!("notify-send unavailable: {e}");
        }
    }
}

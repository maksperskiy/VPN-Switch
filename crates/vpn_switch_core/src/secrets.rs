//! Per-VPN AnyConnect secrets (never stored in config.yaml).

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::config::AnyconnectOpts;
use crate::error::{ErrorKind, VpnSwitchError, VpnSwitchResult};

pub const LEGACY_CREDS_PATH: &str = ".config/anyconnect/credentials";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AcSecrets {
    pub host: Option<String>,
    pub group: Option<String>,
    pub user: Option<String>,
    pub password: Option<String>,
}

impl AcSecrets {
    pub fn is_empty(&self) -> bool {
        self.host.is_none()
            && self.group.is_none()
            && self.user.is_none()
            && self.password.is_none()
    }
}

/// Effective connect parameters: YAML base, then non-empty secrets override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcConnectParams {
    pub vpn_bin: String,
    pub host: String,
    pub group: String,
    pub user: String,
    pub password: String,
}

pub fn default_vpn_bin() -> &'static str {
    "/opt/cisco/anyconnect/bin/vpn"
}

pub fn secrets_dir(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("secrets")
}

pub fn secrets_path(config_path: &Path, vpn_id: &str) -> PathBuf {
    secrets_dir(config_path).join(vpn_id)
}

pub fn legacy_credentials_path() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(LEGACY_CREDS_PATH)
}

pub fn parse_credentials_str(text: &str) -> AcSecrets {
    let mut out = AcSecrets::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("HOST=") {
            out.host = non_empty(rest);
        } else if let Some(rest) = line.strip_prefix("GROUP=") {
            out.group = non_empty(rest);
        } else if let Some(rest) = line.strip_prefix("USER=") {
            out.user = non_empty(rest);
        } else if let Some(rest) = line.strip_prefix("PASSWORD=") {
            out.password = non_empty(rest);
        }
    }
    out
}

pub fn read_credentials_file(path: &Path) -> VpnSwitchResult<AcSecrets> {
    let text = fs::read_to_string(path).map_err(|e| {
        VpnSwitchError::new(
            ErrorKind::Generic,
            format!("read credentials {}: {e}", path.display()),
        )
    })?;
    Ok(parse_credentials_str(&text))
}

pub fn secrets_read(config_path: &Path, vpn_id: &str) -> VpnSwitchResult<AcSecrets> {
    let path = secrets_path(config_path, vpn_id);
    if !path.exists() {
        return Ok(AcSecrets::default());
    }
    read_credentials_file(&path)
}

/// Best-effort remove of `secrets/<vpn_id>` (missing file is OK).
pub fn secrets_remove(config_path: &Path, vpn_id: &str) -> VpnSwitchResult<()> {
    let path = secrets_path(config_path, vpn_id);
    if !path.exists() {
        return Ok(());
    }
    fs::remove_file(&path).map_err(|e| {
        VpnSwitchError::new(
            ErrorKind::Generic,
            format!("remove secrets {}: {e}", path.display()),
        )
    })
}

/// Write secrets atomically-ish; mode 0600, dir 0700.
/// If `keep_password_if_empty` and password is None/empty, preserve existing PASSWORD.
pub fn secrets_write(
    config_path: &Path,
    vpn_id: &str,
    mut secrets: AcSecrets,
    keep_password_if_empty: bool,
) -> VpnSwitchResult<PathBuf> {
    let dir = secrets_dir(config_path);
    fs::create_dir_all(&dir).map_err(|e| {
        VpnSwitchError::new(
            ErrorKind::Generic,
            format!("create secrets dir {}: {e}", dir.display()),
        )
    })?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));

    let path = secrets_path(config_path, vpn_id);
    if keep_password_if_empty
        && secrets
            .password
            .as_ref()
            .map(|p| p.is_empty())
            .unwrap_or(true)
    {
        if let Ok(existing) = secrets_read(config_path, vpn_id) {
            if secrets
                .password
                .as_ref()
                .map(|p| p.is_empty())
                .unwrap_or(true)
            {
                secrets.password = existing.password;
            }
        }
    }

    let body = format_secrets(&secrets);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true).mode(0o600);
    let mut f = opts.open(&path).map_err(|e| {
        VpnSwitchError::new(
            ErrorKind::Generic,
            format!("write secrets {}: {e}", path.display()),
        )
    })?;
    f.write_all(body.as_bytes()).map_err(|e| {
        VpnSwitchError::new(
            ErrorKind::Generic,
            format!("write secrets {}: {e}", path.display()),
        )
    })?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    Ok(path)
}

pub fn format_secrets(s: &AcSecrets) -> String {
    let mut lines = Vec::new();
    if let Some(v) = &s.host {
        if !v.is_empty() {
            lines.push(format!("HOST={v}"));
        }
    }
    if let Some(v) = &s.group {
        if !v.is_empty() {
            lines.push(format!("GROUP={v}"));
        }
    }
    if let Some(v) = &s.user {
        if !v.is_empty() {
            lines.push(format!("USER={v}"));
        }
    }
    if let Some(v) = &s.password {
        if !v.is_empty() {
            lines.push(format!("PASSWORD={v}"));
        }
    }
    lines.push(String::new());
    lines.join("\n")
}

pub fn merge_connect_params(
    opts: &AnyconnectOpts,
    secrets: &AcSecrets,
) -> VpnSwitchResult<AcConnectParams> {
    let vpn_bin = opts
        .vpn_bin
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_vpn_bin())
        .to_string();
    crate::path_policy::validate_vpn_bin(&vpn_bin)?;

    // Spec: YAML base, secrets override when non-empty.
    let host = {
        let y = opts.host.as_deref().unwrap_or("").trim();
        let s = secrets.host.as_deref().unwrap_or("").trim();
        if !s.is_empty() {
            s.to_string()
        } else {
            y.to_string()
        }
    };
    let group = {
        let y = opts.group.as_deref().unwrap_or("").trim();
        let s = secrets.group.as_deref().unwrap_or("").trim();
        if !s.is_empty() {
            s.to_string()
        } else {
            y.to_string()
        }
    };
    let user = {
        let y = opts.user.as_deref().unwrap_or("").trim();
        let s = secrets.user.as_deref().unwrap_or("").trim();
        if !s.is_empty() {
            s.to_string()
        } else {
            y.to_string()
        }
    };
    let password = secrets
        .password
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("")
        .to_string();

    if host.is_empty() {
        return Err(VpnSwitchError::validation(
            "anyconnect host is empty (set in config or secrets file)",
        ));
    }
    if user.is_empty() {
        return Err(VpnSwitchError::validation(
            "anyconnect user is empty (set in config or secrets file)",
        ));
    }
    if password.is_empty() {
        return Err(VpnSwitchError::validation("anyconnect password is empty")
            .with_hint("write PASSWORD=… to ~/.config/vpn-switch/secrets/<vpn-id> (chmod 600)"));
    }

    Ok(AcConnectParams {
        vpn_bin,
        host,
        group,
        user,
        password,
    })
}

fn non_empty(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AnyconnectOpts;

    #[test]
    fn parse_credentials_ignores_comments() {
        let s =
            parse_credentials_str("# hi\nHOST=dmz.example\nGROUP=G1\nUSER=u\nPASSWORD=s3cret\n\n");
        assert_eq!(s.host.as_deref(), Some("dmz.example"));
        assert_eq!(s.group.as_deref(), Some("G1"));
        assert_eq!(s.user.as_deref(), Some("u"));
        assert_eq!(s.password.as_deref(), Some("s3cret"));
    }

    #[test]
    fn merge_secrets_override_yaml() {
        let opts = AnyconnectOpts {
            script: String::new(),
            vpn_bin: None,
            host: Some("yaml-host".into()),
            group: Some("yaml-g".into()),
            user: Some("yaml-u".into()),
        };
        let sec = AcSecrets {
            host: Some("sec-host".into()),
            group: None,
            user: Some("sec-u".into()),
            password: Some("pw".into()),
        };
        let p = merge_connect_params(&opts, &sec).unwrap();
        assert_eq!(p.host, "sec-host");
        assert_eq!(p.group, "yaml-g");
        assert_eq!(p.user, "sec-u");
        assert_eq!(p.password, "pw");
        assert_eq!(p.vpn_bin, default_vpn_bin());
    }

    #[test]
    fn merge_requires_password() {
        let opts = AnyconnectOpts {
            script: String::new(),
            vpn_bin: None,
            host: Some("h".into()),
            group: None,
            user: Some("u".into()),
        };
        let err = merge_connect_params(&opts, &AcSecrets::default()).unwrap_err();
        assert!(err.message.contains("password"));
    }
}

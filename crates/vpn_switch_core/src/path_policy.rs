//! Path validation for AnyConnect binaries/scripts and the privileged helper.

use std::path::{Component, Path, PathBuf};

use crate::error::{VpnSwitchError, VpnSwitchResult};

const VPN_BIN_PREFIXES: &[&str] = &["/opt/cisco/anyconnect/", "/opt/cisco/secureclient/"];

const HELPER_FIXED: &[&str] = &[
    "/usr/libexec/vpn-switch-priv",
    "/usr/local/libexec/vpn-switch-priv",
];

/// Absolute path under Cisco AnyConnect / Secure Client install prefixes.
pub fn validate_vpn_bin(path: &str) -> VpnSwitchResult<()> {
    let path = path.trim();
    if path.is_empty() {
        return Err(VpnSwitchError::validation(
            "anyconnect.vpn_bin must be non-empty",
        ));
    }
    reject_unsafe_path(path, "anyconnect.vpn_bin")?;
    if !VPN_BIN_PREFIXES.iter().any(|p| path.starts_with(p)) {
        return Err(VpnSwitchError::validation(format!(
            "anyconnect.vpn_bin '{path}' must be under /opt/cisco/anyconnect/ or /opt/cisco/secureclient/"
        )));
    }
    Ok(())
}

/// Absolute path without `..` (user-approved helper script).
/// If the path exists, it must canonicalize to a regular file (symlink targets checked).
pub fn validate_script_path(path: &str) -> VpnSwitchResult<()> {
    let path = path.trim();
    if path.is_empty() {
        return Ok(());
    }
    reject_unsafe_path(path, "anyconnect.script")?;
    let p = Path::new(path);
    if p.exists() {
        let canon = p.canonicalize().map_err(|e| {
            VpnSwitchError::validation(format!(
                "anyconnect.script '{path}' canonicalize failed: {e}"
            ))
        })?;
        if !canon.is_file() {
            return Err(VpnSwitchError::validation(format!(
                "anyconnect.script '{}' must be a regular file",
                canon.display()
            )));
        }
        reject_unsafe_path(canon.to_str().unwrap_or(""), "anyconnect.script")?;
    }
    Ok(())
}

fn reject_unsafe_path(path: &str, field: &str) -> VpnSwitchResult<()> {
    let p = Path::new(path);
    if path.is_empty() || !p.is_absolute() {
        return Err(VpnSwitchError::validation(format!(
            "{field} '{path}' must be an absolute path"
        )));
    }
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(VpnSwitchError::validation(format!(
            "{field} '{path}' must not contain '..'"
        )));
    }
    Ok(())
}

/// Whether `VPN_SWITCH_PRIV` / discovered path is an allowed helper binary.
pub fn is_allowed_helper_path(path: &Path) -> bool {
    let Ok(canon) = path.canonicalize() else {
        return false;
    };
    if !canon.is_file() {
        return false;
    }
    if HELPER_FIXED.iter().any(|p| {
        Path::new(p)
            .canonicalize()
            .map(|c| c == canon)
            .unwrap_or(false)
            || Path::new(p) == canon.as_path()
    }) {
        return true;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Ok(exe_canon) = exe.canonicalize() {
            for candidate in helper_candidates_from_exe_dir(exe_canon.parent()) {
                if canon == candidate {
                    return true;
                }
            }
        }
    }
    false
}

/// Candidate next to current executable (logical, may not exist yet).
pub fn helper_beside_exe() -> Option<PathBuf> {
    helper_candidates().into_iter().next()
}

/// Discovery order: beside the binary, then `../libexec/` (deb / stage layout).
pub fn helper_candidates() -> Vec<PathBuf> {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return Vec::new(),
    };
    helper_candidates_from_exe_dir(exe.parent())
}

fn helper_candidates_from_exe_dir(dir: Option<&Path>) -> Vec<PathBuf> {
    let Some(dir) = dir else {
        return Vec::new();
    };
    let mut out = vec![dir.join("vpn-switch-priv")];
    if let Some(parent) = dir.parent() {
        out.push(parent.join("libexec").join("vpn-switch-priv"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_default_vpn_bin() {
        validate_vpn_bin("/opt/cisco/anyconnect/bin/vpn").unwrap();
        validate_vpn_bin("/opt/cisco/secureclient/bin/vpn").unwrap();
    }

    #[test]
    fn rejects_arbitrary_vpn_bin() {
        assert!(validate_vpn_bin("/tmp/evil").is_err());
        assert!(validate_vpn_bin("vpn").is_err());
        assert!(validate_vpn_bin("/opt/cisco/anyconnect/../evil").is_err());
    }

    #[test]
    fn script_must_be_absolute() {
        validate_script_path("").unwrap();
        validate_script_path("/usr/local/bin/ac.sh").unwrap();
        assert!(validate_script_path("relative.sh").is_err());
        assert!(validate_script_path("/opt/../tmp/x").is_err());
    }

    #[test]
    fn script_rejects_directory_if_exists() {
        let err = validate_script_path("/tmp").unwrap_err();
        assert!(err.message.contains("regular file") || err.message.contains("absolute"));
    }
}

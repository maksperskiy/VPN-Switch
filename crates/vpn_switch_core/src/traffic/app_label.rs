use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Resolve display label for a pid + optional ss comm name.
pub fn resolve_process(pid: u32, ss_comm: Option<&str>) -> (Option<String>, Option<String>) {
    let exe = read_exe(pid);
    let label = label_from_exe(exe.as_deref(), ss_comm);
    (exe, label)
}

fn read_exe(pid: u32) -> Option<String> {
    let link = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let s = link.to_string_lossy();
    // Kernel may suffix " (deleted)"
    let clean = s.trim_end_matches(" (deleted)");
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_string())
    }
}

fn label_from_exe(exe: Option<&str>, ss_comm: Option<&str>) -> Option<String> {
    let base = exe
        .map(Path::new)
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .map(str::to_string);
    if let Some(ref b) = base {
        if let Some(desktop) = desktop_label_for_bin(b) {
            return Some(desktop);
        }
        return Some(b.clone());
    }
    ss_comm
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "-")
        .map(str::to_string)
}

fn desktop_label_for_bin(bin_base: &str) -> Option<String> {
    let map = desktop_cache();
    let guard = map.lock().ok()?;
    guard.get(bin_base).cloned()
}

fn desktop_cache() -> &'static Mutex<HashMap<String, String>> {
    use std::sync::OnceLock;
    static CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(scan_desktop_bins()))
}

fn scan_desktop_bins() -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut dirs = vec![
        PathBuf::from("/usr/share/applications"),
        PathBuf::from("/usr/local/share/applications"),
    ];
    if let Ok(home) = std::env::var("HOME") {
        dirs.push(PathBuf::from(home).join(".local/share/applications"));
    }
    for dir in dirs {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let path = ent.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let Some((bin, name)) = parse_desktop(&text, &path) else {
                continue;
            };
            out.entry(bin).or_insert(name);
        }
    }
    out
}

/// Extract (binary basename, display label) from a .desktop file body.
pub fn parse_desktop(text: &str, path: &Path) -> Option<(String, String)> {
    let mut name: Option<String> = None;
    let mut exec: Option<String> = None;
    let mut in_desktop_entry = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        if let Some(v) = line.strip_prefix("Name=") {
            if name.is_none() {
                name = Some(v.to_string());
            }
        } else if let Some(v) = line.strip_prefix("Exec=") {
            if exec.is_none() {
                exec = Some(v.to_string());
            }
        }
    }
    let exec = exec?;
    // Exec may be `env FOO=1 /usr/bin/foo %u` or `foo %F`
    let bin = exec_binary_basename(&exec)?;
    let label = name.unwrap_or_else(|| {
        path.file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&bin)
            .to_string()
    });
    Some((bin, label))
}

pub fn exec_binary_basename(exec: &str) -> Option<String> {
    let mut tokens = exec.split_whitespace();
    while let Some(tok) = tokens.next() {
        if tok.contains('=') && !tok.starts_with('/') {
            // env assignments like FOO=bar
            continue;
        }
        if tok == "env" {
            continue;
        }
        let path = Path::new(tok);
        let base = path.file_name()?.to_str()?.to_string();
        if base.is_empty() {
            return None;
        }
        return Some(base);
    }
    None
}

/// Parse `users:(("Telegram",pid=1234,fd=28))` → (comm, pid).
pub fn parse_ss_users(users_tok: &str) -> Option<(String, u32)> {
    let rest = users_tok.strip_prefix("users:(")?;
    // First ("name",pid=N
    let name_start = rest.find("(\"")?;
    let after = &rest[name_start + 2..];
    let name_end = after.find('"')?;
    let comm = after[..name_end].to_string();
    let pid_key = "pid=";
    let pid_pos = after.find(pid_key)?;
    let pid_str = &after[pid_pos + pid_key.len()..];
    let pid_digits: String = pid_str.chars().take_while(|c| c.is_ascii_digit()).collect();
    let pid: u32 = pid_digits.parse().ok()?;
    Some((comm, pid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn parses_ss_users_token() {
        let (comm, pid) =
            parse_ss_users(r#"users:(("Telegram",pid=4242,fd=28))"#).expect("users");
        assert_eq!(comm, "Telegram");
        assert_eq!(pid, 4242);
    }

    #[test]
    fn parses_desktop_exec() {
        let text = "\
[Desktop Entry]
Name=Telegram Desktop
Exec=/usr/bin/telegram-desktop -- %u
Type=Application
";
        let (bin, name) =
            parse_desktop(text, Path::new("/usr/share/applications/org.telegram.desktop.desktop"))
                .unwrap();
        assert_eq!(bin, "telegram-desktop");
        assert_eq!(name, "Telegram Desktop");
    }

    #[test]
    fn exec_basename_skips_env() {
        assert_eq!(
            exec_binary_basename("env MOZ_ENABLE_WAYLAND=1 /usr/lib/firefox/firefox %u")
                .as_deref(),
            Some("firefox")
        );
    }
}

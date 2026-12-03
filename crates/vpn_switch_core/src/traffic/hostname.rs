use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Best-effort hostname for a remote IP (config domain reverse map or PTR).
#[derive(Debug, Default)]
pub struct HostnameCache {
    /// ip → (hostname, cached_at); None hostname means negative cache.
    entries: Mutex<HashMap<String, (Option<String>, Instant)>>,
}

const NEGATIVE_TTL: Duration = Duration::from_secs(120);
const POSITIVE_TTL: Duration = Duration::from_secs(600);
/// Cap new PTR lookups per snapshot so sampling stays snappy.
const MAX_PTR_PER_SNAPSHOT: usize = 24;

impl HostnameCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Prefer `config_rev` (domain entries → IP), else PTR via getnameinfo.
    pub fn resolve_many(
        &self,
        ips: impl IntoIterator<Item = String>,
        config_rev: &HashMap<String, String>,
    ) -> HashMap<String, String> {
        let now = Instant::now();
        let mut out = HashMap::new();
        let mut ptr_budget = MAX_PTR_PER_SNAPSHOT;
        let mut guard = match self.entries.lock() {
            Ok(g) => g,
            Err(_) => return out,
        };

        for ip in ips {
            if let Some(d) = config_rev.get(&ip) {
                out.insert(ip.clone(), d.clone());
                guard.insert(ip, (Some(d.clone()), now));
                continue;
            }
            if let Some((name, at)) = guard.get(&ip) {
                let ttl = if name.is_some() {
                    POSITIVE_TTL
                } else {
                    NEGATIVE_TTL
                };
                if now.duration_since(*at) < ttl {
                    if let Some(n) = name {
                        out.insert(ip, n.clone());
                    }
                    continue;
                }
            }
            if ptr_budget == 0 {
                continue;
            }
            ptr_budget -= 1;
            let name = reverse_ptr(&ip);
            guard.insert(ip.clone(), (name.clone(), now));
            if let Some(n) = name {
                out.insert(ip, n);
            }
        }
        out
    }
}

fn reverse_ptr(ip: &str) -> Option<String> {
    let addr: IpAddr = ip.parse().ok()?;
    let name = dns_lookup::lookup_addr(&addr).ok()?;
    let name = name.trim().trim_end_matches('.');
    if name.is_empty() || name == ip {
        return None;
    }
    Some(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_config_reverse_map() {
        let cache = HostnameCache::new();
        let mut rev = HashMap::new();
        rev.insert("1.2.3.4".into(), "portal.example.com".into());
        let got = cache.resolve_many(["1.2.3.4".into()], &rev);
        assert_eq!(
            got.get("1.2.3.4").map(String::as_str),
            Some("portal.example.com")
        );
    }
}

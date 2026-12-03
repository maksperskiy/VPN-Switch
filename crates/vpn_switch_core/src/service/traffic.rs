use super::*;

impl Service {
    /// Sample sockets into the ring buffer and return attributed snapshot.
    pub fn traffic_snapshot(&self, window_sec: u32) -> VpnSwitchResult<TrafficSnapshot> {
        let window_sec = window_sec.clamp(5, 600);
        let sampled = sample_sockets(self.runner.as_ref())?;
        let now = FlowBuffer::now_ms();
        {
            let mut buf = self.flows.lock().map_err(|_| {
                VpnSwitchError::new(ErrorKind::Generic, "flow buffer mutex poisoned")
            })?;
            buf.ingest(sampled, now);
            buf.prune(now, 600);
        }

        let vpn_ifaces = self.connected_vpn_ifaces()?;
        let lan_ifaces = self.guess_lan_ifaces(&vpn_ifaces);

        let raw = {
            let buf = self.flows.lock().map_err(|_| {
                VpnSwitchError::new(ErrorKind::Generic, "flow buffer mutex poisoned")
            })?;
            buf.within_window(now, window_sec)
        };

        // Cache attribution per remote IP for this snapshot.
        let mut attr_cache: HashMap<String, PathHop> = HashMap::new();
        let mut flows = Vec::with_capacity(raw.len());
        for (flow, last_seen_ms) in raw {
            let hop = if let Some(h) = attr_cache.get(&flow.remote_ip) {
                h.clone()
            } else {
                let h = attribute_dst(
                    self.runner.as_ref(),
                    &flow.remote_ip,
                    &vpn_ifaces,
                    &lan_ifaces,
                )?;
                attr_cache.insert(flow.remote_ip.clone(), h.clone());
                h
            };
            flows.push(AttributedFlow {
                flow,
                hop,
                last_seen_ms,
            });
        }

        let config_rev = self.config_domain_reverse_map();
        let ips: Vec<String> = flows
            .iter()
            .map(|f| f.flow.remote_ip.clone())
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();
        let host_map = self.hostnames.resolve_many(ips, &config_rev);
        let edges = aggregate_edges(&flows, &host_map);
        Ok(TrafficSnapshot {
            window_sec,
            flows,
            edges,
        })
    }

    /// domain entry value → resolved IPs inverted to IP → domain (first wins).
    fn config_domain_reverse_map(&self) -> HashMap<String, String> {
        const TTL: Duration = Duration::from_secs(60);
        if let Ok(guard) = self.domain_rev.lock() {
            if guard.0.elapsed() < TTL {
                return guard.1.clone();
            }
        }
        let Ok(cfg_guard) = self.lock() else {
            return HashMap::new();
        };
        let domains = collect_domain_entries(&cfg_guard.config, None);
        drop(cfg_guard);
        let Ok(resolved) = resolve_domains(&domains) else {
            return HashMap::new();
        };
        let mut rev = HashMap::new();
        for (domain, ips) in resolved {
            for ip in ips {
                rev.entry(ip.to_string()).or_insert_with(|| domain.clone());
            }
        }
        if let Ok(mut guard) = self.domain_rev.lock() {
            *guard = (Instant::now(), rev.clone());
        }
        rev
    }

    fn connected_vpn_ifaces(&self) -> VpnSwitchResult<HashMap<String, String>> {
        let guard = self.lock()?;
        let vpns = guard.config.vpns.clone();
        drop(guard);
        let mut map = HashMap::new();
        for v in &vpns {
            let provider = self.provider_for(v)?;
            if !matches!(provider.status(v)?, ProviderStatus::Connected) {
                continue;
            }
            if let Some(iface) = provider.iface(v)? {
                map.insert(iface, v.id.clone());
            }
        }
        Ok(map)
    }

    fn guess_lan_ifaces(&self, vpn_ifaces: &HashMap<String, String>) -> Vec<String> {
        let Ok(out) = self.runner.run("ip", &["-o", "link", "show"]) else {
            return vec![];
        };
        let mut lans = Vec::new();
        for line in out.stdout.lines() {
            let Some((_, rest)) = line.split_once(": ") else {
                continue;
            };
            let name = rest
                .split([':', '@'])
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            if name.is_empty() || name == "lo" {
                continue;
            }
            if vpn_ifaces.contains_key(&name) {
                continue;
            }
            if name.starts_with("en")
                || name.starts_with("eth")
                || name.starts_with("wl")
                || name.starts_with("em")
            {
                lans.push(name);
            }
        }
        lans
    }
}

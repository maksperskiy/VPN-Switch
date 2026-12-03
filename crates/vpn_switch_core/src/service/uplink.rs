use super::*;

impl Service {
    pub fn uplink_list(&self) -> VpnSwitchResult<Vec<UplinkView>> {
        let guard = self.lock()?;
        let live = live_uplinks(self.runner.as_ref(), &guard.config)?;
        Ok(live
            .into_iter()
            .map(|u| {
                let enabled = guard
                    .config
                    .uplinks
                    .iter()
                    .find(|x| x.id == u.id)
                    .map(|x| x.enabled)
                    .unwrap_or(true);
                UplinkView {
                    id: u.id,
                    name: u.name,
                    kind: u.kind,
                    iface: u.iface,
                    up: u.up,
                    gateway: u.gateway,
                    routing_table: u.routing_table,
                    is_default_effective: u.is_default_effective,
                    enabled,
                }
            })
            .collect())
    }

    pub fn set_default_uplink(&self, id: &str) -> VpnSwitchResult<ReconcileReport> {
        {
            let mut guard = self.lock()?;
            let id = id.trim();
            if id != "auto" && !guard.config.uplinks.iter().any(|u| u.id == id) {
                return Err(VpnSwitchError::validation(format!(
                    "unknown uplink id '{id}'"
                )));
            }
            guard.config.settings.default_uplink = id.to_string();
            validate_config(&guard.config)?;
            self.persist(&guard)?;
        }
        self.uplink_reconcile(true)
    }

    /// Re-apply default route to preferred/failover uplink. `elevate` allows pkexec.
    pub fn uplink_reconcile(&self, elevate: bool) -> VpnSwitchResult<ReconcileReport> {
        self.runner.set_elevate(elevate);
        let result = (|| {
            let config = self.lock()?.config.clone();
            if config.uplinks.is_empty() {
                return Ok(ReconcileReport::default());
            }
            let runner = Arc::clone(&self.runner);
            reconcile_default(runner.as_ref(), &config, |cmds| {
                execute_commands(runner.as_ref(), cmds, false, Vec::new()).map(|_| ())
            })
        })();
        self.runner.set_elevate(true);
        result
    }

    pub fn routes_apply_uplinks(&self, dry_run: bool) -> VpnSwitchResult<ApplyReport> {
        let config = self.lock()?.config.clone();
        let links = list_link_operstate(self.runner.as_ref())?;
        let mut ifaces = HashMap::new();
        let mut gateways = HashMap::new();
        for up in &config.uplinks {
            if !up.enabled {
                continue;
            }
            if let Some((iface, true)) = pick_iface_for_uplink(up, &links) {
                if let Some(gw) = gateway_for_iface(self.runner.as_ref(), &iface) {
                    gateways.insert(up.id.clone(), gw);
                }
                ifaces.insert(up.id.clone(), iface);
            }
        }
        let domains = collect_domain_entries(&config, None);
        // Only uplink domains matter; resolve_domains ignores non-domain — OK to pass all.
        let resolved = resolve_domains(&domains)?;
        let set = build_uplink_plan(&config, &ifaces, &gateways, &resolved)?;
        let mut commands = Vec::new();
        let mut warnings = set.warnings.clone();
        for plan in &set.plans {
            if plan.iface.is_none() {
                warnings.push(format!("uplink {}: no iface, skipped", plan.vpn_id));
                continue;
            }
            commands.extend(commands_for_apply(plan));
        }
        // App (cgroup/fwmark) plans for uplink targets.
        let app_set = build_app_plan(&config);
        warnings.extend(app_set.warnings);
        for t in app_set.targets {
            if config.uplinks.iter().any(|u| u.id == t.target_id) {
                commands.extend(t.commands);
            }
        }
        if dry_run {
            return Ok(ApplyReport {
                dry_run: true,
                commands: commands.iter().map(|c| c.join(" ")).collect(),
                warnings,
            });
        }
        self.runner.set_elevate(true);
        execute_commands(self.runner.as_ref(), &commands, false, warnings)
    }

    /// Update VPN display/provider settings (not groups/entries). Persists config.yaml.
    pub fn uplink_group_list(&self, uplink: &str) -> VpnSwitchResult<Vec<Group>> {
        let guard = self.lock()?;
        let u = find_uplink(&guard.config, uplink)?;
        Ok(u.groups.clone())
    }

    /// Ensure uplink has at least one group; returns its id (`default` if created).
    pub fn uplink_ensure_group(&self, uplink: &str) -> VpnSwitchResult<String> {
        let mut guard = self.lock()?;
        let u = find_uplink_mut(&mut guard.config, uplink)?;
        if let Some(g) = u
            .groups
            .iter()
            .find(|g| g.enabled)
            .or_else(|| u.groups.first())
        {
            return Ok(g.id.clone());
        }
        u.groups.push(Group {
            id: "default".into(),
            name: "Default".into(),
            enabled: true,
            entries: vec![],
        });
        self.persist(&guard)?;
        Ok("default".into())
    }

    pub fn uplink_entry_add(&self, uplink: &str, group: &str, entry: Entry) -> VpnSwitchResult<()> {
        validate_entry(&entry)?;
        let mut guard = self.lock()?;
        let u = find_uplink_mut(&mut guard.config, uplink)?;
        let g = u.groups.iter_mut().find(|g| g.id == group).ok_or_else(|| {
            VpnSwitchError::new(ErrorKind::NotFound, format!("group '{group}' not found"))
                .with_group(group)
        })?;
        if g.entries
            .iter()
            .any(|e| e.entry_type == entry.entry_type && e.value == entry.value)
        {
            return Ok(());
        }
        g.entries.push(entry);
        self.persist(&guard)?;
        Ok(())
    }
}

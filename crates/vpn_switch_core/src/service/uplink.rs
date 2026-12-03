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

    pub fn uplink_update_meta(&self, id: &str, update: UplinkMetaUpdate) -> VpnSwitchResult<()> {
        if update.name.trim().is_empty() {
            return Err(VpnSwitchError::validation("uplink name must be non-empty"));
        }
        let mut guard = self.lock()?;
        let u = find_uplink_mut(&mut guard.config, id)?;
        u.name = update.name.trim().to_string();
        u.enabled = update.enabled;
        u.routing_table = update.routing_table;
        u.iface = update
            .iface
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        validate_config(&guard.config)?;
        self.persist(&guard)?;
        Ok(())
    }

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

    pub fn uplink_group_add(
        &self,
        uplink: &str,
        group_id: &str,
        name: Option<&str>,
    ) -> VpnSwitchResult<()> {
        let mut guard = self.lock()?;
        let u = find_uplink_mut(&mut guard.config, uplink)?;
        if u.groups.iter().any(|g| g.id == group_id) {
            return Err(VpnSwitchError::new(
                ErrorKind::AlreadyExists,
                format!("group '{group_id}' already exists"),
            )
            .with_group(group_id));
        }
        u.groups.push(Group {
            id: group_id.to_string(),
            name: name.unwrap_or(group_id).to_string(),
            enabled: true,
            entries: vec![],
        });
        self.persist(&guard)?;
        Ok(())
    }

    pub fn uplink_group_remove(&self, uplink: &str, group_id: &str) -> VpnSwitchResult<()> {
        let mut guard = self.lock()?;
        let u = find_uplink_mut(&mut guard.config, uplink)?;
        let before = u.groups.len();
        u.groups.retain(|g| g.id != group_id);
        if u.groups.len() == before {
            return Err(VpnSwitchError::new(
                ErrorKind::NotFound,
                format!("group '{group_id}' not found"),
            )
            .with_group(group_id));
        }
        self.persist(&guard)?;
        Ok(())
    }

    pub fn uplink_group_set_enabled(
        &self,
        uplink: &str,
        group_id: &str,
        enabled: bool,
    ) -> VpnSwitchResult<()> {
        let mut guard = self.lock()?;
        let g = find_uplink_group_mut(&mut guard.config, uplink, group_id)?;
        g.enabled = enabled;
        self.persist(&guard)?;
        Ok(())
    }

    pub fn uplink_entry_add(&self, uplink: &str, group: &str, entry: Entry) -> VpnSwitchResult<()> {
        validate_entry(&entry)?;
        let mut guard = self.lock()?;
        let g = find_uplink_group_mut(&mut guard.config, uplink, group)?;
        if g.entries.iter().any(|e| {
            e.entry_type == entry.entry_type
                && e.value == entry.value
                && e.app_match == entry.app_match
        }) {
            return Ok(());
        }
        g.entries.push(entry);
        self.persist(&guard)?;
        Ok(())
    }

    pub fn uplink_entry_remove(
        &self,
        uplink: &str,
        group: &str,
        entry_type: EntryType,
        value: &str,
    ) -> VpnSwitchResult<()> {
        let mut guard = self.lock()?;
        let g = find_uplink_group_mut(&mut guard.config, uplink, group)?;
        let before = g.entries.len();
        g.entries
            .retain(|e| !(e.entry_type == entry_type && e.value == value));
        if g.entries.len() == before {
            return Err(VpnSwitchError::new(
                ErrorKind::NotFound,
                format!("entry {entry_type:?}:{value} not found"),
            )
            .with_group(group));
        }
        self.persist(&guard)?;
        Ok(())
    }

    /// Preview policy routes for one uplink (or all when `None`).
    pub fn routes_preview_uplinks(&self, uplink: Option<&str>) -> VpnSwitchResult<RoutingPlanSet> {
        let config = self.lock()?.config.clone();
        if let Some(id) = uplink {
            let _ = find_uplink(&config, id)?;
        }
        let links = list_link_operstate(self.runner.as_ref())?;
        let mut ifaces = HashMap::new();
        let mut gateways = HashMap::new();
        for up in &config.uplinks {
            if !up.enabled {
                continue;
            }
            if uplink.map(|id| id != up.id).unwrap_or(false) {
                continue;
            }
            if let Some((iface, true)) = pick_iface_for_uplink(up, &links) {
                if let Some(gw) = gateway_for_iface(self.runner.as_ref(), &iface) {
                    gateways.insert(up.id.clone(), gw);
                }
                ifaces.insert(up.id.clone(), iface);
            }
        }
        let domains = collect_uplink_domain_entries(&config, uplink);
        let resolved = resolve_domains(&domains)?;
        let mut set = build_uplink_plan(&config, &ifaces, &gateways, &resolved)?;
        if let Some(id) = uplink {
            set.plans.retain(|p| p.vpn_id == id);
        }
        Ok(set)
    }

    pub fn routes_apply_uplinks(
        &self,
        uplink: Option<&str>,
        dry_run: bool,
    ) -> VpnSwitchResult<ApplyReport> {
        let set = self.routes_preview_uplinks(uplink)?;
        let mut commands = Vec::new();
        let mut warnings = set.warnings.clone();
        for plan in &set.plans {
            if plan.iface.is_none() {
                warnings.push(format!("uplink {}: no iface, skipped", plan.vpn_id));
                continue;
            }
            commands.extend(commands_for_apply(plan));
        }
        let app_set = self.apps_preview(uplink)?;
        warnings.extend(app_set.warnings);
        for t in &app_set.targets {
            if self
                .lock()?
                .config
                .uplinks
                .iter()
                .any(|u| u.id == t.target_id)
            {
                commands.extend(t.commands.clone());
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

    pub fn routes_clear_uplinks(&self, uplink: Option<&str>) -> VpnSwitchResult<ApplyReport> {
        let set = self.routes_preview_uplinks(uplink)?;
        let mut commands = Vec::new();
        let mut warnings = set.warnings.clone();
        for plan in &set.plans {
            warnings.extend(plan.warnings.clone());
            commands.extend(commands_for_clear(plan));
        }
        let app_set = self.apps_preview(uplink)?;
        warnings.extend(app_set.warnings);
        for plan in &app_set.targets {
            if self
                .lock()?
                .config
                .uplinks
                .iter()
                .any(|u| u.id == plan.target_id)
            {
                commands.extend(commands_for_app_clear(plan));
            }
        }
        self.runner.set_elevate(true);
        execute_commands(self.runner.as_ref(), &commands, false, warnings)
    }

    pub fn routes_refresh_uplinks(&self, uplink: Option<&str>) -> VpnSwitchResult<ApplyReport> {
        self.routes_apply_uplinks(uplink, false)
    }
}

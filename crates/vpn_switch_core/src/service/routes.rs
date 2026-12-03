use super::*;

impl Service {
    pub fn routes_preview(&self, vpn: Option<&str>) -> VpnSwitchResult<RoutingPlanSet> {
        let (config, ifaces) = self.plan_inputs(vpn)?;
        let domains = collect_domain_entries(&config, vpn);
        let resolved = resolve_domains(&domains)?;
        let mut set = build_plan(&config, Some(&ifaces), &resolved)?;
        if let Some(id) = vpn {
            set.plans.retain(|p| p.vpn_id == id);
        }
        Ok(set)
    }

    /// App (cgroup/fwmark) plan for VPN and/or uplink targets.
    pub fn apps_preview(&self, target: Option<&str>) -> VpnSwitchResult<AppRoutingPlanSet> {
        let config = self.lock()?.config.clone();
        let mut set = build_app_plan(&config);
        if let Some(id) = target {
            set.targets.retain(|t| t.target_id == id);
        }
        Ok(set)
    }

    /// Live matched PIDs + plan for `apps status`.
    pub fn apps_status(&self) -> VpnSwitchResult<serde_json::Value> {
        let config = self.lock()?.config.clone();
        let plan = build_app_plan(&config);
        let matched = crate::apps::classify_process(&config);
        Ok(serde_json::json!({
            "targets": plan.targets,
            "warnings": plan.warnings,
            "matched": matched,
        }))
    }

    pub fn routes_apply(&self, vpn: Option<&str>, dry_run: bool) -> VpnSwitchResult<ApplyReport> {
        let set = self.routes_preview(vpn)?;
        let mut report = self.apply_plan_set(&set, dry_run)?;
        let app_report = self.apps_apply(vpn, dry_run)?;
        report.commands.extend(app_report.commands);
        report.warnings.extend(app_report.warnings);
        Ok(report)
    }

    pub fn apps_apply(&self, target: Option<&str>, dry_run: bool) -> VpnSwitchResult<ApplyReport> {
        let set = self.apps_preview(target)?;
        let mut commands = Vec::new();
        let warnings = set.warnings.clone();
        for plan in &set.targets {
            commands.extend(plan.commands.clone());
        }
        execute_commands(self.runner.as_ref(), &commands, dry_run, warnings)
    }

    pub fn routes_clear(&self, vpn: Option<&str>) -> VpnSwitchResult<ApplyReport> {
        let set = self.routes_preview(vpn)?;
        let mut commands = Vec::new();
        let mut warnings = set.warnings.clone();
        for plan in &set.plans {
            warnings.extend(plan.warnings.clone());
            commands.extend(commands_for_clear(plan));
        }
        let app_set = self.apps_preview(vpn)?;
        warnings.extend(app_set.warnings);
        for plan in &app_set.targets {
            commands.extend(commands_for_app_clear(plan));
        }
        execute_commands(self.runner.as_ref(), &commands, false, warnings)
    }

    pub fn routes_refresh(&self, vpn: Option<&str>) -> VpnSwitchResult<ApplyReport> {
        // resolve_domains always does fresh lookup (no persistent state.json cache yet)
        self.routes_apply(vpn, false)
    }

    pub fn routes_show(&self, vpn: Option<&str>) -> VpnSwitchResult<serde_json::Value> {
        let guard = self.lock()?;
        let vpns: Vec<_> = guard
            .config
            .vpns
            .iter()
            .filter(|v| vpn.map(|id| id == v.id).unwrap_or(true))
            .cloned()
            .collect();
        drop(guard);

        let rules = self.runner.run("ip", &["rule", "list"])?;
        let mut tables = Vec::new();
        for v in &vpns {
            let table = v.routing_table.to_string();
            let out = self.runner.run("ip", &["route", "show", "table", &table])?;
            let client = self.client_routes_for_vpn(v).unwrap_or_default();
            tables.push(serde_json::json!({
                "vpn_id": v.id,
                "table": v.routing_table,
                "routes": out.stdout,
                "client_routes": client,
                "ok": out.success(),
                "stderr": if out.stderr.is_empty() { serde_json::Value::Null } else { serde_json::json!(out.stderr) },
            }));
        }
        Ok(serde_json::json!({
            "rules": rules.stdout,
            "tables": tables,
        }))
    }

    /// Routes pushed by the VPN client into the main table (`dev <iface>`).
    pub fn client_routes(&self, vpn_id: &str) -> VpnSwitchResult<Vec<ClientRoute>> {
        let vpn = {
            let guard = self.lock()?;
            find_vpn(&guard.config, vpn_id)?.clone()
        };
        self.client_routes_for_vpn(&vpn)
    }

    fn client_routes_for_vpn(&self, vpn: &Vpn) -> VpnSwitchResult<Vec<ClientRoute>> {
        let provider = self.provider_for(vpn)?;
        let Some(iface) = provider.iface(vpn)? else {
            return Ok(vec![]);
        };
        list_iface_routes(self.runner.as_ref(), &iface)
    }
}

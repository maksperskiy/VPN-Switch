use super::*;
use crate::providers::{AnyConnectProvider, NetworkManagerProvider};

impl Service {
    pub fn vpn_list(&self) -> VpnSwitchResult<Vec<VpnView>> {
        // Best-effort quiet re-strip of VPN default routes (no pkexec prompt).
        let _ = self.resanitize_connected(false);

        // Failover: re-pin default uplink if preferred iface dropped.
        // uplink_reconcile restores elevate; do not leave the worker thread stuck
        // with elevate=false (RoutesApply / Sanitize need pkexec afterward).
        let _ = self.uplink_reconcile(false);

        let guard = self.lock()?;
        let strip = guard.config.settings.strip_vpn_default_route;
        let mut out = Vec::new();
        for v in &guard.config.vpns {
            let (status, iface, mut warning) = self.live_status(v);
            if status == VpnConnStatus::Connected {
                if let Some(ref ifc) = iface {
                    if strip {
                        if let Ok(routes) = self.runner.run("ip", &["route", "show"]) {
                            if has_default_via_iface(&routes.stdout, ifc) {
                                warning = Some(
                                    "default_route_present — трафик идёт в VPN; Apply routes / reconnect"
                                        .into(),
                                );
                            }
                        }
                    }
                }
            }
            out.push(VpnView {
                id: v.id.clone(),
                name: v.name.clone(),
                source: v.source,
                enabled: v.enabled,
                keep_connected: v.keep_connected,
                status,
                iface,
                routing_table: v.routing_table,
                warning,
                nm_connection: v.nm_connection.clone(),
                anyconnect: v.anyconnect.clone(),
                underlay: v.underlay,
            });
        }
        Ok(out)
    }

    pub fn vpn_update_meta(&self, id: &str, update: VpnMetaUpdate) -> VpnSwitchResult<()> {
        let mut guard = self.lock()?;
        let vpn = find_vpn_mut(&mut guard.config, id)?;
        if vpn.source == Source::CiscoAnyconnect {
            let old_script = vpn
                .anyconnect
                .as_ref()
                .map(|a| a.script.as_str())
                .unwrap_or("");
            let new_script = update
                .anyconnect
                .as_ref()
                .map(|a| a.script.as_str())
                .unwrap_or("");
            if old_script != new_script && !update.allow_script_change {
                return Err(VpnSwitchError::validation(
                    "anyconnect.script change requires allow_script_change confirmation",
                )
                .with_vpn(id)
                .with_hint("confirm script change in GUI or pass allow_script_change"));
            }
        }
        vpn.name = update.name.trim().to_string();
        if vpn.name.is_empty() {
            return Err(VpnSwitchError::validation("vpn name must be non-empty").with_vpn(id));
        }
        vpn.enabled = update.enabled;
        vpn.keep_connected = update.keep_connected;
        vpn.routing_table = update.routing_table;
        vpn.underlay = update.underlay;
        match vpn.source {
            Source::NetworkManager => {
                let conn = update
                    .nm_connection
                    .as_ref()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                vpn.nm_connection = conn;
                vpn.anyconnect = None;
            }
            Source::CiscoAnyconnect => {
                let Some(mut ac) = update.anyconnect else {
                    return Err(VpnSwitchError::validation(
                        "anyconnect block required for cisco_anyconnect",
                    )
                    .with_vpn(id));
                };
                ac.script = ac.script.trim().to_string();
                ac.vpn_bin = ac
                    .vpn_bin
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                ac.host = ac
                    .host
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                ac.group = ac
                    .group
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                ac.user = ac
                    .user
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                vpn.anyconnect = Some(ac);
                vpn.nm_connection = None;
            }
        }
        validate_config(&guard.config)?;
        self.persist(&guard)?;
        Ok(())
    }

    /// Remove a VPN from config.yaml and delete its secrets file (if any).
    /// Does not disconnect or clear live routes — call `vpn_down` / `routes_clear` first if needed.
    pub fn vpn_remove(&self, id: &str) -> VpnSwitchResult<()> {
        let mut guard = self.lock()?;
        let before = guard.config.vpns.len();
        guard.config.vpns.retain(|v| v.id != id);
        if guard.config.vpns.len() == before {
            return Err(
                VpnSwitchError::new(ErrorKind::NotFound, format!("vpn '{id}' not found"))
                    .with_vpn(id),
            );
        }
        validate_config(&guard.config)?;
        self.persist(&guard)?;
        drop(guard);
        let _ = crate::secrets::secrets_remove(&self.config_path, id);
        Ok(())
    }

    /// Add a VPN to config.yaml. Optional password writes secrets/<id>.
    pub fn vpn_add(&self, req: VpnAddRequest, password: Option<&str>) -> VpnSwitchResult<()> {
        let mut guard = self.lock()?;
        let id = req.id.trim().to_string();
        if guard.config.vpns.iter().any(|v| v.id == id) {
            return Err(
                VpnSwitchError::validation(format!("vpn id '{id}' already exists")).with_vpn(&id),
            );
        }
        let name = req.name.trim().to_string();
        if name.is_empty() {
            return Err(VpnSwitchError::validation("vpn name must be non-empty").with_vpn(&id));
        }
        let [lo, hi] = guard.config.settings.table_id_range;
        let table = match req.routing_table {
            Some(t) => t,
            None => next_table(&guard.config, lo, hi).ok_or_else(|| {
                VpnSwitchError::validation(format!("no free routing_table in range [{lo}, {hi}]"))
            })?,
        };
        let mut vpn = Vpn {
            id: id.clone(),
            name,
            source: req.source,
            enabled: req.enabled,
            keep_connected: req.keep_connected,
            nm_connection: None,
            anyconnect: None,
            underlay: Default::default(),
            routing_table: table,
            groups: vec![],
        };
        match req.source {
            Source::NetworkManager => {
                let conn = req
                    .nm_connection
                    .as_ref()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        VpnSwitchError::validation("nm_connection required").with_vpn(&id)
                    })?;
                vpn.nm_connection = Some(conn);
            }
            Source::CiscoAnyconnect => {
                let mut ac = req.anyconnect.unwrap_or(AnyconnectOpts {
                    script: String::new(),
                    vpn_bin: Some(crate::secrets::default_vpn_bin().into()),
                    host: None,
                    group: None,
                    user: None,
                });
                ac.script = ac.script.trim().to_string();
                ac.vpn_bin = ac
                    .vpn_bin
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .or_else(|| Some(crate::secrets::default_vpn_bin().into()));
                ac.host = ac
                    .host
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                ac.group = ac
                    .group
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                ac.user = ac
                    .user
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                vpn.anyconnect = Some(ac);
            }
        }
        let ac_for_secrets = vpn.anyconnect.clone();
        let source = vpn.source;
        guard.config.vpns.push(vpn);
        validate_config(&guard.config)?;
        self.persist(&guard)?;
        drop(guard);

        if matches!(source, Source::CiscoAnyconnect) {
            if let Some(ac) = ac_for_secrets {
                let secrets = AcSecrets {
                    host: ac.host,
                    group: ac.group,
                    user: ac.user,
                    password: password
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                };
                if !secrets.is_empty() {
                    secrets_write(&self.config_path, &id, secrets, false)?;
                }
            }
        }
        Ok(())
    }

    /// Update secrets for a VPN. Empty password keeps existing when `keep_password`.
    pub fn vpn_secrets_write(
        &self,
        id: &str,
        secrets: AcSecrets,
        keep_password: bool,
    ) -> VpnSwitchResult<()> {
        let _ = find_vpn(&self.lock()?.config, id)?;
        secrets_write(&self.config_path, id, secrets, keep_password)?;
        Ok(())
    }

    /// Parse legacy `~/.config/anyconnect/credentials` (or custom path).
    pub fn vpn_secrets_import_legacy(
        &self,
        id: &str,
        from: Option<&Path>,
        write: bool,
    ) -> VpnSwitchResult<AcSecrets> {
        let path = from
            .map(Path::to_path_buf)
            .unwrap_or_else(legacy_credentials_path);
        let secrets = read_credentials_file(&path)?;
        if write {
            let _ = find_vpn(&self.lock()?.config, id)?;
            secrets_write(&self.config_path, id, secrets.clone(), false)?;
        }
        Ok(secrets)
    }

    /// Strip VPN-pushed default /0.0.0.0/1 routes for connected VPNs.
    /// `elevate=false` never prompts pkexec (background maintenance).
    pub fn resanitize_connected(&self, elevate: bool) -> VpnSwitchResult<()> {
        if !self.settings_strip() {
            return Ok(());
        }
        self.runner.set_elevate(elevate);
        let result = (|| {
            let guard = self.lock()?;
            let vpns = guard.config.vpns.clone();
            drop(guard);
            for v in &vpns {
                let provider = self.provider_for(v)?;
                if !matches!(provider.status(v)?, ProviderStatus::Connected) {
                    continue;
                }
                let Some(iface) = provider.iface(v)? else {
                    continue;
                };
                let _ = sanitize_default_route(self.runner.as_ref(), &iface, false);
            }
            Ok(())
        })();
        self.runner.set_elevate(true);
        result
    }

    pub fn vpn_status(&self, id: Option<&str>) -> VpnSwitchResult<Vec<VpnStatus>> {
        let guard = self.lock()?;
        let mut out = Vec::new();
        for v in &guard.config.vpns {
            if id.map(|i| i != v.id).unwrap_or(false) {
                continue;
            }
            let (status, iface, warning) = self.live_status(v);
            out.push(VpnStatus {
                id: v.id.clone(),
                status,
                iface,
                warning,
            });
        }
        Ok(out)
    }

    pub fn vpn_up(&self, id: &str) -> VpnSwitchResult<VpnStatus> {
        let vpn = {
            let guard = self.lock()?;
            find_vpn(&guard.config, id)?.clone()
        };
        // Prefer underlay (with failover) before connect so handshake exits via LAN/Wi‑Fi.
        if let Err(e) = self.bind_vpn_underlay(&vpn) {
            tracing::warn!(vpn = %id, error = %e.message, "underlay bind failed (continuing connect)");
        }
        let provider = self.provider_for(&vpn)?;
        provider.connect(&vpn)?;
        self.wait_until_connected(&vpn, std::time::Duration::from_secs(45))?;
        // Re-bind after connect in case underlay flapped.
        let _ = self.bind_vpn_underlay(&vpn);

        // One elevation session: strip VPN default (with retries — NM often
        // reinstalls it) + apply group routes.
        let mut warning = None;
        let iface = provider.iface(&vpn).ok().flatten();
        if self.settings_strip() {
            if let Some(ref ifc) = iface {
                if let Err(e) = self.strip_default_with_retry(ifc, 6) {
                    warning = Some(format!("sanitizer: {}", e.message));
                }
            } else {
                warning = Some("sanitizer: iface unknown".into());
            }
        }
        if self.settings_apply_on_connect() {
            match self.routes_apply(Some(id), false) {
                Ok(r) => {
                    if !r.warnings.is_empty() {
                        let w = r.warnings.join("; ");
                        warning = Some(warning.map(|p| format!("{p}; {w}")).unwrap_or(w));
                    }
                }
                Err(e) => {
                    warning = Some(
                        warning
                            .map(|p| format!("{p}; apply: {}", e.message))
                            .unwrap_or_else(|| format!("apply: {}", e.message)),
                    );
                }
            }
        }
        if let Some(ref ifc) = iface {
            if self.settings_strip() {
                if let Ok(routes) = self.runner.run("ip", &["route", "show"]) {
                    if has_default_via_iface(&routes.stdout, ifc) {
                        warning = Some("default_route_present".into());
                    }
                }
            }
        }

        let (status, iface, w2) = self.live_status(&vpn);
        Ok(VpnStatus {
            id: id.to_string(),
            status,
            iface,
            warning: warning.or(w2),
        })
    }

    /// Delete full-tunnel hijack routes for `iface`, retrying briefly while the
    /// VPN client may reinstall them. Uses elevation when allowed.
    pub fn strip_default_with_retry(&self, iface: &str, attempts: u32) -> VpnSwitchResult<()> {
        let mut last_err = None;
        for i in 0..attempts.max(1) {
            let routes = self.runner.run("ip", &["route", "show"])?;
            let cmds = default_route_del_commands(&routes.stdout, iface);
            if cmds.is_empty() {
                if !has_default_via_iface(&routes.stdout, iface) {
                    return Ok(());
                }
            } else if let Err(e) = execute_commands(self.runner.as_ref(), &cmds, false, Vec::new())
            {
                last_err = Some(e);
            }
            let routes = self.runner.run("ip", &["route", "show"])?;
            if !has_default_via_iface(&routes.stdout, iface) {
                return Ok(());
            }
            if i + 1 < attempts {
                std::thread::sleep(std::time::Duration::from_millis(400));
            }
        }
        if let Some(e) = last_err {
            return Err(e);
        }
        Err(VpnSwitchError::new(
            ErrorKind::Generic,
            format!("default route via {iface} still present after sanitize"),
        ))
    }

    /// Manual / GUI: strip default for one VPN (elevates).
    pub fn sanitize_vpn(&self, id: &str) -> VpnSwitchResult<()> {
        let vpn = {
            let guard = self.lock()?;
            find_vpn(&guard.config, id)?.clone()
        };
        let provider = self.provider_for(&vpn)?;
        let iface = provider
            .iface(&vpn)?
            .ok_or_else(|| VpnSwitchError::new(ErrorKind::Generic, "iface unknown").with_vpn(id))?;
        self.strip_default_with_retry(&iface, 8)
    }

    pub fn vpn_down(&self, id: &str) -> VpnSwitchResult<VpnStatus> {
        let vpn = {
            let guard = self.lock()?;
            find_vpn(&guard.config, id)?.clone()
        };
        let provider = self.provider_for(&vpn)?;
        provider.disconnect(&vpn)?;
        let mut warning = None;
        if let Err(e) = self.routes_clear(Some(id)) {
            tracing::warn!(vpn = %id, error = %e.message, "routes_clear after vpn_down failed");
            warning = Some(format!("routes_clear failed: {}", e.message));
        }
        let (status, iface, live_warning) = self.live_status(&vpn);
        Ok(VpnStatus {
            id: id.to_string(),
            status,
            iface,
            warning: warning.or(live_warning),
        })
    }

    pub fn vpn_sync(&self, source: SyncSource) -> VpnSwitchResult<SyncReport> {
        let mut discovered = Vec::new();
        if matches!(source, SyncSource::NetworkManager | SyncSource::All) {
            let nm = NetworkManagerProvider::new(self.runner.as_ref());
            discovered.extend(nm.discover()?);
        }
        if matches!(source, SyncSource::CiscoAnyconnect | SyncSource::All) {
            let ac = AnyConnectProvider::new(self.runner.as_ref());
            discovered.extend(ac.discover()?);
        }

        let mut guard = self.lock()?;
        let mut draft = guard.config.clone();
        let report = sync_discovered(&mut draft, &discovered)?;
        validate_config(&draft)?;
        guard.config = draft;
        self.persist(&guard)?;
        Ok(report)
    }

    pub fn vpn_secrets_show(&self, id: &str) -> VpnSwitchResult<serde_json::Value> {
        let _ = find_vpn(&self.lock()?.config, id)?;
        let path = crate::secrets::secrets_path(&self.config_path, id);
        let secrets = crate::secrets::secrets_read(&self.config_path, id).unwrap_or_default();
        Ok(serde_json::json!({
            "id": id,
            "path": path.display().to_string(),
            "exists": path.exists(),
            "host": secrets.host,
            "group": secrets.group,
            "user": secrets.user,
            "password_set": secrets.password.as_ref().map(|p| !p.is_empty()).unwrap_or(false),
        }))
    }
}

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tracing::debug;

use crate::config::{
    load_config, save_config, validate_config, validate_entry, AnyconnectOpts, Config,
    ConflictPolicy, Entry, EntryType, Group, Source, Uplink, Vpn,
};
use crate::doctor::{run_doctor, DoctorReport};
use crate::error::{ErrorKind, VpnSwitchError, VpnSwitchResult};
use crate::import_export::{
    export_config, import_into_config, merge_group_entries, ExportFormat, ExportScope,
    ImportOptions, ImportReport, MergeMode,
};
use crate::priv_runner::HybridRunner;
use crate::process::CommandRunner;
use crate::providers::{
    next_table, sync_discovered, AnyConnectProvider, NetworkManagerProvider, ProviderStatus,
    SyncReport, VpnProvider,
};
use crate::secrets::{
    legacy_credentials_path, read_credentials_file, secrets_write, AcSecrets,
};
use crate::routing::{
    build_plan, build_uplink_plan, collect_domain_entries, commands_for_apply, commands_for_clear,
    default_route_del_commands, execute_commands, has_default_via_iface, list_iface_routes,
    resolve_domains, sanitize_default_route, ApplyReport, ClientRoute, RoutingPlanSet,
};
use crate::uplink::{
    ensure_default_uplinks, gateway_for_iface, list_link_operstate, live_uplinks, pick_iface_for_uplink,
    reconcile_default, resolve_underlay_iface, vpn_endpoint_host_route_commands, ReconcileReport,
};
use crate::traffic::{
    attribute_dst, sample_sockets, AttributedFlow, FlowBuffer, HostnameCache, PathHop, TrafficEdge,
    TrafficSnapshot,
};
use crate::types::{
    SyncSource, UplinkView, VpnAddRequest, VpnConnStatus, VpnMetaUpdate, VpnStatus, VpnView,
};

/// In-process Service API shared by CLI and GUI.
pub struct Service {
    config_path: PathBuf,
    runner: Arc<dyn CommandRunner>,
    inner: Mutex<ServiceState>,
    flows: Mutex<FlowBuffer>,
    hostnames: HostnameCache,
    /// Cached IP → domain from config entries (refreshed periodically).
    domain_rev: Mutex<(Instant, HashMap<String, String>)>,
}

struct ServiceState {
    config: Config,
}

impl Service {
    pub fn load(config_path: PathBuf) -> VpnSwitchResult<Self> {
        Self::load_with_runner(config_path, Arc::new(HybridRunner::discover()))
    }

    pub fn load_with_runner(
        config_path: PathBuf,
        runner: Arc<dyn CommandRunner>,
    ) -> VpnSwitchResult<Self> {
        let mut config = if config_path.exists() {
            load_config(&config_path)?
        } else {
            debug!(path = %config_path.display(), "config missing; starting empty");
            Config {
                version: 1,
                vpns: vec![],
                uplinks: vec![],
                settings: Default::default(),
            }
        };
        let seeded = config.uplinks.is_empty();
        if seeded {
            ensure_default_uplinks(&mut config);
        }
        let svc = Self {
            config_path: config_path.clone(),
            runner,
            inner: Mutex::new(ServiceState { config }),
            flows: Mutex::new(FlowBuffer::new()),
            hostnames: HostnameCache::new(),
            domain_rev: Mutex::new((Instant::now() - Duration::from_secs(3600), HashMap::new())),
        };
        if seeded {
            if let Ok(guard) = svc.lock() {
                let _ = svc.persist(&guard);
            }
        }
        Ok(svc)
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    pub fn domain_refresh_sec(&self) -> u32 {
        self.lock()
            .map(|g| g.config.settings.domain_refresh_sec)
            .unwrap_or(300)
    }

    /// `(confirm_polls, backoff_start_sec, backoff_cap_sec)` for GUI auto-reconnect.
    pub fn reconnect_settings(&self) -> (u32, u32, u32) {
        self.lock()
            .map(|g| {
                let s = &g.config.settings;
                (
                    s.reconnect_confirm_polls.max(1),
                    s.reconnect_backoff_start_sec.max(1),
                    s.reconnect_backoff_cap_sec.max(1),
                )
            })
            .unwrap_or((3, 5, 300))
    }

    pub fn validate_config(&self) -> VpnSwitchResult<()> {
        let guard = self.lock()?;
        validate_config(&guard.config)
    }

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
        if dry_run {
            return Ok(ApplyReport {
                dry_run: true,
                commands: commands
                    .iter()
                    .map(|c| c.join(" "))
                    .collect(),
                warnings,
            });
        }
        self.runner.set_elevate(true);
        execute_commands(self.runner.as_ref(), &commands, false, warnings)
    }

    /// Update VPN display/provider settings (not groups/entries). Persists config.yaml.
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

    /// Add a VPN to config.yaml. Optional password writes secrets/<id>.
    pub fn vpn_add(
        &self,
        req: VpnAddRequest,
        password: Option<&str>,
    ) -> VpnSwitchResult<()> {
        let mut guard = self.lock()?;
        let id = req.id.trim().to_string();
        if guard.config.vpns.iter().any(|v| v.id == id) {
            return Err(VpnSwitchError::validation(format!("vpn id '{id}' already exists"))
                .with_vpn(&id));
        }
        let name = req.name.trim().to_string();
        if name.is_empty() {
            return Err(VpnSwitchError::validation("vpn name must be non-empty").with_vpn(&id));
        }
        let [lo, hi] = guard.config.settings.table_id_range;
        let table = match req.routing_table {
            Some(t) => t,
            None => next_table(&guard.config, lo, hi).ok_or_else(|| {
                VpnSwitchError::validation(format!(
                    "no free routing_table in range [{lo}, {hi}]"
                ))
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
                        VpnSwitchError::validation("nm_connection required")
                            .with_vpn(&id)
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
            } else if let Err(e) = execute_commands(self.runner.as_ref(), &cmds, false, Vec::new()) {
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
        let iface = provider.iface(&vpn)?.ok_or_else(|| {
            VpnSwitchError::new(ErrorKind::Generic, "iface unknown").with_vpn(id)
        })?;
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

    pub fn group_list(&self, vpn: &str) -> VpnSwitchResult<Vec<Group>> {
        let guard = self.lock()?;
        let v = find_vpn(&guard.config, vpn)?;
        Ok(v.groups.clone())
    }

    pub fn group_add(&self, vpn: &str, group_id: &str, name: Option<&str>) -> VpnSwitchResult<()> {
        let mut guard = self.lock()?;
        let v = find_vpn_mut(&mut guard.config, vpn)?;
        if v.groups.iter().any(|g| g.id == group_id) {
            return Err(VpnSwitchError::new(
                ErrorKind::AlreadyExists,
                format!("group '{group_id}' already exists"),
            )
            .with_vpn(vpn)
            .with_group(group_id));
        }
        v.groups.push(Group {
            id: group_id.to_string(),
            name: name.unwrap_or(group_id).to_string(),
            enabled: true,
            entries: vec![],
        });
        self.persist(&guard)?;
        Ok(())
    }

    pub fn group_remove(&self, vpn: &str, group_id: &str) -> VpnSwitchResult<()> {
        let mut guard = self.lock()?;
        let v = find_vpn_mut(&mut guard.config, vpn)?;
        let before = v.groups.len();
        v.groups.retain(|g| g.id != group_id);
        if v.groups.len() == before {
            return Err(VpnSwitchError::new(
                ErrorKind::NotFound,
                format!("group '{group_id}' not found"),
            )
            .with_vpn(vpn)
            .with_group(group_id));
        }
        self.persist(&guard)?;
        Ok(())
    }

    pub fn group_set_enabled(
        &self,
        vpn: &str,
        group_id: &str,
        enabled: bool,
    ) -> VpnSwitchResult<()> {
        let mut guard = self.lock()?;
        let g = find_group_mut(&mut guard.config, vpn, group_id)?;
        g.enabled = enabled;
        self.persist(&guard)?;
        Ok(())
    }

    pub fn group_rename(&self, vpn: &str, group_id: &str, name: &str) -> VpnSwitchResult<()> {
        if name.trim().is_empty() {
            return Err(VpnSwitchError::validation("group name must be non-empty"));
        }
        let mut guard = self.lock()?;
        let g = find_group_mut(&mut guard.config, vpn, group_id)?;
        g.name = name.to_string();
        self.persist(&guard)?;
        Ok(())
    }

    pub fn entry_list(&self, vpn: &str, group: Option<&str>) -> VpnSwitchResult<Vec<Entry>> {
        let guard = self.lock()?;
        let v = find_vpn(&guard.config, vpn)?;
        let mut out = Vec::new();
        for g in &v.groups {
            if group.map(|id| id == g.id).unwrap_or(true) {
                out.extend(g.entries.clone());
            }
        }
        if let Some(gid) = group {
            if !v.groups.iter().any(|g| g.id == gid) {
                return Err(VpnSwitchError::new(
                    ErrorKind::NotFound,
                    format!("group '{gid}' not found"),
                )
                .with_vpn(vpn)
                .with_group(gid));
            }
        }
        Ok(out)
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
        if let Some(g) = u.groups.iter().find(|g| g.enabled).or_else(|| u.groups.first()) {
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

    pub fn entry_add(&self, vpn: &str, group: &str, entry: Entry) -> VpnSwitchResult<()> {
        validate_entry(&entry)?;
        let mut guard = self.lock()?;
        let g = find_group_mut(&mut guard.config, vpn, group)?;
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

    pub fn entry_remove(
        &self,
        vpn: &str,
        group: &str,
        entry_type: EntryType,
        value: &str,
    ) -> VpnSwitchResult<()> {
        let mut guard = self.lock()?;
        let g = find_group_mut(&mut guard.config, vpn, group)?;
        let before = g.entries.len();
        g.entries
            .retain(|e| !(e.entry_type == entry_type && e.value == value));
        if g.entries.len() == before {
            return Err(VpnSwitchError::new(
                ErrorKind::NotFound,
                format!("entry {entry_type:?}:{value} not found"),
            )
            .with_vpn(vpn)
            .with_group(group));
        }
        self.persist(&guard)?;
        Ok(())
    }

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

    pub fn routes_apply(&self, vpn: Option<&str>, dry_run: bool) -> VpnSwitchResult<ApplyReport> {
        let set = self.routes_preview(vpn)?;
        self.apply_plan_set(&set, dry_run)
    }

    pub fn routes_clear(&self, vpn: Option<&str>) -> VpnSwitchResult<ApplyReport> {
        let set = self.routes_preview(vpn)?;
        let mut commands = Vec::new();
        let mut warnings = set.warnings.clone();
        for plan in &set.plans {
            warnings.extend(plan.warnings.clone());
            commands.extend(commands_for_clear(plan));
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
            let out = self
                .runner
                .run("ip", &["route", "show", "table", &table])?;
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

    pub fn export(
        &self,
        scope: ExportScope,
        vpn_id: Option<&str>,
        group_id: Option<&str>,
        format: ExportFormat,
    ) -> VpnSwitchResult<String> {
        let guard = self.lock()?;
        export_config(&guard.config, scope, vpn_id, group_id, format)
    }

    pub fn import(
        &self,
        data: &str,
        vpn_id: Option<&str>,
        group_id: Option<&str>,
        mode: MergeMode,
        strict: bool,
        allow_script_change: bool,
    ) -> VpnSwitchResult<ImportReport> {
        let mut guard = self.lock()?;
        let report = import_into_config(
            &mut guard.config,
            data,
            ImportOptions {
                vpn_id,
                group_id,
                mode,
                strict,
                allow_script_change,
                config_path: &self.config_path,
            },
        )?;
        validate_config(&guard.config)?;
        self.persist(&guard)?;
        Ok(report)
    }

    pub fn import_group_entries(
        &self,
        vpn: &str,
        group: &str,
        entries: &[Entry],
        mode: MergeMode,
        strict: bool,
    ) -> VpnSwitchResult<ImportReport> {
        let mut guard = self.lock()?;
        let g = find_group_mut(&mut guard.config, vpn, group)?;
        let report = merge_group_entries(g, entries, mode, strict)?;
        self.persist(&guard)?;
        Ok(report)
    }

    pub fn doctor(&self) -> VpnSwitchResult<DoctorReport> {
        let guard = self.lock()?;
        run_doctor(&guard.config, self.runner.as_ref())
    }

    fn wait_until_connected(
        &self,
        vpn: &Vpn,
        timeout: std::time::Duration,
    ) -> VpnSwitchResult<()> {
        use crate::providers::ProviderStatus;
        let start = std::time::Instant::now();
        loop {
            let provider = self.provider_for(vpn)?;
            match provider.status(vpn)? {
                ProviderStatus::Connected => return Ok(()),
                ProviderStatus::Error(msg) => {
                    return Err(VpnSwitchError::new(ErrorKind::Generic, msg).with_vpn(&vpn.id));
                }
                _ => {}
            }
            if start.elapsed() >= timeout {
                return Err(VpnSwitchError::new(
                    ErrorKind::Timeout,
                    format!("timeout waiting for vpn '{}' to connect", vpn.id),
                )
                .with_vpn(&vpn.id));
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }

    fn apply_plan_set(
        &self,
        set: &RoutingPlanSet,
        dry_run: bool,
    ) -> VpnSwitchResult<ApplyReport> {
        let conflict_policy = {
            let guard = self.lock()?;
            guard.config.settings.conflict_policy
        };
        if conflict_policy == ConflictPolicy::Block && !set.warnings.is_empty() {
            return Err(VpnSwitchError::validation(format!(
                "route conflicts (conflict_policy=block): {}",
                set.warnings.join("; ")
            )));
        }

        let mut commands = Vec::new();
        let mut warnings = set.warnings.clone();
        for plan in &set.plans {
            warnings.extend(plan.warnings.clone());
            if plan.iface.is_none() {
                warnings.push(format!(
                    "vpn '{}': iface unknown — routes will be skipped",
                    plan.vpn_id
                ));
                continue;
            }
            commands.extend(commands_for_apply(plan));
        }
        execute_commands(self.runner.as_ref(), &commands, dry_run, warnings)
    }

    fn bind_vpn_underlay(&self, vpn: &Vpn) -> VpnSwitchResult<()> {
        let config = self.lock()?.config.clone();
        let links = list_link_operstate(self.runner.as_ref())?;
        let Some((_uid, iface)) = resolve_underlay_iface(&config, vpn.underlay, &links) else {
            return Ok(());
        };
        let gw = gateway_for_iface(self.runner.as_ref(), &iface);
        let Some(endpoint) = vpn_endpoint_ip(vpn) else {
            return Ok(());
        };
        // Resolve hostname if needed
        let host = if endpoint.parse::<std::net::IpAddr>().is_ok() {
            endpoint
        } else {
            let ips = crate::routing::lookup_host(&endpoint);
            ips.first()
                .map(|ip| ip.to_string())
                .ok_or_else(|| {
                    VpnSwitchError::new(
                        ErrorKind::Generic,
                        format!("cannot resolve VPN endpoint host '{endpoint}'"),
                    )
                })?
        };
        let cmds = vpn_endpoint_host_route_commands(&host, &iface, gw.as_deref());
        self.runner.set_elevate(true);
        execute_commands(self.runner.as_ref(), &cmds, false, Vec::new()).map(|_| ())
    }

    fn plan_inputs(
        &self,
        vpn_filter: Option<&str>,
    ) -> VpnSwitchResult<(Config, HashMap<String, String>)> {
        let guard = self.lock()?;
        let config = guard.config.clone();
        let mut ifaces = HashMap::new();
        for v in &config.vpns {
            if vpn_filter.map(|id| id != v.id).unwrap_or(false) {
                continue;
            }
            if let Ok(provider) = self.provider_for(v) {
                if let Ok(Some(iface)) = provider.iface(v) {
                    ifaces.insert(v.id.clone(), iface);
                }
            }
        }
        Ok((config, ifaces))
    }

    fn live_status(&self, vpn: &Vpn) -> (VpnConnStatus, Option<String>, Option<String>) {
        match self.provider_for(vpn) {
            Ok(provider) => {
                let status = match provider.status(vpn) {
                    Ok(ProviderStatus::Connected) => VpnConnStatus::Connected,
                    Ok(ProviderStatus::Connecting) => VpnConnStatus::Connecting,
                    Ok(ProviderStatus::Disconnected) => VpnConnStatus::Disconnected,
                    Ok(ProviderStatus::Error(msg)) => {
                        return (VpnConnStatus::Error, None, Some(msg));
                    }
                    Err(e) => return (VpnConnStatus::Error, None, Some(e.message)),
                };
                let iface = provider.iface(vpn).ok().flatten();
                (status, iface, None)
            }
            Err(e) => (VpnConnStatus::Unknown, None, Some(e.message)),
        }
    }

    fn provider_for<'a>(
        &'a self,
        vpn: &'a Vpn,
    ) -> VpnSwitchResult<Box<dyn VpnProvider + 'a>> {
        match vpn.source {
            Source::NetworkManager => Ok(Box::new(NetworkManagerProvider::new(self.runner.as_ref()))),
            Source::CiscoAnyconnect => Ok(Box::new(
                AnyConnectProvider::new(self.runner.as_ref())
                    .with_config_path(self.config_path.clone()),
            )),
        }
    }

    fn settings_strip(&self) -> bool {
        self.lock()
            .map(|g| g.config.settings.strip_vpn_default_route)
            .unwrap_or(true)
    }

    fn settings_apply_on_connect(&self) -> bool {
        self.lock()
            .map(|g| g.config.settings.apply_on_connect)
            .unwrap_or(true)
    }

    fn lock(&self) -> VpnSwitchResult<std::sync::MutexGuard<'_, ServiceState>> {
        self.inner
            .lock()
            .map_err(|_| VpnSwitchError::new(ErrorKind::Generic, "service mutex poisoned"))
    }

    fn persist(&self, guard: &ServiceState) -> VpnSwitchResult<()> {
        save_config(&self.config_path, &guard.config)
    }
}

fn aggregate_edges(
    flows: &[AttributedFlow],
    host_map: &HashMap<String, String>,
) -> Vec<TrafficEdge> {
    let mut map: HashMap<(PathHop, String), (u32, Vec<u16>, Vec<String>)> = HashMap::new();
    for f in flows {
        let key = (f.hop.clone(), f.flow.remote_ip.clone());
        let e = map.entry(key).or_insert((0, Vec::new(), Vec::new()));
        e.0 += 1;
        if !e.1.contains(&f.flow.remote_port) {
            e.1.push(f.flow.remote_port);
        }
        if let Some(app) = f.flow.app_label.as_deref() {
            if !app.is_empty() && !e.2.iter().any(|a| a == app) {
                e.2.push(app.to_string());
            }
        }
    }
    let mut edges: Vec<_> = map
        .into_iter()
        .map(|((hop, remote_ip), (flow_count, mut ports, mut apps))| {
            ports.sort_unstable();
            apps.sort();
            let hostname = host_map.get(&remote_ip).cloned();
            TrafficEdge {
                hop,
                remote_ip,
                hostname,
                flow_count,
                ports,
                apps,
            }
        })
        .collect();
    edges.sort_by(|a, b| {
        a.hop
            .label()
            .cmp(&b.hop.label())
            .then(a.remote_ip.cmp(&b.remote_ip))
    });
    edges
}

fn vpn_endpoint_ip(vpn: &Vpn) -> Option<String> {
    vpn.anyconnect
        .as_ref()
        .and_then(|a| a.host.clone())
        .filter(|h| !h.trim().is_empty())
}

fn find_vpn<'a>(config: &'a Config, vpn: &str) -> VpnSwitchResult<&'a Vpn> {
    config.vpns.iter().find(|v| v.id == vpn).ok_or_else(|| {
        VpnSwitchError::new(ErrorKind::NotFound, format!("vpn '{vpn}' not found")).with_vpn(vpn)
    })
}

fn find_vpn_mut<'a>(config: &'a mut Config, vpn: &str) -> VpnSwitchResult<&'a mut Vpn> {
    config.vpns.iter_mut().find(|v| v.id == vpn).ok_or_else(|| {
        VpnSwitchError::new(ErrorKind::NotFound, format!("vpn '{vpn}' not found")).with_vpn(vpn)
    })
}

fn find_uplink<'a>(config: &'a Config, id: &str) -> VpnSwitchResult<&'a Uplink> {
    config.uplinks.iter().find(|u| u.id == id).ok_or_else(|| {
        VpnSwitchError::new(ErrorKind::NotFound, format!("uplink '{id}' not found"))
    })
}

fn find_uplink_mut<'a>(config: &'a mut Config, id: &str) -> VpnSwitchResult<&'a mut Uplink> {
    config
        .uplinks
        .iter_mut()
        .find(|u| u.id == id)
        .ok_or_else(|| VpnSwitchError::new(ErrorKind::NotFound, format!("uplink '{id}' not found")))
}

fn find_group_mut<'a>(
    config: &'a mut Config,
    vpn: &str,
    group: &str,
) -> VpnSwitchResult<&'a mut Group> {
    let v = find_vpn_mut(config, vpn)?;
    v.groups.iter_mut().find(|g| g.id == group).ok_or_else(|| {
        VpnSwitchError::new(ErrorKind::NotFound, format!("group '{group}' not found"))
            .with_vpn(vpn)
            .with_group(group)
    })
}

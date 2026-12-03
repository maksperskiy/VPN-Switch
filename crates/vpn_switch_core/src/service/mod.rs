//! In-process Service API shared by CLI and GUI.

mod groups;
mod import_export;
mod routes;
mod traffic;
mod uplink;
mod vpn;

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
use crate::providers::{next_table, sync_discovered, ProviderStatus, SyncReport, VpnProvider};
use crate::routing::{
    build_app_plan, build_plan, build_uplink_plan, collect_domain_entries,
    collect_uplink_domain_entries, commands_for_app_clear, commands_for_apply, commands_for_clear,
    default_route_del_commands, execute_commands, has_default_via_iface, list_iface_routes,
    resolve_domains, sanitize_default_route, AppRoutingPlanSet, ApplyReport, ClientRoute,
    RoutingPlanSet,
};
use crate::secrets::{legacy_credentials_path, read_credentials_file, secrets_write, AcSecrets};
use crate::traffic::{
    attribute_dst, sample_sockets, AttributedFlow, FlowBuffer, HostnameCache, PathHop, TrafficEdge,
    TrafficSnapshot,
};
use crate::types::{
    SyncSource, UplinkMetaUpdate, UplinkView, VpnAddRequest, VpnConnStatus, VpnMetaUpdate,
    VpnStatus, VpnView,
};
use crate::uplink::{
    ensure_default_uplinks, gateway_for_iface, list_link_operstate, live_uplinks,
    pick_iface_for_uplink, reconcile_default, resolve_underlay_iface,
    vpn_endpoint_host_route_commands, ReconcileReport,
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

    pub fn doctor(&self) -> VpnSwitchResult<DoctorReport> {
        let guard = self.lock()?;
        run_doctor(&guard.config, &self.config_path, self.runner.as_ref())
    }

    /// Redacted secrets metadata (never returns password).
    fn wait_until_connected(&self, vpn: &Vpn, timeout: std::time::Duration) -> VpnSwitchResult<()> {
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

    fn apply_plan_set(&self, set: &RoutingPlanSet, dry_run: bool) -> VpnSwitchResult<ApplyReport> {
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
            ips.first().map(|ip| ip.to_string()).ok_or_else(|| {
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

    fn provider_for<'a>(&'a self, vpn: &'a Vpn) -> VpnSwitchResult<Box<dyn VpnProvider + 'a>> {
        crate::providers::provider_for(self.runner.as_ref(), &self.config_path, vpn)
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
    type EdgeAgg = (u32, Vec<u16>, Vec<String>);
    let mut map: HashMap<(PathHop, String), EdgeAgg> = HashMap::new();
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
    config
        .uplinks
        .iter()
        .find(|u| u.id == id)
        .ok_or_else(|| VpnSwitchError::new(ErrorKind::NotFound, format!("uplink '{id}' not found")))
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

fn find_uplink_group_mut<'a>(
    config: &'a mut Config,
    uplink: &str,
    group: &str,
) -> VpnSwitchResult<&'a mut Group> {
    let u = find_uplink_mut(config, uplink)?;
    u.groups.iter_mut().find(|g| g.id == group).ok_or_else(|| {
        VpnSwitchError::new(ErrorKind::NotFound, format!("group '{group}' not found"))
            .with_group(group)
    })
}

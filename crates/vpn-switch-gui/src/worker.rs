use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;

use vpn_switch_core::config::{Entry, EntryType, Group};
use vpn_switch_core::doctor::DoctorReport;
use vpn_switch_core::import_export::MergeMode;
use vpn_switch_core::routing::{ApplyReport, ClientRoute, RoutingPlanSet};
use vpn_switch_core::secrets::AcSecrets;
use vpn_switch_core::traffic::TrafficSnapshot;
use vpn_switch_core::types::{
    SyncSource, UplinkMetaUpdate, UplinkView, VpnAddRequest, VpnMetaUpdate, VpnView,
};
use vpn_switch_core::Service;

#[derive(Debug)]
pub enum BgCmd {
    Refresh,
    Doctor,
    VpnUp(String),
    VpnDown(String),
    /// Full reconnect cycle: down (best-effort) then up.
    VpnReconnect(String),
    Sync,
    RoutesApply {
        vpn: Option<String>,
        dry_run: bool,
    },
    RoutesClear {
        vpn: Option<String>,
    },
    RoutesPreview {
        vpn: Option<String>,
    },
    RoutesRefresh {
        vpn: Option<String>,
    },
    SanitizeVpn(String),
    GroupSetEnabled {
        vpn: String,
        group: String,
        enabled: bool,
    },
    EntryAdd {
        vpn: String,
        group: String,
        entry: Entry,
    },
    EntryRemove {
        vpn: String,
        group: String,
        entry_type: EntryType,
        value: String,
    },
    LoadGroups(String),
    LoadUplinkGroups(String),
    GroupAdd {
        vpn: String,
        group_id: String,
        name: Option<String>,
    },
    UplinkEntryAdd {
        uplink: String,
        group: String,
        entry: Entry,
    },
    UplinkEntryRemove {
        uplink: String,
        group: String,
        entry_type: EntryType,
        value: String,
    },
    UplinkGroupAdd {
        uplink: String,
        group_id: String,
        name: Option<String>,
    },
    UplinkGroupSetEnabled {
        uplink: String,
        group: String,
        enabled: bool,
    },
    UplinkUpdateMeta {
        uplink: String,
        update: UplinkMetaUpdate,
    },
    RoutesApplyUplink {
        uplink: String,
        dry_run: bool,
    },
    RoutesPreviewUplink {
        uplink: String,
    },
    RoutesClearUplink {
        uplink: String,
    },
    RoutesRefreshUplink {
        uplink: String,
    },
    ImportFile {
        path: std::path::PathBuf,
        vpn: Option<String>,
        group: Option<String>,
        replace: bool,
    },
    Validate,
    TrafficSample {
        window_sec: u32,
    },
    LoadClientRoutes(String),
    VpnUpdateMeta {
        vpn: String,
        update: VpnMetaUpdate,
        password: Option<String>,
        sync_secrets: bool,
    },
    VpnAdd {
        request: VpnAddRequest,
        password: Option<String>,
    },
    VpnRemove {
        id: String,
    },
    SetDefaultUplink(String),
    RoutesApplyUplinks,
    UplinkRefresh,
    Shutdown,
}

#[derive(Debug)]
pub enum UiEvent {
    Vpns(Vec<VpnView>),
    Uplinks(Vec<UplinkView>),
    Groups {
        vpn: String,
        groups: Vec<Group>,
    },
    UplinkGroups {
        uplink: String,
        groups: Vec<Group>,
    },
    Doctor(DoctorReport),
    Preview(RoutingPlanSet),
    Apply(ApplyReport),
    Log(String),
    Error(String),
    Busy(bool),
    ConfigPath(PathBuf),
    Traffic(TrafficSnapshot),
    ClientRoutes {
        vpn: String,
        routes: Vec<ClientRoute>,
    },
    /// Result of auto-reconnect attempt.
    ReconnectFinished {
        id: String,
        ok: bool,
        message: String,
    },
}

pub struct WorkerHandle {
    pub cmd_tx: Sender<BgCmd>,
    pub ui_rx: Receiver<UiEvent>,
}

pub fn spawn_worker(service: Arc<Service>) -> WorkerHandle {
    let (cmd_tx, cmd_rx) = mpsc::channel::<BgCmd>();
    let (ui_tx, ui_rx) = mpsc::channel::<UiEvent>();
    let busy_depth = Arc::new(AtomicUsize::new(0));
    // Serialize connect/disconnect so Up/Down cannot overlap (AnyConnect pkill + routes).
    let connect_lock = Arc::new(Mutex::new(()));

    let _ = ui_tx.send(UiEvent::ConfigPath(service.config_path().to_path_buf()));

    thread::spawn(move || {
        while let Ok(cmd) = cmd_rx.recv() {
            match cmd {
                BgCmd::Shutdown => break,
                other => {
                    // Connect/disconnect can take minutes (AnyConnect posture). Run them
                    // (and Refresh) off the worker loop so a wedged `vpn status` cannot
                    // block VpnUp/VpnDown sitting in the channel.
                    if runs_detached(&other) {
                        let service = Arc::clone(&service);
                        let ui_tx = ui_tx.clone();
                        let busy_depth = Arc::clone(&busy_depth);
                        let connect_lock = Arc::clone(&connect_lock);
                        let block_ui = cmd_blocks_ui(&other);
                        let take_connect_lock = matches!(
                            &other,
                            BgCmd::VpnUp(_) | BgCmd::VpnDown(_) | BgCmd::VpnReconnect(_)
                        );
                        thread::spawn(move || {
                            let _guard = if take_connect_lock {
                                Some(connect_lock.lock().unwrap_or_else(|e| e.into_inner()))
                            } else {
                                None
                            };
                            run_with_busy(&service, other, &ui_tx, &busy_depth, block_ui);
                        });
                    } else if needs_connect_lock(&other) {
                        let block_ui = cmd_blocks_ui(&other);
                        let _guard = connect_lock.lock().unwrap_or_else(|e| e.into_inner());
                        run_with_busy(&service, other, &ui_tx, &busy_depth, block_ui);
                    } else {
                        let block_ui = cmd_blocks_ui(&other);
                        run_with_busy(&service, other, &ui_tx, &busy_depth, block_ui);
                    }
                }
            }
        }
    });

    WorkerHandle { cmd_tx, ui_rx }
}

fn runs_detached(cmd: &BgCmd) -> bool {
    matches!(
        cmd,
        BgCmd::VpnUp(_) | BgCmd::VpnDown(_) | BgCmd::VpnReconnect(_) | BgCmd::Refresh
    )
}

/// Route mutations must not overlap VpnUp/VpnDown (shared ip rule/table state).
fn needs_connect_lock(cmd: &BgCmd) -> bool {
    matches!(
        cmd,
        BgCmd::RoutesApply { .. }
            | BgCmd::RoutesClear { .. }
            | BgCmd::RoutesRefresh { .. }
            | BgCmd::RoutesApplyUplinks
            | BgCmd::RoutesApplyUplink { .. }
            | BgCmd::RoutesClearUplink { .. }
            | BgCmd::RoutesRefreshUplink { .. }
            | BgCmd::SanitizeVpn(_)
    )
}

fn run_with_busy(
    service: &Service,
    cmd: BgCmd,
    ui_tx: &Sender<UiEvent>,
    busy_depth: &AtomicUsize,
    block_ui: bool,
) {
    if block_ui {
        if busy_depth.fetch_add(1, Ordering::SeqCst) == 0 {
            let _ = ui_tx.send(UiEvent::Busy(true));
        }
    }
    handle_cmd(service, cmd, ui_tx);
    if block_ui {
        if busy_depth.fetch_sub(1, Ordering::SeqCst) == 1 {
            let _ = ui_tx.send(UiEvent::Busy(false));
        }
    }
}

fn cmd_blocks_ui(cmd: &BgCmd) -> bool {
    !matches!(
        cmd,
        BgCmd::Refresh
            | BgCmd::Doctor
            | BgCmd::LoadGroups(_)
            | BgCmd::LoadUplinkGroups(_)
            | BgCmd::TrafficSample { .. }
            | BgCmd::LoadClientRoutes(_)
    )
}

fn handle_cmd(service: &Service, cmd: BgCmd, ui_tx: &Sender<UiEvent>) {
    match cmd {
        BgCmd::Refresh => match service.vpn_list() {
            Ok(v) => {
                let _ = ui_tx.send(UiEvent::Vpns(v));
            }
            Err(e) => {
                let _ = ui_tx.send(UiEvent::Error(e.message));
            }
        },
        BgCmd::Doctor => match service.doctor() {
            Ok(d) => {
                let _ = ui_tx.send(UiEvent::Doctor(d));
            }
            Err(e) => {
                let _ = ui_tx.send(UiEvent::Error(e.message));
            }
        },
        BgCmd::VpnUp(id) => match service.vpn_up(&id) {
            Ok(s) => {
                let _ = ui_tx.send(UiEvent::Log(format!("vpn up {id}: {:?}", s.status)));
                if let Some(w) = &s.warning {
                    let _ = ui_tx.send(UiEvent::Log(format!("warning: {w}")));
                }
                refresh_list(service, ui_tx);
                load_client_routes(service, &id, ui_tx);
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::VpnDown(id) => match service.vpn_down(&id) {
            Ok(s) => {
                let _ = ui_tx.send(UiEvent::Log(format!("vpn down {id}: {:?}", s.status)));
                refresh_list(service, ui_tx);
                load_client_routes(service, &id, ui_tx);
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::VpnReconnect(id) => {
            let _ = ui_tx.send(UiEvent::Log(format!("auto-reconnect {id}: down…")));
            if let Err(e) = service.vpn_down(&id) {
                let _ = ui_tx.send(UiEvent::Log(format!(
                    "auto-reconnect {id}: down warning: {}",
                    e.message
                )));
            }
            match service.vpn_up(&id) {
                Ok(s) => {
                    let ok = matches!(s.status, vpn_switch_core::types::VpnConnStatus::Connected);
                    let message = format!("vpn reconnect {id}: {:?}", s.status);
                    let _ = ui_tx.send(UiEvent::Log(message.clone()));
                    if let Some(w) = &s.warning {
                        let _ = ui_tx.send(UiEvent::Log(format!("warning: {w}")));
                    }
                    let _ = ui_tx.send(UiEvent::ReconnectFinished {
                        id: id.clone(),
                        ok,
                        message,
                    });
                    refresh_list(service, ui_tx);
                    load_client_routes(service, &id, ui_tx);
                }
                Err(e) => {
                    let message = match e.hint {
                        Some(h) => format!("{} ({h})", e.message),
                        None => e.message.clone(),
                    };
                    let _ = ui_tx.send(UiEvent::Log(format!(
                        "auto-reconnect {id} failed: {message}"
                    )));
                    let _ = ui_tx.send(UiEvent::ReconnectFinished {
                        id: id.clone(),
                        ok: false,
                        message,
                    });
                    refresh_list(service, ui_tx);
                }
            }
        }
        BgCmd::Sync => match service.vpn_sync(SyncSource::All) {
            Ok(r) => {
                let _ = ui_tx.send(UiEvent::Log(format!(
                    "sync: added {:?}, skipped {:?}",
                    r.added, r.skipped_existing
                )));
                refresh_list(service, ui_tx);
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::RoutesApply { vpn, dry_run } => {
            match service.routes_apply(vpn.as_deref(), dry_run) {
                Ok(r) => {
                    let _ = ui_tx.send(UiEvent::Apply(r));
                    let _ = ui_tx.send(UiEvent::Log("routes apply done".into()));
                }
                Err(e) => send_err(ui_tx, e.message, e.hint),
            }
        }
        BgCmd::RoutesClear { vpn } => match service.routes_clear(vpn.as_deref()) {
            Ok(r) => {
                let _ = ui_tx.send(UiEvent::Apply(r));
                let _ = ui_tx.send(UiEvent::Log("routes clear done".into()));
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::RoutesPreview { vpn } => match service.routes_preview(vpn.as_deref()) {
            Ok(p) => {
                let _ = ui_tx.send(UiEvent::Preview(p));
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::RoutesRefresh { vpn } => match service.routes_refresh(vpn.as_deref()) {
            Ok(r) => {
                let _ = ui_tx.send(UiEvent::Apply(r));
                let _ = ui_tx.send(UiEvent::Log("routes refresh done".into()));
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::SanitizeVpn(id) => match service.sanitize_vpn(&id) {
            Ok(()) => {
                let _ = ui_tx.send(UiEvent::Log(format!("default route stripped for {id}")));
                refresh_list(service, ui_tx);
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::GroupSetEnabled {
            vpn,
            group,
            enabled,
        } => match service.group_set_enabled(&vpn, &group, enabled) {
            Ok(()) => {
                let _ = ui_tx.send(UiEvent::Log(format!(
                    "group {vpn}/{group} enabled={enabled}"
                )));
                load_groups(service, &vpn, ui_tx);
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::EntryAdd { vpn, group, entry } => match service.entry_add(&vpn, &group, entry) {
            Ok(()) => {
                let _ = ui_tx.send(UiEvent::Log(format!("entry added in {vpn}/{group}")));
                load_groups(service, &vpn, ui_tx);
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::EntryRemove {
            vpn,
            group,
            entry_type,
            value,
        } => match service.entry_remove(&vpn, &group, entry_type, &value) {
            Ok(()) => {
                let _ = ui_tx.send(UiEvent::Log(format!("entry removed from {vpn}/{group}")));
                load_groups(service, &vpn, ui_tx);
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::LoadGroups(vpn) => load_groups(service, &vpn, ui_tx),
        BgCmd::LoadUplinkGroups(uplink) => {
            let _ = service.uplink_ensure_group(&uplink);
            match service.uplink_group_list(&uplink) {
                Ok(groups) => {
                    let _ = ui_tx.send(UiEvent::UplinkGroups { uplink, groups });
                }
                Err(e) => send_err(ui_tx, e.message, e.hint),
            }
        }
        BgCmd::UplinkEntryAdd {
            uplink,
            group,
            entry,
        } => {
            let _ = service.uplink_ensure_group(&uplink);
            match service.uplink_entry_add(&uplink, &group, entry) {
                Ok(()) => {
                    let _ = ui_tx.send(UiEvent::Log(format!(
                        "uplink entry added in {uplink}/{group}"
                    )));
                    load_uplink_groups(service, &uplink, ui_tx);
                }
                Err(e) => send_err(ui_tx, e.message, e.hint),
            }
        }
        BgCmd::UplinkEntryRemove {
            uplink,
            group,
            entry_type,
            value,
        } => match service.uplink_entry_remove(&uplink, &group, entry_type, &value) {
            Ok(()) => {
                let _ = ui_tx.send(UiEvent::Log(format!(
                    "uplink entry removed from {uplink}/{group}"
                )));
                load_uplink_groups(service, &uplink, ui_tx);
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::UplinkGroupAdd {
            uplink,
            group_id,
            name,
        } => match service.uplink_group_add(&uplink, &group_id, name.as_deref()) {
            Ok(()) => {
                let _ = ui_tx.send(UiEvent::Log(format!(
                    "uplink group added {uplink}/{group_id}"
                )));
                load_uplink_groups(service, &uplink, ui_tx);
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::UplinkGroupSetEnabled {
            uplink,
            group,
            enabled,
        } => match service.uplink_group_set_enabled(&uplink, &group, enabled) {
            Ok(()) => {
                let _ = ui_tx.send(UiEvent::Log(format!(
                    "uplink group {uplink}/{group} enabled={enabled}"
                )));
                load_uplink_groups(service, &uplink, ui_tx);
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::UplinkUpdateMeta { uplink, update } => {
            match service.uplink_update_meta(&uplink, update) {
                Ok(()) => {
                    let _ = ui_tx.send(UiEvent::Log(format!("uplink settings saved: {uplink}")));
                    refresh_list(service, ui_tx);
                    load_uplink_groups(service, &uplink, ui_tx);
                }
                Err(e) => send_err(ui_tx, e.message, e.hint),
            }
        }
        BgCmd::RoutesApplyUplink { uplink, dry_run } => {
            match service.routes_apply_uplinks(Some(&uplink), dry_run) {
                Ok(r) => {
                    let _ = ui_tx.send(UiEvent::Apply(r));
                    let _ = ui_tx.send(UiEvent::Log(format!("uplink routes apply: {uplink}")));
                }
                Err(e) => send_err(ui_tx, e.message, e.hint),
            }
        }
        BgCmd::RoutesPreviewUplink { uplink } => {
            match service.routes_preview_uplinks(Some(&uplink)) {
                Ok(p) => {
                    let _ = ui_tx.send(UiEvent::Preview(p));
                }
                Err(e) => send_err(ui_tx, e.message, e.hint),
            }
        }
        BgCmd::RoutesClearUplink { uplink } => match service.routes_clear_uplinks(Some(&uplink)) {
            Ok(r) => {
                let _ = ui_tx.send(UiEvent::Apply(r));
                let _ = ui_tx.send(UiEvent::Log(format!("uplink routes clear: {uplink}")));
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::RoutesRefreshUplink { uplink } => {
            match service.routes_refresh_uplinks(Some(&uplink)) {
                Ok(r) => {
                    let _ = ui_tx.send(UiEvent::Apply(r));
                    let _ = ui_tx.send(UiEvent::Log(format!("uplink routes refresh: {uplink}")));
                }
                Err(e) => send_err(ui_tx, e.message, e.hint),
            }
        }
        BgCmd::GroupAdd {
            vpn,
            group_id,
            name,
        } => match service.group_add(&vpn, &group_id, name.as_deref()) {
            Ok(()) => {
                let _ = ui_tx.send(UiEvent::Log(format!("group added {vpn}/{group_id}")));
                load_groups(service, &vpn, ui_tx);
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::ImportFile {
            path,
            vpn,
            group,
            replace,
        } => match std::fs::read_to_string(&path) {
            Ok(data) => {
                let mode = if replace {
                    MergeMode::Replace
                } else {
                    MergeMode::Merge
                };
                match service.import(&data, vpn.as_deref(), group.as_deref(), mode, false, false) {
                    Ok(r) => {
                        let _ = ui_tx.send(UiEvent::Log(format!(
                            "import {}: added={} skipped={}",
                            path.display(),
                            r.added_entries,
                            r.skipped_entries
                        )));
                        if let Some(v) = vpn {
                            load_groups(service, &v, ui_tx);
                        }
                        refresh_list(service, ui_tx);
                    }
                    Err(e) => send_err(ui_tx, e.message, e.hint),
                }
            }
            Err(e) => send_err(ui_tx, format!("read {}: {e}", path.display()), None),
        },
        BgCmd::Validate => match service.validate_config() {
            Ok(()) => {
                let _ = ui_tx.send(UiEvent::Log("config ok".into()));
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::TrafficSample { window_sec } => match service.traffic_snapshot(window_sec) {
            Ok(snap) => {
                let _ = ui_tx.send(UiEvent::Traffic(snap));
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::LoadClientRoutes(vpn) => match service.client_routes(&vpn) {
            Ok(routes) => {
                let _ = ui_tx.send(UiEvent::ClientRoutes { vpn, routes });
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::VpnUpdateMeta {
            vpn,
            update,
            password,
            sync_secrets,
        } => match service.vpn_update_meta(&vpn, update.clone()) {
            Ok(()) => {
                if sync_secrets {
                    let ac = update.anyconnect.clone().unwrap_or_default();
                    let secrets = AcSecrets {
                        host: ac.host,
                        group: ac.group,
                        user: ac.user,
                        password: password.filter(|p| !p.is_empty()),
                    };
                    let keep = secrets.password.is_none();
                    if let Err(e) = service.vpn_secrets_write(&vpn, secrets, keep) {
                        send_err(ui_tx, e.message, e.hint);
                        return;
                    }
                }
                let _ = ui_tx.send(UiEvent::Log(format!("vpn settings saved: {vpn}")));
                refresh_list(service, ui_tx);
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::VpnAdd { request, password } => {
            let id = request.id.clone();
            match service.vpn_add(request, password.as_deref()) {
                Ok(()) => {
                    let _ = ui_tx.send(UiEvent::Log(format!("vpn added: {id}")));
                    refresh_list(service, ui_tx);
                }
                Err(e) => send_err(ui_tx, e.message, e.hint),
            }
        }
        BgCmd::VpnRemove { id } => match service.vpn_remove(&id) {
            Ok(()) => {
                let _ = ui_tx.send(UiEvent::Log(format!("vpn removed: {id}")));
                refresh_list(service, ui_tx);
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::SetDefaultUplink(id) => match service.set_default_uplink(&id) {
            Ok(r) => {
                let _ = ui_tx.send(UiEvent::Log(format!(
                    "default uplink -> {} ({})",
                    r.effective_default_uplink.unwrap_or_else(|| id.clone()),
                    r.effective_default_iface.unwrap_or_default()
                )));
                refresh_list(service, ui_tx);
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::RoutesApplyUplinks => match service.routes_apply_uplinks(None, false) {
            Ok(r) => {
                let _ = ui_tx.send(UiEvent::Log(format!(
                    "uplink routes: {} cmds",
                    r.commands.len()
                )));
                let _ = ui_tx.send(UiEvent::Apply(r));
            }
            Err(e) => send_err(ui_tx, e.message, e.hint),
        },
        BgCmd::UplinkRefresh => {
            refresh_list(service, ui_tx);
        }
        BgCmd::Shutdown => {}
    }
}

fn refresh_list(service: &Service, ui_tx: &Sender<UiEvent>) {
    if let Ok(v) = service.vpn_list() {
        let _ = ui_tx.send(UiEvent::Vpns(v));
    }
    if let Ok(u) = service.uplink_list() {
        let _ = ui_tx.send(UiEvent::Uplinks(u));
    }
}

fn load_groups(service: &Service, vpn: &str, ui_tx: &Sender<UiEvent>) {
    match service.group_list(vpn) {
        Ok(groups) => {
            let _ = ui_tx.send(UiEvent::Groups {
                vpn: vpn.to_string(),
                groups,
            });
        }
        Err(e) => send_err(ui_tx, e.message, e.hint),
    }
}

fn load_uplink_groups(service: &Service, uplink: &str, ui_tx: &Sender<UiEvent>) {
    let _ = service.uplink_ensure_group(uplink);
    match service.uplink_group_list(uplink) {
        Ok(groups) => {
            let _ = ui_tx.send(UiEvent::UplinkGroups {
                uplink: uplink.to_string(),
                groups,
            });
        }
        Err(e) => send_err(ui_tx, e.message, e.hint),
    }
}

fn load_client_routes(service: &Service, vpn: &str, ui_tx: &Sender<UiEvent>) {
    match service.client_routes(vpn) {
        Ok(routes) => {
            let _ = ui_tx.send(UiEvent::ClientRoutes {
                vpn: vpn.to_string(),
                routes,
            });
        }
        Err(e) => send_err(ui_tx, e.message, e.hint),
    }
}

fn send_err(ui_tx: &Sender<UiEvent>, message: String, hint: Option<String>) {
    let msg = match hint {
        Some(h) => format!("{message} ({h})"),
        None => message,
    };
    let _ = ui_tx.send(UiEvent::Error(msg));
}

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui;
use vpn_switch_core::config::Group;
use vpn_switch_core::doctor::DoctorReport;
use vpn_switch_core::routing::ClientRoute;
use vpn_switch_core::traffic::TrafficSnapshot;
use vpn_switch_core::types::{UplinkView, VpnConnStatus, VpnView};
use vpn_switch_core::Service;

use crate::dialogs::{
    about_window, add_entry_window, add_group_window, confirm_apply_all_window,
    confirm_clear_window, confirm_remove_vpn_window, doctor_banner, doctor_window, preview_window,
    traffic_route_window, uplink_settings_window, vpn_add_window, vpn_settings_window, DialogState,
};
use crate::notify_desktop;
use crate::reconnect::{
    ensure_state, on_reconnect_finished, on_status, ReconnectAction, ReconnectSettings,
    VpnReconnectState,
};
use crate::selection::Selection;
use crate::theme::apply_system_visuals;
use crate::tray::{TrayAction, TrayController};
use crate::ui_detail::draw_detail;
use crate::ui_list::draw_vpn_list;
use crate::ui_traffic::{draw_traffic_tab, TrafficAction, TrafficUiState};
use crate::ui_uplink_detail::draw_uplink_detail;
use crate::worker::{spawn_worker, BgCmd, UiEvent, WorkerHandle};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum MainTab {
    #[default]
    Vpn,
    Traffic,
}

pub struct VpnSwitchApp {
    worker: WorkerHandle,
    tray_rx: std::sync::mpsc::Receiver<TrayAction>,
    tray: Option<TrayController>,
    vpns: Vec<VpnView>,
    uplinks: Vec<UplinkView>,
    selected: Option<Selection>,
    groups: Vec<Group>,
    client_routes: Vec<ClientRoute>,
    doctor: Option<DoctorReport>,
    log: Vec<String>,
    show_log: bool,
    /// Transient error banner (Privilege/Auth hints).
    error_banner: Option<String>,
    busy: bool,
    /// vpn_id → want_connected while connect/disconnect is in flight (multi-VPN).
    pending_conn: HashMap<String, bool>,
    config_path: PathBuf,
    dialogs: DialogState,
    last_poll: Instant,
    last_doctor: Instant,
    last_domain_refresh: Instant,
    domain_refreshed_at: Instant,
    expecting_domain_refresh: bool,
    domain_refresh_sec: u32,
    poll_inflight: bool,
    doctor_inflight: bool,
    request_focus: bool,
    tray_hide_notified: bool,
    main_tab: MainTab,
    traffic_window_sec: u32,
    traffic: Option<TrafficSnapshot>,
    traffic_inflight: bool,
    last_traffic_sample: Instant,
    traffic_ui: TrafficUiState,
    /// Cached groups per vpn id (for Traffic DnD confirm).
    groups_by_vpn: HashMap<String, Vec<Group>>,
    reconnect: HashMap<String, VpnReconnectState>,
    reconnect_settings: ReconnectSettings,
}

impl VpnSwitchApp {
    pub fn new(service: Arc<Service>, _cc: &eframe::CreationContext<'_>) -> Self {
        let domain_refresh_sec = service.domain_refresh_sec().max(30);
        let reconnect_settings =
            ReconnectSettings::from_service_tuple(service.reconnect_settings());
        let worker = spawn_worker(Arc::clone(&service));
        let _ = worker.cmd_tx.send(BgCmd::Refresh);
        let _ = worker.cmd_tx.send(BgCmd::Doctor);

        let (tray_tx, tray_rx) = std::sync::mpsc::channel();
        let tray = match TrayController::spawn(tray_tx) {
            Ok(t) => Some(t),
            Err(e) => {
                tracing::warn!("tray unavailable: {e}");
                None
            }
        };

        Self {
            worker,
            tray_rx,
            tray,
            vpns: vec![],
            uplinks: vec![],
            selected: None,
            groups: vec![],
            client_routes: vec![],
            doctor: None,
            log: vec![],
            show_log: false,
            error_banner: None,
            busy: false,
            pending_conn: HashMap::new(),
            config_path: service.config_path().to_path_buf(),
            dialogs: DialogState::default(),
            last_poll: Instant::now(),
            last_doctor: Instant::now(),
            last_domain_refresh: Instant::now(),
            domain_refreshed_at: Instant::now(),
            expecting_domain_refresh: false,
            domain_refresh_sec,
            poll_inflight: true,
            doctor_inflight: true,
            request_focus: false,
            tray_hide_notified: false,
            main_tab: MainTab::Vpn,
            traffic_window_sec: 60,
            traffic: None,
            traffic_inflight: false,
            last_traffic_sample: Instant::now() - Duration::from_secs(10),
            traffic_ui: TrafficUiState::default(),
            groups_by_vpn: HashMap::new(),
            reconnect: HashMap::new(),
            reconnect_settings,
        }
    }

    fn set_want_connected(&mut self, id: &str, want: bool) {
        let st = ensure_state(&mut self.reconnect, id);
        st.want_connected = want;
        if !want {
            st.disconnect_streak = 0;
            st.fail_count = 0;
            st.in_flight = false;
            st.next_attempt_at = Instant::now();
        }
    }

    fn evaluate_reconnect(&mut self, vpns: &[VpnView]) {
        let now = Instant::now();
        let settings = self.reconnect_settings;
        let busy = self.busy;
        let mut to_start: Vec<String> = Vec::new();

        for v in vpns {
            let st = ensure_state(&mut self.reconnect, &v.id);
            if v.keep_connected {
                if !st.seeded_from_config {
                    st.want_connected = true;
                    st.seeded_from_config = true;
                }
            } else if st.seeded_from_config {
                // Persist turned off → stop keep-alive intent (session Up alone
                // never sets seeded_from_config).
                st.seeded_from_config = false;
                st.want_connected = false;
                st.disconnect_streak = 0;
                st.fail_count = 0;
                st.in_flight = false;
            } else {
                st.seeded_from_config = false;
            }

            let had_pending = self.pending_conn.contains_key(&v.id);
            let action = on_status(st, v.status, &settings, now);
            if action == ReconnectAction::StartReconnect {
                // Spec: wait while connect_lock / manual Up-Down is busy.
                if busy || had_pending {
                    st.in_flight = false;
                } else {
                    to_start.push(v.id.clone());
                }
            }
        }

        for id in to_start {
            self.pending_conn.insert(id.clone(), true);
            let name = vpns
                .iter()
                .find(|v| v.id == id)
                .map(|v| v.name.as_str())
                .unwrap_or(id.as_str());
            self.push_log(format!("auto-reconnect: {name} ({id})"));
            notify_desktop::notify("VPN Switch", &format!("Переподключение: {name}"));
            let _ = self.cmd().send(BgCmd::VpnReconnect(id));
        }
    }

    fn open_traffic_route_dialog(&mut self, vpn_id: String, remote_ip: String, apps: Vec<String>) {
        let groups = self.groups_by_vpn.get(&vpn_id).cloned().unwrap_or_default();
        let default_group = groups
            .iter()
            .find(|g| g.enabled)
            .or_else(|| groups.first())
            .map(|g| g.id.clone())
            .unwrap_or_default();
        self.dialogs.traffic_route_is_uplink = false;
        self.dialogs.traffic_route_vpn = vpn_id.clone();
        self.dialogs.traffic_route_ip = remote_ip;
        self.dialogs.traffic_route_selected_app = apps.first().cloned().unwrap_or_default();
        self.dialogs.traffic_route_apps = apps;
        self.dialogs.traffic_route_redirect_app = false;
        self.dialogs.traffic_route_groups = groups;
        self.dialogs.traffic_route_group = default_group;
        self.dialogs.traffic_route_apply = true;
        self.dialogs.show_traffic_route = true;
        let _ = self.cmd().send(BgCmd::LoadGroups(vpn_id));
    }

    fn open_traffic_route_uplink(
        &mut self,
        uplink_id: String,
        remote_ip: String,
        apps: Vec<String>,
    ) {
        let groups = self
            .groups_by_vpn
            .get(&format!("uplink:{uplink_id}"))
            .cloned()
            .unwrap_or_default();
        let default_group = groups
            .iter()
            .find(|g| g.enabled)
            .or_else(|| groups.first())
            .map(|g| g.id.clone())
            .unwrap_or_else(|| "default".into());
        self.dialogs.traffic_route_is_uplink = true;
        self.dialogs.traffic_route_vpn = uplink_id.clone();
        self.dialogs.traffic_route_ip = remote_ip;
        self.dialogs.traffic_route_selected_app = apps.first().cloned().unwrap_or_default();
        self.dialogs.traffic_route_apps = apps;
        self.dialogs.traffic_route_redirect_app = false;
        self.dialogs.traffic_route_groups = groups;
        self.dialogs.traffic_route_group = default_group;
        self.dialogs.traffic_route_apply = true;
        self.dialogs.show_traffic_route = true;
        let _ = self.cmd().send(BgCmd::LoadUplinkGroups(uplink_id));
    }

    fn cmd(&self) -> &Sender<BgCmd> {
        &self.worker.cmd_tx
    }

    fn push_log(&mut self, line: impl Into<String>) {
        self.log.push(line.into());
        if self.log.len() > 200 {
            self.log.drain(0..self.log.len() - 200);
        }
    }

    fn drain_events(&mut self) {
        while let Ok(ev) = self.worker.ui_rx.try_recv() {
            match ev {
                UiEvent::Vpns(v) => {
                    self.poll_inflight = false;
                    if self.selected.is_none() {
                        if let Some(first) = v.first() {
                            self.selected = Some(Selection::Vpn(first.id.clone()));
                            let _ = self.cmd().send(BgCmd::LoadGroups(first.id.clone()));
                            let _ = self.cmd().send(BgCmd::LoadClientRoutes(first.id.clone()));
                        }
                    }
                    let done_ids: Vec<String> = self
                        .pending_conn
                        .iter()
                        .filter_map(|(id, want_on)| {
                            let vpn = v.iter().find(|x| x.id == *id)?;
                            let done = match vpn.status {
                                VpnConnStatus::Error => true,
                                VpnConnStatus::Connected => *want_on,
                                VpnConnStatus::Disconnected | VpnConnStatus::Unknown => !*want_on,
                                VpnConnStatus::Connecting => false,
                            };
                            done.then(|| id.clone())
                        })
                        .collect();
                    for id in done_ids {
                        self.pending_conn.remove(&id);
                    }
                    if let Some(tray) = &mut self.tray {
                        tray.update_from_vpns(&v);
                    }
                    self.evaluate_reconnect(&v);
                    self.vpns = v;
                }
                UiEvent::ReconnectFinished { id, ok, message } => {
                    self.pending_conn.remove(&id);
                    let delay = {
                        let settings = self.reconnect_settings;
                        let st = ensure_state(&mut self.reconnect, &id);
                        on_reconnect_finished(st, ok, &settings, Instant::now())
                    };
                    let name = self
                        .vpns
                        .iter()
                        .find(|v| v.id == id)
                        .map(|v| v.name.clone())
                        .unwrap_or_else(|| id.clone());
                    if ok {
                        notify_desktop::notify("VPN Switch", &format!("Подключено: {name}"));
                    } else {
                        notify_desktop::notify(
                            "VPN Switch",
                            &format!(
                                "Не удалось переподключить {name}. Повтор через {delay}с. {message}"
                            ),
                        );
                    }
                }
                UiEvent::Uplinks(u) => {
                    self.uplinks = u;
                }
                UiEvent::Groups { vpn, groups } => {
                    if self.selected.as_ref().and_then(|s| s.as_vpn()) == Some(vpn.as_str()) {
                        self.groups = groups.clone();
                    }
                    if self.dialogs.show_traffic_route
                        && !self.dialogs.traffic_route_is_uplink
                        && self.dialogs.traffic_route_vpn == vpn
                    {
                        if self.dialogs.traffic_route_group.is_empty()
                            || !groups
                                .iter()
                                .any(|g| g.id == self.dialogs.traffic_route_group)
                        {
                            self.dialogs.traffic_route_group = groups
                                .iter()
                                .find(|g| g.enabled)
                                .or_else(|| groups.first())
                                .map(|g| g.id.clone())
                                .unwrap_or_default();
                        }
                        self.dialogs.traffic_route_groups = groups.clone();
                    }
                    self.groups_by_vpn.insert(vpn, groups);
                }
                UiEvent::UplinkGroups { uplink, groups } => {
                    if self.selected.as_ref().and_then(|s| s.as_uplink()) == Some(uplink.as_str()) {
                        self.groups = groups.clone();
                    }
                    if self.dialogs.show_traffic_route
                        && self.dialogs.traffic_route_is_uplink
                        && self.dialogs.traffic_route_vpn == uplink
                    {
                        if self.dialogs.traffic_route_group.is_empty()
                            || !groups
                                .iter()
                                .any(|g| g.id == self.dialogs.traffic_route_group)
                        {
                            self.dialogs.traffic_route_group = groups
                                .iter()
                                .find(|g| g.enabled)
                                .or_else(|| groups.first())
                                .map(|g| g.id.clone())
                                .unwrap_or_else(|| "default".into());
                        }
                        self.dialogs.traffic_route_groups = groups.clone();
                    }
                    self.groups_by_vpn
                        .insert(format!("uplink:{uplink}"), groups);
                }
                UiEvent::ClientRoutes { vpn, routes } => {
                    if self.selected.as_ref().and_then(|s| s.as_vpn()) == Some(vpn.as_str()) {
                        self.client_routes = routes;
                    }
                }
                UiEvent::Doctor(d) => {
                    self.doctor_inflight = false;
                    self.doctor = Some(d);
                }
                UiEvent::Preview(p) => {
                    self.dialogs.preview = Some(p);
                    self.dialogs.show_preview = true;
                }
                UiEvent::Apply(r) => {
                    if self.expecting_domain_refresh {
                        self.expecting_domain_refresh = false;
                        self.domain_refreshed_at = Instant::now();
                        self.dialogs.last_apply = Some(r);
                        // Background domain refresh must not pop the preview window.
                        self.push_log("домены/маршруты обновлены (фоновый refresh)");
                    } else {
                        self.dialogs.last_apply = Some(r);
                        self.dialogs.show_preview = true;
                    }
                }
                UiEvent::Log(s) => self.push_log(s),
                UiEvent::Error(s) => {
                    self.poll_inflight = false;
                    self.doctor_inflight = false;
                    self.traffic_inflight = false;
                    self.expecting_domain_refresh = false;
                    // Keep cancel/disconnect intent if any VPN was toggled off mid-connect
                    // (VpnUp often errors after we kill the hung script).
                    let keep_off: Vec<String> = self
                        .pending_conn
                        .iter()
                        .filter(|(_, want_on)| !**want_on)
                        .map(|(id, _)| id.clone())
                        .collect();
                    if keep_off.is_empty() {
                        self.pending_conn.clear();
                    } else {
                        self.pending_conn.retain(|id, _| keep_off.contains(id));
                    }
                    self.error_banner = Some(s.clone());
                    self.show_log = true;
                    self.push_log(format!("ошибка: {s}"));
                }
                UiEvent::Busy(b) => {
                    self.busy = b;
                    if !b {
                        self.pending_conn.retain(|id, want_on| {
                            *want_on
                                && self.vpns.iter().any(|v| {
                                    v.id == *id && matches!(v.status, VpnConnStatus::Connecting)
                                })
                        });
                    }
                }
                UiEvent::ConfigPath(p) => self.config_path = p,
                UiEvent::Traffic(snap) => {
                    self.traffic_inflight = false;
                    self.traffic = Some(snap);
                }
            }
        }

        while let Ok(action) = self.tray_rx.try_recv() {
            match action {
                TrayAction::Open => self.request_focus = true,
                TrayAction::Quit => {
                    let _ = self.cmd().send(BgCmd::Shutdown);
                    std::process::exit(0);
                }
                TrayAction::ApplyAll => {
                    let _ = self.cmd().send(BgCmd::RoutesPreview { vpn: None });
                    self.dialogs.confirm_apply_all = true;
                    self.request_focus = true;
                }
                TrayAction::VpnUp(id) => {
                    self.set_want_connected(&id, true);
                    self.pending_conn.insert(id.clone(), true);
                    let _ = self.cmd().send(BgCmd::VpnUp(id));
                }
                TrayAction::VpnDown(id) => {
                    self.set_want_connected(&id, false);
                    self.pending_conn.insert(id.clone(), false);
                    let _ = self.cmd().send(BgCmd::VpnDown(id));
                }
            }
        }
    }
}

impl eframe::App for VpnSwitchApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        apply_system_visuals(ctx);
        self.drain_events();

        if !self.poll_inflight && self.last_poll.elapsed() > Duration::from_secs(3) {
            self.poll_inflight = true;
            self.last_poll = Instant::now();
            let _ = self.cmd().send(BgCmd::Refresh);
        }
        if !self.doctor_inflight && self.last_doctor.elapsed() > Duration::from_secs(60) {
            self.doctor_inflight = true;
            self.last_doctor = Instant::now();
            let _ = self.cmd().send(BgCmd::Doctor);
        }
        if self.last_domain_refresh.elapsed()
            > Duration::from_secs(u64::from(self.domain_refresh_sec))
        {
            self.last_domain_refresh = Instant::now();
            self.expecting_domain_refresh = true;
            let _ = self.cmd().send(BgCmd::RoutesRefresh { vpn: None });
        }

        if self.main_tab == MainTab::Traffic
            && !self.traffic_ui.paused
            && !self.traffic_inflight
            && self.last_traffic_sample.elapsed() > Duration::from_secs(1)
        {
            self.traffic_inflight = true;
            self.last_traffic_sample = Instant::now();
            let _ = self.cmd().send(BgCmd::TrafficSample {
                window_sec: self.traffic_window_sec,
            });
        }

        if !self.pending_conn.is_empty() || self.busy || self.main_tab == MainTab::Traffic {
            ctx.request_repaint();
        } else {
            ctx.request_repaint_after(Duration::from_millis(500));
        }

        // Close (X) -> hide to tray; process keeps running for tray icon / polling.
        if ctx.input(|i| i.viewport().close_requested()) {
            if self.tray.is_some() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                self.push_log("окно скрыто в трей (Выход — из меню трея или …)");
                if !self.tray_hide_notified {
                    self.tray_hide_notified = true;
                    notify_desktop::notify(
                        "VPN Switch",
                        "Окно скрыто — приложение продолжает работать в трее. Выход: меню трея → Выход.",
                    );
                }
            }
        }

        if self.request_focus {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            self.request_focus = false;
        }

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("VPN Switch");
                ui.separator();
                ui.selectable_value(&mut self.main_tab, MainTab::Vpn, "VPN");
                ui.selectable_value(&mut self.main_tab, MainTab::Traffic, "Трафик");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    egui::menu::menu_button(ui, "...", |ui| {
                        if ui.button("Путь к конфигу").clicked() {
                            self.push_log(format!("config: {}", self.config_path.display()));
                            ui.close_menu();
                        }
                        if ui.button("Проверить конфиг").clicked() {
                            let _ = self.cmd().send(BgCmd::Validate);
                            ui.close_menu();
                        }
                        if ui.button("О программе").clicked() {
                            self.dialogs.show_about = true;
                            ui.close_menu();
                        }
                        if ui.button("Скрыть в трей").clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                            if !self.tray_hide_notified {
                                self.tray_hide_notified = true;
                                notify_desktop::notify(
                                    "VPN Switch",
                                    "Окно скрыто — приложение продолжает работать в трее. Выход: меню трея → Выход.",
                                );
                            }
                            ui.close_menu();
                        }
                        if ui
                            .button("Выход")
                            .on_hover_text("полностью закрыть приложение и убрать из трея")
                            .clicked()
                        {
                            let _ = self.cmd().send(BgCmd::Shutdown);
                            std::process::exit(0);
                        }
                    });
                    if ui.button("Диагностика").clicked() {
                        let _ = self.cmd().send(BgCmd::Doctor);
                        self.dialogs.show_doctor = true;
                    }
                    if self.busy {
                        ui.spinner();
                        ui.label("занято...");
                    }
                });
            });
            doctor_banner(ui, self.doctor.as_ref(), &mut self.dialogs.show_doctor);
            if let Some(err) = self.error_banner.clone() {
                ui.horizontal(|ui| {
                    ui.colored_label(egui::Color32::from_rgb(200, 80, 80), &err);
                    if ui.small_button("×").clicked() {
                        self.error_banner = None;
                    }
                    if ui.small_button("журнал").clicked() {
                        self.show_log = true;
                    }
                });
            }
        });

        egui::TopBottomPanel::bottom("log")
            .resizable(true)
            .default_height(100.0)
            .show_animated(ctx, self.show_log, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Журнал");
                    if ui.small_button("очистить").clicked() {
                        self.log.clear();
                    }
                });
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for line in &self.log {
                            ui.monospace(line);
                        }
                    });
            });

        let cmd = self.worker.cmd_tx.clone();
        let busy = self.busy;

        match self.main_tab {
            MainTab::Vpn => {
                egui::SidePanel::left("vpn_list")
                    .resizable(true)
                    .default_width(220.0)
                    .show(ctx, |ui| {
                        let prev = self.selected.clone();
                        draw_vpn_list(
                            ui,
                            &self.vpns,
                            &self.uplinks,
                            &mut self.selected,
                            busy,
                            &cmd,
                            &mut self.dialogs.show_add_vpn,
                        );
                        if self.selected != prev {
                            self.groups.clear();
                            self.client_routes.clear();
                            match &self.selected {
                                Some(Selection::Vpn(id)) => {
                                    let _ = cmd.send(BgCmd::LoadGroups(id.clone()));
                                    let _ = cmd.send(BgCmd::LoadClientRoutes(id.clone()));
                                }
                                Some(Selection::Uplink(id)) => {
                                    let _ = cmd.send(BgCmd::LoadUplinkGroups(id.clone()));
                                }
                                None => {}
                            }
                        }
                        ui.separator();
                        ui.checkbox(&mut self.show_log, "Показать журнал");
                    });

                egui::CentralPanel::default().show(ctx, |ui| {
                    let mut want_domain_refresh = false;
                    match &self.selected {
                        Some(Selection::Uplink(id)) => {
                            let selected_uplink =
                                self.uplinks.iter().find(|u| u.id.as_str() == id.as_str());
                            draw_uplink_detail(
                                ui,
                                selected_uplink,
                                &self.groups,
                                busy,
                                &mut self.dialogs,
                                &cmd,
                                Some(self.domain_refreshed_at.elapsed()),
                                &mut want_domain_refresh,
                            );
                        }
                        _ => {
                            let selected_view = self.vpns.iter().find(|v| {
                                self.selected.as_ref().and_then(|s| s.as_vpn())
                                    == Some(v.id.as_str())
                            });
                            let reconnecting = selected_view
                                .map(|v| {
                                    self.reconnect
                                        .get(&v.id)
                                        .map(|s| s.in_flight && s.want_connected)
                                        .unwrap_or(false)
                                })
                                .unwrap_or(false);
                            draw_detail(
                                ui,
                                selected_view,
                                &self.groups,
                                &self.client_routes,
                                busy,
                                &mut self.pending_conn,
                                reconnecting,
                                &mut self.reconnect,
                                &mut self.dialogs,
                                &cmd,
                                Some(self.domain_refreshed_at.elapsed()),
                                &mut want_domain_refresh,
                            );
                        }
                    }
                    if want_domain_refresh {
                        self.expecting_domain_refresh = true;
                    }
                });
            }
            MainTab::Traffic => {
                let mut traffic_actions = Vec::new();
                egui::CentralPanel::default().show(ctx, |ui| {
                    traffic_actions = draw_traffic_tab(
                        ui,
                        self.traffic.as_ref(),
                        &mut self.traffic_window_sec,
                        self.traffic_inflight,
                        &mut self.traffic_ui,
                        &self.vpns,
                        &self.uplinks,
                    );
                    ui.separator();
                    ui.checkbox(&mut self.show_log, "Показать журнал");
                });
                for action in traffic_actions {
                    match action {
                        TrafficAction::EnsureGroups(id) => {
                            if !self.groups_by_vpn.contains_key(&id) {
                                let _ = cmd.send(BgCmd::LoadGroups(id));
                            }
                        }
                        TrafficAction::EnsureUplinkGroups(id) => {
                            let key = format!("uplink:{id}");
                            if !self.groups_by_vpn.contains_key(&key) {
                                let _ = cmd.send(BgCmd::LoadUplinkGroups(id));
                            }
                        }
                        TrafficAction::RouteToVpn {
                            vpn_id,
                            remote_ip,
                            apps,
                        } => {
                            self.open_traffic_route_dialog(vpn_id, remote_ip, apps);
                        }
                        TrafficAction::RouteToUplink {
                            uplink_id,
                            remote_ip,
                            apps,
                        } => {
                            self.open_traffic_route_uplink(uplink_id, remote_ip, apps);
                        }
                    }
                }
            }
        }

        doctor_window(ctx, &mut self.dialogs, self.doctor.as_ref());
        preview_window(ctx, &mut self.dialogs);
        about_window(ctx, &mut self.dialogs);

        if let Some(save) = vpn_settings_window(ctx, &mut self.dialogs) {
            let _ = self.cmd().send(BgCmd::VpnUpdateMeta {
                vpn: save.vpn,
                update: save.update,
                password: save.password,
                sync_secrets: save.sync_secrets,
            });
        }

        if let Some(save) = uplink_settings_window(ctx, &mut self.dialogs) {
            let _ = self.cmd().send(BgCmd::UplinkUpdateMeta {
                uplink: save.uplink,
                update: save.update,
            });
        }

        if let Some(add) = vpn_add_window(ctx, &mut self.dialogs) {
            let id = add.request.id.clone();
            let _ = self.cmd().send(BgCmd::VpnAdd {
                request: add.request,
                password: add.password,
            });
            self.selected = Some(Selection::Vpn(id));
        }

        if let Some((target, group, entry, apply)) = traffic_route_window(ctx, &mut self.dialogs) {
            let is_uplink = self.dialogs.traffic_route_is_uplink;
            let is_app = matches!(entry.entry_type, vpn_switch_core::config::EntryType::App);
            self.push_log(format!(
                "traffic -> {}/{group}: {} {:?}",
                if is_uplink {
                    format!("uplink:{target}")
                } else {
                    target.clone()
                },
                entry.value,
                entry.entry_type
            ));
            if is_uplink {
                let _ = self.cmd().send(BgCmd::UplinkEntryAdd {
                    uplink: target,
                    group,
                    entry,
                });
                if apply {
                    let _ = self.cmd().send(BgCmd::RoutesApplyUplinks);
                }
            } else {
                let _ = self.cmd().send(BgCmd::EntryAdd {
                    vpn: target.clone(),
                    group,
                    entry,
                });
                if apply {
                    let _ = self.cmd().send(BgCmd::RoutesApply {
                        vpn: Some(target),
                        dry_run: false,
                    });
                }
            }
            if is_app {
                ensure_appsd_running(&mut self.log);
            }
        }

        if let Some((group, entry)) = add_entry_window(ctx, &mut self.dialogs) {
            match &self.selected {
                Some(Selection::Vpn(vpn)) => {
                    let is_app =
                        matches!(entry.entry_type, vpn_switch_core::config::EntryType::App);
                    let _ = self.cmd().send(BgCmd::EntryAdd {
                        vpn: vpn.clone(),
                        group,
                        entry,
                    });
                    if is_app {
                        ensure_appsd_running(&mut self.log);
                    }
                }
                Some(Selection::Uplink(uplink)) => {
                    let is_app =
                        matches!(entry.entry_type, vpn_switch_core::config::EntryType::App);
                    let _ = self.cmd().send(BgCmd::UplinkEntryAdd {
                        uplink: uplink.clone(),
                        group,
                        entry,
                    });
                    if is_app {
                        ensure_appsd_running(&mut self.log);
                    }
                }
                None => {}
            }
        }

        if let Some((group_id, name)) = add_group_window(ctx, &mut self.dialogs) {
            match &self.selected {
                Some(Selection::Vpn(vpn)) => {
                    let _ = self.cmd().send(BgCmd::GroupAdd {
                        vpn: vpn.clone(),
                        group_id,
                        name: Some(name),
                    });
                }
                Some(Selection::Uplink(uplink)) => {
                    let _ = self.cmd().send(BgCmd::UplinkGroupAdd {
                        uplink: uplink.clone(),
                        group_id,
                        name: Some(name),
                    });
                }
                None => {}
            }
        }

        if confirm_clear_window(ctx, &mut self.dialogs) {
            if self.dialogs.confirm_clear_is_uplink {
                if let Some(id) = self.selected.as_ref().and_then(|s| s.as_uplink()) {
                    let _ = self.cmd().send(BgCmd::RoutesClearUplink {
                        uplink: id.to_string(),
                    });
                }
            } else {
                let vpn = self
                    .selected
                    .as_ref()
                    .and_then(|s| s.as_vpn())
                    .map(|s| s.to_string());
                let _ = self.cmd().send(BgCmd::RoutesClear { vpn });
            }
        }

        if confirm_apply_all_window(ctx, &mut self.dialogs) {
            let _ = self.cmd().send(BgCmd::RoutesApply {
                vpn: None,
                dry_run: false,
            });
        }

        if let Some(id) = confirm_remove_vpn_window(ctx, &mut self.dialogs) {
            if self.selected.as_ref().and_then(|s| s.as_vpn()) == Some(id.as_str()) {
                self.selected = None;
                self.groups.clear();
                self.client_routes.clear();
            }
            self.reconnect.remove(&id);
            self.pending_conn.remove(&id);
            let _ = self.cmd().send(BgCmd::VpnRemove { id });
        }
    }
}

/// Best-effort: start user systemd unit so new PIDs keep getting classified.
fn ensure_appsd_running(log: &mut Vec<String>) {
    let status = std::process::Command::new("systemctl")
        .args(["--user", "is-active", "vpn-switch-appsd.service"])
        .output();
    if let Ok(out) = &status {
        if out.status.success() {
            return;
        }
    }
    match std::process::Command::new("systemctl")
        .args(["--user", "start", "vpn-switch-appsd.service"])
        .output()
    {
        Ok(out) if out.status.success() => {
            log.push("started vpn-switch-appsd (user unit)".into());
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr);
            log.push(format!(
                "vpn-switch-appsd not running — enable with: systemctl --user enable --now vpn-switch-appsd ({})",
                err.trim()
            ));
        }
        Err(e) => {
            log.push(format!(
                "vpn-switch-appsd: cannot start via systemctl ({e}); run vpn-switch-appsd manually"
            ));
        }
    }
}

mod graph;

use egui::{RichText, Ui};
use vpn_switch_core::traffic::{PathHop, TrafficEdge, TrafficSnapshot};
use vpn_switch_core::types::{UplinkView, VpnConnStatus, VpnView};

use crate::theme::{ACCENT, STATUS_OFF};

const WINDOWS: &[u32] = &[5, 10, 60, 600];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrafficFilter {
    #[default]
    All,
    Vpn,
    Lan,
    Wifi,
    NoApp,
}

impl TrafficFilter {
    fn label(self) -> &'static str {
        match self {
            Self::All => "все",
            Self::Vpn => "VPN",
            Self::Lan => "LAN",
            Self::Wifi => "Wi-Fi",
            Self::NoApp => "без app",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortColumn {
    #[default]
    Ip,
    Hostname,
    Hop,
    App,
    Flows,
    Ports,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortDir {
    #[default]
    Asc,
    Desc,
}

impl SortDir {
    fn toggle(self) -> Self {
        match self {
            Self::Asc => Self::Desc,
            Self::Desc => Self::Asc,
        }
    }

    fn mark(self) -> &'static str {
        // ASCII only - default egui font has no ↑/↓ glyphs (show as □).
        match self {
            Self::Asc => " ^",
            Self::Desc => " v",
        }
    }
}

#[derive(Debug, Default)]
pub struct TrafficUiState {
    pub search: String,
    pub filter: TrafficFilter,
    pub paused: bool,
    pub hover_remote: Option<String>,
    pub sort_col: SortColumn,
    pub sort_dir: SortDir,
}

/// User intents from the traffic tab this frame.
#[derive(Debug, Clone)]
pub enum TrafficAction {
    /// Prefetch groups for connected VPNs.
    EnsureGroups(String),
    /// Prefetch groups for an uplink (lan/wifi).
    EnsureUplinkGroups(String),
    /// Open confirm: add IP (or app) to VPN group.
    RouteToVpn {
        vpn_id: String,
        remote_ip: String,
        apps: Vec<String>,
    },
    /// Open confirm: add IP (or app) to uplink (LAN/Wi-Fi) group.
    RouteToUplink {
        uplink_id: String,
        remote_ip: String,
        apps: Vec<String>,
    },
}

pub fn draw_traffic_tab(
    ui: &mut Ui,
    snapshot: Option<&TrafficSnapshot>,
    window_sec: &mut u32,
    sampling: bool,
    state: &mut TrafficUiState,
    vpns: &[VpnView],
    uplinks: &[UplinkView],
) -> Vec<TrafficAction> {
    let mut actions = Vec::new();

    ui.horizontal(|ui| {
        ui.heading("Трафик");
        ui.label(RichText::new("куда ходит ПК").weak());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if state.paused {
                if ui
                    .button("Опрос")
                    .on_hover_text("Возобновить опрос")
                    .clicked()
                {
                    state.paused = false;
                }
            } else {
                if ui
                    .button("Пауза")
                    .on_hover_text("Приостановить опрос")
                    .clicked()
                {
                    state.paused = true;
                }
                if sampling {
                    ui.spinner();
                    ui.label("опрос...");
                }
            }
            ui.label("окно:");
            for &w in WINDOWS.iter().rev() {
                let selected = *window_sec == w;
                if ui.selectable_label(selected, format!("{w}s")).clicked() {
                    *window_sec = w;
                }
            }
        });
    });

    ui.horizontal(|ui| {
        ui.label("поиск");
        ui.add(
            egui::TextEdit::singleline(&mut state.search)
                .desired_width(220.0)
                .hint_text("IP, домен, app, hop, порт..."),
        );
        if !state.search.is_empty() && ui.small_button("x").clicked() {
            state.search.clear();
        }
        ui.separator();
        for f in [
            TrafficFilter::All,
            TrafficFilter::Vpn,
            TrafficFilter::Lan,
            TrafficFilter::Wifi,
            TrafficFilter::NoApp,
        ] {
            let selected = state.filter == f;
            if ui.selectable_label(selected, f.label()).clicked() {
                state.filter = f;
            }
        }
    });

    ui.label(
        RichText::new(
            "Перетащите адрес на карточку LAN / Wi‑Fi / VPN, выберите группу и добавьте маршрут.",
        )
        .small()
        .weak(),
    );
    ui.add_space(4.0);
    ui.separator();

    let Some(snap) = snapshot else {
        ui.centered_and_justified(|ui| {
            ui.label("Нет данных - откройте вкладку и подождите опрос");
        });
        return actions;
    };

    let mut edges = filter_edges(&snap.edges, state);
    sort_edges(&mut edges, state.sort_col, state.sort_dir);
    if edges.is_empty() {
        ui.label(if snap.edges.is_empty() {
            "Нет активных исходящих соединений за выбранное окно."
        } else {
            "Ничего не найдено по фильтру / поиску."
        });
        return actions;
    }

    // Prefetch groups for connected VPN hops and enabled uplinks.
    for e in &edges {
        if let PathHop::Vpn { vpn_id, .. } = &e.hop {
            actions.push(TrafficAction::EnsureGroups(vpn_id.clone()));
        }
    }
    for v in vpns {
        if matches!(
            v.status,
            VpnConnStatus::Connected | VpnConnStatus::Connecting
        ) {
            actions.push(TrafficAction::EnsureGroups(v.id.clone()));
        }
    }
    for u in uplinks {
        if u.enabled {
            actions.push(TrafficAction::EnsureUplinkGroups(u.id.clone()));
        }
    }
    {
        let mut seen_vpn = std::collections::HashSet::new();
        let mut seen_up = std::collections::HashSet::new();
        actions.retain(|a| match a {
            TrafficAction::EnsureGroups(id) => seen_vpn.insert(id.clone()),
            TrafficAction::EnsureUplinkGroups(id) => seen_up.insert(id.clone()),
            _ => true,
        });
    }

    egui::ScrollArea::vertical()
        .id_salt("traffic_tab_scroll")
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Назначения");
                ui.label(
                    RichText::new(format!("{} / {}", edges.len(), snap.edges.len()))
                        .small()
                        .weak(),
                );
            });
            ui.add_space(4.0);
            egui::Grid::new("traffic_dest_grid")
                .striped(true)
                .num_columns(6)
                .min_col_width(70.0)
                .show(ui, |ui| {
                    sort_header(ui, state, SortColumn::Ip, "адрес");
                    sort_header(ui, state, SortColumn::Hostname, "домен");
                    sort_header(ui, state, SortColumn::Hop, "путь");
                    sort_header(ui, state, SortColumn::App, "прил.");
                    sort_header(ui, state, SortColumn::Flows, "потоки");
                    sort_header(ui, state, SortColumn::Ports, "порты");
                    ui.end_row();
                    for e in &edges {
                        let hovered = state.hover_remote.as_deref() == Some(e.remote_ip.as_str());
                        let ip = if hovered {
                            RichText::new(&e.remote_ip).color(ACCENT)
                        } else {
                            RichText::new(&e.remote_ip)
                        };
                        ui.monospace(ip);
                        if let Some(h) = e.hostname.as_deref() {
                            ui.label(RichText::new(h).small());
                        } else {
                            ui.label(RichText::new("-").weak());
                        }
                        ui.label(e.hop.label());
                        if e.apps.is_empty() {
                            ui.label(RichText::new("?").color(STATUS_OFF));
                        } else {
                            ui.label(
                                e.apps
                                    .iter()
                                    .take(3)
                                    .cloned()
                                    .collect::<Vec<_>>()
                                    .join(", "),
                            );
                        }
                        ui.label(format!("x{}", e.flow_count));
                        if e.ports.is_empty() {
                            ui.label("-");
                        } else {
                            let ports: Vec<_> =
                                e.ports.iter().take(8).map(|p| p.to_string()).collect();
                            ui.label(RichText::new(ports.join(", ")).small().weak());
                        }
                        ui.end_row();
                    }
                });

            ui.add_space(12.0);
            ui.separator();
            ui.heading("Граф");
            ui.label(
                RichText::new("Перетащите карточки адресов на hops LAN / Wi‑Fi / VPN.")
                    .small()
                    .weak(),
            );
            ui.add_space(4.0);

            if let Some(drop) =
                graph::draw_traffic_graph(ui, &edges, vpns, uplinks, &mut state.hover_remote)
            {
                match drop.target {
                    graph::DropTarget::Vpn(vpn_id) => {
                        actions.push(TrafficAction::EnsureGroups(vpn_id.clone()));
                        actions.push(TrafficAction::RouteToVpn {
                            vpn_id,
                            remote_ip: drop.remote_ip,
                            apps: drop.apps,
                        });
                    }
                    graph::DropTarget::Uplink(uplink_id) => {
                        actions.push(TrafficAction::EnsureUplinkGroups(uplink_id.clone()));
                        actions.push(TrafficAction::RouteToUplink {
                            uplink_id,
                            remote_ip: drop.remote_ip,
                            apps: drop.apps,
                        });
                    }
                }
            }
        });

    actions
}

fn sort_header(ui: &mut Ui, state: &mut TrafficUiState, col: SortColumn, label: &str) {
    let active = state.sort_col == col;
    // Keep a trailing slot so column width doesn't jump; inactive shows " ~".
    let text = if active {
        format!("{label}{}", state.sort_dir.mark())
    } else {
        format!("{label} ~")
    };
    let rich = if active {
        RichText::new(text).strong().color(ACCENT)
    } else {
        RichText::new(text).strong().color(STATUS_OFF)
    };
    // Button (not Label): reliable clicks inside egui Grid / ScrollArea.
    let resp = ui
        .add(
            egui::Button::new(rich)
                .frame(false)
                .min_size(egui::vec2(56.0, 18.0)),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text("Нажмите для сортировки");
    if resp.clicked() {
        if state.sort_col == col {
            state.sort_dir = state.sort_dir.toggle();
        } else {
            state.sort_col = col;
            state.sort_dir = SortDir::Asc;
        }
    }
}

fn filter_edges<'a>(edges: &'a [TrafficEdge], state: &TrafficUiState) -> Vec<&'a TrafficEdge> {
    let q = state.search.trim().to_ascii_lowercase();
    edges
        .iter()
        .filter(|e| match state.filter {
            TrafficFilter::All => true,
            TrafficFilter::Vpn => matches!(e.hop, PathHop::Vpn { .. }),
            TrafficFilter::Lan => matches!(
                e.hop,
                PathHop::Lan {
                    media: vpn_switch_core::traffic::LanMedia::Ethernet
                        | vpn_switch_core::traffic::LanMedia::Unknown,
                    ..
                }
            ),
            TrafficFilter::Wifi => e.hop.is_wifi(),
            TrafficFilter::NoApp => e.apps.is_empty(),
        })
        .filter(|e| {
            if q.is_empty() {
                return true;
            }
            let hop = e.hop.label().to_ascii_lowercase();
            let apps = e.apps.join(" ").to_ascii_lowercase();
            let ports = e
                .ports
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(" ");
            let host = e.hostname.as_deref().unwrap_or("").to_ascii_lowercase();
            e.remote_ip.to_ascii_lowercase().contains(&q)
                || host.contains(&q)
                || hop.contains(&q)
                || apps.contains(&q)
                || ports.contains(&q)
        })
        .collect()
}

fn sort_edges(edges: &mut [&TrafficEdge], col: SortColumn, dir: SortDir) {
    edges.sort_by(|a, b| {
        let ord = match col {
            SortColumn::Ip => {
                cmp_ip(&a.remote_ip, &b.remote_ip).then_with(|| a.remote_ip.cmp(&b.remote_ip))
            }
            SortColumn::Hostname => a
                .hostname
                .as_deref()
                .unwrap_or("")
                .cmp(b.hostname.as_deref().unwrap_or(""))
                .then_with(|| a.remote_ip.cmp(&b.remote_ip)),
            SortColumn::Hop => a
                .hop
                .label()
                .cmp(&b.hop.label())
                .then_with(|| a.remote_ip.cmp(&b.remote_ip)),
            SortColumn::App => {
                let aa = a.apps.first().map(String::as_str).unwrap_or("");
                let bb = b.apps.first().map(String::as_str).unwrap_or("");
                aa.cmp(bb).then_with(|| a.remote_ip.cmp(&b.remote_ip))
            }
            SortColumn::Flows => a
                .flow_count
                .cmp(&b.flow_count)
                .then_with(|| a.remote_ip.cmp(&b.remote_ip)),
            SortColumn::Ports => {
                let pa = a.ports.first().copied().unwrap_or(0);
                let pb = b.ports.first().copied().unwrap_or(0);
                pa.cmp(&pb).then_with(|| a.remote_ip.cmp(&b.remote_ip))
            }
        };
        match dir {
            SortDir::Asc => ord,
            SortDir::Desc => ord.reverse(),
        }
    });
}

/// Numeric-ish IPv4 compare; falls back to string for IPv6 / junk.
fn cmp_ip(a: &str, b: &str) -> std::cmp::Ordering {
    match (parse_ipv4(a), parse_ipv4(b)) {
        (Some(aa), Some(bb)) => aa.cmp(&bb),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.cmp(b),
    }
}

fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = s.split('.');
    for slot in &mut out {
        *slot = parts.next()?.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

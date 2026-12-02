use egui::epaint::CubicBezierShape;
use egui::{
    Color32, Frame, Id, Margin, Pos2, RichText, ScrollArea, Sense, Stroke, StrokeKind, Ui, Vec2,
};
use vpn_switch_core::config::UplinkKind;
use vpn_switch_core::traffic::{LanMedia, PathHop, TrafficEdge};
use vpn_switch_core::types::{UplinkView, VpnConnStatus, VpnView};

use crate::theme::{ACCENT, STATUS_OFF, STATUS_OK};

/// Distinct from Ethernet accent so Wi-Fi hops read clearly in the graph.
const WIFI_HOP: Color32 = Color32::from_rgb(64, 140, 200);

/// DnD payload: a destination IP (and optional app label).
#[derive(Debug, Clone)]
pub struct TrafficDragPayload {
    pub remote_ip: String,
    pub app: Option<String>,
}

#[derive(Debug, Clone)]
pub enum DropTarget {
    Vpn(String),
    Uplink(String),
}

pub struct TrafficDrop {
    pub target: DropTarget,
    pub remote_ip: String,
    pub app: Option<String>,
}

/// Fixed viewport - destinations scroll inside; graph does not grow with N.
const GRAPH_H: f32 = 280.0;
const HOST_COL_W: f32 = 100.0;
const HOP_COL_W: f32 = 130.0;
const DST_COL_MIN_W: f32 = 220.0;

pub fn draw_traffic_graph(
    ui: &mut Ui,
    edges: &[&TrafficEdge],
    vpns: &[VpnView],
    uplinks: &[UplinkView],
    hover_remote: &mut Option<String>,
) -> Option<TrafficDrop> {
    let mut hops = unique_hops(edges);
    for v in vpns {
        if !matches!(v.status, VpnConnStatus::Connected) {
            continue;
        }
        let already = hops
            .iter()
            .any(|h| matches!(h, PathHop::Vpn { vpn_id, .. } if vpn_id == &v.id));
        if !already {
            if let Some(iface) = &v.iface {
                hops.push(PathHop::Vpn {
                    vpn_id: v.id.clone(),
                    iface: iface.clone(),
                });
            }
        }
    }
    // Always show LAN / Wi-Fi uplink hops (even with 0 destinations).
    for u in uplinks {
        if !u.enabled {
            continue;
        }
        let media = match u.kind {
            UplinkKind::Wifi => LanMedia::Wifi,
            UplinkKind::Ethernet => LanMedia::Ethernet,
        };
        let iface = u
            .iface
            .clone()
            .unwrap_or_else(|| format!("{}?", u.id));
        let candidate = PathHop::Lan {
            iface: iface.clone(),
            media,
        };
        let already = hops
            .iter()
            .any(|h| hop_matches_edge(h, &candidate) || hop_matches_edge(&candidate, h));
        if !already {
            hops.push(candidate);
        }
    }
    hops.sort_by_key(|h| match h {
        PathHop::Lan {
            media: LanMedia::Ethernet,
            ..
        } => 0,
        PathHop::Lan {
            media: LanMedia::Wifi,
            ..
        } => 1,
        PathHop::Lan { .. } => 2,
        PathHop::Vpn { .. } => 3,
        PathHop::Other { .. } => 4,
    });

    let mut by_hop: Vec<Vec<&TrafficEdge>> = hops.iter().map(|_| Vec::new()).collect();
    for e in edges {
        if let Some(idx) = hops.iter().position(|h| hop_matches_edge(h, &e.hop)) {
            by_hop[idx].push(e);
        }
    }

    let mut dropped: Option<TrafficDrop> = None;
    *hover_remote = None;

    let total_w = ui.available_width();
    let (outer, _) = ui.allocate_exact_size(Vec2::new(total_w, GRAPH_H), Sense::hover());

    {
        let p = ui.painter_at(outer);
        p.rect_filled(
            outer,
            8.0,
            ui.visuals().extreme_bg_color.gamma_multiply(0.35),
        );
        p.rect_stroke(
            outer,
            8.0,
            Stroke::new(1.0_f32, Color32::from_gray(100)),
            StrokeKind::Outside,
        );
        let top = outer.top() + 4.0;
        p.text(
            Pos2::new(outer.left() + HOST_COL_W * 0.5, top),
            egui::Align2::CENTER_TOP,
            "PC",
            egui::FontId::proportional(11.0),
            STATUS_OFF,
        );
        p.text(
            Pos2::new(outer.left() + HOST_COL_W + HOP_COL_W * 0.5, top),
            egui::Align2::CENTER_TOP,
            "LAN / Wi-Fi / VPN",
            egui::FontId::proportional(11.0),
            STATUS_OFF,
        );
        p.text(
            Pos2::new(outer.left() + HOST_COL_W + HOP_COL_W + 12.0, top),
            egui::Align2::LEFT_TOP,
            &format!("Addresses * app ({})", edges.len()),
            egui::FontId::proportional(11.0),
            STATUS_OFF,
        );
    }

    let body = egui::Rect::from_min_max(
        Pos2::new(outer.left() + 8.0, outer.top() + 22.0),
        Pos2::new(outer.right() - 8.0, outer.bottom() - 8.0),
    );

    let mut hop_centers: Vec<(PathHop, Pos2)> = Vec::new();
    let mut host_center = Pos2::ZERO;

    ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
        ui.horizontal(|ui| {
            ui.allocate_ui_with_layout(
                Vec2::new(HOST_COL_W - 8.0, body.height()),
                egui::Layout::top_down(egui::Align::Center),
                |ui| {
                    ui.add_space((body.height() - 40.0).max(0.0) * 0.5);
                    let r = Frame::NONE
                        .fill(ACCENT.gamma_multiply(0.25))
                        .stroke(Stroke::new(1.0_f32, ACCENT))
                        .corner_radius(8.0)
                        .inner_margin(Margin::symmetric(12, 10))
                        .show(ui, |ui| {
                            ui.label(RichText::new("Host").strong());
                        });
                    host_center = r.response.rect.center();
                },
            );

            ui.allocate_ui_with_layout(
                Vec2::new(HOP_COL_W, body.height()),
                egui::Layout::top_down(egui::Align::Center),
                |ui| {
                    ScrollArea::vertical()
                        .id_salt("traffic_hop_scroll")
                        .max_height(body.height())
                        .show(ui, |ui| {
                            for hop in &hops {
                                let color = match hop {
                                    PathHop::Vpn { .. } => STATUS_OK,
                                    PathHop::Lan {
                                        media: LanMedia::Wifi,
                                        ..
                                    } => WIFI_HOP,
                                    PathHop::Lan { .. } => ACCENT,
                                    PathHop::Other { .. } => STATUS_OFF,
                                };
                                let label = match hop {
                                    PathHop::Lan { iface, media } => match media {
                                        LanMedia::Wifi => format!("Wi-Fi\n{iface}"),
                                        _ => format!("LAN\n{iface}"),
                                    },
                                    PathHop::Vpn { vpn_id, iface } => {
                                        format!("{vpn_id}\n{iface}")
                                    }
                                    PathHop::Other { iface } => iface.clone(),
                                };
                                let count = hops
                                    .iter()
                                    .position(|h| h == hop)
                                    .and_then(|i| by_hop.get(i))
                                    .map(|g| g.len())
                                    .unwrap_or(0);

                                let drop_target = match hop {
                                    PathHop::Vpn { vpn_id, .. } => {
                                        Some(DropTarget::Vpn(vpn_id.clone()))
                                    }
                                    PathHop::Lan { media, iface } => {
                                        resolve_uplink_id(uplinks, *media, iface)
                                            .map(DropTarget::Uplink)
                                    }
                                    PathHop::Other { .. } => None,
                                };
                                // Always accept drops when we can map the hop to a VPN/uplink id
                                // (including placeholder `id?` iface - apply may still fail if down).
                                if let Some(target) = drop_target {
                                    let down = matches!(
                                        hop,
                                        PathHop::Lan { iface, .. } if iface.ends_with('?')
                                    );
                                    let frame = Frame::NONE
                                        .fill(color.gamma_multiply(if down { 0.12 } else { 0.22 }))
                                        .stroke(Stroke::new(
                                            1.2_f32,
                                            if down { STATUS_OFF } else { color },
                                        ))
                                        .corner_radius(8.0)
                                        .inner_margin(Margin::symmetric(8, 6));
                                    let hint = if down {
                                        format!("{count} dst * drop (iface?)")
                                    } else {
                                        format!("{count} dst * drop")
                                    };
                                    let (ir, payload) =
                                        ui.dnd_drop_zone::<TrafficDragPayload, _>(frame, |ui| {
                                            ui.set_min_width(HOP_COL_W - 24.0);
                                            for line in label.lines() {
                                                ui.label(RichText::new(line).strong());
                                            }
                                            ui.label(RichText::new(hint).small().weak());
                                        });
                                    hop_centers.push((hop.clone(), ir.response.rect.center()));
                                    if let Some(p) = payload {
                                        dropped = Some(TrafficDrop {
                                            target,
                                            remote_ip: p.remote_ip.clone(),
                                            app: p.app.clone(),
                                        });
                                    }
                                } else {
                                    let r = Frame::NONE
                                        .fill(color.gamma_multiply(0.22))
                                        .stroke(Stroke::new(1.2_f32, color))
                                        .corner_radius(8.0)
                                        .inner_margin(Margin::symmetric(8, 6))
                                        .show(ui, |ui| {
                                            ui.set_min_width(HOP_COL_W - 24.0);
                                            for line in label.lines() {
                                                ui.label(RichText::new(line).strong());
                                            }
                                            ui.label(
                                                RichText::new(format!("{count} dst"))
                                                    .small()
                                                    .weak(),
                                            );
                                        });
                                    hop_centers.push((hop.clone(), r.response.rect.center()));
                                }
                                ui.add_space(8.0);
                            }
                        });
                },
            );

            let dst_w = (body.width() - HOST_COL_W - HOP_COL_W).max(DST_COL_MIN_W);
            let mut visible_links: Vec<(PathHop, Pos2)> = Vec::new();

            ui.allocate_ui_with_layout(
                Vec2::new(dst_w, body.height()),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ScrollArea::vertical()
                        .id_salt("traffic_dst_scroll")
                        .max_height(body.height())
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.set_min_width(dst_w - 8.0);
                            for (hi, hop) in hops.iter().enumerate() {
                                let group = &by_hop[hi];
                                if group.is_empty() {
                                    continue;
                                }
                                ui.label(
                                    RichText::new(hop.label())
                                        .small()
                                        .strong()
                                        .color(STATUS_OFF),
                                );
                                for (di, e) in group.iter().enumerate() {
                                    let app = e.apps.first().cloned();
                                    let payload = TrafficDragPayload {
                                        remote_ip: e.remote_ip.clone(),
                                        app: app.clone(),
                                    };
                                    let id = Id::new(("traffic_dst", &e.remote_ip, hi, di));
                                    let fill = if ui.visuals().dark_mode {
                                        Color32::from_rgb(40, 44, 48)
                                    } else {
                                        Color32::from_rgb(245, 247, 248)
                                    };
                                    let ir = ui.dnd_drag_source(id, payload, |ui| {
                                        Frame::NONE
                                            .fill(fill)
                                            .stroke(Stroke::new(1.0_f32, Color32::from_gray(140)))
                                            .corner_radius(6.0)
                                            .inner_margin(Margin::symmetric(8, 4))
                                            .show(ui, |ui| {
                                                ui.set_min_width((dst_w - 28.0).max(120.0));
                                                ui.horizontal(|ui| {
                                                    ui.monospace(
                                                        RichText::new(&e.remote_ip).size(12.0),
                                                    );
                                                    ui.label(
                                                        RichText::new(format!("x{}", e.flow_count))
                                                            .small()
                                                            .weak(),
                                                    );
                                                });
                                                let app_line = e
                                                    .apps
                                                    .first()
                                                    .map(|s| s.as_str())
                                                    .unwrap_or("?");
                                                ui.label(RichText::new(app_line).small().weak());
                                            })
                                            .response
                                    });
                                    let hovered = ir.response.hovered()
                                        || ir.response.dnd_hover_payload::<TrafficDragPayload>()
                                            .is_some();
                                    if hovered {
                                        *hover_remote = Some(e.remote_ip.clone());
                                    }
                                    if hover_remote.as_deref() == Some(e.remote_ip.as_str())
                                        || hovered
                                    {
                                        visible_links
                                            .push((hop.clone(), ir.response.rect.left_center()));
                                    }
                                    ui.add_space(4.0);
                                }
                                ui.add_space(6.0);
                            }
                        });
                },
            );

            // Curves: Host -> hops always; hop -> hovered dst only.
            let painter = ui.painter_at(body);
            for (hop, center) in &hop_centers {
                let c0 = host_center;
                let c1 = *center;
                let ctrl1 = Pos2::new(c0.x + (c1.x - c0.x) * 0.4, c0.y);
                let ctrl2 = Pos2::new(c0.x + (c1.x - c0.x) * 0.6, c1.y);
                let stroke = Stroke::new(1.5_f32, Color32::from_gray(120));
                painter.add(CubicBezierShape::from_points_stroke(
                    [c0, ctrl1, ctrl2, c1],
                    false,
                    Color32::TRANSPARENT,
                    stroke,
                ));
                let _ = hop;
            }
            if let Some(remote) = hover_remote.as_ref() {
                for (hop, dst_pos) in &visible_links {
                    if let Some((_, hop_pos)) =
                        hop_centers.iter().find(|(h, _)| hop_matches_edge(h, hop))
                    {
                        let c0 = *hop_pos;
                        let c1 = *dst_pos;
                        let ctrl1 = Pos2::new(c0.x + (c1.x - c0.x) * 0.35, c0.y);
                        let ctrl2 = Pos2::new(c0.x + (c1.x - c0.x) * 0.65, c1.y);
                        painter.add(CubicBezierShape::from_points_stroke(
                            [c0, ctrl1, ctrl2, c1],
                            false,
                            Color32::TRANSPARENT,
                            Stroke::new(2.0_f32, ACCENT),
                        ));
                        let _ = remote;
                    }
                }
            }
        });
    });

    dropped
}

fn resolve_uplink_id(uplinks: &[UplinkView], media: LanMedia, iface: &str) -> Option<String> {
    let kind = match media {
        LanMedia::Wifi => UplinkKind::Wifi,
        LanMedia::Ethernet | LanMedia::Unknown => UplinkKind::Ethernet,
    };
    uplinks
        .iter()
        .find(|u| {
            u.enabled
                && u.kind == kind
                && (u.iface.as_deref() == Some(iface)
                    || iface.ends_with('?')
                    || u.iface.is_none())
        })
        .or_else(|| uplinks.iter().find(|u| u.enabled && u.kind == kind))
        .map(|u| u.id.clone())
}

fn unique_hops(edges: &[&TrafficEdge]) -> Vec<PathHop> {
    let mut hops = Vec::new();
    for e in edges {
        if !hops.iter().any(|h| hop_matches_edge(h, &e.hop)) {
            hops.push(e.hop.clone());
        }
    }
    hops
}

fn hop_matches_edge(column: &PathHop, edge: &PathHop) -> bool {
    match (column, edge) {
        (
            PathHop::Lan {
                iface: a,
                media: ma,
            },
            PathHop::Lan {
                iface: b,
                media: mb,
            },
        ) => ma == mb && (a == b || a.ends_with('?')),
        (PathHop::Vpn { vpn_id: a, .. }, PathHop::Vpn { vpn_id: b, .. }) => a == b,
        (a, b) => a == b,
    }
}

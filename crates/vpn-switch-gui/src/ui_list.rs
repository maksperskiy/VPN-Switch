use egui::{RichText, Sense, Ui};
use vpn_switch_core::config::{Source, UplinkKind};
use vpn_switch_core::types::{UplinkView, VpnConnStatus, VpnView};

use crate::selection::Selection;
use crate::theme::{ACCENT, STATUS_ERR, STATUS_OFF, STATUS_OK, STATUS_WARN};
use crate::worker::BgCmd;

pub fn draw_vpn_list(
    ui: &mut Ui,
    vpns: &[VpnView],
    uplinks: &[UplinkView],
    selected: &mut Option<Selection>,
    busy: bool,
    cmd: &std::sync::mpsc::Sender<BgCmd>,
    show_add_vpn: &mut bool,
) {
    ui.horizontal(|ui| {
        ui.heading("VPN");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add_enabled(!busy, egui::Button::new("+ VPN"))
                .on_hover_text("Добавить VPN в config.yaml")
                .clicked()
            {
                *show_add_vpn = true;
            }
        });
    });
    ui.add_space(4.0);

    if vpns.is_empty() {
        ui.label(RichText::new("Нет VPN в конфиге.").strong());
        ui.label("Добавьте профиль или синхронизируйте обнаруженные подключения.");
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!busy, egui::Button::new("Синхронизировать NM/AC"))
                .on_hover_text("vpn-switch vpn sync --source all")
                .clicked()
            {
                let _ = cmd.send(BgCmd::Sync);
            }
            if ui
                .add_enabled(!busy, egui::Button::new("Добавить VPN"))
                .clicked()
            {
                *show_add_vpn = true;
            }
        });
        ui.add_space(6.0);
    }

    egui::ScrollArea::vertical()
        .id_salt("vpn_list_scroll")
        .show(ui, |ui| {
            for v in vpns {
                let is_sel = matches!(selected, Some(Selection::Vpn(id)) if id == &v.id);
                let resp = egui::Frame::NONE
                    .fill(if is_sel {
                        ui.visuals().selection.bg_fill
                    } else {
                        egui::Color32::TRANSPARENT
                    })
                    .inner_margin(6.0)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            status_dot(ui, v.status);
                            ui.vertical(|ui| {
                                ui.label(RichText::new(&v.name).strong());
                                ui.label(RichText::new(source_label(v.source)).small().weak());
                            });
                        });
                    })
                    .response
                    .interact(Sense::click());
                if resp.clicked() {
                    *selected = Some(Selection::Vpn(v.id.clone()));
                    let _ = cmd.send(BgCmd::LoadGroups(v.id.clone()));
                }
            }
        });

    ui.add_space(8.0);
    ui.separator();
    ui.label(RichText::new("Uplink").strong());
    ui.label(
        RichText::new("Шлюз по умолчанию / failover LAN ↔ Wi‑Fi")
            .small()
            .weak(),
    );
    for u in uplinks {
        let (status, tip) = if u.is_default_effective {
            ("● default", "Сейчас используется как default route")
        } else if u.up {
            ("↑ up", "Интерфейс поднят, но не default")
        } else {
            ("↓ down", "Интерфейс недоступен")
        };
        let kind = match u.kind {
            UplinkKind::Ethernet => "LAN",
            UplinkKind::Wifi => "Wi-Fi",
        };
        let iface = u.iface.as_deref().unwrap_or("?");
        let is_sel = matches!(selected, Some(Selection::Uplink(id)) if id == &u.id);
        let resp = egui::Frame::NONE
            .fill(if is_sel {
                ui.visuals().selection.bg_fill
            } else {
                egui::Color32::TRANSPARENT
            })
            .inner_margin(4.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let label = RichText::new(format!("{status}  {kind} ({iface})"));
                    let label = if u.is_default_effective {
                        label.color(ACCENT)
                    } else {
                        label
                    };
                    ui.label(label).on_hover_text(tip);
                    if ui
                        .add_enabled(!busy && u.up, egui::Button::new("Default").small())
                        .on_hover_text("Сделать этот uplink default")
                        .clicked()
                    {
                        let _ = cmd.send(BgCmd::SetDefaultUplink(u.id.clone()));
                    }
                });
            })
            .response
            .interact(Sense::click());
        if resp.clicked() {
            *selected = Some(Selection::Uplink(u.id.clone()));
            let _ = cmd.send(BgCmd::LoadUplinkGroups(u.id.clone()));
        }
    }
    ui.add_enabled_ui(!busy, |ui| {
        if ui
            .small_button("Default: auto")
            .on_hover_text("Автовыбор живого uplink")
            .clicked()
        {
            let _ = cmd.send(BgCmd::SetDefaultUplink("auto".into()));
        }
        if ui
            .small_button("Apply uplink routes")
            .on_hover_text("Policy routes для всех uplink")
            .clicked()
        {
            let _ = cmd.send(BgCmd::RoutesApplyUplinks);
        }
    });

    ui.add_space(8.0);
    ui.add_enabled_ui(!busy, |ui| {
        if ui
            .button("Sync")
            .on_hover_text("Добавить в конфиг найденные NM/AnyConnect (черновики)")
            .clicked()
        {
            let _ = cmd.send(BgCmd::Sync);
        }
    });
}

fn status_dot(ui: &mut Ui, status: VpnConnStatus) {
    let color = match status {
        VpnConnStatus::Connected => STATUS_OK,
        VpnConnStatus::Connecting => STATUS_WARN,
        VpnConnStatus::Error => STATUS_ERR,
        VpnConnStatus::Disconnected | VpnConnStatus::Unknown => STATUS_OFF,
    };
    let (rect, _resp) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 5.0, color);
}

fn source_label(source: Source) -> &'static str {
    match source {
        Source::NetworkManager => "NetworkManager",
        Source::CiscoAnyconnect => "Cisco AnyConnect",
    }
}

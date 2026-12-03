use std::collections::HashMap;

use egui::{RichText, Ui};
use vpn_switch_core::config::{EntryType, Group, Source};
use vpn_switch_core::routing::ClientRoute;
use vpn_switch_core::types::{VpnConnStatus, VpnView};

use crate::dialogs::DialogState;
use crate::reconnect::{ensure_state, VpnReconnectState};
use crate::theme::{toggle_switch, DANGER, STATUS_OK};
use crate::worker::BgCmd;

/// Connect/disconnect toggle availability.
///
/// Global `busy` (routes apply, another VPN's Up/Down) must NOT freeze this control —
/// otherwise AnyConnect `keep_connected` leaves the whole GUI stuck on «занято…».
/// Only block while this VPN is already disconnecting (avoid stacked Down).
pub fn conn_toggle_enabled(disconnecting: bool) -> bool {
    !disconnecting
}

pub fn draw_detail(
    ui: &mut Ui,
    selected: Option<&VpnView>,
    groups: &[Group],
    client_routes: &[ClientRoute],
    busy: bool,
    // Optimistic connect intent: vpn_id → want_connected while Up/Down runs.
    pending_conn: &mut HashMap<String, bool>,
    reconnecting: bool,
    reconnect: &mut HashMap<String, VpnReconnectState>,
    dialogs: &mut DialogState,
    cmd: &std::sync::mpsc::Sender<BgCmd>,
    domain_refreshed_ago: Option<std::time::Duration>,
    on_domain_refresh: &mut bool,
) {
    let Some(v) = selected else {
        ui.centered_and_justified(|ui| {
            ui.label("Выберите VPN слева");
        });
        return;
    };

    ui.horizontal(|ui| {
        ui.heading(&v.name);
        ui.label(RichText::new(source_badge(v.source)).small().strong());
        if ui
            .small_button("Настройки")
            .on_hover_text("имя, NM / AnyConnect script, table...")
            .clicked()
        {
            dialogs.vpn_settings = crate::dialogs::VpnSettingsForm::load_from(v);
            dialogs.show_vpn_settings = true;
        }
        if ui
            .add_enabled(!busy, egui::Button::new("Удалить").small())
            .on_hover_text("Убрать VPN из config.yaml (не из NetworkManager)")
            .clicked()
        {
            dialogs.remove_vpn_id = v.id.clone();
            dialogs.remove_vpn_name = v.name.clone();
            dialogs.confirm_remove_vpn = true;
        }
    });
    if v.source == Source::CiscoAnyconnect {
        if let Some(ac) = &v.anyconnect {
            let mode = if ac.script.trim().is_empty() {
                format!(
                    "builtin -> {}",
                    ac.host.as_deref().unwrap_or("(host in secrets)")
                )
            } else {
                format!("script: {}", ac.script)
            };
            ui.label(RichText::new(mode).small().weak());
        }
    } else if let Some(nm) = &v.nm_connection {
        ui.label(RichText::new(format!("NM: {nm}")).small().weak());
    }

    ui.horizontal(|ui| {
        ui.label(format!("Статус: {}", status_ru(v.status)));
        ui.separator();
        ui.monospace(format!("iface: {}", v.iface.as_deref().unwrap_or("-")));
        ui.separator();
        ui.label(format!("table {}", v.routing_table));
    });
    if let Some(w) = &v.warning {
        ui.horizontal(|ui| {
            ui.colored_label(egui::Color32::from_rgb(180, 140, 40), w);
            if w.contains("default_route") {
                if ui
                    .add_enabled(!busy, egui::Button::new("Убрать default"))
                    .on_hover_text("удалить default через VPN iface (pkexec)")
                    .clicked()
                {
                    let _ = cmd.send(BgCmd::SanitizeVpn(v.id.clone()));
                }
            }
        });
    }

    ui.add_space(6.0);
    ui.horizontal(|ui| {
        let live_on = matches!(
            v.status,
            VpnConnStatus::Connected | VpnConnStatus::Connecting
        );
        let pending_for_me = pending_conn.get(&v.id).copied();
        let connecting = pending_for_me == Some(true)
            || (matches!(v.status, VpnConnStatus::Connecting) && pending_for_me != Some(false));
        let disconnecting = pending_for_me == Some(false);
        let in_flight = connecting || disconnecting;
        let mut on = pending_for_me.unwrap_or(live_on);
        let toggle_enabled = conn_toggle_enabled(disconnecting);

        if in_flight {
            ui.spinner();
            ui.label(
                RichText::new(if reconnecting {
                    "переподключение..."
                } else if connecting {
                    "подключение... (тумблер - отмена)"
                } else {
                    "отключение..."
                })
                .italics(),
            );
        } else if on {
            ui.label(RichText::new("Подключено").color(STATUS_OK));
        } else {
            ui.label("Отключено");
        }

        if toggle_switch(ui, &mut on, toggle_enabled) {
            pending_conn.insert(v.id.clone(), on);
            let st = ensure_state(reconnect, &v.id);
            st.want_connected = on;
            if !on {
                st.disconnect_streak = 0;
                st.fail_count = 0;
                st.in_flight = false;
            }
            if on {
                let _ = cmd.send(BgCmd::VpnUp(v.id.clone()));
            } else {
                let _ = cmd.send(BgCmd::VpnDown(v.id.clone()));
            }
        }

        ui.add_enabled_ui(!busy && !in_flight, |ui| {
            ui.separator();
            if ui
                .button("Применить")
                .on_hover_text(format!("vpn-switch routes apply --vpn {}", v.id))
                .clicked()
            {
                let _ = cmd.send(BgCmd::RoutesApply {
                    vpn: Some(v.id.clone()),
                    dry_run: false,
                });
            }
            if ui
                .button("Превью")
                .on_hover_text(format!("vpn-switch routes preview --vpn {}", v.id))
                .clicked()
            {
                let _ = cmd.send(BgCmd::RoutesPreview {
                    vpn: Some(v.id.clone()),
                });
                dialogs.show_preview = true;
            }
            if ui
                .button("Обновить домены")
                .on_hover_text(format!("vpn-switch routes refresh --vpn {}", v.id))
                .clicked()
            {
                *on_domain_refresh = true;
                let _ = cmd.send(BgCmd::RoutesRefresh {
                    vpn: Some(v.id.clone()),
                });
            }
            if ui
                .button("Очистить")
                .on_hover_text(format!("vpn-switch routes clear --vpn {}", v.id))
                .clicked()
            {
                dialogs.confirm_clear_is_uplink = false;
                dialogs.confirm_clear = true;
            }
        });
    });
    if let Some(ago) = domain_refreshed_ago {
        let secs = ago.as_secs();
        let stamp = if secs < 60 {
            format!("{secs} с назад")
        } else if secs < 3600 {
            format!("{} мин назад", secs / 60)
        } else {
            format!("{} ч назад", secs / 3600)
        };
        ui.label(
            RichText::new(format!("Домены обновлены: {stamp}"))
                .small()
                .weak(),
        );
    }

    ui.add_space(8.0);
    ui.separator();
    ui.horizontal(|ui| {
        ui.heading("Группы");
        ui.add_enabled_ui(!busy, |ui| {
            if ui.button("Добавить группу").clicked() {
                dialogs.show_add_group = true;
            }
            if ui
                .button("Import")
                .on_hover_text("импорт в выбранный VPN/группу")
                .clicked()
            {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("yaml/json/text", &["yaml", "yml", "json", "txt"])
                    .pick_file()
                {
                    let group = groups.first().map(|g| g.id.clone());
                    let _ = cmd.send(BgCmd::ImportFile {
                        path,
                        vpn: Some(v.id.clone()),
                        group,
                        replace: false,
                    });
                }
            }
        });
    });

    if groups.is_empty() {
        ui.label("Нет адресов - добавьте IP/CIDR/домен или Import");
    }

    for g in groups {
        egui::CollapsingHeader::new(format!("{} ({})", g.name, g.id))
            .default_open(true)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let mut enabled = g.enabled;
                    if ui
                        .add_enabled(!busy, egui::Checkbox::new(&mut enabled, "включена"))
                        .changed()
                    {
                        let _ = cmd.send(BgCmd::GroupSetEnabled {
                            vpn: v.id.clone(),
                            group: g.id.clone(),
                            enabled,
                        });
                    }
                    if ui
                        .add_enabled(!busy, egui::Button::new("Добавить"))
                        .clicked()
                    {
                        dialogs.add_group = g.id.clone();
                        dialogs.show_add_entry = true;
                    }
                    if ui
                        .add_enabled(!busy, egui::Button::new("Export"))
                        .on_hover_text("экспорт entries группы в файл")
                        .clicked()
                    {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name(format!("{}-{}.txt", v.id, g.id))
                            .save_file()
                        {
                            let body: String = g
                                .entries
                                .iter()
                                .map(|e| {
                                    if let Some(c) = &e.comment {
                                        format!("# {c}\n{}\n", e.value)
                                    } else {
                                        format!("{}\n", e.value)
                                    }
                                })
                                .collect();
                            if let Err(e) = std::fs::write(&path, body) {
                                tracing::error!("export failed: {e}");
                            }
                        }
                    }
                });

                if g.entries.is_empty() {
                    ui.label(
                        RichText::new("Нет адресов - добавьте IP/CIDR/домен или Import").weak(),
                    );
                } else {
                    egui::Grid::new(format!("entries_{}", g.id))
                        .striped(true)
                        .num_columns(4)
                        .show(ui, |ui| {
                            ui.strong("Тип");
                            ui.strong("Значение");
                            ui.strong("Коммент");
                            ui.strong("");
                            ui.end_row();
                            for e in &g.entries {
                                ui.monospace(entry_type_label(e.entry_type));
                                let value = if let Some(m) = e.app_match {
                                    format!("{m:?} {}", e.value)
                                } else {
                                    e.value.clone()
                                };
                                ui.monospace(value);
                                ui.label(e.comment.as_deref().unwrap_or("-"));
                                if ui
                                    .add_enabled(!busy, egui::Button::new("Удалить").fill(DANGER))
                                    .clicked()
                                {
                                    let _ = cmd.send(BgCmd::EntryRemove {
                                        vpn: v.id.clone(),
                                        group: g.id.clone(),
                                        entry_type: e.entry_type,
                                        value: e.value.clone(),
                                    });
                                }
                                ui.end_row();
                            }
                        });
                }
            });
    }

    ui.add_space(10.0);
    ui.separator();
    ui.horizontal(|ui| {
        ui.heading("Маршруты клиента");
        if ui
            .small_button("refresh")
            .on_hover_text("обновить из ip route show")
            .clicked()
        {
            let _ = cmd.send(BgCmd::LoadClientRoutes(v.id.clone()));
        }
    });
    ui.label(
        RichText::new("Ставит OpenVPN/NM/AnyConnect в main table - не группы vpn-switch.")
            .small()
            .weak(),
    );
    if client_routes.is_empty() {
        ui.label(RichText::new("Нет маршрутов на iface VPN (или VPN отключён).").weak());
    } else {
        egui::ScrollArea::vertical()
            .id_salt("client_routes_scroll")
            .max_height(160.0)
            .show(ui, |ui| {
                egui::Grid::new("client_routes_grid")
                    .striped(true)
                    .num_columns(3)
                    .show(ui, |ui| {
                        ui.strong("dst");
                        ui.strong("via");
                        ui.strong("raw");
                        ui.end_row();
                        for r in client_routes {
                            ui.monospace(&r.dst);
                            ui.monospace(r.via.as_deref().unwrap_or("-"));
                            ui.label(RichText::new(&r.raw).small().weak());
                            ui.end_row();
                        }
                    });
            });
    }
}

fn source_badge(source: Source) -> &'static str {
    match source {
        Source::NetworkManager => "NetworkManager",
        Source::CiscoAnyconnect => "Cisco AnyConnect",
    }
}

fn status_ru(s: VpnConnStatus) -> &'static str {
    match s {
        VpnConnStatus::Connected => "подключён",
        VpnConnStatus::Connecting => "подключение...",
        VpnConnStatus::Disconnected => "отключён",
        VpnConnStatus::Error => "ошибка",
        VpnConnStatus::Unknown => "неизвестно",
    }
}

fn entry_type_label(t: EntryType) -> &'static str {
    match t {
        EntryType::Ip => "ip",
        EntryType::Cidr => "cidr",
        EntryType::Domain => "domain",
        EntryType::App => "app",
    }
}

#[cfg(test)]
mod tests {
    use super::conn_toggle_enabled;

    #[test]
    fn toggle_stays_enabled_while_other_work_is_busy() {
        // Previously: `connecting || (!busy && !disconnecting)` froze all toggles
        // whenever any VpnUp/routes op set global busy (e.g. IBS keep_connected).
        assert!(conn_toggle_enabled(false));
    }

    #[test]
    fn toggle_disabled_only_while_this_vpn_disconnecting() {
        assert!(!conn_toggle_enabled(true));
    }
}

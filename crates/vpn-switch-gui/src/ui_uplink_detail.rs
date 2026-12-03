use egui::{RichText, Ui};
use vpn_switch_core::config::{EntryType, Group, UplinkKind};
use vpn_switch_core::types::UplinkView;

use crate::dialogs::DialogState;
use crate::theme::DANGER;
use crate::worker::BgCmd;

pub fn draw_uplink_detail(
    ui: &mut Ui,
    selected: Option<&UplinkView>,
    groups: &[Group],
    busy: bool,
    dialogs: &mut DialogState,
    cmd: &std::sync::mpsc::Sender<BgCmd>,
    domain_refreshed_ago: Option<std::time::Duration>,
    on_domain_refresh: &mut bool,
) {
    let Some(u) = selected else {
        ui.centered_and_justified(|ui| {
            ui.label("Выберите VPN или uplink слева");
        });
        return;
    };

    ui.horizontal(|ui| {
        ui.heading(&u.name);
        ui.label(RichText::new(kind_badge(u.kind)).small().strong());
        if ui
            .small_button("Настройки")
            .on_hover_text("имя, iface, table, enabled")
            .clicked()
        {
            dialogs.uplink_settings = crate::dialogs::UplinkSettingsForm::load_from(u);
            dialogs.show_uplink_settings = true;
        }
    });

    ui.horizontal(|ui| {
        ui.label(format!("Статус: {}", status_ru(u)));
        ui.separator();
        ui.monospace(format!("iface: {}", u.iface.as_deref().unwrap_or("-")));
        ui.separator();
        ui.label(format!("table {}", u.routing_table));
        if let Some(gw) = &u.gateway {
            ui.separator();
            ui.monospace(format!("gw {gw}"));
        }
    });
    if !u.enabled {
        ui.colored_label(
            egui::Color32::from_rgb(180, 140, 40),
            "uplink disabled в config — не участвует в apply",
        );
    }

    ui.horizontal(|ui| {
        ui.add_enabled_ui(!busy, |ui| {
            if ui
                .button("Применить")
                .on_hover_text(format!("routes apply uplink {}", u.id))
                .clicked()
            {
                let _ = cmd.send(BgCmd::RoutesApplyUplink {
                    uplink: u.id.clone(),
                    dry_run: false,
                });
            }
            if ui
                .button("Превью")
                .on_hover_text(format!("routes preview uplink {}", u.id))
                .clicked()
            {
                let _ = cmd.send(BgCmd::RoutesPreviewUplink {
                    uplink: u.id.clone(),
                });
                dialogs.show_preview = true;
            }
            if ui
                .button("Обновить домены")
                .on_hover_text(format!("routes refresh uplink {}", u.id))
                .clicked()
            {
                *on_domain_refresh = true;
                let _ = cmd.send(BgCmd::RoutesRefreshUplink {
                    uplink: u.id.clone(),
                });
            }
            if ui
                .button("Очистить")
                .on_hover_text(format!("routes clear uplink {}", u.id))
                .clicked()
            {
                dialogs.confirm_clear_is_uplink = true;
                dialogs.confirm_clear = true;
            }
            if u.up
                && ui
                    .button("Default")
                    .on_hover_text("Сделать этот uplink default route")
                    .clicked()
            {
                let _ = cmd.send(BgCmd::SetDefaultUplink(u.id.clone()));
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
        });
    });

    if groups.is_empty() {
        ui.label("Нет адресов — добавьте IP/CIDR/домен/App");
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
                        let _ = cmd.send(BgCmd::UplinkGroupSetEnabled {
                            uplink: u.id.clone(),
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
                    if ui.add_enabled(!busy, egui::Button::new("Export")).clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name(format!("uplink-{}-{}.txt", u.id, g.id))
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
                    ui.label(RichText::new("Нет адресов — добавьте IP/CIDR/домен/App").weak());
                } else {
                    egui::Grid::new(format!("uplink_entries_{}", g.id))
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
                                    let _ = cmd.send(BgCmd::UplinkEntryRemove {
                                        uplink: u.id.clone(),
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
}

fn kind_badge(kind: UplinkKind) -> &'static str {
    match kind {
        UplinkKind::Ethernet => "LAN",
        UplinkKind::Wifi => "Wi-Fi",
    }
}

fn status_ru(u: &UplinkView) -> &'static str {
    if u.is_default_effective {
        "default"
    } else if u.up {
        "up"
    } else {
        "down"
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

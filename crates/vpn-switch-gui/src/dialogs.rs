use egui::{Context, RichText, Ui};
use vpn_switch_core::config::{
    AnyconnectOpts, AppMatch, Entry, EntryType, Group, Source, UnderlayPref,
};
use vpn_switch_core::doctor::DoctorReport;
use vpn_switch_core::routing::{ApplyReport, RoutingPlanSet};
use vpn_switch_core::types::{UplinkMetaUpdate, UplinkView, VpnMetaUpdate, VpnView};

use crate::theme::{ACCENT, DANGER};

#[derive(Default)]
pub struct DialogState {
    pub show_doctor: bool,
    pub show_preview: bool,
    pub show_add_entry: bool,
    pub show_add_group: bool,
    pub show_about: bool,
    pub confirm_clear: bool,
    /// When true, clear dialog targets uplink routes (not VPN).
    pub confirm_clear_is_uplink: bool,
    pub confirm_apply_all: bool,
    pub confirm_remove_vpn: bool,
    pub show_uplink_settings: bool,
    pub remove_vpn_id: String,
    pub remove_vpn_name: String,
    pub show_traffic_route: bool,
    pub show_vpn_settings: bool,
    pub show_add_vpn: bool,
    pub preview: Option<RoutingPlanSet>,
    pub last_apply: Option<ApplyReport>,
    pub add_group: String,
    pub new_group_id: String,
    pub new_group_name: String,
    pub add_type: EntryTypeChoice,
    pub add_value: String,
    pub add_comment: String,
    /// Add IP from Traffic tab -> VPN or uplink group.
    pub traffic_route_vpn: String,
    /// When true, `traffic_route_vpn` is an uplink id (lan/wifi).
    pub traffic_route_is_uplink: bool,
    pub traffic_route_ip: String,
    pub traffic_route_apps: Vec<String>,
    pub traffic_route_selected_app: String,
    pub traffic_route_redirect_app: bool,
    pub traffic_route_group: String,
    pub traffic_route_groups: Vec<Group>,
    pub traffic_route_apply: bool,
    pub vpn_settings: VpnSettingsForm,
    pub uplink_settings: UplinkSettingsForm,
    pub vpn_add: VpnAddForm,
}

#[derive(Debug, Clone, Default)]
pub struct UplinkSettingsForm {
    pub uplink_id: String,
    pub kind_label: String,
    pub name: String,
    pub enabled: bool,
    pub routing_table: String,
    pub iface: String,
    pub form_error: Option<String>,
}

impl UplinkSettingsForm {
    pub fn load_from(u: &UplinkView) -> Self {
        let kind_label = match u.kind {
            vpn_switch_core::config::UplinkKind::Ethernet => "LAN",
            vpn_switch_core::config::UplinkKind::Wifi => "Wi-Fi",
        };
        Self {
            uplink_id: u.id.clone(),
            kind_label: kind_label.into(),
            name: u.name.clone(),
            enabled: u.enabled,
            routing_table: u.routing_table.to_string(),
            iface: u.iface.clone().unwrap_or_default(),
            form_error: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct VpnSettingsForm {
    pub vpn_id: String,
    pub source: Option<Source>,
    pub name: String,
    pub enabled: bool,
    pub keep_connected: bool,
    pub routing_table: String,
    pub nm_connection: String,
    pub ac_script: String,
    pub ac_script_original: String,
    pub ac_vpn_bin: String,
    pub ac_host: String,
    pub ac_group: String,
    pub ac_user: String,
    pub ac_password: String,
    pub allow_script_change: bool,
    pub underlay: UnderlayPref,
    pub form_error: Option<String>,
}

impl VpnSettingsForm {
    pub fn load_from(v: &VpnView) -> Self {
        let ac = v.anyconnect.as_ref();
        Self {
            vpn_id: v.id.clone(),
            source: Some(v.source),
            name: v.name.clone(),
            enabled: v.enabled,
            keep_connected: v.keep_connected,
            routing_table: v.routing_table.to_string(),
            nm_connection: v.nm_connection.clone().unwrap_or_default(),
            ac_script: ac.map(|a| a.script.clone()).unwrap_or_default(),
            ac_script_original: ac.map(|a| a.script.clone()).unwrap_or_default(),
            ac_vpn_bin: ac
                .and_then(|a| a.vpn_bin.clone())
                .unwrap_or_else(|| "/opt/cisco/anyconnect/bin/vpn".into()),
            ac_host: ac.and_then(|a| a.host.clone()).unwrap_or_default(),
            ac_group: ac.and_then(|a| a.group.clone()).unwrap_or_default(),
            ac_user: ac.and_then(|a| a.user.clone()).unwrap_or_default(),
            ac_password: String::new(),
            allow_script_change: false,
            underlay: v.underlay,
            form_error: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct VpnAddForm {
    pub source: Source,
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub keep_connected: bool,
    pub routing_table: String,
    pub nm_connection: String,
    pub ac_script: String,
    pub ac_vpn_bin: String,
    pub ac_host: String,
    pub ac_group: String,
    pub ac_user: String,
    pub ac_password: String,
    pub form_error: Option<String>,
}

impl Default for VpnAddForm {
    fn default() -> Self {
        Self {
            source: Source::CiscoAnyconnect,
            id: String::new(),
            name: String::new(),
            enabled: true,
            keep_connected: false,
            routing_table: String::new(),
            nm_connection: String::new(),
            ac_script: String::new(),
            ac_vpn_bin: "/opt/cisco/anyconnect/bin/vpn".into(),
            ac_host: String::new(),
            ac_group: String::new(),
            ac_user: String::new(),
            ac_password: String::new(),
            form_error: None,
        }
    }
}

/// Result of VPN settings save (YAML + optional secrets password).
pub struct VpnSettingsSave {
    pub vpn: String,
    pub update: VpnMetaUpdate,
    /// None = leave secrets password unchanged; Some = set (empty clears if sync_host_user).
    pub password: Option<String>,
    pub sync_secrets: bool,
}

/// Result of Add VPN dialog.
pub struct VpnAddSave {
    pub request: vpn_switch_core::types::VpnAddRequest,
    pub password: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EntryTypeChoice {
    #[default]
    Ip,
    Cidr,
    Domain,
}

impl EntryTypeChoice {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Cidr => "cidr",
            Self::Domain => "domain",
        }
    }

    pub fn to_entry_type(self) -> EntryType {
        match self {
            Self::Ip => EntryType::Ip,
            Self::Cidr => EntryType::Cidr,
            Self::Domain => EntryType::Domain,
        }
    }
}

pub fn doctor_window(ctx: &Context, state: &mut DialogState, doctor: Option<&DoctorReport>) {
    let mut open = state.show_doctor;
    egui::Window::new("Диагностика")
        .open(&mut open)
        .resizable(true)
        .default_width(420.0)
        .show(ctx, |ui| {
            let Some(d) = doctor else {
                ui.label("Нет данных doctor");
                return;
            };
            ui.label(if d.ok {
                RichText::new("Всё в порядке").color(ACCENT)
            } else {
                RichText::new("Есть проблемы").color(DANGER)
            });
            ui.separator();
            for c in &d.checks {
                let mark = if c.ok { "OK" } else { "FAIL" };
                ui.horizontal(|ui| {
                    ui.monospace(format!("[{mark}] {}", c.id));
                    ui.label(&c.detail);
                });
            }
        });
    state.show_doctor = open;
}

pub fn preview_window(ctx: &Context, state: &mut DialogState) {
    let mut open = state.show_preview;
    egui::Window::new("Предпросмотр маршрутов")
        .open(&mut open)
        .default_width(520.0)
        .show(ctx, |ui| {
            if let Some(report) = &state.last_apply {
                ui.label(RichText::new("Последний apply/clear").strong());
                ui.label(format!("dry_run={}", report.dry_run));
                for w in &report.warnings {
                    ui.colored_label(DANGER, w);
                }
                for c in &report.commands {
                    ui.monospace(c);
                }
                ui.separator();
            }
            let Some(plan) = &state.preview else {
                ui.label("Нет данных preview");
                return;
            };
            for w in &plan.warnings {
                ui.colored_label(DANGER, w);
            }
            for p in &plan.plans {
                ui.heading(format!("{} (table {})", p.vpn_id, p.table));
                ui.label(format!("iface: {}", p.iface.as_deref().unwrap_or("-")));
                for w in &p.warnings {
                    ui.colored_label(egui::Color32::from_rgb(180, 140, 40), w);
                }
                for r in &p.routes {
                    ui.monospace(format!("{}  {}  ({})", r.dst, r.via, r.from_entry));
                }
                ui.collapsing("ip commands", |ui| {
                    for cmd in vpn_switch_core::routing::commands_for_apply(p) {
                        ui.monospace(cmd.join(" "));
                    }
                });
                ui.separator();
            }
        });
    state.show_preview = open;
}

pub fn about_window(ctx: &Context, state: &mut DialogState) {
    let mut open = state.show_about;
    egui::Window::new("О программе")
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .show(ctx, |ui| {
            ui.label("VPN Switch");
            ui.label(format!("версия {}", env!("CARGO_PKG_VERSION")));
            ui.label("Локальный менеджер корпоративных VPN");
        });
    state.show_about = open;
}

/// Returns Some(entry) when user confirms add.
pub fn add_entry_window(ctx: &Context, state: &mut DialogState) -> Option<(String, Entry)> {
    let mut open = state.show_add_entry;
    let mut submitted = None;
    egui::Window::new("Добавить адрес")
        .open(&mut open)
        .collapsible(false)
        .show(ctx, |ui| {
            ui.label(format!("Группа: {}", state.add_group));
            ui.horizontal(|ui| {
                ui.label("Тип");
                egui::ComboBox::from_id_salt("entry_type")
                    .selected_text(state.add_type.label())
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut state.add_type, EntryTypeChoice::Ip, "ip");
                        ui.selectable_value(&mut state.add_type, EntryTypeChoice::Cidr, "cidr");
                        ui.selectable_value(&mut state.add_type, EntryTypeChoice::Domain, "domain");
                    });
            });
            ui.horizontal(|ui| {
                ui.label("Значение");
                ui.text_edit_singleline(&mut state.add_value);
            });
            ui.horizontal(|ui| {
                ui.label("Коммент");
                ui.text_edit_singleline(&mut state.add_comment);
            });
            if ui.button("Добавить").clicked() && !state.add_value.trim().is_empty() {
                submitted = Some((
                    state.add_group.clone(),
                    Entry {
                        entry_type: state.add_type.to_entry_type(),
                        value: state.add_value.trim().to_string(),
                        app_match: None,
                        comment: if state.add_comment.trim().is_empty() {
                            None
                        } else {
                            Some(state.add_comment.trim().to_string())
                        },
                    },
                ));
            }
        });
    if submitted.is_some() {
        open = false;
        state.add_value.clear();
        state.add_comment.clear();
    }
    state.show_add_entry = open;
    submitted
}

pub fn confirm_clear_window(ctx: &Context, state: &mut DialogState) -> bool {
    let mut open = state.confirm_clear;
    let mut confirmed = false;
    let mut cancelled = false;
    let body = if state.confirm_clear_is_uplink {
        "Будут удалены только правила vpn-switch для выбранного uplink."
    } else {
        "Будут удалены только правила vpn-switch для выбранного VPN."
    };
    egui::Window::new("Очистить маршруты?")
        .open(&mut open)
        .collapsible(false)
        .show(ctx, |ui| {
            ui.label(body);
            ui.horizontal(|ui| {
                if ui.add(egui::Button::new("Очистить").fill(DANGER)).clicked() {
                    confirmed = true;
                }
                if ui.button("Отмена").clicked() {
                    cancelled = true;
                }
            });
        });
    if confirmed || cancelled {
        open = false;
    }
    state.confirm_clear = open;
    confirmed
}

pub struct UplinkSettingsSave {
    pub uplink: String,
    pub update: UplinkMetaUpdate,
}

pub fn uplink_settings_window(
    ctx: &Context,
    state: &mut DialogState,
) -> Option<UplinkSettingsSave> {
    let mut open = state.show_uplink_settings;
    let mut saved = None;
    let mut cancelled = false;
    egui::Window::new("Настройки uplink")
        .open(&mut open)
        .default_width(420.0)
        .show(ctx, |ui| {
            let form = &mut state.uplink_settings;
            ui.horizontal(|ui| {
                ui.label("id");
                ui.monospace(&form.uplink_id);
                ui.separator();
                ui.label(&form.kind_label);
            });
            ui.horizontal(|ui| {
                ui.label("имя");
                ui.text_edit_singleline(&mut form.name);
            });
            ui.checkbox(&mut form.enabled, "enabled (участвует в apply)");
            ui.horizontal(|ui| {
                ui.label("routing_table");
                ui.text_edit_singleline(&mut form.routing_table);
            });
            ui.horizontal(|ui| {
                ui.label("iface override");
                ui.text_edit_singleline(&mut form.iface);
            });
            ui.label(
                RichText::new("Пустой iface — автоопределение по kind (LAN/Wi‑Fi).")
                    .small()
                    .weak(),
            );
            if let Some(err) = &form.form_error {
                ui.colored_label(DANGER, err);
            }
            ui.horizontal(|ui| {
                if ui.button("Сохранить").clicked() {
                    match form.routing_table.trim().parse::<u32>() {
                        Ok(table) => {
                            form.form_error = None;
                            saved = Some(UplinkSettingsSave {
                                uplink: form.uplink_id.clone(),
                                update: UplinkMetaUpdate {
                                    name: form.name.clone(),
                                    enabled: form.enabled,
                                    routing_table: table,
                                    iface: Some(form.iface.clone()),
                                },
                            });
                        }
                        Err(_) => {
                            form.form_error = Some("routing_table: ожидается число".into());
                        }
                    }
                }
                if ui.button("Отмена").clicked() {
                    cancelled = true;
                }
            });
        });
    if saved.is_some() || cancelled {
        open = false;
    }
    state.show_uplink_settings = open;
    saved
}

/// Confirm removing a VPN from config.yaml.
pub fn confirm_remove_vpn_window(ctx: &Context, state: &mut DialogState) -> Option<String> {
    let mut open = state.confirm_remove_vpn;
    let mut confirmed = false;
    let mut cancelled = false;
    let label = if state.remove_vpn_name.is_empty() {
        state.remove_vpn_id.clone()
    } else {
        format!("{} ({})", state.remove_vpn_name, state.remove_vpn_id)
    };
    egui::Window::new("Удалить VPN?")
        .open(&mut open)
        .collapsible(false)
        .show(ctx, |ui| {
            ui.label(format!("Удалить «{label}» из config.yaml?"));
            ui.label(
                RichText::new(
                    "Профиль исчезнет из списка. Secrets-файл тоже будет удалён. \
Сессия в NetworkManager / AnyConnect не трогается — отключите VPN отдельно при необходимости.",
                )
                .small()
                .weak(),
            );
            ui.horizontal(|ui| {
                if ui.add(egui::Button::new("Удалить").fill(DANGER)).clicked() {
                    confirmed = true;
                }
                if ui.button("Отмена").clicked() {
                    cancelled = true;
                }
            });
        });
    if confirmed || cancelled {
        open = false;
    }
    state.confirm_remove_vpn = open;
    if confirmed {
        Some(std::mem::take(&mut state.remove_vpn_id))
    } else {
        None
    }
}

/// Confirm tray "apply all routes".
pub fn confirm_apply_all_window(ctx: &Context, state: &mut DialogState) -> bool {
    let mut open = state.confirm_apply_all;
    let mut confirmed = false;
    let mut cancelled = false;
    egui::Window::new("Применить все маршруты?")
        .open(&mut open)
        .collapsible(false)
        .show(ctx, |ui| {
            ui.label("Будут применены selective routes для всех enabled VPN (нужен pkexec).");
            if let Some(plan) = &state.preview {
                ui.separator();
                ui.label(RichText::new("Краткий preview").strong());
                for p in plan.plans.iter().take(6) {
                    ui.label(format!(
                        "{}: {} маршрутов (table {})",
                        p.vpn_id,
                        p.routes.len(),
                        p.table
                    ));
                }
            } else {
                ui.label(
                    RichText::new("Preview ещё не загружен — будет выполнен apply сразу.")
                        .small()
                        .weak(),
                );
            }
            ui.horizontal(|ui| {
                if ui
                    .add(egui::Button::new("Применить").fill(ACCENT))
                    .clicked()
                {
                    confirmed = true;
                }
                if ui.button("Отмена").clicked() {
                    cancelled = true;
                }
            });
        });
    if confirmed || cancelled {
        open = false;
    }
    state.confirm_apply_all = open;
    confirmed
}

/// Returns Some((id, name)) when user confirms.
pub fn add_group_window(ctx: &Context, state: &mut DialogState) -> Option<(String, String)> {
    let mut open = state.show_add_group;
    let mut submitted = None;
    egui::Window::new("Новая группа")
        .open(&mut open)
        .collapsible(false)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label("id");
                ui.text_edit_singleline(&mut state.new_group_id);
            });
            ui.horizontal(|ui| {
                ui.label("имя");
                ui.text_edit_singleline(&mut state.new_group_name);
            });
            if ui.button("Создать").clicked() && !state.new_group_id.trim().is_empty() {
                let id = state.new_group_id.trim().to_string();
                let name = if state.new_group_name.trim().is_empty() {
                    id.clone()
                } else {
                    state.new_group_name.trim().to_string()
                };
                submitted = Some((id, name));
            }
        });
    if submitted.is_some() {
        open = false;
        state.new_group_id.clear();
        state.new_group_name.clear();
    }
    state.show_add_group = open;
    submitted
}

/// Confirm adding a destination IP from the Traffic graph/table into a VPN group.
/// Returns Some((vpn, group, entry, apply_routes)) on confirm.
pub fn traffic_route_window(
    ctx: &Context,
    state: &mut DialogState,
) -> Option<(String, String, Entry, bool)> {
    let mut open = state.show_traffic_route;
    let mut submitted = None;
    let mut cancelled = false;
    let title = if state.traffic_route_is_uplink {
        "Маршрут из трафика (uplink)"
    } else {
        "Маршрут из трафика (VPN)"
    };
    egui::Window::new(title)
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .show(ctx, |ui| {
            ui.label(format!(
                "{}: {}",
                if state.traffic_route_is_uplink {
                    "Uplink"
                } else {
                    "VPN"
                },
                state.traffic_route_vpn
            ));
            ui.horizontal(|ui| {
                ui.label("IP");
                ui.monospace(&state.traffic_route_ip);
            });
            ui.add_space(4.0);

            let has_apps = !state.traffic_route_apps.is_empty();
            ui.add_enabled_ui(has_apps, |ui| {
                ui.checkbox(
                    &mut state.traffic_route_redirect_app,
                    "Перенаправить всё от этого App",
                );
            });
            if !has_apps {
                ui.label(
                    RichText::new("App неизвестен для этого потока")
                        .small()
                        .weak(),
                );
            } else if state.traffic_route_redirect_app {
                if state.traffic_route_apps.len() == 1 {
                    state.traffic_route_selected_app = state.traffic_route_apps[0].clone();
                    ui.label(format!("App: {}", state.traffic_route_selected_app));
                } else {
                    ui.horizontal(|ui| {
                        ui.label("App");
                        let apps = state.traffic_route_apps.clone();
                        if state.traffic_route_selected_app.is_empty() {
                            state.traffic_route_selected_app =
                                apps.first().cloned().unwrap_or_default();
                        }
                        egui::ComboBox::from_id_salt("traffic_route_app")
                            .selected_text(&state.traffic_route_selected_app)
                            .show_ui(ui, |ui| {
                                for a in &apps {
                                    ui.selectable_value(
                                        &mut state.traffic_route_selected_app,
                                        a.clone(),
                                        a,
                                    );
                                }
                            });
                    });
                }
            }

            ui.add_space(4.0);
            if state.traffic_route_groups.is_empty() {
                ui.label(
                    RichText::new(if state.traffic_route_is_uplink {
                        "Групп uplink ещё нет — при сохранении создастся Default."
                    } else {
                        "У VPN нет групп — создайте группу на вкладке VPN."
                    })
                    .weak(),
                );
            } else {
                ui.horizontal(|ui| {
                    ui.label("Группа");
                    let groups = state.traffic_route_groups.clone();
                    let selected = groups
                        .iter()
                        .find(|g| g.id == state.traffic_route_group)
                        .map(|g| g.name.clone())
                        .unwrap_or_else(|| "-".into());
                    egui::ComboBox::from_id_salt("traffic_route_group")
                        .selected_text(selected)
                        .show_ui(ui, |ui| {
                            for g in &groups {
                                ui.selectable_value(
                                    &mut state.traffic_route_group,
                                    g.id.clone(),
                                    format!("{} ({})", g.name, g.id),
                                );
                            }
                        });
                });
            }
            ui.checkbox(
                &mut state.traffic_route_apply,
                if state.traffic_route_is_uplink {
                    "Сразу применить uplink-маршруты"
                } else {
                    "Сразу применить маршруты VPN"
                },
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let group_ok = !state.traffic_route_group.is_empty()
                    || (state.traffic_route_is_uplink && state.traffic_route_groups.is_empty());
                let app_ok = !state.traffic_route_redirect_app
                    || !state.traffic_route_selected_app.trim().is_empty();
                let can = group_ok && !state.traffic_route_ip.is_empty() && app_ok;
                if ui
                    .add_enabled(can, egui::Button::new("Добавить").fill(ACCENT))
                    .clicked()
                {
                    let group = if state.traffic_route_group.is_empty() {
                        "default".into()
                    } else {
                        state.traffic_route_group.clone()
                    };
                    let entry = if state.traffic_route_redirect_app {
                        let label = state.traffic_route_selected_app.clone();
                        // Spaced labels are desktop Names; bare tokens match binary basename.
                        let kind = if label.contains(' ') {
                            AppMatch::Desktop
                        } else {
                            AppMatch::Binary
                        };
                        Entry {
                            entry_type: EntryType::App,
                            value: label,
                            app_match: Some(kind),
                            comment: Some(format!("from-traffic:{}", state.traffic_route_ip)),
                        }
                    } else {
                        let comment = if state.traffic_route_apps.is_empty() {
                            Some("from-traffic".into())
                        } else {
                            Some(format!(
                                "from-traffic:{}",
                                state.traffic_route_apps.join(",")
                            ))
                        };
                        Entry {
                            entry_type: EntryType::Ip,
                            value: state.traffic_route_ip.clone(),
                            app_match: None,
                            comment,
                        }
                    };
                    submitted = Some((
                        state.traffic_route_vpn.clone(),
                        group,
                        entry,
                        state.traffic_route_apply,
                    ));
                }
                if ui.button("Отмена").clicked() {
                    cancelled = true;
                }
            });
        });
    if submitted.is_some() || cancelled {
        open = false;
    }
    state.show_traffic_route = open;
    submitted
}

/// Edit VPN provider settings. Returns update payload on Save.
pub fn vpn_settings_window(ctx: &Context, state: &mut DialogState) -> Option<VpnSettingsSave> {
    let mut open = state.show_vpn_settings;
    let mut submitted = None;
    let mut cancelled = false;
    let title = format!("Настройки VPN - {}", state.vpn_settings.vpn_id);
    egui::Window::new(title)
        .open(&mut open)
        .collapsible(false)
        .default_width(520.0)
        .show(ctx, |ui| {
            let form = &mut state.vpn_settings;
            ui.horizontal(|ui| {
                ui.label("id");
                ui.monospace(&form.vpn_id);
                ui.separator();
                ui.label(match form.source {
                    Some(Source::NetworkManager) => "NetworkManager",
                    Some(Source::CiscoAnyconnect) => "Cisco AnyConnect",
                    None => "-",
                });
            });
            ui.horizontal(|ui| {
                ui.label("имя");
                ui.text_edit_singleline(&mut form.name);
            });
            ui.checkbox(&mut form.enabled, "enabled в конфиге");
            ui.checkbox(
                &mut form.keep_connected,
                "Держать подключённым (auto-reconnect)",
            );
            ui.label(
                RichText::new(
                    "После обрыва GUI сделает down→up с backoff, пока приложение запущено.",
                )
                .small()
                .weak(),
            );
            ui.horizontal(|ui| {
                ui.label("routing_table");
                ui.add(egui::TextEdit::singleline(&mut form.routing_table).desired_width(80.0));
            });
            ui.horizontal(|ui| {
                ui.label("underlay");
                ui.selectable_value(&mut form.underlay, UnderlayPref::Auto, "auto");
                ui.selectable_value(&mut form.underlay, UnderlayPref::Lan, "LAN");
                ui.selectable_value(&mut form.underlay, UnderlayPref::Wifi, "Wi-Fi");
            });
            ui.label(
                RichText::new("При отключении выбранного uplink - автопереключение на живой.")
                    .small()
                    .weak(),
            );

            match form.source {
                Some(Source::NetworkManager) => {
                    ui.separator();
                    ui.label(RichText::new("NetworkManager").strong());
                    ui.horizontal(|ui| {
                        ui.label("connection");
                        ui.text_edit_singleline(&mut form.nm_connection);
                    });
                }
                Some(Source::CiscoAnyconnect) => {
                    draw_anyconnect_fields(
                        ui,
                        &mut form.ac_vpn_bin,
                        &mut form.ac_host,
                        &mut form.ac_group,
                        &mut form.ac_user,
                        &mut form.ac_password,
                        &mut form.ac_script,
                        Some((&form.ac_script_original, &mut form.allow_script_change)),
                    );
                }
                None => {}
            }

            if let Some(err) = &form.form_error {
                ui.colored_label(DANGER, err);
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui
                    .add(egui::Button::new("Сохранить").fill(ACCENT))
                    .clicked()
                {
                    let table: u32 = match form.routing_table.trim().parse() {
                        Ok(t) => t,
                        Err(_) => {
                            form.form_error = Some("routing_table: ожидается число".into());
                            return;
                        }
                    };
                    let script_changed = form.ac_script.trim() != form.ac_script_original.trim();
                    if matches!(form.source, Some(Source::CiscoAnyconnect))
                        && script_changed
                        && !form.allow_script_change
                    {
                        form.form_error = Some("подтвердите смену anyconnect.script".into());
                        return;
                    }
                    form.form_error = None;
                    let password = if form.ac_password.is_empty() {
                        None
                    } else {
                        Some(form.ac_password.clone())
                    };
                    let sync_secrets = matches!(form.source, Some(Source::CiscoAnyconnect));
                    let update = match form.source {
                        Some(Source::NetworkManager) => VpnMetaUpdate {
                            name: form.name.clone(),
                            enabled: form.enabled,
                            keep_connected: form.keep_connected,
                            routing_table: table,
                            nm_connection: Some(form.nm_connection.clone()),
                            anyconnect: None,
                            allow_script_change: false,
                            underlay: form.underlay,
                        },
                        Some(Source::CiscoAnyconnect) => VpnMetaUpdate {
                            name: form.name.clone(),
                            enabled: form.enabled,
                            keep_connected: form.keep_connected,
                            routing_table: table,
                            nm_connection: None,
                            anyconnect: Some(AnyconnectOpts {
                                script: form.ac_script.clone(),
                                vpn_bin: Some(form.ac_vpn_bin.clone())
                                    .filter(|s| !s.trim().is_empty()),
                                host: Some(form.ac_host.clone()).filter(|s| !s.trim().is_empty()),
                                group: Some(form.ac_group.clone()).filter(|s| !s.trim().is_empty()),
                                user: Some(form.ac_user.clone()).filter(|s| !s.trim().is_empty()),
                            }),
                            allow_script_change: form.allow_script_change || !script_changed,
                            underlay: form.underlay,
                        },
                        None => return,
                    };
                    submitted = Some(VpnSettingsSave {
                        vpn: form.vpn_id.clone(),
                        update,
                        password,
                        sync_secrets,
                    });
                }
                if ui.button("Отмена").clicked() {
                    cancelled = true;
                }
            });
        });
    if submitted.is_some() || cancelled {
        open = false;
    }
    state.show_vpn_settings = open;
    submitted
}

/// Add a new VPN entry.
pub fn vpn_add_window(ctx: &Context, state: &mut DialogState) -> Option<VpnAddSave> {
    let mut open = state.show_add_vpn;
    let mut submitted = None;
    let mut cancelled = false;
    egui::Window::new("Добавить VPN")
        .open(&mut open)
        .collapsible(false)
        .default_width(520.0)
        .show(ctx, |ui| {
            let form = &mut state.vpn_add;
            ui.horizontal(|ui| {
                ui.label("тип");
                ui.selectable_value(&mut form.source, Source::CiscoAnyconnect, "AnyConnect");
                ui.selectable_value(&mut form.source, Source::NetworkManager, "NetworkManager");
            });
            ui.horizontal(|ui| {
                ui.label("id");
                ui.add(egui::TextEdit::singleline(&mut form.id).desired_width(140.0));
                ui.label(RichText::new("a-z, 0-9, _, -").small().weak());
            });
            ui.horizontal(|ui| {
                ui.label("имя");
                ui.text_edit_singleline(&mut form.name);
            });
            ui.checkbox(&mut form.enabled, "enabled (в routing plans)");
            ui.checkbox(
                &mut form.keep_connected,
                "Держать подключённым (auto-reconnect в GUI)",
            );
            ui.horizontal(|ui| {
                ui.label("routing_table");
                ui.add(
                    egui::TextEdit::singleline(&mut form.routing_table)
                        .desired_width(80.0)
                        .hint_text("авто"),
                );
            });

            match form.source {
                Source::NetworkManager => {
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label("NM connection");
                        ui.text_edit_singleline(&mut form.nm_connection);
                    });
                }
                Source::CiscoAnyconnect => {
                    draw_anyconnect_fields(
                        ui,
                        &mut form.ac_vpn_bin,
                        &mut form.ac_host,
                        &mut form.ac_group,
                        &mut form.ac_user,
                        &mut form.ac_password,
                        &mut form.ac_script,
                        None,
                    );
                }
            }

            if let Some(err) = &form.form_error {
                ui.colored_label(DANGER, err);
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.add(egui::Button::new("Добавить").fill(ACCENT)).clicked() {
                    let id = form.id.trim().to_string();
                    let name = form.name.trim().to_string();
                    if id.is_empty() || name.is_empty() {
                        form.form_error = Some("id и имя обязательны".into());
                        return;
                    }
                    let table = if form.routing_table.trim().is_empty() {
                        None
                    } else {
                        match form.routing_table.trim().parse::<u32>() {
                            Ok(t) => Some(t),
                            Err(_) => {
                                form.form_error =
                                    Some("routing_table: ожидается число или пусто".into());
                                return;
                            }
                        }
                    };
                    form.form_error = None;
                    let request = match form.source {
                        Source::NetworkManager => vpn_switch_core::types::VpnAddRequest {
                            id,
                            name,
                            source: form.source,
                            enabled: form.enabled,
                            keep_connected: form.keep_connected,
                            routing_table: table,
                            nm_connection: Some(form.nm_connection.clone()),
                            anyconnect: None,
                        },
                        Source::CiscoAnyconnect => vpn_switch_core::types::VpnAddRequest {
                            id,
                            name,
                            source: form.source,
                            enabled: form.enabled,
                            keep_connected: form.keep_connected,
                            routing_table: table,
                            nm_connection: None,
                            anyconnect: Some(AnyconnectOpts {
                                script: form.ac_script.trim().to_string(),
                                vpn_bin: Some(form.ac_vpn_bin.clone())
                                    .filter(|s| !s.trim().is_empty()),
                                host: Some(form.ac_host.clone()).filter(|s| !s.trim().is_empty()),
                                group: Some(form.ac_group.clone()).filter(|s| !s.trim().is_empty()),
                                user: Some(form.ac_user.clone()).filter(|s| !s.trim().is_empty()),
                            }),
                        },
                    };
                    let password = if form.ac_password.is_empty() {
                        None
                    } else {
                        Some(form.ac_password.clone())
                    };
                    submitted = Some(VpnAddSave { request, password });
                }
                if ui.button("Отмена").clicked() {
                    cancelled = true;
                }
            });
        });
    if submitted.is_some() || cancelled {
        open = false;
        if submitted.is_some() || cancelled {
            state.vpn_add = VpnAddForm::default();
        }
    }
    state.show_add_vpn = open;
    submitted
}

fn draw_anyconnect_fields(
    ui: &mut Ui,
    vpn_bin: &mut String,
    host: &mut String,
    group: &mut String,
    user: &mut String,
    password: &mut String,
    script: &mut String,
    script_change: Option<(&str, &mut bool)>,
) {
    ui.separator();
    ui.label(RichText::new("AnyConnect (builtin без script)").strong());
    ui.horizontal(|ui| {
        ui.label("vpn_bin");
        ui.add(egui::TextEdit::singleline(vpn_bin).desired_width(280.0));
    });
    ui.horizontal(|ui| {
        ui.label("host");
        ui.text_edit_singleline(host);
    });
    ui.horizontal(|ui| {
        ui.label("group");
        ui.text_edit_singleline(group);
    });
    ui.horizontal(|ui| {
        ui.label("user");
        ui.text_edit_singleline(user);
    });
    ui.horizontal(|ui| {
        ui.label("password");
        ui.add(
            egui::TextEdit::singleline(password)
                .password(true)
                .desired_width(200.0),
        );
    });
    ui.label(
        RichText::new("Пароль -> ~/.config/vpn-switch/secrets/<id> (chmod 600), не в yaml.")
            .small()
            .weak(),
    );
    if ui
        .button("Импорт ~/.config/anyconnect/credentials")
        .on_hover_text("HOST/GROUP/USER/PASSWORD")
        .clicked()
    {
        let path = vpn_switch_core::secrets::legacy_credentials_path();
        if let Ok(sec) = vpn_switch_core::secrets::read_credentials_file(&path) {
            if let Some(v) = sec.host {
                *host = v;
            }
            if let Some(v) = sec.group {
                *group = v;
            }
            if let Some(v) = sec.user {
                *user = v;
            }
            if let Some(v) = sec.password {
                *password = v;
            }
        }
    }
    ui.collapsing("Дополнительно: внешний script", |ui| {
        ui.horizontal(|ui| {
            ui.label("script");
            ui.add(egui::TextEdit::singleline(script).desired_width(280.0));
            if ui.small_button("...").clicked() {
                if let Some(path) = rfd::FileDialog::new().pick_file() {
                    *script = path.display().to_string();
                }
            }
        });
        ui.label(
            RichText::new("Если задан - connect/status/disconnect идут в script (как раньше).")
                .small()
                .weak(),
        );
        if let Some((original, allow)) = script_change {
            if script.trim() != original.trim() {
                ui.colored_label(DANGER, "Путь script изменился - подтвердите.");
                ui.checkbox(allow, "подтверждаю смену anyconnect.script");
            }
        }
    });
}

pub fn doctor_banner(ui: &mut Ui, doctor: Option<&DoctorReport>, open_doctor: &mut bool) {
    let Some(d) = doctor else {
        return;
    };
    if d.ok {
        ui.horizontal(|ui| {
            ui.colored_label(ACCENT, "Диагностика: всё в порядке");
            if ui.small_button("подробнее").clicked() {
                *open_doctor = true;
            }
        });
        ui.add_space(2.0);
        return;
    }
    egui::Frame::NONE
        .fill(egui::Color32::from_rgb(255, 235, 230))
        .inner_margin(8.0)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.colored_label(DANGER, "Диагностика: есть проблемы");
                if ui.button("Подробнее").clicked() {
                    *open_doctor = true;
                }
            });
        });
    ui.add_space(4.0);
}

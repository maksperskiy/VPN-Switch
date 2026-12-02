use std::collections::HashMap;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};
use vpn_switch_core::types::{VpnConnStatus, VpnView};

pub enum TrayAction {
    Open,
    Quit,
    VpnUp(String),
    VpnDown(String),
    ApplyAll,
}

enum TrayCmd {
    UpdateVpns(Vec<VpnView>),
}

type ActionMap = Arc<Mutex<HashMap<MenuId, TrayAction>>>;

/// Linux: tray lives on a dedicated GTK thread (required by tray-icon).
/// Updates are sent via channel.
pub struct TrayController {
    cmd_tx: Sender<TrayCmd>,
}

impl TrayController {
    pub fn spawn(action_tx: Sender<TrayAction>) -> Result<Self, String> {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            spawn_linux_tray(action_tx)
        })) {
            Ok(result) => result,
            Err(_) => Err("tray init panicked (GTK not ready)".into()),
        }
    }

    pub fn update_from_vpns(&mut self, vpns: &[VpnView]) {
        let _ = self.cmd_tx.send(TrayCmd::UpdateVpns(vpns.to_vec()));
    }
}

fn spawn_linux_tray(action_tx: Sender<TrayAction>) -> Result<TrayController, String> {
    let (cmd_tx, cmd_rx) = mpsc::channel::<TrayCmd>();
    let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();

    thread::Builder::new()
        .name("vpn-switch-tray-gtk".into())
        .spawn(move || {
            if let Err(e) = gtk_tray_main(action_tx, cmd_rx, &ready_tx) {
                let _ = ready_tx.send(Err(e));
            }
        })
        .map_err(|e| e.to_string())?;

    match ready_rx.recv_timeout(Duration::from_secs(5)) {
        Ok(Ok(())) => Ok(TrayController { cmd_tx }),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("tray GTK thread timed out during init".into()),
    }
}

fn gtk_tray_main(
    action_tx: Sender<TrayAction>,
    cmd_rx: Receiver<TrayCmd>,
    ready_tx: &Sender<Result<(), String>>,
) -> Result<(), String> {
    gtk::init().map_err(|e| format!("gtk::init failed: {e}"))?;

    let map: ActionMap = Arc::new(Mutex::new(HashMap::new()));
    let icon = load_tray_icon(0, false)?;
    let (menu, keep, subs) = build_menu(&[], &map)?;

    let tray = TrayIconBuilder::new()
        .with_id("vpn-switch")
        .with_menu(Box::new(menu))
        .with_tooltip("VPN Switch")
        .with_title("VPN Switch")
        .with_icon(icon)
        .build()
        .map_err(|e| e.to_string())?;

    let state = Arc::new(Mutex::new(TrayGtkState {
        tray,
        map: Arc::clone(&map),
        keep,
        subs,
    }));

    let map_h = Arc::clone(&map);
    let tx = action_tx.clone();
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        if let Ok(guard) = map_h.lock() {
            if let Some(action) = guard.get(event.id()) {
                let _ = tx.send(clone_action(action));
            }
        }
    }));

    let tx2 = action_tx;
    TrayIconEvent::set_event_handler(Some(move |event| {
        if let TrayIconEvent::Click {
            button: tray_icon::MouseButton::Left,
            button_state: tray_icon::MouseButtonState::Up,
            ..
        } = event
        {
            let _ = tx2.send(TrayAction::Open);
        }
    }));

    let _ = ready_tx.send(Ok(()));

    let state_poll = Arc::clone(&state);
    let cmd_rx = Arc::new(Mutex::new(cmd_rx));
    gtk::glib::timeout_add_local(Duration::from_millis(250), move || {
        let Ok(rx) = cmd_rx.lock() else {
            return gtk::glib::ControlFlow::Continue;
        };
        while let Ok(cmd) = rx.try_recv() {
            match cmd {
                TrayCmd::UpdateVpns(vpns) => {
                    if let Ok(mut st) = state_poll.lock() {
                        apply_vpn_update(&mut st, &vpns);
                    }
                }
            }
        }
        gtk::glib::ControlFlow::Continue
    });

    gtk::main();
    Ok(())
}

struct TrayGtkState {
    tray: TrayIcon,
    map: ActionMap,
    keep: Vec<MenuItem>,
    subs: Vec<Submenu>,
}

fn apply_vpn_update(st: &mut TrayGtkState, vpns: &[VpnView]) {
    let connected = vpns
        .iter()
        .filter(|v| v.status == VpnConnStatus::Connected)
        .count();
    let has_err = vpns.iter().any(|v| v.status == VpnConnStatus::Error);
    let reconnecting = vpns
        .iter()
        .any(|v| v.status == VpnConnStatus::Connecting);
    let tip = if reconnecting {
        format!("VPN Switch: {connected} connected · reconnecting…")
    } else {
        format!("VPN Switch: {connected} connected")
    };
    let _ = st.tray.set_tooltip(Some(tip));
    if let Ok(icon) = load_tray_icon(connected as u8, has_err) {
        let _ = st.tray.set_icon(Some(icon));
    }
    if let Ok((menu, keep, subs)) = build_menu(vpns, &st.map) {
        let _ = st.tray.set_menu(Some(Box::new(menu)));
        st.keep = keep;
        st.subs = subs;
    }
}

fn clone_action(a: &TrayAction) -> TrayAction {
    match a {
        TrayAction::Open => TrayAction::Open,
        TrayAction::Quit => TrayAction::Quit,
        TrayAction::ApplyAll => TrayAction::ApplyAll,
        TrayAction::VpnUp(id) => TrayAction::VpnUp(id.clone()),
        TrayAction::VpnDown(id) => TrayAction::VpnDown(id.clone()),
    }
}

fn build_menu(
    vpns: &[VpnView],
    map: &ActionMap,
) -> Result<(Menu, Vec<MenuItem>, Vec<Submenu>), String> {
    let mut new_map = HashMap::new();
    let menu = Menu::new();
    let mut keep = Vec::new();
    let mut subs = Vec::new();

    let open = MenuItem::new("Открыть VPN Switch", true, None);
    new_map.insert(open.id().clone(), TrayAction::Open);
    menu.append(&open).map_err(|e| e.to_string())?;
    keep.push(open);

    menu.append(&PredefinedMenuItem::separator())
        .map_err(|e| e.to_string())?;

    for v in vpns {
        let mark = match v.status {
            VpnConnStatus::Connected => "[on]",
            VpnConnStatus::Connecting => "[...]",
            VpnConnStatus::Error => "[err]",
            _ => "[ ]",
        };
        let sub = Submenu::new(format!("{mark} {}", v.name), true);
        let up = MenuItem::new("Up", true, None);
        let down = MenuItem::new("Down", true, None);
        new_map.insert(up.id().clone(), TrayAction::VpnUp(v.id.clone()));
        new_map.insert(down.id().clone(), TrayAction::VpnDown(v.id.clone()));
        sub.append(&up).map_err(|e| e.to_string())?;
        sub.append(&down).map_err(|e| e.to_string())?;
        menu.append(&sub).map_err(|e| e.to_string())?;
        keep.push(up);
        keep.push(down);
        subs.push(sub);
    }

    menu.append(&PredefinedMenuItem::separator())
        .map_err(|e| e.to_string())?;

    let apply = MenuItem::new("Применить маршруты (все)", true, None);
    new_map.insert(apply.id().clone(), TrayAction::ApplyAll);
    menu.append(&apply).map_err(|e| e.to_string())?;
    keep.push(apply);

    menu.append(&PredefinedMenuItem::separator())
        .map_err(|e| e.to_string())?;

    let quit = MenuItem::new("Выход", true, None);
    new_map.insert(quit.id().clone(), TrayAction::Quit);
    menu.append(&quit).map_err(|e| e.to_string())?;
    keep.push(quit);

    if let Ok(mut guard) = map.lock() {
        *guard = new_map;
    }
    Ok((menu, keep, subs))
}

/// Tray PNG (32px) tinted by status; falls back to procedural glyph.
fn load_tray_icon(connected: u8, error: bool) -> Result<Icon, String> {
    let bytes = include_bytes!("../assets/tray-32.png");
    match image::load_from_memory(bytes) {
        Ok(img) => {
            let mut rgba = img.into_rgba8();
            tint_status(&mut rgba, connected, error);
            let (w, h) = rgba.dimensions();
            Icon::from_rgba(rgba.into_raw(), w, h).map_err(|e| e.to_string())
        }
        Err(_) => make_fallback_icon(connected, error),
    }
}

fn tint_status(img: &mut image::RgbaImage, connected: u8, error: bool) {
    if !error && connected == 0 {
        return;
    }
    let (tr, tg, tb) = if error {
        (196u8, 64, 64)
    } else {
        (36u8, 150, 118)
    };
    for px in img.pixels_mut() {
        let a = px.0[3];
        if a == 0 {
            continue;
        }
        // Recolor non-white body; keep bright glyphs as white.
        let (r, g, b) = (px.0[0], px.0[1], px.0[2]);
        let bright = r > 220 && g > 220 && b > 220;
        if !bright {
            px.0[0] = tr;
            px.0[1] = tg;
            px.0[2] = tb;
        }
    }
}

/// Procedural shield+path when PNG missing; colors reflect connection state.
fn make_fallback_icon(connected: u8, error: bool) -> Result<Icon, String> {
    let size = 32u32;
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    let fill = if error {
        [196u8, 64, 64, 255]
    } else if connected > 0 {
        [36u8, 150, 118, 255]
    } else {
        [42u8, 128, 128, 255]
    };
    let accent = [255u8, 255, 255, 255];

    let put = |rgba: &mut [u8], x: i32, y: i32, c: [u8; 4]| {
        if x < 0 || y < 0 || x >= size as i32 || y >= size as i32 {
            return;
        }
        let i = ((y as u32 * size + x as u32) * 4) as usize;
        rgba[i..i + 4].copy_from_slice(&c);
    };

    for y in 0..size as i32 {
        for x in 0..size as i32 {
            // Simple heater shield
            let on_top = y >= 4 && y <= 16 && x >= 6 && x <= 25;
            let taper = y > 16 && y < 28 && x >= (6 + (y - 16)) && x <= (25 - (y - 16));
            if on_top || taper {
                put(&mut rgba, x, y, fill);
            }
        }
    }
    let pts = [(9, 18), (14, 12), (18, 16), (24, 10)];
    for w in pts.windows(2) {
        let (x0, y0) = w[0];
        let (x1, y1) = w[1];
        for t in 0..12 {
            let x = x0 + (x1 - x0) * t / 11;
            let y = y0 + (y1 - y0) * t / 11;
            for dx in -1..=1 {
                for dy in -1..=1 {
                    put(&mut rgba, x + dx, y + dy, accent);
                }
            }
        }
    }
    Icon::from_rgba(rgba, size, size).map_err(|e| e.to_string())
}

/// Window / taskbar icon (egui IconData rgba).
pub fn window_icon_rgba() -> Option<egui::IconData> {
    let bytes = include_bytes!("../assets/icon.png");
    let img = image::load_from_memory(bytes).ok()?.into_rgba8();
    let (w, h) = img.dimensions();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width: w,
        height: h,
    })
}

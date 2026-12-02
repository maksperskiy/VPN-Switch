mod app;
mod dialogs;
mod notify_desktop;
mod reconnect;
mod theme;
mod tray;
mod ui_detail;
mod ui_list;
mod ui_traffic;
mod worker;

use std::path::PathBuf;
use std::sync::Arc;

use app::VpnSwitchApp;
use vpn_switch_core::Service;

fn default_config_path() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".config/vpn-switch/config.yaml")
}

fn main() -> eframe::Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .try_init();

    let config = std::env::args()
        .skip_while(|a| a != "--config")
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(default_config_path);

    let service = match Service::load(config) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("failed to load config: {}", e.message);
            std::process::exit(1);
        }
    };

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("VPN Switch")
        .with_inner_size([960.0, 640.0])
        .with_min_inner_size([720.0, 480.0]);
    if let Some(icon) = tray::window_icon_rgba() {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "VPN Switch",
        options,
        Box::new(move |cc| Ok(Box::new(VpnSwitchApp::new(service, cc)))),
    )
}

use vpn_switch_core::config::{Source, Vpn};
use vpn_switch_core::process::ScriptedRunner;
use vpn_switch_core::providers::{NetworkManagerProvider, ProviderStatus, VpnProvider};

fn sample_vpn() -> Vpn {
    Vpn {
        id: "plonq".into(),
        name: "PLONQ".into(),
        source: Source::NetworkManager,
        enabled: true,
        keep_connected: false,
        nm_connection: Some("PLONQ vpn".into()),
        anyconnect: None,
        underlay: Default::default(),
        routing_table: 100,
        groups: vec![],
    }
}

const NMCLI_SHOW: &str = "\
Wired connection 1:uuid-eth:802-3-ethernet:eth0
PLONQ vpn:uuid-plonq:vpn:tun0
IBS wifi:uuid-wifi:802-11-wireless:wlan0
OtherVPN:uuid-other:vpn:--
tun0:uuid-tun:tun:tun0
cscotun0:uuid-csco:tun:cscotun0
";

#[test]
fn discovers_only_vpn_types() {
    let runner = ScriptedRunner::new(vec![ScriptedRunner::ok(NMCLI_SHOW)]);
    let nm = NetworkManagerProvider::new(&runner);
    let found = nm.discover().unwrap();
    assert_eq!(found.len(), 2);
    assert!(found.iter().any(|d| d.name == "PLONQ vpn"));
    assert!(found.iter().any(|d| d.name == "OtherVPN"));
    assert!(!found
        .iter()
        .any(|d| d.name == "tun0" || d.name == "cscotun0"));
}

#[test]
fn resolves_tunnel_iface_from_ipv4_when_nm_reports_underlay() {
    use vpn_switch_core::providers::iface_owning_addrs;
    let addr_out = "\
2: enp42s0    inet 10.104.2.243/22 brd …\n\
14: tun0    inet 192.168.71.188/24 brd …\n";
    let iface = iface_owning_addrs(addr_out, &["192.168.71.188".into()]);
    assert_eq!(iface.as_deref(), Some("tun0"));
}

#[test]
fn status_connected_when_device_set() {
    let runner = ScriptedRunner::new(vec![
        ScriptedRunner::ok(NMCLI_SHOW),
        ScriptedRunner::ok(NMCLI_SHOW),
    ]);
    let nm = NetworkManagerProvider::new(&runner);
    assert_eq!(nm.status(&sample_vpn()).unwrap(), ProviderStatus::Connected);
    assert_eq!(nm.iface(&sample_vpn()).unwrap().as_deref(), Some("tun0"));
}

#[test]
fn status_disconnected_when_device_empty() {
    let runner = ScriptedRunner::new(vec![
        ScriptedRunner::ok(NMCLI_SHOW),
        ScriptedRunner::ok(NMCLI_SHOW),
    ]);
    let nm = NetworkManagerProvider::new(&runner);
    let mut vpn = sample_vpn();
    vpn.nm_connection = Some("OtherVPN".into());
    assert_eq!(nm.status(&vpn).unwrap(), ProviderStatus::Disconnected);
    assert_eq!(nm.iface(&vpn).unwrap(), None);
}

#[test]
fn connect_invokes_nmcli_up() {
    let runner = ScriptedRunner::new(vec![
        ScriptedRunner::ok(""), // modify never-default
        ScriptedRunner::ok(""), // up
    ]);
    let nm = NetworkManagerProvider::new(&runner);
    nm.connect(&sample_vpn()).unwrap();
    let calls = runner.calls.lock().unwrap();
    assert_eq!(calls[0].0, "nmcli");
    assert!(calls[0]
        .1
        .iter()
        .any(|a| a == "never-default" || a == "ipv4.never-default"));
    assert_eq!(calls[1].0, "nmcli");
    assert_eq!(calls[1].1, vec!["connection", "up", "id", "PLONQ vpn"]);
}

#[test]
fn connect_fails_when_never_default_modify_fails() {
    let runner = ScriptedRunner::new(vec![ScriptedRunner::fail(
        1,
        "Error: Insufficient privileges",
    )]);
    let nm = NetworkManagerProvider::new(&runner);
    let err = nm.connect(&sample_vpn()).unwrap_err();
    assert!(err.message.contains("never-default"));
    assert_eq!(runner.calls.lock().unwrap().len(), 1);
}

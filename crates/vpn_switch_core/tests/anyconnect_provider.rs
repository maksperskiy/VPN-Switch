use vpn_switch_core::config::{AnyconnectOpts, Source, Vpn};
use vpn_switch_core::process::ScriptedRunner;
use vpn_switch_core::providers::{
    parse_anyconnect_status, pick_anyconnect_iface, printf_connect_answers, AnyConnectProvider,
    ProviderStatus, VpnProvider,
};
use vpn_switch_core::secrets::AcConnectParams;
use vpn_switch_core::ErrorKind;

fn sample_vpn() -> Vpn {
    Vpn {
        id: "ibs".into(),
        name: "IBS".into(),
        source: Source::CiscoAnyconnect,
        enabled: true,
        keep_connected: false,
        nm_connection: None,
        anyconnect: Some(AnyconnectOpts {
            script: "/tmp/anyconnect-auto.sh".into(),
            vpn_bin: None,
            host: None,
            group: None,
            user: None,
        }),
        underlay: Default::default(),
        routing_table: 101,
        groups: vec![],
    }
}

#[test]
fn parses_connected_state() {
    assert_eq!(
        parse_anyconnect_status("  >> state: Connected\n", ""),
        ProviderStatus::Connected
    );
    assert_eq!(
        parse_anyconnect_status("state: Disconnected", ""),
        ProviderStatus::Disconnected
    );
}

#[test]
fn picks_cscotun_over_tun() {
    let out = "\
1: lo: <LOOPBACK>
2: eth0: <BROADCAST>
3: tun0: <POINTOPOINT>
4: cscotun0: <POINTOPOINT>
";
    assert_eq!(pick_anyconnect_iface(out).as_deref(), Some("cscotun0"));
}

#[test]
fn connect_auth_error_kind() {
    let runner = ScriptedRunner::new(vec![ScriptedRunner::fail(
        1,
        "Login failed: bad password",
    )]);
    let ac = AnyConnectProvider::new(&runner);
    let err = ac.connect(&sample_vpn()).unwrap_err();
    assert_eq!(err.kind, ErrorKind::ProviderAuth);
}

#[test]
fn status_uses_script() {
    let runner = ScriptedRunner::new(vec![ScriptedRunner::ok("state: Connected\n")]);
    let ac = AnyConnectProvider::new(&runner);
    assert_eq!(ac.status(&sample_vpn()).unwrap(), ProviderStatus::Connected);
}

#[test]
fn status_does_not_treat_bare_connected_word_as_connected() {
    assert_eq!(
        parse_anyconnect_status("note: was connected earlier", ""),
        ProviderStatus::Disconnected
    );
}

#[test]
fn printf_answers_include_group() {
    let params = AcConnectParams {
        vpn_bin: "/opt/cisco/anyconnect/bin/vpn".into(),
        host: "portal.example".into(),
        group: "Corp".into(),
        user: "u".into(),
        password: "p".into(),
    };
    assert_eq!(
        printf_connect_answers(&params),
        vec![
            "connect portal.example".to_string(),
            "Corp".into(),
            "u".into(),
            "p".into(),
        ]
    );
}

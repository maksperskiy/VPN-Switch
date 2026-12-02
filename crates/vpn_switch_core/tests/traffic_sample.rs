use std::collections::HashMap;

use vpn_switch_core::routing::parse_iface_routes;
use vpn_switch_core::traffic::{
    classify_iface, parse_route_get_dev, parse_ss_output, parse_ss_users, FlowBuffer, FlowProto,
    PathHop, SocketFlow,
};

#[test]
fn parses_ss_established_lines() {
    let out = "\
0      0        10.104.2.243:45258  45.130.129.177:8000
ESTAB 0 0 10.0.0.1:1234 1.2.3.4:443
LISTEN 0 128 127.0.0.1:8080 0.0.0.0:*
";
    let flows = parse_ss_output(out, FlowProto::Tcp);
    assert_eq!(flows.len(), 2);
    assert_eq!(flows[0].remote_ip, "45.130.129.177");
    assert_eq!(flows[0].remote_port, 8000);
    assert_eq!(flows[1].remote_ip, "1.2.3.4");
    assert_eq!(flows[1].remote_port, 443);
}

#[test]
fn parses_ss_process_users() {
    // Use a pid that must not exist so /proc enrichment cannot override ss comm.
    let out = r#"ESTAB 0 0 10.0.0.1:1234 1.2.3.4:443 users:(("Telegram",pid=2147483646,fd=28))
"#;
    let flows = parse_ss_output(out, FlowProto::Tcp);
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].pid, Some(2147483646));
    // Without live /proc, label falls back to ss comm.
    assert_eq!(flows[0].app_label.as_deref(), Some("Telegram"));
}

#[test]
fn parse_ss_users_helper() {
    let (comm, pid) = parse_ss_users(r#"users:(("firefox",pid=99,fd=1))"#).unwrap();
    assert_eq!(comm, "firefox");
    assert_eq!(pid, 99);
}

#[test]
fn parse_route_get_extracts_dev() {
    let lan = "8.8.8.8 via 10.104.0.1 dev enp42s0 src 10.104.2.243 uid 1\n    cache\n";
    assert_eq!(parse_route_get_dev(lan).as_deref(), Some("enp42s0"));
    let vpn = "10.20.0.1 dev tun0 table 100 src 192.168.71.188 uid 1\n    cache\n";
    assert_eq!(parse_route_get_dev(vpn).as_deref(), Some("tun0"));
}

#[test]
fn classify_iface_maps_vpn_and_lan() {
    let mut map = HashMap::new();
    map.insert("tun0".into(), "plonq".into());
    assert_eq!(
        classify_iface("tun0", &map, &["enp42s0".into()]),
        PathHop::Vpn {
            vpn_id: "plonq".into(),
            iface: "tun0".into()
        }
    );
    assert_eq!(
        classify_iface("enp42s0", &map, &["enp42s0".into()]),
        PathHop::Lan {
            iface: "enp42s0".into(),
            media: vpn_switch_core::traffic::LanMedia::Ethernet
        }
    );
}

#[test]
fn flow_buffer_prunes_and_windows() {
    let mut buf = FlowBuffer::new();
    let f = SocketFlow {
        proto: FlowProto::Tcp,
        remote_ip: "1.2.3.4".into(),
        remote_port: 443,
        local_ip: "10.0.0.1".into(),
        local_port: 1234,
        pid: None,
        exe: None,
        app_label: None,
    };
    buf.ingest([f.clone()], 10_000);
    buf.ingest(
        [SocketFlow {
            remote_ip: "9.9.9.9".into(),
            ..f.clone()
        }],
        50_000,
    );
    buf.prune(50_000, 30); // keep last 30s from now=50s → from 20s
    assert_eq!(buf.len(), 1);
    let win = buf.within_window(50_000, 5);
    assert_eq!(win.len(), 1);
    assert_eq!(win[0].0.remote_ip, "9.9.9.9");
}

#[test]
fn flow_buffer_merges_same_tuple_updates_app() {
    let mut buf = FlowBuffer::new();
    let a = SocketFlow {
        proto: FlowProto::Tcp,
        remote_ip: "1.2.3.4".into(),
        remote_port: 443,
        local_ip: "10.0.0.1".into(),
        local_port: 1234,
        pid: Some(1),
        exe: None,
        app_label: Some("old".into()),
    };
    let b = SocketFlow {
        pid: Some(2),
        app_label: Some("Telegram".into()),
        ..a.clone()
    };
    buf.ingest([a], 1_000);
    buf.ingest([b], 2_000);
    assert_eq!(buf.len(), 1);
    let win = buf.within_window(2_000, 10);
    assert_eq!(win[0].0.app_label.as_deref(), Some("Telegram"));
}

#[test]
fn parse_client_routes_for_tun0() {
    let show = "\
default via 10.104.0.1 dev enp42s0 proto dhcp
default via 192.168.71.1 dev tun0 proto static metric 50
192.168.58.0/24 via 192.168.71.1 dev tun0 proto static metric 50
192.168.71.0/24 dev tun0 proto kernel scope link src 192.168.71.188 metric 50
10.20.0.0/16 dev tun0 table 100
";
    let routes = parse_iface_routes(show, "tun0");
    assert!(routes.iter().any(|r| r.dst == "192.168.58.0/24"));
    assert!(routes.iter().any(|r| r.dst == "192.168.71.0/24"));
    assert!(!routes.iter().any(|r| r.dst == "default"));
    let via = routes
        .iter()
        .find(|r| r.dst == "192.168.58.0/24")
        .unwrap()
        .via
        .as_deref();
    assert_eq!(via, Some("192.168.71.1"));
}

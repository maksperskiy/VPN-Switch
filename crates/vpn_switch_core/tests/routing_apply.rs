use vpn_switch_core::routing::{
    commands_for_apply, commands_for_clear, default_route_del_commands, ip_netlink_effectively_ok,
    rule_priority, PlannedRoute, RoutingPlan,
};

fn sample_plan() -> RoutingPlan {
    RoutingPlan {
        vpn_id: "plonq".into(),
        table: 100,
        iface: Some("tun0".into()),
        gateway: None,
        routes: vec![PlannedRoute {
            dst: "10.20.0.0/16".into(),
            via: "dev tun0".into(),
            from_entry: "cidr:10.20.0.0/16".into(),
        }],
        warnings: vec![],
    }
}

#[test]
fn apply_commands_include_table_and_rule_pref() {
    let cmds = commands_for_apply(&sample_plan());
    assert_eq!(cmds.len(), 2);
    assert!(cmds[0].contains(&"route".to_string()));
    assert!(cmds[0].contains(&"table".to_string()));
    assert!(cmds[0].contains(&"100".to_string()));
    assert!(cmds[1].contains(&"rule".to_string()));
    assert!(cmds[1].contains(&rule_priority(100).to_string()));
}

#[test]
fn clear_commands_delete_rule_and_route() {
    let cmds = commands_for_clear(&sample_plan());
    assert_eq!(cmds.len(), 2);
    assert_eq!(cmds[0][1], "rule");
    assert_eq!(cmds[0][2], "del");
    assert_eq!(cmds[1][1], "route");
    assert_eq!(cmds[1][2], "del");
}

#[test]
fn netlink_file_exists_is_ok_on_add() {
    assert!(ip_netlink_effectively_ok(
        2,
        "RTNETLINK answers: File exists\n",
        &["ip", "rule", "add", "to", "1.2.3.4", "table", "50", "pref", "10050"],
    ));
}

#[test]
fn netlink_missing_is_ok_on_del() {
    assert!(ip_netlink_effectively_ok(
        2,
        "RTNETLINK answers: No such file or directory\n",
        &["ip", "rule", "del", "to", "1.2.3.4", "table", "50", "pref", "10050"],
    ));
    assert!(!ip_netlink_effectively_ok(
        2,
        "RTNETLINK answers: No such file or directory\n",
        &["ip", "rule", "add", "to", "1.2.3.4", "table", "50", "pref", "10050"],
    ));
}

#[test]
fn sanitizer_targets_default_via_iface() {
    let show = "\
default via 192.168.1.1 dev eth0 proto dhcp
default via 192.168.71.1 dev tun0 proto static metric 50
0.0.0.0/1 via 192.168.71.1 dev tun0
128.0.0.0/1 via 192.168.71.1 dev tun0
10.0.0.1 dev tun0 scope link
";
    let cmds = default_route_del_commands(show, "tun0");
    assert_eq!(cmds.len(), 3);
    assert!(cmds.iter().any(|c| c.join(" ").contains("default")));
    assert!(cmds.iter().any(|c| c.join(" ").contains("0.0.0.0/1")));
    assert!(cmds.iter().all(|c| c.join(" ").contains("tun0")));
}

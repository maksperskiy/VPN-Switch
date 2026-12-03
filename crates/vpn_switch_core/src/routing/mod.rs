mod app_plan;
mod apply;
mod client_routes;
mod plan;
mod resolve;
mod sanitize;

pub use app_plan::{
    app_rule_pref, app_target_ids, build_app_plan, cgroup_rel_path, commands_for_app_clear,
    commands_for_app_target, fwmark_for_table, AppEntryRef, AppRoutingPlanSet, AppTargetPlan,
    APP_RULE_PREF_BASE, FWMARK_BASE,
};
pub use apply::{
    commands_for_apply, commands_for_clear, execute_commands, ip_netlink_effectively_ok,
    rule_priority, ApplyReport,
};
pub use client_routes::{list_iface_routes, parse_iface_routes, ClientRoute};
pub use plan::{build_plan, build_uplink_plan, PlannedRoute, RoutingPlan, RoutingPlanSet};
pub use resolve::{
    collect_domain_entries, collect_uplink_domain_entries, lookup_host, resolve_domains,
};
pub use sanitize::{default_route_del_commands, has_default_via_iface, sanitize_default_route};

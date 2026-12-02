mod apply;
mod client_routes;
mod plan;
mod resolve;
mod sanitize;

pub use apply::{
    commands_for_apply, commands_for_clear, execute_commands, ip_netlink_effectively_ok,
    rule_priority, ApplyReport,
};
pub use client_routes::{list_iface_routes, parse_iface_routes, ClientRoute};
pub use plan::{build_plan, build_uplink_plan, PlannedRoute, RoutingPlan, RoutingPlanSet};
pub use resolve::{collect_domain_entries, lookup_host, resolve_domains};
pub use sanitize::{default_route_del_commands, has_default_via_iface, sanitize_default_route};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    pub vpns: Vec<Vpn>,
    /// Physical uplinks (ethernet / wifi) for default + selective routing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uplinks: Vec<Uplink>,
    #[serde(default)]
    pub settings: Settings,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vpn {
    pub id: String,
    pub name: String,
    pub source: Source,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// GUI keep-alive: seed session want-connected on startup / auto-reconnect.
    #[serde(default, skip_serializing_if = "is_false")]
    pub keep_connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nm_connection: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anyconnect: Option<AnyconnectOpts>,
    /// Preferred underlay; auto-failover if that iface is down.
    #[serde(default)]
    #[serde(skip_serializing_if = "is_underlay_auto")]
    pub underlay: UnderlayPref,
    pub routing_table: u32,
    pub groups: Vec<Group>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Uplink {
    pub id: String,
    pub name: String,
    pub kind: UplinkKind,
    /// Override iface; empty/None → auto-detect by kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iface: Option<String>,
    pub routing_table: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub groups: Vec<Group>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UplinkKind {
    Ethernet,
    Wifi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UnderlayPref {
    #[default]
    Auto,
    Lan,
    Wifi,
}

fn is_underlay_auto(u: &UnderlayPref) -> bool {
    matches!(u, UnderlayPref::Auto)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Source {
    #[serde(rename = "networkmanager")]
    NetworkManager,
    #[serde(rename = "cisco_anyconnect")]
    CiscoAnyconnect,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NetworkManager => "networkmanager",
            Self::CiscoAnyconnect => "cisco_anyconnect",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AnyconnectOpts {
    /// External helper script (`connect|status|disconnect`). Empty → built-in driver.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub script: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_bin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub entries: Vec<Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    #[serde(rename = "type")]
    pub entry_type: EntryType,
    pub value: String,
    /// How to match an `app` entry (`binary` / `path` / `desktop`). Required for `type: app`.
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "match")]
    pub app_match: Option<AppMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryType {
    Ip,
    Cidr,
    Domain,
    App,
}

/// Match kind for `type: app` entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppMatch {
    Binary,
    Path,
    Desktop,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(default = "default_domain_refresh")]
    pub domain_refresh_sec: u32,
    #[serde(default = "default_true")]
    pub strip_vpn_default_route: bool,
    #[serde(default = "default_true")]
    pub apply_on_connect: bool,
    #[serde(default)]
    pub conflict_policy: ConflictPolicy,
    #[serde(default = "default_table_range")]
    pub table_id_range: [u32; 2],
    /// Preferred default uplink id (`lan` / `wifi` / …) or `auto`.
    #[serde(default = "default_uplink_setting")]
    pub default_uplink: String,
    #[serde(default = "default_uplink_table_range")]
    pub uplink_table_range: [u32; 2],
    /// Consecutive Disconnected/Error polls before auto-reconnect (GUI).
    #[serde(default = "default_reconnect_confirm_polls")]
    pub reconnect_confirm_polls: u32,
    #[serde(default = "default_reconnect_backoff_start")]
    pub reconnect_backoff_start_sec: u32,
    #[serde(default = "default_reconnect_backoff_cap")]
    pub reconnect_backoff_cap_sec: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            domain_refresh_sec: default_domain_refresh(),
            strip_vpn_default_route: true,
            apply_on_connect: true,
            conflict_policy: ConflictPolicy::Warn,
            table_id_range: default_table_range(),
            default_uplink: default_uplink_setting(),
            uplink_table_range: default_uplink_table_range(),
            reconnect_confirm_polls: default_reconnect_confirm_polls(),
            reconnect_backoff_start_sec: default_reconnect_backoff_start(),
            reconnect_backoff_cap_sec: default_reconnect_backoff_cap(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    #[default]
    Warn,
    Block,
}

fn default_true() -> bool {
    true
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn default_domain_refresh() -> u32 {
    300
}

fn default_reconnect_confirm_polls() -> u32 {
    3
}

fn default_reconnect_backoff_start() -> u32 {
    5
}

fn default_reconnect_backoff_cap() -> u32 {
    300
}

fn default_table_range() -> [u32; 2] {
    [100, 199]
}

fn default_uplink_setting() -> String {
    "auto".into()
}

fn default_uplink_table_range() -> [u32; 2] {
    [50, 79]
}

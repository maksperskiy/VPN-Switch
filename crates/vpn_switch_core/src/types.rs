use serde::Serialize;

use crate::config::{AnyconnectOpts, Source, UnderlayPref, UplinkKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnConnStatus {
    Disconnected,
    Connecting,
    Connected,
    Error,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VpnView {
    pub id: String,
    pub name: String,
    pub source: Source,
    pub enabled: bool,
    pub keep_connected: bool,
    pub status: VpnConnStatus,
    pub iface: Option<String>,
    pub routing_table: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nm_connection: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anyconnect: Option<AnyconnectOpts>,
    #[serde(default)]
    pub underlay: UnderlayPref,
}

/// Editable VPN fields (id / source / groups are not changed here).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnMetaUpdate {
    pub name: String,
    pub enabled: bool,
    pub keep_connected: bool,
    pub routing_table: u32,
    pub nm_connection: Option<String>,
    pub anyconnect: Option<AnyconnectOpts>,
    /// Required when `anyconnect.script` path changes.
    pub allow_script_change: bool,
    pub underlay: UnderlayPref,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UplinkView {
    pub id: String,
    pub name: String,
    pub kind: UplinkKind,
    pub iface: Option<String>,
    pub up: bool,
    pub gateway: Option<String>,
    pub routing_table: u32,
    pub is_default_effective: bool,
    pub enabled: bool,
}

/// Editable uplink fields (id / kind / groups are not changed here).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UplinkMetaUpdate {
    pub name: String,
    pub enabled: bool,
    pub routing_table: u32,
    /// `None` or empty → clear override (auto-detect by kind).
    pub iface: Option<String>,
}

/// Create a new VPN entry (persisted to config.yaml).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnAddRequest {
    pub id: String,
    pub name: String,
    pub source: Source,
    pub enabled: bool,
    pub keep_connected: bool,
    /// If None, allocate next free table in `settings.table_id_range`.
    pub routing_table: Option<u32>,
    pub nm_connection: Option<String>,
    pub anyconnect: Option<AnyconnectOpts>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VpnStatus {
    pub id: String,
    pub status: VpnConnStatus,
    pub iface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncSource {
    NetworkManager,
    CiscoAnyconnect,
    All,
}

use crate::config::{Source, Vpn};
use crate::error::VpnSwitchResult;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredVpn {
    pub name: String,
    pub uuid: Option<String>,
    pub conn_type: String,
    pub source: Source,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderStatus {
    Disconnected,
    Connecting,
    Connected,
    Error(String),
}

pub trait VpnProvider: Send + Sync {
    fn source(&self) -> Source;
    fn discover(&self) -> VpnSwitchResult<Vec<DiscoveredVpn>>;
    fn connect(&self, vpn: &Vpn) -> VpnSwitchResult<()>;
    fn disconnect(&self, vpn: &Vpn) -> VpnSwitchResult<()>;
    fn status(&self, vpn: &Vpn) -> VpnSwitchResult<ProviderStatus>;
    fn iface(&self, vpn: &Vpn) -> VpnSwitchResult<Option<String>>;
}

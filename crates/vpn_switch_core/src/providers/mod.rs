mod anyconnect;
mod nm;
mod registry;
mod sync;
mod traits;

pub use anyconnect::{
    parse_anyconnect_status, pick_anyconnect_iface, printf_connect_answers, AnyConnectProvider,
};
pub use nm::{iface_owning_addrs, NetworkManagerProvider};
pub use registry::provider_for;
pub use sync::{next_table, slugify, sync_discovered, SyncReport};
pub use traits::{DiscoveredVpn, ProviderStatus, VpnProvider};

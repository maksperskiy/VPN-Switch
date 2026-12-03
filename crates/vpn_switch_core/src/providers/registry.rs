//! Provider factory for VPN backends.
//!
//! # Adding a new `Source`
//!
//! 1. Add a variant to [`crate::config::Source`] (serde rename = YAML string).
//! 2. Implement [`crate::providers::VpnProvider`] for the backend.
//! 3. Register it in [`provider_for`] below.
//! 4. Extend `validate_config` / GUI source pickers / `vpn_ops::parse_source` /
//!    `vpn sync` discovery as needed.
//! 5. Document the source string in README / AGENTS.md.

use std::path::Path;

use crate::config::{Source, Vpn};
use crate::error::VpnSwitchResult;
use crate::process::CommandRunner;
use crate::providers::{AnyConnectProvider, NetworkManagerProvider, VpnProvider};

/// Build a provider for `vpn.source`.
pub fn provider_for<'a>(
    runner: &'a dyn CommandRunner,
    config_path: &Path,
    vpn: &'a Vpn,
) -> VpnSwitchResult<Box<dyn VpnProvider + 'a>> {
    match vpn.source {
        Source::NetworkManager => Ok(Box::new(NetworkManagerProvider::new(runner))),
        Source::CiscoAnyconnect => Ok(Box::new(
            AnyConnectProvider::new(runner).with_config_path(config_path.to_path_buf()),
        )),
    }
}

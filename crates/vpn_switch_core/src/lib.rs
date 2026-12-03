//! VPN Switch core library — config, providers, routing plan/apply, Service API.

pub mod apps;
pub mod config;
pub mod doctor;
pub mod error;
pub mod import_export;
pub mod path_policy;
pub mod priv_runner;
pub mod priv_whitelist;
pub mod process;
pub mod providers;
pub mod routing;
pub mod secrets;
pub mod service;
pub mod traffic;
pub mod types;
pub mod uplink;

pub use error::{ErrorKind, VpnSwitchError, VpnSwitchResult};
pub use priv_runner::{discover_helper_path, HybridRunner};
pub use process::{CommandOutput, CommandRunner, ScriptedRunner, SystemRunner};
pub use service::Service;

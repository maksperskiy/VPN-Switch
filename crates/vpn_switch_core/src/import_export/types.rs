use serde::{Deserialize, Serialize};

use crate::config::{Group, Vpn};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportScope {
    Full,
    Vpn,
    Group,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    Yaml,
    Json,
    Text,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportEnvelope {
    pub vpn_switch_export: ExportBody,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportBody {
    pub version: u32,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn: Option<Vpn>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Group>,
}

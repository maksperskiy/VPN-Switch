use serde::Serialize;
use thiserror::Error;

pub type VpnSwitchResult<T> = Result<T, VpnSwitchError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Generic,
    Validation,
    ProviderAuth,
    Privilege,
    Timeout,
    NotImplemented,
    NotFound,
    AlreadyExists,
}

impl ErrorKind {
    pub fn exit_code(self) -> i32 {
        match self {
            Self::Generic | Self::NotImplemented | Self::NotFound | Self::AlreadyExists => 1,
            Self::Validation => 2,
            Self::ProviderAuth => 3,
            Self::Privilege => 4,
            Self::Timeout => 5,
        }
    }
}

#[derive(Debug, Error, Clone, Serialize)]
#[error("{message}")]
pub struct VpnSwitchError {
    pub kind: ErrorKind,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
}

impl VpnSwitchError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            hint: None,
            vpn_id: None,
            group_id: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn with_vpn(mut self, vpn_id: impl Into<String>) -> Self {
        self.vpn_id = Some(vpn_id.into());
        self
    }

    pub fn with_group(mut self, group_id: impl Into<String>) -> Self {
        self.group_id = Some(group_id.into());
        self
    }

    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Validation, message)
    }

    pub fn not_implemented(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotImplemented, message)
            .with_hint("not implemented in this build")
    }

    pub fn exit_code(&self) -> i32 {
        self.kind.exit_code()
    }
}

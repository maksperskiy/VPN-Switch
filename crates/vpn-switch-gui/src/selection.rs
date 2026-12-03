//! Sidebar selection: VPN profile or uplink (LAN/Wi‑Fi).

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    Vpn(String),
    Uplink(String),
}

impl Selection {
    pub fn id(&self) -> &str {
        match self {
            Self::Vpn(id) | Self::Uplink(id) => id,
        }
    }

    pub fn is_vpn(&self) -> bool {
        matches!(self, Self::Vpn(_))
    }

    pub fn is_uplink(&self) -> bool {
        matches!(self, Self::Uplink(_))
    }

    pub fn as_vpn(&self) -> Option<&str> {
        match self {
            Self::Vpn(id) => Some(id.as_str()),
            Self::Uplink(_) => None,
        }
    }

    pub fn as_uplink(&self) -> Option<&str> {
        match self {
            Self::Uplink(id) => Some(id.as_str()),
            Self::Vpn(_) => None,
        }
    }
}

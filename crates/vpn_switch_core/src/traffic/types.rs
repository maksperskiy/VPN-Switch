use std::hash::{Hash, Hasher};

use serde::Serialize;

use super::attr::PathHop;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowProto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Serialize)]
pub struct SocketFlow {
    pub proto: FlowProto,
    pub remote_ip: String,
    pub remote_port: u16,
    pub local_ip: String,
    pub local_port: u16,
    /// Owning process (from `ss -p`), if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    /// Human label: desktop Name/id, else exe basename, else ss comm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_label: Option<String>,
}

/// Identity is the 5-tuple only so process metadata can refresh in the buffer.
impl PartialEq for SocketFlow {
    fn eq(&self, other: &Self) -> bool {
        self.proto == other.proto
            && self.remote_ip == other.remote_ip
            && self.remote_port == other.remote_port
            && self.local_ip == other.local_ip
            && self.local_port == other.local_port
    }
}

impl Eq for SocketFlow {}

impl Hash for SocketFlow {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.proto.hash(state);
        self.remote_ip.hash(state);
        self.remote_port.hash(state);
        self.local_ip.hash(state);
        self.local_port.hash(state);
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AttributedFlow {
    pub flow: SocketFlow,
    pub hop: PathHop,
    /// Last time this flow was observed (unix millis).
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrafficEdge {
    pub hop: PathHop,
    pub remote_ip: String,
    /// Reverse DNS / config domain label, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    pub flow_count: u32,
    pub ports: Vec<u16>,
    /// Unique app labels seen for this destination in the window.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apps: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrafficSnapshot {
    pub window_sec: u32,
    pub flows: Vec<AttributedFlow>,
    pub edges: Vec<TrafficEdge>,
}

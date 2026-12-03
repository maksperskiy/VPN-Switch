use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use super::types::SocketFlow;

#[derive(Debug, Default)]
pub struct FlowBuffer {
    /// flow key → last seen unix millis
    entries: HashMap<SocketFlow, u64>,
}

impl FlowBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    pub fn ingest(&mut self, flows: impl IntoIterator<Item = SocketFlow>, now_ms: u64) {
        for f in flows {
            // Keys compare equal on 5-tuple only; remove first so app/pid metadata refreshes.
            self.entries.remove(&f);
            self.entries.insert(f, now_ms);
        }
    }

    pub fn prune(&mut self, now_ms: u64, max_age_sec: u32) {
        let max_age_ms = u64::from(max_age_sec) * 1000;
        self.entries
            .retain(|_, ts| now_ms.saturating_sub(*ts) <= max_age_ms);
    }

    /// Flows seen within `window_sec`.
    pub fn within_window(&self, now_ms: u64, window_sec: u32) -> Vec<(SocketFlow, u64)> {
        let window_ms = u64::from(window_sec) * 1000;
        let mut out: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, ts)| now_ms.saturating_sub(**ts) <= window_ms)
            .map(|(f, ts)| (f.clone(), *ts))
            .collect();
        out.sort_by(|a, b| a.0.remote_ip.cmp(&b.0.remote_ip));
        out
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

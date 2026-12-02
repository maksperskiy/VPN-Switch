//! GUI auto-reconnect watchdog state machine (pure; no I/O).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use vpn_switch_core::types::VpnConnStatus;

#[derive(Debug, Clone, Copy)]
pub struct ReconnectSettings {
    pub confirm_polls: u32,
    pub backoff_start_sec: u32,
    pub backoff_cap_sec: u32,
}

impl Default for ReconnectSettings {
    fn default() -> Self {
        Self {
            confirm_polls: 3,
            backoff_start_sec: 5,
            backoff_cap_sec: 300,
        }
    }
}

impl ReconnectSettings {
    pub fn from_service_tuple(t: (u32, u32, u32)) -> Self {
        Self {
            confirm_polls: t.0.max(1),
            backoff_start_sec: t.1.max(1),
            backoff_cap_sec: t.2.max(1),
        }
    }
}

#[derive(Debug, Clone)]
pub struct VpnReconnectState {
    pub want_connected: bool,
    pub disconnect_streak: u32,
    pub fail_count: u32,
    pub next_attempt_at: Instant,
    pub in_flight: bool,
    /// After first Vpns refresh, seed from keep_connected once.
    pub seeded_from_config: bool,
}

impl Default for VpnReconnectState {
    fn default() -> Self {
        Self {
            want_connected: false,
            disconnect_streak: 0,
            fail_count: 0,
            next_attempt_at: Instant::now(),
            in_flight: false,
            seeded_from_config: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconnectAction {
    None,
    StartReconnect,
}

/// Backoff delay after `fail_count` failures (1-based after increment).
pub fn backoff_secs(fail_count: u32, start: u32, cap: u32) -> u32 {
    if fail_count == 0 {
        return 0;
    }
    let start = start.max(1);
    let cap = cap.max(start);
    let exp = fail_count.saturating_sub(1).min(16);
    let factor = 1u32.checked_shl(exp).unwrap_or(u32::MAX);
    let delay = start.saturating_mul(factor);
    delay.min(cap)
}

pub fn on_status(
    state: &mut VpnReconnectState,
    status: VpnConnStatus,
    settings: &ReconnectSettings,
    now: Instant,
) -> ReconnectAction {
    if !state.want_connected {
        state.disconnect_streak = 0;
        state.fail_count = 0;
        state.next_attempt_at = now;
        state.in_flight = false;
        return ReconnectAction::None;
    }

    if matches!(status, VpnConnStatus::Connected) {
        state.disconnect_streak = 0;
        state.fail_count = 0;
        // Do not clear `in_flight` here — a reconnect worker may still be in
        // vpn_down→vpn_up while status briefly/stale-reports Connected.
        // Completion is owned by `on_reconnect_finished`.
        if !state.in_flight {
            state.next_attempt_at = now;
        }
        return ReconnectAction::None;
    }

    if state.in_flight {
        return ReconnectAction::None;
    }

    // Disconnected/Error: unexpected drop.
    // Connecting without our in_flight: Cisco/NM often hangs mid-reconnect;
    // treat prolonged Connecting the same as a drop so we can force down→up.
    match status {
        VpnConnStatus::Disconnected | VpnConnStatus::Error | VpnConnStatus::Connecting => {
            state.disconnect_streak = state.disconnect_streak.saturating_add(1);
        }
        VpnConnStatus::Unknown => {
            // Ambiguous — do not increment streak.
        }
        VpnConnStatus::Connected => {}
    }

    if state.disconnect_streak < settings.confirm_polls {
        return ReconnectAction::None;
    }
    if now < state.next_attempt_at {
        return ReconnectAction::None;
    }

    state.in_flight = true;
    ReconnectAction::StartReconnect
}

/// After worker finishes VpnReconnect. Returns backoff delay applied on failure (0 on success).
pub fn on_reconnect_finished(
    state: &mut VpnReconnectState,
    connected: bool,
    settings: &ReconnectSettings,
    now: Instant,
) -> u32 {
    state.in_flight = false;
    if !state.want_connected {
        state.disconnect_streak = 0;
        return 0;
    }
    if connected {
        state.disconnect_streak = 0;
        state.fail_count = 0;
        state.next_attempt_at = now;
        return 0;
    }
    state.fail_count = state.fail_count.saturating_add(1);
    let delay = backoff_secs(
        state.fail_count,
        settings.backoff_start_sec,
        settings.backoff_cap_sec,
    );
    state.next_attempt_at = now + Duration::from_secs(u64::from(delay));
    state.disconnect_streak = 0;
    delay
}

pub fn ensure_state<'a>(
    map: &'a mut HashMap<String, VpnReconnectState>,
    id: &str,
) -> &'a mut VpnReconnectState {
    map.entry(id.to_string()).or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> ReconnectSettings {
        ReconnectSettings {
            confirm_polls: 3,
            backoff_start_sec: 5,
            backoff_cap_sec: 300,
        }
    }

    #[test]
    fn backoff_caps() {
        assert_eq!(backoff_secs(1, 5, 300), 5);
        assert_eq!(backoff_secs(2, 5, 300), 10);
        assert_eq!(backoff_secs(3, 5, 300), 20);
        assert_eq!(backoff_secs(10, 5, 300), 300);
    }

    #[test]
    fn confirm_streak_then_start() {
        let mut st = VpnReconnectState {
            want_connected: true,
            ..Default::default()
        };
        let s = settings();
        let now = Instant::now();
        assert_eq!(
            on_status(&mut st, VpnConnStatus::Disconnected, &s, now),
            ReconnectAction::None
        );
        assert_eq!(st.disconnect_streak, 1);
        assert_eq!(
            on_status(&mut st, VpnConnStatus::Disconnected, &s, now),
            ReconnectAction::None
        );
        assert_eq!(
            on_status(&mut st, VpnConnStatus::Disconnected, &s, now),
            ReconnectAction::StartReconnect
        );
        assert!(st.in_flight);
    }

    #[test]
    fn unknown_does_not_increment_streak() {
        let mut st = VpnReconnectState {
            want_connected: true,
            disconnect_streak: 2,
            ..Default::default()
        };
        let s = settings();
        let now = Instant::now();
        assert_eq!(
            on_status(&mut st, VpnConnStatus::Unknown, &s, now),
            ReconnectAction::None
        );
        assert_eq!(st.disconnect_streak, 2);
    }

    #[test]
    fn down_clears_intent() {
        let mut st = VpnReconnectState {
            want_connected: true,
            disconnect_streak: 5,
            fail_count: 2,
            in_flight: true,
            ..Default::default()
        };
        st.want_connected = false;
        let s = settings();
        assert_eq!(
            on_status(&mut st, VpnConnStatus::Disconnected, &s, Instant::now()),
            ReconnectAction::None
        );
        assert_eq!(st.disconnect_streak, 0);
        assert_eq!(st.fail_count, 0);
        assert!(!st.in_flight);
    }

    #[test]
    fn connected_resets_fail_count() {
        let mut st = VpnReconnectState {
            want_connected: true,
            fail_count: 4,
            disconnect_streak: 2,
            ..Default::default()
        };
        let s = settings();
        assert_eq!(
            on_status(&mut st, VpnConnStatus::Connected, &s, Instant::now()),
            ReconnectAction::None
        );
        assert_eq!(st.fail_count, 0);
        assert_eq!(st.disconnect_streak, 0);
    }

    #[test]
    fn connected_does_not_clear_in_flight() {
        let mut st = VpnReconnectState {
            want_connected: true,
            in_flight: true,
            fail_count: 1,
            ..Default::default()
        };
        let s = settings();
        assert_eq!(
            on_status(&mut st, VpnConnStatus::Connected, &s, Instant::now()),
            ReconnectAction::None
        );
        assert!(st.in_flight);
        assert_eq!(st.fail_count, 0);
    }

    #[test]
    fn finished_fail_sets_backoff() {
        let mut st = VpnReconnectState {
            want_connected: true,
            in_flight: true,
            ..Default::default()
        };
        let s = settings();
        let now = Instant::now();
        let delay = on_reconnect_finished(&mut st, false, &s, now);
        assert_eq!(delay, 5);
        assert!(!st.in_flight);
        assert_eq!(st.fail_count, 1);
        assert!(st.next_attempt_at >= now + Duration::from_secs(5));
    }

    #[test]
    fn error_counts_toward_confirm() {
        let mut st = VpnReconnectState {
            want_connected: true,
            ..Default::default()
        };
        let s = ReconnectSettings {
            confirm_polls: 2,
            ..settings()
        };
        let now = Instant::now();
        assert_eq!(
            on_status(&mut st, VpnConnStatus::Error, &s, now),
            ReconnectAction::None
        );
        assert_eq!(
            on_status(&mut st, VpnConnStatus::Error, &s, now),
            ReconnectAction::StartReconnect
        );
    }

    #[test]
    fn stuck_connecting_triggers_reconnect() {
        let mut st = VpnReconnectState {
            want_connected: true,
            ..Default::default()
        };
        let s = ReconnectSettings {
            confirm_polls: 2,
            ..settings()
        };
        let now = Instant::now();
        assert_eq!(
            on_status(&mut st, VpnConnStatus::Connecting, &s, now),
            ReconnectAction::None
        );
        assert_eq!(
            on_status(&mut st, VpnConnStatus::Connecting, &s, now),
            ReconnectAction::StartReconnect
        );
    }
}

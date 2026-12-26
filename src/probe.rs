//! Device-topology probe state: static roster + one latest event per device.
//!
//! The daemon owns this state, persists it to `probe-state.json`, and serves it
//! to the TUI over IPC. No online state is kept: an event is recorded only when
//! this device requests a probe or is itself probed.

use crate::config;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use sy_proto::{DeviceEntry, ProbeEntry};

/// Bright-green window for a response witnessed live in this UI session.
pub const LIVE_WINDOW_MS: u64 = 15 * 60 * 1000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EventKind {
    Request,
    Response,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeEvent {
    pub kind: EventKind,
    pub unix_ms: u64,
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// Hex device id.
    pub device_id: String,
    pub name: String,
    pub device_type: String,
    pub os: String,
    pub joined_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProbeState {
    pub devices: Vec<DeviceInfo>,
    /// device_id hex -> latest known event.
    pub events: HashMap<String, ProbeEvent>,
    /// Number of currently connected auxiliary data relays in federated mode.
    #[serde(default)]
    pub active_relays: usize,
}

pub fn state_path() -> PathBuf {
    config::data_dir().join("probe-state.json")
}

impl ProbeState {
    pub fn load() -> Self {
        std::fs::read_to_string(state_path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn persist(&self) {
        let p = state_path();
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string(self) {
            let tmp = p.with_extension("json.tmp");
            if std::fs::write(&tmp, json).is_ok() {
                let _ = std::fs::rename(&tmp, &p);
            }
        }
    }

    pub fn set_roster(&mut self, entries: &[DeviceEntry]) {
        self.devices = entries
            .iter()
            .map(|e| DeviceInfo {
                device_id: hex::encode(e.device_id),
                name: e.name.clone(),
                device_type: e.device_type.clone(),
                os: e.os.clone(),
                joined_unix: e.joined_unix,
            })
            .collect();
    }

    pub fn record(&mut self, device_id: &str, kind: EventKind, unix_ms: u64, ok: bool) {
        self.events.insert(device_id.to_string(), ProbeEvent { kind, unix_ms, ok });
    }

    /// Apply a probe result: our own request succeeded; each target responded or not.
    pub fn apply_result(&mut self, self_id: &str, results: &[ProbeEntry], now_ms: u64) {
        self.record(self_id, EventKind::Request, now_ms, true);
        for r in results {
            self.record(&hex::encode(r.device_id), EventKind::Response, r.unix_ms, r.responded);
        }
    }

    /// We were probed by `requester`: we responded, and we saw their request.
    pub fn apply_notice(&mut self, self_id: &str, requester: &str, now_ms: u64) {
        self.record(self_id, EventKind::Response, now_ms, true);
        self.record(requester, EventKind::Request, now_ms, true);
    }
}

/// Best-effort distro name from /etc/os-release (PRETTY_NAME).
pub fn os_name() -> String {
    if let Ok(s) = std::fs::read_to_string("/etc/os-release") {
        for line in s.lines() {
            if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
                return v.trim_matches('"').to_string();
            }
        }
    }
    "Linux".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn result_records_request_and_responses() {
        let mut st = ProbeState::default();
        let results = vec![
            ProbeEntry { device_id: [2; 16], responded: true, unix_ms: 1000 },
            ProbeEntry { device_id: [3; 16], responded: false, unix_ms: 900 },
        ];
        st.apply_result("aa", &results, 1100);
        let own = st.events.get("aa").unwrap();
        assert_eq!(own.kind, EventKind::Request);
        assert!(own.ok);
        let r2 = st.events.get(&hex::encode([2; 16])).unwrap();
        assert_eq!(r2.kind, EventKind::Response);
        assert!(r2.ok);
        let r3 = st.events.get(&hex::encode([3; 16])).unwrap();
        assert!(!r3.ok);
    }

    #[test]
    fn notice_records_own_response_and_requester() {
        let mut st = ProbeState::default();
        st.apply_notice("aa", "bb", 2000);
        assert_eq!(st.events.get("aa").unwrap().kind, EventKind::Response);
        assert_eq!(st.events.get("bb").unwrap().kind, EventKind::Request);
    }

    #[test]
    fn only_latest_event_kept() {
        let mut st = ProbeState::default();
        st.record("aa", EventKind::Request, 100, true);
        st.record("aa", EventKind::Response, 200, true);
        assert_eq!(st.events.len(), 1);
        assert_eq!(st.events.get("aa").unwrap().unix_ms, 200);
    }
}

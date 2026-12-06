#![deny(unsafe_code)]

//! Shared tunnel lifecycle state machine across desktop and mobile targets.

use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};

/// Canonical tunnel connection state shared by every platform.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
pub enum TunnelState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
    Error(String),
}

impl TunnelState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::Connected => "connected",
            Self::Reconnecting => "reconnecting",
            Self::Error(_) => "error",
        }
    }

    pub fn is_active(&self) -> bool {
        matches!(
            self,
            Self::Connecting | Self::Connected | Self::Reconnecting
        )
    }
}

pub type StateCallback = Arc<dyn Fn(&TunnelState) + Send + Sync>;

/// Thread-safe tunnel state machine with transition validation and observer callbacks.
#[derive(Clone, Default)]
pub struct TunnelStateMachine {
    state: Arc<RwLock<TunnelState>>,
    listeners: Arc<RwLock<Vec<StateCallback>>>,
}

impl std::fmt::Debug for TunnelStateMachine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state();
        f.debug_struct("TunnelStateMachine")
            .field("state", &state)
            .finish()
    }
}

impl TunnelStateMachine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn state(&self) -> TunnelState {
        self.state.read().expect("tunnel state lock").clone()
    }

    pub fn subscribe(&self, cb: StateCallback) {
        self.listeners.write().expect("listeners lock").push(cb);
    }

    pub fn transition(&self, next: TunnelState) {
        {
            let mut guard = self.state.write().expect("tunnel state lock");
            if *guard == next {
                return;
            }
            *guard = next.clone();
        }
        let listeners = self.listeners.read().expect("listeners lock");
        for cb in listeners.iter() {
            cb(&next);
        }
    }

    pub fn begin_connect(&self) {
        self.transition(TunnelState::Connecting);
    }

    pub fn mark_connected(&self) {
        self.transition(TunnelState::Connected);
    }

    pub fn mark_reconnecting(&self) {
        self.transition(TunnelState::Reconnecting);
    }

    pub fn fail(&self, reason: impl Into<String>) {
        self.transition(TunnelState::Error(reason.into()));
    }

    pub fn disconnect(&self) {
        self.transition(TunnelState::Disconnected);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn test_tunnel_state_machine_transitions_and_callbacks() {
        let sm = TunnelStateMachine::new();
        assert_eq!(sm.state(), TunnelState::Disconnected);
        assert!(!sm.state().is_active());

        let count = Arc::new(AtomicUsize::new(0));
        let count_clone = Arc::clone(&count);
        sm.subscribe(Arc::new(move |_| {
            count_clone.fetch_add(1, Ordering::SeqCst);
        }));

        sm.begin_connect();
        assert_eq!(sm.state(), TunnelState::Connecting);
        assert!(sm.state().is_active());
        assert_eq!(sm.state().as_str(), "connecting");

        // Duplicate transition is a no-op for callbacks
        sm.begin_connect();
        assert_eq!(count.load(Ordering::SeqCst), 1);

        sm.mark_connected();
        assert_eq!(sm.state(), TunnelState::Connected);
        assert_eq!(sm.state().as_str(), "connected");

        sm.mark_reconnecting();
        assert_eq!(sm.state(), TunnelState::Reconnecting);
        assert!(sm.state().is_active());
        assert_eq!(sm.state().as_str(), "reconnecting");

        sm.fail("handshake timeout");
        assert_eq!(sm.state(), TunnelState::Error("handshake timeout".into()));
        assert!(!sm.state().is_active());
        assert_eq!(sm.state().as_str(), "error");

        sm.disconnect();
        assert_eq!(sm.state(), TunnelState::Disconnected);
        assert_eq!(sm.state().as_str(), "disconnected");
        assert_eq!(count.load(Ordering::SeqCst), 5);
    }
}

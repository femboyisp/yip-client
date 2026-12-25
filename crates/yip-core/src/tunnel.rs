#![deny(unsafe_code)]

//! The tunnel lifecycle state machine every platform shares.
//!
//! There are five states ([`TunnelState`]) and five events ([`TunnelEvent`]).
//! [`TunnelState::on`] is the whole transition table: an event either moves
//! the tunnel to a new state or is refused with an [`InvalidTransition`],
//! which leaves the state as it was.
//!
//! ```text
//!                  Connect                Established
//!  Disconnected ───────────▶ Connecting ─────────────▶ Connected
//!       ▲  ▲                     │                      │    ▲
//!       │  │ Disconnect          │ Fail        LinkLost │    │ Established
//!       │  │ (from any state)    ▼                      ▼    │
//!       │  └──────────────── Error ◀──── Fail ──── Reconnecting
//!       │                      │
//!       └──────────────────────┘  Connect (retry) goes back to Connecting
//! ```
//!
//! On the desktop the state follows the app's link to the local `yipd`
//! (see [`crate::control::DaemonLink`]); on mobile it follows the in-app
//! engine.

use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};

/// The tunnel's lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
pub enum TunnelState {
    /// Not connected, and not trying to be.
    #[default]
    Disconnected,
    /// The first connection attempt is in progress.
    Connecting,
    /// Up: on the desktop, the app has a live control link to `yipd`.
    Connected,
    /// Was up, lost the link, and is retrying.
    Reconnecting,
    /// Stopped on a failure that retrying will not fix by itself, with a
    /// message for the user (for example: not in the `yip` group).
    Error(String),
}

/// What happened, as input to the state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", content = "detail", rename_all = "snake_case")]
pub enum TunnelEvent {
    /// The user (or auto-connect) asked to connect.
    Connect,
    /// The connection is up.
    Established,
    /// A working connection dropped; a retry follows.
    LinkLost,
    /// The attempt failed for a reason that needs the user.
    Fail(String),
    /// The user asked to disconnect, or the client is shutting down.
    Disconnect,
}

impl TunnelEvent {
    /// The event's name, as logs and errors spell it.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Established => "established",
            Self::LinkLost => "link_lost",
            Self::Fail(_) => "fail",
            Self::Disconnect => "disconnect",
        }
    }
}

/// An event the current state does not accept.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("tunnel cannot take `{event}` while {from}")]
pub struct InvalidTransition {
    /// The state name the event arrived in, or `"superseded"` for a
    /// [`TunnelLease`] whose attempt a newer one replaced.
    pub from: &'static str,
    /// The refused event's name.
    pub event: &'static str,
}

impl TunnelState {
    /// The state's name (`"connecting"`, ...), as the UI and logs spell it.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::Connected => "connected",
            Self::Reconnecting => "reconnecting",
            Self::Error(_) => "error",
        }
    }

    /// Whether the tunnel is up or trying to be.
    pub fn is_active(&self) -> bool {
        matches!(
            self,
            Self::Connecting | Self::Connected | Self::Reconnecting
        )
    }

    /// The transition table: the state `event` leads to from `self`.
    pub fn on(&self, event: &TunnelEvent) -> Result<TunnelState, InvalidTransition> {
        use TunnelEvent as E;
        use TunnelState as S;
        let next = match (self, event) {
            (S::Disconnected | S::Error(_), E::Connect) => S::Connecting,
            (S::Connecting | S::Reconnecting, E::Established) => S::Connected,
            (S::Connected, E::LinkLost) => S::Reconnecting,
            (S::Connecting | S::Connected | S::Reconnecting, E::Fail(reason)) => {
                S::Error(reason.clone())
            }
            (_, E::Disconnect) => S::Disconnected,
            _ => {
                return Err(InvalidTransition {
                    from: self.as_str(),
                    event: event.as_str(),
                })
            }
        };
        Ok(next)
    }
}

/// Called with the new state after every transition that changed it.
pub type StateCallback = Arc<dyn Fn(&TunnelState) + Send + Sync>;

/// A thread-safe [`TunnelState`] that only moves along the table in
/// [`TunnelState::on`] and tells subscribers about each change.
#[derive(Clone, Default)]
pub struct TunnelStateMachine {
    state: Arc<RwLock<Slot>>,
    listeners: Arc<RwLock<Vec<StateCallback>>>,
    /// Serializes notifications (see [`apply`](Self::apply)). A listener
    /// must not call `apply` itself.
    notify: Arc<std::sync::Mutex<()>>,
}

/// The state, and how many times it has entered Connecting: the attempt a
/// [`TunnelLease`] belongs to. One lock, so a lease's check and its
/// transition cannot be split by another attempt.
#[derive(Default)]
struct Slot {
    state: TunnelState,
    attempt: u64,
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
    /// A machine in [`TunnelState::Disconnected`].
    pub fn new() -> Self {
        Self::default()
    }

    /// The current state.
    pub fn state(&self) -> TunnelState {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .state
            .clone()
    }

    /// Call `cb` after every state change.
    pub fn subscribe(&self, cb: StateCallback) {
        self.listeners
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(cb);
    }

    /// Feed `event` to the machine. Returns the new state, or the refusal;
    /// a refused event changes nothing. Subscribers hear about the change
    /// only if the state is different (a `Disconnect` while disconnected is
    /// accepted silently), and are given the current state, so the last
    /// call they see is always the state the machine is in.
    pub fn apply(&self, event: TunnelEvent) -> Result<TunnelState, InvalidTransition> {
        self.apply_for(None, event).map(|(next, _)| next)
    }

    /// [`apply`](Self::apply), refused unless the machine is still in
    /// `attempt` (when given). Returns the new state and its attempt.
    fn apply_for(
        &self,
        attempt: Option<u64>,
        event: TunnelEvent,
    ) -> Result<(TunnelState, u64), InvalidTransition> {
        let (next, attempt) = {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if attempt.is_some_and(|a| a != guard.attempt) {
                return Err(InvalidTransition {
                    from: "superseded",
                    event: event.as_str(),
                });
            }
            let next = guard.state.on(&event)?;
            if guard.state == next {
                return Ok((next, guard.attempt));
            }
            if next == TunnelState::Connecting {
                guard.attempt += 1;
            }
            guard.state = next.clone();
            (next, guard.attempt)
        };
        // Notifications run one at a time and each reads the state when it
        // starts, not `next`: any notification after the last change reads
        // the final state, and the last change's own notification comes
        // after it, so the last call a listener sees is the current state.
        // (Calling listeners under the state lock instead would deadlock one
        // that reads `state()`.)
        let _one_at_a_time = self
            .notify
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = self.state();
        let listeners = self
            .listeners
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for cb in listeners.iter() {
            cb(&now);
        }
        Ok((next, attempt))
    }

    /// [`TunnelEvent::Connect`], handing back a [`TunnelLease`]: the only
    /// way the task running this attempt should move the machine, so that
    /// once a later attempt has started it can no longer change anything.
    pub fn begin_attempt(&self) -> Result<TunnelLease, InvalidTransition> {
        let (_, attempt) = self.apply_for(None, TunnelEvent::Connect)?;
        Ok(TunnelLease {
            machine: self.clone(),
            attempt,
        })
    }

    /// [`TunnelEvent::Connect`].
    pub fn begin_connect(&self) -> Result<TunnelState, InvalidTransition> {
        self.apply(TunnelEvent::Connect)
    }

    /// [`TunnelEvent::Established`].
    pub fn mark_connected(&self) -> Result<TunnelState, InvalidTransition> {
        self.apply(TunnelEvent::Established)
    }

    /// [`TunnelEvent::LinkLost`].
    pub fn mark_reconnecting(&self) -> Result<TunnelState, InvalidTransition> {
        self.apply(TunnelEvent::LinkLost)
    }

    /// [`TunnelEvent::Fail`].
    pub fn fail(&self, reason: impl Into<String>) -> Result<TunnelState, InvalidTransition> {
        self.apply(TunnelEvent::Fail(reason.into()))
    }

    /// [`TunnelEvent::Disconnect`]; always accepted.
    pub fn disconnect(&self) -> TunnelState {
        self.apply(TunnelEvent::Disconnect)
            .unwrap_or(TunnelState::Disconnected)
    }
}

/// One connection attempt's hold on a [`TunnelStateMachine`], from
/// [`TunnelStateMachine::begin_attempt`]. Once the machine has entered
/// Connecting again (a newer attempt), every transition through this lease
/// is refused and changes nothing: a stopped task that is still running
/// cannot undo the attempt that replaced it.
#[derive(Debug, Clone)]
pub struct TunnelLease {
    machine: TunnelStateMachine,
    attempt: u64,
}

impl TunnelLease {
    /// The machine's state (whoever set it).
    pub fn state(&self) -> TunnelState {
        self.machine.state()
    }

    /// Whether no newer attempt has started since this one.
    pub fn is_current(&self) -> bool {
        self.machine
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attempt
            == self.attempt
    }

    /// [`TunnelEvent::Established`], for this attempt only.
    pub fn mark_connected(&self) -> Result<TunnelState, InvalidTransition> {
        self.apply(TunnelEvent::Established)
    }

    /// [`TunnelEvent::LinkLost`], for this attempt only.
    pub fn mark_reconnecting(&self) -> Result<TunnelState, InvalidTransition> {
        self.apply(TunnelEvent::LinkLost)
    }

    /// [`TunnelEvent::Fail`], for this attempt only.
    pub fn fail(&self, reason: impl Into<String>) -> Result<TunnelState, InvalidTransition> {
        self.apply(TunnelEvent::Fail(reason.into()))
    }

    /// [`TunnelEvent::Disconnect`], for this attempt only.
    pub fn disconnect(&self) -> Result<TunnelState, InvalidTransition> {
        self.apply(TunnelEvent::Disconnect)
    }

    fn apply(&self, event: TunnelEvent) -> Result<TunnelState, InvalidTransition> {
        self.machine
            .apply_for(Some(self.attempt), event)
            .map(|(next, _)| next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn all_states() -> Vec<TunnelState> {
        vec![
            TunnelState::Disconnected,
            TunnelState::Connecting,
            TunnelState::Connected,
            TunnelState::Reconnecting,
            TunnelState::Error("boom".into()),
        ]
    }

    fn all_events() -> Vec<TunnelEvent> {
        vec![
            TunnelEvent::Connect,
            TunnelEvent::Established,
            TunnelEvent::LinkLost,
            TunnelEvent::Fail("why".into()),
            TunnelEvent::Disconnect,
        ]
    }

    /// Every (state, event) pair, against the table written out by hand.
    #[test]
    fn transition_table_is_exactly_this() {
        use TunnelState as S;
        let expect = |s: &S, e: &TunnelEvent| -> Option<S> {
            match (s.as_str(), e.as_str()) {
                ("disconnected", "connect") | ("error", "connect") => Some(S::Connecting),
                ("connecting", "established") | ("reconnecting", "established") => {
                    Some(S::Connected)
                }
                ("connected", "link_lost") => Some(S::Reconnecting),
                ("connecting", "fail") | ("connected", "fail") | ("reconnecting", "fail") => {
                    Some(S::Error("why".into()))
                }
                (_, "disconnect") => Some(S::Disconnected),
                _ => None,
            }
        };
        let mut accepted = 0;
        for s in all_states() {
            for e in all_events() {
                match (s.on(&e), expect(&s, &e)) {
                    (Ok(got), Some(want)) => {
                        assert_eq!(got, want, "{} + {}", s.as_str(), e.as_str());
                        accepted += 1;
                    }
                    (Err(err), None) => {
                        assert_eq!(err.from, s.as_str());
                        assert_eq!(err.event, e.as_str());
                        assert!(err.to_string().contains(e.as_str()));
                    }
                    (got, want) => panic!(
                        "{} + {}: got {got:?}, want {want:?}",
                        s.as_str(),
                        e.as_str()
                    ),
                }
            }
        }
        assert_eq!(accepted, 2 + 2 + 1 + 3 + 5);
    }

    #[test]
    fn refused_events_change_nothing_and_notify_nobody() {
        let sm = TunnelStateMachine::new();
        let count = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&count);
        sm.subscribe(Arc::new(move |_| {
            c.fetch_add(1, Ordering::SeqCst);
        }));
        assert!(sm.mark_connected().is_err());
        assert!(sm.mark_reconnecting().is_err());
        assert!(sm.fail("x").is_err());
        assert_eq!(sm.state(), TunnelState::Disconnected);
        // Disconnect while disconnected: accepted, but no change to report.
        assert_eq!(sm.disconnect(), TunnelState::Disconnected);
        assert_eq!(count.load(Ordering::SeqCst), 0);
        sm.begin_connect().unwrap();
        assert!(sm.begin_connect().is_err(), "already connecting");
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_full_lifecycle_notifies_each_change() {
        let sm = TunnelStateMachine::new();
        let seen = Arc::new(RwLock::new(Vec::new()));
        let s2 = Arc::clone(&seen);
        sm.subscribe(Arc::new(move |s| s2.write().unwrap().push(s.as_str())));

        assert!(!sm.state().is_active());
        sm.begin_connect().unwrap();
        assert!(sm.state().is_active());
        sm.mark_connected().unwrap();
        sm.mark_reconnecting().unwrap();
        assert!(sm.state().is_active());
        sm.mark_connected().unwrap();
        sm.mark_reconnecting().unwrap();
        assert_eq!(
            sm.fail("handshake timeout").unwrap(),
            TunnelState::Error("handshake timeout".into())
        );
        assert!(!sm.state().is_active());
        sm.begin_connect().unwrap();
        sm.disconnect();
        assert_eq!(
            *seen.read().unwrap(),
            [
                "connecting",
                "connected",
                "reconnecting",
                "connected",
                "reconnecting",
                "error",
                "connecting",
                "disconnected"
            ]
        );
        assert!(format!("{sm:?}").contains("Disconnected"));
    }

    #[test]
    fn states_and_events_serialize_for_the_ui() {
        let json = serde_json::to_string(&TunnelState::Error("no".into())).unwrap();
        assert_eq!(json, r#"{"state":"error","detail":"no"}"#);
        let json = serde_json::to_string(&TunnelState::Connected).unwrap();
        assert_eq!(json, r#"{"state":"connected"}"#);
        let back: TunnelEvent = serde_json::from_str(r#"{"event":"fail","detail":"x"}"#).unwrap();
        assert_eq!(back, TunnelEvent::Fail("x".into()));
    }

    /// Racing transitions: whatever order the notifications land in, the
    /// last one a listener saw is the machine's final state.
    #[test]
    fn the_last_notification_is_the_current_state() {
        for _ in 0..200 {
            let sm = TunnelStateMachine::new();
            let last = Arc::new(RwLock::new(TunnelState::Disconnected));
            let l = Arc::clone(&last);
            sm.subscribe(Arc::new(move |s| *l.write().unwrap() = s.clone()));
            sm.begin_connect().unwrap();
            let a = sm.clone();
            let b = sm.clone();
            let t1 = std::thread::spawn(move || {
                let _ = a.mark_connected();
                let _ = a.mark_reconnecting();
            });
            let t2 = std::thread::spawn(move || {
                let _ = b.fail("boom");
            });
            t1.join().unwrap();
            t2.join().unwrap();
            assert_eq!(*last.read().unwrap(), sm.state());
        }
    }

    /// Once a newer attempt has started, the old attempt's lease can no
    /// longer move the machine: not to Connected, Error, Reconnecting or
    /// Disconnected. The new attempt's lease still can.
    #[test]
    fn a_superseded_lease_changes_nothing() {
        let sm = TunnelStateMachine::new();
        let states = Arc::new(RwLock::new(Vec::new()));
        let s = Arc::clone(&states);
        sm.subscribe(Arc::new(move |st| s.write().unwrap().push(st.as_str())));

        let old = sm.begin_attempt().unwrap();
        assert!(old.is_current());
        sm.disconnect(); // detached
        let new = sm.begin_attempt().unwrap();
        assert!(!old.is_current() && new.is_current());

        for refused in [
            old.mark_connected(),
            old.mark_reconnecting(),
            old.fail("stale"),
            old.disconnect(),
        ] {
            assert_eq!(refused.unwrap_err().from, "superseded");
        }
        assert_eq!(sm.state(), TunnelState::Connecting);

        assert_eq!(new.mark_connected().unwrap(), TunnelState::Connected);
        assert!(old.disconnect().is_err());
        assert_eq!(sm.state(), TunnelState::Connected);
        assert_eq!(new.disconnect().unwrap(), TunnelState::Disconnected);
        assert_eq!(
            *states.read().unwrap(),
            [
                "connecting",
                "disconnected",
                "connecting",
                "connected",
                "disconnected"
            ]
        );
    }

    /// A lease is not tied to the plain methods: a Disconnect from outside
    /// (no new attempt) leaves it current, and the table still applies.
    #[test]
    fn a_lease_follows_the_transition_table() {
        let sm = TunnelStateMachine::new();
        let lease = sm.begin_attempt().unwrap();
        assert!(sm.begin_attempt().is_err(), "already connecting");
        assert!(lease.is_current());
        assert_eq!(lease.fail("needs the user").unwrap().as_str(), "error");
        assert!(lease.mark_connected().is_err());
        sm.disconnect();
        assert!(lease.is_current());
        assert!(lease.mark_connected().is_err(), "disconnected");
    }
}

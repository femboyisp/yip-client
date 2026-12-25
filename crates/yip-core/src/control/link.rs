//! Keeping a [`TunnelStateMachine`] in step with the local `yipd`.

use std::time::Duration;

use tokio::sync::watch;

use super::{ControlClient, ControlError, NodeStatus, TelemetryFrame};
use crate::tunnel::{TunnelLease, TunnelState, TunnelStateMachine};

/// How a [`DaemonLink`] watches `yipd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkOptions {
    /// Telemetry frame interval asked of `yipd`.
    pub telemetry_interval_ms: u64,
    /// Ask for every peer's stats in the frames.
    pub peers: bool,
    /// First wait before reconnecting after the link drops.
    pub initial_backoff: Duration,
    /// Longest wait between reconnection attempts.
    pub max_backoff: Duration,
    /// The telemetry stream counts as dropped after 3 frame intervals of
    /// silence, but never sooner than this.
    pub min_idle: Duration,
}

impl Default for LinkOptions {
    fn default() -> Self {
        Self {
            telemetry_interval_ms: 1000,
            peers: true,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(5),
            min_idle: Duration::from_secs(3),
        }
    }
}

/// What a [`DaemonLink`] hands its caller while it runs.
#[derive(Debug, Clone, PartialEq)]
pub enum LinkUpdate {
    /// `status` after each (re)connection.
    Status(NodeStatus),
    /// A telemetry frame, with its FEC recovery ratio as yipd sent it
    /// (`None`: nothing to recover).
    Telemetry(TelemetryFrame, Option<f64>),
    /// An attempt failed in a way that may pass (yipd not running yet,
    /// restarting, busy); the link waits and tries again. For the UI to
    /// say why it is still connecting.
    Retrying(ControlError),
}

/// After a working link drops, how many attempts in a row may meet
/// [`ControlError::PermissionDenied`] before it counts: yipd binds its new
/// socket `0600` and only then sets its group and mode.
pub const PERMISSION_GRACE_ATTEMPTS: u32 = 5;

/// The same for the first connection: the app may start (or Connect may
/// be pressed) just as yipd binds its socket. Kept short, so a user who
/// lacks the group hears so within about a second and a half (with the
/// default backoff).
pub const FIRST_PERMISSION_GRACE_ATTEMPTS: u32 = 2;

/// The desktop's tunnel, as seen from the app: a supervised control link
/// to `yipd` that drives a [`TunnelStateMachine`].
///
/// `yipd` owns the tunnel and has no connect or disconnect command, so the
/// states mean:
///
/// * **Connecting**: opening the socket, `hello`, `status`; retrying with
///   exponential backoff while yipd is not up yet (e.g. the app started at
///   login before the service), reporting each reason as
///   [`LinkUpdate::Retrying`].
/// * **Connected**: `yipd` answered `status` and streams telemetry. A
///   stream silent for 3x the frame interval counts as dropped.
/// * **Reconnecting**: the stream dropped (daemon restarted, ...); retrying
///   the same way until it is back or [`run`](Self::run) is stopped.
///   [`ControlError::PermissionDenied`] here is retried
///   [`PERMISSION_GRACE_ATTEMPTS`] times first (while first connecting,
///   [`FIRST_PERMISSION_GRACE_ATTEMPTS`] times).
/// * **Error**: a failure that needs the user, with the text to show: the
///   user lacks the socket's group or role, the server is not yipd, or the
///   versions do not match. `run` returns that error.
/// * **Disconnected**: `run` was stopped. The tunnel itself stays up under
///   `yipd`; only the app stopped watching it.
#[derive(Debug, Clone)]
pub struct DaemonLink {
    client: ControlClient,
    machine: TunnelStateMachine,
    opts: LinkOptions,
}

impl DaemonLink {
    /// A link through `client` that drives `machine`.
    pub fn new(client: ControlClient, machine: TunnelStateMachine, opts: LinkOptions) -> Self {
        Self {
            client,
            machine,
            opts,
        }
    }

    /// The state machine this link drives.
    pub fn machine(&self) -> &TunnelStateMachine {
        &self.machine
    }

    /// Run until `stop` turns `true` (then `Ok`, state Disconnected) or a
    /// failure that needs the user (then that error, state Error).
    /// `on_update` gets each status, telemetry frame and retry reason.
    ///
    /// The machine must be Disconnected or Error: a link that is already
    /// running for it makes this return at once with
    /// [`ControlError::Protocol`].
    pub async fn run<F>(self, stop: watch::Receiver<bool>, on_update: F) -> Result<(), ControlError>
    where
        F: FnMut(LinkUpdate) + Send,
    {
        let lease = self
            .machine
            .begin_attempt()
            .map_err(|e| ControlError::Protocol(e.to_string()))?;
        self.run_started(lease, stop, on_update).await
    }

    /// [`run`](Self::run) for an attempt the caller already started (under
    /// its own lock, so two links cannot both start) with
    /// [`TunnelStateMachine::begin_attempt`]. The link moves the machine
    /// only through `lease`: once a newer attempt has started, this one
    /// changes no state and reports no updates, even if it is still running
    /// after being stopped or aborted.
    pub async fn run_started<F>(
        self,
        lease: TunnelLease,
        mut stop: watch::Receiver<bool>,
        mut on_update: F,
    ) -> Result<(), ControlError>
    where
        F: FnMut(LinkUpdate) + Send,
    {
        let current = lease.clone();
        let mut on_update = move |update: LinkUpdate| {
            if current.is_current() {
                on_update(update);
            }
        };
        let mut backoff = self.opts.initial_backoff;
        let mut denied = 0u32;
        loop {
            let outcome = tokio::select! {
                biased;
                _ = stopped(&mut stop) => None,
                r = self.session(&lease, &mut on_update) => Some(r),
            };
            let Some(err) = outcome else {
                let _ = lease.disconnect();
                return Ok(());
            };
            if !lease.is_current() || !lease.state().is_active() {
                // Stopped from outside (detached, or replaced by a newer
                // attempt) while this attempt ran.
                return Ok(());
            }
            if lease.state() == TunnelState::Connected {
                // A working link dropped: start over.
                backoff = self.opts.initial_backoff;
                denied = 0;
                let _ = lease.mark_reconnecting();
            }
            let retry = match &err {
                e if e.is_transient() => true,
                ControlError::PermissionDenied { .. }
                    if denied
                        < match lease.state() {
                            TunnelState::Reconnecting => PERMISSION_GRACE_ATTEMPTS,
                            _ => FIRST_PERMISSION_GRACE_ATTEMPTS,
                        } =>
                {
                    denied += 1;
                    true
                }
                _ => false,
            };
            if !retry {
                let _ = lease.fail(err.to_string());
                return Err(err);
            }
            if !lease.is_current() || !lease.state().is_active() {
                return Ok(());
            }
            on_update(LinkUpdate::Retrying(err));
            tokio::select! {
                biased;
                _ = stopped(&mut stop) => {
                    let _ = lease.disconnect();
                    return Ok(());
                }
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(self.opts.max_backoff);
        }
    }

    /// One connection: connect, `status`, then stream telemetry until it
    /// ends. Always ends in the error that ended it.
    async fn session<F>(&self, lease: &TunnelLease, on_update: &mut F) -> ControlError
    where
        F: FnMut(LinkUpdate) + Send,
    {
        let mut conn = match self.client.connect().await {
            Ok(c) => c,
            Err(e) => return e,
        };
        match conn.status().await {
            Ok(status) => on_update(LinkUpdate::Status(status)),
            Err(e) => return e,
        }
        let mut stream = match conn
            .subscribe(self.opts.telemetry_interval_ms, self.opts.peers)
            .await
        {
            Ok(s) => s,
            Err(e) => return e,
        };
        if let Err(e) = lease.mark_connected() {
            // Detached or replaced while this session was opening.
            return ControlError::Protocol(e.to_string());
        }
        let idle =
            (Duration::from_millis(self.opts.telemetry_interval_ms) * 3).max(self.opts.min_idle);
        loop {
            match stream.next_frame_within(idle).await {
                Ok(Some((frame, fec_rate))) => on_update(LinkUpdate::Telemetry(frame, fec_rate)),
                Ok(None) => return ControlError::Io("yipd closed the telemetry stream".into()),
                Err(e) => return e,
            }
        }
    }
}

/// Resolves once `stop` is `true` or its sender is gone.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|s| *s).await;
}

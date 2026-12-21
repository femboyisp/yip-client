//! Keeping a [`TunnelStateMachine`] in step with the local `yipd`.

use std::time::Duration;

use tokio::sync::watch;

use super::{ControlClient, ControlError, NodeStatus, TelemetryFrame};
use crate::tunnel::{TunnelState, TunnelStateMachine};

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
}

impl Default for LinkOptions {
    fn default() -> Self {
        Self {
            telemetry_interval_ms: 1000,
            peers: true,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(5),
        }
    }
}

/// What a [`DaemonLink`] hands its caller while it runs.
#[derive(Debug, Clone, PartialEq)]
pub enum LinkUpdate {
    /// `status` after each (re)connection.
    Status(NodeStatus),
    /// A telemetry frame.
    Telemetry(TelemetryFrame),
}

/// The desktop's tunnel, as seen from the app: a supervised control link
/// to `yipd` that drives a [`TunnelStateMachine`].
///
/// `yipd` owns the tunnel and has no connect or disconnect command, so the
/// states mean:
///
/// * **Connecting**: opening the socket, `hello`, `status`.
/// * **Connected**: `yipd` answered `status` and streams telemetry.
/// * **Reconnecting**: the stream dropped (daemon restarted, ...); retrying
///   with exponential backoff until it is back or [`run`](Self::run) is
///   stopped.
/// * **Error**: a failure that needs the user, with the text to show:
///   the first attempt found no daemon, the user lacks the socket's group or
///   role, or the versions do not match. `run` returns that error.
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
    /// `on_update` gets each status and telemetry frame.
    ///
    /// The machine must be Disconnected or Error: a link that is already
    /// running for it makes this return at once with
    /// [`ControlError::Protocol`].
    pub async fn run<F>(
        self,
        mut stop: watch::Receiver<bool>,
        mut on_update: F,
    ) -> Result<(), ControlError>
    where
        F: FnMut(LinkUpdate) + Send,
    {
        if let Err(e) = self.machine.begin_connect() {
            return Err(ControlError::Protocol(e.to_string()));
        }
        let mut backoff = self.opts.initial_backoff;
        loop {
            let outcome = tokio::select! {
                biased;
                _ = stopped(&mut stop) => None,
                r = self.session(&mut on_update) => Some(r),
            };
            let Some(err) = outcome else {
                self.machine.disconnect();
                return Ok(());
            };
            let first_attempt = self.machine.state() == TunnelState::Connecting;
            if first_attempt || !err.is_transient() {
                let _ = self.machine.fail(err.to_string());
                return Err(err);
            }
            if self.machine.state() == TunnelState::Connected {
                backoff = self.opts.initial_backoff;
                let _ = self.machine.mark_reconnecting();
            }
            tokio::select! {
                biased;
                _ = stopped(&mut stop) => {
                    self.machine.disconnect();
                    return Ok(());
                }
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(self.opts.max_backoff);
        }
    }

    /// One connection: connect, `status`, then stream telemetry until it
    /// ends. Always ends in the error that ended it.
    async fn session<F>(&self, on_update: &mut F) -> ControlError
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
        let _ = self.machine.mark_connected();
        loop {
            match stream.next_frame().await {
                Ok(Some(frame)) => on_update(LinkUpdate::Telemetry(frame)),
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

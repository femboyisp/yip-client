//! Error type for the network guards.

/// Errors from building or applying kill-switch and DNS configuration.
#[derive(Debug, thiserror::Error)]
pub enum NetguardError {
    /// An input failed validation before it reached any system command.
    #[error("invalid {what}: {value:?}")]
    Invalid {
        /// What was being validated (for example `interface name`).
        what: &'static str,
        /// The rejected value.
        value: String,
    },
    /// A system command exited with a failure status.
    #[error("`{program}` failed (exit {status}): {stderr}")]
    Command {
        /// The program and its first arguments.
        program: String,
        /// Its exit status, or -1 when killed by a signal.
        status: i32,
        /// Its standard error, trimmed.
        stderr: String,
    },
    /// An I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// A D-Bus call failed.
    #[error("D-Bus: {0}")]
    DBus(String),
    /// The requested backend is not available on this system.
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// The persisted state could not be read or written.
    #[error("state: {0}")]
    State(String),
    /// A lock is held by another command for longer than this one waits.
    #[error("busy: {0}")]
    Busy(String),
}

impl NetguardError {
    pub(crate) fn invalid(what: &'static str, value: impl Into<String>) -> Self {
        Self::Invalid {
            what,
            value: value.into(),
        }
    }
}

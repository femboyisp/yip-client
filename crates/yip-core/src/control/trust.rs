//! Making sure the control socket is served by `yipd`, not by another user.
//!
//! Anyone who can bind the socket path the app connects to could pose as
//! `yipd`: read the app's commands and feed it a fake tunnel state. So
//! before the first byte is sent the client checks:
//!
//! 1. The socket file is a socket, owned by a trusted uid, not
//!    world-writable; its directory is owned by a trusted uid and not
//!    world-writable (nobody else can replace the file).
//! 2. The process at the other end of the connection runs as a trusted
//!    uid (`SO_PEERCRED` on Linux, `getpeereid` on macOS and the BSDs).
//!
//! Trusted uids are root and, if set, `$YIP_DAEMON_UID` (for a `yipd` run
//! as a dedicated service user). The check after `connect` is the one that
//! matters, since the path checks race with the connection; the path
//! checks give a clearer error and catch a planted socket early.
//!
//! On Windows the pipe is not checked here: `yipd` creates it as the
//! first instance with an explicit security descriptor (femboyisp/yip#369).

use std::path::Path;

use super::ControlError;

/// The environment variable naming a non-root uid `yipd` runs as.
pub const DAEMON_UID_ENV: &str = "YIP_DAEMON_UID";

/// The uids that may serve the control socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonTrust {
    uids: Vec<u32>,
}

impl Default for DaemonTrust {
    /// [`DaemonTrust::from_env`].
    fn default() -> Self {
        Self::from_env()
    }
}

impl DaemonTrust {
    /// Root only: the stock `yipd.service` runs as root.
    pub fn root_only() -> Self {
        Self { uids: vec![0] }
    }

    /// Root, plus the uid in `$YIP_DAEMON_UID` if it is set to a number.
    pub fn from_env() -> Self {
        let trust = Self::root_only();
        match std::env::var(DAEMON_UID_ENV)
            .ok()
            .and_then(|v| v.trim().parse().ok())
        {
            Some(uid) => trust.with_uid(uid),
            None => trust,
        }
    }

    /// Also trust `uid`.
    pub fn with_uid(mut self, uid: u32) -> Self {
        if !self.uids.contains(&uid) {
            self.uids.push(uid);
        }
        self
    }

    /// The trusted uids.
    pub fn uids(&self) -> &[u32] {
        &self.uids
    }

    /// Whether `uid` may serve the socket.
    pub fn admits(&self, uid: u32) -> bool {
        self.uids.contains(&uid)
    }

    fn describe(&self) -> String {
        let list: Vec<String> = self.uids.iter().map(u32::to_string).collect();
        list.join(", ")
    }

    /// Check the socket file and its directory before connecting.
    #[cfg(unix)]
    pub fn check_path(&self, path: &Path) -> Result<(), ControlError> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let shown = path.display().to_string();
        let untrusted = |reason: String| ControlError::Untrusted {
            path: shown.clone(),
            reason,
        };
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) => return Err(ControlError::from_connect(path, &e)),
        };
        if !meta.file_type().is_socket() {
            return Err(untrusted("it is not a socket".into()));
        }
        if !self.admits(meta.uid()) {
            return Err(untrusted(format!(
                "the socket is owned by uid {}, not by yipd (uid {})",
                meta.uid(),
                self.describe()
            )));
        }
        if meta.mode() & 0o002 != 0 {
            return Err(untrusted("the socket is world-writable".into()));
        }
        let real = std::fs::canonicalize(path).map_err(|e| ControlError::from_connect(path, &e))?;
        let Some(dir) = real.parent() else {
            return Err(untrusted("it has no parent directory".into()));
        };
        let dmeta = std::fs::metadata(dir).map_err(|e| ControlError::from_connect(path, &e))?;
        if !self.admits(dmeta.uid()) {
            return Err(untrusted(format!(
                "its directory {} is owned by uid {}, not by yipd (uid {})",
                dir.display(),
                dmeta.uid(),
                self.describe()
            )));
        }
        if dmeta.mode() & 0o002 != 0 {
            return Err(untrusted(format!(
                "its directory {} is world-writable, so anyone could have put it there",
                dir.display()
            )));
        }
        Ok(())
    }

    /// Check the uid of the process serving a connection; `None` if the OS
    /// would not say.
    pub fn check_peer(&self, path: &Path, peer_uid: Option<u32>) -> Result<(), ControlError> {
        match peer_uid {
            Some(uid) if self.admits(uid) => Ok(()),
            Some(uid) => Err(ControlError::Untrusted {
                path: path.display().to_string(),
                reason: format!(
                    "the process serving it runs as uid {uid}, not as yipd (uid {})",
                    self.describe()
                ),
            }),
            None => Err(ControlError::Untrusted {
                path: path.display().to_string(),
                reason: "the OS did not report who serves it".into(),
            }),
        }
    }
}

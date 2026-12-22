//! Making sure the control socket is served by `yipd`, not by another user.
//!
//! Anyone who can bind the socket path the app connects to could pose as
//! `yipd`: read the app's commands and feed it a fake tunnel state. So
//! before the first byte is sent the client checks:
//!
//! 1. The socket file is a socket owned by a trusted uid, and its directory
//!    is owned by a trusted uid and not world-writable, so nobody else can
//!    have put it there or replace it. (The socket's own mode only says who
//!    may connect, which yipd decides.)
//! 2. The process at the other end of the connection runs as a trusted
//!    uid (`SO_PEERCRED` on Linux, `getpeereid` on macOS and the BSDs).
//!
//! Trusted uids are root and, if set, `$YIP_DAEMON_UID` (for a `yipd` run
//! as a dedicated service user). The check after `connect` is the one that
//! matters, since the path checks race with the connection; the path
//! checks give a clearer error and catch a planted socket early.
//!
//! On Windows ([`DaemonTrust::check_pipe`], the same rules as yip's
//! `yip-windows` client, femboyisp/yip#548):
//!
//! 1. **The pipe object's owner** (`GetSecurityInfo`, `SE_KERNEL_OBJECT`,
//!    `OWNER_SECURITY_INFORMATION`) must be a trusted SID or
//!    `BUILTIN\Administrators` (`S-1-5-32-544`), the default owner of objects
//!    a LocalSystem service creates. No unelevated process can create an
//!    object owned by any of them, so this alone keeps out a user who took
//!    the pipe name while `yipd` was down. It reads the object itself, so
//!    there is nothing to race; it is the real protection.
//! 2. **The serving process's user** (`GetNamedPipeServerProcessId`,
//!    `OpenProcess`, `OpenProcessToken`, `TokenUser`) must be a trusted SID.
//!    An unelevated client usually may not open a LocalSystem service's
//!    token (`ERROR_ACCESS_DENIED`). Then the owner alone decides, but only
//!    an owner no administrator can fake: LocalSystem or `NT SERVICE\yipd`
//!    itself. A pipe owned by Administrators could come from any elevated
//!    process, whose token an unelevated client cannot read either, so it
//!    needs a readable token naming a trusted SID. Any other failure, or a
//!    token naming someone else, is refused. The PID is read again
//!    after the token and must match; that adds little, as
//!    `GetNamedPipeServerProcessId` reports the process that created the
//!    pipe.
//!
//! Trusted SIDs are LocalSystem (`S-1-5-18`), the virtual service account
//! `NT SERVICE\yipd` ([`YIPD_SERVICE_SID`]), and `$YIP_DAEMON_SID`.

use std::path::Path;

use super::ControlError;

/// The environment variable naming a non-root uid `yipd` runs as.
pub const DAEMON_UID_ENV: &str = "YIP_DAEMON_UID";
/// The environment variable naming another Windows SID `yipd` runs as.
pub const DAEMON_SID_ENV: &str = "YIP_DAEMON_SID";
/// Windows LocalSystem.
pub const LOCAL_SYSTEM_SID: &str = "S-1-5-18";
/// `BUILTIN\Administrators`: the default owner of objects that
/// LocalSystem creates, so a trusted pipe owner (not a trusted user).
pub const ADMINISTRATORS_SID: &str = "S-1-5-32-544";

/// What the client learned about a named pipe's server; each part is the
/// value or why the OS would not give it. [`DaemonTrust::check_pipe`]
/// decides on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeServer {
    /// The pipe object's owner SID.
    pub owner_sid: Result<String, String>,
    /// The server PID before opening the process.
    pub pid_before: Result<u32, String>,
    /// The server PID after the token was read.
    pub pid_after: Result<u32, String>,
    /// The user SID in the server process's token. `Err(None)`: this
    /// client may not open the process or its token (`ERROR_ACCESS_DENIED`,
    /// the usual case for an unelevated user and a LocalSystem `yipd`);
    /// `Err(Some(why))`: any other failure.
    pub user_sid: Result<String, Option<String>>,
}
/// The virtual service account `NT SERVICE\yipd`: `S-1-5-80-` and the
/// SHA-1 of the upper-cased UTF-16LE service name as five little-endian
/// `u32`s, so it is the same on every machine.
pub const YIPD_SERVICE_SID: &str =
    "S-1-5-80-2903053931-4127748798-2499661883-3577743251-4002766056";

/// Who may serve the control socket: uids on Unix, user SIDs on Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonTrust {
    uids: Vec<u32>,
    sids: Vec<String>,
}

impl Default for DaemonTrust {
    /// [`DaemonTrust::from_env`].
    fn default() -> Self {
        Self::from_env()
    }
}

impl DaemonTrust {
    /// Root only (the stock `yipd.service` runs as root); on Windows,
    /// LocalSystem and `NT SERVICE\yipd`.
    pub fn root_only() -> Self {
        Self {
            uids: vec![0],
            sids: vec![LOCAL_SYSTEM_SID.into(), YIPD_SERVICE_SID.into()],
        }
    }

    /// [`root_only`](Self::root_only), plus the uid in `$YIP_DAEMON_UID`
    /// and the SID in `$YIP_DAEMON_SID` when set.
    pub fn from_env() -> Self {
        Self::from_env_values(
            std::env::var(DAEMON_UID_ENV).ok().as_deref(),
            std::env::var(DAEMON_SID_ENV).ok().as_deref(),
        )
    }

    /// [`from_env`](Self::from_env) with the two variables' values given:
    /// a number for the uid, an `S-1-...` string for the SID; anything else
    /// is ignored.
    pub fn from_env_values(uid: Option<&str>, sid: Option<&str>) -> Self {
        let mut trust = Self::root_only();
        if let Some(uid) = uid.and_then(|v| v.trim().parse().ok()) {
            trust = trust.with_uid(uid);
        }
        if let Some(sid) = sid.map(str::trim).filter(|s| s.starts_with("S-1-")) {
            trust = trust.with_sid(sid);
        }
        trust
    }

    /// Also trust the Windows user `sid` (`S-1-...`).
    pub fn with_sid(mut self, sid: &str) -> Self {
        if !self.admits_sid(sid) {
            self.sids.push(sid.to_string());
        }
        self
    }

    /// The trusted Windows SIDs.
    pub fn sids(&self) -> &[String] {
        &self.sids
    }

    /// Whether a process running as `sid` may serve the pipe. SIDs compare
    /// case-insensitively, as Windows prints them upper-case.
    pub fn admits_sid(&self, sid: &str) -> bool {
        self.sids.iter().any(|s| s.eq_ignore_ascii_case(sid))
    }

    /// Whether `sid` may own the pipe object: a trusted SID, or
    /// [`ADMINISTRATORS_SID`].
    pub fn admits_pipe_owner(&self, sid: &str) -> bool {
        self.admits_sid(sid) || sid.eq_ignore_ascii_case(ADMINISTRATORS_SID)
    }

    /// Whether an owner alone vouches for the pipe when the server's token
    /// cannot be read: only LocalSystem and `NT SERVICE\yipd`, which no
    /// elevated process can claim. Not Administrators, nor a configured
    /// SID.
    pub fn owner_suffices(sid: &str) -> bool {
        sid.eq_ignore_ascii_case(LOCAL_SYSTEM_SID) || sid.eq_ignore_ascii_case(YIPD_SERVICE_SID)
    }

    /// The whole Windows decision: the owner; then, if this client may read
    /// it, the server's user (with an unchanged PID). See the module docs.
    pub fn check_pipe(&self, path: &Path, server: &PipeServer) -> Result<(), ControlError> {
        let untrusted = |reason| ControlError::Untrusted {
            path: path.display().to_string(),
            reason,
        };
        let owner = match &server.owner_sid {
            Ok(sid) if self.admits_pipe_owner(sid) => sid,
            Ok(sid) => {
                return Err(untrusted(format!(
                    "the pipe is owned by {sid}, not by yipd ({}, or {ADMINISTRATORS_SID})",
                    self.sids.join(", ")
                )))
            }
            Err(why) => {
                return Err(untrusted(format!(
                    "could not read the pipe's owner ({why})"
                )))
            }
        };
        let user = match &server.user_sid {
            // Not ours to read: an owner no administrator can fake stands
            // alone; any other owner needs the token.
            Err(None) if Self::owner_suffices(owner) => return Ok(()),
            Err(None) => {
                return Err(untrusted(format!(
                    "the pipe is owned by {owner} and its server's token cannot be read, so it may be any elevated process"
                )))
            }
            Err(Some(why)) => {
                return Err(untrusted(format!("could not tell who serves it ({why})")))
            }
            Ok(sid) => sid,
        };
        match (&server.pid_before, &server.pid_after) {
            (Ok(a), Ok(b)) if a == b => {}
            (Ok(a), Ok(b)) => {
                return Err(untrusted(format!(
                    "the pipe's server process changed while it was checked (pid {a}, then {b})"
                )))
            }
            (Err(why), _) | (_, Err(why)) => {
                return Err(untrusted(format!("could not tell who serves it ({why})")))
            }
        }
        if self.admits_sid(user) {
            Ok(())
        } else {
            Err(untrusted(format!(
                "the process serving it runs as {user}, not as yipd ({})",
                self.sids.join(", ")
            )))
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

    /// Check the uid of the process serving a connection, or why the OS
    /// would not say. Not knowing is a transient [`ControlError::Io`]: it
    /// happens when the server has already hung up (macOS's `getpeereid`
    /// fails on a closed peer, e.g. yipd refusing a busy client), and
    /// nothing has been sent or read yet, so nothing is trusted.
    pub fn check_peer(
        &self,
        path: &Path,
        peer_uid: Result<u32, String>,
    ) -> Result<(), ControlError> {
        match peer_uid {
            Ok(uid) if self.admits(uid) => Ok(()),
            Ok(uid) => Err(ControlError::Untrusted {
                path: path.display().to_string(),
                reason: format!(
                    "the process serving it runs as uid {uid}, not as yipd (uid {})",
                    self.describe()
                ),
            }),
            Err(why) => Err(ControlError::Io(format!(
                "could not tell who serves {} ({why}); nothing was sent",
                path.display()
            ))),
        }
    }
}

/// What the OS says about the server of `pipe` (see [`PipeServer`]).
#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn pipe_server(pipe: &impl std::os::windows::io::AsRawHandle) -> PipeServer {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// Closes the handle on every path out.
    struct Owned(HANDLE);
    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: a handle this function opened and nobody else closes.
                unsafe { CloseHandle(self.0) };
            }
        }
    }
    /// Frees a LocalAlloc'd block on every path out.
    struct Local(*mut core::ffi::c_void);
    impl Drop for Local {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: memory the OS allocated for this function, freed once.
                unsafe { LocalFree(self.0) };
            }
        }
    }
    fn os_err(what: &str) -> String {
        format!("{what}: {}", std::io::Error::last_os_error())
    }
    /// `None` for `ERROR_ACCESS_DENIED` (not ours to read), the error
    /// otherwise.
    fn denied_or(what: &str) -> Option<String> {
        const ERROR_ACCESS_DENIED: i32 = 5;
        let e = std::io::Error::last_os_error();
        (e.raw_os_error() != Some(ERROR_ACCESS_DENIED)).then(|| format!("{what}: {e}"))
    }
    /// `sid` as `S-1-...`.
    fn sid_string(sid: PSID) -> Result<String, String> {
        let mut wide: *mut u16 = null_mut();
        // SAFETY: `sid` is a valid SID for the call; `wide` is an out-pointer.
        if unsafe { ConvertSidToStringSidW(sid, &mut wide) } == 0 {
            return Err(os_err("ConvertSidToStringSidW"));
        }
        let _free = Local(wide.cast());
        // SAFETY: a NUL-terminated string, valid until `_free` drops.
        Ok(unsafe {
            let mut n = 0;
            while *wide.add(n) != 0 {
                n += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(wide, n))
        })
    }
    fn server_pid(handle: HANDLE) -> Result<u32, String> {
        let mut pid = 0u32;
        // SAFETY: `handle` is an open pipe; `pid` is a valid out-pointer.
        if unsafe { GetNamedPipeServerProcessId(handle, &mut pid) } == 0 {
            Err(os_err("GetNamedPipeServerProcessId"))
        } else {
            Ok(pid)
        }
    }
    /// The user SID of process `pid`, and the server PID read again while
    /// that process is still open.
    fn token_user(
        handle: HANDLE,
        pid: u32,
    ) -> Result<(String, Result<u32, String>), Option<String>> {
        // SAFETY: plain call; a null result is checked.
        let process = Owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
        if process.0.is_null() {
            return Err(denied_or("OpenProcess"));
        }
        let mut token = Owned(null_mut());
        // SAFETY: `process` is open; `token.0` is a valid out-pointer.
        if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token.0) } == 0 {
            return Err(denied_or("OpenProcessToken"));
        }
        let mut len = 0u32;
        // SAFETY: a size query: no buffer, `len` receives the size needed.
        unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut len) };
        if len == 0 {
            return Err(denied_or("GetTokenInformation"));
        }
        // u64 words keep the TOKEN_USER (pointer-aligned) aligned.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: `buf` holds at least `len` bytes.
        if unsafe {
            GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), len, &mut len)
        } == 0
        {
            return Err(denied_or("GetTokenInformation"));
        }
        // SAFETY: GetTokenInformation(TokenUser) filled `buf` with a
        // TOKEN_USER whose SID points into `buf`, which outlives this borrow.
        let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
        let sid = sid_string(user.User.Sid).map_err(Some);
        drop(token);
        let after = server_pid(handle);
        drop(process);
        Ok((sid?, after))
    }

    let handle = pipe.as_raw_handle();

    // 1. The pipe object's owner.
    let mut owner: PSID = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `handle` is an open pipe; the out-pointers are valid; the
    // owner SID points into `sd`, which `_sd` frees after use.
    let rc = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    let _sd = Local(sd);
    let owner_sid = if rc != 0 {
        Err(format!(
            "GetSecurityInfo: {}",
            std::io::Error::from_raw_os_error(rc as i32)
        ))
    } else {
        sid_string(owner)
    };

    // 2. The server's user, when this client may read it, between two PID
    // reads.
    let pid_before = server_pid(handle);
    let (user_sid, pid_after) = match &pid_before {
        Err(e) => (Err(Some(e.clone())), Err(e.clone())),
        Ok(pid) => match token_user(handle, *pid) {
            Ok((sid, after)) => (Ok(sid), after),
            Err(e) => (Err(e), Err("the server's token was not read".to_string())),
        },
    };
    PipeServer {
        owner_sid,
        pid_before,
        pid_after,
        user_sid,
    }
}

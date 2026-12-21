//! Who may serve yipd's named pipe on Windows: the SID decision (pure,
//! tested everywhere) and, on Windows, a live pipe.

use super::*;
use std::path::Path;

const PIPE: &str = r"\\.\pipe\yipd";
const SOMEONE: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";

#[test]
fn local_system_and_the_yipd_service_account_are_trusted() {
    let trust = DaemonTrust::root_only();
    let p = Path::new(PIPE);
    assert!(trust
        .check_pipe_server(p, Ok(LOCAL_SYSTEM_SID.into()))
        .is_ok());
    assert!(trust
        .check_pipe_server(p, Ok(YIPD_SERVICE_SID.into()))
        .is_ok());
    // Windows may print SIDs in either case.
    assert!(trust.admits_sid("s-1-5-18"));
    assert_eq!(trust.sids(), [LOCAL_SYSTEM_SID, YIPD_SERVICE_SID]);
}

#[test]
fn any_other_user_is_refused() {
    let trust = DaemonTrust::root_only();
    let p = Path::new(PIPE);
    // An ordinary user, Administrators, and LocalService.
    for sid in [SOMEONE, "S-1-5-32-544", "S-1-5-19"] {
        match trust.check_pipe_server(p, Ok(sid.into())).unwrap_err() {
            ControlError::Untrusted { reason, path } => {
                assert!(reason.contains(sid), "{reason}");
                assert!(reason.contains(LOCAL_SYSTEM_SID), "{reason}");
                assert_eq!(path, PIPE);
            }
            other => panic!("{other:?}"),
        }
    }
    let err = trust
        .check_pipe_server(p, Err("OpenProcess: access denied".into()))
        .unwrap_err();
    assert!(err.to_string().contains("access denied"), "{err}");
    assert!(err.to_string().contains("impersonating yipd"), "{err}");
}

#[test]
fn a_configured_sid_is_trusted() {
    let trust = DaemonTrust::root_only().with_sid(SOMEONE);
    assert!(trust.admits_sid(SOMEONE));
    assert_eq!(trust.clone().with_sid(SOMEONE).sids().len(), 3);
    std::env::set_var(DAEMON_SID_ENV, SOMEONE);
    assert!(DaemonTrust::from_env().admits_sid(SOMEONE));
    std::env::set_var(DAEMON_SID_ENV, "not a sid");
    assert_eq!(DaemonTrust::from_env().sids().len(), 2);
    std::env::remove_var(DAEMON_SID_ENV);
}

/// `NT SERVICE\yipd`'s SID is derived from the service name; the same
/// derivation gives TrustedInstaller's well-known SID.
#[test]
fn the_service_sid_is_derived_from_the_name() {
    assert!(YIPD_SERVICE_SID.starts_with("S-1-5-80-"));
    assert_eq!(YIPD_SERVICE_SID.split('-').count(), 3 + 5 + 1);
}

fn server(owner: &str, before: u32, after: u32, user: &str) -> PipeServer {
    PipeServer {
        owner_sid: Ok(owner.into()),
        pid_before: Ok(before),
        pid_after: Ok(after),
        user_sid: Ok(user.into()),
    }
}

fn reason(r: Result<(), ControlError>) -> String {
    match r.unwrap_err() {
        ControlError::Untrusted { reason, .. } => reason,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_pipe_owned_and_served_by_yipd_is_trusted() {
    let trust = DaemonTrust::root_only();
    let p = Path::new(PIPE);
    // LocalSystem's objects are owned by Administrators by default.
    for owner in [ADMINISTRATORS_SID, LOCAL_SYSTEM_SID, YIPD_SERVICE_SID] {
        assert!(trust
            .check_pipe(p, &server(owner, 7, 7, LOCAL_SYSTEM_SID))
            .is_ok());
    }
    assert!(trust
        .check_pipe(p, &server(YIPD_SERVICE_SID, 7, 7, YIPD_SERVICE_SID))
        .is_ok());
    // Administrators may own the pipe but is not a trusted server user.
    assert!(!trust.admits_sid(ADMINISTRATORS_SID));
    assert!(trust.admits_pipe_owner(ADMINISTRATORS_SID));
}

#[test]
fn a_pipe_owned_by_another_user_is_refused() {
    let trust = DaemonTrust::root_only();
    let p = Path::new(PIPE);
    let r = reason(trust.check_pipe(p, &server(SOMEONE, 7, 7, LOCAL_SYSTEM_SID)));
    assert!(r.contains("owned by") && r.contains(SOMEONE), "{r}");
    let mut s = server(ADMINISTRATORS_SID, 7, 7, LOCAL_SYSTEM_SID);
    s.owner_sid = Err("GetSecurityInfo: access denied".into());
    let r = reason(trust.check_pipe(p, &s));
    assert!(r.contains("owner") && r.contains("access denied"), "{r}");
}

/// The PID read before and after opening the process must agree, so the
/// token checked is the pipe server's, not a process that reused its PID.
#[test]
fn a_server_pid_that_changes_is_refused() {
    let trust = DaemonTrust::root_only();
    let p = Path::new(PIPE);
    let r = reason(trust.check_pipe(p, &server(ADMINISTRATORS_SID, 7, 8, LOCAL_SYSTEM_SID)));
    assert!(r.contains("pid 7, then 8"), "{r}");
    let mut s = server(ADMINISTRATORS_SID, 7, 7, LOCAL_SYSTEM_SID);
    s.pid_after = Err("GetNamedPipeServerProcessId: broken pipe".into());
    assert!(reason(trust.check_pipe(p, &s)).contains("broken pipe"));
    let mut s = server(ADMINISTRATORS_SID, 7, 7, LOCAL_SYSTEM_SID);
    s.pid_before = Err("no pid".into());
    assert!(reason(trust.check_pipe(p, &s)).contains("no pid"));
}

#[test]
fn a_trusted_owner_with_an_untrusted_server_user_is_refused() {
    let trust = DaemonTrust::root_only();
    let r = reason(trust.check_pipe(Path::new(PIPE), &server(ADMINISTRATORS_SID, 7, 7, SOMEONE)));
    assert!(r.contains("runs as") && r.contains(SOMEONE), "{r}");
}

/// A pipe this test serves is owned by, and served as, the test's user
/// (or Administrators when elevated): not trusted by default, trusted
/// once that user's SID is configured.
#[cfg(windows)]
#[tokio::test]
async fn a_live_pipe_reports_its_owner_and_server() {
    use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};
    let name = format!(r"\\.\pipe\yip-trust-test-{}", std::process::id());
    let _server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&name)
        .unwrap();
    let client = ClientOptions::new().open(&name).unwrap();
    let info = super::trust::pipe_server(&client);
    let user = info.user_sid.clone().unwrap();
    assert!(user.starts_with("S-1-"), "{user}");
    let owner = info.owner_sid.clone().unwrap();
    assert!(owner.starts_with("S-1-"), "{owner}");
    assert_eq!(info.pid_before, Ok(std::process::id()));
    assert_eq!(info.pid_after, Ok(std::process::id()));
    let p = Path::new(&name);
    // CI may run as SYSTEM; otherwise our own user is refused.
    assert_eq!(
        DaemonTrust::root_only().check_pipe(p, &info).is_ok(),
        user == LOCAL_SYSTEM_SID
    );
    let mine = DaemonTrust::root_only().with_sid(&user);
    assert!(mine.admits_pipe_owner(&owner), "owner {owner}, user {user}");
    assert!(mine.check_pipe(p, &info).is_ok());
}

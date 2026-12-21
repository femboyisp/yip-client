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

/// A pipe this test serves runs as the test's own user: not trusted by
/// default, trusted once that SID is configured.
#[cfg(windows)]
#[tokio::test]
async fn a_live_pipe_reports_its_server() {
    use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};
    let name = format!(r"\\.\pipe\yip-trust-test-{}", std::process::id());
    let _server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&name)
        .unwrap();
    let client = ClientOptions::new().open(&name).unwrap();
    let sid = super::trust::pipe_server_sid(&client).unwrap();
    assert!(sid.starts_with("S-1-"), "{sid}");
    let p = Path::new(&name);
    let refused = DaemonTrust::root_only().check_pipe_server(p, Ok(sid.clone()));
    // CI may run as SYSTEM; otherwise our own user is refused.
    assert_eq!(refused.is_ok(), sid == LOCAL_SYSTEM_SID);
    assert!(DaemonTrust::root_only()
        .with_sid(&sid)
        .check_pipe_server(p, Ok(sid))
        .is_ok());
}

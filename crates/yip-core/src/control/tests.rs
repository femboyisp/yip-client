//! The control client against a scripted stand-in for `yipd`, which answers
//! with the lines (and error strings) yipd's `control.rs` writes.

use super::*;
use crate::tunnel::{TunnelState, TunnelStateMachine};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::watch;

/// One step of a scripted connection.
#[derive(Clone)]
enum Step {
    /// Read a request and check its `cmd`.
    Expect(&'static str),
    /// Write a line.
    Send(String),
    /// Wait a little.
    Pause(u64),
}

use Step::*;

/// Trust the test user to serve sockets: tests are not root.
fn me() -> DaemonTrust {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    DaemonTrust::root_only().with_uid(std::fs::metadata(dir.path()).unwrap().uid())
}

fn client(path: &Path) -> ControlClient {
    ControlClient::new(path).with_trust(me())
}

fn hello_ok() -> String {
    serde_json::to_string(&ControlResponse::Hello {
        ok: true,
        protocol_version: 1,
        supported: VersionRange::SUPPORTED,
    })
    .unwrap()
}

fn status_ok() -> String {
    serde_json::to_string(&ControlResponse::Status {
        ok: true,
        version: "0.3.0".into(),
        node_addr: "fd79:6970::1".into(),
        device: "yip0".into(),
        public_key: "ab".repeat(32),
        listen_port: 51820,
        network_id: "net".into(),
        peers_count: 2,
        uptime_secs: 9,
        ca_status: None,
        spsc_queue_drops: 0,
        mesh_ipv4: Some("10.42.0.1".into()),
        relays: Vec::new(),
        netmap_key: None,
    })
    .unwrap()
}

fn frame(seq: u64) -> String {
    serde_json::to_string(&ControlResponse::Telemetry {
        ok: true,
        telemetry: TelemetryFrame {
            seq,
            snapshot: Default::default(),
            peers: None,
        },
    })
    .unwrap()
}

fn ack(msg: &str) -> String {
    serde_json::to_string(&ControlResponse::Ack {
        ok: true,
        message: msg.into(),
    })
    .unwrap()
}

fn refusal(code: ErrorCode, msg: &str) -> String {
    serde_json::to_string(&ControlResponse::err_with(code, msg)).unwrap()
}

/// A socket path in a fresh temp dir, and the dir to keep it alive.
fn sock() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("yip.sock");
    (dir, path)
}

/// Serve one script per accepted connection, in order. Returns the `cmd`s
/// the client sent.
fn serve(path: &Path, scripts: Vec<Vec<Step>>) -> Arc<Mutex<Vec<String>>> {
    let listener = UnixListener::bind(path).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        for script in scripts {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (r, mut w) = stream.into_split();
            let mut lines = BufReader::new(r).lines();
            for step in script {
                match step {
                    Expect(cmd) => {
                        let Ok(Some(line)) = lines.next_line().await else {
                            break;
                        };
                        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
                        let got = v["cmd"].as_str().unwrap().to_string();
                        assert_eq!(got, cmd, "request {line}");
                        log.lock().unwrap().push(got);
                    }
                    Send(line) => {
                        let _ = w.write_all(format!("{line}\n").as_bytes()).await;
                    }
                    Pause(ms) => tokio::time::sleep(Duration::from_millis(ms)).await,
                }
            }
            // Dropping the stream closes the connection.
        }
    });
    seen
}

#[tokio::test]
async fn hello_then_status_decodes_the_node() {
    let (_d, path) = sock();
    let seen = serve(
        &path,
        vec![vec![
            Expect("hello"),
            Send(hello_ok()),
            Expect("status"),
            Send(status_ok()),
        ]],
    );
    let client = client(&path);
    assert_eq!(client.path(), path);
    let st = client.status().await.unwrap();
    assert_eq!(st.node_addr, "fd79:6970::1");
    assert_eq!(st.device, "yip0");
    assert_eq!(st.peers_count, 2);
    assert_eq!(st.mesh_ipv4.as_deref(), Some("10.42.0.1"));
    assert_eq!(*seen.lock().unwrap(), ["hello", "status"]);
}

#[tokio::test]
async fn one_connection_carries_several_requests() {
    let (_d, path) = sock();
    let peers = r#"{"ok":true,"peers":[]}"#.to_string();
    serve(
        &path,
        vec![vec![
            Expect("hello"),
            Send(hello_ok()),
            Expect("status"),
            Send(status_ok()),
            Expect("list_peers"),
            Send(peers),
        ]],
    );
    let mut conn = client(&path).connect().await.unwrap();
    assert_eq!(conn.version(), 1);
    assert!(format!("{conn:?}").contains("version: 1"));
    conn.status().await.unwrap();
    match conn.request(&ControlCmd::ListPeers).await.unwrap() {
        ControlResponse::ListPeers { peers, .. } => assert!(peers.is_empty()),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn list_peers_and_a_wrong_reply() {
    let (_d, path) = sock();
    serve(
        &path,
        vec![
            vec![
                Expect("hello"),
                Send(hello_ok()),
                Expect("list_peers"),
                Send(r#"{"ok":true,"peers":[]}"#.into()),
            ],
            vec![
                Expect("hello"),
                Send(hello_ok()),
                Expect("list_peers"),
                Send(ack("not a peer list")),
            ],
            vec![
                Expect("hello"),
                Send(hello_ok()),
                Expect("status"),
                Send(ack("nor a status")),
            ],
        ],
    );
    let client = client(&path);
    assert!(client.list_peers().await.unwrap().is_empty());
    let err = client.list_peers().await.unwrap_err();
    assert!(matches!(err, ControlError::Protocol(ref m) if m.contains("list_peers")));
    let err = client.status().await.unwrap_err();
    assert!(matches!(err, ControlError::Protocol(ref m) if m.contains("status")));
}

#[tokio::test]
async fn a_missing_socket_means_yipd_is_not_running() {
    let (_d, path) = sock();
    let err = client(&path).status().await.unwrap_err();
    assert_eq!(
        err,
        ControlError::NotRunning {
            path: path.display().to_string()
        }
    );
    assert!(err.is_transient());
    assert!(!err.is_permission());
    assert!(err.to_string().contains("not running"));
}

#[tokio::test]
async fn a_socket_nobody_listens_on_means_not_running() {
    let (_d, path) = sock();
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
    let err = client(&path).connect().await.unwrap_err();
    assert!(matches!(err, ControlError::NotRunning { .. }), "{err:?}");
}

/// The socket is `0660 root:yip`; outside the group, `connect` gets
/// `EACCES`. A mode-000 socket gives the same error to any non-root user.
#[tokio::test]
async fn eacces_means_join_the_yip_group() {
    use std::os::unix::fs::PermissionsExt;
    if crate::control::tests::is_root() {
        return; // root ignores the mode
    }
    let (_d, path) = sock();
    let _l = UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let err = client(&path).connect().await.unwrap_err();
    assert_eq!(
        err,
        ControlError::PermissionDenied {
            path: path.display().to_string()
        }
    );
    assert!(err.is_permission());
    assert!(!err.is_transient());
    let msg = err.to_string();
    assert!(msg.contains("`yip` group"), "{msg}");
    assert!(msg.contains("usermod -aG yip"), "{msg}");
}

fn is_root() -> bool {
    std::fs::metadata("/proc/self")
        .map(|m| std::os::unix::fs::MetadataExt::uid(&m) == 0)
        .unwrap_or(false)
}

/// A caller with no role: yipd writes the refusal on accept and closes
/// without reading the hello.
#[tokio::test]
async fn no_role_at_all_is_forbidden_for_reading() {
    let (_d, path) = sock();
    serve(
        &path,
        vec![vec![Send(refusal(
            ErrorCode::Forbidden,
            "permission denied: no control role (control_read, control_operate, control_admin) includes you",
        ))]],
    );
    let err = client(&path).connect().await.unwrap_err();
    assert_eq!(err.needed_role(), Some(ControlTier::Read));
    assert!(err.is_permission());
    let msg = err.to_string();
    assert!(msg.contains("no control role"), "{msg}");
    assert!(msg.contains("usermod -aG yip "), "{msg}");
}

#[tokio::test]
async fn a_command_above_the_role_says_which_role() {
    let (_d, path) = sock();
    let script = |cmd, needs: &str| {
        vec![
            Expect("hello"),
            Send(hello_ok()),
            Expect(cmd),
            Send(refusal(
                ErrorCode::Forbidden,
                &format!("permission denied: `{cmd}` needs the {needs} role; you have read"),
            )),
        ]
    };
    serve(
        &path,
        vec![
            script("get_crypto_status", "operate"),
            script("trigger_rekey", "admin"),
        ],
    );
    let client = client(&path);
    let err = client
        .request(&ControlCmd::GetCryptoStatus { peer: None })
        .await
        .unwrap_err();
    assert_eq!(err.needed_role(), Some(ControlTier::Operate));
    assert!(err.to_string().contains("yip-operators"), "{err}");
    assert!(err.to_string().contains("needs the operate role"), "{err}");

    let err = client
        .request(&ControlCmd::TriggerRekey { peer: "x".into() })
        .await
        .unwrap_err();
    assert_eq!(err.needed_role(), Some(ControlTier::Admin));
    assert!(err.to_string().contains("admin role"), "{err}");
}

#[tokio::test]
async fn version_mismatch_is_typed() {
    let (_d, path) = sock();
    let line = serde_json::to_string(&ControlResponse::unsupported_version(VersionRange {
        min_version: 1,
        max_version: 1,
    }))
    .unwrap();
    serve(&path, vec![vec![Expect("hello"), Send(line)]]);
    let err = client(&path).connect().await.unwrap_err();
    match &err {
        ControlError::UnsupportedVersion { supported, message } => {
            assert_eq!(*supported, Some(VersionRange::SUPPORTED));
            assert!(message.contains("no common protocol version"));
        }
        other => panic!("{other:?}"),
    }
    assert!(!err.is_transient());
    assert!(err.to_string().contains("Update yip or the app"));
}

/// A daemon from before versioning answers `hello` with an unknown
/// command: the connection runs at version 0 and cannot subscribe.
#[tokio::test]
async fn a_pre_v1_daemon_runs_at_version_0() {
    let (_d, path) = sock();
    serve(
        &path,
        vec![
            vec![
                Expect("hello"),
                Send(refusal(ErrorCode::UnknownCommand, "unknown command `hello`")),
                Expect("status"),
                Send(status_ok()),
            ],
            vec![
                Expect("hello"),
                Send(r#"{"ok":false,"error":"invalid JSON command: unknown variant `hello`, expected one of `status`"}"#.into()),
            ],
        ],
    );
    let client = client(&path);
    let mut conn = client.connect().await.unwrap();
    assert_eq!(conn.version(), 0);
    conn.status().await.unwrap();
    let conn = client.connect().await.unwrap();
    assert_eq!(conn.version(), 0);
    let err = conn.subscribe(1000, true).await.unwrap_err();
    assert!(matches!(err, ControlError::UnsupportedVersion { .. }));
}

#[tokio::test]
async fn busy_shutting_down_and_failures_map_to_their_variants() {
    let (_d, path) = sock();
    let refuse = |code, msg: &str| {
        vec![
            Expect("hello"),
            Send(hello_ok()),
            Expect("trigger_rekey"),
            Send(refusal(code, msg)),
        ]
    };
    serve(
        &path,
        vec![
            vec![Send(refusal(
                ErrorCode::Busy,
                "server busy: max concurrent control clients exceeded",
            ))],
            refuse(ErrorCode::ShuttingDown, "shutting down"),
            refuse(ErrorCode::Failed, "peer not found"),
            // An error from a daemon without codes, and one with a code from
            // the future: both are plain failures.
            refuse(ErrorCode::Failed, "x"),
            vec![
                Expect("hello"),
                Send(hello_ok()),
                Expect("trigger_rekey"),
                Send(r#"{"ok":false,"error":"y","code":"from_the_future"}"#.into()),
            ],
        ],
    );
    let client = client(&path);
    let rekey = ControlCmd::TriggerRekey { peer: "p".into() };
    let err = client.connect().await.unwrap_err();
    assert_eq!(err, ControlError::Busy);
    assert!(err.is_transient());
    assert_eq!(
        client.request(&rekey).await.unwrap_err(),
        ControlError::ShuttingDown
    );
    let err = client.request(&rekey).await.unwrap_err();
    assert_eq!(
        err,
        ControlError::Failed {
            code: ErrorCode::Failed,
            message: "peer not found".into()
        }
    );
    assert_eq!(err.to_string(), "yipd: peer not found");
    assert!(err.needed_role().is_none());
    assert!(client.request(&rekey).await.is_err());
    assert!(matches!(
        client.request(&rekey).await.unwrap_err(),
        ControlError::Failed { ref message, .. } if message == "y"
    ));
}

#[tokio::test]
async fn garbage_and_hangups_are_protocol_and_io_errors() {
    let (_d, path) = sock();
    serve(
        &path,
        vec![
            vec![Expect("hello"), Send("not json".into())],
            vec![Expect("hello")],
            vec![Expect("hello"), Send(r#"{"ok":true,"what":1}"#.into())],
            vec![Expect("hello"), Send(ack("hi"))],
        ],
    );
    let client = client(&path);
    assert!(matches!(
        client.connect().await.unwrap_err(),
        ControlError::Protocol(_)
    ));
    let err = client.connect().await.unwrap_err();
    assert!(matches!(err, ControlError::Io(_)), "{err:?}");
    assert!(err.is_transient());
    assert!(matches!(
        client.connect().await.unwrap_err(),
        ControlError::Protocol(_)
    ));
    assert!(matches!(
        client.connect().await.unwrap_err(),
        ControlError::Protocol(ref m) if m.contains("hello")
    ));
}

#[tokio::test]
async fn subscribe_streams_frames_until_yipd_closes() {
    let (_d, path) = sock();
    let seen = serve(
        &path,
        vec![
            vec![
                Expect("hello"),
                Send(hello_ok()),
                Expect("subscribe"),
                Send(ack("subscribed: a telemetry frame every 1000 ms")),
                Send(frame(0)),
                Send(ack("an interleaved reply")),
                Send(frame(1)),
            ],
            // A frame may arrive before the ack.
            vec![
                Expect("hello"),
                Send(hello_ok()),
                Expect("subscribe"),
                Send(frame(5)),
                Send(ack("subscribed")),
                Expect("unsubscribe"),
            ],
        ],
    );
    let client = client(&path);
    let mut s = client.subscribe(5, true).await.unwrap();
    assert_eq!(s.next_frame().await.unwrap().unwrap().seq, 0);
    assert_eq!(s.next_frame().await.unwrap().unwrap().seq, 1);
    assert_eq!(s.next_frame().await.unwrap(), None);

    let mut s = client.subscribe(1000, false).await.unwrap();
    assert_eq!(s.next_frame().await.unwrap().unwrap().seq, 5);
    s.unsubscribe().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        *seen.lock().unwrap(),
        ["hello", "subscribe", "hello", "subscribe", "unsubscribe"]
    );
}

#[tokio::test]
async fn a_refused_subscription_and_a_broken_stream() {
    let (_d, path) = sock();
    serve(
        &path,
        vec![
            vec![
                Expect("hello"),
                Send(hello_ok()),
                Expect("subscribe"),
                Send(refusal(
                    ErrorCode::InvalidRequest,
                    "`interval_ms` must be 100..=3600000",
                )),
            ],
            vec![
                Expect("hello"),
                Send(hello_ok()),
                Expect("subscribe"),
                Send(ack("subscribed")),
                Send(refusal(ErrorCode::ShuttingDown, "bye")),
            ],
            vec![
                Expect("hello"),
                Send(hello_ok()),
                Expect("subscribe"),
                Send(ack("subscribed")),
                Send("{".into()),
            ],
            vec![
                Expect("hello"),
                Send(hello_ok()),
                Expect("subscribe"),
                Send(ack("subscribed")),
                Send(r#"{"ok":true,"telemetry":{"seq":"nope"}}"#.into()),
            ],
        ],
    );
    let client = client(&path);
    assert!(matches!(
        client.subscribe(1000, true).await.unwrap_err(),
        ControlError::Failed {
            code: ErrorCode::InvalidRequest,
            ..
        }
    ));
    let mut s = client.subscribe(1000, true).await.unwrap();
    assert_eq!(
        s.next_frame().await.unwrap_err(),
        ControlError::ShuttingDown
    );
    let mut s = client.subscribe(1000, true).await.unwrap();
    assert!(matches!(
        s.next_frame().await.unwrap_err(),
        ControlError::Protocol(_)
    ));
    let mut s = client.subscribe(1000, true).await.unwrap();
    assert!(matches!(
        s.next_frame().await.unwrap_err(),
        ControlError::Protocol(ref m) if m.contains("telemetry")
    ));
}

#[test]
fn errors_serialize_with_a_kind_for_the_ui() {
    let v = serde_json::to_value(ControlError::Forbidden {
        needed: ControlTier::Operate,
        message: String::new(),
    })
    .unwrap();
    assert_eq!(v["kind"], "forbidden");
    assert_eq!(v["needed"], "operate");
    // Without yipd's own words, the advice stands alone.
    let e = ControlError::Forbidden {
        needed: ControlTier::Operate,
        message: String::new(),
    };
    assert!(!e.to_string().contains("(yipd:"));
    let y: crate::errors::YipError = ControlError::Busy.into();
    assert!(y.to_string().contains("too many control clients"));
}

#[test]
fn the_default_path_honours_the_environment() {
    // Only this test touches YIP_SOCKET in this binary.
    std::env::set_var("YIP_SOCKET", "/tmp/yip-test-explicit.sock");
    assert_eq!(
        ControlClient::default_path(),
        PathBuf::from("/tmp/yip-test-explicit.sock")
    );
    assert_eq!(
        ControlClient::default().path(),
        Path::new("/tmp/yip-test-explicit.sock")
    );
    std::env::remove_var("YIP_SOCKET");
    assert_eq!(ControlClient::default_path(), Path::new(DEFAULT_SOCKET));
}

// ---- DaemonLink ----

fn opts() -> LinkOptions {
    LinkOptions {
        telemetry_interval_ms: 100,
        peers: true,
        initial_backoff: Duration::from_millis(10),
        max_backoff: Duration::from_millis(40),
    }
}

fn session(frames: u64, then_pause_ms: u64) -> Vec<Step> {
    let mut s = vec![
        Expect("hello"),
        Send(hello_ok()),
        Expect("status"),
        Send(status_ok()),
        Expect("subscribe"),
        Send(ack("subscribed")),
    ];
    for i in 0..frames {
        s.push(Send(frame(i)));
    }
    s.push(Pause(then_pause_ms));
    s
}

fn recorder(machine: &TunnelStateMachine) -> Arc<Mutex<Vec<&'static str>>> {
    let states = Arc::new(Mutex::new(Vec::new()));
    let s = Arc::clone(&states);
    machine.subscribe(Arc::new(move |st| s.lock().unwrap().push(st.as_str())));
    states
}

async fn wait_for(machine: &TunnelStateMachine, want: &str) {
    for _ in 0..500 {
        if machine.state().as_str() == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("never reached {want}; at {:?}", machine.state());
}

/// Connects, loses yipd, reconnects through a refused attempt, and stops.
#[tokio::test]
async fn the_link_follows_yipd_through_a_restart() {
    let (_d, path) = sock();
    serve(
        &path,
        vec![
            session(2, 30),
            // Restarting: busy once, then back.
            vec![Send(refusal(ErrorCode::Busy, "server busy"))],
            session(1, 10_000),
        ],
    );
    let machine = TunnelStateMachine::new();
    let states = recorder(&machine);
    let updates = Arc::new(Mutex::new(Vec::new()));
    let u = Arc::clone(&updates);
    let link = DaemonLink::new(client(&path), machine.clone(), opts());
    assert_eq!(link.machine().state(), TunnelState::Disconnected);
    let (stop_tx, stop_rx) = watch::channel(false);
    let task = tokio::spawn(link.run(stop_rx, move |up| {
        u.lock().unwrap().push(match up {
            LinkUpdate::Status(s) => format!("status {}", s.device),
            LinkUpdate::Telemetry(f) => format!("frame {}", f.seq),
        })
    }));
    wait_for(&machine, "connected").await;
    // Wait for the second session's frame.
    for _ in 0..500 {
        if updates.lock().unwrap().len() >= 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    stop_tx.send(true).unwrap();
    task.await.unwrap().unwrap();
    assert_eq!(machine.state(), TunnelState::Disconnected);
    assert_eq!(
        *states.lock().unwrap(),
        [
            "connecting",
            "connected",
            "reconnecting",
            "connected",
            "disconnected"
        ]
    );
    assert_eq!(
        *updates.lock().unwrap(),
        [
            "status yip0",
            "frame 0",
            "frame 1",
            "status yip0",
            "frame 0"
        ]
    );
}

#[tokio::test]
async fn no_daemon_on_the_first_attempt_is_an_error_to_show() {
    let (_d, path) = sock();
    let machine = TunnelStateMachine::new();
    let link = DaemonLink::new(client(&path), machine.clone(), opts());
    let (_stop_tx, stop_rx) = watch::channel(false);
    let err = link.run(stop_rx, |_| {}).await.unwrap_err();
    assert!(matches!(err, ControlError::NotRunning { .. }));
    match machine.state() {
        TunnelState::Error(msg) => assert!(msg.contains("not running"), "{msg}"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn losing_the_role_while_reconnecting_stops_with_the_reason() {
    let (_d, path) = sock();
    serve(
        &path,
        vec![
            session(0, 0),
            vec![Send(refusal(
                ErrorCode::Forbidden,
                "permission denied: no control role (control_read, control_operate, control_admin) includes you",
            ))],
        ],
    );
    let machine = TunnelStateMachine::new();
    let states = recorder(&machine);
    let link = DaemonLink::new(client(&path), machine.clone(), opts());
    let (_stop_tx, stop_rx) = watch::channel(false);
    let err = link.run(stop_rx, |_| {}).await.unwrap_err();
    assert!(err.is_permission());
    assert_eq!(
        *states.lock().unwrap(),
        ["connecting", "connected", "reconnecting", "error"]
    );
}

#[tokio::test]
async fn a_link_already_running_is_refused_and_stop_works_while_waiting() {
    let (_d, path) = sock();
    serve(&path, vec![session(0, 200)]);
    let machine = TunnelStateMachine::new();
    let link = DaemonLink::new(client(&path), machine.clone(), opts());
    let second = link.clone();
    let (stop_tx, stop_rx) = watch::channel(false);
    let task = tokio::spawn(link.run(stop_rx.clone(), |_| {}));
    wait_for(&machine, "connected").await;
    // The machine is active: another link for it is refused.
    assert!(matches!(
        second.run(stop_rx, |_| {}).await.unwrap_err(),
        ControlError::Protocol(_)
    ));
    // yipd hangs up after the first session; the link backs off and
    // retries until told to stop.
    wait_for(&machine, "reconnecting").await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    drop(stop_tx);
    task.await.unwrap().unwrap();
    assert_eq!(machine.state(), TunnelState::Disconnected);
}

// ---- Who serves the socket ----

/// A socket owned by a uid that is neither root nor yipd's (tests run as
/// an ordinary user, so "yipd's uid" is injected) is refused before the
/// client sends a byte.
#[tokio::test]
async fn a_socket_from_another_user_is_refused() {
    let (_d, path) = sock();
    let seen = serve(&path, vec![vec![Expect("hello"), Send(hello_ok())]]);
    let not_me = DaemonTrust::root_only().with_uid(4_242_424);
    let err = ControlClient::new(&path)
        .with_trust(not_me)
        .connect()
        .await
        .unwrap_err();
    match &err {
        ControlError::Untrusted { reason, .. } => {
            assert!(reason.contains("owned by uid"), "{reason}")
        }
        other => panic!("{other:?}"),
    }
    assert!(!err.is_transient());
    assert!(err.to_string().contains("impersonating yipd"), "{err}");
    assert!(err.to_string().contains("YIP_DAEMON_UID"), "{err}");
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(seen.lock().unwrap().is_empty(), "nothing was sent");
}

#[tokio::test]
async fn a_world_writable_directory_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, path) = sock();
    serve(&path, vec![vec![Expect("hello"), Send(hello_ok())]]);
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    let err = client(&path).connect().await.unwrap_err();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    match err {
        ControlError::Untrusted { reason, .. } => {
            assert!(
                reason.contains("directory") && reason.contains("world-writable"),
                "{reason}"
            )
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_world_writable_socket_or_a_plain_file_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let (_d, path) = sock();
    let _l = UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(matches!(
        client(&path).connect().await.unwrap_err(),
        ControlError::Untrusted { ref reason, .. } if reason.contains("socket is world-writable")
    ));
    let (_d2, file) = sock();
    std::fs::write(&file, b"not a socket").unwrap();
    assert!(matches!(
        client(&file).connect().await.unwrap_err(),
        ControlError::Untrusted { ref reason, .. } if reason.contains("not a socket")
    ));
}

/// The check after `connect`: the serving process's uid (`SO_PEERCRED`).
#[test]
fn the_peer_must_run_as_a_trusted_uid() {
    let trust = DaemonTrust::root_only().with_uid(990);
    let p = Path::new("/run/yipd/yip.sock");
    assert!(trust.check_peer(p, Some(0)).is_ok());
    assert!(trust.check_peer(p, Some(990)).is_ok());
    match trust.check_peer(p, Some(1000)).unwrap_err() {
        ControlError::Untrusted { reason, path } => {
            assert!(reason.contains("runs as uid 1000"), "{reason}");
            assert!(reason.contains("0, 990"), "{reason}");
            assert_eq!(path, "/run/yipd/yip.sock");
        }
        other => panic!("{other:?}"),
    }
    assert!(trust.check_peer(p, None).is_err());
    assert_eq!(trust.uids(), [0, 990]);
    assert_eq!(trust.clone().with_uid(990).uids(), [0, 990]);
}

/// The happy path checks the real peer: the stand-in runs as the test
/// user, whom `me()` trusts, and root alone does not.
#[tokio::test]
async fn the_live_peer_credential_is_checked() {
    let (_d, path) = sock();
    serve(&path, vec![vec![Expect("hello"), Send(hello_ok())]]);
    assert!(client(&path).connect().await.is_ok());
    assert_eq!(client(&path).trust(), &me());
}

#[test]
fn the_daemon_uid_comes_from_the_environment() {
    std::env::set_var(DAEMON_UID_ENV, "977");
    assert!(DaemonTrust::from_env().admits(977));
    assert!(DaemonTrust::default().admits(0));
    std::env::set_var(DAEMON_UID_ENV, "not a number");
    assert_eq!(DaemonTrust::from_env(), DaemonTrust::root_only());
    std::env::remove_var(DAEMON_UID_ENV);
    assert!(!DaemonTrust::from_env().admits(977));
}

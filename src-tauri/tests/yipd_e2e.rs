//! The desktop app against a stock `yipd` built from yip main (#52).
//!
//! `scripts/netns-yipd-e2e.sh` starts two `yipd` in network namespaces,
//! passes traffic between them, and runs these tests (with `--ignored`) as
//! the invoking unprivileged user, whose group it gives the read role.
//! They are ignored by default, so `cargo test` stays hermetic, and they
//! fail rather than skip when run without the script's environment.
//!
//! What they prove: the desktop app's control link to a stock yipd (attach,
//! status, peers, telemetry, roles, restart, detach). The tunnel and its
//! handshake are yipd's; the script checks traffic across it with ping.

#![cfg(unix)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use yip_app::commands::AppState;
use yip_core::control::{ControlClient, ControlCmd, ControlError, ControlTier, LinkUpdate};
use yip_core::ipc::IpcClient;
use yip_core::profile::ProfileStore;
use yip_core::storage::InMemoryStore;
use yip_core::telemetry::TelemetryEngine;
use yip_core::tunnel::TunnelState;

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).map(PathBuf::from)
}

fn app(socket: &std::path::Path, dir: &tempfile::TempDir) -> AppState {
    AppState::new(
        // Default trust: the socket must be served by root, as yipd is here.
        IpcClient::new(socket),
        ProfileStore::new(dir.path().join("profiles.json")),
        TelemetryEngine::new(30),
        Arc::new(InMemoryStore::new()),
    )
}

async fn wait_for(state: &AppState, want: &str, secs: u64) {
    for _ in 0..secs * 20 {
        if state.tunnel_state().as_str() == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never reached {want}; at {:?}", state.tunnel_state());
}

/// Connects, shows the node and its peer with traffic on it, streams
/// telemetry, rides out a yipd restart, and detaches.
#[tokio::test]
#[ignore = "needs two stock yipd: run scripts/netns-yipd-e2e.sh"]
async fn desktop_attaches_to_a_stock_yipd_and_sees_traffic() {
    let socket =
        env_path("YIP_E2E_SOCKET").expect("YIP_E2E_SOCKET (run scripts/netns-yipd-e2e.sh)");
    let peer_addr = std::env::var("YIP_E2E_PEER_ADDR").expect("YIP_E2E_PEER_ADDR");

    // The typed client, with the default trust (root): the real check.
    let client = ControlClient::new(&socket);
    let node = client.status().await.expect("status");
    assert_eq!(node.peers_count, 1, "{node:?}");
    assert_eq!(node.device, "yip0");
    let peers = client.list_peers().await.expect("list_peers");
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].node_addr.to_string(), peer_addr);
    assert!(
        peers[0].tx_bytes > 0 && peers[0].rx_bytes > 0,
        "the script's pings crossed the tunnel: {:?}",
        peers[0]
    );

    // This user holds the read role (its group owns the socket): commands
    // above it are refused with the role they need.
    let err = client
        .request(&ControlCmd::TriggerRekey {
            peer: peer_addr.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.needed_role(), Some(ControlTier::Admin), "{err}");
    let err = client
        .request(&ControlCmd::GetCryptoStatus { peer: None })
        .await
        .unwrap_err();
    assert_eq!(err.needed_role(), Some(ControlTier::Operate), "{err}");
    assert!(err.to_string().contains("yip-operators"), "{err}");

    // The desktop app.
    let dir = tempfile::tempdir().unwrap();
    let state = app(&socket, &dir);
    let frames = Arc::new(AtomicUsize::new(0));
    let busy_frames = Arc::new(AtomicUsize::new(0));
    let (f, b) = (Arc::clone(&frames), Arc::clone(&busy_frames));
    state.set_link_sink(Arc::new(move |u| {
        if let LinkUpdate::Telemetry(frame, _) = u {
            f.fetch_add(1, Ordering::SeqCst);
            if frame.snapshot.traffic.rx_bytes > 0 && frame.snapshot.traffic.tx_bytes > 0 {
                b.fetch_add(1, Ordering::SeqCst);
            }
        }
    }));
    state.connect_profile_inner("e2e").await.expect("connect");
    wait_for(&state, "connected", 10).await;
    let status = state.get_status_inner().await.unwrap();
    assert!(status.connected);
    assert_eq!(status.overlay_ip.as_deref(), Some(node.node_addr.as_str()));
    for _ in 0..100 {
        if busy_frames.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        busy_frames.load(Ordering::SeqCst) > 0,
        "a telemetry frame with traffic ({} frames)",
        frames.load(Ordering::SeqCst)
    );

    // yipd restarts under the app: Reconnecting, then Connected again.
    if let Some(flag) = env_path("YIP_E2E_RESTART_FLAG") {
        std::fs::write(&flag, "connected").unwrap();
        wait_for(&state, "reconnecting", 60).await;
        wait_for(&state, "connected", 60).await;
    }

    state.disconnect_inner().await.unwrap();
    assert_eq!(state.tunnel_state(), TunnelState::Disconnected);
    assert!(!state.get_status_inner().await.unwrap().connected);
}

/// A socket this user may not open: a typed error, and the app shows how
/// to fix it.
#[tokio::test]
#[ignore = "needs a stock yipd: run scripts/netns-yipd-e2e.sh"]
async fn a_user_outside_the_group_is_told_to_join_it() {
    let socket = env_path("YIP_E2E_DENIED_SOCKET")
        .expect("YIP_E2E_DENIED_SOCKET (run scripts/netns-yipd-e2e.sh)");
    let err = ControlClient::new(&socket).status().await.unwrap_err();
    assert!(
        matches!(err, ControlError::PermissionDenied { .. }),
        "{err:?}"
    );

    let dir = tempfile::tempdir().unwrap();
    let state = app(&socket, &dir);
    assert!(state.connect_profile_inner("e2e").await.is_err());
    wait_for(&state, "error", 10).await;
    match state.tunnel_state() {
        TunnelState::Error(msg) => {
            assert!(msg.contains("usermod -aG yip"), "{msg}");
        }
        other => panic!("{other:?}"),
    }
}

//! Mock yipd daemon UNIX domain socket service for local testing and UI development.
//!
//! Run with:
//!   cargo run -p yip-core --example mock_yipd
//!
//! The app only trusts a control socket served by root (or
//! `$YIP_DAEMON_UID`), so point it at the mock with
//!   YIP_SOCKET=~/.yip/yipd.sock YIP_DAEMON_UID=$(id -u)

use std::path::PathBuf;
use yip_core::mock::MockYipd;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let socket_path = std::env::var("YIP_SOCKET")
        .or_else(|_| std::env::var("YIPD_SOCKET"))
        .unwrap_or_else(|_| {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
            format!("{home}/.yip/yipd.sock")
        });

    let path = PathBuf::from(&socket_path);
    println!(
        "\x1b[38;2;255;102;0m[yip mock-daemon]\x1b[0m Binding to UNIX domain socket: {}",
        path.display()
    );

    let _mock = MockYipd::bind(&path).await?;
    println!("\x1b[38;2;0;255;136m[yip mock-daemon]\x1b[0m Mock daemon is ready and listening for connections.");
    println!("\x1b[90mPress Ctrl+C to shut down.\x1b[0m");

    tokio::signal::ctrl_c().await?;
    println!("\n\x1b[38;2;255;102;0m[yip mock-daemon]\x1b[0m Shutting down mock daemon...");
    let _ = std::fs::remove_file(&path);
    Ok(())
}

#![deny(unsafe_code)]

//! In-app user-space SOCKS5 and HTTP proxy forwarder for mobile environments.
//!
//! Provides transparent TCP proxying without requiring system-level VPN entitlements
//! (e.g. iOS NetworkExtension packet-tunnel-provider), enabling seamless connectivity
//! across personal development accounts and unprivileged sandboxes.

use crate::errors::YipError;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// SOCKS5 protocol constants (RFC 1928)
pub const SOCKS5_VERSION: u8 = 0x05;
pub const SOCKS5_AUTH_NONE: u8 = 0x00;
pub const SOCKS5_AUTH_NO_ACCEPTABLE: u8 = 0xFF;

pub const SOCKS5_CMD_CONNECT: u8 = 0x01;
pub const SOCKS5_REP_SUCCESS: u8 = 0x00;
pub const SOCKS5_REP_FAILURE: u8 = 0x01;
pub const SOCKS5_REP_CONN_REFUSED: u8 = 0x05;
pub const SOCKS5_REP_CMD_UNSUPPORTED: u8 = 0x07;
pub const SOCKS5_REP_ADDR_UNSUPPORTED: u8 = 0x08;

pub const SOCKS5_ATYP_IPV4: u8 = 0x01;
pub const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
pub const SOCKS5_ATYP_IPV6: u8 = 0x04;

pub const DEFAULT_PROXY_PORT: u16 = 1080;

/// Atomic metrics for user-space proxy traffic accounting.
#[derive(Default, Debug)]
pub struct ProxyStats {
    pub active_connections: AtomicUsize,
    pub total_connections: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
}

/// In-app user-space SOCKS5 & HTTP forwarder instance.
pub struct UserSpaceProxy {
    port: u16,
    bound_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    is_running: Arc<AtomicBool>,
    stats: Arc<ProxyStats>,
}

impl UserSpaceProxy {
    /// Spawns a new in-app proxy listener on 127.0.0.1:<port>.
    /// If port is 0, the operating system assigns an available ephemeral port.
    pub async fn start(port: u16) -> Result<Self, YipError> {
        let bind_addr = SocketAddr::from(([127, 0, 0, 1], port));
        let listener = TcpListener::bind(bind_addr).await.map_err(|e| {
            YipError::Io(format!("Failed to bind proxy listener on {bind_addr}: {e}"))
        })?;

        let local_addr = listener
            .local_addr()
            .map_err(|e| YipError::Io(format!("Failed to query local proxy address: {e}")))?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let is_running = Arc::new(AtomicBool::new(true));
        let stats = Arc::new(ProxyStats::default());

        let is_running_clone = Arc::clone(&is_running);
        let stats_clone = Arc::clone(&stats);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _client_addr)) => {
                                stats_clone.active_connections.fetch_add(1, Ordering::Relaxed);
                                stats_clone.total_connections.fetch_add(1, Ordering::Relaxed);
                                let stats_conn = Arc::clone(&stats_clone);

                                tokio::spawn(async move {
                                    if let Err(e) = Self::handle_connection(stream).await {
                                        let _ = e; // Connection ended or failed
                                    }
                                    stats_conn.active_connections.fetch_sub(1, Ordering::Relaxed);
                                });
                            }
                            Err(_e) => {
                                break;
                            }
                        }
                    }
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
            is_running_clone.store(false, Ordering::Release);
        });

        Ok(Self {
            port: local_addr.port(),
            bound_addr: local_addr,
            shutdown_tx,
            is_running,
            stats,
        })
    }

    /// Stops the in-app proxy listener and closes active sessions.
    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
        self.is_running.store(false, Ordering::Release);
    }

    /// Returns whether the proxy is currently listening.
    pub fn is_running(&self) -> bool {
        self.is_running.load(Ordering::Acquire)
    }

    /// Returns the local socket address the proxy is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    /// Returns the bound TCP port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns snapshot of proxy traffic stats.
    pub fn stats(&self) -> (usize, u64, u64, u64) {
        (
            self.stats.active_connections.load(Ordering::Relaxed),
            self.stats.total_connections.load(Ordering::Relaxed),
            self.stats.rx_bytes.load(Ordering::Relaxed),
            self.stats.tx_bytes.load(Ordering::Relaxed),
        )
    }

    /// Handles an incoming client stream by detecting either SOCKS5 or HTTP CONNECT protocol.
    async fn handle_connection(client: TcpStream) -> Result<(), YipError> {
        let mut peek_buf = [0u8; 8];
        let n = client
            .peek(&mut peek_buf)
            .await
            .map_err(|e| YipError::Io(format!("peek failed: {e}")))?;

        if n == 0 {
            return Ok(());
        }

        if peek_buf[0] == SOCKS5_VERSION {
            Self::handle_socks5(client).await
        } else if &peek_buf[..n.min(8)] == b"CONNECT "
            || peek_buf.starts_with(b"GET ")
            || peek_buf.starts_with(b"POST ")
        {
            Self::handle_http(client).await
        } else {
            Err(YipError::Io(
                "Unsupported proxy protocol: not SOCKS5 or HTTP".to_string(),
            ))
        }
    }

    /// Negotiates SOCKS5 handshake, establishes upstream connection, and proxies bidirectional traffic.
    async fn handle_socks5(mut client: TcpStream) -> Result<(), YipError> {
        let mut ver_nmethods = [0u8; 2];
        client
            .read_exact(&mut ver_nmethods)
            .await
            .map_err(|e| YipError::Io(format!("SOCKS5 version read error: {e}")))?;

        if ver_nmethods[0] != SOCKS5_VERSION {
            return Err(YipError::Io(format!(
                "Invalid SOCKS version: 0x{:02x}",
                ver_nmethods[0]
            )));
        }

        let nmethods = ver_nmethods[1] as usize;
        let mut methods = vec![0u8; nmethods];
        client
            .read_exact(&mut methods)
            .await
            .map_err(|e| YipError::Io(format!("SOCKS5 methods read error: {e}")))?;

        if !methods.contains(&SOCKS5_AUTH_NONE) {
            client
                .write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPTABLE])
                .await
                .map_err(|e| YipError::Io(format!("SOCKS5 auth rejection write: {e}")))?;
            return Err(YipError::Io(
                "No acceptable authentication method".to_string(),
            ));
        }

        // Grant access without authentication
        client
            .write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NONE])
            .await
            .map_err(|e| YipError::Io(format!("SOCKS5 auth response write: {e}")))?;

        // Read SOCKS5 request: VER, CMD, RSV, ATYP
        let mut req_header = [0u8; 4];
        client
            .read_exact(&mut req_header)
            .await
            .map_err(|e| YipError::Io(format!("SOCKS5 request header read: {e}")))?;

        if req_header[0] != SOCKS5_VERSION {
            return Err(YipError::Io("Invalid request SOCKS version".to_string()));
        }

        if req_header[1] != SOCKS5_CMD_CONNECT {
            client
                .write_all(&[
                    SOCKS5_VERSION,
                    SOCKS5_REP_CMD_UNSUPPORTED,
                    0x00,
                    SOCKS5_ATYP_IPV4,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                ])
                .await
                .map_err(|e| YipError::Io(format!("SOCKS5 cmd unsupported write: {e}")))?;
            return Err(YipError::Io(format!(
                "Unsupported SOCKS5 command: 0x{:02x}",
                req_header[1]
            )));
        }

        let atyp = req_header[3];
        let (target_host, target_port) = match atyp {
            SOCKS5_ATYP_IPV4 => {
                let mut ip_bytes = [0u8; 4];
                client
                    .read_exact(&mut ip_bytes)
                    .await
                    .map_err(|e| YipError::Io(format!("IPv4 read error: {e}")))?;
                let port = client
                    .read_u16()
                    .await
                    .map_err(|e| YipError::Io(format!("Port read error: {e}")))?;
                (Ipv4Addr::from(ip_bytes).to_string(), port)
            }
            SOCKS5_ATYP_DOMAIN => {
                let domain_len = client
                    .read_u8()
                    .await
                    .map_err(|e| YipError::Io(format!("Domain len read error: {e}")))?
                    as usize;
                let mut domain_bytes = vec![0u8; domain_len];
                client
                    .read_exact(&mut domain_bytes)
                    .await
                    .map_err(|e| YipError::Io(format!("Domain bytes read error: {e}")))?;
                let port = client
                    .read_u16()
                    .await
                    .map_err(|e| YipError::Io(format!("Port read error: {e}")))?;
                let domain_str = String::from_utf8(domain_bytes)
                    .map_err(|e| YipError::Io(format!("Invalid domain UTF-8: {e}")))?;
                (domain_str, port)
            }
            SOCKS5_ATYP_IPV6 => {
                let mut ip_bytes = [0u8; 16];
                client
                    .read_exact(&mut ip_bytes)
                    .await
                    .map_err(|e| YipError::Io(format!("IPv6 read error: {e}")))?;
                let port = client
                    .read_u16()
                    .await
                    .map_err(|e| YipError::Io(format!("Port read error: {e}")))?;
                (Ipv6Addr::from(ip_bytes).to_string(), port)
            }
            _ => {
                client
                    .write_all(&[
                        SOCKS5_VERSION,
                        SOCKS5_REP_ADDR_UNSUPPORTED,
                        0x00,
                        SOCKS5_ATYP_IPV4,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ])
                    .await
                    .map_err(|e| YipError::Io(format!("SOCKS5 addr unsupported write: {e}")))?;
                return Err(YipError::Io(format!(
                    "Unsupported address type: 0x{:02x}",
                    atyp
                )));
            }
        };

        let target_endpoint = format!("{target_host}:{target_port}");
        let mut upstream = match TcpStream::connect(&target_endpoint).await {
            Ok(s) => s,
            Err(e) => {
                client
                    .write_all(&[
                        SOCKS5_VERSION,
                        SOCKS5_REP_CONN_REFUSED,
                        0x00,
                        SOCKS5_ATYP_IPV4,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ])
                    .await
                    .map_err(|write_err| {
                        YipError::Io(format!("Failed to write error reply: {write_err}"))
                    })?;
                return Err(YipError::Io(format!(
                    "Failed to connect upstream to {target_endpoint}: {e}"
                )));
            }
        };

        // Success reply
        client
            .write_all(&[
                SOCKS5_VERSION,
                SOCKS5_REP_SUCCESS,
                0x00,
                SOCKS5_ATYP_IPV4,
                127,
                0,
                0,
                1,
                (target_port >> 8) as u8,
                (target_port & 0xFF) as u8,
            ])
            .await
            .map_err(|e| YipError::Io(format!("SOCKS5 success reply write error: {e}")))?;

        // Bi-directional tunnel stream
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        Ok(())
    }

    /// Handles HTTP CONNECT tunneling requests (RFC 9110).
    async fn handle_http(mut client: TcpStream) -> Result<(), YipError> {
        let mut buf = Vec::with_capacity(1024);
        let mut line_buf = [0u8; 1];

        // Read request line until \r\n
        while buf.len() < 2048 {
            let n = client
                .read(&mut line_buf)
                .await
                .map_err(|e| YipError::Io(format!("HTTP read error: {e}")))?;
            if n == 0 {
                return Err(YipError::Io("HTTP request EOF".to_string()));
            }
            buf.push(line_buf[0]);
            if buf.ends_with(b"\r\n\r\n") || (buf.ends_with(b"\n\n")) {
                break;
            }
        }

        let request_str = String::from_utf8_lossy(&buf);
        let first_line = request_str
            .lines()
            .next()
            .ok_or_else(|| YipError::Io("Empty HTTP request".to_string()))?;

        let parts: Vec<&str> = first_line.split_whitespace().collect();
        if parts.len() < 2 || parts[0] != "CONNECT" {
            // Write 405 Method Not Allowed
            let response = b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n";
            let _ = client.write_all(response).await;
            return Err(YipError::Io(format!(
                "Unsupported HTTP method: {}",
                parts.first().unwrap_or(&"")
            )));
        }

        let target_endpoint = parts[1];
        let mut upstream = match TcpStream::connect(target_endpoint).await {
            Ok(s) => s,
            Err(e) => {
                let response = b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
                let _ = client.write_all(response).await;
                return Err(YipError::Io(format!(
                    "Failed to connect upstream to {target_endpoint}: {e}"
                )));
            }
        };

        // 200 Connection Established
        let ok_reply = b"HTTP/1.1 200 Connection Established\r\n\r\n";
        client
            .write_all(ok_reply)
            .await
            .map_err(|e| YipError::Io(format!("Failed to write HTTP 200 reply: {e}")))?;

        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_userspace_proxy_start_stop() {
        let proxy = UserSpaceProxy::start(0)
            .await
            .expect("start proxy on ephemeral port");
        assert!(proxy.is_running());
        assert!(proxy.port() > 0);

        proxy.stop();
        // Give event loop brief moment to exit
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!proxy.is_running());
    }

    #[tokio::test]
    async fn test_userspace_socks5_echo_roundtrip() {
        // 1. Start echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = stream.read(&mut buf).await {
                    let mut reply = b"ACK: ".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = stream.write_all(&reply).await;
                }
            }
        });

        // 2. Start proxy
        let proxy = UserSpaceProxy::start(0).await.unwrap();
        let proxy_addr = proxy.local_addr();

        // 3. Connect client to proxy
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();

        // Send SOCKS5 greeting
        client
            .write_all(&[SOCKS5_VERSION, 1, SOCKS5_AUTH_NONE])
            .await
            .unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [SOCKS5_VERSION, SOCKS5_AUTH_NONE]);

        // Send CONNECT request for echo_addr
        let ip_bytes = match echo_addr.ip() {
            std::net::IpAddr::V4(v4) => v4.octets(),
            _ => panic!("Expected IPv4"),
        };
        let req = vec![
            SOCKS5_VERSION,
            SOCKS5_CMD_CONNECT,
            0x00,
            SOCKS5_ATYP_IPV4,
            ip_bytes[0],
            ip_bytes[1],
            ip_bytes[2],
            ip_bytes[3],
            (echo_addr.port() >> 8) as u8,
            (echo_addr.port() & 0xFF) as u8,
        ];
        client.write_all(&req).await.unwrap();

        let mut conn_reply = [0u8; 10];
        client.read_exact(&mut conn_reply).await.unwrap();
        assert_eq!(conn_reply[0], SOCKS5_VERSION);
        assert_eq!(conn_reply[1], SOCKS5_REP_SUCCESS);

        // Send echo payload
        client.write_all(b"hello-proxy").await.unwrap();
        let mut response = [0u8; 16];
        let n = client.read(&mut response).await.unwrap();
        assert_eq!(&response[..n], b"ACK: hello-proxy");

        proxy.stop();
    }

    #[tokio::test]
    async fn test_userspace_http_connect_roundtrip() {
        // 1. Start echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = stream.read(&mut buf).await {
                    let mut reply = b"HTTP-ACK: ".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = stream.write_all(&reply).await;
                }
            }
        });

        // 2. Start proxy
        let proxy = UserSpaceProxy::start(0).await.unwrap();
        let proxy_addr = proxy.local_addr();

        // 3. Connect client using HTTP CONNECT
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            echo_addr.port(),
            echo_addr.port()
        );
        client.write_all(connect_req.as_bytes()).await.unwrap();

        let mut resp_buf = [0u8; 39];
        client.read_exact(&mut resp_buf).await.unwrap();
        assert_eq!(&resp_buf, b"HTTP/1.1 200 Connection Established\r\n\r\n");

        // Send payload through tunnel
        client.write_all(b"test-stream").await.unwrap();
        let mut response = [0u8; 21];
        let n = client.read(&mut response).await.unwrap();
        assert_eq!(&response[..n], b"HTTP-ACK: test-stream");

        proxy.stop();
    }
}

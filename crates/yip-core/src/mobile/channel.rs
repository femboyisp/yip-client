#![allow(unsafe_code)]

//! Asynchronous packet channel abstractions and socket protection hooks for mobile tunnels.

use crate::errors::YipError;
use std::sync::Arc;

#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(unix)]
use tokio::io::unix::AsyncFd;

/// Callback for socket protection against VPN routing loops (e.g. Android VpnService.protect).
pub type SocketProtectCallback = Arc<dyn Fn(i32) -> bool + Send + Sync>;

/// Hook to protect transport sockets from being routed back into the VPN interface.
#[derive(Clone, Default)]
pub struct EgressProtector {
    callback: Option<SocketProtectCallback>,
}

impl EgressProtector {
    /// Creates a new EgressProtector with an optional protection callback.
    pub fn new(cb: Option<SocketProtectCallback>) -> Self {
        Self { callback: cb }
    }

    /// Protects a raw socket file descriptor. Returns true on success or if no callback is set.
    pub fn protect(&self, fd: i32) -> bool {
        if let Some(ref cb) = self.callback {
            cb(fd)
        } else {
            true
        }
    }
}

impl std::fmt::Debug for EgressProtector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressProtector")
            .field("has_callback", &self.callback.is_some())
            .finish()
    }
}

/// Asynchronous channel for reading and writing raw IP packets across the mobile TUN boundary.
#[async_trait::async_trait]
pub trait PacketChannel: Send + 'static {
    /// Reads a single IP packet into `buf`. Returns the number of bytes read.
    async fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, YipError>;

    /// Writes a single IP packet from `buf` to the channel.
    async fn write_packet(&mut self, buf: &[u8]) -> Result<(), YipError>;
}

/// In-memory mock packet channel for testing tunnel engines without OS TUN descriptors.
pub struct MockPacketChannel {
    pub inbound_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    pub inbound_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    pub outbound_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    pub outbound_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
}

/// Controller handle for injecting and capturing packets in tests when `MockPacketChannel` is moved.
pub struct MockPacketController {
    pub inbound_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    pub outbound_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
}

impl MockPacketController {
    /// Injects a synthetic IP packet destined for the tunnel engine.
    pub async fn send_inbound(&self, packet: &[u8]) -> Result<(), YipError> {
        self.inbound_tx
            .send(packet.to_vec())
            .await
            .map_err(|e| YipError::Io(format!("failed to send inbound packet: {e}")))
    }

    /// Receives a packet written by the tunnel engine.
    pub async fn recv_outbound(&mut self) -> Result<Vec<u8>, YipError> {
        self.outbound_rx
            .recv()
            .await
            .ok_or_else(|| YipError::Io("mock outbound channel closed".to_string()))
    }
}

impl MockPacketChannel {
    /// Creates a new MockPacketChannel with the specified buffer capacity.
    pub fn new(capacity: usize) -> Self {
        let (inbound_tx, inbound_rx) = tokio::sync::mpsc::channel(capacity);
        let (outbound_tx, outbound_rx) = tokio::sync::mpsc::channel(capacity);
        Self {
            inbound_tx,
            inbound_rx,
            outbound_tx,
            outbound_rx,
        }
    }

    /// Splits into the PacketChannel endpoint and external test harness controller.
    pub fn pair(capacity: usize) -> (Self, MockPacketController) {
        let (inbound_tx, inbound_rx) = tokio::sync::mpsc::channel(capacity);
        let (outbound_tx, outbound_rx) = tokio::sync::mpsc::channel(capacity);
        let (dummy_tx, _) = tokio::sync::mpsc::channel(1);
        let (_, dummy_rx) = tokio::sync::mpsc::channel(1);
        let channel = Self {
            inbound_tx: dummy_tx,
            inbound_rx,
            outbound_tx,
            outbound_rx: dummy_rx,
        };
        let controller = MockPacketController {
            inbound_tx,
            outbound_rx,
        };
        (channel, controller)
    }

    /// Injects a synthetic packet into the channel for `read_packet` to consume.
    pub async fn inject_packet(&self, packet: &[u8]) -> Result<(), YipError> {
        self.inbound_tx
            .send(packet.to_vec())
            .await
            .map_err(|e| YipError::Io(format!("failed to inject mock packet: {e}")))
    }

    /// Captures a packet written to the channel via `write_packet`.
    pub async fn capture_packet(&mut self) -> Result<Vec<u8>, YipError> {
        self.outbound_rx
            .recv()
            .await
            .ok_or_else(|| YipError::Io("mock outbound channel closed".to_string()))
    }
}

#[async_trait::async_trait]
impl PacketChannel for MockPacketChannel {
    async fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, YipError> {
        match self.inbound_rx.recv().await {
            Some(pkt) => {
                if pkt.len() > buf.len() {
                    return Err(YipError::Io(format!(
                        "packet size {} exceeds buffer size {}",
                        pkt.len(),
                        buf.len()
                    )));
                }
                buf[..pkt.len()].copy_from_slice(&pkt);
                Ok(pkt.len())
            }
            None => Ok(0),
        }
    }

    async fn write_packet(&mut self, buf: &[u8]) -> Result<(), YipError> {
        self.outbound_tx
            .send(buf.to_vec())
            .await
            .map_err(|e| YipError::Io(format!("mock outbound channel closed: {e}")))
    }
}

/// Bounded in-memory packet channel connecting the asynchronous tunnel engine
/// with an external synchronous or non-blocking packet controller (e.g. Apple NetworkExtension).
pub struct BufferPacketChannel {
    inbound_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    outbound_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
}

/// Controller handle for injecting inbound IP packets and polling outbound decrypted packets.
pub struct BufferPacketController {
    inbound_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    outbound_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
}

impl std::fmt::Debug for BufferPacketChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BufferPacketChannel").finish()
    }
}

impl std::fmt::Debug for BufferPacketController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BufferPacketController").finish()
    }
}

impl BufferPacketChannel {
    /// Creates a paired channel and controller with the specified bounded capacity.
    pub fn pair(capacity: usize) -> (Self, BufferPacketController) {
        let (inbound_tx, inbound_rx) = tokio::sync::mpsc::channel(capacity);
        let (outbound_tx, outbound_rx) = tokio::sync::mpsc::channel(capacity);
        let channel = Self {
            inbound_rx,
            outbound_tx,
        };
        let controller = BufferPacketController {
            inbound_tx,
            outbound_rx,
        };
        (channel, controller)
    }
}

#[async_trait::async_trait]
impl PacketChannel for BufferPacketChannel {
    async fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, YipError> {
        match self.inbound_rx.recv().await {
            Some(pkt) => {
                if pkt.len() > buf.len() {
                    return Err(YipError::Io(format!(
                        "packet size {} exceeds buffer size {}",
                        pkt.len(),
                        buf.len()
                    )));
                }
                buf[..pkt.len()].copy_from_slice(&pkt);
                Ok(pkt.len())
            }
            None => Ok(0),
        }
    }

    async fn write_packet(&mut self, buf: &[u8]) -> Result<(), YipError> {
        self.outbound_tx
            .send(buf.to_vec())
            .await
            .map_err(|e| YipError::Io(format!("buffer outbound channel closed: {e}")))
    }
}

impl BufferPacketController {
    /// Injects an inbound raw IP packet into the channel for the tunnel engine to encrypt and route.
    /// Fails with YipError::Io if the queue is full or closed.
    pub fn feed_inbound(&self, packet: Vec<u8>) -> Result<(), YipError> {
        self.inbound_tx.try_send(packet).map_err(|e| match e {
            tokio::sync::mpsc::error::TrySendError::Full(_) => {
                YipError::Io("inbound packet buffer is full".to_string())
            }
            tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                YipError::Io("inbound packet channel is closed".to_string())
            }
        })
    }

    /// Polls for an outbound decrypted packet produced by the tunnel engine.
    /// Returns Ok(Some(bytes_copied)) if a packet was read into `buf`.
    /// Returns Ok(None) if no packet is currently available (empty queue).
    /// Returns Err(YipError::Io) if the packet exceeds `buf.len()` or the channel is disconnected.
    pub fn poll_outbound(&mut self, buf: &mut [u8]) -> Result<Option<usize>, YipError> {
        match self.outbound_rx.try_recv() {
            Ok(packet) => {
                if packet.len() > buf.len() {
                    return Err(YipError::Io(format!(
                        "packet size {} exceeds buffer size {}",
                        packet.len(),
                        buf.len()
                    )));
                }
                buf[..packet.len()].copy_from_slice(&packet);
                Ok(Some(packet.len()))
            }
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => Err(YipError::Io(
                "outbound packet channel disconnected".to_string(),
            )),
        }
    }
}

#[cfg(unix)]
/// Packet channel backed by a raw Unix file descriptor (e.g. Linux TUN or Android ParcelFileDescriptor).
pub struct FdPacketChannel {
    async_fd: AsyncFd<OwnedFd>,
}

#[cfg(unix)]
impl FdPacketChannel {
    /// Creates an FdPacketChannel from an owned file descriptor.
    /// Sets the file descriptor to non-blocking mode and registers it with the Tokio event loop.
    pub fn from_owned_fd(fd: OwnedFd) -> Result<Self, YipError> {
        let raw_fd = fd.as_raw_fd();
        Self::set_nonblocking(raw_fd)?;
        // Safety: fd was verified non-blocking via set_nonblocking above and OwnedFd ensures exclusive ownership.
        let async_fd = unsafe { AsyncFd::register(fd) }
            .map_err(|e| YipError::Io(format!("failed to register fd with tokio reactor: {e}")))?;
        Ok(Self { async_fd })
    }

    /// Creates an FdPacketChannel from a raw file descriptor.
    ///
    /// # Safety
    /// The caller must ensure that `raw_fd` is a valid, open file descriptor,
    /// and that ownership of the descriptor is transferred to this `FdPacketChannel`.
    pub unsafe fn from_raw_fd(raw_fd: RawFd) -> Result<Self, YipError> {
        if raw_fd < 0 {
            return Err(YipError::Io(format!(
                "invalid raw file descriptor: {raw_fd}"
            )));
        }
        let owned_fd = OwnedFd::from_raw_fd(raw_fd);
        Self::from_owned_fd(owned_fd)
    }

    /// Creates an FdPacketChannel from a raw file descriptor (convenience wrapper).
    ///
    /// # Safety
    /// The caller must ensure that `raw_fd` is a valid, open file descriptor.
    pub unsafe fn new(raw_fd: RawFd) -> Result<Self, YipError> {
        Self::from_raw_fd(raw_fd)
    }

    fn set_nonblocking(raw_fd: RawFd) -> Result<(), YipError> {
        let flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(YipError::Io(format!(
                "fcntl(F_GETFL) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        if (flags & libc::O_NONBLOCK) == 0 {
            let res = unsafe { libc::fcntl(raw_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
            if res < 0 {
                return Err(YipError::Io(format!(
                    "fcntl(F_SETFL, O_NONBLOCK) failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
        }
        Ok(())
    }

    /// Returns the underlying raw file descriptor.
    pub fn as_raw_fd(&self) -> RawFd {
        self.async_fd.get_ref().as_raw_fd()
    }

    /// Consumes the channel and returns the underlying `OwnedFd`.
    pub fn into_inner(self) -> OwnedFd {
        self.async_fd.into_inner()
    }
}

#[cfg(unix)]
#[async_trait::async_trait]
impl PacketChannel for FdPacketChannel {
    async fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, YipError> {
        loop {
            let mut guard = self
                .async_fd
                .readable()
                .await
                .map_err(|e| YipError::Io(format!("AsyncFd readable error: {e}")))?;

            match guard.try_io(|inner| {
                let n = unsafe {
                    libc::read(
                        inner.as_raw_fd(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::WouldBlock {
                        return Err(err);
                    }
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::WouldBlock,
                            "interrupted",
                        ));
                    }
                    Err(err)
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(res) => {
                    let bytes_read =
                        res.map_err(|e| YipError::Io(format!("read_packet error: {e}")))?;
                    return Ok(bytes_read);
                }
                Err(_would_block) => continue,
            }
        }
    }

    async fn write_packet(&mut self, buf: &[u8]) -> Result<(), YipError> {
        loop {
            let mut guard = self
                .async_fd
                .writable()
                .await
                .map_err(|e| YipError::Io(format!("AsyncFd writable error: {e}")))?;

            match guard.try_io(|inner| {
                let n = unsafe {
                    libc::write(
                        inner.as_raw_fd(),
                        buf.as_ptr() as *const libc::c_void,
                        buf.len(),
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::WouldBlock {
                        return Err(err);
                    }
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::WouldBlock,
                            "interrupted",
                        ));
                    }
                    Err(err)
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(res) => {
                    let written =
                        res.map_err(|e| YipError::Io(format!("write_packet error: {e}")))?;
                    if written != buf.len() {
                        return Err(YipError::Io(format!(
                            "partial packet write on TUN device: wrote {written} of {} bytes",
                            buf.len()
                        )));
                    }
                    return Ok(());
                }
                Err(_would_block) => continue,
            }
        }
    }
}

#[cfg(not(unix))]
/// Stub for non-unix platforms where raw file descriptor channels are unsupported.
pub struct FdPacketChannel;

#![deny(unsafe_code)]

//! The L3 packet device a client-side data plane reads and writes.
//!
//! Implementations in this crate:
//!
//! * [`LinuxTun`] (Linux): a TUN interface from `yip-device`, the same
//!   code `yipd` uses.
//! * [`WintunDevice`] (Windows): a Wintun adapter session, with
//!   `wintun.dll` checked as [`crate::wintun_dll`] requires.
//! * [`PacketChannelDevice`]: any [`PacketChannel`], the seam the mobile
//!   platforms plug into.
//!
//! On the desktop the app does not run a data plane: `yipd` owns the
//! tunnel device and the app only talks to it over the control socket
//! ([`crate::control`]). These devices are for clients that do run one.
//!
//! **Out of scope here (femboyisp/yip-client#52, mobile):** the Apple
//! `NEPacketTunnelFlow` and Android `VpnService` file-descriptor devices.
//! They will implement [`PacketChannel`] in the platform bridges and reach
//! this trait through [`PacketChannelDevice`].

use crate::errors::YipError;
use crate::mobile::channel::PacketChannel;
use async_trait::async_trait;

/// A platform's L3 packet device: one IP packet per read or write.
#[async_trait]
pub trait TunnelDevice: Send {
    /// Human-readable device or backend identifier (e.g., `"tun0"`, `"wintun"`, `"utun"`, `"android-fd"`).
    fn name(&self) -> &str;

    /// Configured L3 MTU in bytes.
    fn mtu(&self) -> u16;

    /// Reads one inbound L3 IP packet from the OS tunnel interface into `buf`.
    async fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, YipError>;

    /// Writes one outbound/decrypted L3 IP packet to the OS tunnel interface.
    async fn write_packet(&mut self, pkt: &[u8]) -> Result<usize, YipError>;
}

/// Adapts any [`PacketChannel`] (Android `FdPacketChannel`, Apple `BufferPacketChannel`,
/// or `MockPacketChannel`) to the unified [`TunnelDevice`] trait.
pub struct PacketChannelDevice {
    name: String,
    mtu: u16,
    channel: Box<dyn PacketChannel>,
}

impl PacketChannelDevice {
    pub fn new(name: impl Into<String>, mtu: u16, channel: Box<dyn PacketChannel>) -> Self {
        Self {
            name: name.into(),
            mtu,
            channel,
        }
    }

    pub fn into_inner(self) -> Box<dyn PacketChannel> {
        self.channel
    }
}

#[async_trait]
impl TunnelDevice for PacketChannelDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    async fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, YipError> {
        self.channel.read_packet(buf).await
    }

    async fn write_packet(&mut self, pkt: &[u8]) -> Result<usize, YipError> {
        self.channel.write_packet(pkt).await.map(|()| pkt.len())
    }
}

/// A Linux TUN interface (`/dev/net/tun`, `IFF_TUN | IFF_NO_PI`) driven
/// through tokio's reactor. Creating one needs `CAP_NET_ADMIN`.
#[cfg(target_os = "linux")]
pub struct LinuxTun {
    fd: tokio::io::unix::AsyncFd<yip_device::TunTap>,
    name: String,
    mtu: u16,
}

#[cfg(target_os = "linux")]
impl std::fmt::Debug for LinuxTun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxTun")
            .field("name", &self.name)
            .field("mtu", &self.mtu)
            .finish()
    }
}

#[cfg(target_os = "linux")]
impl LinuxTun {
    /// Create (or attach to) TUN interface `name`, bring it up, and set its
    /// MTU. Must be called inside a tokio runtime.
    pub fn create(name: &str, mtu: u16) -> Result<Self, YipError> {
        use yip_device::{DeviceKind, TunTap};
        let err = |e: yip_device::DeviceError| YipError::Io(format!("TUN {name}: {e}"));
        let tun = TunTap::create(name, DeviceKind::Tun, false).map_err(err)?;
        tun.set_nonblocking().map_err(err)?;
        tun.set_mtu(u32::from(mtu)).map_err(err)?;
        let name = tun.name().to_string();
        // SAFETY: `TunTap` owns its descriptor (a `File`) and returns that
        // same fd from `as_raw_fd` until it is dropped, which is all
        // `register` asks; the `AsyncFd` owns the `TunTap` from here on.
        #[allow(unsafe_code)]
        let fd = unsafe { tokio::io::unix::AsyncFd::register(tun) }
            .map_err(|e| YipError::Io(format!("TUN {name}: {e}")))?;
        Ok(Self { fd, name, mtu })
    }
}

#[cfg(target_os = "linux")]
#[async_trait]
impl TunnelDevice for LinuxTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    async fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, YipError> {
        use yip_device::Device;
        loop {
            let mut guard = self.fd.readable_mut().await?;
            match guard.try_io(|tun| tun.get_mut().read_frame(buf)) {
                Ok(r) => return Ok(r?),
                Err(_would_block) => continue,
            }
        }
    }

    async fn write_packet(&mut self, pkt: &[u8]) -> Result<usize, YipError> {
        use yip_device::Device;
        loop {
            let mut guard = self.fd.writable_mut().await?;
            match guard.try_io(|tun| tun.get_mut().write_frame(pkt)) {
                Ok(r) => return Ok(r?),
                Err(_would_block) => continue,
            }
        }
    }
}

/// A Wintun adapter session on Windows.
///
/// `wintun.dll` is loaded only as [`crate::wintun_dll`] allows: from an
/// absolute local path (next to this executable by default), in an
/// administrators-only directory, signed by WireGuard LLC, with its own
/// imports from System32. Opening an adapter needs Administrator rights.
#[cfg(windows)]
pub struct WintunDevice {
    session: std::sync::Arc<wintun::Session>,
    name: String,
    mtu: u16,
    /// A receive a cancelled read started: the next read takes its packet,
    /// so cancelling a read never drops one.
    pending: Option<tokio::task::JoinHandle<Result<Vec<u8>, String>>>,
}

#[cfg(windows)]
impl std::fmt::Debug for WintunDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WintunDevice")
            .field("name", &self.name)
            .field("mtu", &self.mtu)
            .finish()
    }
}

#[cfg(windows)]
impl WintunDevice {
    /// Open adapter `name` (creating it if missing) and start a session,
    /// with the `wintun.dll` at `dll`, or next to this executable.
    pub fn open(dll: Option<&std::path::Path>, name: &str, mtu: u16) -> Result<Self, YipError> {
        let (lib, _path) = crate::wintun_dll::load_wintun(dll)
            .map_err(|e| YipError::Io(format!("wintun.dll: {e}")))?;
        let err = |e: wintun::Error| YipError::Io(format!("Wintun {name}: {e}"));
        let adapter = match wintun::Adapter::open(&lib, name) {
            Ok(a) => a,
            Err(_) => wintun::Adapter::create(&lib, name, "yip", None).map_err(err)?,
        };
        let session = std::sync::Arc::new(
            adapter
                .start_session(wintun::MAX_RING_CAPACITY)
                .map_err(err)?,
        );
        Ok(Self {
            session,
            name: name.to_string(),
            mtu,
            pending: None,
        })
    }
}

#[cfg(windows)]
impl Drop for WintunDevice {
    fn drop(&mut self) {
        // Wakes a reader blocked in receive_blocking.
        let _ = self.session.shutdown();
    }
}

#[cfg(windows)]
#[async_trait]
impl TunnelDevice for WintunDevice {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    async fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, YipError> {
        let session = std::sync::Arc::clone(&self.session);
        let receive = self.pending.get_or_insert_with(|| {
            tokio::task::spawn_blocking(move || {
                session
                    .receive_blocking()
                    .map(|p| p.bytes().to_vec())
                    .map_err(|e| e.to_string())
            })
        });
        // If this read is cancelled here, `pending` keeps the receive.
        let done = receive.await;
        self.pending = None;
        let pkt = done
            .map_err(|e| YipError::Io(format!("Wintun reader: {e}")))?
            .map_err(|e| YipError::Io(format!("Wintun receive: {e}")))?;
        packet_into(&pkt, buf)
    }

    async fn write_packet(&mut self, pkt: &[u8]) -> Result<usize, YipError> {
        let len = u16::try_from(pkt.len())
            .map_err(|_| YipError::Io(format!("packet of {} bytes is too big", pkt.len())))?;
        let mut out = self
            .session
            .allocate_send_packet(len)
            .map_err(|e| YipError::Io(format!("Wintun send: {e}")))?;
        out.bytes_mut().copy_from_slice(pkt);
        self.session.send_packet(out);
        Ok(pkt.len())
    }
}

/// Copy `pkt` into `buf`, refusing (not truncating) a packet that does
/// not fit.
#[cfg_attr(not(windows), allow(dead_code))]
fn packet_into(pkt: &[u8], buf: &mut [u8]) -> Result<usize, YipError> {
    let Some(dst) = buf.get_mut(..pkt.len()) else {
        return Err(YipError::Io(format!(
            "a {}-byte packet does not fit the {}-byte buffer",
            pkt.len(),
            buf.len()
        )));
    };
    dst.copy_from_slice(pkt);
    Ok(pkt.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mobile::channel::MockPacketChannel;

    #[tokio::test]
    async fn test_packet_channel_device_roundtrip() {
        let (channel, mut controller) = MockPacketChannel::pair(8);
        let mut dev = PacketChannelDevice::new("android-fd", 1380, Box::new(channel));
        assert_eq!(dev.name(), "android-fd");
        assert_eq!(dev.mtu(), 1380);

        let pkt = vec![0x60, 0x00, 0x00, 0x00];
        controller.send_inbound(&pkt).await.unwrap();
        let mut buf = [0u8; 64];
        let n = dev.read_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &pkt[..]);

        let written = dev.write_packet(b"reply").await.unwrap();
        assert_eq!(written, 5);
        assert_eq!(controller.recv_outbound().await.unwrap(), b"reply");
    }

    /// Creating a TUN needs CAP_NET_ADMIN, so this is ignored by default;
    /// `scripts/netns-yipd-e2e.sh` runs it with `--ignored` under
    /// `unshare -rn`.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "needs CAP_NET_ADMIN: run by scripts/netns-yipd-e2e.sh"]
    async fn test_linux_tun_carries_packets() {
        let mut tun = LinuxTun::create("yipct%d", 1380).expect("create a TUN");
        assert!(tun.name().starts_with("yipct"), "{}", tun.name());
        assert_eq!(tun.mtu(), 1380);
        assert!(format!("{tun:?}").contains("LinuxTun"));
        // An IPv6 packet with no route back is accepted by the device.
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x60;
        assert_eq!(tun.write_packet(&pkt).await.unwrap(), 40);
    }

    #[test]
    fn a_packet_that_does_not_fit_is_refused_not_truncated() {
        let mut buf = [0u8; 4];
        assert_eq!(packet_into(b"abcd", &mut buf).unwrap(), 4);
        assert_eq!(&buf, b"abcd");
        let err = packet_into(b"abcde", &mut buf).unwrap_err();
        assert!(err.to_string().contains("5-byte packet"), "{err}");
    }
}

#![deny(unsafe_code)]

//! Cross-platform tunnel device abstraction covering Linux TUN, Wintun,
//! Apple `NEPacketTunnelFlow`, and Android `VpnService` file descriptors.

use crate::errors::YipError;
use crate::mobile::channel::PacketChannel;
use async_trait::async_trait;

/// Platform-agnostic L3 packet device interface.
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
}

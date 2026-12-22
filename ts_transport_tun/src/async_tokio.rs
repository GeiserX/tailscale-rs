use core::fmt;
use std::io::{self, ErrorKind};

use bytes::BytesMut;
use ts_hexdump::{AsHexExt, Case};
use ts_packet::PacketMut;
use tun_rs::{AsyncDevice, DeviceBuilder};

use crate::Error;

/// Asynchronous TUN transport exposed as a network interface on the local machine.
pub struct AsyncTunTransport {
    /// The `tun-rs` device managing the TUN network interface.
    device: AsyncDevice,
    mtu: usize,
}

impl fmt::Debug for AsyncTunTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncTunTransport")
            .field("device", &self.device.name())
            .finish()
    }
}

impl AsyncTunTransport {
    /// Create a new async TUN transport on the local machine. Requires root permissions to call.
    pub fn new(config: &crate::Config) -> Result<Self, Error> {
        let mtu = config.mtu.get();

        // Single-queue, no GRO/GSO offload: correct for the overlay data path; multi-queue is a throughput optimization we have not needed.
        let mut builder = DeviceBuilder::new().mtu(mtu);
        if let Some(name) = requested_name(&config.name, cfg!(target_os = "macos")) {
            builder = builder.name(name);
        }

        let configured = match config.prefix {
            ipnet::IpNet::V4(v4net) => builder.ipv4(v4net.addr(), v4net.prefix_len(), None),
            ipnet::IpNet::V6(v6net) => builder.ipv6(v6net.addr(), v6net.prefix_len()),
        };

        let tun = match configured.build_async() {
            Ok(d) => d,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                return Err(Error::RootUserRequired);
            }
            Err(e) => return Err(Error::from(e)),
        };

        Ok(Self {
            device: tun,
            mtu: mtu as _,
        })
    }

    /// Reports the name of the TUN device.
    pub fn name(&self) -> String {
        self.device
            .name()
            .unwrap_or_else(|_| "<unnamed tun device>".to_string())
    }

    async fn recv_many(&self) -> impl Iterator<Item = Result<PacketMut, Error>> {
        let ready = self.device.readable().await;
        recv_batch(ready, self.mtu, |buf| self.device.try_recv(buf))
    }
}

/// The interface name to ask the OS for, or `None` to let it choose. On macOS a bare `utun` means
/// the next free number (wireguard-go `tun/tun_darwin.go`, `CreateTUN`); `tun-rs` refuses it.
fn requested_name(name: &str, macos: bool) -> Option<&str> {
    (!(macos && name == "utun")).then_some(name)
}

// The pump collects the whole batch before handling any packet. Hand it a finite
// batch even if the kernel queue never empties, as in Go v1.106.0 net/tstun/wrap.go:876-908
// and wireguard-go device/send.go:365-367,404-424. Use its ceiling (conn/conn.go:20).
const MAX_BATCH: usize = 128;

fn recv_batch(
    ready: io::Result<()>,
    mtu: usize,
    mut try_recv: impl FnMut(&mut [u8]) -> io::Result<usize>,
) -> impl Iterator<Item = Result<PacketMut, Error>> {
    // Only a successful packet permits another read in this batch. In particular,
    // return a device error once instead of collecting the same error forever.
    let mut next_read = Some(ready);
    core::iter::from_fn(move || {
        let ready = next_read.take()?;
        if let Err(e) = ready {
            return Some(Err(e.into()));
        }
        // The read slice needs MTU bytes of length, not just capacity.
        let mut packet = BytesMut::zeroed(mtu);
        match try_recv(&mut packet[..]) {
            Ok(0) => None,
            Ok(n) => {
                next_read = Some(Ok(()));
                packet.truncate(n);
                Some(Ok(packet.into()))
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => None,
            Err(e) => Some(Err(e.into())),
        }
    })
    .take(MAX_BATCH)
}

impl ts_transport::OverlayTransport for AsyncTunTransport {
    type Error = Error;

    async fn recv(&self) -> impl IntoIterator<Item = Result<PacketMut, Self::Error>> {
        self.recv_many().await
    }

    async fn send<Iter>(&self, packets: Iter) -> Result<(), Self::Error>
    where
        Iter: IntoIterator<Item = PacketMut> + Send,
        Iter::IntoIter: Send,
    {
        for packet in packets {
            let bytes_sent = self.device.send(packet.as_ref()).await?;

            tracing::trace!(
                transport = self.name(),
                "sent {bytes_sent}-byte packet:\n{}",
                packet
                    .iter()
                    .hexdump(Case::Upper)
                    .flatten()
                    .collect::<String>()
            );
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_utun_lets_macos_choose_the_number() {
        assert_eq!(requested_name("utun", true), None);
        assert_eq!(requested_name("utun7", true), Some("utun7"));
        assert_eq!(requested_name("tailscale0", true), Some("tailscale0"));
        assert_eq!(requested_name("utun", false), Some("utun"));
    }

    #[test]
    fn busy_device_hands_off_packets_before_it_drains() {
        // The pump collects each batch before it can answer even the first DNS query.
        let packets = 0..2 * MAX_BATCH + 3;
        let mut pending = packets.clone();
        let mut read = |buf: &mut [u8]| {
            assert_eq!(buf.len(), 1280);
            let id = pending.next().ok_or(ErrorKind::WouldBlock)?.to_be_bytes();
            buf[..id.len()].copy_from_slice(&id);
            Ok(id.len())
        };
        let mut expected_ids = packets;
        for expected in [MAX_BATCH, MAX_BATCH, 3] {
            let batch: Vec<_> = recv_batch(Ok(()), 1280, &mut read).collect();
            assert_eq!(batch.len(), expected);
            for packet in batch {
                let id = expected_ids.next().unwrap();
                assert_eq!(packet.unwrap().as_ref(), id.to_be_bytes());
            }
        }
        assert_eq!(expected_ids.next(), None);
    }

    #[test]
    fn read_error_ends_the_batch() {
        let mut reads = 0;
        let mut batch = recv_batch(Ok(()), 1280, |_| {
            reads += 1;
            match reads {
                1 => Ok(1),
                2 => Err(ErrorKind::BrokenPipe.into()),
                _ => panic!("retried a failed read in the same batch"),
            }
        });
        assert!(batch.next().unwrap().is_ok());
        assert!(batch.next().unwrap().is_err());
        assert!(batch.next().is_none());
    }

    #[test]
    fn readiness_error_never_touches_the_device() {
        let mut batch = recv_batch(Err(ErrorKind::BrokenPipe.into()), 1280, |_| {
            panic!("read after failed readiness")
        });
        assert!(batch.next().unwrap().is_err());
        assert!(batch.next().is_none());
    }
}

//! Which tailnet peer is behind a connection this node proxied to a local backend (Go
//! `proxymap.Mapper`, `proxymap/proxymap.go`).
//!
//! A backend that a peer reaches through a raw TCP forward sees a connection from this host, so the
//! source address it can ask WhoIs about is a local `ip:port`, not the peer's. The forwarder
//! registers that local address with the peer's tailnet IP for as long as it splices the
//! connection, and [`Runtime::whois`](crate::Runtime::whois) falls back to it.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use crate::{peer_tracker::Whois, status::WhoIs};

/// How long [`ProxyMapper::whois_ip_port`] waits before each look (Go `whoIsSleeps`,
/// `proxymap/proxymap.go:80-86`). The backend can accept a connection, and ask who opened it,
/// before the forwarder that dialled it has registered its local address.
const WHOIS_SLEEPS: [Duration; 5] = [
    Duration::ZERO,
    Duration::from_millis(10),
    Duration::from_millis(20),
    Duration::from_millis(50),
    Duration::from_millis(100),
];

/// The protocol of the connection a WhoIs asks about (the `proto` of Go `LocalClient.WhoIsProto`).
///
/// A TCP connection and a UDP socket can have the same local `ip:port` and belong to different
/// peers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WhoIsProto {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// A connection as its local backend sees it (Go `mappingKey`, `proxymap/proxymap.go:47-50`).
type Key = (WhoIsProto, SocketAddr);

/// The live proxied connections, from the protocol and the local address each one was dialled from
/// to the tailnet IP it is proxied for. Clones share one table.
#[derive(Clone, Debug, Default)]
pub(crate) struct ProxyMapper(Arc<Mutex<HashMap<Key, IpAddr>>>);

/// Another live connection already holds the local address.
#[derive(Debug, thiserror::Error)]
#[error("proxied {0:?} connection from {1} is already registered")]
pub(crate) struct AlreadyRegistered(WhoIsProto, SocketAddr);

/// A registration in a [`ProxyMapper`], removed on drop (Go `UnregisterIPPortIdentity`).
#[must_use = "dropping the registration removes it"]
#[derive(Debug)]
pub(crate) struct Registration {
    mapper: ProxyMapper,
    key: Key,
}

impl ProxyMapper {
    /// Register the connection dialled from `local` as proxied for the peer at `peer` (Go
    /// `RegisterIPPortIdentity`, `proxymap/proxymap.go:62-71`). An address that is already
    /// registered keeps its first owner and is an error, so one peer is never named for another.
    pub(crate) fn register(
        &self,
        proto: WhoIsProto,
        local: SocketAddr,
        peer: IpAddr,
    ) -> Result<Registration, AlreadyRegistered> {
        use std::collections::hash_map::Entry;

        let key = (proto, canonical(local));
        match self.lock().entry(key) {
            Entry::Occupied(_) => return Err(AlreadyRegistered(key.0, key.1)),
            Entry::Vacant(slot) => slot.insert(peer),
        };
        Ok(Registration {
            mapper: self.clone(),
            key,
        })
    }

    /// The tailnet IP the connection from `local` is proxied for (Go `WhoIsIPPort`,
    /// `proxymap/proxymap.go:92-110`). An address that is not registered is looked up again for
    /// up to 180 ms, see [`WHOIS_SLEEPS`].
    pub(crate) async fn whois_ip_port(
        &self,
        proto: WhoIsProto,
        local: SocketAddr,
    ) -> Option<IpAddr> {
        let key = (proto, canonical(local));
        for wait in WHOIS_SLEEPS {
            tokio::time::sleep(wait).await;
            if let Some(peer) = self.lock().get(&key).copied() {
                return Some(peer);
            }
        }
        None
    }

    /// The node behind `addr`: the owner of its IP, else the peer a proxied connection from it
    /// belongs to (Go `LocalBackend.WhoIs`, `ipn/ipnlocal/local.go:1815-1843`). As in Go, port 0
    /// names no connection and is not looked up, and without a `proto` TCP is tried before UDP.
    /// `lookup` asks the peer tracker.
    pub(crate) async fn whois<F>(
        &self,
        lookup: impl Fn(Whois) -> F,
        proto: Option<WhoIsProto>,
        addr: SocketAddr,
    ) -> Result<Option<WhoIs>, crate::Error>
    where
        F: Future<Output = Result<Option<WhoIs>, crate::Error>>,
    {
        let owner = lookup(Whois { addr }).await?;
        if owner.is_some() || addr.port() == 0 {
            return Ok(owner);
        }
        let mut peer = None;
        for proto in proto.map_or(vec![WhoIsProto::Tcp, WhoIsProto::Udp], |proto| vec![proto]) {
            peer = self.whois_ip_port(proto, addr).await;
            if peer.is_some() {
                break;
            }
        }
        let Some(peer) = peer else {
            return Ok(None);
        };
        let addr = SocketAddr::new(peer, 0);
        lookup(Whois { addr }).await
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Key, IpAddr>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.mapper.lock().remove(&self.key);
    }
}

/// `addr` with an IPv4-mapped IPv6 address unmapped, and no IPv6 flow label or scope: the
/// `ip:port` both ends of a connection agree on.
fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

#[cfg(test)]
mod tests {
    use super::{WhoIsProto::*, *};

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn a_registration_answers_until_it_is_dropped() {
        let mapper = ProxyMapper::default();
        let held = mapper
            .register(Tcp, addr("127.0.0.1:5000"), ip("100.64.0.7"))
            .unwrap();
        assert_eq!(
            mapper.whois_ip_port(Tcp, addr("127.0.0.1:5000")).await,
            Some(ip("100.64.0.7"))
        );
        assert_eq!(
            mapper
                .whois_ip_port(Tcp, addr("[::ffff:127.0.0.1]:5000"))
                .await,
            Some(ip("100.64.0.7")),
            "a dual-stack backend sees the mapped form"
        );
        assert_eq!(
            mapper.whois_ip_port(Tcp, addr("127.0.0.1:5001")).await,
            None
        );
        drop(held);
        assert_eq!(
            mapper.whois_ip_port(Tcp, addr("127.0.0.1:5000")).await,
            None
        );
        assert!(mapper.lock().is_empty());
    }

    /// Go refuses the second registration (`proxymap/proxymap.go:66-68`): answering with either
    /// peer could name the wrong one.
    #[tokio::test(start_paused = true)]
    async fn a_held_address_keeps_its_first_owner() {
        let mapper = ProxyMapper::default();
        let local = addr("127.0.0.1:5000");
        let held = mapper.register(Tcp, local, ip("100.64.0.7")).unwrap();
        assert!(mapper.register(Tcp, local, ip("100.64.0.8")).is_err());
        assert_eq!(
            mapper.whois_ip_port(Tcp, local).await,
            Some(ip("100.64.0.7"))
        );
        drop(held);
        let _next = mapper.register(Tcp, local, ip("100.64.0.8")).unwrap();
        assert_eq!(
            mapper.whois_ip_port(Tcp, local).await,
            Some(ip("100.64.0.8"))
        );
    }

    /// A UDP socket on the port of a TCP connection is another caller (Go `mappingKey`).
    #[tokio::test(start_paused = true)]
    async fn tcp_and_udp_on_one_port_are_two_callers() {
        let mapper = ProxyMapper::default();
        let local = addr("127.0.0.1:5000");
        let tcp = mapper.register(Tcp, local, ip("100.64.0.7")).unwrap();
        assert_eq!(mapper.whois_ip_port(Udp, local).await, None);
        let _udp = mapper.register(Udp, local, ip("100.64.0.8")).unwrap();
        assert_eq!(
            mapper.whois_ip_port(Tcp, local).await,
            Some(ip("100.64.0.7"))
        );
        assert_eq!(
            mapper.whois_ip_port(Udp, local).await,
            Some(ip("100.64.0.8"))
        );
        drop(tcp);
        assert_eq!(mapper.whois_ip_port(Tcp, local).await, None);
        assert!(mapper.whois_ip_port(Udp, local).await.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_lookup_waits_for_a_registration_that_is_about_to_land() {
        let mapper = ProxyMapper::default();
        let local = addr("127.0.0.1:5000");
        let late = async {
            tokio::time::sleep(Duration::from_millis(60)).await;
            mapper.register(Tcp, local, ip("100.64.0.7")).unwrap()
        };
        let (found, _held) = tokio::join!(mapper.whois_ip_port(Tcp, local), late);
        assert_eq!(found, Some(ip("100.64.0.7")));
    }
}

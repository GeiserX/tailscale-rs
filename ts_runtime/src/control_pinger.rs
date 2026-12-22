//! The runtime's [`ts_control::Pinger`]: it runs the disco, TSMP, ICMP and PeerAPI pings control
//! asks for in a `PingRequest`, as Go's `LocalBackend.Ping` does for `controlclient`
//! (`ipn/ipnlocal/local.go:5046-5081`).

use core::{net::IpAddr, time::Duration};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, Ordering},
};

use kameo::actor::WeakActorRef;
use netstack::CreateSocket;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use ts_control::{Node, PingResult, PingType};

use crate::{
    control_runner::{self, ControlRunner},
    dataplane::{self, DataplaneActor},
    direct::{self, DirectManager},
    multiderp::{self, Multiderp},
    netstack_actor::{self, NetstackActor},
    peer_tracker::{self, PeerTracker},
};

/// The upper bound on one ping. The control client also bounds the call to 10 s
/// (`direct.go:1826`); this is the per-path timeout handed to the disco and ICMP senders, and the
/// PeerAPI client's own timeout (`local.go:5088`).
const PING_TIMEOUT: Duration = Duration::from_secs(10);

/// Most bytes of a PeerAPI response head read before giving up on it.
const MAX_PEERAPI_HEAD: usize = 8 * 1024;

/// Go's answer for an address that no node holds or routes (`wgengine/userspace.go:1287`).
const NO_MATCHING_PEER: &str = "no matching peer";

/// Go's answer when this node has no address of the target's family
/// (`wgengine/userspace.go:1326`).
const NO_ADDRESS_OF_FAMILY: &str = "no self address matching address family";

/// Why a ping has no result.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PingError {
    /// The ping was sent, or was about to be, and no reply came within the timeout.
    #[error("ping timed out")]
    Timeout,
    /// No reply came within the timeout, and as the ping started the peer had no known UDP
    /// endpoint, no peer relay and no DERP region to send to. A path found later during the ping
    /// does not change the reason. A peer whose DERP region is known counts as having a path, also
    /// when that relay cannot be reached.
    #[error("no path to the peer")]
    NoPath,
    /// No peer holds or routes the address.
    #[error("no matching peer")]
    NoMatchingPeer,
    /// This node has received no netmap yet: it still connects, or waits for a login or an
    /// approval. The device state says which.
    #[error("the node is not running")]
    NotRunning,
    /// The node stopped before the ping ended.
    #[error("ping cancelled: the node stopped")]
    Cancelled,
    /// The destination is an IPv6 address, and IPv6 is off or this node has no IPv6 address.
    #[error("this node has no IPv6 address to ping from")]
    Ipv6Unsupported,
    /// Another reason, in words.
    #[error("{0}")]
    Other(String),
}

impl From<String> for PingError {
    fn from(reason: String) -> Self {
        Self::Other(reason)
    }
}

impl From<&str> for PingError {
    fn from(reason: &str) -> Self {
        Self::Other(reason.into())
    }
}

/// The round-trip time of an ICMP ping to `dst`, or the reason that Go's answer gives in
/// [`PingResult::err`].
pub(crate) fn echo_latency(dst: IpAddr, res: PingResult) -> Result<Duration, PingError> {
    match res.err.as_str() {
        "" => Ok(Duration::from_secs_f64(res.latency_seconds)),
        NO_MATCHING_PEER => Err(PingError::NoMatchingPeer),
        NO_ADDRESS_OF_FAMILY if dst.is_ipv6() => Err(PingError::Ipv6Unsupported),
        _ => Err(PingError::Other(res.err)),
    }
}

/// Runs control's pings against the live runtime. Every actor is held weakly: the pinger lives in
/// the control runner's config, so a strong reference would keep the actors alive past shutdown.
#[derive(Clone)]
pub(crate) struct ControlPinger {
    pub(crate) peer_tracker: WeakActorRef<PeerTracker>,
    pub(crate) dataplane: WeakActorRef<DataplaneActor>,
    pub(crate) direct: WeakActorRef<DirectManager>,
    pub(crate) multiderp: WeakActorRef<Multiderp>,
    /// `None` in TUN mode, which has no application netstack.
    pub(crate) netstack: Option<WeakActorRef<NetstackActor>>,
    /// The control runner, set once it is spawned (it is spawned with this pinger in its config).
    pub(crate) control: Arc<OnceLock<WeakActorRef<ControlRunner>>>,
    /// Whether IPv6 tailnet addresses are in use (`Env::tailnet_ipv6`).
    pub(crate) enable_ipv6: bool,
    /// Active OS TUN interface identity (name + OS index) in TUN mode (`Env::tun_iface`). Used to
    /// bind PeerAPI ping sockets strictly to our TUN interface (fail-closed when absent, unbindable,
    /// or when the interface index no longer matches).
    pub(crate) tun_iface: tokio::sync::watch::Receiver<Option<crate::env::TunInterface>>,
    #[cfg(test)]
    pub(crate) test_self_node: Option<Node>,
}

/// How a ping target resolved: Go `userspaceEngine.peerForIP` (`wgengine/userspace.go:1282-1297`).
pub(crate) enum Target {
    /// One of this node's own addresses.
    SelfNode,
    /// The peer that holds the address (or routes it as a subnet router / exit node).
    Peer(Box<Node>),
    /// No node holds it.
    None,
}

/// Shared ping target resolver for both control pings and `Device::ping_disco` (Go
/// `LocalBackend.PeerForIP`, `ipn/ipnlocal/resolve.go:164-197`, and `userspaceEngine.Ping`,
/// `wgengine/userspace.go:1284-1296`).
///
/// Checks `own` FIRST so an active exit node's `/0` route never matches this node's own tailnet
/// IP, then direct tailnet peer IPs, then LPM lookup over the live outbound route table (which
/// already excludes expired and unreachable peers via `Node::routes_to_install`).
pub(crate) async fn resolve_ping_target(
    own: Option<&Node>,
    peer_tracker: &kameo::actor::ActorRef<PeerTracker>,
    dataplane: &WeakActorRef<DataplaneActor>,
    ip: IpAddr,
) -> Result<Target, String> {
    if is_own_address(own, ip) {
        return Ok(Target::SelfNode);
    }
    if let Some(node) = peer_tracker
        .ask(peer_tracker::PeerByTailnetIp { ip })
        .await
        .map_err(|e| format!("peer lookup: {e}"))?
    {
        return Ok(Target::Peer(Box::new(node)));
    }
    let Some(dataplane) = dataplane.upgrade() else {
        return Ok(Target::None);
    };
    let Some(peer_id) = dataplane
        .ask(dataplane::OutboundPeerForIp { ip })
        .await
        .map_err(|e| format!("route lookup: {e}"))?
    else {
        return Ok(Target::None);
    };
    let Some(node) = peer_tracker
        .ask(peer_tracker::PeerById { id: peer_id })
        .await
        .map_err(|e| format!("peer lookup: {e}"))?
    else {
        return Ok(Target::None);
    };
    Ok(Target::Peer(Box::new(node)))
}

impl ControlPinger {
    async fn self_node(&self) -> Result<Option<Node>, String> {
        #[cfg(test)]
        if let Some(own) = &self.test_self_node {
            return Ok(Some(own.clone()));
        }
        let control = self
            .control
            .get()
            .and_then(WeakActorRef::upgrade)
            .ok_or("control runner gone")?;
        // Use `WatchSelfNode` (a synchronous subscribe with no spawned waiter) so dropping this
        // future on caller timeout immediately cancels any wait for the first self node.
        let mut rx = control
            .ask(control_runner::WatchSelfNode)
            .await
            .map_err(|e| format!("self node: {e}"))?;
        Ok(rx
            .wait_for(|n| n.is_some())
            .await
            .ok()
            .and_then(|n| n.clone()))
    }

    /// Look up the peer that directly owns Tailscale IP `ip` (Go `NodeByAddr`,
    /// `ipn/ipnlocal/local.go:5090-5096`, used by PeerAPI ping).
    async fn peer_by_tailnet_ip(&self, ip: IpAddr) -> Result<Option<Node>, String> {
        let peer_tracker = self.peer_tracker.upgrade().ok_or("peer tracker gone")?;
        peer_tracker
            .ask(peer_tracker::PeerByTailnetIp { ip })
            .await
            .map_err(|e| format!("peer lookup: {e}"))
    }

    /// Look up the peer responsible for `ip`: first by its Tailscale IP, then by LPM over the
    /// live outbound route table for subnet-routed and exit-node addresses (Go
    /// `LocalBackend.PeerForIP`, `ipn/ipnlocal/resolve.go:164-197`, called by
    /// `userspaceEngine.peerForIP`, `wgengine/userspace.go:1470-1478`).
    #[cfg(test)]
    async fn peer(&self, ip: IpAddr) -> Result<Option<Node>, String> {
        let peer_tracker = self.peer_tracker.upgrade().ok_or("peer tracker gone")?;
        match resolve_ping_target(None, &peer_tracker, &self.dataplane, ip).await? {
            Target::Peer(node) => Ok(Some(*node)),
            Target::SelfNode | Target::None => Ok(None),
        }
    }

    async fn target(&self, ip: IpAddr) -> Result<Target, String> {
        let own = self.self_node().await?;
        let peer_tracker = self.peer_tracker.upgrade().ok_or("peer tracker gone")?;
        resolve_ping_target(own.as_ref(), &peer_tracker, &self.dataplane, ip).await
    }

    pub(crate) async fn ping_with_timeout(
        &self,
        ip: IpAddr,
        ping_type: PingType,
        timeout: Duration,
    ) -> Result<PingResult, PingError> {
        // Tells a peer that did not answer from one with no path as the ping starts.
        let no_path = AtomicBool::new(false);
        // The caller's timeout covers the entire ping operation, including waiting for self
        // node and peer/route lookup.
        let res = tokio::time::timeout(timeout, async {
            if ping_type == PingType::PeerApi {
                return self.ping_peer_api(ip, timeout).await;
            }
            let target = self.target(ip).await?;
            if let Target::Peer(peer) = &target {
                no_path.store(!self.has_path(peer).await, Ordering::Relaxed);
            }
            self.ping_target(ip, ping_type, target, timeout).await
        })
        .await
        .unwrap_or(Err(PingError::Timeout));
        match res {
            Err(PingError::Timeout) if no_path.load(Ordering::Relaxed) => Err(PingError::NoPath),
            res => res,
        }
    }

    /// The DERP region that reaches `peer`: its home, or else one it was last heard on.
    async fn derp_region(&self, peer: &Node) -> Option<ts_derp::RegionId> {
        if peer.derp_region.is_some() {
            return peer.derp_region;
        }
        let node = peer.node_key;
        self.multiderp
            .upgrade()?
            .ask(multiderp::RegionForNode { node })
            .await
            .ok()
            .flatten()
    }

    /// Whether a packet for `peer` has anywhere to go. A peer without a disco key is not judged.
    async fn has_path(&self, peer: &Node) -> bool {
        let Some(disco) = peer.disco_key else {
            return true;
        };
        if self.derp_region(peer).await.is_some() {
            return true;
        }
        let Some(direct) = self.direct.upgrade() else {
            return false;
        };
        let sock = direct.ask(direct::SockHandle).await.ok().flatten();
        sock.is_some_and(|sock| {
            sock.best_addr(&disco).is_some()
                || sock.has_trusted_peer_relay(&disco)
                || !sock.candidate_addrs(&disco).is_empty()
        })
    }

    /// Whether a disco ping to `ip` gets a pong within `timeout`, over a direct path, a peer relay
    /// or DERP: what a route check needs to know (Go v1.106.0 `net/routecheck/probe.go:127`, which
    /// pings through `LocalBackend.Ping` too). A ping that was answered here without reaching the
    /// peer, such as one to an expired peer, is not a pong. Go counts such an answer.
    pub(crate) async fn answers(self, ip: IpAddr, timeout: Duration) -> bool {
        self.ping_with_timeout(ip, PingType::Disco, timeout)
            .await
            .is_ok_and(|res| res.err.is_empty())
    }

    async fn ping(&self, ip: IpAddr, ping_type: PingType) -> Result<PingResult, PingError> {
        self.ping_with_timeout(ip, ping_type, PING_TIMEOUT).await
    }

    /// Go `userspaceEngine.Ping` (`wgengine/userspace.go:1282-1308`) once the target is known.
    async fn ping_target(
        &self,
        ip: IpAddr,
        ping_type: PingType,
        target: Target,
        timeout: Duration,
    ) -> Result<PingResult, PingError> {
        let mut res = PingResult {
            ip: ip.to_string(),
            ..Default::default()
        };
        let peer = match target {
            Target::None => {
                res.err = NO_MATCHING_PEER.into();
                return Ok(res);
            }
            Target::SelfNode => {
                res.err = format!("{ip} is local Tailscale IP");
                res.is_local_ip = true;
                return Ok(res);
            }
            Target::Peer(peer) => peer,
        };
        match ping_type {
            PingType::Disco => self.ping_disco(&peer, res, timeout).await,
            PingType::Tsmp => self.ping_tsmp(ip, &peer, res, timeout).await,
            PingType::Icmp => self.ping_icmp(ip, &peer, res, timeout).await,
            other => Err(format!("unsupported ping type {other:?}").into()),
        }
    }

    /// Go `magicsock.Conn.Ping` + `endpoint.discoPing` (`wgengine/magicsock/magicsock.go:1201-1241`,
    /// `wgengine/magicsock/endpoint.go:1049-1102`): when the peer has a trusted direct path, ping
    /// that path only; otherwise ping direct candidates (if any) and DERP in parallel and report
    /// whichever answers first.
    async fn ping_disco(
        &self,
        peer: &Node,
        mut res: PingResult,
        timeout: Duration,
    ) -> Result<PingResult, PingError> {
        if let Some(first) = peer.addresses.first() {
            res.node_ip = first.addr().to_string();
        }
        res.node_name = peer.hostname.clone();
        if peer.expired {
            res.err = "peer's node key has expired".into();
            return Ok(res);
        }
        let Some(disco) = peer.disco_key else {
            res.err = "unknown peer".into();
            return Ok(res);
        };
        let direct = self.direct.upgrade().ok_or("direct manager gone")?;
        let sock = direct
            .ask(direct::SockHandle)
            .await
            .map_err(|e| format!("magicsock: {e}"))?
            .ok_or("local tailscaled stopped")?;

        // Trusted direct path or trusted peer relay: ping via `ping_udp_now` without DERP
        // (Go `endpoint.go:1073-1102`: trusted direct pings only that path; trusted peer relay
        // pings the relay AND all candidate direct paths).
        if sock.best_addr(&disco).is_some() || sock.has_trusted_peer_relay(&disco) {
            let pong = sock
                .ping_udp_now(&disco, timeout)
                .await
                .map_err(|e| format!("disco ping: {e}"))?
                .ok_or(PingError::Timeout)?;
            match pong {
                ts_magicsock::DiscoUdpPong::Direct { endpoint, latency } => {
                    res.latency_seconds = latency.as_secs_f64();
                    res.endpoint = endpoint.to_string();
                }
                ts_magicsock::DiscoUdpPong::PeerRelay {
                    endpoint,
                    vni,
                    latency,
                } => {
                    res.latency_seconds = latency.as_secs_f64();
                    res.peer_relay = format!("{endpoint}:vni:{vni}");
                }
            }
            return Ok(res);
        }

        // Neither direct nor peer relay is trusted: start DERP disco ping (if a region is known)
        // and race with all direct candidates via `ping_udp_now`. Go `endpoint.go:1067-1102`.
        let multiderp = self.multiderp.upgrade();
        let derp_region = self.derp_region(peer).await;

        let derp_waiter = if let (Some(region), Some(md)) = (derp_region, &multiderp) {
            let (wire, waiter) = sock
                .start_derp_ping(&disco, region.0.get())
                .map_err(|e| format!("disco DERP ping: {e}"))?;
            drop(
                md.tell(multiderp::SendDisco {
                    peer: peer.node_key,
                    region,
                    frame: wire,
                })
                .await,
            );
            Some((region, waiter))
        } else {
            None
        };

        let has_direct_candidates = !sock.candidate_addrs(&disco).is_empty();

        enum DiscoOutcome {
            Udp(ts_magicsock::DiscoUdpPong),
            Derp(ts_derp::RegionId, Duration),
        }

        let outcome = match (has_direct_candidates, derp_waiter) {
            (true, Some((region, waiter))) => {
                let direct_fut = async {
                    match sock.ping_udp_now(&disco, timeout).await {
                        Ok(Some(pong)) => Some(DiscoOutcome::Udp(pong)),
                        _ => None,
                    }
                };
                let derp_fut = async {
                    waiter
                        .wait(timeout)
                        .await
                        .map(|rtt| DiscoOutcome::Derp(region, rtt))
                };
                tokio::pin!(direct_fut);
                tokio::pin!(derp_fut);
                tokio::select! {
                    d = &mut direct_fut => match d {
                        Some(win) => Some(win),
                        None => derp_fut.await,
                    },
                    r = &mut derp_fut => match r {
                        Some(win) => Some(win),
                        None => direct_fut.await,
                    },
                }
            }
            (true, None) => sock
                .ping_udp_now(&disco, timeout)
                .await
                .map_err(|e| format!("disco ping: {e}"))?
                .map(DiscoOutcome::Udp),
            (false, Some((region, waiter))) => waiter
                .wait(timeout)
                .await
                .map(|rtt| DiscoOutcome::Derp(region, rtt)),
            (false, None) => return Err(PingError::NoPath),
        };

        match outcome {
            Some(DiscoOutcome::Udp(ts_magicsock::DiscoUdpPong::Direct { endpoint, latency })) => {
                res.latency_seconds = latency.as_secs_f64();
                res.endpoint = endpoint.to_string();
                Ok(res)
            }
            Some(DiscoOutcome::Udp(ts_magicsock::DiscoUdpPong::PeerRelay {
                endpoint,
                vni,
                latency,
            })) => {
                res.latency_seconds = latency.as_secs_f64();
                res.peer_relay = format!("{endpoint}:vni:{vni}");
                Ok(res)
            }
            Some(DiscoOutcome::Derp(region, rtt)) => {
                res.latency_seconds = rtt.as_secs_f64();
                res.derp_region_id = region.0.get();
                if let Some(md) = &multiderp
                    && let Ok(Some(code)) = md.ask(multiderp::RegionCode { id: region }).await
                {
                    res.derp_region_code = code;
                }
                Ok(res)
            }
            None => Err(PingError::Timeout),
        }
    }

    /// Go `userspaceEngine.mySelfIPMatchingFamily` (`wgengine/userspace.go:1310-1327`): return
    /// this node's own single-host address matching `dst`'s IP family (IPv4 or IPv6), respecting
    /// `enable_ipv6`.
    async fn self_ip_matching_family(&self, dst: IpAddr) -> Result<IpAddr, String> {
        if dst.is_ipv6() && !self.enable_ipv6 {
            return Err(NO_ADDRESS_OF_FAMILY.into());
        }
        let Some(own) = self.self_node().await? else {
            return Err("no self node".into());
        };
        if own.addresses.is_empty() {
            return Err("no self address".into());
        }
        own.addresses
            .iter()
            .filter(|p| p.prefix_len() == p.max_prefix_len())
            .map(|p| p.addr())
            .find(|a| a.is_ipv4() == dst.is_ipv4())
            .ok_or_else(|| NO_ADDRESS_OF_FAMILY.into())
    }

    async fn peer_id_for_node(&self, peer: &Node) -> Result<ts_transport::PeerId, String> {
        let tracker = self.peer_tracker.upgrade().ok_or("peer tracker gone")?;
        tracker
            .ask(peer_tracker::PeerIdByControlId { id: peer.id })
            .await
            .map_err(|e| format!("peer id lookup: {e}"))?
            .ok_or_else(|| "unknown peer".into())
    }

    /// Go `userspaceEngine.sendTSMPPing` (`wgengine/userspace.go:1378-1424`): inject a TSMP ping
    /// (IPv4 or IPv6) directly into the dataplane and await the matching TSMP pong.
    async fn ping_tsmp(
        &self,
        ip: IpAddr,
        peer: &Node,
        mut res: PingResult,
        timeout: Duration,
    ) -> Result<PingResult, PingError> {
        let src = match self.self_ip_matching_family(ip).await {
            Ok(src) => src,
            Err(err) => {
                res.err = err;
                return Ok(res);
            }
        };
        let peer_id = self.peer_id_for_node(peer).await?;
        let dataplane = self.dataplane.upgrade().ok_or("dataplane gone")?;
        let mut data = [0u8; ts_packet::tsmp::PING_DATA_LEN];
        rand::fill(&mut data);
        let (waiter,) = dataplane
            .ask(dataplane::RegisterTsmpPing {
                peer_id,
                expected_src: ip,
                expected_dst: src,
                data,
            })
            .await
            .map_err(|e| format!("TSMP waiter: {e}"))?;
        let wire = ts_packet::tsmp::TsmpPing {
            src,
            dst: ip,
            ip_id: 0,
            data,
        }
        .marshal()
        .map_err(|e| format!("TSMP marshal: {e}"))?;
        let start = tokio::time::Instant::now();
        dataplane
            .ask(dataplane::InjectOutbound {
                packet: wire.into(),
            })
            .await
            .map_err(|e| format!("TSMP inject: {e}"))?;
        let pong = waiter.wait(timeout).await.ok_or(PingError::Timeout)?;
        res.latency_seconds = start.elapsed().as_secs_f64();
        res.node_ip = ip.to_string();
        res.node_name = peer.hostname.clone();
        res.peer_api_port = pong.peer_api_port;
        Ok(res)
    }

    /// Go `userspaceEngine.sendICMPEchoRequest` (`wgengine/userspace.go:1329-1376`): inject an
    /// ICMPv4 or ICMPv6 echo request from this node's matching-family address directly into the
    /// dataplane, working in both userspace netstack and TUN modes.
    async fn ping_icmp(
        &self,
        ip: IpAddr,
        peer: &Node,
        mut res: PingResult,
        timeout: Duration,
    ) -> Result<PingResult, PingError> {
        let src = match self.self_ip_matching_family(ip).await {
            Ok(src) => src,
            Err(err) => {
                res.err = err;
                return Ok(res);
            }
        };
        let peer_id = self.peer_id_for_node(peer).await?;
        let dataplane = self.dataplane.upgrade().ok_or("dataplane gone")?;
        let id: u16 = rand::random();
        let seq: u16 = rand::random();
        let mut payload_token = [0u8; 8];
        rand::fill(&mut payload_token);
        let (waiter,) = dataplane
            .ask(dataplane::RegisterIcmpPing {
                peer_id,
                expected_src: ip,
                expected_dst: src,
                id,
                seq,
                payload_token,
            })
            .await
            .map_err(|e| format!("ICMP waiter: {e}"))?;
        let packet = ts_dataplane::build_icmp_echo_request(src, ip, id, seq, &payload_token)
            .ok_or_else(|| NO_ADDRESS_OF_FAMILY.to_string())?;
        let start = tokio::time::Instant::now();
        dataplane
            .ask(dataplane::InjectOutbound { packet })
            .await
            .map_err(|e| format!("ICMP inject: {e}"))?;
        if !waiter.wait(timeout).await {
            return Err(PingError::Timeout);
        }
        res.latency_seconds = start.elapsed().as_secs_f64();
        res.node_ip = ip.to_string();
        res.node_name = peer.hostname.clone();
        Ok(res)
    }

    async fn self_ipv4(&self) -> Result<core::net::Ipv4Addr, String> {
        let control = self
            .control
            .get()
            .and_then(WeakActorRef::upgrade)
            .ok_or("control runner gone")?;
        control
            .ask(control_runner::Ipv4)
            .await
            .map_err(|e| format!("own address: {e}"))?
            .ok_or_else(|| NO_ADDRESS_OF_FAMILY.into())
    }

    /// Go `LocalBackend.Ping` for PeerAPI (`ipn/ipnlocal/local.go:5047-5067,5083-5118`): a `HEAD`
    /// to the peer's PeerAPI base over the tailnet. A failure is reported in the result's `err`,
    /// with the time it took, so control sees it.
    async fn ping_peer_api(&self, ip: IpAddr, timeout: Duration) -> Result<PingResult, PingError> {
        let start = tokio::time::Instant::now();
        let outcome = self.head_peer_api(ip, timeout).await;
        let mut res = PingResult {
            ip: ip.to_string(),
            node_ip: ip.to_string(),
            latency_seconds: start.elapsed().as_secs_f64(),
            ..Default::default()
        };
        match outcome {
            Ok((node, url)) => {
                res.node_name = node.fqdn(true);
                res.peer_api_url = url;
            }
            Err(err) => res.err = err,
        }
        Ok(res)
    }

    /// The peer that answered and the URL it answered at (Go `pingPeerAPI`, which also returns no
    /// URL with an error).
    async fn head_peer_api(&self, ip: IpAddr, timeout: Duration) -> Result<(Node, String), String> {
        let peer = self
            .peer_by_tailnet_ip(ip)
            .await?
            .ok_or_else(|| format!("no peer found with Tailscale IP {ip}"))?;
        if peer.expired {
            return Err("peer's node key has expired".into());
        }
        // Go `peerAPIBase` (`ipn/ipnlocal/peerapi.go:1133-1153`): pick the peer's address of the
        // family we can dial with a matching PeerAPI port. This engine serves and dials PeerAPI
        // over IPv4, so an IPv6 target of a peer that has an IPv4 address and `peerapi_port`
        // dials that IPv4 PeerAPI endpoint.
        let peer_v4 = peer
            .addresses
            .iter()
            .filter(|p| p.prefix_len() == p.max_prefix_len())
            .find_map(|p| match p.addr() {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            })
            .or(match ip {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            });
        let (Some(port), Some(peer_v4)) = (peer.peerapi_port, peer_v4) else {
            return Err(format!("no PeerAPI base found for peer {} ({ip})", peer.id));
        };
        let dst = core::net::SocketAddr::new(peer_v4.into(), port);
        let status = match &self.netstack {
            Some(weak) => {
                // Userspace netstack mode: never fall back to the host TCP stack even if the
                // netstack actor is gone (anti-leak).
                let netstack = weak.upgrade().ok_or("netstack gone")?;
                let (channel,) = netstack
                    .ask(netstack_actor::GetChannel)
                    .await
                    .map_err(|e| e.to_string())?;
                let local = core::net::SocketAddr::new(self.self_ipv4().await?.into(), 0);
                tokio::time::timeout(timeout, async {
                    let mut stream = channel
                        .tcp_connect(local, dst)
                        .await
                        .map_err(|e| format!("dial {dst}: {e:?}"))?;
                    send_head_and_read_status(&mut stream, dst).await
                })
                .await
                .map_err(|_| "context deadline exceeded".to_string())??
            }
            None => {
                // Fail closed: in TUN mode, bind the TCP socket strictly to the live TUN
                // interface so the request can never leave the tailnet over a host route. Return
                // an error if no TUN interface is up or binding fails — never a plain host dial.
                let iface = self
                    .tun_iface
                    .borrow()
                    .clone()
                    .ok_or("PeerAPI ping in TUN mode requires an active TUN interface")?;
                let socket =
                    tokio::net::TcpSocket::new_v4().map_err(|e| format!("create socket: {e}"))?;
                bind_socket_to_interface(&socket, &iface)?;
                tokio::time::timeout(timeout, async {
                    let mut stream = socket.connect(dst).await.map_err(|e| {
                        format!(
                            "dial {dst} on {} (ifindex {}): {e}",
                            iface.name, iface.index
                        )
                    })?;
                    send_head_and_read_status(&mut stream, dst).await
                })
                .await
                .map_err(|_| "context deadline exceeded".to_string())??
            }
        };
        if status != 200 {
            return Err(format!("HTTP status {status}"));
        }
        Ok((peer, format!("http://{dst}")))
    }
}

/// Bind `socket` to the exact OS TUN interface identified by `iface` (name + OS index captured at
/// device creation) so packets cannot follow a non-TUN host route or a renamed/reused interface
/// name (fail-closed).
#[cfg(target_os = "macos")]
fn bind_socket_to_interface(
    socket: &tokio::net::TcpSocket,
    iface: &crate::env::TunInterface,
) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    let c_name = std::ffi::CString::new(iface.name.as_str())
        .map_err(|_| format!("invalid TUN interface name {}", iface.name))?;
    // SAFETY: `c_name` is a valid NUL-terminated C string.
    let current_idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if current_idx == 0 {
        return Err(format!("TUN interface {} not found", iface.name));
    }
    let idx_u32 = iface.index.get();
    if current_idx != idx_u32 {
        return Err(format!(
            "TUN interface {} index mismatch: expected {idx_u32}, found {current_idx}",
            iface.name
        ));
    }
    // SAFETY: `socket.as_raw_fd()` is a live IPv4 socket fd and `&idx_u32` points to `u32`.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_BOUND_IF,
            (&idx_u32 as *const u32).cast::<libc::c_void>(),
            core::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(format!(
            "bind PeerAPI socket to {} (ifindex {idx_u32}): {}",
            iface.name,
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Bind `socket` to the exact OS TUN interface identified by `iface` (name + OS index captured at
/// device creation) so packets cannot follow a non-TUN host route or a renamed/reused interface
/// name (fail-closed).
#[cfg(target_os = "linux")]
fn bind_socket_to_interface(
    socket: &tokio::net::TcpSocket,
    iface: &crate::env::TunInterface,
) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    let c_name = std::ffi::CString::new(iface.name.as_str())
        .map_err(|_| format!("invalid TUN interface name {}", iface.name))?;
    // SAFETY: `c_name` is a valid NUL-terminated C string.
    let current_idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if current_idx == 0 {
        return Err(format!("TUN interface {} not found", iface.name));
    }
    let idx_u32 = iface.index.get();
    if current_idx != idx_u32 {
        return Err(format!(
            "TUN interface {} index mismatch: expected {idx_u32}, found {current_idx}",
            iface.name
        ));
    }
    // Prefer `SO_BINDTOIFINDEX` (Linux 5.0+, binds directly by index).
    // SAFETY: `socket.as_raw_fd()` is a live socket fd and `&idx_u32` points to `u32`.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTOIFINDEX,
            (&idx_u32 as *const u32).cast::<libc::c_void>(),
            core::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() != Some(libc::ENOPROTOOPT) {
        return Err(format!(
            "bind PeerAPI socket to {} (ifindex {idx_u32}): {err}",
            iface.name
        ));
    }
    // Older kernel fallback: bind by name and re-verify the index matches ours.
    let bytes = c_name.as_bytes_with_nul();
    // SAFETY: `socket.as_raw_fd()` is a live socket fd and `bytes` is a NUL-terminated name.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            bytes.as_ptr().cast::<libc::c_void>(),
            bytes.len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(format!(
            "bind PeerAPI socket to {} (ifindex {idx_u32}): {}",
            iface.name,
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `c_name` is a valid NUL-terminated C string.
    let after_idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if after_idx != idx_u32 {
        return Err(format!(
            "TUN interface {} index changed during bind: expected {idx_u32}, found {after_idx}",
            iface.name
        ));
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn bind_socket_to_interface(
    _socket: &tokio::net::TcpSocket,
    iface: &crate::env::TunInterface,
) -> Result<(), String> {
    Err(format!(
        "binding PeerAPI ping socket to TUN interface {} (ifindex {}) is unsupported on this platform",
        iface.name, iface.index
    ))
}

/// Send `HEAD / HTTP/1.1` to `dst` on `stream` and read the HTTP status code.
async fn send_head_and_read_status<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    dst: core::net::SocketAddr,
) -> Result<u16, String> {
    let head = format!("HEAD / HTTP/1.1\r\nHost: {dst}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    read_status(stream).await
}

/// Whether `ip` is one of the self node's addresses.
fn is_own_address(own: Option<&Node>, ip: IpAddr) -> bool {
    own.is_some_and(|own| own.addresses.iter().any(|p| p.addr() == ip))
}

/// Read an HTTP/1.1 response head and return its status code.
async fn read_status<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Result<u16, String> {
    let mut head = Vec::with_capacity(512);
    let mut buf = [0u8; 512];
    while crate::peerapi_doh::find_header_end(&head).is_none() {
        if head.len() > MAX_PEERAPI_HEAD {
            return Err("PeerAPI response head too large".into());
        }
        let n = stream.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("unexpected EOF".into());
        }
        head.extend_from_slice(&buf[..n]);
    }
    parse_status(&head).ok_or_else(|| "malformed HTTP response".into())
}

/// The status code of an HTTP/1.x status line.
fn parse_status(head: &[u8]) -> Option<u16> {
    let line = head.split(|&b| b == b'\r').next()?;
    let line = core::str::from_utf8(line).ok()?;
    let mut parts = line.splitn(3, ' ');
    if !parts.next()?.starts_with("HTTP/1.") {
        return None;
    }
    let code = parts.next()?;
    if code.len() != 3 {
        return None;
    }
    code.parse().ok()
}

impl ts_control::Pinger for ControlPinger {
    fn ping<'a>(
        &'a self,
        ip: IpAddr,
        ping_type: PingType,
    ) -> core::pin::Pin<
        Box<dyn core::future::Future<Output = Result<PingResult, String>> + Send + 'a>,
    > {
        Box::pin(async move {
            let res = ControlPinger::ping(self, ip, ping_type).await;
            res.map_err(|e| e.to_string())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use kameo::actor::Spawn;
    use tokio::sync::watch;

    use super::*;
    use crate::peer_tracker::tka_tests::{no_logout, peer_node, test_env};

    const PEER_IP: &str = "192.0.2.1";

    /// A pinger over a peer tracker that knows `peers`, a real dataplane, and a real direct
    /// manager, with no netstack or control runner behind it.
    async fn pinger_with(
        peers: Vec<Node>,
    ) -> (
        ControlPinger,
        kameo::actor::ActorRef<PeerTracker>,
        kameo::actor::ActorRef<crate::dataplane::DataplaneActor>,
        kameo::actor::ActorRef<DirectManager>,
    ) {
        let env = test_env();
        let tracker = PeerTracker::spawn((
            env.clone(),
            watch::channel(None).1,
            watch::channel(None).1,
            no_logout(),
        ));
        let map = ts_control::FoldedMap {
            peers: Arc::new(peers.into_iter().map(|p| (p.id, Arc::new(p))).collect()),
            ..Default::default()
        };
        let opening = crate::compat::LegacyProjection::default()
            .project(ts_control::SessionOpen::Fresh, &map);
        tracker.ask(Arc::new(opening)).await.unwrap();
        // The real underlay stack, as `netmon`'s tests stand it up.
        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        let (_home_tx, home_rx) = watch::channel(None);
        let multiderp =
            crate::multiderp::Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
        let direct = DirectManager::spawn((env, dataplane.clone(), multiderp.clone()));
        let pinger = ControlPinger {
            peer_tracker: tracker.downgrade(),
            dataplane: dataplane.downgrade(),
            direct: direct.downgrade(),
            multiderp: multiderp.downgrade(),
            netstack: None,
            control: Arc::new(OnceLock::new()),
            enable_ipv6: false,
            tun_iface: watch::channel(None).1,
            test_self_node: None,
        };
        (pinger, tracker, dataplane, direct)
    }

    fn peer() -> Node {
        peer_node("peer", [7; 32], vec![])
    }

    /// Go `userspaceEngine.Ping` answers, without pinging, for its own address and for an address
    /// no node holds (`wgengine/userspace.go:1284-1296`), and both answers go to control.
    #[tokio::test]
    async fn self_and_unknown_targets_answer_like_go() {
        let (pinger, _tracker, _dp, _direct) = pinger_with(vec![]).await;
        let ip: IpAddr = "100.64.0.1".parse().unwrap();
        for ping_type in [PingType::Disco, PingType::Tsmp, PingType::Icmp] {
            let own = pinger
                .ping_target(ip, ping_type, Target::SelfNode, PING_TIMEOUT)
                .await
                .unwrap();
            assert_eq!(
                own,
                PingResult {
                    ip: "100.64.0.1".into(),
                    err: "100.64.0.1 is local Tailscale IP".into(),
                    is_local_ip: true,
                    ..Default::default()
                },
                "{ping_type:?}"
            );
            let none = pinger
                .ping_target(ip, ping_type, Target::None, PING_TIMEOUT)
                .await
                .unwrap();
            assert_eq!(none.err, "no matching peer", "{ping_type:?}");
            assert!(!none.is_local_ip);
        }
    }

    /// A self address is recognised from any of the self node's prefixes.
    #[test]
    fn own_addresses_are_recognised() {
        let own = peer();
        for ip in ["192.0.2.1", "2001:db8::1"] {
            assert!(is_own_address(Some(&own), ip.parse().unwrap()), "{ip}");
        }
        assert!(!is_own_address(Some(&own), "192.0.2.2".parse().unwrap()));
        assert!(!is_own_address(None, "192.0.2.1".parse().unwrap()));
    }

    /// Go `magicsock.Conn.Ping` reports a peer with no disco endpoint as `unknown peer`, with
    /// the peer's first address and short name filled in (`magicsock.go:1209-1224`).
    #[tokio::test]
    async fn disco_ping_to_a_peer_without_disco_key_is_unknown_peer() {
        let (pinger, _tracker, _dp, _direct) = pinger_with(vec![]).await;
        let ip: IpAddr = PEER_IP.parse().unwrap();
        let res = pinger
            .ping_target(
                ip,
                PingType::Disco,
                Target::Peer(Box::new(peer())),
                PING_TIMEOUT,
            )
            .await
            .unwrap();
        assert_eq!(res.err, "unknown peer");
        assert_eq!(res.node_ip, PEER_IP);
        assert_eq!(res.node_name, "peer");
    }

    /// A disco ping to a peer with a disco key, no candidate direct path, and no DERP region gets
    /// no pong, so it is a pinger error and nothing is posted, as Go posts nothing when its ping
    /// times out.
    #[tokio::test]
    async fn disco_ping_without_direct_or_derp_path_is_an_error() {
        let (pinger, _tracker, _dp, direct) = pinger_with(vec![]).await;
        let mut peer = peer();
        peer.disco_key = Some([9; 32].into());
        peer.derp_region = None;
        let ip: IpAddr = PEER_IP.parse().unwrap();
        assert!(
            pinger
                .ping_target(
                    ip,
                    PingType::Disco,
                    Target::Peer(Box::new(peer.clone())),
                    Duration::from_millis(50),
                )
                .await
                .is_err()
        );

        // With a DERP region set and no direct path, timing out still frees the DERP waiter.
        peer.derp_region = Some(ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap()));
        assert!(
            pinger
                .ping_target(
                    ip,
                    PingType::Disco,
                    Target::Peer(Box::new(peer.clone())),
                    Duration::from_millis(50),
                )
                .await
                .is_err()
        );
        let sock = direct.ask(direct::SockHandle).await.unwrap().unwrap();
        assert!(
            sock.derp_ping_waiters_is_empty(),
            "timed-out DERP disco ping must free its waiter"
        );

        // An expired peer answers like Go `endpoint.discoPing` (`endpoint.go:1053-1057`).
        peer.expired = true;
        let expired = pinger
            .ping_target(
                ip,
                PingType::Disco,
                Target::Peer(Box::new(peer)),
                Duration::from_millis(50),
            )
            .await
            .unwrap();
        assert_eq!(expired.err, "peer's node key has expired");
    }

    /// A ping without a reply says whether anything could be sent, for every ping type alike; an
    /// address that no peer holds is told from both.
    #[tokio::test]
    async fn a_ping_without_a_reply_says_why() {
        let own = Node {
            addresses: vec!["192.0.2.100/32".parse().unwrap()],
            ..peer_node("own", [6; 32], vec![])
        };
        let ip: IpAddr = PEER_IP.parse().unwrap();
        let region = ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap());
        for (derp_region, want) in [
            (None, PingError::NoPath),
            (Some(region), PingError::Timeout),
        ] {
            let peer = Node {
                disco_key: Some([9; 32].into()),
                derp_region,
                ..peer()
            };
            let (mut pinger, _tracker, _dp, _direct) = pinger_with(vec![peer]).await;
            pinger.test_self_node = Some(own.clone());
            for ping_type in [PingType::Disco, PingType::Tsmp, PingType::Icmp] {
                let res = pinger
                    .ping_with_timeout(ip, ping_type, Duration::from_millis(100))
                    .await;
                assert_eq!(res, Err(want.clone()), "{ping_type:?}");
            }
            let nobody: IpAddr = "192.0.2.9".parse().unwrap();
            let res = pinger
                .ping_with_timeout(nobody, PingType::Icmp, Duration::from_secs(5))
                .await
                .expect("an answer");
            assert_eq!(echo_latency(nobody, res), Err(PingError::NoMatchingPeer));
        }
    }

    /// The ICMP latency, or the typed reason behind Go's answer.
    #[test]
    fn an_answer_with_an_error_is_not_a_timeout() {
        let latency = |dst: &str, err: &str| {
            let res = PingResult {
                latency_seconds: 0.5,
                err: err.into(),
                ..Default::default()
            };
            echo_latency(dst.parse().unwrap(), res)
        };
        assert_eq!(latency("192.0.2.1", ""), Ok(Duration::from_millis(500)));
        assert_eq!(
            latency("2001:db8::1", NO_ADDRESS_OF_FAMILY),
            Err(PingError::Ipv6Unsupported)
        );
        let local = "192.0.2.1 is local Tailscale IP";
        assert_eq!(
            latency("192.0.2.1", local),
            Err(PingError::Other(local.into()))
        );
    }

    /// A route check counts a router that answers only over DERP as reachable, as Go's does
    /// (v1.106.0 `net/routecheck/probe.go:127`). A router that no ping can reach stays out.
    #[tokio::test]
    async fn a_route_check_counts_a_router_that_answers_only_over_derp() {
        let (mut pinger, tracker, _dp, direct) = pinger_with(vec![]).await;
        let mut own = peer_node("self", [1; 32], vec![]);
        own.id = 1;
        own.addresses = vec!["100.64.0.1/32".parse().unwrap()];
        pinger.test_self_node = Some(own.clone());

        let region = ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap());
        let disco = ts_keys::DiscoPrivateKey::random();
        let router = |id: u8, disco_key| {
            let mut n = peer_node(
                &format!("router{id}"),
                ts_keys::NodePrivateKey::random().public_key().to_bytes(),
                vec![],
            );
            n.id = id.into();
            n.tailnet_address.ipv4 = format!("100.64.0.{id}/32").parse().unwrap();
            n.tailnet_address.ipv6 = format!("fd7a::{id}/128").parse().unwrap();
            n.addresses = vec![n.tailnet_address.ipv4.into()];
            n.accepted_routes = vec![n.addresses[0], "10.0.0.0/24".parse().unwrap()];
            n.disco_key = disco_key;
            n.derp_region = Some(region);
            n
        };
        let relayed = router(2, Some(disco.public_key()));
        let peers = vec![relayed.clone(), router(3, None)];

        // The direct manager has started, so it hears of the peers.
        let sock = direct.ask(direct::SockHandle).await.unwrap().unwrap();
        let map = ts_control::FoldedMap {
            peers: Arc::new(peers.iter().map(|p| (p.id, Arc::new(p.clone()))).collect()),
            ..Default::default()
        };
        let opening = crate::compat::LegacyProjection::default()
            .project(ts_control::SessionOpen::Fresh, &map);
        tracker.ask(Arc::new(opening)).await.unwrap();

        let multiderp = pinger.multiderp.upgrade().unwrap();
        multiderp
            .ask(multiderp::test_support::derp_update(&[1]))
            .await
            .unwrap();
        let (mut over_derp,) = multiderp
            .ask(multiderp::test_support::TapDisco(region))
            .await
            .unwrap();

        // The router: it answers each ping that comes over DERP with a pong over DERP.
        let router_sock =
            ts_magicsock::MagicSock::bind("127.0.0.1:0".parse().unwrap(), disco, relayed.node_key)
                .await
                .unwrap()
                .with_binding_verifier(Arc::new(|_, _| true));
        let answer = async {
            let (to, frames) = over_derp.recv().await.unwrap();
            assert_eq!(to, relayed.node_key);
            let mut ping = frames.into_iter().next().unwrap();
            let from = |node_key| ts_magicsock::DerpSource {
                node_key,
                region_id: 1,
            };
            let ts_magicsock::RelayedDisco::Reply { frame, .. } = router_sock
                .handle_relayed_disco(&mut ping, from(own.node_key))
                .await
            else {
                panic!("the router answers a ping");
            };
            // Until the direct manager has the peers it refuses the pong, so send it again.
            loop {
                sock.handle_relayed_disco(&mut frame.clone(), from(relayed.node_key))
                    .await;
                tokio::task::yield_now().await;
            }
        };
        let probe = crate::routecheck::probe(&own, &peers, |ip| {
            pinger.clone().answers(ip, Duration::from_secs(10))
        });
        let report = tokio::select! {
            report = probe => report.unwrap(),
            () = answer => unreachable!("answers until the probe ends"),
        };
        let ids: Vec<_> = report.reachable.iter().map(|r| r.node_id).collect();
        assert_eq!(ids, [2], "only the router that answered over DERP");
        assert!(sock.best_addr(&relayed.disco_key.unwrap()).is_none());
    }

    /// When no self node is available (control runner not attached), TSMP ping reports the error
    /// cleanly in `PingResult::err`, matching Go `sendTSMPPing` (`wgengine/userspace.go:1380-1383`).
    #[tokio::test]
    async fn tsmp_ping_without_self_node_reports_err() {
        let (pinger, _tracker, _dp, _direct) = pinger_with(vec![]).await;
        let ip: IpAddr = PEER_IP.parse().unwrap();
        let res = pinger
            .ping_target(
                ip,
                PingType::Tsmp,
                Target::Peer(Box::new(peer())),
                Duration::from_millis(50),
            )
            .await
            .unwrap();
        assert_eq!(res.err, "control runner gone");
    }

    /// ICMP ping in TUN mode (`netstack: None`) uses dataplane injection rather than requiring
    /// the userspace netstack (Go `userspaceEngine.sendICMPEchoRequest`, `userspace.go:1329-1376`).
    #[tokio::test]
    async fn icmp_ping_in_tun_mode_does_not_require_netstack() {
        let (mut pinger, _tracker, _dp, _direct) = pinger_with(vec![]).await;
        pinger.enable_ipv6 = true;
        for ip in [PEER_IP, "2001:db8::1"] {
            let res = pinger
                .ping_target(
                    ip.parse().unwrap(),
                    PingType::Icmp,
                    Target::Peer(Box::new(peer())),
                    Duration::from_millis(50),
                )
                .await
                .expect("TUN-mode ICMP ping must not fail with missing netstack");
            assert_eq!(res.err, "control runner gone", "{ip}");
        }
    }

    /// Go `pingPeerAPI`'s refusals (`ipn/ipnlocal/local.go:5092-5105`) reach control in the
    /// result's `err`, with the target as `IP` and `NodeIP` and no node name.
    #[tokio::test]
    async fn peer_api_refusals_are_reported_like_go() {
        let mut expired = peer();
        expired.id = 2;
        expired.stable_id = ts_control::StableNodeId("expired".into());
        expired.addresses = vec!["192.0.2.2/32".parse().unwrap()];
        expired.tailnet_address.ipv4 = "192.0.2.2/32".parse().unwrap();
        expired.expired = true;
        expired.peerapi_port = Some(1234);
        let (pinger, _tracker, _dp, _direct) = pinger_with(vec![peer(), expired]).await;

        for (ip, want) in [
            ("192.0.2.9", "no peer found with Tailscale IP 192.0.2.9"),
            ("192.0.2.1", "no PeerAPI base found for peer 1 (192.0.2.1)"),
            ("192.0.2.2", "peer's node key has expired"),
        ] {
            let res = pinger
                .ping(ip.parse().unwrap(), PingType::PeerApi)
                .await
                .unwrap();
            assert_eq!(res.err, want, "{ip}");
            assert_eq!(res.ip, ip);
            assert_eq!(res.node_ip, ip);
            assert!(res.node_name.is_empty(), "{ip}");
        }
    }

    #[test]
    fn parse_status_reads_the_status_line() {
        assert_eq!(parse_status(b"HTTP/1.1 200 OK\r\n\r\n"), Some(200));
        assert_eq!(parse_status(b"HTTP/1.0 404 Not Found\r\n\r\n"), Some(404));
        assert_eq!(parse_status(b"HTTP/1.1 200\r\n\r\n"), Some(200));
        assert_eq!(parse_status(b"HTTP/2 200 OK\r\n\r\n"), None);
        assert_eq!(parse_status(b"HTTP/1.1 20 OK\r\n\r\n"), None);
        assert_eq!(parse_status(b"garbage"), None);
    }

    /// Go `LocalBackend.PeerForIP` (`ipn/ipnlocal/resolve.go:164-197`) resolves an address behind
    /// a subnet router or active exit node through the outbound LPM route table, while leaving
    /// Tailscale service addresses (`100.100.100.100` / `fd7a:115c:a1e0::53`) unrouted and
    /// PeerAPI lookup limited to direct tailnet peers (`local.go:5090-5096`).
    #[tokio::test]
    async fn subnet_and_exit_node_targets_resolve_like_go() {
        use ts_bart::RoutingTable;

        let mut router = peer();
        router.id = 10;
        router.hostname = "subnet-router".into();
        router.stable_id = ts_control::StableNodeId("router".into());
        router.disco_key = Some([1; 32].into());

        let mut exit = peer_node("exit-node", [8; 32], vec![]);
        exit.id = 20;
        exit.stable_id = ts_control::StableNodeId("exit".into());
        exit.addresses = vec!["192.0.2.2/32".parse().unwrap()];
        exit.tailnet_address.ipv4 = "192.0.2.2/32".parse().unwrap();
        exit.disco_key = Some([2; 32].into());

        let (pinger, tracker, dataplane, _direct) =
            pinger_with(vec![router.clone(), exit.clone()]).await;
        let status = tracker.ask(peer_tracker::GetStatus).await.unwrap();
        let router_pid = status
            .peers
            .iter()
            .find(|(_, s)| s.stable_id == router.stable_id)
            .unwrap()
            .0;
        let exit_pid = status
            .peers
            .iter()
            .find(|(_, s)| s.stable_id == exit.stable_id)
            .unwrap()
            .0;

        let mut routes = ts_bart::Table::default();
        routes.insert(
            "10.99.0.0/16".parse().unwrap(),
            ts_overlay_router::outbound::RouteAction::Wireguard(router_pid),
        );
        routes.insert(
            "0.0.0.0/0".parse().unwrap(),
            ts_overlay_router::outbound::RouteAction::Wireguard(exit_pid),
        );
        routes.insert(
            "::/0".parse().unwrap(),
            ts_overlay_router::outbound::RouteAction::Wireguard(exit_pid),
        );
        dataplane
            .tell(crate::route_updater::PeerRouteUpdate {
                inner: Arc::new(crate::route_updater::PeerRoutesInner {
                    overlay_out_routes: routes,
                    underlay_routes: Default::default(),
                    derp_routes: Default::default(),
                    udp_mirror_routes: Default::default(),
                }),
            })
            .await
            .unwrap();
        // Flush actor mailbox before reading.
        drop(dataplane.ask(crate::dataplane::PacketPumpAbortHandle).await);

        let subnet_ip: IpAddr = "10.99.1.2".parse().unwrap();
        let resolved_subnet = pinger.peer(subnet_ip).await.unwrap();
        assert_eq!(
            resolved_subnet.as_ref().map(|n| n.id),
            Some(router.id),
            "subnet-routed IP must resolve to its subnet router"
        );
        // PeerAPI ping only resolves direct tailnet IPs, not subnet routes (Go local.go:5090-5096).
        let peerapi_subnet = pinger.ping(subnet_ip, PingType::PeerApi).await.unwrap();
        assert_eq!(
            peerapi_subnet.err,
            "no peer found with Tailscale IP 10.99.1.2"
        );

        let internet_ip: IpAddr = "8.8.8.8".parse().unwrap();
        let resolved_exit = pinger.peer(internet_ip).await.unwrap();
        assert_eq!(
            resolved_exit.as_ref().map(|n| n.id),
            Some(exit.id),
            "internet IP must resolve to the active exit node"
        );

        let internet_v6: IpAddr = "2001:4860:4860::8888".parse().unwrap();
        let resolved_exit_v6 = pinger.peer(internet_v6).await.unwrap();
        assert_eq!(
            resolved_exit_v6.as_ref().map(|n| n.id),
            Some(exit.id),
            "IPv6 internet IP must resolve to the active exit node"
        );

        for svc in ["100.100.100.100", "fd7a:115c:a1e0::53"] {
            let ip: IpAddr = svc.parse().unwrap();
            assert!(
                pinger.peer(ip).await.unwrap().is_none(),
                "Tailscale service IP {svc} must never resolve to the exit node"
            );
        }

        // The node's own tailnet IP must resolve to `SelfNode`, never to the exit node's `/0`.
        let mut own = peer_node("self", [5; 32], vec![]);
        own.addresses = vec!["100.64.0.42/32".parse().unwrap()];
        let own_ip: IpAddr = "100.64.0.42".parse().unwrap();
        assert!(matches!(
            resolve_ping_target(Some(&own), &tracker, &dataplane.downgrade(), own_ip)
                .await
                .unwrap(),
            Target::SelfNode
        ));
    }

    /// Overlapping-prefix ping lookup (Go `net/routemanager/routemanager.go:416-421`):
    /// an unusable router advertising `10.99.0.0/16` must be dropped before LPM so a ping to
    /// `10.99.1.2` falls through to a working exit node's `/0`, while a WireGuard-only router
    /// advertising `10.89.0.0/16` still resolves for `10.89.1.2`.
    #[tokio::test]
    async fn subnet_router_without_disco_and_derp_is_excluded_for_pings() {
        let mut unreachable = peer();
        unreachable.id = 30;
        unreachable.stable_id = ts_control::StableNodeId("no-disco-derp".into());
        unreachable.accepted_routes = vec![
            unreachable.tailnet_address.ipv4.into(),
            "10.99.0.0/16".parse().unwrap(),
        ];
        unreachable.disco_key = None;
        unreachable.derp_region = None;
        unreachable.is_wireguard_only = false;

        let mut exit = peer_node("exit-ok", [8; 32], vec![]);
        exit.id = 32;
        exit.stable_id = ts_control::StableNodeId("exit-ok".into());
        exit.addresses = vec!["100.64.0.32/32".parse().unwrap()];
        exit.tailnet_address.ipv4 = "100.64.0.32/32".parse().unwrap();
        exit.accepted_routes = vec![
            "100.64.0.32/32".parse().unwrap(),
            "0.0.0.0/0".parse().unwrap(),
        ];
        exit.derp_region = Some(ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap()));

        let mut wg_only = peer_node("wg-only", [9; 32], vec![]);
        wg_only.id = 31;
        wg_only.stable_id = ts_control::StableNodeId("wg-only".into());
        wg_only.addresses = vec!["192.0.2.3/32".parse().unwrap()];
        wg_only.tailnet_address.ipv4 = "192.0.2.3/32".parse().unwrap();
        wg_only.accepted_routes = vec![
            "192.0.2.3/32".parse().unwrap(),
            "10.89.0.0/16".parse().unwrap(),
        ];
        wg_only.disco_key = None;
        wg_only.derp_region = None;
        wg_only.is_wireguard_only = true;

        let (pinger, tracker, dataplane, _direct) =
            pinger_with(vec![unreachable.clone(), wg_only.clone(), exit.clone()]).await;
        let status = tracker.ask(peer_tracker::GetStatus).await.unwrap();
        let pid_for = |sid: &ts_control::StableNodeId| {
            status
                .peers
                .iter()
                .find(|(_, s)| &s.stable_id == sid)
                .unwrap()
                .0
        };
        let mut live_db = crate::peer_tracker::PeerDb::default();
        for n in [&unreachable, &wg_only, &exit] {
            live_db.upsert(n);
        }
        let (routes, has_default) =
            crate::route_updater::overlay_routes(&live_db, true, Some(&exit.stable_id));
        assert!(has_default);
        // Ensure `PeerDb` assigned the exact same PeerIds as `tracker` (both upsert in the same order).
        assert_eq!(live_db.get(&exit.id).unwrap().0, pid_for(&exit.stable_id));
        assert_eq!(
            live_db.get(&wg_only.id).unwrap().0,
            pid_for(&wg_only.stable_id)
        );

        dataplane
            .tell(crate::route_updater::PeerRouteUpdate {
                inner: Arc::new(crate::route_updater::PeerRoutesInner {
                    overlay_out_routes: routes,
                    underlay_routes: Default::default(),
                    derp_routes: Default::default(),
                    udp_mirror_routes: Default::default(),
                }),
            })
            .await
            .unwrap();
        drop(dataplane.ask(crate::dataplane::PacketPumpAbortHandle).await);

        assert_eq!(
            pinger
                .peer("10.99.1.2".parse().unwrap())
                .await
                .unwrap()
                .map(|n| n.id),
            Some(exit.id),
            "unusable router's 10.99.0.0/16 must not shadow the working exit node's /0"
        );
        assert_eq!(
            pinger
                .peer("10.89.1.2".parse().unwrap())
                .await
                .unwrap()
                .map(|n| n.id),
            Some(wg_only.id),
            "wireguard-only router must still resolve for subnet pings"
        );
    }

    /// `ping_with_timeout` bounds the entire ping call, including waiting for a peer tracker
    /// that has not received its first netmap yet.
    #[tokio::test]
    async fn ping_with_timeout_bounds_entire_call_including_lookup() {
        let env = test_env();
        // Fresh PeerTracker with NO netmap delivered yet: `PeerByTailnetIp` queues indefinitely.
        let tracker = PeerTracker::spawn((
            env.clone(),
            watch::channel(None).1,
            watch::channel(None).1,
            no_logout(),
        ));
        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        let (_home_tx, home_rx) = watch::channel(None);
        let multiderp =
            crate::multiderp::Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
        let direct = DirectManager::spawn((env, dataplane.clone(), multiderp.clone()));
        let pinger = ControlPinger {
            peer_tracker: tracker.downgrade(),
            dataplane: dataplane.downgrade(),
            direct: direct.downgrade(),
            multiderp: multiderp.downgrade(),
            netstack: None,
            control: Arc::new(OnceLock::new()),
            enable_ipv6: false,
            tun_iface: watch::channel(None).1,
            test_self_node: None,
        };

        let res = tokio::time::timeout(
            Duration::from_millis(500),
            pinger.ping_with_timeout(
                PEER_IP.parse().unwrap(),
                PingType::PeerApi,
                Duration::from_millis(30),
            ),
        )
        .await
        .expect("caller timeout must bound lookup wait");
        assert!(res.is_err());
    }

    /// With `enable_ipv6 = false` an IPv6 target is refused even if self has an IPv6 address,
    /// and a non-single-host prefix (e.g. `/24`) is never picked as the ping source (Go
    /// `userspace.go:1321`).
    #[tokio::test]
    async fn self_ip_matching_family_respects_enable_ipv6_and_single_host_prefix() {
        let (mut pinger, _tracker, _dp, _direct) = pinger_with(vec![]).await;
        let mut own = peer();
        own.addresses = vec![
            "100.64.0.0/24".parse().unwrap(),
            "fd7a:115c:a1e0::1/128".parse().unwrap(),
        ];
        pinger.test_self_node = Some(own);
        pinger.enable_ipv6 = false;

        assert_eq!(
            pinger
                .self_ip_matching_family("100.64.0.2".parse().unwrap())
                .await
                .unwrap_err(),
            "no self address matching address family"
        );
        assert_eq!(
            pinger
                .self_ip_matching_family("fd7a:115c:a1e0::2".parse().unwrap())
                .await
                .unwrap_err(),
            "no self address matching address family"
        );
        pinger.enable_ipv6 = true;
        assert_eq!(
            pinger
                .self_ip_matching_family("fd7a:115c:a1e0::2".parse().unwrap())
                .await
                .unwrap(),
            "fd7a:115c:a1e0::1".parse::<IpAddr>().unwrap()
        );
    }

    /// Real dataplane-pair end-to-end TSMP ping (IPv4 & IPv6) through `ControlPinger`, proving a
    /// real TSMP packet is injected, encrypted over WireGuard, answered by the peer `DataPlane`,
    /// matched back to the bound waiter, and stamps `datapath_activity`.
    #[tokio::test]
    async fn tsmp_ping_end_to_end_over_real_dataplane_pair() {
        use std::collections::HashMap;
        use ts_bart::RoutingTable;

        let self_keys = ts_keys::NodeKeyPair::new();
        let peer_keys = ts_keys::NodeKeyPair::new();
        let self_v4: IpAddr = "100.64.0.1".parse().unwrap();
        let self_v6: IpAddr = "fd7a:115c:a1e0::1".parse().unwrap();
        let peer_v4: IpAddr = "100.64.0.2".parse().unwrap();
        let peer_v6: IpAddr = "fd7a:115c:a1e0::2".parse().unwrap();

        let mut env = test_env();
        env.enable_ipv6 = true;
        env.datapath_activity =
            crate::dataplane::DatapathActivity::idle_for(Duration::from_secs(60));

        let mut p = peer_node("tsmp-peer", [7; 32], vec![]);
        p.id = 42;
        p.node_key = peer_keys.public;
        p.addresses = vec![
            "100.64.0.2/32".parse().unwrap(),
            "fd7a:115c:a1e0::2/128".parse().unwrap(),
        ];
        p.tailnet_address.ipv4 = "100.64.0.2/32".parse().unwrap();
        p.tailnet_address.ipv6 = "fd7a:115c:a1e0::2/128".parse().unwrap();

        let mut own = peer_node("self-node", [8; 32], vec![]);
        own.id = 1;
        own.node_key = self_keys.public;
        own.addresses = vec![
            "100.64.0.1/32".parse().unwrap(),
            "fd7a:115c:a1e0::1/128".parse().unwrap(),
        ];

        let tracker = PeerTracker::spawn((
            env.clone(),
            watch::channel(None).1,
            watch::channel(None).1,
            no_logout(),
        ));
        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        let (_home_tx, home_rx) = watch::channel(None);
        let multiderp =
            crate::multiderp::Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
        let direct = DirectManager::spawn((env.clone(), dataplane.clone(), multiderp.clone()));

        dataplane
            .ask(crate::dataplane::SetPrivateKey {
                keys: Arc::new(self_keys.clone()),
            })
            .await
            .unwrap();
        let (utid, mut from_dp, to_dp) = dataplane
            .ask(crate::dataplane::NewUnderlayTransport)
            .await
            .unwrap();
        let (otid, _ov_to_dp, _ov_from_dp) = dataplane
            .ask(crate::dataplane::NewOverlayTransport)
            .await
            .unwrap();

        let map = ts_control::FoldedMap {
            peers: Arc::new(std::collections::BTreeMap::from([(
                p.id,
                Arc::new(p.clone()),
            )])),
            ..Default::default()
        };
        let opening = crate::compat::LegacyProjection::default()
            .project(ts_control::SessionOpen::Fresh, &map);
        tracker.ask(Arc::new(opening)).await.unwrap();
        let peer_pid = tracker
            .ask(peer_tracker::PeerIdByControlId { id: p.id })
            .await
            .unwrap()
            .unwrap();

        let mut or_out = ts_bart::Table::default();
        or_out.insert(
            ipnet::IpNet::from(peer_v4),
            ts_overlay_router::outbound::RouteAction::Wireguard(peer_pid),
        );
        or_out.insert(
            ipnet::IpNet::from(peer_v6),
            ts_overlay_router::outbound::RouteAction::Wireguard(peer_pid),
        );
        dataplane
            .tell(crate::route_updater::PeerRouteUpdate {
                inner: Arc::new(crate::route_updater::PeerRoutesInner {
                    overlay_out_routes: or_out,
                    underlay_routes: HashMap::from([(peer_pid, utid)]),
                    derp_routes: Default::default(),
                    udp_mirror_routes: Default::default(),
                }),
            })
            .await
            .unwrap();
        let mut or_in = ts_bart::Table::default();
        or_in.insert(
            ipnet::IpNet::from(self_v4),
            ts_overlay_router::inbound::RouteAction::ToOverlay(otid),
        );
        or_in.insert(
            ipnet::IpNet::from(self_v6),
            ts_overlay_router::inbound::RouteAction::ToOverlay(otid),
        );
        // Accept a second local address so the negative wrong-destination reply reaches the ICMP
        // waiter hook and is rejected by destination matching rather than dropped by `or_in`.
        or_in.insert(
            "100.64.0.99/32".parse().unwrap(),
            ts_overlay_router::inbound::RouteAction::ToOverlay(otid),
        );
        dataplane
            .tell(crate::route_updater::SelfRouteUpdate {
                overlay_in_routes: Arc::new(or_in),
            })
            .await
            .unwrap();
        let mut src_in = ts_bart::Table::default();
        src_in.insert(ipnet::IpNet::from(peer_v4), peer_pid);
        src_in.insert(ipnet::IpNet::from(peer_v6), peer_pid);
        dataplane
            .tell(crate::src_filter::SourceFilterState(Arc::new(src_in)))
            .await
            .unwrap();
        drop(dataplane.ask(crate::dataplane::PacketPumpAbortHandle).await);

        // Stand up a real peer DataPlane wired to `from_dp` / `to_dp`.
        let mut peer_dp = ts_dataplane::DataPlane::new(peer_keys);
        peer_dp.wireguard.upsert_peer(
            ts_tunnel::PeerId(1),
            ts_tunnel::PeerConfig {
                key: self_keys.public,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
        peer_dp.ur_out.table.insert(
            ts_transport::PeerId(1),
            ts_transport::UnderlayTransportId(0),
        );
        let mut p_src_in = ts_bart::Table::default();
        p_src_in.insert(ipnet::IpNet::from(self_v4), ts_transport::PeerId(1));
        p_src_in.insert(ipnet::IpNet::from(self_v6), ts_transport::PeerId(1));
        peer_dp.src_filter_in = p_src_in.into();
        let mut p_or_in = ts_bart::Table::default();
        p_or_in.insert(
            ipnet::IpNet::from(peer_v4),
            ts_overlay_router::inbound::RouteAction::ToOverlay(ts_transport::OverlayTransportId(0)),
        );
        p_or_in.insert(
            ipnet::IpNet::from(peer_v6),
            ts_overlay_router::inbound::RouteAction::ToOverlay(ts_transport::OverlayTransportId(0)),
        );
        peer_dp.or_in.swap(p_or_in);
        peer_dp.peerapi_port = Some(41234);
        peer_dp.peerapi_addrs = vec![peer_v4];
        let peer_activity_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        {
            let hits = Arc::clone(&peer_activity_hits);
            peer_dp.set_activity_hook(Arc::new(move || {
                hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }));
        }

        let (spoof_tx, mut spoof_rx) =
            tokio::sync::mpsc::unbounded_channel::<ts_packet::PacketMut>();
        let peer_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some((_pid, pkts)) = from_dp.recv() => {
                        let res = peer_dp.process_inbound(pkts);
                        let reply: Vec<_> = res.to_peers.into_values().flatten().collect();
                        if !reply.is_empty() {
                            drop(to_dp.send((peer_pid, reply)));
                        }
                    }
                    Some(pkt) = spoof_rx.recv() => {
                        let sealed: Vec<_> = peer_dp
                            .wireguard
                            .send([(ts_tunnel::PeerId(1), vec![pkt])])
                            .to_peers
                            .into_values()
                            .flatten()
                            .collect();
                        if !sealed.is_empty() {
                            drop(to_dp.send((peer_pid, sealed)));
                        }
                    }
                    else => break,
                }
            }
        });

        let pinger = ControlPinger {
            peer_tracker: tracker.downgrade(),
            dataplane: dataplane.downgrade(),
            direct: direct.downgrade(),
            multiderp: multiderp.downgrade(),
            netstack: None,
            control: Arc::new(OnceLock::new()),
            enable_ipv6: true,
            tun_iface: watch::channel(None).1,
            test_self_node: Some(own),
        };

        let res4 = pinger
            .ping_with_timeout(peer_v4, PingType::Tsmp, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(res4.err.is_empty(), "IPv4 TSMP ping failed: {:?}", res4.err);
        assert_eq!(res4.node_ip, peer_v4.to_string());
        assert_eq!(res4.node_name, "tsmp-peer");
        assert_eq!(res4.peer_api_port, 41234);
        assert!(
            env.datapath_activity.idle_duration() < Duration::from_secs(5),
            "inject_outbound must stamp datapath_activity"
        );

        let res6 = pinger
            .ping_with_timeout(peer_v6, PingType::Tsmp, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(res6.err.is_empty(), "IPv6 TSMP ping failed: {:?}", res6.err);
        assert_eq!(res6.node_ip, peer_v6.to_string());
        assert_eq!(res6.peer_api_port, 0);
        assert_eq!(
            peer_activity_hits.load(std::sync::atomic::Ordering::Relaxed),
            2,
            "automatic TSMP pongs must update the responder's activity clock"
        );

        // Negative cases over the live, authenticated WireGuard session:
        // 1) Wrong destination (only `dst` differs) must NOT satisfy the waiter.
        let (waiter_dst,) = dataplane
            .ask(crate::dataplane::RegisterTsmpPing {
                peer_id: peer_pid,
                expected_src: peer_v4,
                expected_dst: self_v4,
                data: [0x55; 8],
            })
            .await
            .unwrap();
        let wrong_dst_pong = ts_packet::tsmp::TsmpPong {
            src: peer_v4,
            dst: "100.64.0.99".parse().unwrap(),
            data: [0x55; 8],
            peer_api_port: 41234,
            ip_id: 0,
        }
        .marshal()
        .unwrap();
        spoof_tx.send(wrong_dst_pong.into()).unwrap();
        assert!(
            waiter_dst.wait(Duration::from_millis(50)).await.is_none(),
            "TSMP pong with wrong destination must not satisfy waiter"
        );

        // 2) Wrong peer (only `peer_id` differs) must NOT satisfy the waiter.
        let (waiter_peer,) = dataplane
            .ask(crate::dataplane::RegisterTsmpPing {
                peer_id: ts_transport::PeerId(999),
                expected_src: peer_v4,
                expected_dst: self_v4,
                data: [0x66; 8],
            })
            .await
            .unwrap();
        let wrong_peer_pong = ts_packet::tsmp::TsmpPong {
            src: peer_v4,
            dst: self_v4,
            data: [0x66; 8],
            peer_api_port: 41234,
            ip_id: 0,
        }
        .marshal()
        .unwrap();
        spoof_tx.send(wrong_peer_pong.into()).unwrap();
        assert!(
            waiter_peer.wait(Duration::from_millis(50)).await.is_none(),
            "TSMP pong from wrong authenticated peer must not satisfy waiter"
        );

        peer_task.abort();
    }

    /// Real dataplane-pair end-to-end ICMPv4 & ICMPv6 ping through `ControlPinger` in TUN mode
    /// (`netstack: None`), proving the echo request is injected, encrypted, answered by the peer,
    /// and matched on `(peer_id, src, dst, id, seq, payload_token)`.
    #[tokio::test]
    async fn icmp_ping_end_to_end_over_real_dataplane_pair() {
        use std::collections::HashMap;
        use ts_bart::RoutingTable;

        let self_keys = ts_keys::NodeKeyPair::new();
        let peer_keys = ts_keys::NodeKeyPair::new();
        let self_v4: IpAddr = "100.64.0.1".parse().unwrap();
        let self_v6: IpAddr = "fd7a:115c:a1e0::1".parse().unwrap();
        let peer_v4: IpAddr = "100.64.0.2".parse().unwrap();
        let peer_v6: IpAddr = "fd7a:115c:a1e0::2".parse().unwrap();

        let mut env = test_env();
        env.enable_ipv6 = true;

        let mut p = peer_node("icmp-peer", [7; 32], vec![]);
        p.id = 43;
        p.node_key = peer_keys.public;
        p.addresses = vec![
            "100.64.0.2/32".parse().unwrap(),
            "fd7a:115c:a1e0::2/128".parse().unwrap(),
        ];
        p.tailnet_address.ipv4 = "100.64.0.2/32".parse().unwrap();
        p.tailnet_address.ipv6 = "fd7a:115c:a1e0::2/128".parse().unwrap();

        let mut own = peer_node("self-node", [8; 32], vec![]);
        own.id = 1;
        own.node_key = self_keys.public;
        own.addresses = vec![
            "100.64.0.1/32".parse().unwrap(),
            "fd7a:115c:a1e0::1/128".parse().unwrap(),
        ];

        let tracker = PeerTracker::spawn((
            env.clone(),
            watch::channel(None).1,
            watch::channel(None).1,
            no_logout(),
        ));
        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        let (_home_tx, home_rx) = watch::channel(None);
        let multiderp =
            crate::multiderp::Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
        let direct = DirectManager::spawn((env.clone(), dataplane.clone(), multiderp.clone()));

        dataplane
            .ask(crate::dataplane::SetPrivateKey {
                keys: Arc::new(self_keys.clone()),
            })
            .await
            .unwrap();
        let (utid, mut from_dp, to_dp) = dataplane
            .ask(crate::dataplane::NewUnderlayTransport)
            .await
            .unwrap();
        let (otid, _ov_to_dp, _ov_from_dp) = dataplane
            .ask(crate::dataplane::NewOverlayTransport)
            .await
            .unwrap();

        let map = ts_control::FoldedMap {
            peers: Arc::new(std::collections::BTreeMap::from([(
                p.id,
                Arc::new(p.clone()),
            )])),
            ..Default::default()
        };
        let opening = crate::compat::LegacyProjection::default()
            .project(ts_control::SessionOpen::Fresh, &map);
        tracker.ask(Arc::new(opening)).await.unwrap();
        let peer_pid = tracker
            .ask(peer_tracker::PeerIdByControlId { id: p.id })
            .await
            .unwrap()
            .unwrap();

        let mut or_out = ts_bart::Table::default();
        or_out.insert(
            ipnet::IpNet::from(peer_v4),
            ts_overlay_router::outbound::RouteAction::Wireguard(peer_pid),
        );
        or_out.insert(
            ipnet::IpNet::from(peer_v6),
            ts_overlay_router::outbound::RouteAction::Wireguard(peer_pid),
        );
        dataplane
            .tell(crate::route_updater::PeerRouteUpdate {
                inner: Arc::new(crate::route_updater::PeerRoutesInner {
                    overlay_out_routes: or_out,
                    underlay_routes: HashMap::from([(peer_pid, utid)]),
                    derp_routes: Default::default(),
                    udp_mirror_routes: Default::default(),
                }),
            })
            .await
            .unwrap();
        let mut or_in = ts_bart::Table::default();
        or_in.insert(
            ipnet::IpNet::from(self_v4),
            ts_overlay_router::inbound::RouteAction::ToOverlay(otid),
        );
        or_in.insert(
            ipnet::IpNet::from(self_v6),
            ts_overlay_router::inbound::RouteAction::ToOverlay(otid),
        );
        // Accept a second local address so the negative wrong-destination reply reaches the ICMP
        // waiter hook and is rejected by destination matching rather than dropped by `or_in`.
        or_in.insert(
            "100.64.0.99/32".parse().unwrap(),
            ts_overlay_router::inbound::RouteAction::ToOverlay(otid),
        );
        dataplane
            .tell(crate::route_updater::SelfRouteUpdate {
                overlay_in_routes: Arc::new(or_in),
            })
            .await
            .unwrap();
        let mut src_in = ts_bart::Table::default();
        src_in.insert(ipnet::IpNet::from(peer_v4), peer_pid);
        src_in.insert(ipnet::IpNet::from(peer_v6), peer_pid);
        dataplane
            .tell(crate::src_filter::SourceFilterState(Arc::new(src_in)))
            .await
            .unwrap();
        drop(dataplane.ask(crate::dataplane::PacketPumpAbortHandle).await);

        // Peer DataPlane: accept ICMP echo requests and synthesize ICMPv4/ICMPv6 echo replies.
        struct AcceptAll;
        impl ts_packetfilter::Filter for AcceptAll {
            fn match_for(
                &self,
                _info: &ts_packetfilter::PacketInfo,
                _caps: &mut dyn Iterator<Item = &str>,
            ) -> Option<&str> {
                Some("test")
            }
        }
        let mut peer_dp = ts_dataplane::DataPlane::new(peer_keys);
        peer_dp.packet_filter = Arc::new(AcceptAll);
        peer_dp.wireguard.upsert_peer(
            ts_tunnel::PeerId(1),
            ts_tunnel::PeerConfig {
                key: self_keys.public,
                psk: [0u8; 32].into(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
        peer_dp.ur_out.table.insert(
            ts_transport::PeerId(1),
            ts_transport::UnderlayTransportId(0),
        );
        let mut p_or_out = ts_bart::Table::default();
        p_or_out.insert(
            ipnet::IpNet::from(self_v4),
            ts_overlay_router::outbound::RouteAction::Wireguard(ts_transport::PeerId(1)),
        );
        p_or_out.insert(
            ipnet::IpNet::from(self_v6),
            ts_overlay_router::outbound::RouteAction::Wireguard(ts_transport::PeerId(1)),
        );
        peer_dp.or_out.swap(p_or_out);
        let mut p_src_in = ts_bart::Table::default();
        p_src_in.insert(ipnet::IpNet::from(self_v4), ts_transport::PeerId(1));
        p_src_in.insert(ipnet::IpNet::from(self_v6), ts_transport::PeerId(1));
        peer_dp.src_filter_in = p_src_in.into();
        let mut p_or_in = ts_bart::Table::default();
        p_or_in.insert(
            ipnet::IpNet::from(peer_v4),
            ts_overlay_router::inbound::RouteAction::ToOverlay(ts_transport::OverlayTransportId(0)),
        );
        p_or_in.insert(
            ipnet::IpNet::from(peer_v6),
            ts_overlay_router::inbound::RouteAction::ToOverlay(ts_transport::OverlayTransportId(0)),
        );
        peer_dp.or_in.swap(p_or_in);

        let (spoof_tx, mut spoof_rx) =
            tokio::sync::mpsc::unbounded_channel::<ts_packet::PacketMut>();
        let peer_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    Some((_pid, pkts)) = from_dp.recv() => {
                        let res = peer_dp.process_inbound(pkts);
                        let mut replies: Vec<_> = res.to_peers.into_values().flatten().collect();
                        for pkt in res.to_local.into_values().flatten() {
                            if let Some(reply_pkt) =
                                ts_dataplane::build_icmp_echo_reply_for_request(pkt.as_ref())
                            {
                                let out = peer_dp.inject_outbound(reply_pkt);
                                replies.extend(out.to_peers.into_values().flatten());
                            }
                        }
                        if !replies.is_empty() {
                            drop(to_dp.send((peer_pid, replies)));
                        }
                    }
                    Some(pkt) = spoof_rx.recv() => {
                        let sealed: Vec<_> = peer_dp
                            .wireguard
                            .send([(ts_tunnel::PeerId(1), vec![pkt])])
                            .to_peers
                            .into_values()
                            .flatten()
                            .collect();
                        if !sealed.is_empty() {
                            drop(to_dp.send((peer_pid, sealed)));
                        }
                    }
                    else => break,
                }
            }
        });

        let pinger = ControlPinger {
            peer_tracker: tracker.downgrade(),
            dataplane: dataplane.downgrade(),
            direct: direct.downgrade(),
            multiderp: multiderp.downgrade(),
            netstack: None,
            control: Arc::new(OnceLock::new()),
            enable_ipv6: true,
            tun_iface: watch::channel(None).1,
            test_self_node: Some(own),
        };

        for dst in [peer_v4, peer_v6] {
            let res = pinger
                .ping_with_timeout(dst, PingType::Icmp, Duration::from_secs(2))
                .await
                .unwrap();
            assert!(
                res.err.is_empty(),
                "ICMP ping to {dst} failed: {:?}",
                res.err
            );
            assert_eq!(res.node_ip, dst.to_string());
            assert_eq!(res.node_name, "icmp-peer");
        }

        // Negative cases over the live, authenticated WireGuard session:
        // 1) Wrong destination (only `dst` differs) must NOT satisfy the waiter.
        let (waiter_dst,) = dataplane
            .ask(crate::dataplane::RegisterIcmpPing {
                peer_id: peer_pid,
                expected_src: peer_v4,
                expected_dst: self_v4,
                id: 0x4242,
                seq: 7,
                payload_token: [0x11; 8],
            })
            .await
            .unwrap();
        let req_wrong_dst = ts_dataplane::build_icmp_echo_request(
            "100.64.0.99".parse().unwrap(),
            peer_v4,
            0x4242,
            7,
            &[0x11; 8],
        )
        .unwrap();
        let wrong_dst_reply =
            ts_dataplane::build_icmp_echo_reply_for_request(req_wrong_dst.as_ref()).unwrap();
        spoof_tx.send(wrong_dst_reply).unwrap();
        assert!(
            !waiter_dst.wait(Duration::from_millis(50)).await,
            "ICMP reply with wrong destination must not satisfy waiter"
        );

        // 2) Wrong peer (only `peer_id` differs) must NOT satisfy the waiter.
        let (waiter_peer,) = dataplane
            .ask(crate::dataplane::RegisterIcmpPing {
                peer_id: ts_transport::PeerId(999),
                expected_src: peer_v4,
                expected_dst: self_v4,
                id: 0x4343,
                seq: 8,
                payload_token: [0x22; 8],
            })
            .await
            .unwrap();
        let req_wrong_peer =
            ts_dataplane::build_icmp_echo_request(self_v4, peer_v4, 0x4343, 8, &[0x22; 8]).unwrap();
        let wrong_peer_reply =
            ts_dataplane::build_icmp_echo_reply_for_request(req_wrong_peer.as_ref()).unwrap();
        spoof_tx.send(wrong_peer_reply).unwrap();
        assert!(
            !waiter_peer.wait(Duration::from_millis(50)).await,
            "ICMP reply from wrong authenticated peer must not satisfy waiter"
        );

        peer_task.abort();
    }

    /// In TUN mode (`netstack: None`), PeerAPI ping must
    /// NEVER fall back to a plain host dial when no TUN interface is active or binding to the TUN
    /// interface fails. An IPv6 target of a peer that advertises an IPv4 PeerAPI endpoint uses
    /// that IPv4 endpoint (Go `peerapi.go:1133-1153`).
    #[tokio::test]
    async fn peer_api_ping_in_tun_mode_fails_closed_without_bound_tun() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let accepted_c = Arc::clone(&accepted);
        let guard_task = tokio::spawn(async move {
            if listener.accept().await.is_ok() {
                accepted_c.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });

        let mut p = peer();
        p.addresses = vec![
            "127.0.0.1/32".parse().unwrap(),
            "fd7a:115c:a1e0::2/128".parse().unwrap(),
        ];
        p.tailnet_address.ipv4 = "127.0.0.1/32".parse().unwrap();
        p.tailnet_address.ipv6 = "fd7a:115c:a1e0::2/128".parse().unwrap();
        p.peerapi_port = Some(port);

        let (mut pinger, _tracker, _dp, _direct) = pinger_with(vec![p]).await;
        let ip4: IpAddr = "127.0.0.1".parse().unwrap();
        let ip6: IpAddr = "fd7a:115c:a1e0::2".parse().unwrap();

        // 1. No active TUN interface: must fail closed and never dial loopback.
        let no_tun = pinger.ping(ip4, PingType::PeerApi).await.unwrap();
        assert_eq!(
            no_tun.err,
            "PeerAPI ping in TUN mode requires an active TUN interface"
        );

        // 2. IPv6 target of a peer with an IPv4 PeerAPI endpoint resolves the IPv4 endpoint
        //    (reaches the TUN-interface check rather than failing "no PeerAPI base found").
        let v6_to_v4 = pinger.ping(ip6, PingType::PeerApi).await.unwrap();
        assert_eq!(
            v6_to_v4.err,
            "PeerAPI ping in TUN mode requires an active TUN interface"
        );

        // 3. Nonexistent TUN interface name: bind fails closed and never dials loopback.
        let (tx, rx) = watch::channel(Some(crate::env::TunInterface {
            name: "ts-nonexistent-tun0".to_string(),
            index: core::num::NonZeroU32::new(999_999).unwrap(),
        }));
        pinger.tun_iface = rx;
        let bad_iface = pinger.ping(ip4, PingType::PeerApi).await.unwrap();
        assert!(!bad_iface.err.is_empty());
        drop(tx);

        // 4. Existing OS interface (`lo0` on macOS, `lo` on Linux) paired with a DIFFERENT index:
        //    must be refused without connecting to the loopback listener.
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            #[cfg(target_os = "macos")]
            let lo_name = "lo0";
            #[cfg(target_os = "linux")]
            let lo_name = "lo";
            let c_lo = std::ffi::CString::new(lo_name).unwrap();
            // SAFETY: `c_lo` is a valid NUL-terminated C string.
            let real_idx = unsafe { libc::if_nametoindex(c_lo.as_ptr()) };
            assert_ne!(real_idx, 0, "loopback interface {lo_name} must exist");
            let wrong_idx = core::num::NonZeroU32::new(real_idx + 100).unwrap();
            let (tx_mismatch, rx_mismatch) = watch::channel(Some(crate::env::TunInterface {
                name: lo_name.to_string(),
                index: wrong_idx,
            }));
            pinger.tun_iface = rx_mismatch;
            let mismatch = pinger.ping(ip4, PingType::PeerApi).await.unwrap();
            assert!(
                mismatch.err.contains("index mismatch"),
                "existing interface with wrong index must fail closed: got {:?}",
                mismatch.err
            );
            drop(tx_mismatch);
        }

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !accepted.load(std::sync::atomic::Ordering::SeqCst),
            "TUN-mode PeerAPI ping must never connect via a plain host dial or wrong ifindex"
        );
        guard_task.abort();
    }

    /// A PeerAPI ping that got its answer reports the URL it reached, and one that failed reports
    /// none (Go `ipn/ipnlocal/local.go:5046-5067,5083-5118`). The loopback interface stands in for
    /// the TUN interface.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn a_peer_api_ping_reports_the_url_it_reached() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            for status in ["200 OK", "403 Forbidden"] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(stream.read_u8().await.unwrap());
                }
                let answer = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
                stream.write_all(answer.as_bytes()).await.unwrap();
            }
        });

        let mut p = peer();
        p.addresses = vec!["127.0.0.1/32".parse().unwrap()];
        p.tailnet_address.ipv4 = "127.0.0.1/32".parse().unwrap();
        p.peerapi_port = Some(port);
        let (mut pinger, _tracker, _dp, _direct) = pinger_with(vec![p]).await;
        let name = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let c_name = std::ffi::CString::new(name).unwrap();
        // SAFETY: `c_name` is a valid NUL-terminated C string.
        let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        let loopback = crate::env::TunInterface {
            name: name.to_string(),
            index: core::num::NonZeroU32::new(index).expect("a loopback interface"),
        };
        let (_tun, tun_iface) = watch::channel(Some(loopback));
        pinger.tun_iface = tun_iface;

        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let reached = pinger.ping(ip, PingType::PeerApi).await.unwrap();
        assert_eq!(reached.err, "");
        assert_eq!(reached.peer_api_url, format!("http://127.0.0.1:{port}"));

        let refused = pinger.ping(ip, PingType::PeerApi).await.unwrap();
        assert_eq!(refused.err, "HTTP status 403");
        assert_eq!(refused.peer_api_url, "");
        server.await.unwrap();
    }
}

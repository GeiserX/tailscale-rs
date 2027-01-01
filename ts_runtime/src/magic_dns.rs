//! MagicDNS responder with a split-DNS / recursive forwarder.
//!
//! An in-netstack DNS server bound to `100.100.100.100:53`. It is authoritative for in-tailnet
//! peer names and control-pushed [`ExtraRecord`][ts_control::ExtraRecord]s, answering `A`/`AAAA`/
//! `PTR` for those directly — plus, for a peer control has marked with the `dns-subdomain-resolve`
//! node attribute ([`Node::resolves_subdomains`]), every name *under* that peer's name
//! ([`DnsView::subdomain_host_for`]). For names it is *not* authoritative for, it brings tsnet-style
//! split-DNS and recursive resolution:
//!
//! - Non-PTR queries below `.onion` get a local NXDOMAIN before any record or route lookup.
//! - **Local zones** ([`authoritative_zone_for`]): this node's own MagicDNS suffix (unless replaced
//!   by an exact control split-DNS route), negative split-DNS routes (empty upstream list),
//!   uncovered extra records, and tailnet reverse zones are answered locally before split-DNS
//!   routes are consulted (Go `resolveLocal`, `tsdns.go:803`). Unknown names under them get
//!   `NXDOMAIN` with the zone's `SOA`.
//! - **Split DNS** ([`DnsConfig::routes`]): for names outside every local zone, the longest
//!   matching suffix route forwards the query to one of that route's upstream resolvers.
//! - **Recursive** ([`default_resolvers`]): names matching no route are forwarded to the active
//!   exit node's DoH proxy, else the global resolvers ([`DnsConfig::resolvers`]), else, only with an
//!   exit node selected, the fallback resolvers ([`DnsConfig::fallback_resolvers`]).
//! - **Fail closed**: if no route and no resolver is configured, an unknown name gets `SERVFAIL`.
//! - **A refusing upstream does not end a forward**: a `REFUSED` or `SERVFAIL` from one upstream is
//!   a *soft* error — the next upstream on the route (or in the fallback list) is tried. A refusal
//!   is relayed to the client only when every upstream refused; a mix of failures is a SERVFAIL
//!   (see [`forward_query`]).
//!
//! Anti-leak / IPv6-off posture: upstream forwarding — UDP for the query, TCP for the hop raced
//! against it — goes only through an [`OverlayDialer`], so never over the network of the host. An
//! IPv6 upstream follows [`DnsView::enable_ipv6`]. AAAA handling for overlay peer/self/extra
//! records is gated on [`DnsView::tailnet_ipv6`] (default off): with the gate OFF an AAAA query
//! for a peer/self/extra record returns NoError with an empty answer (NODATA) rather than the
//! overlay v6 address — answering a v6 the IPv4-only client can't route would only create dead
//! connections and a fingerprint. With the gate ON, AAAA is answered from overlay data (the v6
//! overlay addr), as historically. Special-case AAAA answers (`magicdns.localhost-tailscale-daemon`
//! and 4via6 names) are answered directly as in Go. AAAA for names in a local zone is never
//! forwarded to a recursive upstream regardless of the gate.
//!
//! - The node does not accept the tailnet DNS config ([`DnsView::accept_dns`] is `false`, i.e.
//!   `--accept-dns` / `CorpDNS` off) => `REFUSED` for every query (the responder serves nothing,
//!   mirroring Go applying an empty `dns.Config` when `CorpDNS` is off).
//! - MagicDNS disabled (`magic_dns == false`) => extra records, split-DNS routes, resolvers and the
//!   full names of nodes still work, but the tailnet's zones are not ours.
//! - A qtype/class we don't serve authoritatively (anything but IN-class A/AAAA/PTR — TXT, SRV, MX,
//!   HTTPS/SVCB, a CHAOS-class query, …) => NODATA (empty NOERROR) for a known local name (or
//!   `NOTIMP` for `NS`/`SOA`/`HINFO`/`AXFR`), `NXDOMAIN` (with SOA) for an unknown name inside a
//!   local zone, and forwarded verbatim to upstream for an off-tailnet name — exactly like Go's
//!   resolver, NOT `REFUSED` (a stub reads REFUSED as "won't serve me" and abandons the resolver).
//!   An unknown name in the reverse zones of the tailnet's IPv4 and IPv6 ranges is NXDOMAIN for
//!   every qtype (never forwarded — anti-leak).
//! - A **negative** answer this node is authoritative for — an NXDOMAIN for a name inside a zone we
//!   serve (this node's own MagicDNS suffix, a negative split-DNS route, an uncovered extra record,
//!   or a tailnet reverse zone), or a NODATA for such a name — carries that zone's `SOA` in the
//!   authority section, advertising a 10-second negative-caching bound (RFC 2308). Without one,
//!   macOS `mDNSResponder` keeps an SOA-less negative answer on its own schedule, so a name queried
//!   shortly *before* a node was renamed to it stays unresolvable until something flushes the cache.
//!   Positive answers carry a 5-second TTL for the same reason in the other direction. `SERVFAIL`
//!   and `REFUSED` claim no zone and carry no SOA.
//! - Malformed query => dropped (no response).
//! - A reply larger than the UDP payload size the query advertised — its EDNS(0) OPT record, or 512
//!   bytes when it carried none or carried one this node will not act on (RFC 1035) — comes back
//!   as a short reply with the `TC` (truncated) bit set and no records, so the stub resolver knows to
//!   retry over TCP ([`check_response_size_and_set_tc`]). This applies to forwarded replies, where
//!   the query is relayed verbatim and so this is what catches an upstream that ignores the size its requestor
//!   asked for, and equally to answers this node composes itself. The retry that bit asks for is served
//!   by the `dns_over_tcp` server (TUN mode), which reaches the same [`decide`] through
//!   the same view — and which is never handed a `TC` bit for size, since a TCP client has no
//!   datagram to overflow (see [`ClientTransport`]).
//! - The hop to the **upstream** resolver makes the same retry on the client's behalf: a forwarded
//!   answer that comes back with `TC` set is re-asked of the same resolver over TCP, through the
//!   same [`OverlayDialer`] as the UDP hop ([`ask_upstream`]). Without
//!   it the client's own TCP retry lands back on a UDP hop and is answered with the same truncated
//!   message, and a name whose answer does not fit a datagram simply does not resolve through this
//!   node. The TCP hop is also **raced** against a slow or failed UDP hop, as Go's forwarder races
//!   them: it joins after [`UDP_RACE_TIMEOUT`] (at once for a TCP client, or when the UDP hop has
//!   already failed), so a resolver whose UDP path drops but whose TCP path answers still resolves.
//!   Control's `dns-forwarder-disable-tcp-retries` node attribute is the *off* switch for all of it
//!   ([`DnsView::upstream_tcp_retry`]); the TCP hop is on by default.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
    reply::DelegatedReply,
};
use netstack::{CreateSocket, netcore::Channel};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};
use ts_control::{DnsConfig, DnsResolver, Node};
use ts_dns_wire::{
    Name, QType, Question, RData, Rcode, SoaZone, decode_query, encode_response_with_query_flags,
    same_question,
};

use crate::{
    Error,
    dns_forward_encrypted::DialTransport,
    env::Env,
    overlay_dialer::{OverlayDialer, OverlayStream, any_port},
    peer_tracker::{MapInstalled, PeerDb, PeerState},
};

/// How long to wait for an upstream resolver to answer a forwarded query before giving up.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
/// Cap on concurrent in-flight forwarded queries on the local `100.100.100.100:53` responder.
///
/// Each forward is spawned onto a task that holds an overlay UDP socket until the upstream answers
/// or [`UPSTREAM_TIMEOUT`] elapses. Without a cap, a local/tailnet client spraying distinct
/// forwardable names opens unbounded concurrent overlay sockets + tasks (a resource-exhaustion DoS
/// on a slow/black-holed upstream, since each lingers for the full timeout). Bound it the same way
/// the peerAPI DoH server bounds its request handlers ([`crate::peerapi`]'s `MAX_INFLIGHT`): acquire
/// a permit before spawning and drop the query fail-closed when saturated. A dropped DNS query is a
/// benign outcome — the stub resolver simply retries or times out — and Go's resolver likewise
/// bounds outstanding forwards rather than spawning without limit.
const MAX_INFLIGHT_FORWARDS: usize = 512;
/// Cap on how much of a forwarded upstream response we relay back to the stub resolver (a single
/// UDP datagram).
///
/// This is Go's `maxResponseBytes` — `const maxResponseBytes = 4095`, defined in
/// net/dns/resolver/tsdns.go @ 9ea7cba44591e0cd840c6c94d23274dd222059bf and used by the forwarder.
/// The odd-looking 4095 is deliberate upstream: `sendUDP` reads into a `maxResponseBytes+1` buffer
/// precisely so that a 4096-byte read is *detectable* as "the answer did not fit", and then cuts the
/// reply back to 4095 and sets `TC`. A 4096-byte answer is a truncated answer everywhere else in a
/// tailnet, so it has to be one here too: relaying it whole with `TC` clear is a message a Go peer
/// would have handed its stub resolver as truncated.
///
/// *Where the bound applies differs from Go*: here it is not a read bound and it does not bound
/// memory. [`forward_query`] reads with `recv_from_bytes`, which issues `Recv { max_len: None }`, so
/// the netstack has already copied the whole queued datagram out before [`cap_response`] sees it.
/// What bounds the read is the netstack UDP socket's receive ring —
/// `netcore::Config::udp_buffer_size`, 4 KiB by default and not overridden by `ts_runtime` — and
/// smoltcp drops a datagram larger than that ring at enqueue rather than delivering a chopped one.
/// That ring is 4096 and this cap is 4095, so the ring plays exactly the part Go's `+1` byte plays:
/// the one datagram size it can deliver and this cap cannot pass is the full-ring 4096-byte answer,
/// which [`cap_response`] then chops to 4095 and marks `TC` (pinned by
/// `full_ring_datagram_is_chopped_and_marked_truncated`).
///
/// The client's query is forwarded verbatim, so a client advertising a large EDNS UDP size can
/// elicit a legitimately large (1300–4095 byte) UDP answer (big TXT sets, DNSSEC, many-record
/// round-robins). Capping at the old 1232 truncated those and set TC, forcing a TCP retry — which
/// nothing served at the time, so the large answer became unreachable. 4095 relays them intact.
///
/// It is a **datagram** bound, and since [`ask_upstream`] gained its TCP retry it is applied as one:
/// an answer that came over the TCP hop and is going back to a TCP client never crossed a datagram
/// and is not cut here (see [`cap_response`]). Every other combination is, because a UDP hop could
/// not have delivered more than the receive ring anyway and a UDP client cannot be answered with
/// more than one datagram. So an answer over 4095 bytes reaches a UDP stub resolver marked `TC`:
/// without records if it exceeds what the client advertised, else cut to 4095 bytes. Either way
/// that is the retry RFC 1035 §4.2.1 asks it to make, and `dns_over_tcp` answers that retry whole.
pub(crate) const MAX_UPSTREAM_RESPONSE: usize = 4095;

/// The MagicDNS service IP. The netstack interface owns this address, so a `udp_bind` here
/// receives the tailnet's DNS traffic.
pub(crate) const MAGIC_DNS_IP: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
/// The IPv6 MagicDNS service IP, Go `tsaddr.TailscaleServiceIPv6` (`fd7a:115c:a1e0::53`).
///
/// In TUN mode the host routes both addresses into the TUN when the node has one of that family. The
/// UP pump there serves UDP/53 and TCP/53 MagicDNS, resets unserved TCP ports, answers ICMPv6 echo
/// requests, and absorbs every other packet to this address (Go v1.106.0
/// `wgengine/netstack/netstack.go:896-912,1741-1749,2053-2058`).
pub(crate) const MAGIC_DNS_IP_V6: Ipv6Addr =
    Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);
/// Symbolic name for the MagicDNS service endpoint, Go `dnsSymbolicFQDN`
/// (`net/dns/resolver/tsdns.go:45`).
const MAGIC_DNS_SYMBOLIC_NAME: &str = "magicdns.localhost-tailscale-daemon";
/// The DNS service port.
const MAGIC_DNS_PORT: u16 = 53;

/// The latest view the answer loop resolves queries against.
///
/// Updated by the actor's message handlers (from control `StateUpdate` and peer `PeerState`
/// updates) and read fresh by the answer loop for every packet.
#[derive(Clone, Default)]
pub(crate) struct DnsView {
    /// The DNS configuration. With `magic_dns == false` the tailnet's zones are not ours, but its
    /// records, routes and resolvers still count (Go v1.106.0
    /// `ipn/ipnlocal/node_backend.go:1603-1615,1703-1706`).
    pub(crate) cfg: DnsConfig,
    /// The current peer database, if we've seen a peer update.
    pub(crate) peers: Option<Arc<PeerDb>>,
    /// This node, if we've seen a self-node update.
    pub(crate) self_node: Option<Node>,
    /// The peerAPI DoH socket address of the currently-selected exit node, if one is active and can
    /// proxy DNS ([`Node::peerapi_doh_addr`]). When set, the MagicDNS *client* serve loop delegates
    /// recursive resolution to this address over the overlay instead of forwarding to the locally
    /// configured upstream resolvers — so recursive DNS egresses from the exit node, not this host.
    ///
    /// Only consumed by the local MagicDNS responder's serve loop (the client side). The peerAPI
    /// DoH *server* shares this same view but ignores this field: an exit-node DNS proxy resolves
    /// recursively itself (gated by `forward_exit_egress`), it never re-delegates to its own exit
    /// node. `None` with [`Self::exit_proxies_dns`] set means that the proxy cannot be reached.
    pub(crate) exit_doh: Option<SocketAddr>,
    /// Whether the active exit node proxies DNS, reachable or not ([`Node::can_proxy_dns`]). Only
    /// resolvers marked `use_with_exit_node` then count (Go v1.106.0
    /// `ipn/ipnlocal/node_backend.go:1674-1689`).
    pub(crate) exit_proxies_dns: bool,
    /// The stable ID of the currently-selected exit node, even when that exit node is
    /// WireGuard-only and does not offer a peerAPI DoH proxy (`exit_doh == None`). Used with
    /// [`Self::accept_routes`] and [`crate::src_filter::peer_routes`] so encrypted DNS dialing
    /// knows the exact installed overlay route set.
    pub(crate) exit_node_id: Option<ts_control::StableNodeId>,
    /// Per-address ownership change counters updated on every node/peer transition so PeerAPI
    /// detects an address that left its owner and returned between two observed views.
    pub(crate) address_epochs: crate::peerapi::AddressEpochs,
    /// The exit node selector this view was built for, also when the exit node is gone from the netmap
    /// or the selector matches no peer. Mirrors Go v1.106.0
    /// `routemanager.Prefs.ExitNodeSelected` (`ipn/ipnlocal/node_backend.go:971-975`,
    /// `net/routemanager/routemanager.go:115-123, 917-922`).
    pub(crate) exit_selector: Option<ts_control::ExitNodeSelector>,
    /// The tunnel is blocked ([`PeerState::withdrawn`]): no peer is the exit node, as Go then sets an
    /// empty `dns.Config` (v1.106.0 `ipn/ipnlocal/local.go:7194-7204`).
    pub(crate) withdrawn: bool,
    /// Whether the host's own routes decide how a resolver is reached, as with a TUN.
    pub(crate) tun: bool,
    /// Whether local LAN access is allowed while an exit node is active
    /// (`Env::exit_node_allow_lan_access()`, Go `ipn/ipnlocal/local.go:6978-6991`).
    pub(crate) exit_node_allow_lan_access: bool,
    /// Live exit-node preference cell from `Env::exit_node_rx`, read directly at dial-plan time
    /// so `set_exit_node` takes effect immediately before async view rebuilds land.
    pub(crate) live_exit_node: Option<watch::Receiver<Option<ts_control::ExitNodeSelector>>>,
    /// Live LAN-access preference cell from `Env::exit_node_allow_lan_access_rx`.
    pub(crate) live_exit_node_allow_lan_access: Option<watch::Receiver<bool>>,
    /// The peer routes that packets take now, from [`Env::installed_routes`].
    pub(crate) installed_routes: Option<watch::Receiver<crate::env::InstalledRoutes>>,
    /// DNS resolvers listed by control for the active WireGuard-only exit node
    /// (Go v1.106.0 `ipn/ipnlocal/local.go:8376-8396`, `wireguardExitNodeDNSResolvers`).
    pub(crate) exit_node_dns_resolvers: Vec<DnsResolver>,
    /// The resolvers that the host itself uses, for the names that nothing else covers. Only set where
    /// the host asks MagicDNS for all names because it cannot split DNS (Go v1.106.8
    /// `net/dns/manager.go`, `compileConfig`, where they become the route `.`).
    pub(crate) base_resolvers: Vec<DnsResolver>,
    /// The first DNS server of the host from before this node put its own address in the place of it.
    /// Only for the questions of peers, see [`PeerDnsResolver`](crate::peerapi_doh::PeerDnsResolver).
    pub(crate) hidden_host_resolver: Option<SocketAddr>,
    /// Whether this node accepts peer-advertised subnet routes (`--accept-routes`, from
    /// [`Env::accept_routes`]). Refreshed on every view rebuild so `is_tailnet_routed` matches
    /// the installed overlay routes.
    pub(crate) accept_routes: bool,
    /// Whether queries over the overlay may use IPv6 (from [`Env::enable_ipv6`], default `false`).
    /// Without it no query goes there to an IPv6 upstream, except in TUN mode to one in the tailnet
    /// or behind a subnet route. A server that the host asks on the local network does not need it. Set
    /// once from the runtime `Env` when the actor starts; never changes for the life of the runtime.
    pub(crate) enable_ipv6: bool,
    /// Whether this host uses IPv6 inside the tailnet (from [`Env::tailnet_ipv6`]). Without it, an
    /// AAAA query for a tailnet name gets no address (NODATA), because the host could not use one.
    /// With it, [`DnsView::node_addrs`] decides. Set once, like `enable_ipv6`.
    pub(crate) tailnet_ipv6: bool,
    /// Whether the tailnet's DNS configuration is accepted (`--accept-dns` / `CorpDNS`, from
    /// [`Env::accept_dns`]). When `false`, [`decide`] refuses every query (the responder serves
    /// nothing), mirroring Go applying an empty `dns.Config` when `CorpDNS` is off — so a node can
    /// join for connectivity without taking over DNS.
    ///
    /// Unlike [`enable_ipv6`](DnsView::enable_ipv6) (snapshotted once at actor spawn), this is
    /// runtime-settable via `Device::set_accept_dns`, so it is re-read from the live
    /// [`Env::accept_dns`] cell on **every** view rebuild (the `StateUpdate` and `PeerState`
    /// handlers), not just at spawn — otherwise a runtime toggle would never reach the served view.
    pub(crate) accept_dns: bool,
    /// The tailnet routes of this view ([`dial_routes`](crate::dns_forward_encrypted::dial_routes)),
    /// kept so that a query does not walk all peers.
    pub(crate) dial_routes: Option<Arc<[crate::dns_forward_encrypted::DialRoute]>>,
    /// The way out for the questions of peers behind an exit proxy ([`Self::for_peers`]). They then never
    /// use a socket of the host to a DNS server.
    pub(crate) exit_proxy: Option<Arc<ts_forwarder::ProxyExitDialer>>,
    /// The open connections to DNS-over-HTTPS servers. All views of one actor share them.
    pub(crate) doh_connections: crate::dns_forward_encrypted::Connections,
    /// The subnets of this host's interfaces, in place of the real ones.
    #[cfg(test)]
    pub(crate) attached_subnets: Option<Arc<std::sync::Mutex<Vec<ipnet::IpNet>>>>,
}

impl DnsView {
    /// The view before the first map.
    pub(crate) fn new(env: &Env, tun: bool) -> Self {
        let mut view = Self {
            enable_ipv6: env.enable_ipv6,
            tailnet_ipv6: env.tailnet_ipv6,
            live_exit_node: Some(env.exit_node_rx.clone()),
            live_exit_node_allow_lan_access: Some(env.exit_node_allow_lan_access_rx.clone()),
            installed_routes: Some(env.installed_routes.subscribe()),
            tun,
            ..Self::default()
        };
        view.update(env, None, None);
        view
    }

    /// This view for the questions of peers, which leave this node as their other traffic does. Behind a
    /// proxy they do not go to the resolvers of the host.
    pub(crate) fn for_peers(
        self: &Arc<Self>,
        exit_proxy: Option<&Arc<ts_forwarder::ProxyExitDialer>>,
    ) -> Arc<Self> {
        let mut view = self.clone();
        if let Some(proxy) = exit_proxy {
            let view = Arc::make_mut(&mut view);
            view.exit_proxy = Some(proxy.clone());
            view.base_resolvers.clear();
        }
        view
    }

    /// Take in the settings of a map, the peers it left installed, or both, and read the preferences
    /// again.
    ///
    /// Most maps are deltas that carry neither the DNS config nor the self node; the last ones seen
    /// stay (Go keeps both in its netmap until a response replaces them).
    pub(crate) fn update(
        &mut self,
        env: &Env,
        map: Option<&ts_control::StateUpdate>,
        state: Option<&PeerState>,
    ) {
        if let Some(cfg) = map.and_then(|map| map.dns_config.as_ref()) {
            self.cfg = cfg.clone();
        }
        let mut nodes_changed = false;
        if let Some(node) = map.and_then(|map| map.node.as_ref()) {
            self.self_node = Some(node.clone());
            nodes_changed = true;
        }
        if let Some(state) = state {
            self.peers = Some(state.peers.clone());
            self.withdrawn = state.withdrawn;
            nodes_changed = true;
        }
        if nodes_changed {
            self.address_epochs
                .record(self.self_node.as_ref(), self.peers.as_deref());
        }
        self.accept_dns = env.accept_dns();
        self.accept_routes = env.accept_routes();
        self.exit_selector = env.exit_node();
        self.exit_node_allow_lan_access = env.exit_node_allow_lan_access();
        self.refresh_exit();
    }

    /// Resolve [`Self::exit_selector`] against the peers and set all that DNS takes from the exit
    /// node, and the routes that depend on it. This is the only place that does.
    pub(crate) fn refresh_exit(&mut self) {
        let peers = self.peers.as_deref().filter(|_| !self.withdrawn);
        let exit = self.exit_selector.as_ref().zip(peers);
        let exit = exit.and_then(|(selector, peers)| {
            let id = selector.resolve(peers.peers().values())?;
            peers.peers().values().find(|peer| peer.stable_id == id)
        });
        let own = self.self_node.as_ref().map(|node| &node.tailnet_address);
        let has_v4 = own.is_none_or(|own| !own.ipv4.addr().is_unspecified());
        let v6_in_use = self.enable_ipv6 || self.tailnet_ipv6;
        let has_v6 = v6_in_use && own.is_some_and(|own| !own.ipv6.addr().is_unspecified());
        let proxy = exit.filter(|exit| exit.can_proxy_dns());
        let doh = proxy.and_then(|exit| exit.peerapi_addr_for(has_v4, has_v6));
        let proxies_dns = proxy.is_some();
        let resolvers = exit
            .map(wireguard_exit_node_dns_resolvers)
            .unwrap_or_default();
        self.exit_node_id = exit.map(|exit| exit.stable_id.clone());
        self.exit_proxies_dns = proxies_dns;
        self.exit_doh = doh;
        self.exit_node_dns_resolvers = resolvers;
        self.dial_routes = Some(crate::dns_forward_encrypted::dial_routes(self).into());
    }

    /// Whether the user's selection is still the one this view was built for. Until the view of a new
    /// selection is there, nothing is forwarded: this one names the resolvers of the previous exit
    /// node.
    pub(crate) fn exit_node_is_current(&self) -> bool {
        (self.live_exit_node.as_ref()).is_none_or(|rx| *rx.borrow() == self.exit_selector)
    }

    /// This node's own MagicDNS zone suffix when MagicDNS is enabled and a self node with a
    /// tailnet is known (Go v1.106.8 `ipn/ipnlocal/node_backend.go:1644-1647`,
    /// `ipn/ipnlocal/local.go:6997-7019` `magicDNSRootDomains`).
    ///
    /// Only this node's own tailnet suffix is a local zone; custom search domains in
    /// [`DnsConfig::search_domains`] belong to the OS search list only. Without a self node there
    /// is no local zone.
    fn magic_dns_zone(&self) -> Option<String> {
        if !self.cfg.magic_dns {
            return None;
        }
        let tailnet = self.self_node.as_ref()?.tailnet.as_deref()?;
        let trimmed = tailnet.trim_end_matches('.');
        (!trimmed.is_empty()).then(|| trimmed.to_ascii_lowercase())
    }

    /// Find the node (peer or self) that answers to `name`, case/dot-insensitively. With MagicDNS
    /// off only its full name counts (Go v1.106.0 `ipn/ipnlocal`, `nodeByFQDNLocked`).
    fn node_by_name(&self, name: &str) -> Option<Node> {
        self.node_by_any_name(name)
            .filter(|node| self.cfg.magic_dns || node.fqdn(false).eq_ignore_ascii_case(name))
    }

    fn node_by_any_name(&self, name: &str) -> Option<Node> {
        if let Some(node) = self
            .peers
            .as_ref()
            .and_then(|p| p.get(&name).map(|(_, n)| n.clone()))
        {
            return Some(node);
        }

        self.self_node
            .as_ref()
            .filter(|n| n.matches_name(name))
            .cloned()
    }

    /// Find the node a **parent** of `canon` names, when that node is a *subdomain host* — a node
    /// control has set the `dns-subdomain-resolve` attribute on
    /// ([`Node::resolves_subdomains`]), meaning every name under it resolves to its addresses.
    ///
    /// Mirrors the miss path of Go's resolver (`net/dns/resolver/tsdns.go`): a name that matches no
    /// host walks its parents (`util/dnsname`'s `Parent`) and answers from the first parent that is
    /// a subdomain host. The walk is over *every* parent, not one level: for a node `machine`, both
    /// `my.machine` and `be.my.machine` resolve to it.
    ///
    /// Two bounds keep the walk from becoming a wildcard:
    ///
    /// - It stops at this node's **MagicDNS zone** ([`DnsView::magic_dns_zone`]). `user.ts.net` is
    ///   the zone apex, not a host under it, so the walk never climbs past it into names this node
    ///   is not authoritative for.
    /// - A candidate parent must be **fully qualified** (at least two labels) and is matched
    ///   *exactly*, with no search-domain qualification. Unlike [`DnsView::local_addrs`]'s exact
    ///   lookup, the walk must not expand a short name against the search list: the peer-name index
    ///   also holds bare hostnames, so a peer named after a public suffix (`com`, `dev`) carrying
    ///   the attribute would otherwise swallow every name under that suffix — a hijack Go cannot
    ///   perform, because its resolver does no search-list expansion at all (the client stub does).
    ///   A stub resolver qualifies a short name against the search list before asking, so the
    ///   fully-qualified form is what arrives here anyway.
    fn subdomain_host_for(&self, canon: &str) -> Option<Node> {
        let magic_zone = self.magic_dns_zone();
        let mut parent = canon;
        while let Some((_, rest)) = parent.split_once('.') {
            parent = rest;
            // A bare label is never a candidate (see the doc comment): nothing is left to walk.
            if !parent.contains('.') {
                return None;
            }
            // The tailnet zone apex itself: stop rather than climb out of the zone we serve.
            if magic_zone.as_deref() == Some(parent) {
                return None;
            }
            if let Some(node) = self.node_by_name(parent)
                && node.resolves_subdomains()
            {
                return Some(node);
            }
        }
        None
    }

    /// The addresses of `canon` if it is a name this node answers itself, whatever the query type:
    /// of a node IPv4 first, of an extra record in control's order. A tailnet peer/self match
    /// wins first — tried as written and then qualified by each tailnet search domain (so a
    /// short/partially-qualified name like `host` or `host.user` still resolves to
    /// `host.user.ts.net`). Failing that, the control-pushed [`ExtraRecord`]s of the name answer,
    /// matched as a fully-qualified name only (no search-domain expansion — like Go tsnet,
    /// ExtraRecords are authoritative FQDN entries, not subject to client search-list qualification).
    /// Only when nothing matched the name *exactly* does the subdomain-host parent walk run
    /// ([`DnsView::subdomain_host_for`]) — so an exact name always beats a parent match, as it does
    /// upstream, where the parent walk is the lookup-miss path.
    /// Still fail-closed: only ever resolves to a known tailnet peer/self or an explicitly
    /// control-pushed static record — never anything else.
    ///
    /// `Some` without an address of the queried family is NODATA: the name exists (Go v1.106.0
    /// `net/dns/resolver/tsdns.go:813-839`).
    fn local_addrs(&self, canon: &str) -> Option<Vec<IpAddr>> {
        let search_domains = self
            .cfg
            .search_domains
            .iter()
            .filter(|_| self.cfg.magic_dns);
        let node = self.node_by_name(canon).or_else(|| {
            search_domains
                .map(|suffix| format!("{canon}.{suffix}"))
                .find_map(|name| self.node_by_name(&name))
        });
        if node.is_none() {
            let records = self.cfg.extra_records.iter();
            let addrs: Vec<IpAddr> = records
                .filter(|rec| rec.name == canon)
                .map(|rec| rec.addr)
                .collect();
            if !addrs.is_empty() {
                return Some(addrs);
            }
        }
        let node = node.or_else(|| self.subdomain_host_for(canon))?;
        Some(self.node_addrs(&node))
    }

    /// The addresses MagicDNS gives for `node`, IPv4 first.
    ///
    /// As in Go, a node with an IPv4 address is known by that one alone, because nothing says that
    /// it can speak IPv6, unless control sets the `magicdns-aaaa` attribute on this node. A node
    /// with only IPv6 gives its IPv6 address (v1.106.0
    /// `ipn/ipnlocal/node_backend.go:1266-1278,1353-1388`). Go's rule for a querier with only IPv6 is
    /// left out: this node always has an IPv4 address.
    fn node_addrs(&self, node: &Node) -> Vec<IpAddr> {
        let want_aaaa = self
            .self_node
            .as_ref()
            .is_some_and(|me| me.has_node_attr("magicdns-aaaa"));
        let own = &node.tailnet_address;
        let v4 = Some(own.ipv4.addr()).filter(|ip| !ip.is_unspecified());
        let v6 =
            Some(own.ipv6.addr()).filter(|ip| !ip.is_unspecified() && (v4.is_none() || want_aaaa));
        v4.map(IpAddr::from)
            .into_iter()
            .chain(v6.map(IpAddr::from))
            .collect()
    }

    /// Whether an exit node is selected — reads the live preference cell when attached
    /// (closing any race between `set_exit_node` returning and async view updates), falling back
    /// to the snapshotted fields for test `DnsView` literals.
    pub(crate) fn exit_node_is_selected(&self) -> bool {
        if let Some(rx) = &self.live_exit_node {
            rx.borrow().is_some()
        } else {
            self.exit_selector.is_some() || self.exit_node_id.is_some()
        }
    }

    /// Whether LAN access is currently allowed while an exit node is active.
    pub(crate) fn exit_node_allows_lan_access(&self) -> bool {
        if let Some(rx) = &self.live_exit_node_allow_lan_access {
            *rx.borrow()
        } else {
            self.exit_node_allow_lan_access
        }
    }

    /// Whether a split-DNS route with these upstreams counts. While an exit node proxies DNS, only
    /// the ones marked for it do, and negative routes (Go v1.106.0
    /// `ipn/ipnlocal/node_backend.go:1468-1486`).
    fn route_applies(&self, upstreams: &[DnsResolver]) -> bool {
        upstreams.is_empty()
            || !self.exit_proxies_dns
            || upstreams.iter().any(|r| r.use_with_exit_node)
    }

    /// Find the node (peer or self) that owns the IP `ip`: one of the node's two tailnet addresses,
    /// or any further single address that control gave it. A peer comes before self, and the peer
    /// with the highest ID before others, as in Go (`ipn/ipnlocal/node_backend.go:749-771`). A peer
    /// whose key has expired has no tunnel, so it comes after the live ones, as in
    /// [`peer_at`](crate::src_filter::peer_at).
    fn node_by_ip(&self, ip: IpAddr) -> Option<Node> {
        // The placeholder for a family that a node has no address in.
        if ip.is_unspecified() {
            return None;
        }
        // Not by the address index: it has only two addresses of each peer, so it would prefer the
        // peer that has `ip` among those.
        let has_ip = |n: &&Node| {
            IpAddr::from(n.tailnet_address.ipv4.addr()) == ip
                || IpAddr::from(n.tailnet_address.ipv6.addr()) == ip
                || n.addresses.contains(&ip.into())
        };
        let peers = self.peers.as_ref();
        let peers = peers.into_iter().flat_map(|p| p.peers().values());
        peers
            .filter(has_ip)
            .max_by_key(|n| (!n.expired, n.id))
            .or_else(|| self.self_node.as_ref().filter(has_ip))
            .cloned()
    }

    /// The name a `PTR` query for `ip` is answered with (Go v1.106.0
    /// `net/dns/resolver/tsdns.go:950-988`). An IPv6 address derived from an IPv4 one belongs to the
    /// node with that IPv4 address, and MagicDNS's own addresses have a symbolic name. The records of
    /// control come before the nodes.
    pub(crate) fn ptr_target(&self, ip: IpAddr) -> Option<String> {
        let v4 = match ip {
            IpAddr::V6(v6) => tailnet_6to4(v6).map(IpAddr::from),
            IpAddr::V4(_) => None,
        };
        v4.into_iter().chain([ip]).find_map(|ip| {
            if ip == MAGIC_DNS_IP || ip == MAGIC_DNS_IP_V6 {
                return Some(MAGIC_DNS_SYMBOLIC_NAME.to_owned());
            }
            let record = self.cfg.extra_records.iter().find(|rec| rec.addr == ip);
            record
                .map(|rec| rec.name.clone())
                .or_else(|| self.node_by_ip(ip).map(|node| node.fqdn(false)))
        })
    }

    /// Decide how to resolve a non-overlay `name` against the split-DNS routes and recursive
    /// resolvers, returning the upstreams to forward to.
    ///
    /// Longest-suffix wins among [`DnsConfig::routes`]: a route's suffix matches `name` if `name`
    /// equals it or ends with `.suffix`. A matched route with a non-empty upstream list forwards
    /// there; a matched route with an **empty** list is a negative route ([`Upstreams::Block`] =>
    /// NXDOMAIN). With no route match, the [`default_resolvers`] or the
    /// [`base_resolvers`](Self::base_resolvers) resolve recursively; without any we stay fail-closed
    /// ([`Upstreams::None`] => SERVFAIL).
    fn route_for(&self, name: &str) -> Upstreams<'_> {
        // Go v1.106.8 net/dns/resolver/tsdns.go:803-809: resolveLocal checks every local domain
        // (MagicDNS suffix unless replaced by an exact route, negative split-DNS routes, uncovered
        // extra records, and tailnet reverse zones) BEFORE the forwarder sees the name.
        if authoritative_zone_for(self, name).is_some() {
            return Upstreams::Block;
        }
        // Go v1.106.0 ipn/ipnlocal/node_backend.go:1468-1486, 1685: when an exit node proxies DNS,
        // filter split-DNS routes BEFORE longest-suffix selection. Negative routes (empty lists)
        // are always kept; non-empty routes keep only `use_with_exit_node` resolvers and are
        // dropped when none remain so the query falls through to a shorter route or the exit node.
        let exit_active = self.exit_proxies_dns;
        let mut best: Option<(&str, Vec<DnsResolver>)> = None;
        for (suffix, upstreams) in &self.cfg.routes {
            if !suffix_matches(name, suffix) {
                continue;
            }
            if best.as_ref().is_some_and(|(b, _)| suffix.len() <= b.len()) {
                continue;
            }
            if upstreams.is_empty() {
                best = Some((suffix.as_str(), Vec::new()));
            } else if !self.route_applies(upstreams) {
                continue;
            } else if exit_active {
                let kept: Vec<DnsResolver> = upstreams
                    .iter()
                    .filter(|r| r.use_with_exit_node)
                    .cloned()
                    .collect();
                best = Some((suffix.as_str(), kept));
            } else {
                best = Some((suffix.as_str(), upstreams.clone()));
            }
        }

        if let Some((_, upstreams)) = best {
            return if upstreams.is_empty() {
                Upstreams::Block
            } else {
                // A deliberately-configured split-DNS route: not eligible for exit-node DoH
                // delegation — these upstreams (e.g. an internal resolver reachable over a subnet
                // route) must keep receiving the query directly.
                Upstreams::Route(upstreams)
            };
        }

        // An extra record that no route covers is a zone of its own: a name under it does not exist
        // (Go v1.106.0 `ipn/ipnlocal/node_backend.go:1643-1669`, `coverExtraRecords`). A route that
        // covers the record would have matched `name` above.
        if self
            .cfg
            .extra_records
            .iter()
            .any(|rec| suffix_matches(name, &rec.name))
        {
            return Upstreams::Block;
        }

        // `forward_plan_with_encrypted` delegates an empty list to the exit node's DoH proxy.
        let exit_node_selected = self.exit_node_is_selected();
        let default = default_resolvers(
            &self.cfg,
            self.exit_proxies_dns,
            exit_node_selected,
            &self.exit_node_dns_resolvers,
        );
        let base = (!self.base_resolvers.is_empty()).then_some(self.base_resolvers.as_slice());
        // Without an exit node, the resolvers of the host are there only if this node can reach none of
        // the tailnet's.
        let resolvers = if exit_node_selected {
            default.or(base)
        } else {
            base.or(default)
        };
        resolvers.map_or(Upstreams::None, Upstreams::Recursive)
    }

    /// Whether the forwarder may use TCP to an upstream resolver — to re-ask a truncated answer, or
    /// to race a slow or failed UDP hop ([`ask_upstream`]).
    ///
    /// On unless control's `dns-forwarder-disable-tcp-retries` node attribute is set on the **self**
    /// node ([`Node::disable_dns_forwarder_tcp_retries`]) — the attribute is the retry's *off*
    /// switch, not its on switch, so a node with no self-node update yet (and every tailnet that
    /// never set it) retries. Go reads the same knob at the same point:
    /// `skipTCP := skipTCPRetry() || (f.controlKnobs != nil &&
    /// f.controlKnobs.DisableDNSForwarderTCPRetries.Load())`, net/dns/resolver/forwarder.go:677 @
    /// `023255e8a27ec9f6a21d24e3eda21c052ff72af3`.
    ///
    /// Go's other disjunct, `skipTCPRetry()`, is a process-level environment knob and has no
    /// counterpart here: this tree carries no `envknob` equivalent, and the deployment switch a
    /// tailnet operator actually reaches for is the node attribute.
    pub(crate) fn upstream_tcp_retry(&self) -> TcpRetry {
        match &self.self_node {
            Some(node) if node.disable_dns_forwarder_tcp_retries() => TcpRetry::Disabled,
            _ => TcpRetry::Enabled,
        }
    }
}

/// The resolvers for the names that no route covers, `None` if there are none (Go v1.106.0
/// `ipn/ipnlocal/node_backend.go:1674-1730`, `DefaultResolvers`). An empty list is the exit node's
/// DoH proxy. Both the forwarder and the host's resolver settings go by this.
///
/// Fallback resolvers count only while an exit node is selected: the resolvers of the local
/// network are then out of reach.
pub(crate) fn default_resolvers<'a>(
    dns: &'a DnsConfig,
    exit_node_proxies_dns: bool,
    exit_node_selected: bool,
    wg_exit_resolvers: &'a [DnsResolver],
) -> Option<&'a [DnsResolver]> {
    if exit_node_proxies_dns {
        Some(&[])
    } else if !dns.resolvers.is_empty() {
        Some(&dns.resolvers)
    } else if !wg_exit_resolvers.is_empty() {
        Some(wg_exit_resolvers)
    } else if exit_node_selected && !dns.fallback_resolvers.is_empty() {
        Some(&dns.fallback_resolvers)
    } else {
        None
    }
}

/// Whether the forwarder may ask an upstream over **TCP** at all — to re-ask a truncated answer, or
/// to race a slow or failed UDP hop. Decided per query from the current view
/// ([`DnsView::upstream_tcp_retry`]) and carried to [`ask_upstream`], which is the only thing that
/// reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TcpRetry {
    /// Race the TCP hop against the UDP hop, and retry a `TC`-marked UDP answer over TCP, to the
    /// same resolver. The default.
    Enabled,
    /// UDP only, on every arm: relay whatever the UDP hop brings back, truncated or not, and never
    /// open a TCP connection. Control's `dns-forwarder-disable-tcp-retries` attribute.
    Disabled,
}

/// The upstreams a non-overlay query should be forwarded to (or why it should not be forwarded).
enum Upstreams<'a> {
    /// A split-DNS route matched: forward to these route-specific upstreams (never DoH-delegated).
    Route(Vec<DnsResolver>),
    /// No route matched: forward to these recursive (fallback/global) resolvers. Eligible for
    /// exit-node DoH delegation in the client serve loop.
    Recursive(&'a [DnsResolver]),
    /// A negative split-DNS route or the zone of an extra record matched: do not resolve
    /// (NXDOMAIN). The route's suffix is a zone
    /// this node is authoritative for — Go's `localDomains` is exactly the set of routes configured
    /// with no resolvers — so [`authoritative_zone_for`] finds it again when naming the negative
    /// answer's SOA zone.
    Block,
    /// No route and no resolver configured: fail closed (NXDOMAIN).
    None,
}

/// What the (sync) decision step concluded for a query: either a complete response to send back,
/// or a request to forward the original query to an upstream resolver.
pub(crate) enum Decision {
    /// A fully-formed response is ready to send.
    Reply(Vec<u8>),
    /// Forward the original query datagram to one of these upstream UDP resolvers; on success
    /// relay the upstream answer, on failure/timeout answer with the prebuilt `servfail` buffer
    /// (an off-tailnet name we failed to forward is a soft failure, not a cacheable non-existence —
    /// Go forwarder.go:1297-1307).
    Forward {
        /// UDP upstreams to try, in order (also used as fallback in `scheduled`).
        upstreams: Vec<SocketAddr>,
        /// Per-resolver race schedule (Go `resolversWithDelays`), carrying both encrypted
        /// (DoH / HTTP-over-WireGuard) and UDP targets with their start delays.
        scheduled: Vec<crate::dns_forward_encrypted::ScheduledUpstream>,
        /// The original query bytes to forward verbatim.
        query: Vec<u8>,
        /// Fallback SERVFAIL response if every upstream fails or times out.
        servfail: Vec<u8>,
        /// Whether this is a *recursive* (catch-all fallback/global resolver) forward, as opposed
        /// to a deliberately-configured split-DNS route. Only recursive forwards are eligible for
        /// exit-node DoH delegation in the client serve loop (see [`DnsView::exit_doh`]); split-DNS
        /// routes always stay on their configured upstreams (typically subnet-reachable internal
        /// resolvers). The peerAPI DoH *server* ignores this flag entirely.
        recursive: bool,
    },
}

/// Whether `name` is `suffix` or sits under it at a label boundary: `"a.corp"` matches `"corp"`,
/// `"acorp"` does not. An **empty** suffix never matches (defense-in-depth: an empty suffix would
/// otherwise make `ends_with("")` match every name and either over-route or treat everything as a
/// tailnet name — both leak-prone).
fn suffix_matches(name: &str, suffix: &str) -> bool {
    if suffix.is_empty() {
        return false;
    }
    name == suffix
        || (name.len() > suffix.len()
            && name.ends_with(suffix)
            && name.as_bytes()[name.len() - suffix.len() - 1] == b'.')
}

/// The reverse zone of the tailnet IPv6 range `fd7a:115c:a1e0::/48`, which Go answers itself
/// (v1.106.0 `ipn/ipnlocal/local.go:6892-6914`).
const TAILNET_IPV6_REVERSE_ZONE: &str = "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa";

/// Parse an unsigned 32-bit integer using Go `strconv.ParseUint(s, 0, 32)` base-0 rules:
/// `0x` hex, `0b` binary, `0o` or leading `0` octal, otherwise decimal, with Go's `underscoreOK`
/// rules for `_` separators (allowed between digits or right after a base prefix, never leading,
/// trailing, doubled, or between `0` and `x`/`b`/`o`). Leading `+`/`-` are rejected.
fn parse_go_uint32(s: &str) -> Option<u32> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() {
        return None;
    }
    let (radix, rest, has_base_prefix) =
        if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            (16, rest, true)
        } else if let Some(rest) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
            (2, rest, true)
        } else if let Some(rest) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
            (8, rest, true)
        } else if bytes[0] == b'0' && bytes.len() > 1 {
            (8, &s[1..], true)
        } else {
            (10, s, false)
        };
    if rest.is_empty() {
        return None;
    }
    let mut cleaned = String::with_capacity(rest.len());
    let mut prev_underscore = !has_base_prefix;
    for b in rest.bytes() {
        if b == b'_' {
            if prev_underscore {
                return None;
            }
            prev_underscore = true;
        } else if char::from(b).is_digit(radix) {
            cleaned.push(char::from(b));
            prev_underscore = false;
        } else {
            return None;
        }
    }
    if prev_underscore || cleaned.is_empty() {
        return None;
    }
    u32::from_str_radix(&cleaned, radix).ok()
}

/// Map an IPv4 address and 32-bit site ID into Tailscale's 4via6 range
/// `fd7a:115c:a1e0:b1a::/64` (Go v1.106.8 `net/tsaddr/tsaddr.go:311-322` `MapVia`).
fn map_via(site_id: u32, ip4: Ipv4Addr) -> Ipv6Addr {
    let mut octets = [0u8; 16];
    octets[..8].copy_from_slice(&[0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0x0b, 0x1a]);
    octets[8..12].copy_from_slice(&site_id.to_be_bytes());
    octets[12..16].copy_from_slice(&ip4.octets());
    Ipv6Addr::from(octets)
}

/// Map a 4via6 DNS name of the form `<ipv4-with-hyphens>-via-<site-id>[.<tailscale-domain>]` to
/// its IPv6 address (Go v1.106.8 `net/dns/resolver/tsdns.go:880-930` `resolveViaDomain`).
///
/// Returns `None` if `canon` is not a valid 4via6 name or `qtype` is not `A`, `AAAA`, or `ANY`.
/// Returns `Some(None)` for a valid 4via6 name queried with `A` (NODATA: the name exists but has
/// no IPv4 address), and `Some(Some(v6))` for `AAAA` or `ANY`.
fn resolve_via_domain(canon: &str, qtype: &QType) -> Option<Option<Ipv6Addr>> {
    if !matches!(qtype, QType::A | QType::Aaaa | QType::Other(QTYPE_ANY)) {
        return None;
    }
    if canon.len() < "0-0-0-0-via-0".len() || !canon.contains("-via-") {
        return None;
    }
    let (first_label, domain) = canon.split_once('.').unwrap_or((canon, ""));
    // Go dnsname.HasSuffix(domain, "ts.net") / "tailscale.net" requires a label before the suffix
    // (util/dnsname/dnsname.go:207-213), so bare "ts.net" and "tailscale.net" do not match.
    if !(domain.is_empty()
        || domain
            .strip_suffix(".ts.net")
            .is_some_and(|b| !b.is_empty())
        || domain
            .strip_suffix(".tailscale.net")
            .is_some_and(|b| !b.is_empty()))
    {
        return None;
    }
    let (v4_hyphens, site_id) = first_label.split_once("-via-")?;
    let ip4: Ipv4Addr = v4_hyphens.replace('-', ".").parse().ok()?;
    let site_id = parse_go_uint32(site_id)?;
    if matches!(qtype, QType::A) {
        return Some(None);
    }
    Some(Some(map_via(site_id, ip4)))
}

/// The address an `ip6.arpa` name stands for, if it is a whole one: 32 hex digits, the last digit
/// first (Go v1.106.0 `net/dns/resolver/tsdns.go:1386-1428`).
fn ptr_to_ipv6(canon: &str) -> Option<Ipv6Addr> {
    let digits = canon.strip_suffix(".ip6.arpa")?;
    let (mut bits, mut count) = (0u128, 0);
    for label in digits.rsplit('.') {
        let &[digit] = label.as_bytes() else {
            return None;
        };
        bits = (bits << 4) | u128::from(char::from(digit).to_digit(16)?);
        count += 1;
    }
    (count == 32).then(|| bits.into())
}

/// The IPv4 address in a tailnet IPv6 address that control derived from one,
/// `fd7a:115c:a1e0:ab12:4843:cd96:6200::/104` (Go v1.106.0 `net/tsaddr/tsaddr.go:104-157`,
/// `Tailscale6to4`).
fn tailnet_6to4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    match ip.octets() {
        [
            0xfd,
            0x7a,
            0x11,
            0x5c,
            0xa1,
            0xe0,
            0xab,
            0x12,
            0x48,
            0x43,
            0xcd,
            0x96,
            0x62,
            b,
            c,
            d,
        ] => Some(Ipv4Addr::new(100, b, c, d)),
        _ => None,
    }
}

/// The reverse zone of the tailnet's address ranges that contains `canon`: one of the 64
/// `<b>.100.in-addr.arpa` of `100.64.0.0/10`, or [`TAILNET_IPV6_REVERSE_ZONE`]. These are the zones that Go routes
/// to itself (v1.106.0 `ipn/ipnlocal/local.go:6892-6914`).
///
/// A name in them never goes to an upstream, whatever its type, whether or not MagicDNS is on, and
/// also when it is not the name of a whole address: it would tell a third party which tailnet address was looked up.
fn tailnet_reverse_zone(canon: &str) -> Option<String> {
    if suffix_matches(canon, TAILNET_IPV6_REVERSE_ZONE) {
        return Some(TAILNET_IPV6_REVERSE_ZONE.to_owned());
    }
    let octets = canon.strip_suffix(".100.in-addr.arpa")?;
    let second = octets.rsplit('.').next()?;
    let second = (64..=127).find(|b: &u8| b.to_string() == second)?;
    Some(format!("{second}.100.in-addr.arpa"))
}

/// The zone this node is authoritative for that contains `canon`, or `None` when it is not
/// authoritative for the name.
///
/// Mirrors Go `net/dns/resolver/tsdns.go` `authoritativeZoneFor`, which scans `Resolver.localDomains`.
/// Go's `localDomains` is exactly the set of control-pushed routes with **no** resolvers
/// (`net/dns/manager.go` `compileConfig`), so the equivalent set here is the union of:
///
/// - this node's own MagicDNS zone ([`DnsView::magic_dns_zone`]), unless a control-sent split-DNS
///   route for that exact suffix replaces it (Go `ipn/ipnlocal/node_backend.go:1644-1681`);
/// - the negative split-DNS routes (a route with an empty upstream list), the literal shape of
///   Go's `localDomains`;
/// - the extra records that neither of these nor another route covers, each a zone of its own (Go
///   `coverExtraRecords`);
/// - the [`tailnet_reverse_zone`] that covers a reverse name.
///
/// The longest match wins. Go returns the first match from an unordered slice; longest gives the
/// same answer whenever the zones nest (the usual case) and is a defensible tie-break when they
/// do not.
fn authoritative_zone_for(view: &DnsView, canon: &str) -> Option<String> {
    if let Some(zone) = tailnet_reverse_zone(canon) {
        return Some(zone);
    }

    let routes = &view.cfg.routes;
    let magic_zone = view.magic_dns_zone().filter(|zone| {
        !routes
            .iter()
            .any(|(suffix, up)| suffix == zone && !up.is_empty() && view.route_applies(up))
    });
    let records = view.cfg.extra_records.iter().map(|rec| rec.name.as_str());
    magic_zone
        .as_deref()
        .into_iter()
        .chain(
            routes
                .iter()
                .filter(|(_, upstreams)| upstreams.is_empty())
                .map(|(suffix, _)| suffix.as_str()),
        )
        .chain(records.filter(|name| {
            suffix_matches(canon, name)
                && !magic_zone
                    .as_deref()
                    .is_some_and(|zone| suffix_matches(name, zone))
                && !routes
                    .iter()
                    .any(|(suffix, up)| suffix_matches(name, suffix) && view.route_applies(up))
        }))
        .filter(|zone| suffix_matches(canon, zone))
        .max_by_key(|zone| zone.len())
        .map(str::to_owned)
}

/// The SOA record to attach to an authoritative **negative** answer (NXDOMAIN, or NODATA for a
/// name we serve), or `None` when this node is not authoritative for a zone containing the name.
///
/// Without it, a downstream cache decides for itself how long to remember the nonexistence: macOS
/// `mDNSResponder` holds an SOA-less negative answer for a long time, so a name queried shortly
/// *before* a node was renamed to it keeps failing until something flushes the cache. The SOA
/// bounds that at 10 seconds (RFC 2308), which is what Go's resolver advertises.
fn soa_for(view: &DnsView, canon: &str) -> Option<SoaZone> {
    let zone = authoritative_zone_for(view, canon)?;
    Some(SoaZone {
        zone: Name(zone.split('.').map(str::to_owned).collect()),
        serial: soa_serial(),
    })
}

/// The SOA SERIAL to publish: the response time in unix seconds.
///
/// A serial is meant to change only when the zone data does, but nothing consumes ours — this node
/// has no secondaries and serves no zone transfers — so Go uses the current time and so do we. It
/// is monotonic, cheap, and fits in a `u32` until 2106. A clock before the epoch yields 0 rather
/// than panicking; the value carries no meaning either way.
fn soa_serial() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() as u32)
}

/// Decide what to do with a single DNS query against `view`: either a complete response is ready
/// ([`Decision::Reply`]), the query should be forwarded to upstream resolvers
/// ([`Decision::Forward`]), or the packet should be dropped without answering (`None`).
///
/// Factored out of the socket loop so it can be unit-tested without a netstack: it does no I/O and
/// reads no state but `view` and the wall clock (the SOA SERIAL of a negative answer, which nothing
/// consumes — see [`soa_serial`]). It never panics and fails closed: an unknown, unroutable, or
/// tailnet-suffix name resolves to NXDOMAIN rather than leaking to an upstream resolver.
/// Build a 12-byte FORMERR header (no question section) echoing `id` and `query_flags` as Go
/// v1.106.0 `net/dns/resolver/tsdns.go:1233-1275,1488-1510` (`marshalResponse` with `Question.Type
/// == 0` and `RCode == RCodeFormatError`) does.
pub(crate) fn encode_formerr_header(query_flags: u16, id: u16) -> Vec<u8> {
    let empty_q = Question {
        name: Name(Vec::new()),
        qtype: QType::Other(0),
        qclass: 0,
    };
    encode_response_with_query_flags(query_flags, id, &empty_q, Rcode::FormErr, &[], None)
}

pub(crate) fn decide(view: &DnsView, buf: &[u8]) -> Option<Decision> {
    decide_if(view.accept_dns, view, buf)
}

/// [`decide`] for the question of a peer. `accept_dns` is about the DNS of this host only: Go's
/// `HandlePeerDNSQuery` does not look at it (v1.106.8 `net/dns/resolver/tsdns.go:505-560`).
pub(crate) fn decide_for_peer(view: &DnsView, buf: &[u8]) -> Option<Decision> {
    decide_if(true, view, buf)
}

fn decide_if(accept_dns: bool, view: &DnsView, buf: &[u8]) -> Option<Decision> {
    // Shorter than a 12-byte DNS header: no header ID or flags to echo, so drop silently.
    if buf.len() < DNS_HEADER_LEN {
        return None;
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let query_flags = u16::from_be_bytes([buf[2], buf[3]]);
    // Any packet with a 12-byte header whose question fails to parse (QR=1, QDCOUNT=0, truncated
    // question, bad name/pointer) gets a 12-byte FORMERR echoing the header ID and flags with no
    // question section, matching Go v1.106.0 net/dns/resolver/tsdns.go:1050-1063,1233-1275,1488-1501.
    let Ok(query) = decode_query(buf) else {
        return Some(Decision::Reply(encode_formerr_header(query_flags, id)));
    };
    let q = &query.question;

    let reply = |rcode, answers: &[RData]| {
        Decision::Reply(encode_response_with_query_flags(
            query_flags,
            id,
            q,
            rcode,
            answers,
            None,
        ))
    };
    // A negative answer (NXDOMAIN, or NODATA) for a name inside a zone we serve carries that zone's
    // SOA in the authority section, which bounds how long a downstream resolver may cache the
    // nonexistence (RFC 2308). `soa_for` returns `None` when we are not authoritative for the name,
    // in which case this is exactly `reply`.
    let reply_negative = |rcode, canon: &str| {
        Decision::Reply(encode_response_with_query_flags(
            query_flags,
            id,
            q,
            rcode,
            &[],
            soa_for(view, canon).as_ref(),
        ))
    };

    // Fail closed: the node doesn't accept the tailnet's DNS config (`--accept-dns` / `CorpDNS` is
    // false) => serve nothing. MagicDNS off is no reason to: the host still sends the names of the
    // extra records and split-DNS routes here. The `accept_dns` gate mirrors Go
    // applying an empty `dns.Config` when `CorpDNS` is off: the node ignores the control-pushed DNS
    // config and refuses every query. This one read site covers the netstack responder and (via
    // `tun_actor::plan_intercept`) the TUN query path. The questions of peers do not stop here.
    if !accept_dns {
        return Some(reply(Rcode::Refused, &[]));
    }

    // A literal dot inside a wire label is not a suffix boundary. Before joining labels,
    // follow x/net v0.62.0 dns/dnsmessage/message.go:2072-2078 and Go v1.106.0
    // net/dns/resolver/tsdns.go:1233-1239,1252-1262,1487-1500. The question failed
    // to parse, so FORMERR has no question section and never goes upstream.
    if q.name.0.iter().any(|label| label.contains('.')) {
        return Some(Decision::Reply(encode_formerr_header(query_flags, id)));
    }

    let canon = q.name.to_canon();

    // Go v1.106.0 net/dns/resolver/tsdns.go:1513-1520 handles PTR separately. For every
    // other type, resolveLocal rejects .onion before looking up hosts (lines 757-761,
    // RFC 7686). The leading dot excludes bare "onion" (util/dnsname/dnsname.go:207-213).
    if canon.ends_with(".onion") && !matches!(q.qtype, QType::Ptr) {
        return Some(reply_negative(Rcode::NxDomain, &canon));
    }

    // We only serve the internet (IN) class authoritatively. A non-IN class (CHAOS, HESIOD, the
    // ANY/255 class, ...) is NOT refused outright: Go's local resolver does no class check and
    // forwards such a query like any other name. Treat it as an unsupported authoritative type —
    // NODATA for a tailnet name, forward for an off-tailnet name — so a `CH TXT version.bind`
    // diagnostic or a `qclass=ANY` probe reaches upstream instead of getting REFUSED.
    const CLASS_IN: u16 = 1;
    if q.qclass != CLASS_IN {
        return Some(forward_or_nodata(view, &canon, buf, id, q, query_flags));
    }

    // Go v1.106.8 net/dns/resolver/tsdns.go:45,763-773: answer forward A and AAAA lookups for the
    // symbolic name returned by PTR queries on the MagicDNS service addresses.
    if canon == MAGIC_DNS_SYMBOLIC_NAME {
        match q.qtype {
            QType::A => return Some(reply(Rcode::NoError, &[RData::A(MAGIC_DNS_IP.octets())])),
            QType::Aaaa => {
                return Some(reply(
                    Rcode::NoError,
                    &[RData::Aaaa(MAGIC_DNS_IP_V6.octets())],
                ));
            }
            _ => {}
        }
    }

    // Go v1.106.8 net/dns/resolver/tsdns.go:774-777,880-930: synthesize 4via6 AAAA/ANY answers and
    // A NODATA replies for `<ipv4-with-hyphens>-via-<site-id>` names.
    if let Some(via) = resolve_via_domain(&canon, &q.qtype) {
        return Some(match via {
            Some(v6) => reply(Rcode::NoError, &[RData::Aaaa(v6.octets())]),
            None => reply_negative(Rcode::NoError, &canon),
        });
    }

    // The first of `addrs` that the query asks for. IPv6 only where this host uses it: elsewhere
    // the overlay v6 address would be unroutable — dead connections plus a fingerprint. Without an
    // address it is NODATA with the SOA, as Go sets `SOAZone` on exactly this case
    // (`rcode == RCodeSuccess && !ip.IsValid()` for an A/AAAA/ALL question). The name exists, so it is never forwarded either way.
    let reply_addr = |addrs: Vec<IpAddr>, wanted: fn(&IpAddr) -> bool| {
        let usable = |ip: &IpAddr| wanted(ip) && (ip.is_ipv4() || view.tailnet_ipv6);
        match addrs.into_iter().find(usable) {
            Some(IpAddr::V4(v4)) => reply(Rcode::NoError, &[RData::A(v4.octets())]),
            Some(IpAddr::V6(v6)) => reply(Rcode::NoError, &[RData::Aaaa(v6.octets())]),
            None => reply_negative(Rcode::NoError, &canon),
        }
    };

    Some(match &q.qtype {
        QType::A => match view.local_addrs(&canon) {
            Some(addrs) => reply_addr(addrs, IpAddr::is_ipv4),
            // Split-DNS / recursive upstreams (off-tailnet names); tailnet names fail closed to
            // NXDOMAIN inside `forward_or_nxdomain`.
            None => forward_or_nxdomain(view, &canon, buf, id, q, query_flags),
        },
        QType::Aaaa => match view.local_addrs(&canon) {
            Some(addrs) => reply_addr(addrs, IpAddr::is_ipv6),
            None => forward_or_nxdomain(view, &canon, buf, id, q, query_flags),
        },
        // ANY: one address is enough (Go v1.106.0 `net/dns/resolver/tsdns.go:840-849`).
        QType::Other(QTYPE_ANY) => match view.local_addrs(&canon) {
            Some(addrs) => reply_addr(addrs, |_| true),
            None => forward_or_nxdomain(view, &canon, buf, id, q, query_flags),
        },
        QType::Ptr if has_rdns_bonjour_prefix(&canon) => {
            // Go v1.106.0 net/dns/resolver/tsdns.go:1447-1450 delegates Bonjour PTR queries out
            // of `respondReverse` to `forwarder.forward`, which answers them locally with
            // NXDOMAIN (`forwarder.go:1370-1382`).
            Decision::Reply(nxdomain_for_query(buf, id, q))
        }
        QType::Ptr => {
            let ip = match q.name.ptr_to_ipv4() {
                Some(octets) => Some(IpAddr::from(octets)),
                None => ptr_to_ipv6(&canon).map(IpAddr::from),
            };
            match ip.and_then(|ip| view.ptr_target(ip)) {
                Some(fqdn) => {
                    let labels = fqdn.split('.').map(str::to_owned).collect();
                    reply(Rcode::NoError, &[RData::Ptr(Name(labels))])
                }
                // The name of a host, which has no PTR record.
                None if ip.is_none() && view.local_addrs(&canon).is_some() => {
                    reply(Rcode::NoError, &[])
                }
                // An address that no node has: NXDOMAIN in the tailnet's ranges, forwarded outside
                // them, as in Go.
                None => forward_or_nxdomain(view, &canon, buf, id, q, query_flags),
            }
        }
        // Anything else (TXT, SRV, MX, HTTPS/SVCB, CNAME, ...): we hold no authoritative record of
        // that type, so — like Go's resolver — forward it to upstream for an off-tailnet name and
        // return NODATA (empty NOERROR) for a tailnet-authoritative name. NOT REFUSED: a stub reads
        // REFUSED as "this server won't serve me" and abandons the resolver, which would break
        // ordinary client lookups (notably HTTPS/SVCB type 65, issued routinely by browsers for
        // HTTP/3 + ECH) for the same off-tailnet names whose A/AAAA already forward.
        QType::Other(_) => forward_or_nodata(view, &canon, buf, id, q, query_flags),
    })
}

/// For a name with no overlay answer, consult the split-DNS routes + recursive resolvers and
/// either forward (to UDP upstreams), answer authoritatively absent (NXDOMAIN), or fail soft
/// (SERVFAIL) when an off-tailnet name simply can't be forwarded.
///
/// Rcode parity with Go's resolver (`net/dns/resolver/tsdns.go` resolution order + `forwarder.go`):
/// - A **local-zone** name (this node's MagicDNS suffix unless replaced by an exact route, a
///   negative split-DNS route, an uncovered extra record, or a tailnet reverse zone —
///   `Upstreams::Block`) → **NXDOMAIN** with the zone's SOA.
/// - An **off-tailnet** name we cannot forward — no route and no resolver configured
///   (`Upstreams::None`), or a route whose resolvers are all filtered out (IPv6-only under the
///   IPv4-only egress) → **SERVFAIL**, matching Go forwarder.go:1207 ("no upstream resolvers set,
///   returning SERVFAIL"). A cacheable NXDOMAIN on a transient/structural inability to forward would
///   make a downstream stub cache the *non-existence* of a real name; SERVFAIL is a soft failure the
///   stub retries.
///
/// Anti-leak: a tailnet-suffix name and a name in a [`tailnet_reverse_zone`] are authoritative and
/// never forwarded — neither the name nor the query leaks to a third-party resolver.
fn forward_or_nxdomain(
    view: &DnsView,
    canon: &str,
    buf: &[u8],
    id: u16,
    q: &ts_dns_wire::Question,
    query_flags: u16,
) -> Decision {
    // NXDOMAIN for authoritative-absent names; SERVFAIL for an off-tailnet name we can't forward.
    // An authoritative NXDOMAIN carries the zone's SOA so a downstream cache bounds how long it
    // remembers the nonexistence (RFC 2308); a SERVFAIL never does — it asserts nothing to cache,
    // and we are not authoritative for the name we failed to forward.
    let nxdomain = |canon: &str| {
        encode_response_with_query_flags(
            query_flags,
            id,
            q,
            Rcode::NxDomain,
            &[],
            soa_for(view, canon).as_ref(),
        )
    };
    let servfail = servfail_for_query(buf, id, q);

    if tailnet_reverse_zone(canon).is_some() {
        return Decision::Reply(nxdomain(canon));
    }

    let route = view.route_for(canon);

    // Go v1.106.0 net/dns/resolver/forwarder.go:1366-1382: the forwarder answers a Bonjour browse
    // query with NXDOMAIN before it looks for an upstream, so the name never leaves the node, not
    // even to an exit node's DoH proxy. A name under a negative route is the exception: Go's
    // `resolveLocal` answers a name under a local domain itself (tsdns.go:803-810, the
    // authoritative NXDOMAIN with SOA below), so it never reaches the forwarder.
    if has_rdns_bonjour_prefix(canon) && !matches!(route, Upstreams::Block) {
        return Decision::Reply(nxdomain_for_query(buf, id, q));
    }

    let (resolvers, recursive): (std::borrow::Cow<'_, [DnsResolver]>, bool) = match route {
        Upstreams::Route(resolvers) => (std::borrow::Cow::Owned(resolvers), false),
        Upstreams::Recursive(resolvers) => (std::borrow::Cow::Borrowed(resolvers), true),
        // A negative split-DNS route is authoritative-absent (Go answers it from Hosts): NXDOMAIN.
        // Go's `localDomains` *is* this route set, so the route's own suffix names the zone.
        Upstreams::Block => return Decision::Reply(nxdomain(canon)),
        // No route and no resolver: an off-tailnet name we have nowhere to forward — SERVFAIL, not
        // a cacheable non-existence (Go forwarder.go:1207).
        Upstreams::None => return Decision::Reply(servfail),
    };

    let (scheduled, upstreams) =
        crate::dns_forward_encrypted::plan_scheduled_upstreams(Some(view), &resolvers);
    // A recursive forward with an exit node that proxies DNS needs no local upstream:
    // `forward_plan_with_encrypted` takes the marked resolvers or the proxy.
    if scheduled.is_empty() && !(recursive && view.exit_proxies_dns) {
        // We had a route but every resolver was filtered out (unsupported tls://, or
        // unbootstrapped https://): we cannot forward this off-tailnet name, so soft-fail rather
        // than assert non-existence.
        Decision::Reply(servfail)
    } else {
        Decision::Forward {
            upstreams,
            scheduled,
            query: buf.to_vec(),
            // All upstreams failing at runtime is also an inability to forward, not a non-existence
            // (Go forwarder.go:1297-1307): hand the forwarder a SERVFAIL fallback, not NXDOMAIN.
            servfail,
            recursive,
        }
    }
}

/// The SERVFAIL this node synthesizes for an off-tailnet name it could not forward: no upstream to
/// ask, or — as [`Decision::Forward`]'s fallback — every upstream failed without leaving a response
/// [`forward_walk`] relays.
///
/// Go's `servfailResponse` (net/dns/resolver/forwarder.go @
/// `e2ed432399c9b0fda7aa14e9eb27784d2d893c55`) builds it from the *query's* parsed header: ID,
/// opcode, TC, RD, RA, AD and CD stay as the client sent them, and only QR, AA and RCODE are set.
/// That is not [`encode_response`]'s header, which sets RA whenever RD is and clears the opcode and
/// CD, so the flags words are copied here instead. For the RD=1, RA=0 query every stub resolver
/// sends, the visible difference is RA: Go's SERVFAIL leaves it clear. Z is not copied, because
/// `dnsmessage.Header` has no field to carry it. The question is echoed and nothing else is added
/// — no OPT record, as in Go.
fn servfail_for_query(buf: &[u8], id: u16, q: &ts_dns_wire::Question) -> Vec<u8> {
    // Go's forwarder always writes the question back (forwarder.go `servfailResponse`), even for
    // QTYPE 0, where the local resolver's error reply omits it. So start from the query encoding,
    // which always carries the question, and set the response flags below.
    let mut resp = ts_dns_wire::encode_query(id, &q.name, &q.qtype, q.qclass);
    if let ([_, _, hi, lo, ..], [_, _, query_hi, query_lo, ..]) = (resp.as_mut_slice(), buf) {
        // QR | opcode (0x78) | AA | TC and RD (0x03) as sent.
        *hi = 0x80 | (query_hi & 0x78) | 0x04 | (query_hi & 0x03);
        // RA (0x80), AD (0x20) and CD (0x10) as sent; Z (0x40) dropped; RCODE = SERVFAIL.
        *lo = (query_lo & 0xB0) | RCODE_SERVFAIL;
    }
    resp
}

/// Whether `canon` (lowercased, no trailing dot) carries one of the five RFC 6763 Bonjour
/// service-discovery prefixes (`b`, `db`, `r`, `dr`, `lb` followed by `._dns-sd._udp.`).
///
/// Matches Go v1.106.0 `net/dns/resolver/tsdns.go:1324-1347` (`hasRDNSBonjourPrefix`).
fn has_rdns_bonjour_prefix(canon: &str) -> bool {
    let Some((base, rest)) = canon.split_once('.') else {
        return false;
    };
    if !matches!(base, "b" | "db" | "r" | "dr" | "lb") {
        return false;
    }
    rest == "_dns-sd._udp" || rest.starts_with("_dns-sd._udp.")
}

/// The NXDOMAIN the forwarder synthesizes for Bonjour browse queries (`_dns-sd._udp.*`).
///
/// Go v1.106.0 `net/dns/resolver/forwarder.go:1631-1652` (`nxDomainResponse`) builds it from the
/// query's parsed header: ID, opcode, AA, TC, RD, AD and CD stay as the client sent them, QR is
/// set, RA mirrors RD, Z is cleared (no `dnsmessage.Header` field), RCODE is NXDOMAIN (3), and
/// the question is echoed with no answers or SOA (`TestNXDOMAINIncludesQuestion`,
/// `forwarder_test.go:2165-2203`).
fn nxdomain_for_query(buf: &[u8], id: u16, q: &ts_dns_wire::Question) -> Vec<u8> {
    const RCODE_NXDOMAIN: u8 = 3;
    let mut resp = ts_dns_wire::encode_query(id, &q.name, &q.qtype, q.qclass);
    if let ([_, _, hi, lo, ..], [_, _, query_hi, query_lo, ..]) = (resp.as_mut_slice(), buf) {
        // QR | opcode (0x78) | AA, TC and RD (0x07) as sent.
        *hi = 0x80 | (query_hi & 0x7F);
        // RA mirrors RD; AD (0x20) and CD (0x10) as sent; Z (0x40) dropped; RCODE = NXDOMAIN.
        let ra = if query_hi & 0x01 != 0 { 0x80 } else { 0 };
        *lo = ra | (query_lo & 0x30) | RCODE_NXDOMAIN;
    }
    resp
}

/// The `ANY` query type (Go `dns.TypeALL`).
const QTYPE_ANY: u16 = 255;

/// The DNS query types Go's resolver explicitly leaves unimplemented for a tailnet-authoritative
/// name, answering `RCodeNotImplemented` (NOTIMP) rather than NODATA (`net/dns/resolver/tsdns.go`
/// `resolveLocal`: `case dns.TypeNS, dns.TypeSOA, dns.TypeAXFR, dns.TypeHINFO`). The numeric type
/// codes: NS=2, SOA=6, HINFO=13, AXFR=252.
fn is_unimplemented_tailnet_qtype(qtype: &ts_dns_wire::QType) -> bool {
    matches!(qtype, ts_dns_wire::QType::Other(2 | 6 | 13 | 252))
}

/// For a query whose *qtype/qclass* we don't serve authoritatively (anything other than an IN-class
/// A/AAAA/PTR — e.g. TXT, SRV, MX, HTTPS/SVCB, or a CHAOS-class query): for a **known local name**
/// ([`DnsView::local_addrs`] is `Some`) return an empty NOERROR (NODATA) — except the
/// NS/SOA/HINFO/AXFR types Go answers NOTIMP for ([`is_unimplemented_tailnet_qtype`]). For an
/// unknown name, delegate to [`forward_or_nxdomain`] so unknown names in a local zone return
/// NXDOMAIN with SOA and off-tailnet names forward verbatim.
///
/// This mirrors Go's resolver (`net/dns/resolver/tsdns.go:786-869`): a known name with no record
/// of the requested type returns `RCodeSuccess` with no answers (or `NOTIMP` for
/// NS/SOA/HINFO/AXFR), an unknown name under a local domain returns `NXDOMAIN`, and a name outside
/// every local domain is forwarded verbatim regardless of qtype — never `REFUSED`.
///
/// Anti-leak is preserved: names under this node's local zones never leave this node.
fn forward_or_nodata(
    view: &DnsView,
    canon: &str,
    buf: &[u8],
    id: u16,
    q: &ts_dns_wire::Question,
    query_flags: u16,
) -> Decision {
    // Authoritative tailnet name. For most unsupported types we answer NODATA (empty NOERROR) — the
    // name exists, we just hold no record of that type. But a small set of types Go's resolver
    // *explicitly* leaves unimplemented (`net/dns/resolver/tsdns.go` `resolveLocal`:
    // `case dns.TypeNS, dns.TypeSOA, dns.TypeAXFR, dns.TypeHINFO: return RCodeNotImplemented`) must
    // answer NOTIMP, not NODATA — a `dig NS`/`SOA`/`HINFO` against the tailnet zone is otherwise a
    // clean fingerprint distinguishing this fork from real tailscaled. Off-tailnet names are
    // unaffected (they forward below regardless of type); this NOTIMP applies only to a name we are
    // authoritative for. Any other name that has an address here exists too: the full name of a node
    // with MagicDNS off, or of an extra record.
    if view.local_addrs(canon).is_some() {
        let rcode = if is_unimplemented_tailnet_qtype(&q.qtype) {
            Rcode::NotImpl
        } else {
            Rcode::NoError
        };
        // No SOA. Go sets `SOAZone` on a no-data answer only for an A/AAAA/ALL question; a TXT or
        // SRV miss on a name we serve — and the NOTIMP types — go back bare, as they do upstream.
        return Decision::Reply(encode_response_with_query_flags(
            query_flags,
            id,
            q,
            rcode,
            &[],
            None,
        ));
    }
    // Everything else is as for an address query: NXDOMAIN in the zones this node answers itself,
    // the tailnet's reverse zones included, and otherwise forwarded verbatim, or SERVFAIL without an
    // upstream.
    forward_or_nxdomain(view, canon, buf, id, q, query_flags)
}

/// Client-side plan for a *recursive* forward: keep resolving over local UDP upstreams, or delegate
/// the query to the active exit node's peerAPI DoH endpoint over the overlay.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RecursivePlan {
    /// Forward over UDP to these upstreams. Used when no exit node is active, or when the config
    /// has `use_with_exit_node` resolvers (kept local even with an exit node selected).
    Udp(Vec<SocketAddr>),
    /// Delegate the query to the exit node's peerAPI DoH server at this overlay address.
    Doh(SocketAddr),
}

/// Decide whether a recursive forward should stay on local UDP upstreams or be delegated to the
/// active exit node's DoH endpoint. Pure (no I/O) so the delegation rule is unit-testable.
///
/// - No active exit node ([`DnsView::exit_doh`] is `None`) => keep `default_upstreams` (UDP).
/// - Exit node active, but the config has [`use_with_exit_node`][ts_control::DnsResolver::use_with_exit_node]
///   resolvers => those resolvers stay local (Go keeps `UseWithExitNode` resolvers when an exit node
///   is selected); forward to them over UDP, do NOT delegate.
/// - Exit node active, no kept-local resolvers => delegate to the exit node's DoH. Recursive DNS
///   then egresses from the exit node, not this host (the whole point of routing through an exit
///   node: this node's real IP is never used to resolve the peer's public names).
#[cfg(test)]
pub(crate) fn recursive_plan(view: &DnsView, default_upstreams: Vec<SocketAddr>) -> RecursivePlan {
    let Some(doh) = view.exit_doh else {
        return RecursivePlan::Udp(default_upstreams);
    };
    let kept: Vec<SocketAddr> = view
        .cfg
        .resolvers_with_exit_node()
        .filter_map(DnsResolver::udp_addr)
        // Anti-leak / IPv6-off: only ever resolve over IPv4 upstreams; never open a v6 socket.
        .filter(SocketAddr::is_ipv4)
        .collect();
    if kept.is_empty() {
        RecursivePlan::Doh(doh)
    } else {
        RecursivePlan::Udp(kept)
    }
}

/// Like [`forward_plan`], also carrying the scheduled (DoH / HTTP-over-WireGuard / UDP) upstreams
/// and honoring `use_with_exit_node` on encrypted resolvers when an exit node is active. An empty
/// schedule without a proxy is a SERVFAIL.
pub(crate) fn forward_plan_with_encrypted(
    view: &DnsView,
    upstreams: Vec<SocketAddr>,
    scheduled: Vec<crate::dns_forward_encrypted::ScheduledUpstream>,
    recursive: bool,
) -> (
    RecursivePlan,
    Vec<crate::dns_forward_encrypted::ScheduledUpstream>,
) {
    if view.withdrawn || !view.exit_node_is_current() {
        return (RecursivePlan::Udp(Vec::new()), Vec::new());
    }
    if !recursive || !view.exit_proxies_dns {
        return (RecursivePlan::Udp(upstreams), scheduled);
    }
    // Go picks the marked resolvers over the proxy before it knows whether any can be reached
    // (v1.106.0 `ipn/ipnlocal/node_backend.go:1675-1688`).
    let kept_resolvers: Vec<DnsResolver> = view.cfg.resolvers_with_exit_node().cloned().collect();
    if kept_resolvers.is_empty() {
        let proxy = view.exit_doh.map(RecursivePlan::Doh);
        return (proxy.unwrap_or(RecursivePlan::Udp(Vec::new())), Vec::new());
    }
    let (kept_sched, kept_udp) =
        crate::dns_forward_encrypted::plan_scheduled_upstreams(Some(view), &kept_resolvers);
    (RecursivePlan::Udp(kept_udp), kept_sched)
}

/// What `view` does with `query` if it is forwarded, and nothing for a question that this node answers
/// itself or drops.
pub(crate) fn plan_question(
    view: &DnsView,
    query: &[u8],
) -> crate::dns_forward_encrypted::QuestionPlan {
    match decide(view, query) {
        Some(Decision::Forward {
            upstreams,
            scheduled,
            recursive,
            ..
        }) => forward_plan_with_encrypted(view, upstreams, scheduled, recursive),
        Some(Decision::Reply(_)) | None => (RecursivePlan::Udp(Vec::new()), Vec::new()),
    }
}

/// Which transport the *client* we are answering reached us over.
///
/// The only thing it changes is whether an answer may be truncated for exceeding the
/// UDP payload size the query advertised. That limit describes the **datagram** we would answer in
/// (RFC 1035 §4.2.1, RFC 6891 §6.2.3); a client that reached us over TCP has no such bound
/// (RFC 7766 §8), and marking its answer truncated sends a stub resolver that already retried over
/// TCP — the retry `TC` asked it to make — straight back into another retry. Go draws the same line:
/// `checkResponseSizeAndSetTC` is applied on the UDP answer path, while the TCP DNS handler
/// installed by `acceptTCP`'s `hittingDNS` case writes the answer under a 2-byte length prefix with
/// no size check (wgengine/netstack/netstack.go, net/dns/resolver/tsdns.go @
/// 9ea7cba44591e0cd840c6c94d23274dd222059bf).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClientTransport {
    /// A UDP client: the EDNS(0)-advertised (or 512-byte) datagram limit applies.
    Udp,
    /// A TCP client: no datagram limit applies, so no `TC` bit is added for size.
    ///
    /// Three things reach for it: `query_dns`, `dns_over_tcp` (TUN mode), and the peerAPI DoH
    /// *server*, which answers as `"tcp"` because the datagram budget belongs to the peer that asked, not to
    /// us (Go `Resolver.HandlePeerDNSQuery`, see `peerapi_doh::PEER_CLIENT_TRANSPORT`).
    Tcp,
}

/// Turn a [`Decision::Forward`] into the plan that will carry it: a recursive forward consults
/// [`recursive_plan`] (which may delegate to the active exit node's DoH endpoint), a split-DNS
/// forward always goes to its route's own upstreams over UDP.
///
/// One line of logic, but it is the point where "recursive" becomes "may egress from the exit node
/// instead of this host", so every caller — the UDP serve loop, the `query_dns` handler, the TUN
/// datapath's `plan_intercept` and the DNS-over-TCP connection loop — reads it from here rather than
/// spelling the branch out again.
#[cfg(test)]
pub(crate) fn forward_plan(
    view: &DnsView,
    upstreams: Vec<SocketAddr>,
    recursive: bool,
) -> RecursivePlan {
    if recursive {
        recursive_plan(view, upstreams)
    } else {
        RecursivePlan::Udp(upstreams)
    }
}

/// Cap a DoH response for a UDP client so the netstack's 4096-byte UDP send buffer never drops it
/// as `big_packet`, while leaving a TCP client's retry response intact.
///
/// When a UDP response exceeds the client's limit or [`MAX_UPSTREAM_RESPONSE`] (4095 bytes), return
/// [`truncated_response`] rather than chopping raw bytes mid-record.
pub(crate) fn cap_doh_response(query: &[u8], resp: Vec<u8>, client: ClientTransport) -> Vec<u8> {
    let resp = check_response_size_and_set_tc(query, resp, client);
    if client == ClientTransport::Udp && resp.len() > MAX_UPSTREAM_RESPONSE {
        // The client's limit is above 512 bytes, so the query carried EDNS.
        return truncated_response(&resp, Some(MAX_UPSTREAM_RESPONSE));
    }
    resp
}

/// Truncate a forwarded upstream response for a [`ClientTransport::Udp`] client if it is bigger than
/// what `query`'s sender said it can receive ([`check_response_size_and_set_tc`]), then cap it to a
/// single UDP datagram ([`MAX_UPSTREAM_RESPONSE`]) before relaying it.
///
/// The two checks **compose**; they are not alternatives. The [`MAX_UPSTREAM_RESPONSE`] cap is this
/// forwarder's own relay bound: when the response is too large it is truncated mid-message, so we
/// set the `TC` (truncation) flag in the DNS header (byte 2, bit `0x02`) telling the stub resolver
/// to retry over TCP — relaying a chopped answer without `TC` would surface a
/// malformed-but-"complete" message. That flag is only set when truncation actually occurs. The
/// other check is the *client's* bound. It runs first, while the response's OPT record is still
/// there to be kept.
///
/// The cap runs *after* the whole message has been read (see [`MAX_UPSTREAM_RESPONSE`]), so it
/// bounds what we relay, not what we allocate. The netstack's UDP receive ring (4096) is one byte
/// wider than the cap (4095), so on the UDP hop the truncating branch is reachable by exactly one
/// deliverable datagram size — the full-ring 4096-byte answer — which is the same size Go's
/// `maxResponseBytes+1` read buffer exists to catch.
///
/// `via` is the hop the answer came over, and it is why the cap is not unconditional.
/// [`MAX_UPSTREAM_RESPONSE`] is a **datagram** bound, so it applies to any answer that has to cross
/// a datagram in either direction: one fetched over the UDP hop ([`UpstreamTransport::Udp`]), or one
/// relayed to a [`ClientTransport::Udp`] client, which leaves here as a single UDP datagram whatever
/// it arrived on. The one combination exempt from it is TCP end to end — an answer
/// [`ask_upstream`] fetched over the TCP hop ([`UpstreamTransport::Tcp`]) *and* handed to a TCP
/// client, which is the retry path RFC 1035 §4.2.1 exists to provide and the whole point of the
/// upstream TCP hop: chopping there at 4095 would hand the stub resolver the same truncated answer
/// it retried over TCP to escape, and the name would still not resolve. Such an answer is bounded
/// instead by the two-byte length prefix it arrived under (64 KiB), the same bound
/// `dns_over_tcp`'s framing and [`crate::peerapi_doh`]'s `MAX_CLIENT_RESPONSE` already impose on the
/// way back out.
fn cap_response(
    query: &[u8],
    resp: Vec<u8>,
    client: ClientTransport,
    via: UpstreamTransport,
) -> Vec<u8> {
    let mut resp = check_response_size_and_set_tc(query, resp, client);
    let crosses_a_datagram = client == ClientTransport::Udp || via == UpstreamTransport::Udp;
    if crosses_a_datagram && resp.len() > MAX_UPSTREAM_RESPONSE {
        resp.truncate(MAX_UPSTREAM_RESPONSE);
        // The header is 12 bytes; the TC bit lives in the second flags byte (header byte 2). A
        // capped datagram is always >= the header length, but guard anyway to never panic.
        if let Some(flags_hi) = resp.get_mut(2) {
            *flags_hi |= 0x02;
        }
    }
    resp
}

/// The RFC 1035 §4.2.1 maximum size of a DNS message carried over UDP by a requestor that did not
/// advertise an EDNS(0) buffer size. Go's `defaultUDPSize` in `checkResponseSizeAndSetTC`
/// (net/dns/resolver/forwarder.go @ 9ea7cba44591e0cd840c6c94d23274dd222059bf).
///
/// It is also the floor under an advertised size: "Values lower than 512 MUST be treated as equal to
/// 512" (RFC 6891 §6.2.3).
const NO_EDNS_UDP_LIMIT: usize = 512;

/// The RR TYPE of an EDNS(0) OPT pseudo-record (RFC 6891 §6.1.2). In an OPT record the CLASS field
/// is repurposed to carry the requestor's UDP payload size.
const OPT_RR_TYPE: u16 = 41;

/// Wire size of an EDNS(0) OPT record carrying **no** options: NAME (1 byte, the root label) +
/// TYPE (2) + CLASS (2) + TTL (4) + RDLEN (2). Go's `optFixedBytes`.
const OPT_FIXED_BYTES: usize = 11;

/// Replace `resp` by [`truncated_response`] when it is larger than the UDP payload size the client's
/// `query` advertised ([`client_udp_limit`]), so that the stub resolver retries over TCP. Sent whole
/// with only `TC` set, it could be dropped, or cut in the middle of a record on its way. The
/// response's OPT record is kept if the query carried one (RFC 6891 §7). That includes a query
/// with an EDNS option such as a cookie, whose limit is 512 bytes here ([`find_opt_record`]). Go
/// leaves the record out there.
///
/// This is Go's `checkResponseSizeAndSetTC` (net/dns/resolver/forwarder.go @
/// 581b1bda6c86899e123c5b5c2d244681e06baa9a on the main branch; v1.106.0 still sends the whole
/// message with `TC` set), including its first statement — `if family != "udp"
/// { return response }`. `client` is that `family`: it names the transport the client **we answer**
/// used, never the hop we fetched the answer over. A [`ClientTransport::Tcp`] client has no
/// datagram to overflow (RFC 7766 §8) and setting `TC` for it would only send its resolver into
/// another retry of a transport that already has no size bound.
///
/// It runs on every path that returns an answer to a client, exactly as upstream does: the UDP and
/// DoH forwards (via [`cap_response`] / `forward_doh`, Go's `forwarder.send`) **and** the answers
/// this node builds itself (Go calls it in `Resolver.Query` right after `respond` succeeds). The
/// local path is not exempt: like Go's `marshalResponse`, [`decide`] does not cap the answers it
/// builds at 512 bytes, so a client that asks for a long name with a long zone's SOA is told to
/// retry over TCP here.
pub(crate) fn check_response_size_and_set_tc(
    query: &[u8],
    resp: Vec<u8>,
    client: ClientTransport,
) -> Vec<u8> {
    if client == ClientTransport::Tcp {
        return resp;
    }
    let limit = client_udp_limit(query);
    if resp.len() <= limit {
        return resp;
    }
    // No OPT record so large that the relay cap would then cut it.
    let opt_limit = limit.min(MAX_UPSTREAM_RESPONSE);
    truncated_response(&resp, opt_record(query).map(|_| opt_limit))
}

/// A short form of `resp` for a UDP client it cannot reach whole: `resp`'s 12-byte header with the
/// `TC` bit set and the answer, authority and additional counts zeroed, then `resp`'s first
/// question, and `resp`'s OPT record if the result then fits in `opt_limit` bytes. Pass `None` to
/// leave the OPT record out, as for a query without EDNS. A stub resolver matches a reply to its
/// query by ID and question, so it accepts this one and retries over TCP (RFC 1035 §4.2.1). Without
/// a readable question, only the header is kept, with a question count of zero.
pub(crate) fn truncated_response(resp: &[u8], opt_limit: Option<usize>) -> Vec<u8> {
    let mut out = vec![0u8; DNS_HEADER_LEN];
    let header_len = resp.len().min(DNS_HEADER_LEN);
    out[..header_len].copy_from_slice(&resp[..header_len]);
    out[2] |= 0x02;
    out[4..12].fill(0);
    // Decode the question (following compression pointers safely) and re-encode it uncompressed so
    // any pointer into the stripped answer/additional sections cannot dangle in the truncated copy.
    if let Some(question) = ts_dns_wire::decode_first_question(resp) {
        out[4..6].copy_from_slice(&1u16.to_be_bytes());
        let encoded =
            ts_dns_wire::encode_query(0, &question.name, &question.qtype, question.qclass);
        out.extend_from_slice(&encoded[DNS_HEADER_LEN..]);
        if let Some(limit) = opt_limit
            && let Some(opt) = opt_record(resp)
            && out.len() + opt.len() <= limit
        {
            out[10..12].copy_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(opt);
        }
    }
    out
}

/// The OPT record in the additional section of `msg`, options included, or `None` if it has none,
/// or cannot be read up to there and through the options (Go's `findResponseOPT`).
fn opt_record(msg: &[u8]) -> Option<&[u8]> {
    let count = |at| Some(u16::from_be_bytes([*msg.get(at)?, *msg.get(at + 1)?]));
    let mut pos = DNS_HEADER_LEN;
    for _ in 0..count(4)? {
        pos = after_dns_name(msg, pos)? + 4; // QTYPE and QCLASS
    }
    let before_additional = u32::from(count(6)?) + u32::from(count(8)?);
    for i in 0..before_additional + u32::from(count(10)?) {
        let start = pos;
        let fixed = after_dns_name(msg, pos)?;
        // TYPE (2), CLASS (2), TTL (4), RDLEN (2), then the RDATA.
        pos = fixed + 10 + usize::from(count(fixed + 8)?);
        let record = msg.get(start..pos)?;
        // The NAME of an OPT record is the root, one zero byte (RFC 6891 §6.1.2).
        if i >= before_additional && record[0] == 0 && count(fixed)? == OPT_RR_TYPE {
            // Each option is a code (2), a length (2) and that many bytes.
            let mut option = fixed + 10;
            while option < pos {
                option += 4 + usize::from(count(option + 2)?);
            }
            return (option == pos).then_some(record);
        }
    }
    None
}

/// The largest UDP DNS response `query`'s sender is willing to receive: the EDNS(0) advertised size,
/// but at least [`NO_EDNS_UDP_LIMIT`], which also applies without a valid OPT record. Go's
/// `getEDNSBufferSize` plus the `hasEDNS` branch of `checkResponseSizeAndSetTC`.
fn client_udp_limit(query: &[u8]) -> usize {
    find_opt_record(query).map_or(NO_EDNS_UDP_LIMIT, |size| {
        usize::from(size).max(NO_EDNS_UDP_LIMIT)
    })
}

/// Return the requestor's UDP payload size from `query`'s EDNS(0) OPT record, or [`None`] when the
/// message carries no OPT record this node will act on.
///
/// A direct port of Go's `findOPTRecord` (net/dns/resolver/forwarder.go @
/// 9ea7cba44591e0cd840c6c94d23274dd222059bf), and deliberately as narrow as it is: the OPT record
/// must occupy the **final 11 bytes** of the message, and it must have a root NAME, TYPE `OPT`,
/// EDNS version 0 and `RDLEN == 0`. Upstream states the restriction outright — "Only OPT records at
/// the very end of the message with no option codes are addressed" — and everything else is
/// `(0, nil)`, i.e. *no EDNS*, i.e. the 512-byte RFC 1035 limit.
///
/// That matters far more often than "malformed query" suggests. A query carrying **any** EDNS
/// option — a DNS cookie (RFC 7873) or EDNS Client Subnet, both of which real stub resolvers send
/// routinely — has `RDLEN != 0`, so upstream ignores the 4096 it advertises and caps the answer at
/// 512. Walking the additional section properly and honouring that 4096 would leave `TC` clear on a
/// 900-byte reply that every Go node on the tailnet marks truncated, and the two nodes would hand
/// the same stub resolver different answers to the same question. Being generous here is the bug.
fn find_opt_record(packet: &[u8]) -> Option<u16> {
    /// The only EDNS version defined (RFC 6891 §6.1.3). Go: "Be conservative and don't touch
    /// unknown versions."
    const EDNS0_VERSION: u8 = 0;

    if packet.len() < DNS_HEADER_LEN + OPT_FIXED_BYTES {
        return None;
    }
    // OPT lives in the additional section, so no additional records means no OPT.
    if u16::from_be_bytes([packet[10], packet[11]]) == 0 {
        return None;
    }

    let opt = &packet[packet.len() - OPT_FIXED_BYTES..];
    if opt[0] != 0 {
        return None; // NAME must be the root domain (a single zero byte).
    }
    if u16::from_be_bytes([opt[1], opt[2]]) != OPT_RR_TYPE {
        return None;
    }
    // CLASS is repurposed as the requestor's UDP payload size (RFC 6891 §6.1.2).
    let requested_size = u16::from_be_bytes([opt[3], opt[4]]);
    // opt[5] is the extended RCODE: ignored, as upstream ignores it.
    if opt[6] != EDNS0_VERSION {
        return None;
    }
    // opt[7..9] are the EDNS flags (DO bit and friends): ignored.
    if u16::from_be_bytes([opt[9], opt[10]]) != 0 {
        return None; // RDLEN must be 0 — the record carries no options.
    }
    Some(requested_size)
}

/// The byte length of a fixed DNS header.
const DNS_HEADER_LEN: usize = 12;

/// Whether `resp` is a plausible DNS response to `query`: same 16-bit transaction id, the QR
/// (response) bit set, and the same first question (QNAME without regard to ASCII case, QTYPE and
/// QCLASS, compared after decoding, so a compressed question matches). Both buffers
/// carry the DNS header in the first 12 bytes (id at [0..2], flags at [2..4], QR is the high bit of
/// byte 2). Used to reject off-path/forged datagrams before relaying them back to the stub resolver
/// as authoritative: matching only the id + QR lets an injector that guesses the id swap in an
/// answer for a different question, so we also require the echoed question to match.
pub(crate) fn response_matches_query(query: &[u8], resp: &[u8]) -> bool {
    if query.len() < DNS_HEADER_LEN || resp.len() < DNS_HEADER_LEN {
        return false;
    }
    let id_matches = query[0..2] == resp[0..2];
    let is_response = resp[2] & 0x80 != 0;
    if !id_matches || !is_response {
        return false;
    }
    // The response must echo the question we asked. Both questions are decoded (pointers followed)
    // and compared; a decode failure on either side is a non-match (fail closed).
    same_question(query, resp)
}

/// SERVFAIL (RCODE 2): the upstream could not process the query. A *soft* error to a forwarder — the
/// name may still resolve through another resolver.
const RCODE_SERVFAIL: u8 = 2;
/// REFUSED (RCODE 5): the upstream will not answer this query (policy, an ACL, a view it has no
/// data for). Soft for the same reason: another resolver may well serve it.
const RCODE_REFUSED: u8 = 5;

/// The RCODE `msg` carries: the low 4 bits of header byte 3 (RFC 1035 §4.1.1), or `None` when `msg`
/// is too short to have a header. The EDNS(0) *extended* RCODE bits an OPT record can add are
/// ignored, as they are in [`find_opt_record`] and in Go's forwarder, which reads the 4-bit
/// `dnsmessage.Header.RCode`.
pub(crate) fn response_rcode(msg: &[u8]) -> Option<u8> {
    msg.get(3).map(|b| b & 0x0F)
}

/// Whether `msg` carries an RCODE a forwarder must treat as a **soft** error — one that means "this
/// resolver could not answer", not "here is the answer": [`RCODE_SERVFAIL`] or [`RCODE_REFUSED`].
/// See [`forward_query`] for what that changes.
pub(crate) fn is_soft_error(msg: &[u8]) -> bool {
    matches!(response_rcode(msg), Some(RCODE_SERVFAIL | RCODE_REFUSED))
}

/// Forward `query` to each upstream in order over the **overlay** netstack, returning the first
/// well-formed response that is not a *soft* error, or — once every upstream has failed — the
/// failure [`forward_walk`] chooses to relay, which is often the prebuilt `fallback` buffer.
///
/// Anti-leak: forwarding goes through the overlay netstack `channel` (a fresh `0.0.0.0:0` overlay
/// UDP socket per query, and — whenever the TCP hop runs — a fresh `0.0.0.0:0` overlay TCP
/// connection to the same resolver). A host socket carries it only for `via`
/// [`DialTransport::Lan`], a resolver on an attached subnet that the user kept reachable past the exit
/// node, and [`DialTransport::Host`], one of the host's own without an exit node. Otherwise the real
/// origin IP can't leak to the resolver, and split-DNS upstreams reachable only over the tailnet/subnet-router work. Each
/// upstream is bounded by [`UPSTREAM_TIMEOUT`] per hop. `client` names the transport the *client* we
/// answer used, not the one we fetched over — it sets how long the UDP hop runs alone before TCP
/// joins it ([`UDP_RACE_TIMEOUT`]) as well as how the answer is capped; `retry` says whether the
/// upstream hop may use TCP at all ([`DnsView::upstream_tcp_retry`]). `allowed` says whether the
/// host may still ask the resolver outside the overlay, see [`ask_upstream_tcp`].
///
/// The socket work is all this function does; which response is relayed to the client is
/// [`forward_walk`]'s decision.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_query(
    channel: &OverlayDialer,
    via: DialTransport,
    upstreams: &[SocketAddr],
    query: &[u8],
    fallback: Vec<u8>,
    client: ClientTransport,
    retry: TcpRetry,
    allowed: impl Fn() -> bool,
) -> Vec<u8> {
    let allowed = &allowed;
    forward_walk(upstreams, query, fallback, client, |upstream| {
        ask_upstream(channel, via, upstream, query, client, retry, allowed)
    })
    .await
}

/// Which transport an upstream answer was fetched over. Not a property of the client we answer
/// (that is [`ClientTransport`]) — it is what [`cap_response`] needs in order to know whether the
/// answer has already survived a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpstreamTransport {
    /// The UDP hop: one datagram, bounded by the netstack's UDP receive ring.
    Udp,
    /// The TCP hop: a length-prefixed message, bounded only by its two-byte prefix. Reached only
    /// through [`ask_upstream`]'s race: the retry of a truncated UDP answer, or the fallback from a
    /// slow or failed UDP hop.
    Tcp,
}

/// One upstream's answer as [`ask_upstream`] hands it to [`forward_walk`]: the bytes, the address
/// they arrived from, and the hop they arrived over.
#[derive(Debug)]
struct UpstreamAnswer {
    /// Where the answer came from, **unfiltered** — [`forward_walk`] is what checks it against the
    /// upstream we asked.
    from: SocketAddr,
    /// The DNS response bytes, verbatim.
    resp: Vec<u8>,
    /// The hop that carried them (see [`UpstreamTransport`]).
    via: UpstreamTransport,
}

/// How one upstream failed: Go's per-resolver error. At most one hop's soft error is in it. One over
/// UDP ends the race, and Go's `send` then returns that error alone (v1.106.0
/// `net/dns/resolver/forwarder.go:775-783,828-836`). One over TCP counts only when the UDP hop fails
/// without a response.
///
/// Everything else a hop can fail with — a timeout, a connect or framing error, a message that does
/// not answer the query — carries no bytes and no refusal, so it only ever leaves the default behind.
#[derive(Debug, Default)]
struct UpstreamFailure {
    /// The soft-error response (SERVFAIL or REFUSED, [`is_soft_error`]) the upstream failed with:
    /// Go's `errors.AsType[rcodeResponseError]`.
    soft: Option<UpstreamAnswer>,
    /// Whether that response is a REFUSED: Go's `errors.Is(err, errRefused)`.
    refused: bool,
}

impl UpstreamFailure {
    /// A failure that carries the soft error `soft`.
    fn soft(soft: UpstreamAnswer) -> Self {
        Self {
            refused: response_rcode(&soft.resp) == Some(RCODE_REFUSED),
            soft: Some(soft),
        }
    }
}

/// How long the UDP hop has the upstream to itself before the TCP hop joins the race, when the
/// client we answer asked over UDP. A client that asked over TCP gets no head start for UDP at all:
/// both hops start together.
///
/// Go's `udpRaceTimeout` (net/dns/resolver/forwarder.go @
/// `e2ed432399c9b0fda7aa14e9eb27784d2d893c55`). It is what lets a resolver whose UDP path drops or
/// stalls, but whose TCP path answers, still resolve — in about two seconds rather than not at all.
/// It is shorter than [`UPSTREAM_TIMEOUT`] on purpose: waiting that out first would spend the whole
/// UDP budget before TCP was ever tried.
const UDP_RACE_TIMEOUT: Duration = Duration::from_secs(2);

/// Ask one `upstream` for `query` over the overlay and return the answer that came back, or — when
/// neither hop produced one — how the upstream failed ([`UpstreamFailure`]).
///
/// The query is **raced** over UDP and TCP to the same resolver, as Go's forwarder does: `send`
/// hands a `firstUDP` and a `thenTCP` closure to `race.New(timeout, firstUDP, thenTCP)`, and
/// `util/race`'s `Race.Start` runs the first at once and the second when the timeout elapses or
/// the first fails, whichever comes first; the first good answer wins (net/dns/resolver/forwarder.go
/// and util/race/race.go @ `e2ed432399c9b0fda7aa14e9eb27784d2d893c55`). [`race_udp_and_tcp`] is
/// that race; what it means for one query:
///
/// - **A slow or failed UDP hop falls back to TCP.** The TCP hop starts after [`UDP_RACE_TIMEOUT`]
///   for a [`ClientTransport::Udp`] client, at once for a [`ClientTransport::Tcp`] one, and at once
///   whenever the UDP hop has already failed.
/// - **A truncated answer is re-asked over TCP**, RFC 1035 §4.2.1. `firstUDP` maps it to an error so
///   the race waits for the TCP hop.
/// - **A SERVFAIL or REFUSED over UDP ends the race at once**, as a failure that carries it. It is
///   the resolver's complete answer, so the TCP hop is not started, or not waited for (Go v1.106.0
///   `net/dns/resolver/forwarder.go:775-783,828-836`). Over TCP it leaves the race to the UDP hop.
/// - **The same resolver, never the next one.** Walking on to the next upstream would send the
///   query to a resolver the first one already answered — a second party learning a name it was
///   never asked about. [`forward_walk`] does the walking; this function only ever talks to the
///   `upstream` it was handed.
/// - **A failed TCP hop returns the truncated UDP answer**, not `SERVFAIL`. A truncated answer is
///   still an answer: its header and question are intact and a stub resolver can act on the `TC`
///   bit. Replacing it with a synthesized failure would be strictly worse than what we already had.
/// - **A TCP message that does not answer this query is a failed TCP hop**, not an answer. The
///   race checks it with [`response_matches_query`] exactly as it checks the datagram, because the
///   hop that loses the race is *dropped*: letting a mismatched message win would throw away the
///   UDP answer — pending, or held truncated — that [`forward_walk`] would otherwise have relayed,
///   and [`forward_walk`] would then discard the mismatch too and resolve nothing.
/// - **An answer that fit wins.** Once the UDP hop has one, the TCP hop is dropped (or, before the
///   head start runs out, never started) and its answer is never waited for.
///
/// One place differs from Go, deliberately: Go does **not** re-ask a truncated answer over TCP for
/// a UDP client (`firstUDP` returns it as it came "because the client can retry over TCP itself").
/// Here it is re-asked for every client, as before. The whole answer can still fit the client,
/// when the resolver cut it to less than the client allows, and then the client has no retry to
/// make.
///
/// `retry` is [`DnsView::upstream_tcp_retry`], and [`TcpRetry::Disabled`] shuts the TCP hop out of
/// the race entirely — no head-start timer, no fallback, no truncation retry — exactly as Go's
/// `thenTCP` waits on the context and never dials under `skipTCP`.
///
/// Anti-leak: both hops use the same `via`, and with [`DialTransport::Overlay`] both ride the
/// overlay netstack `channel` — the TCP one via `channel.tcp_connect`
/// from `0.0.0.0:0`, exactly as the UDP one binds `0.0.0.0:0` there. A host socket would put this
/// node's real origin IP in front of the resolver and would not reach a split-DNS upstream that
/// only exists inside the tailnet, so the coupling is not a convenience.
///
/// This is the whole of [`forward_query`]'s I/O, split out from the walk so the policy above it —
/// anti-poisoning, the soft-error rules, which response is relayed — is decided (and tested) on
/// bytes rather than on sockets. It vouches for nothing about the answer it returns: the source
/// address comes back unfiltered precisely so [`forward_walk`] can check it. The checks the race
/// does make are not that check moved here — they only decide which hop *wins*, and every answer
/// that wins is still handed to [`forward_walk`] to accept or discard on its own terms.
async fn ask_upstream(
    channel: &OverlayDialer,
    via: DialTransport,
    upstream: SocketAddr,
    query: &[u8],
    client: ClientTransport,
    retry: TcpRetry,
    allowed: &impl Fn() -> bool,
) -> Result<UpstreamAnswer, UpstreamFailure> {
    race_udp_and_tcp(
        upstream,
        query,
        client,
        retry,
        || ask_upstream_udp(channel, via, upstream, query),
        || ask_upstream_tcp(channel, via, upstream, query, allowed),
    )
    .await
}

/// What the UDP hop produced, as the race reads it.
enum UdpOutcome {
    /// A good answer: it wins the race.
    Answer(UpstreamAnswer),
    /// A genuine answer that did not fit the datagram ([`did_not_fit_the_datagram`]): the race
    /// waits for the TCP hop, and falls back to this if that hop fails.
    Truncated(UpstreamAnswer),
    /// A SERVFAIL or REFUSED that does answer this query ([`is_soft_error`]): the resolver's
    /// complete answer. It ends the race as a failure, and [`forward_walk`] may relay it.
    SoftError(UpstreamAnswer),
    /// A datagram from the wrong source, or one that does not echo the question we asked. It is
    /// not an answer, and it does not start the TCP hop either — see [`race_udp_and_tcp`].
    Unmatched(UpstreamAnswer),
    /// Nothing usable came back.
    Failed,
}

/// Read the UDP hop's `(source address, datagram)` as a [`UdpOutcome`].
fn classify_udp(
    upstream: SocketAddr,
    query: &[u8],
    got: Option<(SocketAddr, Vec<u8>)>,
) -> UdpOutcome {
    let Some((from, resp)) = got else {
        return UdpOutcome::Failed;
    };
    let answer = UpstreamAnswer {
        from,
        resp,
        via: UpstreamTransport::Udp,
    };
    // This repeats `forward_walk`'s check rather than moving it — the answer still goes back
    // unfiltered — so that an off-path injector cannot conscript this node into connecting to a
    // resolver by spraying forged `TC` datagrams it could never have matched the question of.
    if answer.from.ip() != upstream.ip() || !response_matches_query(query, &answer.resp) {
        return UdpOutcome::Unmatched(answer);
    }
    // The RCODE is read before the TC bit, as Go's `sendUDP` returns on it before `firstUDP` ever
    // looks for truncation: a truncated SERVFAIL is a SERVFAIL.
    if is_soft_error(&answer.resp) {
        UdpOutcome::SoftError(answer)
    } else if did_not_fit_the_datagram(&answer.resp) {
        UdpOutcome::Truncated(answer)
    } else {
        UdpOutcome::Answer(answer)
    }
}

/// What the TCP hop produced, as the race reads it.
enum TcpOutcome {
    /// A good answer: it wins the race.
    Answer(UpstreamAnswer),
    /// A SERVFAIL or REFUSED that answers this query: a failed hop, as Go's `sendTCP` returns it as
    /// an `rcodeResponseError`, kept for [`forward_walk`] in case the UDP hop brings nothing.
    SoftError(UpstreamAnswer),
    /// Nothing usable came back — including a message that does not answer this query.
    Failed,
}

/// Close out a race no hop won. `failure` is what the TCP hop failed with; `unmatched` is a datagram
/// the UDP hop brought that does not answer the query, which goes back for [`forward_walk`] to
/// discard, as it always has — unless that hop failed with a soft error, whose bytes the walk may
/// relay and which the discard would throw away.
fn race_lost(
    failure: UpstreamFailure,
    unmatched: Option<UpstreamAnswer>,
) -> Result<UpstreamAnswer, UpstreamFailure> {
    match unmatched {
        Some(datagram) if failure.soft.is_none() => Ok(datagram),
        _ => Err(failure),
    }
}

/// The race [`ask_upstream`] runs, over the two hops as plain futures: `udp` returns the
/// `(source address, datagram)` of the UDP hop, `tcp` the message body of the TCP hop. `tcp` is
/// only called when the TCP hop actually starts, so "was a TCP connection opened" is "was `tcp`
/// called".
///
/// The shape is Go's `Race.Start`, with the UDP hop's result classified as `firstUDP` classifies
/// it and the TCP hop's as `sendTCP` does:
///
/// 1. The UDP hop starts at once. For a [`ClientTransport::Udp`] client it runs alone for
///    [`UDP_RACE_TIMEOUT`]; if it settles inside that window, its answer is returned, except that a
///    **failed** hop starts TCP straight away (Go closes `startFallback`), and a **truncated** one
///    does too (Go's `truncatedResponseError`).
/// 2. Otherwise — the head start ran out, or the client asked over TCP and there is none — the TCP
///    hop starts and both run. The first good answer wins; a hop that fails leaves the race to the
///    other; a truncated UDP answer is held and returned only if TCP does not produce one.
///
/// A SERVFAIL or REFUSED over UDP ends the race in either step, as an [`UpstreamFailure`] that
/// carries it: Go's `firstUDP` returns it as the race's result and `send` turns it back into an
/// error. When both hops fail, the result is an [`UpstreamFailure`] with the TCP hop's soft error, if
/// it had one. A held truncated answer beats it, as Go's `send` returns a `truncatedResponseError` it
/// finds in the joined error in place of the error.
///
/// A datagram that does not match the query ([`UdpOutcome::Unmatched`]) is the one divergence in
/// how a failed UDP hop is treated. Go's `sendUDP` turns a transaction-id mismatch into an error,
/// which starts the TCP hop at once; here it never *starts* the TCP hop, so a forged datagram buys
/// no connection that silence would not have bought anyway. If the TCP hop is already running it
/// is still waited for, and if it is not the datagram is handed on for [`forward_walk`] to discard,
/// as it always was.
///
/// Split from the sockets for the same reason [`forward_walk`] is: the decision — when TCP starts,
/// which answer wins — is the part that can regress silently, and here it is testable without a
/// netstack.
async fn race_udp_and_tcp<UdpFut, TcpFut>(
    upstream: SocketAddr,
    query: &[u8],
    client: ClientTransport,
    retry: TcpRetry,
    udp: impl FnOnce() -> UdpFut,
    tcp: impl FnOnce() -> TcpFut,
) -> Result<UpstreamAnswer, UpstreamFailure>
where
    UdpFut: std::future::Future<Output = Option<(SocketAddr, Vec<u8>)>>,
    TcpFut: std::future::Future<Output = Option<Vec<u8>>>,
{
    // The TCP hop's message as the race reads it. A message that does not echo this query is no
    // more use than no message at all: `forward_walk` discards it either way. The difference is
    // what it costs on the way, because the hop that loses this race is dropped unfinished: let a
    // mismatched message win and the UDP answer it beat is gone, and a query that would have
    // resolved resolves as SERVFAIL. So it is scored as a failed hop, which leaves the race to UDP
    // — pending, or held truncated — exactly as a connect error would.
    let over_tcp = |got: Option<Vec<u8>>| {
        let Some(resp) = got else {
            return TcpOutcome::Failed;
        };
        if !response_matches_query(query, &resp) {
            tracing::debug!(%upstream, "magic dns dropping mismatched tcp response");
            return TcpOutcome::Failed;
        }
        let answer = UpstreamAnswer {
            // The TCP peer is the resolver we connected to, by construction of the handshake, so
            // the source address is `upstream` itself and `forward_walk`'s source check passes on
            // a fact rather than on a claim in a datagram header.
            from: upstream,
            resp,
            via: UpstreamTransport::Tcp,
        };
        if is_soft_error(&answer.resp) {
            TcpOutcome::SoftError(answer)
        } else {
            TcpOutcome::Answer(answer)
        }
    };
    // The UDP hop has failed — `unmatched` is any datagram it brought that does not answer the
    // query — and the race is the TCP hop's.
    let then_tcp = |unmatched: Option<UpstreamAnswer>, got: Option<Vec<u8>>| match over_tcp(got) {
        TcpOutcome::Answer(answer) => Ok(answer),
        TcpOutcome::SoftError(soft) => race_lost(UpstreamFailure::soft(soft), unmatched),
        TcpOutcome::Failed => race_lost(UpstreamFailure::default(), unmatched),
    };
    // The TCP hop has failed — `failure` is how — or is not in the race at all, and the race is the
    // UDP hop's, whatever it brings: a truncated answer included, which Go returns in place of the
    // error, and a soft error, which replaces the TCP hop's.
    let then_udp = |failure: UpstreamFailure, got: Option<(SocketAddr, Vec<u8>)>| match classify_udp(
        upstream, query, got,
    ) {
        UdpOutcome::Answer(answer) | UdpOutcome::Truncated(answer) => Ok(answer),
        UdpOutcome::SoftError(soft) => Err(UpstreamFailure::soft(soft)),
        UdpOutcome::Unmatched(datagram) => race_lost(failure, Some(datagram)),
        UdpOutcome::Failed => Err(failure),
    };
    // A truncated UDP answer is held while the TCP hop retries it; anything short of a TCP answer
    // — a failed hop, a mismatched message, a SERVFAIL or REFUSED — returns the held answer.
    let retry_truncated = |truncated: UpstreamAnswer, got: Option<Vec<u8>>| match over_tcp(got) {
        TcpOutcome::Answer(answer) => answer,
        TcpOutcome::SoftError(_) | TcpOutcome::Failed => {
            tracing::debug!(
                %upstream,
                "magic dns upstream tcp hop failed, relaying the udp answer"
            );
            truncated
        }
    };

    let udp = udp();
    if retry == TcpRetry::Disabled {
        // Control said no (`dns-forwarder-disable-tcp-retries`): the TCP hop never runs, on any
        // arm, so whatever UDP gives us — an answer, truncated or not, a soft error, or nothing —
        // is the whole result.
        return then_udp(UpstreamFailure::default(), udp.await);
    }
    let mut udp = std::pin::pin!(udp);

    // Step 1: the UDP hop's head start. A TCP client gets none.
    if client == ClientTransport::Udp {
        let settled = tokio::select! {
            biased;
            got = &mut udp => Some(classify_udp(upstream, query, got)),
            () = tokio::time::sleep(UDP_RACE_TIMEOUT) => None,
        };
        match settled {
            Some(UdpOutcome::Answer(answer) | UdpOutcome::Unmatched(answer)) => {
                return Ok(answer);
            }
            Some(UdpOutcome::Truncated(truncated)) => {
                tracing::debug!(%upstream, "magic dns upstream answer truncated, retrying over tcp");
                return Ok(retry_truncated(truncated, tcp().await));
            }
            Some(UdpOutcome::SoftError(soft)) => {
                tracing::debug!(
                    %upstream,
                    rcode = response_rcode(&soft.resp),
                    "magic dns upstream udp soft error"
                );
                return Err(UpstreamFailure::soft(soft));
            }
            Some(UdpOutcome::Failed) => {
                tracing::debug!(%upstream, "magic dns upstream udp hop failed, trying tcp");
                return then_tcp(None, tcp().await);
            }
            None => {
                tracing::debug!(%upstream, "magic dns upstream udp hop slow, racing tcp");
            }
        }
    }

    // Step 2: both hops run; the first good answer wins.
    let mut tcp = std::pin::pin!(tcp());
    tokio::select! {
        biased;
        got = &mut udp => match classify_udp(upstream, query, got) {
            UdpOutcome::Answer(answer) => Ok(answer),
            UdpOutcome::Truncated(held) => Ok(retry_truncated(held, tcp.await)),
            UdpOutcome::SoftError(soft) => Err(UpstreamFailure::soft(soft)),
            UdpOutcome::Unmatched(held) => then_tcp(Some(held), tcp.await),
            UdpOutcome::Failed => then_tcp(None, tcp.await),
        },
        got = &mut tcp => match over_tcp(got) {
            TcpOutcome::Answer(answer) => Ok(answer),
            TcpOutcome::SoftError(soft) => then_udp(UpstreamFailure::soft(soft), udp.await),
            TcpOutcome::Failed => then_udp(UpstreamFailure::default(), udp.await),
        },
    }
}
/// Whether `msg` is an upstream answer that did not fit the datagram it came in — the thing the TCP
/// retry exists for. Two ways to be one, and Go's forwarder retries on both:
///
/// - The resolver said so: the `TC` bit, header byte 2, bit `0x02` (RFC 1035 §4.1.1).
/// - It is longer than this forwarder will relay in one datagram ([`MAX_UPSTREAM_RESPONSE`]), so
///   [`cap_response`] is about to cut it and set `TC` itself. That is the same "did not fit" Go
///   detects by reading `sendUDP` into a `maxResponseBytes+1` buffer and then setting `TC` on the
///   reply it returns — which is the very bit its caller then tests. Retrying on it here keeps the
///   one deliverable oversize datagram the netstack's 4096-byte receive ring can hand us from being
///   a name that resolves only as a cut answer.
///
/// A message too short to hold a header is neither — it is garbage, and [`forward_walk`] discards
/// it.
fn did_not_fit_the_datagram(msg: &[u8]) -> bool {
    msg.len() > MAX_UPSTREAM_RESPONSE || msg.get(2).is_some_and(|flags_hi| flags_hi & 0x02 != 0)
}

/// The UDP hop: one `0.0.0.0:0` overlay socket, one datagram out, the first datagram back as
/// `(source address, bytes)`. `None` on bind/send/recv failure, [`UPSTREAM_TIMEOUT`], or an empty
/// datagram.
async fn ask_upstream_udp(
    channel: &OverlayDialer,
    via: DialTransport,
    upstream: SocketAddr,
    query: &[u8],
) -> Option<(SocketAddr, Vec<u8>)> {
    if via.is_outside() {
        let ask = async {
            if via == DialTransport::Lan {
                return crate::lan_dns::udp_exchange(channel, upstream, query).await;
            }
            let socket = tokio::net::UdpSocket::bind(any_port(upstream)).await?;
            exchange(&socket, upstream, query).await
        };
        return timeout(UPSTREAM_TIMEOUT, ask)
            .await
            .ok()?
            .inspect_err(|e| tracing::warn!(error = %e, %upstream, "local dns upstream failed"))
            .ok();
    }
    match timeout(UPSTREAM_TIMEOUT, channel.udp_exchange(upstream, query)).await {
        Ok(Ok((from, resp))) if !resp.is_empty() => Some((from, resp)),
        Ok(Ok(_)) => None,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, %upstream, "magic dns upstream failed");
            None
        }
        Err(_) => {
            tracing::debug!(%upstream, "magic dns upstream timed out");
            None
        }
    }
}

/// Send `query` over a host socket, and give the first datagram that comes back.
pub(crate) async fn exchange(
    socket: &tokio::net::UdpSocket,
    upstream: SocketAddr,
    query: &[u8],
) -> std::io::Result<(SocketAddr, Vec<u8>)> {
    socket.send_to(query, upstream).await?;
    // One byte more than is relayed, so that a longer answer shows (Go's `maxResponseBytes+1`).
    let mut resp = vec![0; MAX_UPSTREAM_RESPONSE + 1];
    let (len, from) = socket.recv_from(&mut resp).await?;
    resp.truncate(len);
    Ok((from, resp))
}

/// The TCP hop: connect to `upstream` over the overlay from `0.0.0.0:0` and exchange one
/// length-prefixed message (RFC 1035 §4.2.2). `None` on any failure — connect refused, framing
/// error, EOF, or [`UPSTREAM_TIMEOUT`] over the whole exchange — which leaves [`race_udp_and_tcp`]
/// with whatever the UDP hop brings, a truncated answer included.
///
/// The timeout covers connect **and** transfer together, so a resolver that accepts the connection
/// and then stalls cannot hold the forward open for longer than a resolver that never answers at
/// all.
///
/// The hop can start seconds after the UDP hop, and connecting takes time too. The host may have left
/// the resolver's network by then, which no change of the DNS view reports. So a host socket needs
/// `allowed` before it connects, and again before the question goes out.
async fn ask_upstream_tcp(
    channel: &OverlayDialer,
    via: DialTransport,
    upstream: SocketAddr,
    query: &[u8],
    allowed: &impl Fn() -> bool,
) -> Option<Vec<u8>> {
    let exchange = async {
        if via.is_outside() {
            let check = || match allowed() {
                true => Ok(()),
                false => Err(std::io::Error::other(
                    "the resolver is not to be asked any more",
                )),
            };
            check()?;
            let mut stream: Box<dyn OverlayStream> = if via == DialTransport::Lan {
                crate::lan_dns::tcp_connect(Some(channel), upstream).await?
            } else {
                Box::new(tokio::net::TcpStream::connect(upstream).await?)
            };
            check()?;
            return tcp_exchange(&mut stream, query).await;
        }
        let mut stream = channel.tcp_connect(upstream).await?;
        tcp_exchange(&mut stream, query).await
    };

    match timeout(UPSTREAM_TIMEOUT, exchange).await {
        Ok(Ok(resp)) if !resp.is_empty() => Some(resp),
        Ok(Ok(_)) => None,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, %upstream, "magic dns upstream tcp retry failed");
            None
        }
        Err(_) => {
            tracing::debug!(%upstream, "magic dns upstream tcp retry timed out");
            None
        }
    }
}

/// Write `query` and read one response on `stream`, both under the two-byte big-endian length
/// prefix DNS-over-TCP frames messages with (RFC 1035 §4.2.2).
///
/// Generic over the stream so the framing that actually ships is the framing the tests exercise,
/// without standing up a netstack — the same reason `dns_over_tcp::serve_conn`, which is this
/// framing read from the other end, is generic.
///
/// The prefix and the query go out in **one** write, as RFC 7766 §8 asks, so the length does not
/// leave as its own two-byte segment ahead of the body. The response allocation is bounded by the
/// prefix itself: at most 64 KiB, which is every DNS message that can be framed at all.
async fn tcp_exchange<S>(stream: &mut S, query: &[u8]) -> std::io::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let len = u16::try_from(query.len()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "query too long to frame over tcp",
        )
    })?;
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(query);
    stream.write_all(&framed).await?;
    stream.flush().await?;

    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let len = usize::from(u16::from_be_bytes(len_buf));
    if len == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "zero-length dns response over tcp",
        ));
    }
    let mut resp = vec![0u8; len];
    stream.read_exact(&mut resp).await?;
    Ok(resp)
}

/// Walk `upstreams` in order, asking `ask` for each one's answer, and decide which response the
/// client gets. [`forward_query`] is the only caller; `ask` is its overlay socket exchange
/// ([`ask_upstream`]).
///
/// **REFUSED and SERVFAIL are soft errors, not answers** ([`is_soft_error`]). An upstream that
/// answers `REFUSED` (RCODE 5) or `SERVFAIL` (RCODE 2) does not end the forward: the walk continues to the next upstream, and how the first failure looked is remembered for when
/// the list is exhausted with nothing better. Otherwise a broken or misconfigured resolver that
/// refuses instantly beats a healthy one still doing the work, and the stub resolver is handed the
/// refusal as though it were the answer — complete DNS failure exactly where a split-DNS route or a
/// fallback list names more than one resolver, which is the shape control commonly pushes. Every
/// other RCODE — including NXDOMAIN, which is a real answer — ends the walk on the spot.
///
/// The caller supplies `fallback` (a SERVFAIL response for a forwarded off-tailnet name — an
/// all-upstream failure is a soft "couldn't resolve", not a cacheable non-existence, matching Go
/// forwarder.go:1297-1307). Keeping it caller-supplied means this fn is rcode-agnostic. When every
/// upstream failed, the client gets an upstream's own bytes — which can carry an RFC 8914 extended
/// DNS error saying *why* it failed — in exactly the two cases Go's `forwardWithDestChan` relays
/// them (net/dns/resolver/forwarder.go @ e2ed432399c9b0fda7aa14e9eb27784d2d893c55, `firstErr` /
/// `sawNonRefused`, lines 1309-1383):
///
/// - **every** upstream was refused: the first failure's soft error is relayed;
/// - otherwise, the first failure's soft error is relayed only if it is a SERVFAIL.
///
/// Anything else gets `fallback`. So a REFUSED followed by a SERVFAIL, or by an upstream that never
/// answered, is a SERVFAIL — the refusal describes one resolver's policy, not why the forward as a
/// whole failed. "Never answered" is every upstream that timed out, errored, or only ever sent
/// datagrams the anti-poisoning check discarded; it counts as a failure that is not a refusal, as
/// Go's transport errors (and its transaction-id mismatch) do.
///
/// "First" upstream is the walk's order here; Go takes it by arrival, since it asks every resolver
/// at once.
///
/// Every relayed answer goes through [`cap_response`], which caps it at [`MAX_UPSTREAM_RESPONSE`]
/// unless it was TCP end to end, and — for a [`ClientTransport::Udp`] client — truncates it
/// when it exceeds what `query` advertised it can receive. That is why an [`UpstreamAnswer`] carries
/// the hop it arrived over all the way to here: the walk never inspects it, it only hands it on. A
/// relayed soft error does not: Go hands it back as it was read ([`relay_soft_error`]).
async fn forward_walk<F, Fut>(
    upstreams: &[SocketAddr],
    query: &[u8],
    fallback: Vec<u8>,
    client: ClientTransport,
    mut ask: F,
) -> Vec<u8>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<UpstreamAnswer, UpstreamFailure>>,
{
    // How the first failing upstream failed: Go's `firstErr`.
    let mut first_failure: Option<UpstreamFailure> = None;
    // Whether any upstream failed other than by being refused: Go's `sawNonRefused`.
    let mut saw_non_refused = false;

    for upstream in upstreams {
        let failure = match ask(*upstream).await {
            // Anti-poisoning: only accept a datagram that came from the upstream we queried and
            // whose DNS header matches this query (same transaction id, QR=response bit set). An
            // off-path injector racing the real answer is otherwise relayed straight back to the
            // stub resolver as authoritative — and this check runs FIRST, so an injected refusal is
            // not even eligible to become the soft error a fully-refused forward ends up relaying.
            Ok(UpstreamAnswer { from, resp, .. })
                if from.ip() != upstream.ip() || !response_matches_query(query, &resp) =>
            {
                tracing::debug!(%upstream, %from, "magic dns dropping unsolicited/mismatched response");
                UpstreamFailure::default()
            }
            // [`ask_upstream`] hands soft errors back as failures, but a soft error is not an
            // answer however it arrives.
            Ok(answer) if is_soft_error(&answer.resp) => UpstreamFailure::soft(answer),
            Ok(UpstreamAnswer { resp, via, .. }) => return cap_response(query, resp, client, via),
            Err(failure) => failure,
        };

        // A failure is not an answer: note how the first one looked and give the remaining
        // upstreams their turn.
        tracing::debug!(
            %upstream,
            refused = failure.refused,
            rcode = failure.soft.as_ref().and_then(|soft| response_rcode(&soft.resp)),
            "magic dns upstream failed, trying the next upstream"
        );
        saw_non_refused |= !failure.refused;
        first_failure.get_or_insert(failure);
    }

    // Nothing better arrived. Relay an upstream's own bytes (extended DNS error and all) only where
    // Go does: the first failure's soft error when every upstream was refused, or when that soft
    // error is itself a SERVFAIL. A refusal mixed with any other failure, or nobody answering, is
    // `fallback`.
    match first_failure.and_then(|failure| failure.soft) {
        Some(soft) if !saw_non_refused || response_rcode(&soft.resp) == Some(RCODE_SERVFAIL) => {
            relay_soft_error(soft, client)
        }
        _ => fallback,
    }
}

/// An upstream's own SERVFAIL or REFUSED, as [`forward_walk`] relays it when the forward failed.
///
/// Go relays `rcodeResponseError.res` as it was read. `sendUDP` and `sendTCP` return it from their
/// RCODE switch, ahead of the `TC` fix-up, `checkResponseSizeAndSetTC` and `clampEDNSSize` that an
/// answer goes through, and neither `forwardWithDestChan` nor `Resolver.Query` size-checks it
/// afterwards (net/dns/resolver/forwarder.go and tsdns.go @
/// `e2ed432399c9b0fda7aa14e9eb27784d2d893c55`). So, unlike [`cap_response`], this never sets `TC`
/// — not for the client's advertised EDNS size, and not for anything else.
///
/// The one bound it keeps is [`MAX_UPSTREAM_RESPONSE`], applied without `TC`, to a response that
/// crosses a datagram. Over the UDP hop that bound is Go's own: `sendUDP` cuts what it read to
/// `maxResponseBytes` before it looks at the RCODE. Fetched over TCP for a UDP client, it is this
/// node's datagram bound; Go would send the message whole.
fn relay_soft_error(soft: UpstreamAnswer, client: ClientTransport) -> Vec<u8> {
    let UpstreamAnswer { mut resp, via, .. } = soft;
    let crosses_a_datagram = client == ClientTransport::Udp || via == UpstreamTransport::Udp;
    if crosses_a_datagram && resp.len() > MAX_UPSTREAM_RESPONSE {
        resp.truncate(MAX_UPSTREAM_RESPONSE);
    }
    resp
}

/// Run the receive/answer loop for the bound socket until it (or the netstack) goes away.
///
/// It answers over UDP only, so a client with a truncated answer has no TCP server to retry with.
/// In a normal tailnet no packet reaches this socket without TUN, though. The router drops what a
/// program of this node sends to `100.100.100.100`; a program asks with `query_dns`, which has no
/// size limit. A peer's packets to that address are dropped too, unless a route of this node
/// contains it. On an exit node or a subnet router they then go to the forwarder, which never
/// delivers here: with this host as the exit, it refuses them, or sends DNS on to the resolver in
/// `exit_node_dns`, over UDP and TCP. The one exception is a route to exactly `100.100.100.100/32`:
/// if this node advertises it and the control server accepts it, a peer gets answers from this
/// socket.
///
/// A TCP server has to come with the first change that lets packets in.
///
/// Authoritative answers are sent inline. Forwarded queries are handled on spawned tasks (each
/// cloning the overlay `channel`) so a slow upstream never blocks other queries.
async fn serve(
    socket: netstack::netsock::UdpSocket,
    rx: watch::Receiver<Arc<DnsView>>,
    channel: OverlayDialer,
) {
    let socket = Arc::new(socket);
    let mut forwards = JoinSet::new();
    // Bounds concurrent in-flight forwards (see `MAX_INFLIGHT_FORWARDS`); a permit is held for the
    // lifetime of each spawned forward task and released on completion.
    let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT_FORWARDS));
    loop {
        let (src, buf) = match socket.recv_from_bytes().await {
            Ok(pkt) => pkt,
            Err(e) => {
                tracing::warn!(error = %e, "magic dns socket recv failed, stopping responder");
                return;
            }
        };

        // Read the freshest view per packet.
        let view = rx.borrow().clone();

        match decide(&view, &buf) {
            // Malformed query: drop silently.
            None => continue,
            Some(Decision::Reply(resp)) => {
                // Upstream runs the same size check on a locally-composed answer as on a forwarded
                // one (Go `Resolver.Query` calls `checkResponseSizeAndSetTC` right after `respond`).
                // A local answer is not capped (Go `marshalResponse`), so this is what keeps it
                // within the client's limit.
                let resp = check_response_size_and_set_tc(&buf, resp, ClientTransport::Udp);
                if let Err(e) = socket.send_to(src, &resp).await {
                    tracing::warn!(error = %e, %src, "magic dns response send failed");
                }
            }
            Some(Decision::Forward {
                upstreams,
                scheduled,
                query,
                servfail,
                recursive,
            }) => {
                // A recursive forward is eligible for exit-node DoH delegation; a split-DNS route
                // always stays on its configured upstreams. Decide the plan against the current
                // view so a query routed while an exit node is active egresses from that exit node.
                let (plan, scheduled) =
                    forward_plan_with_encrypted(&view, upstreams, scheduled, recursive);
                // Fail closed at the in-flight cap: drop the query (the stub resolver retries or
                // times out) rather than spawn an unbounded task that pins an overlay socket for up
                // to UPSTREAM_TIMEOUT. The permit is moved into the task as a named `_permit` binding
                // (NOT `let _ =`, which would drop it immediately) so it is released only when the
                // task body completes.
                let Ok(permit) = inflight.clone().try_acquire_owned() else {
                    tracing::warn!(
                        %src,
                        max = MAX_INFLIGHT_FORWARDS,
                        "magic dns drop: at max in-flight forwarded queries"
                    );
                    continue;
                };
                let socket = socket.clone();
                let channel = channel.clone();
                let live =
                    crate::dns_forward_encrypted::LivePlan::new(view, rx.clone(), query.clone());
                forwards.spawn(async move {
                    let _permit = permit;
                    let resp = match plan {
                        RecursivePlan::Udp(upstreams) => {
                            let (resp, _) = crate::dns_forward_encrypted::forward_scheduled(
                                &channel,
                                &scheduled,
                                &upstreams,
                                &query,
                                servfail,
                                ClientTransport::Udp,
                                &live,
                            )
                            .await;
                            resp
                        }
                        RecursivePlan::Doh(doh_addr) => {
                            crate::peerapi_doh::forward_doh(
                                &channel,
                                doh_addr,
                                &query,
                                servfail,
                                ClientTransport::Udp,
                                &live,
                            )
                            .await
                        }
                    };
                    if let Err(e) = socket.send_to(src, &resp).await {
                        tracing::warn!(error = %e, %src, "magic dns forwarded response send failed");
                    }
                });
            }
        }

        // Reap finished forward tasks without blocking. The unreaped completed-handle backlog is
        // bounded by MAX_INFLIGHT_FORWARDS (a task spawns only after acquiring a permit, and there
        // are at most that many), so this bounds JoinSet memory too — not just the reap cadence.
        while forwards.try_join_next().is_some() {}
    }
}

/// The MagicDNS responder actor.
///
/// Subscribes to control state (for the DNS config + self node) and peer state (for the peer
/// database), keeping a [`DnsView`] that the spawned answer loop reads for every query.
///
/// The peerAPI server task it owns also needs the live packet filter for its DoH source gate. That
/// one does **not** arrive on the bus: the `Args` carry a
/// [`LiveFilterRx`](crate::packetfilter::LiveFilterRx) written by the packet-filter updater itself,
/// because a fail-closed gate cannot use a lossy transport — see that alias for the two ways the bus
/// loses a filter, and what each one costs the gate.
pub struct MagicDnsActor {
    /// Keeps the socket-serving task alive for the lifetime of the actor.
    _joinset: JoinSet<()>,
    queries: Queries,
    /// The latest view, shared with the answer loop.
    view_tx: watch::Sender<Arc<DnsView>>,
    /// The runtime [`Env`], retained so each view rebuild (the `StateUpdate` / `PeerState` handlers)
    /// can re-read the live [`Env::accept_dns`] cell. Unlike `enable_ipv6` (snapshotted once at
    /// spawn), `accept_dns` is runtime-settable via `Device::set_accept_dns`, so it must be read at
    /// rebuild time — not captured once — for a toggle to reach the served view.
    env: Env,
    /// The overlay channel, retained so the [`Query`] handler can run a query through the same
    /// forward path the serve loop uses ([`forward_query`] / [`forward_doh`], both binding
    /// `0.0.0.0:0` on this channel — never a host socket).
    channel: OverlayDialer,
}

/// A programmatic DNS query routed through the live MagicDNS responder (the `100.100.100.100` path),
/// for [`Device::query_dns`](crate::Device::query_dns). The handler synthesizes a query packet and
/// drives it through the exact same [`decide`]/forward logic as an on-the-wire query, so the result
/// (and its anti-leak posture) matches what a tailnet client would observe.
pub struct Query {
    /// The canonical name to resolve (e.g. `example.com`, no trailing dot).
    pub name: String,
    /// The DNS query type (`1`=A, `28`=AAAA, `12`=PTR, or any other RFC 1035 TYPE).
    pub qtype: u16,
    /// Whether UDP datagram size limits apply. `query_dns` and the internal dial lookups use `Tcp`.
    pub(crate) transport: ClientTransport,
}

/// The outcome of a `Query`: the raw DNS response bytes, the RCODE, and which upstream resolvers
/// (if any) were consulted. The response is returned as raw bytes (matching Go `LocalClient.QueryDNS`)
/// and can be inspected with [`DnsQueryResult::first_address`] for A and AAAA queries.
///
/// (`Query` is the crate-internal actor message; not linked here as it is a private item — a
/// `pub` doc cannot intra-doc-link to it without erroring under the doc-lint gate.)
#[derive(Debug, Clone, kameo::Reply)]
pub struct DnsQueryResult {
    /// The raw DNS response datagram (header + question + any answer records).
    pub response: Vec<u8>,
    /// The RCODE from the response header's low 4 bits (`0`=NoError, `2`=SERVFAIL, `3`=NXDOMAIN,
    /// `5`=Refused, …).
    pub rcode: u8,
    /// The upstream resolver(s) the query was forwarded to. For a UDP forward this is the candidate
    /// list tried in order (the forwarder returns on the first that answers); for an exit-node DoH
    /// forward it is the single DoH endpoint. Empty for a locally-answered query (an authoritative
    /// tailnet name, a NODATA, or a fail-closed NXDOMAIN — nothing egressed).
    pub resolvers_consulted: Vec<SocketAddr>,
}

impl DnsQueryResult {
    /// Whether MagicDNS answered this query locally without forwarding and without a structural
    /// inability to forward (i.e. not SERVFAIL from having no upstream). Used by dial search
    /// expansion so a name MagicDNS kept local is never retried under a search suffix.
    pub fn kept_local(&self) -> bool {
        self.resolvers_consulted.is_empty() && self.rcode != RCODE_SERVFAIL
    }

    /// First usable IN address in a complete A or AAAA answer for this question, owned by the
    /// question name or by a valid CNAME chain from it.
    /// Go v1.106.0 `tsnet/dns_lookup.go:268-343` ignores other types and IPv4-mapped AAAA
    /// records. Check all answers before trusting the first one.
    pub fn first_address(&self, name: &str, qtype: u16) -> Option<IpAddr> {
        const TYPE_CNAME: u16 = 5;
        const MAX_CNAME_HOPS: usize = 16;

        let packet = &self.response;
        let question = ts_dns_wire::decode_first_question(packet)?;
        if self.rcode != 0
            || packet[2] & 0xfa != 0x80 // QR, standard opcode, no truncation
            || packet[3] & 0x0f != 0
            || packet[4..6] != [0, 1]
            || question.qclass != 1
            || !matches!((question.qtype, qtype), (QType::A, 1) | (QType::Aaaa, 28))
            || question.name.0.iter().any(|label| label.contains('.'))
            || !question.name.to_canon().eq_ignore_ascii_case(name.strip_suffix('.').unwrap_or(name))
        {
            return None;
        }

        type DnsLabels = Vec<Vec<u8>>;
        let question_labels: DnsLabels = question
            .name
            .0
            .iter()
            .map(|label| label.as_bytes().to_ascii_lowercase())
            .collect();

        let mut pos = after_dns_name(packet, DNS_HEADER_LEN)? + 4;
        let mut cnames: Vec<(DnsLabels, DnsLabels)> = Vec::new();
        let mut addrs: Vec<(DnsLabels, IpAddr)> = Vec::new();
        for _ in 0..u16::from_be_bytes([packet[6], packet[7]]) {
            let (owner, next_pos) = decode_dns_name(packet, pos)?;
            pos = next_pos;
            let header = packet.get(pos..pos + 10)?;
            let kind = u16::from_be_bytes([header[0], header[1]]);
            let class = u16::from_be_bytes([header[2], header[3]]);
            let len = usize::from(u16::from_be_bytes([header[8], header[9]]));
            pos += 10;
            let rdata_start = pos;
            let data = packet.get(pos..pos + len)?;
            pos += len;
            if class != 1 {
                continue;
            }
            if kind == TYPE_CNAME {
                let (target, target_end) = decode_dns_name(packet, rdata_start)?;
                if target_end != pos {
                    return None;
                }
                cnames.push((owner, target));
                continue;
            }
            if kind != qtype {
                continue;
            }
            let ip = match kind {
                1 => IpAddr::from(<[u8; 4]>::try_from(data).ok()?),
                28 => IpAddr::from(<[u8; 16]>::try_from(data).ok()?),
                _ => unreachable!(),
            };
            if !ip.is_unspecified() && ip == ip.to_canonical() {
                addrs.push((owner, ip));
            }
        }

        let mut valid_owners = Vec::with_capacity(cnames.len() + 1);
        let mut current = question_labels;
        valid_owners.push(current.clone());
        for _ in 0..MAX_CNAME_HOPS {
            let Some((_, target)) = cnames.iter().find(|(owner, _)| owner == &current) else {
                break;
            };
            if valid_owners.contains(target) {
                return None;
            }
            current = target.clone();
            valid_owners.push(current.clone());
        }
        if cnames.iter().any(|(owner, _)| owner == &current) {
            return None;
        }

        addrs
            .into_iter()
            .find(|(owner, _)| valid_owners.contains(owner))
            .map(|(_, ip)| ip)
    }
}

/// Decode a wire DNS name into lowercased labels and return the offset just past the encoded name.
/// Compression pointers end the encoded name, and their targets must be valid, backward, bounded
/// names without embedded dots (RFC 1035 §4.1.4).
fn decode_dns_name(packet: &[u8], mut pos: usize) -> Option<(Vec<Vec<u8>>, usize)> {
    let mut labels = Vec::new();
    let mut end = None;
    let mut remaining = 254usize; // reserve one byte for the root
    let mut jumps = 0;
    loop {
        let byte = *packet.get(pos)?;
        match byte {
            0 => return Some((labels, end.unwrap_or(pos + 1))),
            1..=63 => {
                let label_len = usize::from(byte);
                let wire_len = label_len + 1;
                remaining = remaining.checked_sub(wire_len)?;
                let label = packet.get(pos + 1..pos + wire_len)?;
                if label.contains(&b'.') {
                    return None;
                }
                labels.push(label.to_ascii_lowercase());
                pos += wire_len;
            }
            0xc0..=0xff => {
                let target = usize::from(u16::from_be_bytes([byte & 0x3f, *packet.get(pos + 1)?]));
                jumps += 1;
                if target < DNS_HEADER_LEN || target >= pos || jumps > 10 {
                    return None;
                }
                end.get_or_insert(pos + 2);
                pos = target;
            }
            _ => return None,
        }
    }
}

/// Return the offset just past a wire name. A compression pointer ends the encoded
/// name, but its target must still be a valid, bounded name (RFC 1035 §4.1.4).
fn after_dns_name(packet: &[u8], mut pos: usize) -> Option<usize> {
    let mut end = None;
    let mut remaining = 254usize; // reserve one byte for the root
    let mut jumps = 0;
    loop {
        let byte = *packet.get(pos)?;
        match byte {
            0 => return Some(end.unwrap_or(pos + 1)),
            1..=63 => {
                let len = usize::from(byte) + 1;
                remaining = remaining.checked_sub(len)?;
                pos += len;
            }
            0xc0..=0xff => {
                let target = usize::from(u16::from_be_bytes([byte & 0x3f, *packet.get(pos + 1)?]));
                jumps += 1;
                if target < DNS_HEADER_LEN || target >= pos || jumps > 10 {
                    return None;
                }
                end.get_or_insert(pos + 2);
                pos = target;
            }
            _ => return None,
        }
    }
}

impl kameo::Actor for MagicDnsActor {
    type Args = (
        Env,
        Channel,
        crate::packetfilter::LiveFilterRx,
        watch::Receiver<crate::packetfilter::CapGrants>,
        Option<Arc<crate::app_connector::AppConnector>>,
    );
    type Error = Error;

    /// `filter_rx` is the live compiled packet filter for the peerAPI DoH source gate
    /// (`peerapi_doh::dns_source_allowed`, Go `isPeerAPIDNSAllowed`), and `cap_grants_rx` is the
    /// live retained application-rule peer-capability grants for the peerAPI handler gates
    /// (`peerapi::gate_taildrop`, `peerapi::gate_ingress`, Go `nodeBackend.PeerCaps`), handed in
    /// from `Runtime::spawn` rather than subscribed to here. Neither is part of [`DnsView`]: they
    /// are not DNS data and update on their own cadence (a netmap can carry a new filter without a
    /// new DNS config, and the other way round).
    async fn on_start(
        (env, channel, filter_rx, cap_grants_rx, app_connector): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        env.subscribe::<MapInstalled>(&slf).await?;
        env.subscribe::<crate::MajorLinkChange>(&slf).await?;

        let (view_tx, view_rx) = watch::channel(Arc::new(DnsView::new(&env, false)));

        let mut joinset = JoinSet::new();

        // Bind the MagicDNS socket. If the bind fails we still start (fail closed: the actor just
        // never answers anything) so a transient bind error doesn't take down the runtime.
        let addr = SocketAddr::from((MAGIC_DNS_IP, MAGIC_DNS_PORT));
        match channel.udp_bind(addr).await {
            Ok(socket) => {
                tracing::debug!(%addr, "magic dns responder bound");
                joinset.spawn(serve(socket, view_rx.clone(), channel.clone().into()));
            }
            Err(e) => {
                tracing::error!(error = %e, %addr, "magic dns udp bind failed; responder inert");
            }
        }

        // When this node advertises a peerAPI port, run the single peerAPI server on the same shared
        // view. It routes `/dns-query` to the exit-node DoH handler (recursive resolution gated by
        // `forward_exit_egress`, see `peerapi_doh`) and `/v0/put/<name>` to the Taildrop receive
        // handler when a store is configured (access-gated, fail-closed, see `peerapi`).
        if let Some(port) = env.peerapi_port {
            let server = crate::peerapi::Server {
                port,
                channel: channel.clone(),
                filter_rx,
                cap_grants_rx,
                app_connector,
            };
            let dialer = channel.clone().into();
            server
                .start(&env, view_rx, dialer, &mut joinset, &slf)
                .await?;
        }

        Ok(Self {
            _joinset: joinset,
            queries: Queries::default(),
            view_tx,
            env,
            channel: channel.into(),
        })
    }
}

/// A bare SERVFAIL response header for a [`Query`] whose name could not be encoded into a
/// well-formed query (a non-ASCII label or an over-255-byte name). A 12-byte header with QR=1 (this
/// is a response) and RCODE=2 (server failure); no question or answer section (we never produced a
/// parseable question). Lets `query_dns` return a definite, honest RCODE instead of an empty buffer
/// that would read back as a fabricated NoError.
fn servfail_response() -> Vec<u8> {
    let mut resp = vec![0u8; 12];
    // Flags: QR=1 (byte 2, 0x80) + RCODE=2 (low nibble of byte 3). All other bits clear.
    resp[2] = 0x80;
    resp[3] = 0x02;
    resp
}

impl Message<Query> for MagicDnsActor {
    type Reply = DelegatedReply<DnsQueryResult>;

    async fn handle(&mut self, query: Query, ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        self.queries
            .answer(query, self.view_tx.subscribe(), self.channel.clone(), ctx)
    }
}

/// The [`Query`]s under way of an actor that keeps a view, at most [`MAX_INFLIGHT_FORWARDS`]. They
/// end with the actor.
#[derive(Default)]
pub(crate) struct Queries(JoinSet<()>);

impl Queries {
    /// Answer `query` from `views` and through `channel`. The exchange runs beside the mailbox, so
    /// that a netmap that arrives meanwhile reaches the view and can end it.
    pub(crate) fn answer<A: kameo::Actor>(
        &mut self,
        query: Query,
        views: watch::Receiver<Arc<DnsView>>,
        channel: OverlayDialer,
        ctx: &mut Context<A, DelegatedReply<DnsQueryResult>>,
    ) -> DelegatedReply<DnsQueryResult> {
        let (reply, sender) = ctx.reply_sender();
        while self.0.try_join_next().is_some() {}
        if self.0.len() >= MAX_INFLIGHT_FORWARDS {
            tracing::warn!(
                max = MAX_INFLIGHT_FORWARDS,
                "magic dns: at max in-flight programmatic queries"
            );
            if let Some(sender) = sender {
                sender.send(DnsQueryResult {
                    response: servfail_response(),
                    rcode: RCODE_SERVFAIL,
                    resolvers_consulted: Vec::new(),
                });
            }
            return reply;
        }
        let answer = query.answer(views, channel);
        self.0.spawn(async move {
            let answer = answer.await;
            if let Some(sender) = sender {
                sender.send(answer);
            }
        });
        reply
    }
}

impl Query {
    async fn answer(
        self,
        views: watch::Receiver<Arc<DnsView>>,
        channel: OverlayDialer,
    ) -> DnsQueryResult {
        let query = self;
        // Synthesize a query packet and drive it through the SAME decide/forward path the serve loop
        // uses, against the freshest view — so the result and its anti-leak posture exactly match an
        // on-the-wire query. The id is fixed (0): a programmatic query has no concurrent-demux need,
        // and `response_matches_query` validates the echoed id against this same buffer.
        //
        // Normalize the name into labels: strip a single trailing dot (an FQDN's root marker — Go's
        // `dnsname.ToFQDN` does the same) and drop empty labels. An empty label would otherwise encode
        // as a lone `0x00`, identical to the QNAME root terminator, truncating the wire query and
        // corrupting the QTYPE/QCLASS that follow.
        let trimmed = query.name.strip_suffix('.').unwrap_or(&query.name);
        let labels: Vec<String> = trimmed
            .split('.')
            .filter(|label| !label.is_empty())
            .map(str::to_owned)
            .collect();
        let qtype = match query.qtype {
            1 => ts_dns_wire::QType::A,
            28 => ts_dns_wire::QType::Aaaa,
            12 => ts_dns_wire::QType::Ptr,
            other => ts_dns_wire::QType::Other(other),
        };
        // Class IN (1) — the only class the responder serves authoritatively (a non-IN class still
        // forwards via `forward_or_nodata`, matching the on-the-wire path).
        let buf = ts_dns_wire::encode_query(0, &ts_dns_wire::Name(labels), &qtype, 1);

        let view = views.borrow().clone();

        let (response, resolvers_consulted) = match decide(&view, &buf) {
            // `decide` returns `None` only when `decode_query` rejects the buffer we just built. With
            // the name normalized above that can still happen for a name `encode_query` accepts but
            // `decode_query` rejects — a non-ASCII/IDN label (the caller must pass punycode) or a name
            // whose wire form exceeds 255 bytes. Surface a SERVFAIL (RCODE 2: "could not process")
            // rather than an empty buffer that would read back as a fabricated NoError. The serve loop
            // silently drops here (the on-wire client times out); a programmatic caller gets a
            // definite, honest error instead.
            None => (servfail_response(), Vec::new()),
            Some(Decision::Reply(resp)) => (
                check_response_size_and_set_tc(&buf, resp, query.transport),
                Vec::new(),
            ),
            Some(Decision::Forward {
                upstreams,
                scheduled,
                query: wire_query,
                servfail,
                recursive,
            }) => {
                let (plan, scheduled) =
                    forward_plan_with_encrypted(&view, upstreams, scheduled, recursive);
                let live = crate::dns_forward_encrypted::LivePlan::new(
                    view.clone(),
                    views,
                    wire_query.clone(),
                );
                match plan {
                    RecursivePlan::Udp(upstreams) => {
                        crate::dns_forward_encrypted::forward_scheduled(
                            &channel,
                            &scheduled,
                            &upstreams,
                            &wire_query,
                            servfail,
                            query.transport,
                            &live,
                        )
                        .await
                    }
                    RecursivePlan::Doh(doh_addr) => {
                        let resp = crate::peerapi_doh::forward_doh(
                            &channel,
                            doh_addr,
                            &wire_query,
                            servfail,
                            query.transport,
                            &live,
                        )
                        .await;
                        // The query egressed via the exit node's DoH endpoint, not a local UDP
                        // upstream — report the DoH address as the resolver consulted.
                        (resp, vec![doh_addr])
                    }
                }
            }
        };

        // RCODE is the low 4 bits of the second flags byte (header byte 3).
        let rcode = response_rcode(&response).unwrap_or(0);

        DnsQueryResult {
            response,
            rcode,
            resolvers_consulted,
        }
    }
}

impl MagicDnsActor {
    fn update_view(&self, map: Option<&ts_control::StateUpdate>, state: Option<&PeerState>) {
        self.view_tx
            .send_modify(|view| Arc::make_mut(view).update(&self.env, map, state));
    }
}

impl Message<Arc<PeerState>> for MagicDnsActor {
    type Reply = ();

    async fn handle(&mut self, state: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        self.update_view(state.map.as_deref(), Some(&state));
    }
}

impl Message<MapInstalled> for MagicDnsActor {
    type Reply = ();

    async fn handle(&mut self, map: MapInstalled, _ctx: &mut Context<Self, Self::Reply>) {
        self.update_view(Some(&map.0), None);
    }
}

impl Message<crate::MajorLinkChange> for MagicDnsActor {
    type Reply = ();

    async fn handle(&mut self, _: crate::MajorLinkChange, _ctx: &mut Context<Self, Self::Reply>) {
        self.view_tx.borrow().doh_connections.network_changed();
    }
}

/// Return the DNS resolvers control lists for a WireGuard-only exit node, or empty for any other
/// peer (Go v1.106.0 `ipn/ipnlocal/local.go:8376-8396`, `wireguardExitNodeDNSResolvers`).
pub(crate) fn wireguard_exit_node_dns_resolvers(node: &Node) -> Vec<DnsResolver> {
    if node.is_wireguard_only && !node.exit_node_dns_resolvers.is_empty() {
        node.exit_node_dns_resolvers.clone()
    } else {
        Vec::new()
    }
}

/// Test-only: a map that arrives on its own, as [`MapInstalled`] brings it.
#[cfg(test)]
impl Message<Arc<ts_control::StateUpdate>> for MagicDnsActor {
    type Reply = ();

    async fn handle(
        &mut self,
        map: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        self.update_view(Some(&map), None);
    }
}

#[cfg(test)]
struct GetView;

#[cfg(test)]
impl Message<GetView> for MagicDnsActor {
    type Reply = Arc<DnsView>;

    async fn handle(
        &mut self,
        _msg: GetView,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.view_tx.borrow().clone()
    }
}

#[cfg(test)]
mod exit_node_tests;

#[cfg(test)]
mod tests {
    use ts_control::{StableNodeId, TailnetAddress};

    use super::*;

    /// Test wrapper: run [`decide`] and extract the reply bytes. These tests configure no
    /// upstream resolvers, so an unresolved name fails closed to a `Reply` (NXDOMAIN), never a
    /// `Forward`; a `Forward` here is a bug and panics.
    fn answer(view: &DnsView, buf: &[u8]) -> Option<Vec<u8>> {
        match decide(view, buf)? {
            Decision::Reply(resp) => Some(resp),
            Decision::Forward { .. } => panic!("unexpected forward in authoritative-only test"),
        }
    }

    /// The view follows the exit node preference from the start, also while the selector matches no
    /// peer, so encrypted DNS stays off the host network until the preference is cleared.
    #[tokio::test]
    async fn the_view_follows_the_configured_exit_node() {
        use kameo::actor::Spawn as _;
        use netstack::HasChannel as _;

        use crate::dns_forward_encrypted::select_dial_transport;

        let config = ts_control::Config {
            exit_node: Some(ts_control::ExitNodeSelector::StableId(StableNodeId(
                "ghost".to_owned(),
            ))),
            ..Default::default()
        };
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (env, prefs) = Env::new_with_runtime_txs(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            crate::env::ForwarderConfig::from_control_config(&config),
        );
        let (mut stack, _pipe) = netstack::piped(netstack::netcore::Config::default());
        let channel = stack.command_channel();
        let stack = tokio::spawn(async move { stack.run_tokio().await });
        let (_filter_tx, filter_rx) = watch::channel(None);
        let (_grants_tx, grants_rx) = watch::channel(Default::default());
        let actor = MagicDnsActor::spawn((env, channel, filter_rx, grants_rx, None));
        let public = async || {
            let view = actor.ask(GetView).await.unwrap();
            select_dial_transport(Some(&view), "8.8.8.8".parse().unwrap())
        };
        assert_eq!(public().await, None, "from the start");

        let peers = || {
            Arc::new(PeerState {
                deletions: Default::default(),
                upserts: Default::default(),
                peers: Arc::new(PeerDb::default()),
                silent_disco: false,
                withdrawn: false,
                map: None,
                self_key: None,
            })
        };
        actor.ask(peers()).await.unwrap();
        assert_eq!(public().await, None, "no peer matches");
        prefs.exit_node.send_replace(None);
        actor.ask(peers()).await.unwrap();
        assert_eq!(public().await, Some(DialTransport::Host), "cleared");
        stack.abort();
    }

    /// Build a `Node` named `host.user.ts.net` with a known v4/v6 tailnet address.
    fn test_node() -> Node {
        Node {
            id: 1,
            stable_id: StableNodeId("n1".to_string()),
            hostname: "host".to_string(),
            user_id: 0,
            tailnet: Some("user.ts.net".to_string()),
            tags: vec![],
            addresses: vec![
                "100.64.0.1/32".parse().unwrap(),
                "fd7a::1/128".parse().unwrap(),
            ],
            tailnet_address: TailnetAddress {
                ipv4: "100.64.0.1/32".parse().unwrap(),
                ipv6: "fd7a::1/128".parse().unwrap(),
            },
            node_key: [0u8; 32].into(),
            node_key_expiry: None,
            expired: false,
            online: None,
            last_seen: None,
            key_signature: vec![],
            machine_key: None,
            disco_key: None,
            accepted_routes: vec![],
            underlay_addresses: vec![],
            derp_region: None,
            cap: Default::default(),
            cap_map: Default::default(),
            peerapi_port: None,
            peerapi_dns_proxy: false,
            is_wireguard_only: false,
            exit_node_dns_resolvers: vec![],
            stable_tailnet_id: None,
            peer_relay: false,
            ssh_host_keys: vec![],
            service_vips: Default::default(),
            unsigned_peer_api_only: false,
            extra: Default::default(),
        }
    }

    /// A view with MagicDNS on and a single peer in the db.
    fn view_with_peer() -> DnsView {
        let mut db = PeerDb::default();
        db.upsert(&test_node());

        DnsView {
            cfg: DnsConfig {
                magic_dns: true,
                search_domains: vec!["user.ts.net".to_string()],
                ..Default::default()
            },
            peers: Some(Arc::new(db)),
            self_node: Some(self_node_in("user.ts.net")),
            exit_doh: None,
            exit_node_id: None,
            accept_routes: false,
            enable_ipv6: false,
            tailnet_ipv6: false,
            accept_dns: true,
            ..Default::default()
        }
    }

    /// Build a raw DNS query buffer for `labels` with the given id, qtype, qclass.
    fn build_query(id: u16, labels: &[&str], qtype: u16, qclass: u16) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&id.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes()); // flags: QR=0 (query)
        buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
        buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        for label in labels {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
        buf.push(0); // root label
        buf.extend_from_slice(&qtype.to_be_bytes());
        buf.extend_from_slice(&qclass.to_be_bytes());
        buf
    }

    fn dns_result(response: Vec<u8>) -> DnsQueryResult {
        DnsQueryResult {
            response,
            rcode: 0,
            resolvers_consulted: vec![],
        }
    }

    #[test]
    fn dial_address_checks_question_and_complete_answer_section() {
        let mut buf = build_query(0, &["Db", "test"], 1, 1);
        buf[2] = 0x80;
        buf[7] = 2;
        let answer_pos = buf.len();
        // Compressed owner, CNAME, then A for the canonical name.
        buf.extend_from_slice(&[
            0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 5, 0, 6, 3, b's', b'q', b'l', 0xc0, 15,
        ]);
        buf.extend_from_slice(&[
            0xc0,
            (answer_pos + 12) as u8,
            0,
            1,
            0,
            1,
            0,
            0,
            0,
            5,
            0,
            4,
            192,
            0,
            2,
            42,
        ]);
        let result = dns_result(buf.clone());
        assert_eq!(
            result.first_address("db.TEST.", 1),
            Some("192.0.2.42".parse().unwrap())
        );
        assert_eq!(result.first_address("other.test", 1), None);
        assert_eq!(result.first_address("db.test", 28), None);
        for end in 0..buf.len() {
            assert_eq!(
                dns_result(buf[..end].to_vec()).first_address("db.test", 1),
                None
            );
        }
        for (index, value) in [
            (2, 0),
            (2, 0x82),
            (3, 3),
            (3, 2),
            (7, 3),
            (answer_pos - 1, 3),
            (answer_pos + 1, answer_pos as u8),
            (buf.len() - 5, 3),
        ] {
            let mut bad = buf.clone();
            bad[index] = value;
            assert_eq!(dns_result(bad).first_address("db.test", 1), None);
        }
    }

    #[test]
    fn dial_address_ignores_mapped_aaaa_other_types_and_unspecified() {
        let ip: std::net::Ipv6Addr = "2001:db8::9".parse().unwrap();
        let q = Question {
            name: Name(vec!["db".into()]),
            qtype: QType::Aaaa,
            qclass: 1,
        };
        let answers = [
            RData::A([192, 0, 2, 1]),
            RData::Aaaa(Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets()),
            RData::Aaaa([0; 16]),
            RData::Aaaa(ip.octets()),
        ];
        for len in 0..=answers.len() {
            let response =
                ts_dns_wire::encode_response(0, &q, true, Rcode::NoError, &answers[..len], None);
            let expected = (len == answers.len()).then_some(IpAddr::V6(ip));
            assert_eq!(dns_result(response).first_address("db", 28), expected);
        }
    }

    #[test]
    fn dial_address_from_magic_dns_respects_negative_split_routes() {
        let mut view = view_with_peer();
        view.cfg.routes.insert("corp.test".into(), vec![]);
        let query = build_query(0, &["db", "corp", "test"], 1, 1);
        let denied = answer(&view, &query).unwrap();
        assert_eq!(denied[3] & 15, 3);
        assert_eq!(dns_result(denied).first_address("db.corp.test", 1), None);
        let addr = "192.0.2.12".parse().unwrap();
        view.cfg.extra_records.push(ts_control::ExtraRecord {
            name: "db.corp.test".into(),
            addr,
        });
        let reply = answer(&view, &query).unwrap();
        assert_eq!(
            dns_result(reply).first_address("db.corp.test", 1),
            Some(addr)
        );
    }

    #[test]
    fn dial_address_binds_answer_to_question_or_cname_chain() {
        let mut buf = build_query(0, &["db", "test"], 1, 1);
        buf[2] = 0x80;
        buf[7] = 3; // 3 answers: unrelated A first, then CNAME db.test -> sql.test, then sql.test A
        // Unrelated owner: evil.test IN A 192.0.2.99
        buf.extend_from_slice(&[
            4, b'e', b'v', b'i', b'l', 4, b't', b'e', b's', b't', 0, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4,
            192, 0, 2, 99,
        ]);
        // CNAME: db.test (ptr 12) -> sql.test (3, "sql", ptr 15)
        let cname_rdata_pos = buf.len() + 12;
        buf.extend_from_slice(&[
            0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 5, 0, 6, 3, b's', b'q', b'l', 0xc0, 15,
        ]);
        // Target A: sql.test (ptr cname_rdata_pos) IN A 192.0.2.42
        buf.extend_from_slice(&[
            0xc0,
            cname_rdata_pos as u8,
            0,
            1,
            0,
            1,
            0,
            0,
            0,
            5,
            0,
            4,
            192,
            0,
            2,
            42,
        ]);
        assert_eq!(
            dns_result(buf).first_address("db.test", 1),
            Some("192.0.2.42".parse().unwrap())
        );

        // Response with only an unrelated A record must be rejected.
        let mut unrelated_only = build_query(0, &["db", "test"], 1, 1);
        unrelated_only[2] = 0x80;
        unrelated_only[7] = 1;
        unrelated_only.extend_from_slice(&[
            4, b'e', b'v', b'i', b'l', 4, b't', b'e', b's', b't', 0, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4,
            192, 0, 2, 99,
        ]);
        assert_eq!(dns_result(unrelated_only).first_address("db.test", 1), None);

        // Malformed CNAME RDATA with trailing byte must be rejected.
        let mut bad_cname = build_query(0, &["db", "test"], 1, 1);
        bad_cname[2] = 0x80;
        bad_cname[7] = 1;
        bad_cname.extend_from_slice(&[
            0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 5, 0, 7, 3, b's', b'q', b'l', 0xc0, 15, 0x00,
        ]);
        assert_eq!(dns_result(bad_cname).first_address("db.test", 1), None);

        // Cyclic CNAME chain (db.test -> sql.test -> db.test) must be rejected even if an A
        // record is present for one of the names in the cycle.
        let mut cyclic = build_query(0, &["db", "test"], 1, 1);
        cyclic[2] = 0x80;
        cyclic[7] = 3;
        let sql_pos = cyclic.len() + 12;
        cyclic.extend_from_slice(&[
            0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 5, 0, 6, 3, b's', b'q', b'l', 0xc0, 15,
        ]);
        cyclic.extend_from_slice(&[0xc0, sql_pos as u8, 0, 5, 0, 1, 0, 0, 0, 5, 0, 2, 0xc0, 12]);
        cyclic.extend_from_slice(&[
            0xc0,
            sql_pos as u8,
            0,
            1,
            0,
            1,
            0,
            0,
            0,
            5,
            0,
            4,
            192,
            0,
            2,
            42,
        ]);
        assert_eq!(dns_result(cyclic).first_address("db.test", 1), None);

        // Exhausted CNAME chain (> 16 hops) must be rejected even if intermediate or final names
        // carry an A record.
        let mut long_chain = build_query(0, &["c00", "test"], 1, 1);
        long_chain[2] = 0x80;
        let hops: u16 = 17;
        long_chain[6..8].copy_from_slice(&(hops + 1).to_be_bytes());
        let push_name = |buf: &mut Vec<u8>, label: &str| {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
            buf.extend_from_slice(&[4, b't', b'e', b's', b't', 0]);
        };
        for i in 0..hops {
            let owner = format!("c{i:02}");
            let target = format!("c{:02}", i + 1);
            push_name(&mut long_chain, &owner);
            let target_len = (1 + target.len() + 6) as u16;
            long_chain.extend_from_slice(&[0, 5, 0, 1, 0, 0, 0, 5]);
            long_chain.extend_from_slice(&target_len.to_be_bytes());
            push_name(&mut long_chain, &target);
        }
        push_name(&mut long_chain, "c16");
        long_chain.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 192, 0, 2, 42]);
        assert_eq!(dns_result(long_chain).first_address("c00.test", 1), None);
    }

    #[test]
    fn dial_tcp_transport_avoids_512_byte_truncation_for_long_local_name() {
        let label = "a".repeat(60);
        let long_name = format!("{label}.{label}.{label}.{label}.test");
        assert!(long_name.len() <= 253);
        let addr: IpAddr = "192.0.2.55".parse().unwrap();
        let mut view = view_with_peer();
        view.cfg.extra_records.push(ts_control::ExtraRecord {
            name: long_name.clone(),
            addr,
        });
        let labels: Vec<&str> = long_name.split('.').collect();
        let query = build_query(0, &labels, 1, 1);
        let raw = answer(&view, &query).unwrap();
        assert!(raw.len() > NO_EDNS_UDP_LIMIT);

        let udp = check_response_size_and_set_tc(&query, raw.clone(), ClientTransport::Udp);
        assert_ne!(udp[2] & 0x02, 0, "UDP response >512 bytes must set TC");
        assert_eq!(dns_result(udp).first_address(&long_name, 1), None);

        let tcp = check_response_size_and_set_tc(&query, raw, ClientTransport::Tcp);
        assert_eq!(tcp[2] & 0x02, 0, "TCP response must not set TC");
        assert_eq!(dns_result(tcp).first_address(&long_name, 1), Some(addr));
    }

    #[test]
    fn kept_local_distinguishes_local_decisions_from_servfail_and_forwards() {
        let local_nxdomain = DnsQueryResult {
            response: Vec::new(),
            rcode: 3,
            resolvers_consulted: Vec::new(),
        };
        assert!(local_nxdomain.kept_local());

        let local_nodata = DnsQueryResult {
            response: Vec::new(),
            rcode: 0,
            resolvers_consulted: Vec::new(),
        };
        assert!(local_nodata.kept_local());

        let no_upstream_servfail = DnsQueryResult {
            response: Vec::new(),
            rcode: RCODE_SERVFAIL,
            resolvers_consulted: Vec::new(),
        };
        assert!(!no_upstream_servfail.kept_local());

        let forwarded_nxdomain = DnsQueryResult {
            response: Vec::new(),
            rcode: 3,
            resolvers_consulted: vec!["1.1.1.1:53".parse().unwrap()],
        };
        assert!(!forwarded_nxdomain.kept_local());
    }

    #[test]
    fn decide_plans_doh_upstreams_and_rejects_unsupported_dot_or_unbootstrapped_https() {
        let query = build_query(7, &["example", "com"], 1, 1);

        // Explicit known DoH resolver (no UDP fallback) produces Decision::Forward with encrypted
        // target rather than SERVFAIL.
        let mut view = view_with_peer();
        view.cfg.resolvers = vec![DnsResolver {
            transport: ts_control::ResolverTransport::Doh {
                url: "https://dns.google/dns-query".into(),
                bootstrap_resolution: Vec::new(),
            },
            use_with_exit_node: false,
        }];
        match decide(&view, &query) {
            Some(Decision::Forward {
                upstreams,
                scheduled,
                ..
            }) => {
                assert!(upstreams.is_empty());
                assert_eq!(scheduled.len(), 1);
                match &scheduled[0].target {
                    crate::dns_forward_encrypted::UpstreamTarget::Encrypted(e) => {
                        assert_eq!(e.url, "https://dns.google/dns-query");
                    }
                    other => panic!("expected Encrypted target, got {other:?}"),
                }
            }
            _ => panic!("expected Forward for known DoH resolver"),
        }

        // Unbootstrapped unknown https:// and tls:// (DoT) cannot be dialed -> SERVFAIL.
        for transport in [
            ts_control::ResolverTransport::Doh {
                url: "https://unknown.example/dns-query".into(),
                bootstrap_resolution: Vec::new(),
            },
            ts_control::ResolverTransport::Dot {
                url: "tls://dns.quad9.net:853".into(),
                bootstrap_resolution: vec!["9.9.9.9".parse().unwrap()],
            },
        ] {
            view.cfg.resolvers = vec![DnsResolver {
                transport,
                use_with_exit_node: false,
            }];
            match decide(&view, &query) {
                Some(Decision::Reply(resp)) => {
                    assert_eq!(response_rcode(&resp), Some(RCODE_SERVFAIL))
                }
                _ => panic!("expected SERVFAIL for undialable encrypted resolver"),
            }
        }

        // use_with_exit_node on a DoH resolver keeps it local even when an exit node is active.
        view.cfg.resolvers = vec![DnsResolver {
            transport: ts_control::ResolverTransport::Doh {
                url: "https://dns.nextdns.io/c3a884".into(),
                bootstrap_resolution: Vec::new(),
            },
            use_with_exit_node: true,
        }];
        view.exit_doh = Some("100.64.0.99:41234".parse().unwrap());
        view.exit_proxies_dns = true;
        let (plan, sched) = forward_plan_with_encrypted(&view, Vec::new(), Vec::new(), true);
        assert_eq!(plan, RecursivePlan::Udp(Vec::new()));
        assert_eq!(sched.len(), 1);
        match &sched[0].target {
            crate::dns_forward_encrypted::UpstreamTarget::Encrypted(e) => {
                assert_eq!(e.url, "https://dns.nextdns.io/c3a884");
            }
            other => panic!("expected Encrypted target, got {other:?}"),
        }
    }

    #[test]
    fn exit_node_filters_split_dns_routes_before_selection_and_keeps_negative_routes() {
        let mut routes = std::collections::BTreeMap::new();
        // Shorter route has a UseWithExitNode resolver.
        routes.insert("corp.example".into(), vec![udp_exit("10.0.0.53:53")]);
        // Longer route lacks UseWithExitNode -> must be dropped BEFORE longest-suffix selection.
        routes.insert("sub.corp.example".into(), vec![udp("10.0.1.53:53")]);
        // Standalone route lacking UseWithExitNode -> must fall through to exit-node DoH.
        routes.insert("other.example".into(), vec![udp("10.0.2.53:53")]);
        // Negative route -> must remain Block (NXDOMAIN) even with exit node active.
        routes.insert("blocked.example".into(), vec![]);

        let mut view = view_with_routes(routes, vec![], vec![]);
        let exit_doh: SocketAddr = "100.64.0.9:8080".parse().unwrap();
        view.exit_doh = Some(exit_doh);
        view.exit_proxies_dns = true;

        // 1. foo.sub.corp.example drops sub.corp.example and falls back to corp.example.
        let q1 = build_query(1, &["foo", "sub", "corp", "example"], 1, 1);
        match decide(&view, &q1) {
            Some(Decision::Forward {
                upstreams,
                recursive,
                ..
            }) => {
                assert!(!recursive);
                assert_eq!(upstreams, vec!["10.0.0.53:53".parse().unwrap()]);
            }
            _ => panic!("expected split-DNS fallback to shorter UseWithExitNode route"),
        }

        // 2. foo.other.example drops other.example and delegates to exit-node DoH.
        let q2 = build_query(2, &["foo", "other", "example"], 1, 1);
        match decide(&view, &q2) {
            Some(Decision::Forward {
                upstreams,
                scheduled,
                recursive,
                ..
            }) => {
                assert!(recursive);
                let (plan, _) = forward_plan_with_encrypted(&view, upstreams, scheduled, recursive);
                assert_eq!(plan, RecursivePlan::Doh(exit_doh));
            }
            _ => panic!("expected non-UseWithExitNode split route to delegate to exit node"),
        }

        // 3. foo.blocked.example stays NXDOMAIN (negative route kept).
        let q3 = build_query(3, &["foo", "blocked", "example"], 1, 1);
        match decide(&view, &q3) {
            Some(Decision::Reply(resp)) => assert_eq!(response_rcode(&resp), Some(3)),
            _ => panic!("negative route must stay NXDOMAIN with active exit node"),
        }
    }

    /// `build_query` plus an EDNS(0) OPT record in the additional section advertising `udp_size` as
    /// the requestor's UDP payload size (RFC 6891: root NAME, TYPE 41, CLASS = the size), in the
    /// only shape Go's `findOPTRecord` accepts: last record in the message, version 0, `RDLEN` 0.
    fn build_edns_query(
        id: u16,
        labels: &[&str],
        qtype: u16,
        qclass: u16,
        udp_size: u16,
    ) -> Vec<u8> {
        let mut buf = build_query(id, labels, qtype, qclass);
        buf[11] = 1; // ARCOUNT = 1
        buf.push(0); // NAME: root
        buf.extend_from_slice(&41u16.to_be_bytes()); // TYPE: OPT
        buf.extend_from_slice(&udp_size.to_be_bytes()); // CLASS: requestor's UDP payload size
        buf.extend_from_slice(&0u32.to_be_bytes()); // TTL: extended rcode + flags
        buf.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH: no options
        buf
    }

    /// Like [`build_edns_query`] but with one EDNS option in the OPT record's RDATA, so `RDLEN` is
    /// non-zero — the shape a stub resolver sending a DNS cookie (option code 10) produces.
    fn build_edns_query_with_option(
        id: u16,
        labels: &[&str],
        qtype: u16,
        qclass: u16,
        udp_size: u16,
        option_code: u16,
        option_data: &[u8],
    ) -> Vec<u8> {
        let mut buf = build_edns_query(id, labels, qtype, qclass, udp_size);
        let rdata_len = 4 + option_data.len();
        let rdlength_at = buf.len() - 2;
        buf[rdlength_at..].copy_from_slice(&(rdata_len as u16).to_be_bytes());
        buf.extend_from_slice(&option_code.to_be_bytes());
        buf.extend_from_slice(&(option_data.len() as u16).to_be_bytes());
        buf.extend_from_slice(option_data);
        buf
    }

    /// Check that `got` is the minimal truncated form of `orig`: its header with `TC` set, its
    /// question and, if `opt`, the OPT record of 11 bytes at its end (Go
    /// `checkMinimalTruncatedResponse`).
    #[track_caller]
    fn assert_minimal_truncated(got: &[u8], orig: &[u8], opt: bool) {
        let question_end = after_dns_name(orig, DNS_HEADER_LEN).unwrap() + 4;
        let mut want = orig[..question_end].to_vec();
        want[2] |= 0x02;
        want[6..12].copy_from_slice(&[0, 0, 0, 0, 0, u8::from(opt)]);
        if opt {
            want.extend_from_slice(&orig[orig.len() - OPT_FIXED_BYTES..]);
        }
        assert_eq!(got, want);
    }

    /// A response to a DNSKEY query for `example.` with `n` records of `key_len` bytes each, then
    /// an OPT record with the DO bit if `opt` (Go `makeDNSKEYResponse`).
    fn dnskey_response(n: u8, key_len: u16, opt: bool) -> Vec<u8> {
        let mut resp = build_query(0x1234, &["example"], 48, 1);
        resp[2..4].copy_from_slice(&[0x81, 0xA0]); // QR, RD, RA and AD
        resp[7] = n;
        resp[11] = u8::from(opt);
        for i in 0..n {
            resp.extend_from_slice(b"\x07example\0\0\x30\0\x01\0\0\x0e\x10");
            resp.extend_from_slice(&key_len.to_be_bytes());
            resp.resize(resp.len() + usize::from(key_len), i);
        }
        if opt {
            resp.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 0]); // 1232 bytes
        }
        resp
    }

    /// Go `TestCheckResponseSizeTruncates`, case for case.
    #[test]
    fn check_response_size_truncates() {
        let plain = build_query(0x1234, &["example"], 48, 1);
        let edns = |size| build_edns_query(0x1234, &["example"], 48, 1, size);
        let udp = |query: &[u8], resp: &[u8]| {
            check_response_size_and_set_tc(query, resp.to_vec(), ClientTransport::Udp)
        };

        // DNSSEC_DNSKEY_over_EDNS_1232
        let big = dnskey_response(6, 200, true);
        assert!(big.len() > 1232);
        assert_minimal_truncated(&udp(&edns(1232), &big), &big, true);

        // fits_EDNS_1232_unchanged
        let fits = dnskey_response(4, 200, true);
        assert!(fits.len() <= 1232);
        assert_eq!(udp(&edns(1232), &fits), fits);

        // no_EDNS_in_request_drops_OPT
        let resp = dnskey_response(3, 200, true);
        assert_minimal_truncated(&udp(&plain, &resp), &resp, false);

        // EDNS_below_512_treated_as_512
        let small = dnskey_response(2, 150, true);
        assert!((101..=512).contains(&small.len()));
        assert_eq!(udp(&edns(100), &small), small);

        // TC_already_set_but_oversized
        let mut marked = big.clone();
        marked[2] |= 0x02;
        assert_minimal_truncated(&udp(&edns(1232), &marked), &marked, true);

        // cut_mid_record: the OPT record is out of reach.
        let full = dnskey_response(8, 200, true);
        let cut = &full[..full.len() - 50];
        assert_minimal_truncated(&udp(&edns(1232), cut), &full, false);

        // unparseable_question: the name is a compression pointer to itself.
        let mut bad = big[..DNS_HEADER_LEN].to_vec();
        bad.extend_from_slice(&[0xC0, 12]);
        bad.resize(bad.len() + 600, 0);
        let mut header = bad[..DNS_HEADER_LEN].to_vec();
        header[2] |= 0x02;
        header[4..].fill(0);
        assert_eq!(udp(&plain, &bad), header);

        // TCP_unchanged
        let tcp = check_response_size_and_set_tc(&edns(1232), big.clone(), ClientTransport::Tcp);
        assert_eq!(tcp, big);
    }

    /// The relay cap of 4095 bytes does not cost a UDP client the OPT record: not on an answer
    /// fetched over TCP, and not on a DoH answer that the client's own limit would let through.
    #[test]
    fn a_forwarded_answer_over_the_relay_cap_keeps_its_opt_record() {
        let big = dnskey_response(30, 200, true);
        assert!(big.len() > MAX_UPSTREAM_RESPONSE);
        let edns = |size| build_edns_query(0x1234, &["example"], 48, 1, size);

        let (client, via) = (ClientTransport::Udp, UpstreamTransport::Tcp);
        let out = cap_response(&edns(1232), big.clone(), client, via);
        assert_minimal_truncated(&out, &big, true);
        for size in [1232, u16::MAX] {
            let out = cap_doh_response(&edns(size), big.clone(), client);
            assert_minimal_truncated(&out, &big, true);
        }
    }

    /// The OPT record is found behind other additional records and keeps its options. It is left
    /// out if its options are malformed, or if the reply would not fit in the client's limit or the
    /// relay cap with it.
    #[test]
    fn a_truncated_response_keeps_well_formed_opt_options_that_fit() {
        // The client's limit, the length of the one option, the length it claims.
        for (limit, len, claimed, kept) in [
            (600, 200, 200, true),
            (600, 200, 201, false),
            (600, 600, 600, false),
            (8192, 4050, 4050, true),
            (8192, 4060, 4060, false),
        ] {
            let query = build_edns_query(0x1234, &["example"], 48, 1, limit);
            let mut resp = dnskey_response(30, 200, false);
            resp[11] = 2;
            resp.extend_from_slice(&[0, 0, 16, 0, 1, 0, 0, 0, 0, 0, 1, 0]); // a TXT record
            let opt_at = resp.len();
            resp.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0]);
            for field in [4 + len, 12, claimed] {
                resp.extend_from_slice(&u16::to_be_bytes(field));
            }
            resp.resize(resp.len() + usize::from(len), 0xCC);
            let (client, via) = (ClientTransport::Udp, UpstreamTransport::Tcp);
            let out = cap_response(&query, resp.clone(), client, via);
            assert_eq!(out[11], u8::from(kept), "{len} {claimed}");
            let want: &[u8] = if kept { &resp[opt_at..] } else { &[] };
            assert_eq!(&out[25..], want, "{len} {claimed}");
        }
    }

    /// Parse a response header: returns `(id, rcode, ancount)`.
    fn parse_header(resp: &[u8]) -> (u16, u8, u16) {
        let id = u16::from_be_bytes([resp[0], resp[1]]);
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        let ancount = u16::from_be_bytes([resp[6], resp[7]]);
        (id, (flags & 0x000F) as u8, ancount)
    }

    #[test]
    fn a_query_for_known_peer_answers_v4() {
        let view = view_with_peer();
        let buf = build_query(0x1234, &["host", "user", "ts", "net"], 1, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (id, rcode, ancount) = parse_header(&resp);
        assert_eq!(id, 0x1234);
        assert_eq!(rcode, 0, "NoError");
        assert_eq!(ancount, 1);

        // The trailing RDATA of the single A record is the peer's tailnet v4 octets.
        let tail = &resp[resp.len() - 4..];
        assert_eq!(tail, &[100, 64, 0, 1]);
    }

    #[test]
    fn aaaa_query_for_known_peer_is_nodata_when_ipv6_off() {
        // Gate OFF (default): an AAAA query for a known overlay peer must return NoError with an
        // empty answer (NODATA) — NOT the overlay v6 address, which the IPv4-only client can't
        // route. This is the anti-fingerprint / no-dead-connections posture.
        let view = view_with_peer();
        assert!(!view.tailnet_ipv6, "default gate is off");
        let buf = build_query(0x5, &["host", "user", "ts", "net"], 28, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0, "NoError (NODATA)");
        assert_eq!(ancount, 0, "empty answer: no AAAA handed out with IPv6 off");
    }

    #[test]
    fn a_query_still_resolves_when_ipv6_off() {
        // Gate OFF must not touch the A (v4) path: the v4 answer is byte-for-byte unchanged.
        let view = view_with_peer();
        let buf = build_query(0x6, &["host", "user", "ts", "net"], 1, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0, "NoError");
        assert_eq!(ancount, 1);
        let tail = &resp[resp.len() - 4..];
        assert_eq!(tail, &[100, 64, 0, 1]);
    }

    /// A view of a host that uses IPv6, whose self node has the attribute that asks for AAAA.
    fn view_wanting_aaaa(mut view: DnsView) -> DnsView {
        let mut me = test_node();
        me.id = 99;
        me.stable_id = StableNodeId("me".to_string());
        me.hostname = "me".to_string();
        me.cap_map.insert("magicdns-aaaa".to_string(), vec![]);
        view.self_node = Some(me);
        view.tailnet_ipv6 = true;
        view
    }

    /// The address of the answer to an AAAA query for the peer, if it has one.
    fn peer_aaaa(view: &DnsView) -> Option<std::net::Ipv6Addr> {
        let buf = build_query(0x5, &["host", "user", "ts", "net"], 28, 1);
        let resp = answer(view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0, "NoError");
        let tail: [u8; 16] = resp[resp.len() - 16..].try_into().unwrap();
        (ancount == 1).then(|| tail.into())
    }

    /// Go v1.106.0 `ipn/ipnlocal/node_backend.go:1353-1388`: a peer with an IPv4 address has an
    /// AAAA record only when this node's `magicdns-aaaa` attribute asks for it, and a peer without
    /// one always has.
    #[test]
    fn aaaa_for_a_peer_follows_the_magicdns_aaaa_attribute() {
        let v6 = "fd7a::1".parse().ok();
        let wanting = view_wanting_aaaa(view_with_peer());
        assert_eq!(peer_aaaa(&wanting), v6);

        let mut plain = wanting.clone();
        plain.self_node.as_mut().unwrap().cap_map.clear();
        assert_eq!(peer_aaaa(&plain), None, "the peer has an IPv4 address");

        let mut v6_only = test_node();
        v6_only.tailnet_address.ipv4 = "0.0.0.0/32".parse().unwrap();
        let mut db = PeerDb::default();
        db.upsert(&v6_only);
        plain.peers = Some(Arc::new(db));
        assert_eq!(peer_aaaa(&plain), v6);
        let a = answer(
            &plain,
            &build_query(1, &["host", "user", "ts", "net"], 1, 1),
        )
        .unwrap();
        assert_eq!(parse_header(&a).2, 0, "no A record of 0.0.0.0");

        // A host that does not use IPv6 gets none, whatever control says.
        let mut off = wanting;
        off.tailnet_ipv6 = false;
        assert_eq!(peer_aaaa(&off), None);
    }

    #[test]
    fn aaaa_for_unknown_tailnet_name_is_nxdomain_not_forwarded_with_ipv6_off() {
        // Anti-leak, unchanged by the gate: an AAAA for a name under the tailnet suffix that has no
        // overlay match still fails closed to NXDOMAIN — never forwarded to a recursive upstream,
        // even with resolvers configured. (Gate OFF only changes the *positive* overlay match into
        // NODATA; a non-match still routes through `forward_or_nxdomain`.)
        let mut db = PeerDb::default();
        db.upsert(&test_node());
        let view = DnsView {
            cfg: DnsConfig {
                magic_dns: true,
                search_domains: vec!["user.ts.net".to_string()],
                fallback_resolvers: vec![DnsResolver {
                    transport: ts_control::ResolverTransport::Udp("9.9.9.9:53".parse().unwrap()),
                    use_with_exit_node: false,
                }],
                ..Default::default()
            },
            peers: Some(Arc::new(db)),
            self_node: Some(self_node_in("user.ts.net")),
            exit_doh: None,
            exit_node_id: None,
            accept_routes: false,
            enable_ipv6: false,
            tailnet_ipv6: false,
            accept_dns: true,
            ..Default::default()
        };
        let buf = build_query(0x5A, &["ghost", "user", "ts", "net"], 28, 1);

        match decide(&view, &buf).expect("decides") {
            Decision::Reply(resp) => {
                let (_, rcode, _) = parse_header(&resp);
                assert_eq!(rcode, 3, "NxDomain: tailnet AAAA not leaked upstream");
            }
            Decision::Forward { .. } => panic!("tailnet AAAA must never be forwarded"),
        }
    }

    #[test]
    fn bare_hostname_resolves() {
        // The name index also stores the bare hostname.
        let view = view_with_peer();
        let buf = build_query(0x7, &["host"], 1, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0);
        assert_eq!(ancount, 1);
    }

    #[test]
    fn unknown_off_tailnet_name_with_no_upstream_is_servfail() {
        // An off-tailnet name with no resolver configured cannot be forwarded. Go answers SERVFAIL
        // (a soft "couldn't resolve"), not NXDOMAIN — asserting non-existence of a real name we
        // simply have no upstream for would poison a downstream stub's negative cache. (A *tailnet*
        // name with no overlay match stays NXDOMAIN — see `tailnet_name_is_never_forwarded` — and a
        // negative split-DNS route stays NXDOMAIN — see `negative_route_is_nxdomain_not_forwarded`.)
        let view = view_with_peer();
        let buf = build_query(0x9, &["nope", "example", "com"], 1, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(
            rcode, 2,
            "ServFail: off-tailnet name, nothing to forward to"
        );
        assert_eq!(ancount, 0);
    }

    #[test]
    fn magic_dns_off_answers_nodes_but_leaves_their_zone() {
        // Go v1.106.0 ipn/ipnlocal/node_backend.go:1603-1615: the names of nodes still resolve, but
        // the tailnet's zone is not ours, so an unknown name in it goes to the resolvers. There are
        // none here.
        let mut view = view_with_peer();
        view.cfg.magic_dns = false;
        for (name, want) in [
            (&["host", "user", "ts", "net"][..], (0, 1)),
            (&["nope", "user", "ts", "net"], (2, 0)),
            // A short name does not (`nodeByFQDNLocked`).
            (&["host"], (2, 0)),
        ] {
            let resp = answer(&view, &build_query(0xAB, name, 1, 1)).expect("answers");
            let (_, rcode, ancount) = parse_header(&resp);
            assert_eq!((rcode, ancount), want, "{name:?}");
        }
    }

    #[test]
    fn accept_dns_false_refuses_otherwise_answerable_query() {
        // The accept-dns gate (Go `CorpDNS`): with `accept_dns == false` the node ignores the
        // tailnet DNS config, so even a known peer name that would normally answer authoritatively is
        // REFUSED (the responder serves nothing) — mirroring Go applying an empty `dns.Config`.
        let mut view = view_with_peer();
        assert!(view.cfg.magic_dns, "MagicDNS itself is on");
        view.accept_dns = false;
        let buf = build_query(0xDD, &["host", "user", "ts", "net"], 1, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 5, "Refused: accept_dns off ⇒ serve nothing");
        assert_eq!(ancount, 0);

        // Flip accept_dns back ON (the config was never destroyed, only gated): the same query now
        // answers authoritatively — proving the OFF→ON restore is automatic.
        view.accept_dns = true;
        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0, "NoError: accept_dns on ⇒ the known peer answers");
        assert_eq!(ancount, 1);
        let tail = &resp[resp.len() - 4..];
        assert_eq!(tail, &[100, 64, 0, 1], "the peer's tailnet v4 is served");
    }

    #[test]
    fn default_view_serves_nothing() {
        // The default does not accept the tailnet's DNS: fail closed.
        let view = DnsView::default();
        let buf = build_query(0x1, &["host", "user", "ts", "net"], 1, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, _) = parse_header(&resp);
        assert_eq!(rcode, 5, "Refused");
    }

    #[test]
    fn unsupported_qtype_on_tailnet_name_is_nodata_not_refused() {
        // TXT (type 16) for a tailnet-authoritative name: the name exists but we hold no TXT, so —
        // like Go — return NODATA (empty NOERROR), NOT REFUSED (which would make a stub abandon the
        // resolver) and NOT NXDOMAIN (the name exists). The name is never forwarded (anti-leak).
        let view = view_with_peer();
        let buf = build_query(0x1, &["host", "user", "ts", "net"], 16, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0, "NoError (NODATA), not Refused");
        assert_eq!(ancount, 0, "no answer records (NODATA)");
    }

    // Go v1.106.0 net/dns/resolver/tsdns.go:775-866 looks the name up before it looks at the type. A
    // name with an address here must not go to a resolver on the internet with an HTTPS query.
    #[test]
    fn every_type_of_a_name_with_an_address_is_answered_here() {
        let mut other_tailnet = test_node();
        other_tailnet.tailnet = Some("other.ts.net".to_string());
        other_tailnet
            .cap_map
            .insert(DNS_SUBDOMAIN_RESOLVE.to_string(), vec![]);
        let mut db = PeerDb::default();
        db.upsert(&other_tailnet);
        let mut shared = view_with_peer();
        shared.peers = Some(Arc::new(db));
        let mut magic_dns_off = view_with_peer();
        magic_dns_off.cfg.magic_dns = false;
        let mut record = view_with_peer();
        record.cfg.extra_records.push(ts_control::ExtraRecord {
            name: "app.example".to_string(),
            addr: "192.0.2.1".parse().unwrap(),
        });
        for (mut view, known, sibling) in [
            (
                shared.clone(),
                &["host", "other", "ts", "net"][..],
                &["nobody", "other", "ts", "net"][..],
            ),
            (
                shared,
                &["www", "host", "other", "ts", "net"],
                &["www", "nobody", "other", "ts", "net"],
            ),
            (
                magic_dns_off,
                &["host", "user", "ts", "net"],
                &["nobody", "user", "ts", "net"],
            ),
            (view_with_peer(), &["host"], &["nobody"]),
            (record, &["app", "example"], &["www", "example"]),
        ] {
            view.cfg.resolvers = vec![udp("192.0.2.53:53")];
            // HTTPS, TXT, SRV and PTR have no record; NS, SOA, HINFO and AXFR are not implemented.
            for (qtype, want) in [
                (65, 0),
                (16, 0),
                (33, 0),
                (12, 0),
                (2, 4),
                (6, 4),
                (13, 4),
                (252, 4),
            ] {
                let resp = answer(&view, &build_query(0x1, known, qtype, 1)).expect("answers");
                assert_eq!(parse_header(&resp), (0x1, want, 0), "{known:?} {qtype}");
            }
            let sibling = build_query(0x1, sibling, 65, 1);
            assert!(
                matches!(decide(&view, &sibling), Some(Decision::Forward { .. })),
                "a name nobody has goes upstream"
            );
        }
    }

    // Go v1.106.0 net/dns/resolver/tsdns.go:840-849.
    #[test]
    fn any_query_answers_with_one_address() {
        const ANY: u16 = 255;
        // The type and the length of the only answer, which ends the message.
        let address = |view: &DnsView, labels: &[&str]| -> Option<IpAddr> {
            let query = build_query(0x1, labels, ANY, 1);
            let resp = answer(view, &query).expect("answers");
            let (_, rcode, ancount) = parse_header(&resp);
            assert_eq!(rcode, 0);
            if ancount == 0 {
                assert_eq!(nscount(&resp), 1, "NODATA with the SOA");
                return None;
            }
            assert_eq!(ancount, 1);
            // NAME (as in the question), TYPE, CLASS, TTL, RDLENGTH, RDATA.
            let (_, off) = read_name(&resp, query.len());
            let rdata = &resp[off + 10..];
            match resp[off + 1] {
                1 => Some(<[u8; 4]>::try_from(rdata).unwrap().into()),
                28 => Some(<[u8; 16]>::try_from(rdata).unwrap().into()),
                other => panic!("answered with type {other}"),
            }
        };
        let mut view = view_with_peer();
        view.cfg.resolvers = vec![udp("192.0.2.53:53")];
        let v6 = |name: &str| ts_control::ExtraRecord {
            name: name.to_string(),
            addr: "2001:db8::1".parse().unwrap(),
        };
        let v4 = |name: &str| ts_control::ExtraRecord {
            addr: "192.0.2.1".parse().unwrap(),
            ..v6(name)
        };
        view.cfg.extra_records = vec![v6("six.example"), v6("both.example"), v4("both.example")];
        let peer = &["host", "user", "ts", "net"][..];
        let six = &["six", "example"][..];
        let both = &["both", "example"][..];
        assert_eq!(address(&view, peer), "100.64.0.1".parse().ok());
        assert_eq!(address(&view, six), None, "IPv6 is off");
        assert_eq!(address(&view, both), "192.0.2.1".parse().ok());
        view.tailnet_ipv6 = true;
        assert_eq!(address(&view, peer), "100.64.0.1".parse().ok());
        assert_eq!(address(&view, six), "2001:db8::1".parse().ok());
        assert_eq!(address(&view, both), "2001:db8::1".parse().ok());

        let unknown = build_query(0x1, &["example", "com"], ANY, 1);
        let decision = decide(&view, &unknown);
        assert!(matches!(decision, Some(Decision::Forward { .. })));
    }

    #[test]
    fn unsupported_qtype_off_tailnet_forwards_or_servfails() {
        // A non-A/AAAA/PTR qtype for an OFF-tailnet name must be forwardable like A/AAAA — never
        // REFUSED. With no upstream configured in this view it soft-fails to SERVFAIL (the same
        // disposition an off-tailnet A query gets here), proving the qtype no longer short-circuits
        // to REFUSED. HTTPS/SVCB is type 65 (the browser HTTP/3 + ECH case the old REFUSED broke).
        let view = view_with_peer();
        let buf = build_query(0x1, &["example", "com"], 65, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, _) = parse_header(&resp);
        assert_eq!(
            rcode, 2,
            "off-tailnet, no upstream -> SERVFAIL (forwardable, not Refused)"
        );
    }

    #[test]
    fn unimplemented_qtype_on_tailnet_name_is_notimp() {
        // NS (2), SOA (6), HINFO (13), AXFR (252) for a tailnet-authoritative name must answer NOTIMP
        // (rcode 4), matching Go `resolveLocal`'s `case dns.TypeNS, dns.TypeSOA, dns.TypeAXFR,
        // dns.TypeHINFO: return RCodeNotImplemented`. Returning NODATA (rcode 0) here was a clean
        // fingerprint (a `dig SOA user.ts.net` answer differs from real tailscaled). The name is
        // still never forwarded (anti-leak).
        let view = view_with_peer();
        for qtype in [2u16, 6, 13, 252] {
            let buf = build_query(0x1, &["host", "user", "ts", "net"], qtype, 1);
            let resp = answer(&view, &buf).expect("answers");
            let (_, rcode, ancount) = parse_header(&resp);
            assert_eq!(rcode, 4, "qtype {qtype} on a tailnet name must be NOTIMP");
            assert_eq!(ancount, 0, "NOTIMP carries no answer records");
        }
    }

    #[test]
    fn unimplemented_qtype_off_tailnet_still_forwards_not_notimp() {
        // The NOTIMP disposition is ONLY for a name we are authoritative for. An NS query for an
        // off-tailnet name must still forward (here: SERVFAIL, no upstream) — NOT NOTIMP — exactly
        // like the off-tailnet HTTPS/SVCB case above. Guards the NOTIMP change against over-reach.
        let view = view_with_peer();
        let buf = build_query(0x1, &["example", "com"], 2, 1); // NS, off-tailnet
        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, _) = parse_header(&resp);
        assert_eq!(
            rcode, 2,
            "off-tailnet NS -> SERVFAIL (forwardable), not NOTIMP"
        );
    }

    #[test]
    fn malformed_query_with_header_answers_formerr_and_short_packet_is_dropped() {
        // A response (QR bit set) has a 12-byte header: Go v1.106.0 tsdns.go:1058-1060,1488-1501
        // answers FORMERR echoing the header ID with no question section.
        let mut buf = build_query(0x1, &["host"], 1, 1);
        buf[2] = 0x80; // set QR bit
        let resp = answer(&view_with_peer(), &buf).expect("FORMERR");
        assert_eq!(resp.len(), 12);
        assert_eq!(parse_header(&resp), (0x1, 1, 0));
        assert_eq!(u16::from_be_bytes([resp[4], resp[5]]), 0, "QDCOUNT=0");

        // Shorter than a 12-byte DNS header: no header to echo, so dropped.
        assert!(answer(&view_with_peer(), &[0x00, 0x01]).is_none());
    }

    #[test]
    fn ptr_for_known_ip_answers_fqdn() {
        let view = view_with_peer();
        // Reverse name for 100.64.0.1 => 1.0.64.100.in-addr.arpa
        let buf = build_query(0x33, &["1", "0", "64", "100", "in-addr", "arpa"], 12, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0, "NoError");
        assert_eq!(ancount, 1);

        // The PTR rdata encodes the peer's fqdn "host.user.ts.net" as length-prefixed labels.
        let expected = {
            let mut out = Vec::new();
            for label in ["host", "user", "ts", "net"] {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
            out.push(0);
            out
        };
        let tail = &resp[resp.len() - expected.len()..];
        assert_eq!(tail, expected.as_slice());
    }

    #[test]
    fn ptr_for_unknown_public_ip_off_tailnet_is_servfail() {
        let view = view_with_peer();
        // 9.9.9.9 is a public IP, not a known tailnet IP and not in the CGNAT reverse zone — so its
        // reverse query is an ordinary off-tailnet name. With no upstream to forward it to, that is
        // SERVFAIL (soft), not NXDOMAIN. (The reverse name of an unmatched tailnet IP still
        // fails closed to NXDOMAIN — see `an_unknown_tailnet_reverse_name_is_never_forwarded`.)
        let buf = build_query(0x34, &["9", "9", "9", "9", "in-addr", "arpa"], 12, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, _) = parse_header(&resp);
        assert_eq!(
            rcode, 2,
            "ServFail: off-tailnet public-IP reverse, no upstream"
        );
    }

    #[test]
    fn ptr_for_unknown_tailnet_ip_is_nxdomain_not_forwarded() {
        // A view WITH an upstream resolver: an off-tailnet reverse query would forward, but a
        // reverse query for an unmatched IP in the CGNAT range (100.64.0.0/10) must fail closed to
        // NXDOMAIN — the probed tailnet IP must never leak upstream.
        let mut db = PeerDb::default();
        db.upsert(&test_node());
        let view = DnsView {
            cfg: DnsConfig {
                magic_dns: true,
                search_domains: vec!["user.ts.net".to_string()],
                fallback_resolvers: vec![DnsResolver {
                    transport: ts_control::ResolverTransport::Udp("9.9.9.9:53".parse().unwrap()),
                    use_with_exit_node: false,
                }],
                ..Default::default()
            },
            peers: Some(Arc::new(db)),
            self_node: None,
            exit_doh: None,
            exit_node_id: None,
            accept_routes: false,
            enable_ipv6: false,
            tailnet_ipv6: false,
            accept_dns: true,
            ..Default::default()
        };

        // 100.64.0.9 is in CGNAT range but owned by no peer => NXDOMAIN, never a Forward.
        let buf = build_query(0x35, &["9", "0", "64", "100", "in-addr", "arpa"], 12, 1);
        match decide(&view, &buf).expect("decides") {
            Decision::Reply(resp) => {
                let (_, rcode, _) = parse_header(&resp);
                assert_eq!(rcode, 3, "NxDomain");
            }
            Decision::Forward { .. } => {
                panic!("tailnet CGNAT PTR must never be forwarded upstream")
            }
        }
    }

    /// Anti-leak regression for the exotic-qtype forward path: a NON-PTR query (TXT, type 16) for a
    /// tailnet CGNAT reverse name, with an upstream configured, must STILL fail closed to NXDOMAIN —
    /// never forward. The PTR arm guards this, but the `QType::Other` path routes through
    /// `forward_or_nodata`, which must re-apply the reverse-zone guard or the tailnet IP leaks.
    #[test]
    fn exotic_qtype_for_tailnet_cgnat_reverse_is_nxdomain_not_forwarded() {
        let mut db = PeerDb::default();
        db.upsert(&test_node());
        let view = DnsView {
            cfg: DnsConfig {
                magic_dns: true,
                search_domains: vec!["user.ts.net".to_string()],
                fallback_resolvers: vec![DnsResolver {
                    transport: ts_control::ResolverTransport::Udp("9.9.9.9:53".parse().unwrap()),
                    use_with_exit_node: false,
                }],
                ..Default::default()
            },
            peers: Some(Arc::new(db)),
            self_node: None,
            exit_doh: None,
            exit_node_id: None,
            accept_routes: false,
            enable_ipv6: false,
            tailnet_ipv6: false,
            accept_dns: true,
            ..Default::default()
        };

        // TXT (16) for a CGNAT reverse name => NXDOMAIN, never a Forward (no tailnet-IP leak).
        let buf = build_query(0x36, &["9", "0", "64", "100", "in-addr", "arpa"], 16, 1);
        match decide(&view, &buf).expect("decides") {
            Decision::Reply(resp) => {
                let (_, rcode, _) = parse_header(&resp);
                assert_eq!(rcode, 3, "NxDomain");
            }
            Decision::Forward { .. } => {
                panic!("a non-PTR query for a tailnet CGNAT reverse name must never forward")
            }
        }
    }

    /// The labels of the `ip6.arpa` name of `ip`.
    fn ip6_arpa(ip: &str) -> Vec<String> {
        let bits = u128::from(ip.parse::<Ipv6Addr>().unwrap());
        (0..32)
            .map(|i| format!("{:x}", (bits >> (4 * i)) & 0xf))
            .chain(["ip6".to_owned(), "arpa".to_owned()])
            .collect()
    }

    fn reverse_query(labels: &[String], qtype: u16, qclass: u16) -> Vec<u8> {
        let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
        build_query(0x37, &labels, qtype, qclass)
    }

    /// Go v1.106.0 `net/dns/resolver/tsdns.go:933-988`, `tsdns_test.go:596-612`: a node's IPv6
    /// address, one that stands for an IPv4 address, and the address of MagicDNS itself.
    #[test]
    fn ptr_for_a_tailnet_ipv6_address_answers_the_name() {
        let mut peer = test_node();
        peer.tailnet_address.ipv6 = "fd7a:115c:a1e0::1234:abcd/128".parse().unwrap();
        let mut db = PeerDb::default();
        db.upsert(&peer);
        let mut me = test_node();
        me.hostname = "me".to_owned();
        me.tailnet_address.ipv4 = "100.64.0.7/32".parse().unwrap();
        me.tailnet_address.ipv6 = "fd7a:115c:a1e0::7/128".parse().unwrap();
        // A node of another tailnet, and one without a tailnet or an IPv6 address.
        for (id, name, tailnet, v4, v6) in [
            (
                8,
                "shared",
                Some("other.ts.net"),
                "100.64.0.8/32",
                "fd7a:115c:a1e0::8/128",
            ),
            (9, "bare", None, "100.64.0.9/32", "::/128"),
        ] {
            let mut node = test_node();
            node.id = id;
            node.stable_id = StableNodeId(name.to_owned());
            node.node_key = [id as u8; 32].into();
            node.hostname = name.to_owned();
            node.tailnet = tailnet.map(str::to_owned);
            node.tailnet_address.ipv4 = v4.parse().unwrap();
            node.tailnet_address.ipv6 = v6.parse().unwrap();
            // The ones of `test_node` belong to the peer above.
            node.addresses.clear();
            db.upsert(&node);
        }
        let mut view = view_with_peer();
        view.peers = Some(Arc::new(db));
        view.self_node = Some(me);
        assert!(!view.enable_ipv6 && !view.tailnet_ipv6);

        for (ip, name) in [
            ("fd7a:115c:a1e0::1234:abcd", "host.user.ts.net"),
            ("fd7a:115c:a1e0:ab12:4843:cd96:6240:1", "host.user.ts.net"),
            ("fd7a:115c:a1e0:ab12:4843:cd96:6240:7", "me.user.ts.net"),
            ("fd7a:115c:a1e0::7", "me.user.ts.net"),
            ("fd7a:115c:a1e0::8", "shared.other.ts.net"),
            ("fd7a:115c:a1e0:ab12:4843:cd96:6240:9", "bare"),
            (
                "fd7a:115c:a1e0:ab12:4843:cd96:6264:6464",
                "magicdns.localhost-tailscale-daemon",
            ),
            ("fd7a:115c:a1e0::53", "magicdns.localhost-tailscale-daemon"),
        ] {
            let mut labels = ip6_arpa(ip);
            labels
                .iter_mut()
                .for_each(|label| label.make_ascii_uppercase());
            let buf = reverse_query(&labels, 12, 1);
            let resp = answer(&view, &buf).expect("answers");
            let (_, rcode, ancount) = parse_header(&resp);
            assert_eq!((rcode, ancount), (0, 1), "{ip}");
            let mut rdata = Vec::new();
            for label in name.split('.') {
                rdata.push(label.len() as u8);
                rdata.extend_from_slice(label.as_bytes());
            }
            rdata.push(0);
            assert!(resp.ends_with(&rdata), "{ip} is {name}");
        }

        // The placeholder of a node without an IPv6 address is nobody's address.
        let resp = answer(&view, &reverse_query(&ip6_arpa("::"), 12, 1)).expect("answers");
        assert_eq!(parse_header(&resp).1, 2, "forwarded, and no upstream");
    }

    /// Control can give a node more than one address of a family. Go has the name for each of them
    /// (v1.106.0 `ipn/ipnlocal/node_backend.go:749-771`), but not for the addresses of a range.
    #[test]
    fn ptr_for_a_further_address_of_a_node_answers_its_name() {
        let node = |id: i64, name: &str, further: &[&str]| {
            let mut node = test_node();
            node.id = id;
            node.stable_id = StableNodeId(name.to_owned());
            node.node_key = [id as u8; 32].into();
            node.hostname = name.to_owned();
            node.tailnet_address.ipv4 = format!("100.64.0.{id}/32").parse().unwrap();
            node.tailnet_address.ipv6 = format!("fd7a:115c:a1e0::{id}/128").parse().unwrap();
            node.addresses = further.iter().map(|ip| ip.parse().unwrap()).collect();
            node
        };
        let mut db = PeerDb::default();
        for (id, name) in [(9, "last"), (8, "first")] {
            let own = format!("100.64.1.{id}/32");
            db.upsert(&node(id, name, &[&own, "100.64.1.1/32", "100.64.2.0/24"]));
        }
        db.upsert(&node(6, "six", &["fd7a:115c:a1e0::66/128"]));
        db.upsert(&node(5, "five", &["100.64.0.9/32"]));
        db.upsert(&node(10, "ten", &["100.64.0.6/32"]));
        let mut expired = node(11, "expired", &["100.64.0.6/32", "100.64.1.11/32"]);
        expired.expired = true;
        db.upsert(&expired);
        let mut later = node(12, "later", &["100.64.1.11/32"]);
        later.expired = true;
        db.upsert(&later);
        let mut view = view_with_peer();
        view.peers = Some(Arc::new(db));
        view.self_node = Some(node(7, "me", &["100.64.1.7/32", "100.64.1.1/32"]));

        for (ip, name) in [
            ("100.64.1.8", Some("first.user.ts.net")),
            ("100.64.1.9", Some("last.user.ts.net")),
            ("100.64.1.7", Some("me.user.ts.net")),
            ("fd7a:115c:a1e0::66", Some("six.user.ts.net")),
            (
                "fd7a:115c:a1e0:ab12:4843:cd96:6240:108",
                Some("first.user.ts.net"),
            ),
            // The node that Go writes to its table last.
            ("100.64.1.1", Some("last.user.ts.net")),
            // Also when the address is the first one of a peer, whether that peer has the higher ID
            // or not.
            ("100.64.0.6", Some("ten.user.ts.net")),
            ("100.64.0.9", Some("last.user.ts.net")),
            // An expired peer has the highest ID for `100.64.0.6` above. It keeps what only it has.
            ("100.64.0.11", Some("expired.user.ts.net")),
            // Of two expired peers, the one with the highest ID.
            ("100.64.1.11", Some("later.user.ts.net")),
            ("100.64.2.0", None),
            ("100.64.2.1", None),
        ] {
            assert_eq!(
                view.ptr_target(ip.parse().unwrap()).as_deref(),
                name,
                "{ip}"
            );
        }
    }

    /// Go fills its reverse table from control's records and asks it before the nodes (v1.106.0
    /// `net/dns/resolver/tsdns.go:376-382,973-976`), with MagicDNS off too.
    #[test]
    fn ptr_for_the_address_of_an_extra_record_answers_its_name() {
        let mut view = view_with_peer();
        let record = |name: &str, addr: &str| ts_control::ExtraRecord {
            name: name.to_owned(),
            addr: addr.parse().unwrap(),
        };
        let node = view.peers.as_ref().unwrap().peers().values().next();
        let node = node.unwrap().tailnet_address.ipv4.addr();
        view.cfg.extra_records = vec![
            record("app.example", "192.0.2.7"),
            record("six.example", "2001:db8::7"),
            record("node.example", &node.to_string()),
        ];
        let v4 = |ip: Ipv4Addr| {
            let [a, b, c, d] = ip.octets();
            let name = format!("{d}.{c}.{b}.{a}.in-addr.arpa");
            name.split('.').map(str::to_owned).collect::<Vec<_>>()
        };
        for magic_dns in [true, false] {
            view.cfg.magic_dns = magic_dns;
            for (labels, name) in [
                (v4(Ipv4Addr::new(192, 0, 2, 7)), "app"),
                (ip6_arpa("2001:db8::7"), "six"),
                (v4(node), "node"),
            ] {
                let resp = answer(&view, &reverse_query(&labels, 12, 1)).expect("answers");
                let (_, rcode, ancount) = parse_header(&resp);
                assert_eq!((rcode, ancount), (0, 1), "{name}");
                let mut rdata = vec![name.len() as u8];
                rdata.extend_from_slice(name.as_bytes());
                rdata.extend_from_slice(b"\x07example\0");
                assert!(resp.ends_with(&rdata), "{name}");
            }
        }
    }

    /// A name in the reverse zones of the tailnet's ranges is answered here whatever the type, the
    /// class or the DNS settings: an upstream would learn which tailnet address was looked up.
    #[test]
    fn an_unknown_tailnet_reverse_name_is_never_forwarded() {
        const V6_ZONE: &str = TAILNET_IPV6_REVERSE_ZONE;
        let unknown = ip6_arpa("fd7a:115c:a1e0:ab12::99");
        let v4 = |name: &str| name.split('.').map(str::to_owned).collect::<Vec<_>>();
        let names = [
            (unknown.clone(), V6_ZONE),
            // Not a whole address: some of its digits, and the zone itself.
            (unknown[10..].to_vec(), V6_ZONE),
            (V6_ZONE.split('.').map(str::to_owned).collect(), V6_ZONE),
            (v4("9.0.64.100.in-addr.arpa"), "64.100.in-addr.arpa"),
            (v4("9.0.127.100.IN-ADDR.arpa"), "127.100.in-addr.arpa"),
            (v4("64.100.in-addr.arpa"), "64.100.in-addr.arpa"),
            (v4("0.64.100.in-addr.arpa"), "64.100.in-addr.arpa"),
            (v4("foo.0.64.100.in-addr.arpa"), "64.100.in-addr.arpa"),
            (v4("2.1.0.64.100.in-addr.arpa"), "64.100.in-addr.arpa"),
        ];
        let base = view_with_routes(
            [("arpa".to_owned(), vec![udp("10.0.0.53:53")])].into(),
            vec![udp("9.9.9.9:53")],
            vec![udp("8.8.8.8:53")],
        );
        for (exit_doh, magic_dns) in [(false, true), (true, true), (false, false), (true, false)] {
            let mut view = base.clone();
            view.cfg.magic_dns = magic_dns;
            view.exit_doh = exit_doh.then(|| "100.64.0.2:41234".parse().unwrap());
            view.exit_proxies_dns = exit_doh;
            for (labels, zone) in &names {
                // PTR, A, AAAA, TXT, ANY, and TXT in the CHAOS class.
                for (qtype, qclass) in [(12, 1), (1, 1), (28, 1), (16, 1), (255, 1), (16, 3)] {
                    let case = format!("{labels:?} {qtype}/{qclass} {exit_doh} {magic_dns}");
                    let buf = reverse_query(labels, qtype, qclass);
                    let Some(Decision::Reply(resp)) = decide(&view, &buf) else {
                        panic!("{case}: left this node");
                    };
                    assert_eq!(parse_header(&resp).1, 3, "NXDOMAIN: {case}");
                    let (soa, ..) = parse_soa(&resp).expect("an SOA");
                    assert_eq!(soa, *zone, "{case}");
                }
            }
        }
    }

    /// Outside the tailnet's range an `ip6.arpa` name is like any other name, as in Go: it goes to
    /// the upstreams, and with an exit node only through that node.
    #[test]
    fn a_reverse_name_outside_the_tailnet_range_goes_where_other_names_go() {
        let base = view_with_routes(Default::default(), vec![udp("8.8.8.8:53")], vec![]);
        let sent = |view: &DnsView, labels: &[String], qtype| {
            let buf = reverse_query(labels, qtype, 1);
            let Some(Decision::Forward {
                upstreams,
                scheduled,
                recursive,
                ..
            }) = decide(view, &buf)
            else {
                panic!("{labels:?} is forwarded");
            };
            forward_plan_with_encrypted(view, upstreams, scheduled, recursive)
        };

        let mut proxied = base.clone();
        proxied.exit_node_id = Some(StableNodeId("exit".to_owned()));
        let mut unproxied = proxied.clone();
        let doh = "100.64.0.2:41234".parse().unwrap();
        proxied.exit_doh = Some(doh);
        proxied.exit_proxies_dns = true;
        // An exit node without a DNS proxy, whose routes are not installed.
        unproxied.peers = None;

        let ordinary: Vec<String> = ["example", "com"].map(str::to_owned).into();
        // Public, just past the tailnet's /48, and another private range.
        let v6 = ["2001:4860:4860::8888", "fd7a:115c:a1e1::1", "fd00::1"].map(ip6_arpa);
        // Just outside the tailnet's /10, and names that only look like they are inside it.
        let v4 = [
            "1.0.63.100.in-addr.arpa",
            "1.0.128.100.in-addr.arpa",
            "100.in-addr.arpa",
            "1.0.064.100.in-addr.arpa",
            "1.0.+64.100.in-addr.arpa",
            "1.0.64.100.99.in-addr.arpa",
        ]
        .map(|name| name.split('.').map(str::to_owned).collect());
        for labels in v6.into_iter().chain(v4) {
            let ip = labels.join(".");
            for qtype in [12, 16] {
                for view in [&base, &proxied, &unproxied] {
                    assert_eq!(
                        sent(view, &labels, qtype),
                        sent(view, &ordinary, qtype),
                        "{ip}"
                    );
                }
                assert_eq!(
                    sent(&proxied, &labels, qtype),
                    (RecursivePlan::Doh(doh), vec![]),
                    "{ip}: only the exit node is asked"
                );
                let (_, scheduled) = sent(&unproxied, &labels, qtype);
                assert!(
                    scheduled.iter().all(|entry| matches!(
                        entry.target,
                        crate::dns_forward_encrypted::UpstreamTarget::Udp(_)
                    )),
                    "{ip}: nothing is dialed over the host's network"
                );
            }
        }
    }

    #[test]
    fn response_matches_query_validates_id_and_qr() {
        // query id 0x1234, QR=0
        let query = build_query(0x1234, &["a", "com"], 1, 1);

        // A well-formed response: same id, QR=1.
        let mut good = query.clone();
        good[2] |= 0x80;
        assert!(response_matches_query(&query, &good));

        // Same id but QR still 0 (not a response): rejected.
        assert!(!response_matches_query(&query, &query));

        // QR=1 but a different transaction id: rejected (off-path forgery).
        let mut wrong_id = good.clone();
        wrong_id[0] ^= 0xFF;
        assert!(!response_matches_query(&query, &wrong_id));

        // Too-short buffers: rejected.
        assert!(!response_matches_query(&query, &[0u8; 2]));
        assert!(!response_matches_query(&[0u8; 3], &good));
    }

    #[test]
    fn self_node_resolves_when_no_peer_match() {
        // With the peer db empty but a self node set, the self node answers for its own name.
        let view = DnsView {
            cfg: DnsConfig {
                magic_dns: true,
                search_domains: vec![],
                ..Default::default()
            },
            peers: None,
            self_node: Some(test_node()),
            exit_doh: None,
            exit_node_id: None,
            accept_routes: false,
            enable_ipv6: false,
            tailnet_ipv6: false,
            accept_dns: true,
            ..Default::default()
        };
        let buf = build_query(0x44, &["host", "user", "ts", "net"], 1, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0);
        assert_eq!(ancount, 1);
        let tail = &resp[resp.len() - 4..];
        assert_eq!(tail, &[100, 64, 0, 1]);
    }

    #[test]
    fn partially_qualified_name_resolves_via_search_domain() {
        // "host.user" is not indexed directly, but the "user.ts.net" search domain qualifies it
        // to "host.user.user.ts.net"... which does NOT match. The realistic case is "host" (bare,
        // already indexed) and "host.user.ts.net" (fqdn). Verify a name needing suffix expansion:
        // with search domain "ts.net" the partially-qualified "host.user" => "host.user.ts.net".
        let mut view = view_with_peer();
        view.cfg.search_domains = vec!["ts.net".to_string()];
        let buf = build_query(0x55, &["host", "user"], 1, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0, "NoError via search-domain expansion");
        assert_eq!(ancount, 1);
        let tail = &resp[resp.len() - 4..];
        assert_eq!(tail, &[100, 64, 0, 1]);
    }

    #[test]
    fn extra_record_a_answers_when_no_peer_match() {
        // A control-pushed static A record answers for a non-peer name, fail-closed otherwise.
        let mut view = view_with_peer();
        view.cfg.extra_records = vec![ts_control::ExtraRecord {
            name: "static.user.ts.net".to_string(),
            addr: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)),
        }];
        let buf = build_query(0x77, &["static", "user", "ts", "net"], 1, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0, "NoError from extra record");
        assert_eq!(ancount, 1);
        let tail = &resp[resp.len() - 4..];
        assert_eq!(tail, &[100, 64, 0, 9]);
    }

    #[test]
    fn extra_record_matches_query_case_insensitively() {
        // Name::to_canon lowercases the lookup key. The question and answer owner
        // keep the original spelling (Go net/dns/resolver/tsdns.go:1258-1293,1503).
        let mut view = view_with_peer();
        view.cfg.extra_records = vec![ts_control::ExtraRecord {
            name: "static.user.ts.net".to_string(),
            addr: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)),
        }];
        let buf = build_query(0x7A, &["Static", "User", "TS", "net"], 1, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0, "NoError: case-insensitive match");
        assert_eq!(ancount, 1);
        assert_eq!(&resp[12..buf.len()], &buf[12..]);
        let owner = &buf[12..buf.len() - 4];
        assert_eq!(&resp[buf.len()..buf.len() + owner.len()], owner);
        let tail = &resp[resp.len() - 4..];
        assert_eq!(tail, &[100, 64, 0, 9]);
    }

    #[test]
    fn extra_record_not_expanded_by_search_domain() {
        // Unlike peer names, an extra record is matched as an FQDN only: a bare query that would
        // need search-domain expansion to reach the record name must NOT resolve.
        let mut view = view_with_peer();
        view.cfg.extra_records = vec![ts_control::ExtraRecord {
            name: "static.user.ts.net".to_string(),
            addr: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)),
        }];
        // "static" would only reach "static.user.ts.net" via the "user.ts.net" search domain.
        let buf = build_query(0x7B, &["static"], 1, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, _) = parse_header(&resp);
        // Not search-expanded → treated as the bare off-tailnet name "static", which has no upstream
        // here, so SERVFAIL (soft). The point of the test — that the extra record is NOT reachable
        // via search expansion — holds regardless of the failure rcode.
        assert_eq!(
            rcode, 2,
            "ServFail: bare 'static' is not search-expanded to the extra record"
        );
    }

    #[test]
    fn extra_record_aaaa_family_is_isolated() {
        // An A-only extra record must NOT answer an AAAA query for the same name. The name exists,
        // so that is NODATA (Go v1.106.0 net/dns/resolver/tsdns.go:813-839).
        let mut view = view_with_peer();
        view.cfg.extra_records = vec![ts_control::ExtraRecord {
            name: "v4only.user.ts.net".to_string(),
            addr: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)),
        }];
        let buf = build_query(0x78, &["v4only", "user", "ts", "net"], 28, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!((rcode, ancount), (0, 0), "NODATA");
    }

    /// The names of the extra records go to this responder and to no other, so it must know every
    /// answer in their zones (Go v1.106.0 `ipn/ipnlocal/node_backend.go:1643-1669`,
    /// `net/dns/manager.go:346-352`, `net/dns/resolver/tsdns.go:802-839`). MagicDNS on or off, and
    /// with a global resolver that would otherwise get the queries.
    #[test]
    fn extra_records_are_zones_of_their_own() {
        const A: u16 = 1;
        const NS: u16 = 2;
        const TXT: u16 = 16;
        const AAAA: u16 = 28;
        let resolver = DnsResolver {
            transport: ts_control::ResolverTransport::Udp("1.1.1.1:53".parse().unwrap()),
            use_with_exit_node: false,
        };
        let record = |name: &str| ts_control::ExtraRecord {
            name: name.to_owned(),
            addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        };
        for magic_dns in [true, false] {
            let mut view = view_with_peer();
            view.cfg.magic_dns = magic_dns;
            view.cfg.resolvers = vec![resolver.clone()];
            view.cfg.extra_records = vec![record("app.example"), record("db.corp.example")];
            view.cfg
                .routes
                .insert("corp.example".to_owned(), vec![resolver.clone()]);
            let ask = |labels: &[&str], qtype| {
                let query = build_query(0x79, labels, qtype, 1);
                match decide(&view, &query).expect("a decision") {
                    Decision::Reply(resp) => {
                        let (_, rcode, ancount) = parse_header(&resp);
                        Some((rcode, ancount, nscount(&resp)))
                    }
                    Decision::Forward { .. } => None,
                }
            };
            for (labels, qtype, want) in [
                (&["app", "example"][..], A, Some((0, 1, 0))),
                (&["app", "example"], AAAA, Some((0, 0, 1))),
                (&["app", "example"], TXT, Some((0, 0, 0))),
                (&["app", "example"], NS, Some((4, 0, 0))),
                (&["x", "app", "example"], A, Some((3, 0, 1))),
                (&["x", "app", "example"], TXT, Some((3, 0, 1))),
                (&["example"], A, None),
                (&["myapp", "example"], A, None),
                // The route covers this record, so its resolvers know the names below it.
                (&["db", "corp", "example"], A, Some((0, 1, 0))),
                (&["db", "corp", "example"], AAAA, Some((0, 0, 0))),
                (&["x", "db", "corp", "example"], A, None),
            ] {
                assert_eq!(ask(labels, qtype), want, "{labels:?} {qtype} {magic_dns}");
            }
        }
    }

    /// While an exit node proxies DNS, a route without `use_with_exit_node` covers no record.
    #[test]
    fn extra_record_is_a_zone_when_the_exit_node_replaces_its_route() {
        let mut view = view_with_peer();
        view.exit_doh = Some("100.64.0.7:8080".parse().unwrap());
        view.exit_proxies_dns = true;
        view.cfg.extra_records = vec![ts_control::ExtraRecord {
            name: "db.corp.example".to_owned(),
            addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        }];
        view.cfg
            .routes
            .insert("corp.example".to_owned(), vec![udp("10.0.0.53:53")]);
        let query = build_query(0x7D, &["x", "db", "corp", "example"], 1, 1);
        let resp = answer(&view, &query).expect("a local answer");
        assert_eq!(parse_header(&resp).1, 3, "NXDOMAIN");
        assert_eq!(nscount(&resp), 1);
    }

    /// With MagicDNS off, a search domain with a split-DNS route belongs to the route's resolvers.
    #[test]
    fn split_routes_work_with_magic_dns_off() {
        let mut view = view_with_peer();
        view.cfg.magic_dns = false;
        view.cfg.search_domains = vec!["corp.example".to_owned()];
        view.cfg.routes.insert(
            "corp.example".to_owned(),
            vec![DnsResolver {
                transport: ts_control::ResolverTransport::Udp("10.0.0.53:53".parse().unwrap()),
                use_with_exit_node: false,
            }],
        );
        let query = build_query(0x7C, &["wiki", "corp", "example"], 1, 1);
        assert!(matches!(
            decide(&view, &query),
            Some(Decision::Forward {
                recursive: false,
                ..
            })
        ));
    }

    /// The node attribute control sets to make every subdomain of a node resolve to it (Go
    /// `tailcfg/nodecap`'s `NodeAttrDNSSubdomainResolve`).
    const DNS_SUBDOMAIN_RESOLVE: &str = "dns-subdomain-resolve";

    /// A view holding a single peer `host.user.ts.net` that carries the `dns-subdomain-resolve`
    /// node attribute, so control has declared every name under it to resolve to its addresses.
    fn view_with_subdomain_host() -> DnsView {
        let mut node = test_node();
        node.cap_map
            .insert(DNS_SUBDOMAIN_RESOLVE.to_string(), vec![]);

        let mut db = PeerDb::default();
        db.upsert(&node);

        let mut view = view_with_peer();
        view.peers = Some(Arc::new(db));
        view
    }

    #[test]
    fn subdomain_of_a_subdomain_host_resolves_to_it() {
        // `my.host.user.ts.net` has no record of its own; its parent `host.user.ts.net` carries the
        // attribute, so it answers with the parent's address.
        let view = view_with_subdomain_host();
        let buf = build_query(0x90, &["my", "host", "user", "ts", "net"], 1, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0, "NoError from the subdomain host");
        assert_eq!(ancount, 1);
        assert_eq!(&resp[resp.len() - 4..], &[100, 64, 0, 1]);
    }

    #[test]
    fn a_multi_label_subdomain_of_a_subdomain_host_resolves() {
        // The walk climbs every parent, not one level: `be.my.host` reaches `host` just as
        // `my.host` does. One level of parent is not what upstream implements.
        let view = view_with_subdomain_host();
        let buf = build_query(0x91, &["be", "my", "host", "user", "ts", "net"], 1, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0, "NoError: the walk is not depth-limited");
        assert_eq!(ancount, 1);
        assert_eq!(&resp[resp.len() - 4..], &[100, 64, 0, 1]);
    }

    #[test]
    fn subdomain_of_a_peer_without_the_attribute_is_nxdomain() {
        // The attribute is what turns the walk on. Without it — the default for every node — a
        // subdomain of a peer name is still authoritatively absent.
        let view = view_with_peer();
        assert!(
            !view
                .node_by_name("host.user.ts.net")
                .expect("peer is present")
                .resolves_subdomains(),
            "the plain test peer carries no node attribute"
        );
        let buf = build_query(0x92, &["my", "host", "user", "ts", "net"], 1, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 3, "NxDomain: no attribute, no subdomain resolution");
        assert_eq!(ancount, 0);
    }

    #[test]
    fn an_exact_match_beats_the_subdomain_host() {
        // The walk is the *miss* path: a name that resolves exactly — here a control-pushed extra
        // record — keeps its own answer, and never takes the parent's.
        let mut view = view_with_subdomain_host();
        view.cfg.extra_records = vec![ts_control::ExtraRecord {
            name: "my.host.user.ts.net".to_string(),
            addr: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)),
        }];
        let buf = build_query(0x93, &["my", "host", "user", "ts", "net"], 1, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0, "NoError");
        assert_eq!(ancount, 1);
        assert_eq!(
            &resp[resp.len() - 4..],
            &[100, 64, 0, 9],
            "the exact record answers, not the subdomain host's address"
        );
    }

    #[test]
    fn the_subdomain_walk_stops_at_the_tailnet_zone() {
        // A node whose own FQDN *is* the search domain must not make the whole zone a wildcard:
        // the walk stops at the zone apex rather than climbing into names we do not serve.
        let mut zone_node = test_node();
        zone_node.hostname = "user".to_string();
        zone_node.tailnet = Some("ts.net".to_string());
        zone_node
            .cap_map
            .insert(DNS_SUBDOMAIN_RESOLVE.to_string(), vec![]);
        assert_eq!(zone_node.fqdn(false), "user.ts.net", "the zone apex itself");

        let mut db = PeerDb::default();
        db.upsert(&zone_node);
        let mut view = view_with_peer();
        view.peers = Some(Arc::new(db));

        for labels in [
            ["nothing", "user", "ts", "net"].as_slice(),
            ["deeper", "nothing", "user", "ts", "net"].as_slice(),
        ] {
            let buf = build_query(0x94, labels, 1, 1);
            let resp = answer(&view, &buf).expect("answers");
            let (_, rcode, ancount) = parse_header(&resp);
            assert_eq!(rcode, 3, "NxDomain: the walk stopped at {:?}", labels);
            assert_eq!(ancount, 0);
        }
    }

    #[test]
    fn the_subdomain_walk_does_not_search_expand_a_bare_label() {
        // The peer-name index also holds bare hostnames, so a peer named after a public suffix must
        // not swallow every name under it: only a fully-qualified parent is a walk candidate. Go
        // cannot do this at all — its resolver does no search-list expansion.
        let mut suffix_node = test_node();
        suffix_node.hostname = "com".to_string();
        suffix_node
            .cap_map
            .insert(DNS_SUBDOMAIN_RESOLVE.to_string(), vec![]);

        let mut db = PeerDb::default();
        db.upsert(&suffix_node);
        let mut view = view_with_peer();
        view.peers = Some(Arc::new(db));

        let buf = build_query(0x95, &["www", "example", "com"], 1, 1);
        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(
            rcode, 2,
            "ServFail: an off-tailnet name with no upstream, NOT the peer named 'com'"
        );
        assert_eq!(ancount, 0, "no answer manufactured from a bare hostname");

        // The qualified form of the same peer still resolves its subdomains: the bound rejects the
        // bare label, not the subdomain host.
        let buf = build_query(0x96, &["www", "com", "user", "ts", "net"], 1, 1);
        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0, "NoError from com.user.ts.net");
        assert_eq!(ancount, 1);
        assert_eq!(&resp[resp.len() - 4..], &[100, 64, 0, 1]);
    }

    #[test]
    fn aaaa_for_a_subdomain_host_follows_the_ipv6_gate() {
        // The subdomain answer is the parent node's address, so it takes the same AAAA gate an
        // exact peer match does: NODATA with IPv6 off, the overlay v6 with it on.
        let view = view_with_subdomain_host();
        let buf = build_query(0x97, &["my", "host", "user", "ts", "net"], 28, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0, "NoError (NODATA) with the gate off");
        assert_eq!(ancount, 0);

        let view = view_wanting_aaaa(view);
        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0, "NoError");
        assert_eq!(ancount, 1);
        let expected = "fd7a::1".parse::<std::net::Ipv6Addr>().unwrap().octets();
        assert_eq!(&resp[resp.len() - 16..], expected);
    }

    #[test]
    fn a_subdomain_of_the_self_node_resolves_when_it_has_the_attribute() {
        // The walk runs over the same name lookup the exact match uses, so the self node is a
        // subdomain host too when control sets the attribute on it.
        let mut self_node = test_node();
        self_node.hostname = "me".to_string();
        self_node
            .cap_map
            .insert(DNS_SUBDOMAIN_RESOLVE.to_string(), vec![]);

        let mut view = view_with_peer();
        view.peers = None;
        view.self_node = Some(self_node);

        let buf = build_query(0x98, &["a", "b", "me", "user", "ts", "net"], 1, 1);
        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0, "NoError from the self node");
        assert_eq!(ancount, 1);
        assert_eq!(&resp[resp.len() - 4..], &[100, 64, 0, 1]);
    }

    #[test]
    fn non_in_class_on_tailnet_name_is_nodata_not_answered_as_in() {
        // A CHAOS-class (3) query for a tailnet name must NOT be answered as IN (no overlay A), and
        // must NOT be REFUSED (Go does no class check on the local path). It's an unsupported
        // authoritative class -> NODATA (empty NOERROR), and never forwarded (tailnet name).
        let view = view_with_peer();
        let buf = build_query(0x66, &["host", "user", "ts", "net"], 1, 3);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(
            rcode, 0,
            "NoError (NODATA), not Refused and not an IN answer"
        );
        assert_eq!(
            ancount, 0,
            "must not hand out the overlay A for a non-IN class"
        );
    }

    #[test]
    fn non_in_class_off_tailnet_forwards_or_servfails() {
        // A non-IN class for an OFF-tailnet name is forwardable (Go forwards it), never REFUSED.
        // No upstream here -> SERVFAIL, proving the class gate no longer short-circuits to Refused.
        let view = view_with_peer();
        let buf = build_query(0x66, &["example", "com"], 1, 3);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, _) = parse_header(&resp);
        assert_eq!(
            rcode, 2,
            "off-tailnet non-IN class, no upstream -> SERVFAIL, not Refused"
        );
    }

    /// A view with MagicDNS on, the `user.ts.net` search domain, and the given split-DNS routes
    /// + global resolvers.
    fn view_with_routes(
        routes: std::collections::BTreeMap<String, Vec<DnsResolver>>,
        resolvers: Vec<DnsResolver>,
        fallback: Vec<DnsResolver>,
    ) -> DnsView {
        DnsView {
            cfg: DnsConfig {
                magic_dns: true,
                search_domains: vec!["user.ts.net".to_string()],
                routes,
                resolvers,
                fallback_resolvers: fallback,
                ..Default::default()
            },
            peers: None,
            self_node: Some(self_node_in("user.ts.net")),
            exit_doh: None,
            exit_node_id: None,
            accept_routes: false,
            enable_ipv6: false,
            tailnet_ipv6: false,
            accept_dns: true,
            ..Default::default()
        }
    }

    fn udp(addr: &str) -> DnsResolver {
        DnsResolver {
            transport: ts_control::ResolverTransport::Udp(addr.parse().unwrap()),
            use_with_exit_node: false,
        }
    }

    #[test]
    fn onion_queries_are_rejected_before_local_records_or_forwarding() {
        let mut view = view_with_peer();
        view.cfg.resolvers = vec![udp("192.0.2.53:53")];
        view.cfg.extra_records.push(ts_control::ExtraRecord {
            name: "footest.onion".to_string(),
            addr: "192.0.2.1".parse().unwrap(),
        });

        // Go net/dns/resolver/tsdns_test.go:395, plus other types and classes.
        for (qtype, class) in [(1, 1), (28, 1), (65, 1), (16, 3)] {
            let query = build_query(42, &["footest", "OnIoN"], qtype, class);
            let response = answer(&view, &query).expect("local reply");
            assert_eq!(parse_header(&response), (42, 3, 0));
            assert_eq!(nscount(&response), 1, "the record is a zone of its own");
        }
    }

    #[test]
    fn literal_dots_in_wire_labels_are_format_errors_before_suffix_matching() {
        let mut view = view_with_peer();
        view.cfg.resolvers = vec![udp("192.0.2.53:53")];
        for labels in [
            &["foo.onion"][..],
            &["host", "foo.onion"][..],
            &["foo.bar", "example"][..],
        ] {
            let mut query = build_query(42, labels, 16, 1);
            for rd in [false, true] {
                query[2] = u8::from(rd);
                let response = answer(&view, &query).expect("local format error");
                assert_eq!(parse_header(&response), (42, 1, 0));
                assert_eq!(&response[4..], &[0; 8]); // Empty sections, no question echoed.
                assert_eq!(&response[2..4], if rd { &[0x85, 0x81] } else { &[0x84, 1] });
            }
        }
    }

    #[test]
    fn onion_rule_only_applies_to_non_ptr_queries_below_the_suffix() {
        let mut view = view_with_peer();
        view.cfg.resolvers = vec![udp("192.0.2.53:53")];
        for (labels, qtype) in [
            (&["onion"][..], 1),
            (&["notonion"][..], 1),
            (&["foo", "onion", "example"][..], 1),
            (&["foo", "onion"][..], 12),
        ] {
            let query = build_query(42, labels, qtype, 1);
            assert!(matches!(
                decide(&view, &query),
                Some(Decision::Forward { .. })
            ));
        }
    }

    #[test]
    fn split_dns_route_forwards_to_matching_upstream() {
        let mut routes = std::collections::BTreeMap::new();
        routes.insert("corp.example".to_string(), vec![udp("10.0.0.53:53")]);
        let view = view_with_routes(routes, vec![], vec![]);
        let buf = build_query(0x100, &["api", "corp", "example"], 1, 1);

        match decide(&view, &buf).expect("decides") {
            Decision::Forward { upstreams, .. } => {
                assert_eq!(upstreams, vec!["10.0.0.53:53".parse().unwrap()]);
            }
            Decision::Reply(_) => panic!("expected forward to the split-DNS upstream"),
        }
    }

    #[test]
    fn exotic_qtype_off_tailnet_forwards_to_upstream() {
        // The core of the fix: an HTTPS/SVCB (type 65) query for an off-tailnet name with a matching
        // route must FORWARD to the upstream (verbatim), exactly like an A query would — not REFUSE
        // and not NXDOMAIN. This is the browser HTTP/3 + ECH case the old blanket-REFUSE broke.
        let mut routes = std::collections::BTreeMap::new();
        routes.insert("corp.example".to_string(), vec![udp("10.0.0.53:53")]);
        let view = view_with_routes(routes, vec![], vec![]);
        let buf = build_query(0x102, &["api", "corp", "example"], 65, 1);

        match decide(&view, &buf).expect("decides") {
            Decision::Forward {
                upstreams, query, ..
            } => {
                assert_eq!(upstreams, vec!["10.0.0.53:53".parse().unwrap()]);
                assert_eq!(query, buf, "the exotic-qtype query is forwarded verbatim");
            }
            Decision::Reply(_) => {
                panic!("an off-tailnet HTTPS-record query must forward, not reply")
            }
        }
    }

    #[test]
    fn non_in_class_off_tailnet_forwards_to_upstream() {
        // A non-IN class for an off-tailnet routed name forwards too (Go does no class check on the
        // local path). Proves the class gate no longer short-circuits to REFUSED before routing.
        let mut routes = std::collections::BTreeMap::new();
        routes.insert("corp.example".to_string(), vec![udp("10.0.0.53:53")]);
        let view = view_with_routes(routes, vec![], vec![]);
        let buf = build_query(0x103, &["api", "corp", "example"], 1, 3);

        match decide(&view, &buf).expect("decides") {
            Decision::Forward { upstreams, .. } => {
                assert_eq!(upstreams, vec!["10.0.0.53:53".parse().unwrap()]);
            }
            Decision::Reply(_) => {
                panic!("an off-tailnet non-IN-class query must forward, not reply")
            }
        }
    }

    /// The local responder bounds concurrent in-flight forwards: `serve` acquires one
    /// `MAX_INFLIGHT_FORWARDS` permit per spawned forward task and drops the query fail-closed when
    /// the pool is exhausted (a client spraying forwardable names can't open unbounded overlay
    /// sockets). This pins the gating semantics `serve` relies on — drained pool refuses a new
    /// permit; releasing one restores capacity — and the cap constant itself. (The async `serve`
    /// loop has no netstack-free test seam, so the semaphore behavior is exercised directly here, the
    /// same `Arc<Semaphore>::try_acquire_owned` the loop uses.)
    #[test]
    fn forward_inflight_cap_fails_closed_when_saturated() {
        use std::sync::Arc;

        use tokio::sync::Semaphore;

        let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT_FORWARDS));

        // Drain every permit (one per concurrently in-flight forward).
        let mut held = Vec::with_capacity(MAX_INFLIGHT_FORWARDS);
        for _ in 0..MAX_INFLIGHT_FORWARDS {
            held.push(
                inflight
                    .clone()
                    .try_acquire_owned()
                    .expect("permits available below the cap"),
            );
        }

        // At the cap, the next forward is refused — `serve` would drop the query, not spawn.
        assert!(
            inflight.clone().try_acquire_owned().is_err(),
            "a saturated forward pool must refuse a new permit (fail closed)"
        );

        // Completing an in-flight forward releases its permit and restores capacity.
        drop(held.pop());
        assert!(
            inflight.clone().try_acquire_owned().is_ok(),
            "releasing a permit must let the next forward proceed"
        );
    }

    /// A permit moved into a spawned forward task (the `let _permit = permit;` shape `serve` uses)
    /// must stay held for the *whole* task body — across the `.await` on the upstream — and release
    /// only when the task completes. This guards the regression the saturation test above can't see:
    /// "tidying" `let _permit = permit;` to `let _ = permit;` would drop the permit immediately,
    /// re-opening unbounded concurrency while leaving the synchronous drain/restore test green. Here a
    /// 1-permit pool is consumed by a task that holds it across a yield; the pool must read empty
    /// while the task runs and refill once it finishes.
    #[tokio::test]
    async fn forward_permit_is_held_for_the_task_lifetime_not_dropped_early() {
        use std::sync::Arc;

        use tokio::sync::Semaphore;

        let inflight = Arc::new(Semaphore::new(1));
        let permit = inflight
            .clone()
            .try_acquire_owned()
            .expect("the sole permit is available");

        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            // Same shape as `serve`'s spawned forward: the permit is a named binding moved into the
            // task, so it lives until the body ends — not dropped at the `let`.
            let _permit = permit;
            started_tx.send(()).unwrap();
            // Stand in for the `.await` on the upstream forward.
            release_rx.await.unwrap();
        });

        started_rx.await.unwrap();
        // While the task runs, the permit it moved in is still held — the pool is empty.
        assert!(
            inflight.clone().try_acquire_owned().is_err(),
            "a permit moved into a running task must stay held across its await"
        );

        // Let the task finish; its permit drops with the body and capacity returns.
        release_tx.send(()).unwrap();
        task.await.unwrap();
        assert!(
            inflight.clone().try_acquire_owned().is_ok(),
            "the permit must be released once the task body completes"
        );
    }

    /// The address of the `n`th fake upstream resolver (RFC 5737 documentation range).
    fn upstream_addr(n: u8) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::new(198, 51, 100, n), 53))
    }

    /// Turn `query` into an upstream response: echo the header and question back with `QR` set and
    /// `rcode` in the header's low nibble, then append `tail` verbatim, counted as `ancount` answer
    /// records. The forwarder relays bytes and never parses past the question, so an opaque tail is
    /// what tells two upstreams' responses apart — and stands in for the RFC 8914 extended DNS error
    /// a real resolver puts in its own SERVFAIL/REFUSED.
    fn upstream_response(query: &[u8], rcode: u8, ancount: u16, tail: &[u8]) -> Vec<u8> {
        let mut resp = query.to_vec();
        resp[2] |= 0x80; // QR = 1 (this is a response)
        resp[3] = (resp[3] & 0xF0) | rcode;
        resp[6..8].copy_from_slice(&ancount.to_be_bytes());
        resp.extend_from_slice(tail);
        resp
    }

    /// One scripted upstream for [`run_forward_walk`]: the upstream's address, and the
    /// `(source address, datagram)` it hands back — `None` when nothing came back at all.
    type ScriptedUpstream = (SocketAddr, Option<(SocketAddr, Vec<u8>)>);

    /// Run the real [`forward_walk`] over a scripted set of upstreams: each entry is
    /// `(upstream, answer)`, where `answer` is the `(source address, datagram)` that upstream hands
    /// back (`None` = nothing came back — a timeout, a bind/send/recv failure). Returns the bytes
    /// the client would get **and** the upstreams the walk actually asked, so a test can tell "the
    /// second upstream answered" apart from "the walk stopped at the first".
    ///
    /// The script stands in for [`ask_upstream`]'s overlay socket exchange only; every decision
    /// under test — the source/transaction-id check, the REFUSED/SERVFAIL soft-error rules, which
    /// response is relayed — is made by the production code being called. Every scripted answer
    /// arrives over the UDP hop, which is the hop the walk's own rules are about, and is read by the
    /// production race with the TCP hop switched off ([`TcpRetry::Disabled`]), so a scripted soft
    /// error reaches the walk as the failure [`ask_upstream`] would hand it. The TCP hop is
    /// [`race_udp_and_tcp`]'s business and is tested there.
    async fn run_forward_walk(
        script: &[ScriptedUpstream],
        query: &[u8],
        fallback: Vec<u8>,
    ) -> (Vec<u8>, Vec<SocketAddr>) {
        let upstreams: Vec<SocketAddr> = script.iter().map(|(upstream, _)| *upstream).collect();
        let asked = std::cell::RefCell::new(Vec::new());

        let response = forward_walk(
            &upstreams,
            query,
            fallback,
            ClientTransport::Udp,
            |upstream| {
                asked.borrow_mut().push(upstream);
                let datagram = script
                    .iter()
                    .find(|(scripted, _)| *scripted == upstream)
                    .and_then(|(_, datagram)| datagram.clone());
                race_udp_and_tcp(
                    upstream,
                    query,
                    ClientTransport::Udp,
                    TcpRetry::Disabled,
                    move || std::future::ready(datagram),
                    || std::future::ready(None),
                )
            },
        )
        .await;

        (response, asked.into_inner())
    }

    /// A first upstream answering REFUSED must NOT end the forward. A broken or misconfigured
    /// resolver refuses instantly and would otherwise beat a healthy one that is still working,
    /// handing the stub resolver a refusal as though it were the answer — complete DNS failure
    /// wherever a split-DNS route or a fallback list names more than one resolver.
    #[tokio::test]
    async fn refused_first_upstream_does_not_end_the_walk() {
        let query = build_query(0x201, &["api", "example", "com"], 1, 1);
        let (first, second) = (upstream_addr(1), upstream_addr(2));
        let refusal = upstream_response(&query, RCODE_REFUSED, 0, b"refused");
        let answer = upstream_response(&query, 0, 1, b"the real answer");
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, asked) = run_forward_walk(
            &[
                (first, Some((first, refusal))),
                (second, Some((second, answer.clone()))),
            ],
            &query,
            fallback,
        )
        .await;

        assert_eq!(
            asked,
            vec![first, second],
            "a REFUSED from the first upstream must not stop the walk"
        );
        assert_eq!(
            got, answer,
            "the healthy second upstream's answer is what reaches the client"
        );
    }

    /// SERVFAIL is soft in the same way: the walk goes on and the healthy upstream's answer wins.
    #[tokio::test]
    async fn servfail_first_upstream_does_not_end_the_walk() {
        let query = build_query(0x202, &["api", "example", "com"], 1, 1);
        let (first, second) = (upstream_addr(1), upstream_addr(2));
        let soft_fail = upstream_response(&query, RCODE_SERVFAIL, 0, b"servfail");
        let answer = upstream_response(&query, 0, 1, b"the real answer");
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, asked) = run_forward_walk(
            &[
                (first, Some((first, soft_fail))),
                (second, Some((second, answer.clone()))),
            ],
            &query,
            fallback,
        )
        .await;

        assert_eq!(asked, vec![first, second], "SERVFAIL is a soft error too");
        assert_eq!(
            got, answer,
            "the second upstream's answer reaches the client"
        );
    }

    /// An RCODE that is *not* soft is an answer: NXDOMAIN ends the walk where it is found, and the
    /// upstreams after it are never asked. (Making everything soft would turn a legitimate
    /// "no such name" into a needless extra round trip — and, with a second refusing upstream, into
    /// a different answer entirely.)
    #[tokio::test]
    async fn nxdomain_ends_the_walk_at_the_first_upstream() {
        let query = build_query(0x203, &["nope", "example", "com"], 1, 1);
        let (first, second) = (upstream_addr(1), upstream_addr(2));
        let nxdomain = upstream_response(&query, 3, 0, b"no such name");
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, asked) = run_forward_walk(
            &[
                (first, Some((first, nxdomain.clone()))),
                (
                    second,
                    Some((second, upstream_response(&query, 0, 1, b"late"))),
                ),
            ],
            &query,
            fallback,
        )
        .await;

        assert_eq!(asked, vec![first], "NXDOMAIN is an answer: stop asking");
        assert_eq!(got, nxdomain, "and it is what the client gets");
    }

    /// When every upstream refuses, the client gets the FIRST refusal, byte for byte — not the
    /// caller's synthesized SERVFAIL. The upstream's own bytes can carry an RFC 8914 extended DNS
    /// error explaining the refusal; a locally built packet throws that away.
    #[tokio::test]
    async fn every_upstream_refusing_returns_the_first_refusal_verbatim() {
        let query = build_query(0x204, &["api", "example", "com"], 1, 1);
        let (first, second) = (upstream_addr(1), upstream_addr(2));
        let first_refusal =
            upstream_response(&query, RCODE_REFUSED, 0, b"first refusal + extended error");
        let second_refusal = upstream_response(&query, RCODE_REFUSED, 0, b"second refusal");
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, asked) = run_forward_walk(
            &[
                (first, Some((first, first_refusal.clone()))),
                (second, Some((second, second_refusal.clone()))),
            ],
            &query,
            fallback.clone(),
        )
        .await;

        assert_eq!(
            asked,
            vec![first, second],
            "every upstream is given its turn"
        );
        assert_eq!(
            got, first_refusal,
            "an all-refused forward relays the first upstream's own REFUSED bytes"
        );
        assert_ne!(
            got, fallback,
            "the synthesized SERVFAIL must not replace an upstream's own response"
        );
        assert_ne!(got, second_refusal, "the FIRST refusal is the one kept");
    }

    /// The first *soft* response is the one kept whichever code it carried: a SERVFAIL followed by a
    /// REFUSED relays the upstream's own SERVFAIL, extended error and all, rather than the
    /// synthesized one the caller supplied.
    #[tokio::test]
    async fn every_upstream_soft_failing_returns_the_upstream_servfail_not_the_fallback() {
        let query = build_query(0x205, &["api", "example", "com"], 1, 1);
        let (first, second) = (upstream_addr(1), upstream_addr(2));
        let upstream_servfail = upstream_response(
            &query,
            RCODE_SERVFAIL,
            0,
            b"upstream servfail + extended error",
        );
        let refusal = upstream_response(&query, RCODE_REFUSED, 0, b"second refusal");
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, _asked) = run_forward_walk(
            &[
                (first, Some((first, upstream_servfail.clone()))),
                (second, Some((second, refusal))),
            ],
            &query,
            fallback.clone(),
        )
        .await;

        assert_eq!(
            got, upstream_servfail,
            "the upstream's own SERVFAIL is relayed verbatim, keeping any extended DNS error"
        );
        assert_ne!(got, fallback, "not the locally synthesized SERVFAIL");
    }

    /// A first REFUSED is relayed only when every failure was a refusal. When a later upstream
    /// answered SERVFAIL, Go's tally has seen a non-refusal and the first failure is not a SERVFAIL,
    /// so the client gets the synthesized SERVFAIL — neither the refusal nor the later SERVFAIL.
    #[tokio::test]
    async fn refusal_then_servfail_returns_the_fallback_not_the_refusal() {
        let query = build_query(0x20a, &["api", "example", "com"], 1, 1);
        let (first, second) = (upstream_addr(1), upstream_addr(2));
        let refusal = upstream_response(&query, RCODE_REFUSED, 0, b"first refusal");
        let servfail = upstream_response(&query, RCODE_SERVFAIL, 0, b"second servfail");
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, asked) = run_forward_walk(
            &[
                (first, Some((first, refusal.clone()))),
                (second, Some((second, servfail.clone()))),
            ],
            &query,
            fallback.clone(),
        )
        .await;

        assert_eq!(asked, vec![first, second]);
        assert_eq!(
            got, fallback,
            "a SERVFAIL anywhere means the first REFUSED is not what the client is told"
        );
        assert_ne!(got, refusal);
        assert_ne!(got, servfail, "only a FIRST failure's SERVFAIL is relayed");
    }

    /// The same when the later upstream said nothing at all: a timeout is a non-refusal failure, so
    /// the first REFUSED gives way to the synthesized SERVFAIL.
    #[tokio::test]
    async fn refusal_then_silent_upstream_returns_the_fallback_not_the_refusal() {
        let query = build_query(0x20b, &["api", "example", "com"], 1, 1);
        let (first, second) = (upstream_addr(1), upstream_addr(2));
        let refusal = upstream_response(&query, RCODE_REFUSED, 0, b"first refusal");
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, asked) = run_forward_walk(
            &[(first, Some((first, refusal.clone()))), (second, None)],
            &query,
            fallback.clone(),
        )
        .await;

        assert_eq!(asked, vec![first, second]);
        assert_eq!(got, fallback, "a silent upstream is not a refusal");
    }

    /// When the first failure is a silence, a later upstream's SERVFAIL is not relayed either: Go
    /// relays an upstream's bytes only when the FIRST error carries them.
    #[tokio::test]
    async fn silent_upstream_then_servfail_returns_the_fallback() {
        let query = build_query(0x20c, &["api", "example", "com"], 1, 1);
        let (first, second) = (upstream_addr(1), upstream_addr(2));
        let servfail = upstream_response(&query, RCODE_SERVFAIL, 0, b"second servfail");
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, _asked) = run_forward_walk(
            &[(first, None), (second, Some((second, servfail.clone())))],
            &query,
            fallback.clone(),
        )
        .await;

        assert_eq!(got, fallback);
        assert_ne!(got, servfail);
    }

    /// A lone upstream that refuses still has its refusal relayed: with nothing else to wait for,
    /// treating REFUSED as soft changes nothing about what the client is told.
    #[tokio::test]
    async fn lone_refusing_upstream_still_has_its_refusal_relayed() {
        let query = build_query(0x206, &["api", "example", "com"], 1, 1);
        let only = upstream_addr(1);
        let refusal = upstream_response(&query, RCODE_REFUSED, 0, b"refused");
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, asked) =
            run_forward_walk(&[(only, Some((only, refusal.clone())))], &query, fallback).await;

        assert_eq!(asked, vec![only]);
        assert_eq!(
            got, refusal,
            "a single upstream's REFUSED is the client's answer"
        );
    }

    /// The anti-poisoning check still runs BEFORE any of the soft-error handling: a datagram whose
    /// transaction id is not the one we asked with is discarded outright and never remembered as
    /// "the first REFUSED", so an off-path injector cannot plant the response an all-refused forward
    /// ends up relaying.
    #[tokio::test]
    async fn wrong_transaction_id_response_is_discarded_not_remembered_as_a_soft_error() {
        let query = build_query(0x207, &["api", "example", "com"], 1, 1);
        let only = upstream_addr(1);
        let mut poisoned = upstream_response(&query, RCODE_REFUSED, 0, b"injected");
        poisoned[0] ^= 0xFF; // a transaction id we never asked with
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, _asked) = run_forward_walk(
            &[(only, Some((only, poisoned.clone())))],
            &query,
            fallback.clone(),
        )
        .await;

        assert_ne!(
            got, poisoned,
            "a mismatched transaction id must never be relayed"
        );
        assert_eq!(
            got, fallback,
            "with the datagram discarded nothing answered, so the synthesized fallback stands"
        );
    }

    /// The same for the source check: a well-formed REFUSED that echoes the question and the
    /// transaction id but arrives from an address we did not query is discarded before it can become
    /// the forward's remembered soft error.
    #[tokio::test]
    async fn off_path_source_response_is_discarded_not_remembered_as_a_soft_error() {
        let query = build_query(0x208, &["api", "example", "com"], 1, 1);
        let (only, off_path) = (upstream_addr(1), upstream_addr(9));
        let poisoned = upstream_response(&query, RCODE_REFUSED, 0, b"injected");
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, _asked) = run_forward_walk(
            &[(only, Some((off_path, poisoned.clone())))],
            &query,
            fallback.clone(),
        )
        .await;

        assert_ne!(
            got, poisoned,
            "a datagram from an unqueried source must never be relayed"
        );
        assert_eq!(
            got, fallback,
            "with the datagram discarded nothing answered, so the synthesized fallback stands"
        );
    }

    /// An upstream that says nothing at all (timeout, bind/send/recv failure) is simply skipped, and
    /// the next upstream's answer is what the client gets.
    #[tokio::test]
    async fn silent_upstream_is_skipped_for_the_next_one() {
        let query = build_query(0x209, &["api", "example", "com"], 1, 1);
        let (first, second) = (upstream_addr(1), upstream_addr(2));
        let answer = upstream_response(&query, 0, 1, b"the real answer");
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, asked) = run_forward_walk(
            &[(first, None), (second, Some((second, answer.clone())))],
            &query,
            fallback,
        )
        .await;

        assert_eq!(asked, vec![first, second]);
        assert_eq!(got, answer);
    }

    /// A REFUSED is relayed only when EVERY upstream refused. Once a later upstream SERVFAILs, the
    /// forward did not fail by policy alone, and Go's forwarder answers SERVFAIL: its first error is
    /// not a SERVFAIL response, so it synthesizes one rather than relaying the refusal.
    #[tokio::test]
    async fn refusal_then_servfail_is_the_fallback_not_the_refusal() {
        let query = build_query(0x20A, &["api", "example", "com"], 1, 1);
        let (first, second) = (upstream_addr(1), upstream_addr(2));
        let refusal = upstream_response(&query, RCODE_REFUSED, 0, b"refused");
        let servfail = upstream_response(&query, RCODE_SERVFAIL, 0, b"second servfail");
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, asked) = run_forward_walk(
            &[
                (first, Some((first, refusal.clone()))),
                (second, Some((second, servfail.clone()))),
            ],
            &query,
            fallback.clone(),
        )
        .await;

        assert_eq!(asked, vec![first, second]);
        assert_eq!(
            got, fallback,
            "a refusal mixed with a SERVFAIL is a SERVFAIL"
        );
        assert_ne!(got, refusal, "the first refusal must not be relayed");
        assert_ne!(
            got, servfail,
            "nor a later SERVFAIL that was not the first failure"
        );
    }

    /// The same when the later upstream never answers: a transport failure is not a refusal, so the
    /// forward is no longer "every upstream refused" and the client gets the SERVFAIL fallback.
    #[tokio::test]
    async fn refusal_then_silence_is_the_fallback_not_the_refusal() {
        let query = build_query(0x20B, &["api", "example", "com"], 1, 1);
        let (first, second) = (upstream_addr(1), upstream_addr(2));
        let refusal = upstream_response(&query, RCODE_REFUSED, 0, b"refused");
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, asked) = run_forward_walk(
            &[(first, Some((first, refusal.clone()))), (second, None)],
            &query,
            fallback.clone(),
        )
        .await;

        assert_eq!(asked, vec![first, second]);
        assert_eq!(got, fallback, "a refusal then no answer is a SERVFAIL");
    }

    /// A datagram the anti-poisoning check discards counts as a non-refusal failure too (Go's
    /// transaction-id mismatch is an error that is not `errRefused`), so it also stops an earlier
    /// refusal from being relayed.
    #[tokio::test]
    async fn refusal_then_mismatched_response_is_the_fallback_not_the_refusal() {
        let query = build_query(0x20C, &["api", "example", "com"], 1, 1);
        let (first, second) = (upstream_addr(1), upstream_addr(2));
        let refusal = upstream_response(&query, RCODE_REFUSED, 0, b"refused");
        let mut mismatched = upstream_response(&query, RCODE_REFUSED, 0, b"wrong txid");
        mismatched[0] ^= 0xFF;
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, _asked) = run_forward_walk(
            &[
                (first, Some((first, refusal))),
                (second, Some((second, mismatched))),
            ],
            &query,
            fallback.clone(),
        )
        .await;

        assert_eq!(got, fallback);
    }

    /// An upstream SERVFAIL is relayed only when it was the FIRST failure. After an upstream that
    /// never answered, Go's first error is a transport error, not a SERVFAIL response, so it
    /// synthesizes the SERVFAIL rather than relaying the later upstream's.
    #[tokio::test]
    async fn silence_then_servfail_is_the_fallback_not_the_upstream_servfail() {
        let query = build_query(0x20D, &["api", "example", "com"], 1, 1);
        let (first, second) = (upstream_addr(1), upstream_addr(2));
        let servfail = upstream_response(&query, RCODE_SERVFAIL, 0, b"second servfail");
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, asked) = run_forward_walk(
            &[(first, None), (second, Some((second, servfail.clone())))],
            &query,
            fallback.clone(),
        )
        .await;

        assert_eq!(asked, vec![first, second]);
        assert_eq!(got, fallback);
        assert_ne!(got, servfail);
    }

    /// The mirror of the case above, and the only branch that still relays an upstream's bytes once
    /// a non-refusal has been seen: the FIRST failure is an upstream SERVFAIL and the second
    /// upstream is silent. The held SERVFAIL is relayed verbatim, so its RFC 8914 extended DNS error
    /// survives rather than being thrown away for the synthesized one.
    ///
    /// No other test reaches that branch with `saw_non_refused` set by an upstream that sent
    /// nothing at all, so this one pins that a later failure carrying no bytes neither replaces the
    /// held SERVFAIL nor demotes the forward to `fallback`.
    #[tokio::test]
    async fn servfail_then_silent_upstream_relays_the_upstream_servfail() {
        let query = build_query(0x20e, &["api", "example", "com"], 1, 1);
        let (first, second) = (upstream_addr(1), upstream_addr(2));
        let servfail = upstream_response(&query, RCODE_SERVFAIL, 0, b"first servfail");
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, asked) = run_forward_walk(
            &[(first, Some((first, servfail.clone()))), (second, None)],
            &query,
            fallback,
        )
        .await;

        assert_eq!(
            asked,
            vec![first, second],
            "the walk must ask both upstreams"
        );
        assert_eq!(
            got, servfail,
            "the first failure's own SERVFAIL bytes are relayed, not the synthesized fallback"
        );
    }

    /// An upstream's own soft error is relayed as it was read, as Go relays `rcodeResponseError.res`:
    /// no `TC` for the client's advertised size. This query advertises no EDNS size, so a client
    /// limit of 512 applies to an *answer*; a REFUSED padded past it — as a long RFC 8914 extended
    /// error text would pad it — still reaches the client whole and with `TC` clear.
    #[tokio::test]
    async fn a_relayed_soft_error_is_not_marked_truncated_for_the_client_size() {
        let query = build_query(0x41A, &["example", "com"], 1, 1);
        let only = upstream_addr(1);
        let refusal = upstream_response(&query, RCODE_REFUSED, 0, &[0xEE; 700]);
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, _asked) = run_forward_walk(
            &[(only, Some((only, refusal.clone())))],
            &query,
            fallback.clone(),
        )
        .await;

        assert_eq!(got, refusal, "relayed byte for byte");
        assert_eq!(got[2] & 0x02, 0, "TC clear, as Go sends it");

        // The one bound kept is the datagram's, and it is Go's own for the UDP hop: `sendUDP` cuts
        // what it read to `maxResponseBytes` before the RCODE switch returns — without setting TC.
        let mut full_ring = upstream_response(&query, RCODE_SERVFAIL, 0, b"");
        full_ring.resize(MAX_UPSTREAM_RESPONSE + 1, 0xEE);
        let (got, _asked) =
            run_forward_walk(&[(only, Some((only, full_ring.clone())))], &query, fallback).await;

        assert_eq!(
            got,
            full_ring[..MAX_UPSTREAM_RESPONSE],
            "cut to one datagram"
        );
        assert_eq!(got[2] & 0x02, 0, "and still not marked truncated");
    }

    /// Off a datagram entirely — fetched over TCP for a TCP client — a relayed soft error is not cut
    /// at all.
    #[test]
    fn a_soft_error_fetched_over_tcp_for_a_tcp_client_is_relayed_whole() {
        let query = build_query(0x41B, &["example", "com"], 1, 1);
        let mut big = upstream_response(&query, RCODE_SERVFAIL, 0, b"");
        big.resize(MAX_UPSTREAM_RESPONSE + 5000, 0xEE);

        let out = relay_soft_error(
            UpstreamAnswer {
                from: upstream_addr(1),
                resp: big.clone(),
                via: UpstreamTransport::Tcp,
            },
            ClientTransport::Tcp,
        );
        assert_eq!(out, big);
    }

    /// A discarded datagram counts as a non-refusal failure whatever it claims to carry: a spoofed
    /// NOERROR answer with a transaction id we never asked with is neither relayed nor mistaken for
    /// the walk's end, and still stops an earlier refusal from being relayed.
    #[tokio::test]
    async fn refusal_then_discarded_answer_is_the_fallback_not_the_refusal() {
        let query = build_query(0x20E, &["api", "example", "com"], 1, 1);
        let (first, second) = (upstream_addr(1), upstream_addr(2));
        let refusal = upstream_response(&query, RCODE_REFUSED, 0, b"first refusal");
        let mut poisoned = upstream_response(&query, 0, 1, b"injected");
        poisoned[0] ^= 0xFF; // a transaction id we never asked with
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        let (got, _asked) = run_forward_walk(
            &[
                (first, Some((first, refusal))),
                (second, Some((second, poisoned))),
            ],
            &query,
            fallback.clone(),
        )
        .await;

        assert_eq!(got, fallback);
    }

    #[test]
    fn longest_suffix_route_wins() {
        let mut routes = std::collections::BTreeMap::new();
        routes.insert("example".to_string(), vec![udp("10.0.0.1:53")]);
        routes.insert("corp.example".to_string(), vec![udp("10.0.0.2:53")]);
        let view = view_with_routes(routes, vec![], vec![]);
        let buf = build_query(0x101, &["api", "corp", "example"], 1, 1);

        match decide(&view, &buf).expect("decides") {
            Decision::Forward { upstreams, .. } => {
                assert_eq!(
                    upstreams,
                    vec!["10.0.0.2:53".parse().unwrap()],
                    "longer suffix wins"
                );
            }
            Decision::Reply(_) => panic!("expected forward"),
        }
    }

    #[test]
    fn negative_route_is_nxdomain_not_forwarded() {
        // An empty upstream list is a negative route: fail closed, never forward.
        let mut routes = std::collections::BTreeMap::new();
        routes.insert("blocked.example".to_string(), vec![]);
        let view = view_with_routes(routes, vec![udp("8.8.8.8:53")], vec![]);
        let buf = build_query(0x102, &["x", "blocked", "example"], 1, 1);

        match decide(&view, &buf).expect("decides") {
            Decision::Reply(resp) => {
                let (_, rcode, _) = parse_header(&resp);
                assert_eq!(rcode, 3, "NxDomain: negative route is not forwarded");
            }
            Decision::Forward { .. } => panic!("negative route must not forward"),
        }
    }

    // Go v1.106.0 ipn/ipnlocal/node_backend.go:1674-1730.
    #[test]
    fn unrouted_name_forwards_to_the_default_resolvers_in_gos_order() {
        let global = || vec![udp("8.8.8.8:53")];
        let fallback = || vec![udp("1.1.1.1:53")];
        let forwarded = |resolvers, fallback, exit_node: bool| {
            let mut view = view_with_routes(Default::default(), resolvers, fallback);
            view.exit_node_id = exit_node.then(|| StableNodeId("exit".to_string()));
            let buf = build_query(0x103, &["example", "com"], 1, 1);
            match decide(&view, &buf).expect("decides") {
                Decision::Forward { upstreams, .. } => Some(upstreams[0].to_string()),
                Decision::Reply(resp) => {
                    assert_eq!(parse_header(&resp).1, 2, "SERVFAIL");
                    None
                }
            }
        };
        for exit_node in [false, true] {
            let upstream = forwarded(global(), fallback(), exit_node);
            assert_eq!(upstream.as_deref(), Some("8.8.8.8:53"));
        }
        let upstream = forwarded(vec![], fallback(), true);
        assert_eq!(upstream.as_deref(), Some("1.1.1.1:53"));
        assert_eq!(forwarded(vec![], fallback(), false), None);

        // WireGuard-only exit node resolvers sit between global resolvers and fallback resolvers
        // (Go ipn/ipnlocal/local.go:8376-8396, node_backend.go:1695-1701).
        let mut wg_peer = test_node();
        wg_peer.is_wireguard_only = true;
        wg_peer.exit_node_dns_resolvers = vec![udp("10.0.0.53:53")];
        let mut non_wg = test_node();
        non_wg.exit_node_dns_resolvers = vec![udp("10.0.0.53:53")];
        assert!(wireguard_exit_node_dns_resolvers(&non_wg).is_empty());

        let mut view = view_with_routes(Default::default(), vec![], fallback());
        view.exit_selector = Some(ts_control::ExitNodeSelector::StableId(StableNodeId(
            "gone".into(),
        )));
        view.exit_node_dns_resolvers = wireguard_exit_node_dns_resolvers(&wg_peer);
        let buf = build_query(0x105, &["example", "com"], 1, 1);
        match decide(&view, &buf).expect("decides") {
            Decision::Forward { upstreams, .. } => {
                assert_eq!(upstreams, vec!["10.0.0.53:53".parse().unwrap()]);
            }
            Decision::Reply(_) => panic!("expected forward to WireGuard exit node resolvers"),
        }
        view.cfg.resolvers = global();
        match decide(&view, &buf).expect("decides") {
            Decision::Forward { upstreams, .. } => {
                assert_eq!(upstreams, vec!["8.8.8.8:53".parse().unwrap()]);
            }
            Decision::Reply(_) => panic!("global resolvers beat WireGuard exit node resolvers"),
        }
    }

    #[test]
    fn unrouted_name_forwards_to_global_when_no_fallback() {
        let view = view_with_routes(
            std::collections::BTreeMap::new(),
            vec![udp("8.8.8.8:53")],
            vec![],
        );
        let buf = build_query(0x104, &["example", "com"], 1, 1);

        match decide(&view, &buf).expect("decides") {
            Decision::Forward { upstreams, .. } => {
                assert_eq!(upstreams, vec!["8.8.8.8:53".parse().unwrap()]);
            }
            Decision::Reply(_) => panic!("expected forward to global resolver"),
        }
    }

    #[test]
    fn tailnet_name_is_never_forwarded() {
        // Anti-leak: a name under a tailnet search domain that has no overlay match must fail
        // closed to NXDOMAIN, never leak to an upstream resolver, even with resolvers configured.
        let view = view_with_routes(
            std::collections::BTreeMap::new(),
            vec![udp("8.8.8.8:53")],
            vec![udp("1.1.1.1:53")],
        );
        // "ghost.user.ts.net" is under the tailnet suffix but matches no peer.
        let buf = build_query(0x105, &["ghost", "user", "ts", "net"], 1, 1);

        match decide(&view, &buf).expect("decides") {
            Decision::Reply(resp) => {
                let (_, rcode, _) = parse_header(&resp);
                assert_eq!(rcode, 3, "NxDomain: tailnet name not leaked upstream");
            }
            Decision::Forward { .. } => panic!("tailnet name must never be forwarded"),
        }
    }

    #[test]
    fn no_resolvers_off_tailnet_is_servfail_not_nxdomain() {
        // No route, no resolvers: an OFF-tailnet name cannot be forwarded. Go answers SERVFAIL
        // (forwarder.go:1207 "no upstream resolvers set, returning SERVFAIL"), NOT NXDOMAIN — a
        // cacheable non-existence for a real name we merely couldn't forward would poison downstream
        // stub caches. We still never forward (the name does not leak); we just soft-fail.
        let view = view_with_routes(std::collections::BTreeMap::new(), vec![], vec![]);
        let buf = build_query(0x106, &["example", "com"], 1, 1);

        match decide(&view, &buf).expect("decides") {
            Decision::Reply(resp) => {
                let (_, rcode, _) = parse_header(&resp);
                assert_eq!(
                    rcode, 2,
                    "ServFail: off-tailnet name with no upstream to forward to"
                );
            }
            Decision::Forward { .. } => panic!("must not forward with no resolvers"),
        }
    }

    #[test]
    fn route_with_only_ipv6_upstreams_off_tailnet_is_servfail() {
        // A split-DNS route exists but every resolver is IPv6 (filtered out under the IPv4-only
        // egress): we have a route yet nowhere to forward. That is an inability to forward an
        // off-tailnet name, so SERVFAIL (soft), not a fabricated NXDOMAIN.
        let mut routes = std::collections::BTreeMap::new();
        routes.insert("corp.example".to_string(), vec![udp("[2001:db8::53]:53")]);
        let view = view_with_routes(routes, vec![], vec![]);
        let buf = build_query(0x108, &["host", "corp", "example"], 1, 1);

        match decide(&view, &buf).expect("decides") {
            Decision::Reply(resp) => {
                let (_, rcode, _) = parse_header(&resp);
                assert_eq!(
                    rcode, 2,
                    "ServFail: route's resolvers all filtered out (IPv6-only), cannot forward"
                );
            }
            Decision::Forward { .. } => panic!("must not forward when all upstreams are filtered"),
        }
    }

    #[test]
    fn a_synthesized_servfail_echoes_a_qtype_zero_question_as_go_does() {
        // Go's forwarder `servfailResponse` always writes the question, QTYPE 0 included.
        let mut buf = build_query(0x10B, &["example", "com"], 0, 1);
        buf[2] = 0x01; // RD
        let check = |resp: &[u8], what: &str| {
            assert_eq!(&resp[..2], &buf[..2], "{what}: the query's id");
            assert_eq!(resp[3] & 0x0F, RCODE_SERVFAIL, "{what}: RCODE = SERVFAIL");
            assert_eq!(&resp[4..6], &[0, 1], "{what}: one question, echoed");
            assert_eq!(&resp[6..12], &[0; 6], "{what}: no other records");
            assert_eq!(&resp[12..], &buf[12..], "{what}: the question as asked");
        };
        let view = view_with_routes(std::collections::BTreeMap::new(), vec![], vec![]);
        match decide(&view, &buf).expect("decides") {
            Decision::Reply(resp) => check(&resp, "no upstream"),
            Decision::Forward { .. } => panic!("must not forward with no resolvers"),
        }
        let view = view_with_routes(
            std::collections::BTreeMap::new(),
            vec![udp("192.0.2.53:53")],
            vec![],
        );
        match decide(&view, &buf).expect("decides") {
            Decision::Forward { servfail, .. } => check(&servfail, "forward fallback"),
            Decision::Reply(_) => panic!("an off-tailnet name with a resolver is forwarded"),
        }
    }

    /// The SERVFAIL this node synthesizes is Go's `servfailResponse`: the query's own header with
    /// QR, AA and RCODE set, and nothing else changed. RA stays as the client sent it — clear, for
    /// the RD=1 query every stub resolver sends — where a locally built answer would set it; the
    /// AD and CD bits and the opcode survive; Z is dropped. The same bytes stand in both for "no
    /// upstream to ask" and, as the forward's fallback, for "every upstream failed".
    #[test]
    fn a_synthesized_servfail_copies_the_query_header_as_go_does() {
        let mut buf = build_query(0x10A, &["example", "com"], 1, 1);
        buf[2] = 0x01; // RD
        buf[3] = 0x70; // Z | AD | CD, RA clear
        let check = |resp: &[u8], what: &str| {
            assert_eq!(&resp[..2], &buf[..2], "{what}: the query's id");
            assert_eq!(
                resp[2], 0x85,
                "{what}: QR | AA | RD — nothing else in the high byte"
            );
            assert_eq!(
                resp[3], 0x32,
                "{what}: AD | CD as sent, RA not set, Z dropped, RCODE = SERVFAIL"
            );
            assert_eq!(&resp[4..6], &[0, 1], "{what}: one question, echoed");
            assert_eq!(&resp[6..12], &[0; 6], "{what}: no other records");
            assert_eq!(&resp[12..], &buf[12..], "{what}: the question as asked");
        };

        let view = view_with_routes(std::collections::BTreeMap::new(), vec![], vec![]);
        match decide(&view, &buf).expect("decides") {
            Decision::Reply(resp) => check(&resp, "no upstream"),
            Decision::Forward { .. } => panic!("must not forward with no resolvers"),
        }

        let view = view_with_routes(
            std::collections::BTreeMap::new(),
            vec![udp("192.0.2.53:53")],
            vec![],
        );
        match decide(&view, &buf).expect("decides") {
            Decision::Forward { servfail, .. } => check(&servfail, "forward fallback"),
            Decision::Reply(_) => panic!("an off-tailnet name with a resolver is forwarded"),
        }

        // A non-QUERY opcode and a TC bit on the query are copied too.
        buf[2] = 0x13; // opcode 2 (STATUS) | TC | RD
        let view = view_with_routes(std::collections::BTreeMap::new(), vec![], vec![]);
        match decide(&view, &buf).expect("decides") {
            Decision::Reply(resp) => assert_eq!(resp[2], 0x80 | 0x10 | 0x04 | 0x03),
            Decision::Forward { .. } => panic!("must not forward with no resolvers"),
        }
    }

    #[test]
    fn overlay_match_wins_over_forwarding() {
        // A known peer name resolves authoritatively even when upstream resolvers are configured.
        let mut db = PeerDb::default();
        db.upsert(&test_node());
        let view = DnsView {
            cfg: DnsConfig {
                magic_dns: true,
                search_domains: vec!["user.ts.net".to_string()],
                resolvers: vec![udp("8.8.8.8:53")],
                ..Default::default()
            },
            peers: Some(Arc::new(db)),
            self_node: None,
            exit_doh: None,
            exit_node_id: None,
            accept_routes: false,
            enable_ipv6: false,
            tailnet_ipv6: false,
            accept_dns: true,
            ..Default::default()
        };
        let buf = build_query(0x107, &["host", "user", "ts", "net"], 1, 1);

        match decide(&view, &buf).expect("decides") {
            Decision::Reply(resp) => {
                let (_, rcode, ancount) = parse_header(&resp);
                assert_eq!(rcode, 0, "authoritative answer wins");
                assert_eq!(ancount, 1);
            }
            Decision::Forward { .. } => panic!("overlay match must not forward"),
        }
    }

    /// Both transports a client can reach this node over, for the race rules that hold for either.
    const BOTH_CLIENTS: [ClientTransport; 2] = [ClientTransport::Udp, ClientTransport::Tcp];

    /// A UDP hop that hears nothing and gives up the way [`ask_upstream_udp`] does: after
    /// [`UPSTREAM_TIMEOUT`], with `None`. A resolver whose UDP path drops or stalls.
    async fn silent_udp_hop() -> Option<(SocketAddr, Vec<u8>)> {
        tokio::time::sleep(UPSTREAM_TIMEOUT).await;
        None
    }

    /// The retry this module exists for: an upstream answer with the `TC` bit set is re-asked over
    /// TCP, and the TCP answer — not the truncated datagram — is what the walk relays.
    ///
    /// Two of Go's bounds are pinned here alongside it. The retry goes to the **same** resolver
    /// (walking on would hand the query to a resolver the first one already answered), which is why
    /// this asserts on `from`; and it re-sends the **same** query, which is why the TCP hop records
    /// the bytes it was asked for.
    #[tokio::test]
    async fn a_truncated_udp_answer_is_retried_over_tcp_to_the_same_resolver() {
        let query = build_query(0x400, &["big", "example", "com"], 16, 1);
        let upstream = upstream_addr(1);
        // What the UDP hop can carry: the resolver cut the record set and said so.
        let mut truncated = upstream_response(&query, 0, 1, b"the part that fit");
        truncated[2] |= 0x02; // TC
        // What TCP can carry: the whole set, far past what any datagram here could hold.
        let whole = upstream_response(&query, 0, 40, &[0xAB; 8000]);

        for client in BOTH_CLIENTS {
            let retries = std::cell::Cell::new(0);
            let answer = race_udp_and_tcp(
                upstream,
                &query,
                client,
                TcpRetry::Enabled,
                || std::future::ready(Some((upstream, truncated.clone()))),
                || {
                    retries.set(retries.get() + 1);
                    std::future::ready(Some(whole.clone()))
                },
            )
            .await
            .expect("the upstream answered");

            assert_eq!(
                answer.resp, whole,
                "{client:?}: the TCP answer replaces the truncated datagram"
            );
            assert_eq!(
                answer.via,
                UpstreamTransport::Tcp,
                "{client:?}: and is labelled as having come over TCP, so the relay cap knows not to \
                 chop it"
            );
            assert_eq!(
                answer.from, upstream,
                "{client:?}: the retry goes to the SAME resolver, never on to the next one"
            );
            assert_eq!(
                retries.get(),
                1,
                "{client:?}: one retry, not one per upstream and not one per attempt"
            );
        }
    }

    /// Go falls back to the truncated UDP response when the TCP retry fails, rather than to
    /// SERVFAIL. A truncated answer still has an intact header and question and a `TC` bit the stub
    /// resolver can act on; a synthesized failure is strictly less than we already had.
    #[tokio::test]
    async fn a_failed_tcp_retry_relays_the_truncated_udp_answer() {
        let query = build_query(0x401, &["big", "example", "com"], 16, 1);
        let upstream = upstream_addr(1);
        let mut truncated = upstream_response(&query, 0, 1, b"the part that fit");
        truncated[2] |= 0x02; // TC

        for client in BOTH_CLIENTS {
            let answer = race_udp_and_tcp(
                upstream,
                &query,
                client,
                TcpRetry::Enabled,
                || std::future::ready(Some((upstream, truncated.clone()))),
                // The resolver refused the connection, reset it, or never framed an answer.
                || std::future::ready(None),
            )
            .await
            .expect("a failed retry must not lose the answer we already had");

            assert_eq!(
                answer.resp, truncated,
                "{client:?}: the truncated UDP answer is relayed, not a synthesized failure"
            );
            assert_eq!(
                answer.via,
                UpstreamTransport::Udp,
                "{client:?}: and it is still a datagram answer, so the relay cap still applies to it"
            );
        }
    }

    /// A reply that fit is never retried: the retry exists for the answer that did not, and for
    /// nothing else. For a UDP client, whose UDP hop has the resolver to itself for
    /// [`UDP_RACE_TIMEOUT`], a prompt answer that fit means no TCP connection at all — one per
    /// forwarded query would double the work this node makes every upstream resolver do.
    #[tokio::test]
    async fn an_answer_that_is_not_truncated_is_never_retried() {
        let query = build_query(0x402, &["example", "com"], 1, 1);
        let upstream = upstream_addr(1);
        let fits = upstream_response(&query, 0, 1, b"a small answer");

        let retried = std::cell::Cell::new(false);
        let answer = race_udp_and_tcp(
            upstream,
            &query,
            ClientTransport::Udp,
            TcpRetry::Enabled,
            || std::future::ready(Some((upstream, fits.clone()))),
            || {
                retried.set(true);
                std::future::ready(None)
            },
        )
        .await
        .expect("the upstream answered");

        assert!(
            !retried.get(),
            "an untruncated answer must not open a TCP connection"
        );
        assert_eq!(answer.resp, fits);
        assert_eq!(answer.via, UpstreamTransport::Udp);
    }

    /// A TCP client gets no UDP head start — Go's race timeout is 0 for it — so its TCP hop is
    /// already running when the UDP answer lands. An answer that fit still wins: the TCP hop is
    /// dropped, not waited for, and its answer never replaces the one UDP brought.
    #[tokio::test(start_paused = true)]
    async fn a_tcp_client_races_both_hops_and_an_answer_that_fit_still_wins() {
        let query = build_query(0x409, &["example", "com"], 1, 1);
        let upstream = upstream_addr(1);
        let fits = upstream_response(&query, 0, 1, b"a small answer");
        let started = tokio::time::Instant::now();

        let tcp_started_at = std::cell::Cell::new(None);
        let answer = race_udp_and_tcp(
            upstream,
            &query,
            ClientTransport::Tcp,
            TcpRetry::Enabled,
            async || {
                tokio::time::sleep(Duration::from_millis(100)).await;
                Some((upstream, fits.clone()))
            },
            || {
                tcp_started_at.set(Some(started.elapsed()));
                // A TCP hop still connecting when UDP answers.
                std::future::pending()
            },
        )
        .await
        .expect("the upstream answered");

        assert_eq!(
            tcp_started_at.get(),
            Some(Duration::ZERO),
            "a TCP client's TCP hop starts alongside the UDP hop, not after a head start"
        );
        assert_eq!(answer.resp, fits, "the answer that fit wins the race");
        assert_eq!(answer.via, UpstreamTransport::Udp);
        assert_eq!(
            started.elapsed(),
            Duration::from_millis(100),
            "and the race ends when it lands, without waiting on the TCP hop"
        );
    }

    /// Behaviour (1) of Go's race: a resolver that never answers over UDP but answers over TCP
    /// still resolves — once the UDP hop's head start runs out, not once [`UPSTREAM_TIMEOUT`] does.
    /// Before the race, the UDP hop was waited out in full and returned nothing, so the walk moved on
    /// to the next resolver or ended in SERVFAIL without TCP ever being tried.
    #[tokio::test(start_paused = true)]
    async fn a_silent_udp_hop_falls_back_to_tcp_after_the_race_timeout() {
        let query = build_query(0x40A, &["example", "com"], 1, 1);
        let upstream = upstream_addr(1);
        let over_tcp = upstream_response(&query, 0, 1, b"answered over tcp");

        for (client, head_start) in [
            (ClientTransport::Udp, UDP_RACE_TIMEOUT),
            (ClientTransport::Tcp, Duration::ZERO),
        ] {
            let started = tokio::time::Instant::now();
            let tcp_started_at = std::cell::Cell::new(None);
            let answer = race_udp_and_tcp(
                upstream,
                &query,
                client,
                TcpRetry::Enabled,
                silent_udp_hop,
                || {
                    tcp_started_at.set(Some(started.elapsed()));
                    std::future::ready(Some(over_tcp.clone()))
                },
            )
            .await
            .expect("a resolver that answers over TCP resolves");

            assert_eq!(answer.resp, over_tcp, "{client:?}");
            assert_eq!(answer.via, UpstreamTransport::Tcp, "{client:?}");
            assert_eq!(answer.from, upstream, "{client:?}: the same resolver");
            assert_eq!(
                tcp_started_at.get(),
                Some(head_start),
                "{client:?}: TCP joins the race when the UDP hop's head start runs out"
            );
            assert!(
                started.elapsed() < UPSTREAM_TIMEOUT,
                "{client:?}: the answer must not wait out the UDP hop's own timeout ({:?})",
                started.elapsed()
            );
        }
    }

    /// A UDP hop that has already **failed** does not sit out its head start: Go's `Race.Start`
    /// starts the fallback the moment the first function returns an error, and so does this.
    #[tokio::test(start_paused = true)]
    async fn a_failed_udp_hop_starts_tcp_at_once() {
        let query = build_query(0x40B, &["example", "com"], 1, 1);
        let upstream = upstream_addr(1);
        let over_tcp = upstream_response(&query, 0, 1, b"answered over tcp");
        let started = tokio::time::Instant::now();

        let answer = race_udp_and_tcp(
            upstream,
            &query,
            ClientTransport::Udp,
            TcpRetry::Enabled,
            // Bind or send failed: nothing will come back.
            || std::future::ready(None),
            || std::future::ready(Some(over_tcp.clone())),
        )
        .await
        .expect("the TCP hop answered");

        assert_eq!(answer.resp, over_tcp);
        assert_eq!(answer.via, UpstreamTransport::Tcp);
        assert_eq!(
            started.elapsed(),
            Duration::ZERO,
            "no head start is waited out for a hop that already failed"
        );

        // And when both hops fail there is no answer, so the walk moves on.
        let answer = race_udp_and_tcp(
            upstream,
            &query,
            ClientTransport::Udp,
            TcpRetry::Enabled,
            || std::future::ready(None),
            || std::future::ready(None),
        )
        .await;
        assert!(answer.is_err(), "both hops failed: nothing to relay");
    }

    /// The race is symmetric: a TCP hop that fails first leaves it to the UDP hop, which is waited
    /// for rather than abandoned.
    #[tokio::test(start_paused = true)]
    async fn a_failed_tcp_hop_leaves_the_race_to_the_udp_hop() {
        let query = build_query(0x40C, &["example", "com"], 1, 1);
        let upstream = upstream_addr(1);
        let over_udp = upstream_response(&query, 0, 1, b"answered over udp");

        let answer = race_udp_and_tcp(
            upstream,
            &query,
            ClientTransport::Tcp,
            TcpRetry::Enabled,
            async || {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Some((upstream, over_udp.clone()))
            },
            || std::future::ready(None),
        )
        .await
        .expect("the UDP hop answered after the TCP hop failed");

        assert_eq!(answer.resp, over_udp);
        assert_eq!(answer.via, UpstreamTransport::Udp);
    }

    /// The race sits inside the walk, not beside it: a first resolver that is silent over UDP but
    /// answers over TCP is the resolver that answers. The walk never reaches the second one, and the
    /// client has its answer after the head start, not after the UDP hop's full timeout.
    #[tokio::test(start_paused = true)]
    async fn a_resolver_silent_over_udp_answers_the_walk_over_tcp() {
        let query = build_query(0x40D, &["example", "com"], 1, 1);
        let first = upstream_addr(1);
        let second = upstream_addr(2);
        let over_tcp = upstream_response(&query, 0, 1, b"the first resolver over tcp");
        let started = tokio::time::Instant::now();

        let asked = std::cell::RefCell::new(Vec::new());
        let response = forward_walk(
            &[first, second],
            &query,
            servfail_response(),
            ClientTransport::Udp,
            |upstream| {
                asked.borrow_mut().push(upstream);
                let over_tcp = over_tcp.clone();
                race_udp_and_tcp(
                    upstream,
                    &query,
                    ClientTransport::Udp,
                    TcpRetry::Enabled,
                    silent_udp_hop,
                    move || std::future::ready(Some(over_tcp)),
                )
            },
        )
        .await;

        assert_eq!(response, over_tcp);
        assert_eq!(
            asked.into_inner(),
            vec![first],
            "the resolver that answered over TCP ends the walk"
        );
        assert_eq!(started.elapsed(), UDP_RACE_TIMEOUT);
    }

    /// The other way an answer did not fit: the upstream sent one this forwarder cannot relay in a
    /// single datagram ([`MAX_UPSTREAM_RESPONSE`]), with `TC` clear because it fit the resolver's
    /// own idea of a datagram. [`cap_response`] is about to cut it and set `TC` — so the retry has
    /// to fire on it too, or that name resolves only ever as a cut answer. Go detects the same
    /// case by reading into a `maxResponseBytes+1` buffer and setting `TC` on the reply it hands
    /// its own truncation check.
    #[tokio::test]
    async fn an_oversize_answer_is_retried_even_with_tc_clear() {
        let query = build_edns_query(0x407, &["big", "example", "com"], 16, 1, 4096);
        let upstream = upstream_addr(1);
        // The one oversize datagram the netstack's 4096-byte receive ring can deliver, TC clear.
        let mut full_ring = upstream_response(&query, 0, 1, b"");
        full_ring.resize(MAX_UPSTREAM_RESPONSE + 1, 0xAB);
        assert_eq!(
            full_ring[2] & 0x02,
            0,
            "the upstream did not mark it truncated"
        );
        let whole = upstream_response(&query, 0, 40, &[0xAB; 8000]);

        for client in BOTH_CLIENTS {
            let answer = race_udp_and_tcp(
                upstream,
                &query,
                client,
                TcpRetry::Enabled,
                || std::future::ready(Some((upstream, full_ring.clone()))),
                || std::future::ready(Some(whole.clone())),
            )
            .await
            .expect("the upstream answered");

            assert_eq!(
                answer.resp, whole,
                "{client:?}: an answer too big for one datagram is re-asked over TCP, TC bit or no \
                 TC bit"
            );
            assert_eq!(answer.via, UpstreamTransport::Tcp);
        }
    }

    /// `dns-forwarder-disable-tcp-retries` is the TCP hop's **off** switch, and the polarity is the
    /// whole point: a node control never set it on keeps using TCP. Read from the self node through
    /// the view, and honoured at the one place that would open the connection — on **every** arm of
    /// the race: not for a truncated answer, not for a silent UDP hop once its head start runs out,
    /// and not alongside UDP for a TCP client.
    #[tokio::test(start_paused = true)]
    async fn the_node_attribute_turns_the_tcp_retry_off() {
        let mut view = view_with_peer();
        assert_eq!(
            view.upstream_tcp_retry(),
            TcpRetry::Enabled,
            "no self node yet ⇒ the retry is on, because on is the default"
        );

        let mut node = test_node();
        view.self_node = Some(node.clone());
        assert_eq!(
            view.upstream_tcp_retry(),
            TcpRetry::Enabled,
            "a self node without the attribute ⇒ still on"
        );

        node.cap_map
            .insert("dns-forwarder-disable-tcp-retries".to_string(), vec![]);
        view.self_node = Some(node);
        assert_eq!(
            view.upstream_tcp_retry(),
            TcpRetry::Disabled,
            "the attribute control sets is what turns it off"
        );

        let query = build_query(0x403, &["big", "example", "com"], 16, 1);
        let upstream = upstream_addr(1);
        let mut truncated = upstream_response(&query, 0, 1, b"the part that fit");
        truncated[2] |= 0x02; // TC

        for client in BOTH_CLIENTS {
            // With it off, a truncated answer is relayed as it came — no TCP connection at all.
            let retried = std::cell::Cell::new(false);
            let answer = race_udp_and_tcp(
                upstream,
                &query,
                client,
                view.upstream_tcp_retry(),
                || std::future::ready(Some((upstream, truncated.clone()))),
                || {
                    retried.set(true);
                    std::future::ready(None)
                },
            )
            .await
            .expect("the upstream answered");

            assert!(
                !retried.get(),
                "{client:?}: the attribute must stop the TCP retry being made at all"
            );
            assert_eq!(
                answer.resp, truncated,
                "{client:?}: relayed truncated, as control asked"
            );
            assert_eq!(answer.via, UpstreamTransport::Udp);

            // And a UDP hop that never answers is waited out, not raced: no fallback either.
            let started = tokio::time::Instant::now();
            let raced = std::cell::Cell::new(false);
            let answer = race_udp_and_tcp(
                upstream,
                &query,
                client,
                view.upstream_tcp_retry(),
                silent_udp_hop,
                || {
                    raced.set(true);
                    std::future::ready(Some(truncated.clone()))
                },
            )
            .await;

            assert!(
                !raced.get(),
                "{client:?}: the attribute must keep the TCP hop out of the race too"
            );
            assert!(answer.is_err(), "{client:?}: UDP said nothing, so nothing");
            assert_eq!(
                started.elapsed(),
                UPSTREAM_TIMEOUT,
                "{client:?}: the UDP hop runs to its own timeout, as it did before the race"
            );
        }
    }

    /// App-connector attributes on the self node (capability versions 143 and 150) add no DNS
    /// route: with each of them, every app domain is answered exactly as without, forwarded to
    /// the tailnet's resolver rather than routed to the app (Go conn25's `tailscale-app:<name>`
    /// route, `TestAppDNSRoutes` / `TestExtraDNSRoutesHook`). This client has no conn25, as Go's
    /// `ts_omit_conn25` build; the control-side half is
    /// `ts_control`'s `app_connector_attributes_change_nothing`.
    #[test]
    fn app_connector_attributes_add_no_dns_route() {
        let magicip = r#"{"name":"app1","domains":["example.com","*.wild.example.com"],"connectors":["tag:woo"],"mode":"magicip"}"#;
        let subnet = r#"{"name":"subnet-app","domains":["subnet.example.com"],"connectors":["tag:subnet-app"],"mode":"subnet"}"#;
        let attributes: [&[(&str, &[&str])]; 4] = [
            &[
                ("tailscale.com/app-connectors", &[magicip, subnet]),
                ("tailscale.com/app-connectors-experimental-ippools", &["{}"]),
            ],
            &[("tailscale.com/app-connectors-experimental", &[magicip])],
            &[("tailscale.com/app-connectors", &[subnet])],
            &[("tailscale.com/app-connectors", &[r#""bad""#])],
        ];

        let mut base = view_with_peer();
        base.cfg.resolvers = vec![udp("192.0.2.53:53")];
        base.cfg
            .routes
            .insert("corp.example".to_string(), vec![udp("192.0.2.54:53")]);
        base.self_node = Some(test_node());

        // A negative answer's SOA SERIAL is the time of the reply (`soa_serial`), so two replies
        // a second apart differ there alone. It is zeroed before the replies are compared.
        let summary = |view: &DnsView, buf: &[u8]| match decide(view, buf) {
            Some(Decision::Reply(mut reply)) => {
                if parse_header(&reply).2 == 0 && parse_soa(&reply).is_some() {
                    // The SOA is the last record, and SERIAL is 20 bytes from its end.
                    let serial = reply.len() - 20;
                    reply[serial..serial + 4].fill(0);
                }
                (Some(reply), vec![], false)
            }
            Some(Decision::Forward {
                upstreams,
                recursive,
                ..
            }) => (None, upstreams, recursive),
            None => panic!("no decision"),
        };
        let names: [&[&str]; 6] = [
            &["example", "com"],
            &["wild", "example", "com"],
            &["a", "wild", "example", "com"],
            &["subnet", "example", "com"],
            &["host", "corp", "example"],
            &["host", "user", "ts", "net"],
        ];
        for caps in attributes {
            let mut node = test_node();
            for (cap, values) in caps {
                node.cap_map.insert(
                    (*cap).to_string(),
                    values.iter().map(|v| (*v).to_string()).collect(),
                );
            }
            let mut view = base.clone();
            view.self_node = Some(node);
            for labels in names {
                for qtype in [1, 28, 65] {
                    let buf = build_query(0x501, labels, qtype, 1);
                    assert_eq!(
                        summary(&view, &buf),
                        summary(&base, &buf),
                        "{caps:?} {labels:?} {qtype}"
                    );
                }
            }
            let buf = build_query(0x502, &["example", "com"], 1, 1);
            assert_eq!(
                summary(&view, &buf).1,
                vec!["192.0.2.53:53".parse::<SocketAddr>().unwrap()],
                "forwarded to the tailnet's resolver"
            );
        }
    }

    /// An off-path injector must not be able to buy a TCP connection to a resolver with a datagram
    /// it forged. A `TC`-marked datagram from the wrong source, or one that does not echo the
    /// question we asked, is relayed to [`forward_walk`] exactly as before — which discards it — and
    /// costs no connection on the way.
    #[tokio::test]
    async fn a_forged_truncated_datagram_does_not_buy_a_tcp_connection() {
        let query = build_query(0x404, &["example", "com"], 1, 1);
        let upstream = upstream_addr(1);

        let retried = std::cell::Cell::new(false);
        let mut tcp_hop = || {
            retried.set(true);
            std::future::ready(None)
        };

        let mut from_elsewhere = upstream_response(&query, 0, 1, b"injected");
        from_elsewhere[2] |= 0x02; // TC
        let answer = race_udp_and_tcp(
            upstream,
            &query,
            ClientTransport::Udp,
            TcpRetry::Enabled,
            || std::future::ready(Some((upstream_addr(9), from_elsewhere.clone()))),
            &mut tcp_hop,
        )
        .await
        .expect("the datagram is still handed on for the walk to discard");
        assert!(
            !retried.get(),
            "a datagram from the wrong source must not be retried"
        );
        assert_eq!(answer.via, UpstreamTransport::Udp);

        let other_question = build_query(0x404, &["other", "example", "com"], 1, 1);
        let mut wrong_question = upstream_response(&other_question, 0, 1, b"injected");
        wrong_question[2] |= 0x02; // TC
        let answer = race_udp_and_tcp(
            upstream,
            &query,
            ClientTransport::Udp,
            TcpRetry::Enabled,
            || std::future::ready(Some((upstream, wrong_question.clone()))),
            &mut tcp_hop,
        )
        .await
        .expect("the datagram is still handed on for the walk to discard");
        assert!(
            !retried.get(),
            "a datagram answering another question must not be retried"
        );
        assert_eq!(answer.via, UpstreamTransport::Udp);
    }

    /// Where the TCP hop is already running — a TCP client's, which starts with the UDP hop — a
    /// forged datagram does not end the race either: it is not an answer, so the resolver's own
    /// TCP answer is what comes back.
    #[tokio::test]
    async fn a_forged_datagram_does_not_cut_short_a_running_tcp_hop() {
        let query = build_query(0x40E, &["example", "com"], 1, 1);
        let upstream = upstream_addr(1);
        let injected = upstream_response(&query, 0, 1, b"injected");
        let over_tcp = upstream_response(&query, 0, 1, b"the resolver over tcp");

        let answer = race_udp_and_tcp(
            upstream,
            &query,
            ClientTransport::Tcp,
            TcpRetry::Enabled,
            || std::future::ready(Some((upstream_addr(9), injected.clone()))),
            || std::future::ready(Some(over_tcp.clone())),
        )
        .await
        .expect("the TCP hop answered");

        assert_eq!(answer.resp, over_tcp);
        assert_eq!(answer.via, UpstreamTransport::Tcp);
    }

    /// The TCP hop gets the same scrutiny as the datagram, and for a reason the datagram check does
    /// not have: the hop that loses this race is **dropped**. A TCP message that does not echo the
    /// query is one `forward_walk` will discard, so letting it win takes the UDP answer down with
    /// it — the future is cancelled and the answer never arrives — and a query that resolves over
    /// UDP comes back SERVFAIL instead. Scored as a failed hop, the race stays with UDP.
    #[tokio::test(start_paused = true)]
    async fn a_mismatched_tcp_answer_leaves_the_race_to_the_udp_hop() {
        let query = build_query(0x410, &["example", "com"], 1, 1);
        let upstream = upstream_addr(1);
        let over_udp = upstream_response(&query, 0, 1, b"the resolver over udp");
        // A resolver answering a question we never asked, framed over the connection we opened for
        // this one: `response_matches_query` is what tells the two apart.
        let other_question = build_query(0x410, &["other", "example", "com"], 1, 1);
        let mismatched = upstream_response(&other_question, 0, 1, b"an answer to something else");

        // A TCP client races both hops from the start, so the mismatched message is ready while the
        // UDP hop is still in flight — the case where winning would cost the answer.
        let answer = race_udp_and_tcp(
            upstream,
            &query,
            ClientTransport::Tcp,
            TcpRetry::Enabled,
            async || {
                tokio::time::sleep(Duration::from_millis(100)).await;
                Some((upstream, over_udp.clone()))
            },
            || std::future::ready(Some(mismatched.clone())),
        )
        .await
        .expect("the UDP hop's answer must survive a mismatched TCP message");

        assert_eq!(
            answer.resp, over_udp,
            "the mismatched TCP message must not win a race the UDP hop was still running"
        );
        assert_eq!(answer.via, UpstreamTransport::Udp);

        // And with nothing else running, a mismatched message is no answer at all: the walk moves
        // on to the next resolver rather than relaying it.
        let answer = race_udp_and_tcp(
            upstream,
            &query,
            ClientTransport::Udp,
            TcpRetry::Enabled,
            || std::future::ready(None),
            || std::future::ready(Some(mismatched.clone())),
        )
        .await;

        assert!(
            answer.is_err(),
            "a failed UDP hop plus a mismatched TCP message is not an answer"
        );
    }

    /// The truncation retry has the same hole and the worst outcome of it: a truncated answer is a
    /// real answer being *held*, and a mismatched TCP reply that replaced it would lose it outright
    /// — the same loss a failed TCP retry is already careful not to cause.
    #[tokio::test]
    async fn a_mismatched_tcp_retry_relays_the_truncated_udp_answer() {
        let query = build_query(0x411, &["big", "example", "com"], 16, 1);
        let upstream = upstream_addr(1);
        let mut truncated = upstream_response(&query, 0, 1, b"the part that fit");
        truncated[2] |= 0x02; // TC
        // Same question, wrong transaction id: a stale answer to the previous query on a reused
        // connection is the everyday way to get one of these without an attacker.
        let mut stale = upstream_response(&query, 0, 40, &[0xAB; 600]);
        stale[0] ^= 0xFF;

        for client in BOTH_CLIENTS {
            let answer = race_udp_and_tcp(
                upstream,
                &query,
                client,
                TcpRetry::Enabled,
                || std::future::ready(Some((upstream, truncated.clone()))),
                || std::future::ready(Some(stale.clone())),
            )
            .await
            .expect("a mismatched retry must not lose the answer we already had");

            assert_eq!(
                answer.resp, truncated,
                "{client:?}: the truncated UDP answer is relayed, not the mismatched TCP message"
            );
            assert_eq!(answer.via, UpstreamTransport::Udp, "{client:?}");
        }
    }

    /// The other side of the fallback, in the shape of Go's `TestForwarderNetstackUpstream`, which
    /// bounds its elapsed time by `udpRaceTimeout`: a resolver whose UDP path works must be answered
    /// over UDP, inside [`UDP_RACE_TIMEOUT`], with no TCP hop started. The race would otherwise hide
    /// a broken UDP hop behind the right bytes arriving two seconds late over TCP — which is why the
    /// clock is checked, not only the bytes.
    #[tokio::test(start_paused = true)]
    async fn a_working_udp_hop_answers_inside_the_race_timeout_without_tcp() {
        let query = build_query(0x40F, &["example", "com"], 1, 1);
        let upstream = upstream_addr(1);
        let over_udp = upstream_response(&query, 0, 1, b"the resolver over udp");
        let started = tokio::time::Instant::now();

        let tcp_started = std::cell::Cell::new(false);
        let answer = race_udp_and_tcp(
            upstream,
            &query,
            ClientTransport::Udp,
            TcpRetry::Enabled,
            async || {
                // A round trip to a resolver that is up.
                tokio::time::sleep(Duration::from_millis(50)).await;
                Some((upstream, over_udp.clone()))
            },
            || {
                tcp_started.set(true);
                std::future::ready(Some(b"never wanted".to_vec()))
            },
        )
        .await
        .expect("the upstream answered");

        assert_eq!(answer.resp, over_udp);
        assert_eq!(answer.via, UpstreamTransport::Udp);
        assert!(
            started.elapsed() < UDP_RACE_TIMEOUT,
            "a working UDP path answers before TCP would ever be tried ({:?})",
            started.elapsed()
        );
        assert!(!tcp_started.get(), "and no TCP connection is opened");
    }

    /// A SERVFAIL or REFUSED over UDP is the resolver's complete answer (Go v1.106.0
    /// `net/dns/resolver/forwarder.go:775-783`). It ends the race at once and alone: a TCP hop is not
    /// started for a UDP client, and one that hangs or has already soft-failed changes nothing.
    #[tokio::test(start_paused = true)]
    async fn a_udp_soft_error_ends_the_race_without_waiting_for_tcp() {
        let query = build_query(0x412, &["example", "com"], 1, 1);
        let upstream = upstream_addr(1);
        for (rcode, other) in [
            (RCODE_SERVFAIL, RCODE_REFUSED),
            (RCODE_REFUSED, RCODE_SERVFAIL),
        ] {
            let soft = upstream_response(&query, rcode, 0, b"soft over udp");
            let soft_tcp = upstream_response(&query, other, 0, b"soft over tcp");
            for client in BOTH_CLIENTS {
                for (tcp_hangs, delay) in [
                    (true, Duration::from_millis(100)),
                    (false, Duration::from_millis(100)),
                    // After the head start of UDP, when TCP is under way.
                    (true, UDP_RACE_TIMEOUT + Duration::from_millis(100)),
                    (false, UDP_RACE_TIMEOUT + Duration::from_millis(100)),
                ] {
                    let started = tokio::time::Instant::now();
                    let dialled = std::cell::Cell::new(false);
                    let race = race_udp_and_tcp(
                        upstream,
                        &query,
                        client,
                        TcpRetry::Enabled,
                        async || {
                            tokio::time::sleep(delay).await;
                            Some((upstream, soft.clone()))
                        },
                        async || {
                            dialled.set(true);
                            if tcp_hangs {
                                std::future::pending::<()>().await;
                            }
                            Some(soft_tcp.clone())
                        },
                    );
                    let case =
                        format!("rcode {rcode}, {client:?}, tcp hangs: {tcp_hangs}, {delay:?}");
                    let failure = tokio::time::timeout(UPSTREAM_TIMEOUT, race)
                        .await
                        .unwrap_or_else(|_| panic!("the race waited for TCP: {case}"))
                        .expect_err("a soft error is not an answer");

                    assert_eq!(started.elapsed(), delay, "{case}");
                    let late = client == ClientTransport::Tcp || delay > UDP_RACE_TIMEOUT;
                    assert_eq!(dialled.get(), late, "{case}");
                    assert_eq!(failure.refused, rcode == RCODE_REFUSED, "{case}");
                    assert_eq!(
                        failure.soft.map(|soft| soft.resp),
                        Some(soft.clone()),
                        "{case}"
                    );
                }
            }
        }
    }

    /// A UDP hop that fails without a response leaves the TCP hop's soft error as the failure.
    #[tokio::test]
    async fn a_tcp_soft_error_is_the_failure_when_udp_brings_nothing() {
        let query = build_query(0x413, &["example", "com"], 1, 1);
        let upstream = upstream_addr(1);
        for (rcode, refused) in [(RCODE_SERVFAIL, false), (RCODE_REFUSED, true)] {
            let soft = upstream_response(&query, rcode, 0, b"soft over tcp");
            for client in BOTH_CLIENTS {
                let failure = race_udp_and_tcp(
                    upstream,
                    &query,
                    client,
                    TcpRetry::Enabled,
                    || std::future::ready(None),
                    || std::future::ready(Some(soft.clone())),
                )
                .await
                .expect_err("neither hop answered");
                assert_eq!(failure.refused, refused, "rcode {rcode}, {client:?}");
                assert_eq!(failure.soft.map(|soft| soft.resp), Some(soft.clone()));
            }
        }
    }

    /// The other hop is different: a SERVFAIL or REFUSED over TCP (Go's `sendTCP` returns it as
    /// an `rcodeResponseError`) leaves the race to the UDP hop, which is waited for rather than
    /// beaten by the soft error.
    #[tokio::test(start_paused = true)]
    async fn a_tcp_soft_error_leaves_the_race_to_the_udp_hop() {
        let query = build_query(0x414, &["example", "com"], 1, 1);
        let upstream = upstream_addr(1);
        let over_udp = upstream_response(&query, 0, 1, b"answered over udp");
        let soft = upstream_response(&query, RCODE_SERVFAIL, 0, b"servfail over tcp");

        // A TCP client races both hops from the start, so the TCP soft error is in while the UDP
        // hop is still in flight.
        let answer = race_udp_and_tcp(
            upstream,
            &query,
            ClientTransport::Tcp,
            TcpRetry::Enabled,
            async || {
                tokio::time::sleep(Duration::from_millis(100)).await;
                Some((upstream, over_udp.clone()))
            },
            || std::future::ready(Some(soft.clone())),
        )
        .await
        .expect("the UDP hop answered after the TCP hop soft-failed");

        assert_eq!(answer.resp, over_udp);
        assert_eq!(answer.via, UpstreamTransport::Udp);
    }

    /// A truncated answer held while TCP retries it is not given up for a soft error over TCP: Go's
    /// `send` finds the `truncatedResponseError` in the joined error and returns its bytes.
    #[tokio::test]
    async fn a_soft_tcp_retry_relays_the_truncated_udp_answer() {
        let query = build_query(0x415, &["big", "example", "com"], 16, 1);
        let upstream = upstream_addr(1);
        let mut truncated = upstream_response(&query, 0, 1, b"the part that fit");
        truncated[2] |= 0x02; // TC
        let soft = upstream_response(&query, RCODE_SERVFAIL, 0, b"servfail over tcp");

        for client in BOTH_CLIENTS {
            let answer = race_udp_and_tcp(
                upstream,
                &query,
                client,
                TcpRetry::Enabled,
                || std::future::ready(Some((upstream, truncated.clone()))),
                || std::future::ready(Some(soft.clone())),
            )
            .await
            .expect("a soft-failed retry must not lose the answer we already had");

            assert_eq!(answer.resp, truncated, "{client:?}");
            assert_eq!(answer.via, UpstreamTransport::Udp, "{client:?}");
        }
    }

    /// With the TCP hop switched off, a soft error over UDP is still a failure and not an answer —
    /// and no connection is opened to find a better one.
    #[tokio::test]
    async fn with_tcp_off_a_udp_soft_error_is_a_failure_and_opens_no_connection() {
        let query = build_query(0x416, &["example", "com"], 1, 1);
        let upstream = upstream_addr(1);
        let refused = upstream_response(&query, RCODE_REFUSED, 0, b"refused over udp");

        for client in BOTH_CLIENTS {
            let dialled = std::cell::Cell::new(false);
            let failure = race_udp_and_tcp(
                upstream,
                &query,
                client,
                TcpRetry::Disabled,
                || std::future::ready(Some((upstream, refused.clone()))),
                || {
                    dialled.set(true);
                    std::future::ready(None)
                },
            )
            .await
            .expect_err("a REFUSED is not an answer");

            assert!(!dialled.get(), "{client:?}: TCP is off");
            assert!(failure.refused, "{client:?}");
            assert_eq!(failure.soft.map(|soft| soft.resp), Some(refused.clone()));
        }
    }

    /// One scripted upstream for [`run_forward_walk_over_both_hops`]: its address, the datagram its
    /// UDP hop brings back, and the message its TCP hop brings back (`None` = nothing came back).
    type TwoHopUpstream = (SocketAddr, Option<Vec<u8>>, Option<Vec<u8>>);

    /// Run the real [`forward_walk`] over the real [`race_udp_and_tcp`] for a UDP client, with both
    /// hops of each upstream scripted. Returns the client's bytes and the upstreams asked.
    async fn run_forward_walk_over_both_hops(
        script: &[TwoHopUpstream],
        query: &[u8],
        fallback: Vec<u8>,
    ) -> (Vec<u8>, Vec<SocketAddr>) {
        let upstreams: Vec<SocketAddr> = script.iter().map(|(upstream, ..)| *upstream).collect();
        let asked = std::cell::RefCell::new(Vec::new());

        let response = forward_walk(
            &upstreams,
            query,
            fallback,
            ClientTransport::Udp,
            |upstream| {
                asked.borrow_mut().push(upstream);
                let (_, over_udp, over_tcp) = script
                    .iter()
                    .find(|(scripted, ..)| *scripted == upstream)
                    .cloned()
                    .expect("a scripted upstream");
                race_udp_and_tcp(
                    upstream,
                    query,
                    ClientTransport::Udp,
                    TcpRetry::Enabled,
                    move || std::future::ready(over_udp.map(|resp| (upstream, resp))),
                    move || std::future::ready(over_tcp),
                )
            },
        )
        .await;

        (response, asked.into_inner())
    }

    /// A resolver that soft-fails over UDP has answered, so the walk goes on to the next resolver
    /// and does not ask the first one again over TCP.
    #[tokio::test]
    async fn a_soft_error_over_udp_sends_the_walk_to_the_next_resolver() {
        let query = build_query(0x417, &["example", "com"], 1, 1);
        let (first, second) = (upstream_addr(1), upstream_addr(2));
        let from_second = upstream_response(&query, 0, 1, b"the second resolver");
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");

        for rcode in [RCODE_SERVFAIL, RCODE_REFUSED] {
            let (got, asked) = run_forward_walk_over_both_hops(
                &[
                    (
                        first,
                        Some(upstream_response(&query, rcode, 0, b"soft over udp")),
                        Some(upstream_response(&query, 0, 1, b"first over tcp")),
                    ),
                    (second, Some(from_second.clone()), None),
                ],
                &query,
                fallback.clone(),
            )
            .await;

            assert_eq!(got, from_second, "rcode {rcode}");
            assert_eq!(asked, vec![first, second], "rcode {rcode}");
        }
    }

    /// Only the UDP response counts toward "every upstream refused": what TCP would have said is
    /// never asked. A REFUSED and then a SERVFAIL is `fallback`, and a lone SERVFAIL is relayed.
    #[tokio::test]
    async fn the_udp_soft_error_alone_decides_what_is_relayed() {
        let query = build_query(0x418, &["example", "com"], 1, 1);
        let (first, second) = (upstream_addr(1), upstream_addr(2));
        let refused = upstream_response(&query, RCODE_REFUSED, 0, b"refused");
        let servfail = upstream_response(&query, RCODE_SERVFAIL, 0, b"servfail over udp");
        let fallback = upstream_response(&query, RCODE_SERVFAIL, 0, b"synthesized");
        let servfail_then_refused = (second, Some(servfail.clone()), Some(refused.clone()));

        let (got, _) = run_forward_walk_over_both_hops(
            &[(first, Some(refused), None), servfail_then_refused.clone()],
            &query,
            fallback.clone(),
        )
        .await;
        assert_eq!(got, fallback);

        let (got, _) =
            run_forward_walk_over_both_hops(&[servfail_then_refused], &query, fallback).await;
        assert_eq!(got, servfail);
    }

    /// The relay cap is a datagram bound, so the one path it must not chop is the one that never
    /// touches a datagram: fetched over the TCP hop, handed to a TCP client. Chopping there would
    /// hand the stub resolver the same truncated answer it retried over TCP to escape, and the name
    /// would still not resolve through this node.
    ///
    /// The same answer on its way to a **UDP** client is still cut to one datagram and marked `TC`
    /// — it has to fit the datagram it leaves in — which is what sends that client to
    /// `dns_over_tcp`, where it is served whole.
    #[test]
    fn a_tcp_fetched_answer_is_relayed_whole_to_a_tcp_client() {
        let query = build_edns_query(0x405, &["big", "example", "com"], 16, 1, u16::MAX);
        let mut big = query.clone();
        big[2] |= 0x80; // QR = 1
        big.resize(MAX_UPSTREAM_RESPONSE + 5000, 0xAB);

        let out = cap_response(
            &query,
            big.clone(),
            ClientTransport::Tcp,
            UpstreamTransport::Tcp,
        );
        assert_eq!(
            out, big,
            "TCP end to end: the whole answer, unchopped and unmarked"
        );

        let out = cap_response(&query, big, ClientTransport::Udp, UpstreamTransport::Tcp);
        assert_eq!(
            out.len(),
            MAX_UPSTREAM_RESPONSE,
            "the same answer still has to fit the datagram a UDP client is answered in"
        );
        assert_ne!(
            out[2] & 0x02,
            0,
            "and is marked truncated, which is what sends that client to the TCP responder"
        );
    }

    /// The TCP hop's framing, driven end to end over an in-memory stream: the query goes out under
    /// a two-byte big-endian length prefix (RFC 1035 §4.2.2) in ONE write, and the answer is read
    /// back out from under its own prefix. Framing is what a DNS-over-TCP resolver rejects a
    /// connection for, so it is checked against a reader rather than asserted about.
    #[tokio::test]
    async fn tcp_exchange_frames_the_query_and_reads_the_framed_answer() {
        let query = build_query(0x406, &["big", "example", "com"], 16, 1);
        let answer = upstream_response(&query, 0, 40, &[0xAB; 8000]);

        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let resolver = {
            let query = query.clone();
            let answer = answer.clone();
            tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                server.read_exact(&mut len_buf).await.unwrap();
                let len = usize::from(u16::from_be_bytes(len_buf));
                assert_eq!(len, query.len(), "the prefix declares the query's length");
                let mut got = vec![0u8; len];
                server.read_exact(&mut got).await.unwrap();
                assert_eq!(got, query, "and the query follows it verbatim");

                let mut framed = u16::try_from(answer.len()).unwrap().to_be_bytes().to_vec();
                framed.extend_from_slice(&answer);
                server.write_all(&framed).await.unwrap();
            })
        };

        let got = tcp_exchange(&mut client, &query)
            .await
            .expect("a well-framed answer is read back");
        resolver
            .await
            .expect("the resolver side saw a framed query");

        assert_eq!(
            got, answer,
            "the answer comes back whole — 8000 bytes no datagram here could have carried"
        );
    }

    /// The `TC` bit a truncated UDP answer sets is what sends a stub resolver to TCP (RFC 1035
    /// §4.2.1). Setting it *again* on the TCP answer sends that resolver straight back into another
    /// retry, so the client's advertised UDP payload size — a property of the datagram it would
    /// have been answered in, and one RFC 7766 §8 gives a TCP client no equivalent of — is applied
    /// only to a [`ClientTransport::Udp`] client. Same query, same answer, two transports.
    #[test]
    fn client_udp_limit_is_not_applied_to_a_tcp_client() {
        // No EDNS OPT record, so the client's limit is the classic 512 bytes.
        let query = build_query(0x310, &["example", "com"], 1, 1);
        let mut answer = query.clone();
        answer[2] |= 0x80; // make it a response (QR=1)
        answer.resize(900, 0xAB); // over 512, under MAX_UPSTREAM_RESPONSE: only the client limit bites

        let udp = cap_response(
            &query,
            answer.clone(),
            ClientTransport::Udp,
            UpstreamTransport::Udp,
        );
        assert_ne!(
            udp[2] & 0x02,
            0,
            "a UDP client that advertised 512 bytes is told the 900-byte answer is truncated"
        );
        assert_eq!(udp, truncated_response(&answer, None), "without records");

        let tcp = cap_response(&query, answer, ClientTransport::Tcp, UpstreamTransport::Udp);
        assert_eq!(
            tcp[2] & 0x02,
            0,
            "the same answer over TCP is NOT marked: the client already did the TCP retry"
        );
        assert_eq!(tcp.len(), 900, "and is relayed whole");
    }

    /// The relay cap is a different claim from the client's datagram size, and for an answer that
    /// crossed the UDP hop it holds on both client transports: when [`MAX_UPSTREAM_RESPONSE`] really
    /// did cut the message, `TC` says so. Handing a TCP client a chopped body with `TC` clear would
    /// be a malformed-but-"complete" answer.
    #[test]
    fn a_chopped_answer_is_marked_truncated_on_both_transports() {
        let query = build_edns_query(0x311, &["example", "com"], 1, 1, 4096);
        let mut big = query.clone();
        big[2] |= 0x80;
        big.resize(MAX_UPSTREAM_RESPONSE + 500, 0xAB);

        let out = cap_response(&query, big, ClientTransport::Tcp, UpstreamTransport::Udp);
        assert_eq!(out.len(), MAX_UPSTREAM_RESPONSE, "capped to one datagram");
        assert_ne!(
            out[2] & 0x02,
            0,
            "we really did chop the body, so TC is set for a TCP client too"
        );
    }

    #[test]
    fn cap_response_sets_tc_when_truncated() {
        // An oversize upstream answer is capped to a single datagram AND marked truncated (TC bit)
        // so the stub resolver retries over TCP rather than trusting a chopped message. The query
        // advertises a big EDNS buffer so only the relay cap can be what fires here.
        let query = build_edns_query(0x300, &["example", "com"], 1, 1, u16::MAX);
        let mut big = query.clone();
        big[2] |= 0x80; // make it a response (QR=1)
        big.resize(MAX_UPSTREAM_RESPONSE + 500, 0xAB);

        let out = cap_response(&query, big, ClientTransport::Udp, UpstreamTransport::Udp);
        assert_eq!(out.len(), MAX_UPSTREAM_RESPONSE, "capped to one datagram");
        assert_ne!(out[2] & 0x02, 0, "TC bit set on truncation");
    }

    #[test]
    fn cap_response_leaves_small_response_untouched() {
        // A response that fits both bounds is returned verbatim with no TC bit forced on.
        let query = build_query(0x301, &["example", "com"], 1, 1);
        let mut small = query.clone();
        small[2] |= 0x80;
        let before = small.clone();

        let out = cap_response(&query, small, ClientTransport::Udp, UpstreamTransport::Udp);
        assert_eq!(out, before, "small response unchanged");
        assert_eq!(out[2] & 0x02, 0, "TC bit not set when no truncation");
    }

    #[test]
    fn cap_is_a_relay_bound_not_the_read_bound() {
        // `forward_query` reads with `recv_from_bytes`, which issues `Recv { max_len: None }`, so
        // the netstack has already copied the whole datagram out before `cap_response` runs: the
        // cap bounds what we relay, not what we read or allocate. What bounds the read is the
        // netstack UDP socket's receive ring (`udp_buffer_size`, which `ts_runtime` leaves at the
        // `netcore` default) -- smoltcp drops a datagram larger than that ring at enqueue instead
        // of delivering it, and hands us everything up to and including the ring whole. The ring
        // being *wider* than the cap is what shows the two are different bounds: the read can put
        // more bytes in front of `cap_response` than the cap will relay.
        let ring = netstack::netcore::Config::default().udp_buffer_size;
        assert!(
            ring > MAX_UPSTREAM_RESPONSE,
            "the netstack udp receive ring ({ring}) no longer exceeds the relay cap \
             ({MAX_UPSTREAM_RESPONSE}): the cap would then be unreachable through this socket, and \
             the doc describing it as a relay bound the read can overrun is wrong"
        );

        // The largest answer the cap passes is relayed byte-for-byte. Ask with an EDNS buffer that
        // covers the whole datagram, so the client-limit check (the other half of `cap_response`)
        // is not what we are measuring.
        let query = build_edns_query(0x302, &["example", "com"], 1, 1, 4096);
        let mut largest = query.clone();
        largest[2] |= 0x80; // QR=1
        largest.resize(MAX_UPSTREAM_RESPONSE, 0xAB);
        let before = largest.clone();

        let out = cap_response(
            &query,
            largest,
            ClientTransport::Udp,
            UpstreamTransport::Udp,
        );
        assert_eq!(out, before, "an answer at the cap must be relayed verbatim");
        assert_eq!(
            out[2] & 0x02,
            0,
            "TC must not be set on a datagram that was never chopped"
        );
    }

    #[test]
    fn full_ring_datagram_is_chopped_and_marked_truncated() {
        // Upstream's bound is `const maxResponseBytes = 4095` (net/dns/resolver/tsdns.go @
        // 9ea7cba44591e0cd840c6c94d23274dd222059bf). `sendUDP` reads into `maxResponseBytes+1`
        // bytes exactly so a 4096-byte answer is detectable as "did not fit", then cuts it to 4095
        // and sets TC. Here the netstack's 4096-byte receive ring plays the part of Go's `+1`: a
        // full-ring datagram is the one deliverable size the cap does not pass, and it must come
        // back with the same shape a Go forwarder would have produced. With the cap at 4096 this
        // datagram was relayed whole with TC clear, while a Go client on the same tailnet answering
        // the same query returned 4095 bytes marked truncated.
        let ring = netstack::netcore::Config::default().udp_buffer_size;
        let query = build_edns_query(0x303, &["example", "com"], 1, 1, 4096);
        let mut full_ring = query.clone();
        full_ring[2] |= 0x80; // QR=1
        full_ring.resize(ring, 0xAB);

        let out = cap_response(
            &query,
            full_ring,
            ClientTransport::Udp,
            UpstreamTransport::Udp,
        );
        assert_eq!(
            out.len(),
            4095,
            "a full-ring answer must be cut to upstream's maxResponseBytes"
        );
        assert_ne!(out[2] & 0x02, 0, "TC bit set on the chopped answer");
    }

    #[test]
    fn forwarded_reply_over_512_is_truncated_for_a_plain_query() {
        // A query with no EDNS OPT record is limited to 512 bytes (RFC 1035), so a 900-byte
        // forwarded reply -- well under the 4095 relay cap -- must come back truncated.
        let query = build_query(0x400, &["example", "com"], 1, 1);
        let mut reply = query.clone();
        reply[2] |= 0x80; // QR=1
        reply.resize(900, 0xAB);

        let out = cap_response(
            &query,
            reply.clone(),
            ClientTransport::Udp,
            UpstreamTransport::Udp,
        );

        assert_minimal_truncated(&out, &reply, false);
    }

    #[test]
    fn forwarded_reply_under_advertised_edns_size_leaves_tc_clear() {
        // The same 900-byte reply, but the client advertised a 4096-byte EDNS buffer: it fits, so
        // TC must stay clear and the datagram must be relayed byte-for-byte.
        let query = build_edns_query(0x401, &["example", "com"], 1, 1, 4096);
        let mut reply = query.clone();
        reply[2] |= 0x80; // QR=1
        reply.resize(900, 0xAB);
        let before = reply.clone();

        let out = cap_response(&query, reply, ClientTransport::Udp, UpstreamTransport::Udp);

        assert_eq!(
            out, before,
            "a reply within the advertised buffer is verbatim"
        );
        assert_eq!(out[2] & 0x02, 0, "TC must stay clear");
    }

    /// Go's `findOPTRecord` accepts an OPT record only in the final 11 bytes of the message, with a
    /// root NAME, EDNS version 0 and `RDLEN == 0`; anything else is "no EDNS", i.e. the 512-byte
    /// RFC 1035 limit. Every rejection below is a case where a laxer reader would honour a large
    /// advertised buffer and leave `TC` clear on an answer a Go node marks truncated.
    #[test]
    fn client_udp_limit_reads_the_opt_record() {
        // No OPT record => the RFC 1035 512-byte limit.
        let plain = build_query(0x402, &["example", "com"], 1, 1);
        assert_eq!(client_udp_limit(&plain), NO_EDNS_UDP_LIMIT);

        // An OPT record's CLASS field carries the advertised size.
        let edns = build_edns_query(0x403, &["example", "com"], 1, 1, 1232);
        assert_eq!(client_udp_limit(&edns), 1232);

        // A value below 512 is treated as 512 (RFC 6891 6.2.3).
        let tiny = build_edns_query(0x404, &["example", "com"], 1, 1, 64);
        assert_eq!(client_udp_limit(&tiny), 512);

        // An OPT record that is not the last record in the message is not read at all: upstream
        // only ever looks at the final 11 bytes.
        let mut trailing_rr = build_edns_query(0x405, &["example", "com"], 1, 1, 2048);
        // A 1-byte-RDATA TXT (type 16) record for the root name, appended after the OPT.
        trailing_rr.extend_from_slice(&[0, 0, 16, 0, 1, 0, 0, 0, 0, 0, 1, 0]);
        trailing_rr[11] = 2; // ARCOUNT = 2
        assert_eq!(client_udp_limit(&trailing_rr), NO_EDNS_UDP_LIMIT);

        // An OPT record carrying options — a DNS cookie, EDNS Client Subnet — has RDLEN != 0 and is
        // rejected. This is the common case, not a corner: stub resolvers send cookies routinely.
        let cookie =
            build_edns_query_with_option(0x406, &["example", "com"], 1, 1, 4096, 10, &[0; 8]);
        assert_eq!(client_udp_limit(&cookie), NO_EDNS_UDP_LIMIT);

        // An unknown EDNS version is left alone rather than guessed at.
        let mut future_version = build_edns_query(0x407, &["example", "com"], 1, 1, 4096);
        let ttl_at = future_version.len() - 6; // TTL = extended RCODE (1) | VERSION (1) | flags (2)
        future_version[ttl_at + 1] = 1; // EDNS version 1
        assert_eq!(client_udp_limit(&future_version), NO_EDNS_UDP_LIMIT);

        // A non-root OPT NAME is rejected.
        let mut named = build_edns_query(0x408, &["example", "com"], 1, 1, 4096);
        let name_at = named.len() - 11;
        named[name_at] = 0xC0; // a compression pointer where the root label must be
        assert_eq!(client_udp_limit(&named), NO_EDNS_UDP_LIMIT);

        // ARCOUNT == 0 means there is no additional section to hold an OPT, whatever the trailing
        // bytes happen to look like.
        let mut no_ar = build_edns_query(0x409, &["example", "com"], 1, 1, 4096);
        no_ar[11] = 0;
        assert_eq!(client_udp_limit(&no_ar), NO_EDNS_UDP_LIMIT);

        // A truncated message falls back to the conservative limit, never a larger one.
        let mut chopped = build_edns_query(0x40A, &["example", "com"], 1, 1, 4096);
        chopped.truncate(chopped.len() - 8);
        assert_eq!(client_udp_limit(&chopped), NO_EDNS_UDP_LIMIT);
    }

    /// The whole point of the narrow OPT reader, end to end: a stub resolver that advertises 4096
    /// **and** sends a DNS cookie is capped at 512, so the 900-byte forwarded reply comes back with
    /// `TC` set. A reader that walked the additional section properly would honour the 4096 and
    /// leave `TC` clear — which is the answer no Go node on the tailnet would have produced.
    #[test]
    fn an_opt_record_carrying_options_is_not_honoured() {
        let query =
            build_edns_query_with_option(0x40B, &["example", "com"], 1, 1, 4096, 10, &[0; 8]);
        let mut reply = query.clone();
        reply[2] |= 0x80; // QR=1
        reply.resize(900, 0xAB);

        let out = cap_response(&query, reply, ClientTransport::Udp, UpstreamTransport::Udp);
        assert_ne!(
            out[2] & 0x02,
            0,
            "an OPT record with options is no EDNS at all upstream: the 512-byte limit applies"
        );
    }

    /// The query has a cookie, so the limit is 512 bytes. The short answer still has the OPT
    /// record of the response (RFC 6891 §7), and has none if the response has none.
    #[test]
    fn a_query_with_an_edns_option_gets_the_opt_record_back() {
        let query = build_edns_query_with_option(0x1234, &["example"], 48, 1, 4096, 10, &[7; 8]);
        for opt in [true, false] {
            let big = dnskey_response(4, 200, opt);
            assert!((513..4096).contains(&big.len()));
            let (client, via) = (ClientTransport::Udp, UpstreamTransport::Udp);
            for out in [
                cap_response(&query, big.clone(), client, via),
                cap_doh_response(&query, big.clone(), client),
            ] {
                assert_minimal_truncated(&out, &big, opt);
            }
        }
    }

    #[test]
    fn response_matches_query_rejects_mismatched_question() {
        // id + QR match but the echoed question differs (different QNAME) => rejected. This guards
        // against an off-path injector that guesses the id but answers a different question.
        let query = build_query(0x1234, &["a", "com"], 1, 1);

        let mut wrong_question = build_query(0x1234, &["b", "com"], 1, 1);
        wrong_question[2] |= 0x80; // QR=1, same id
        assert!(
            !response_matches_query(&query, &wrong_question),
            "different QNAME must be rejected"
        );

        // A different QTYPE with the same name is also rejected.
        let mut wrong_qtype = build_query(0x1234, &["a", "com"], 28, 1);
        wrong_qtype[2] |= 0x80;
        assert!(
            !response_matches_query(&query, &wrong_qtype),
            "different QTYPE must be rejected"
        );

        // The exact echoed question with QR=1 is accepted.
        let mut good = query.clone();
        good[2] |= 0x80;
        assert!(
            response_matches_query(&query, &good),
            "matching question accepted"
        );
    }

    #[test]
    fn response_matches_query_accepts_compressed_and_recased_question() {
        // A query whose QNAME uses a forward compression pointer ("host" then a pointer to "ts"
        // after QCLASS). `decode_query` accepts it as Go does, so it can reach the forwarder; the
        // upstream's echo of it, or of the same question re-encoded uncompressed in another case,
        // must match. Go matches by transaction id only (net/dns/resolver/forwarder.go getTxID).
        let query: Vec<u8> = vec![
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, b'h',
            b'o', b's', b't', 0xC0, 0x17, 0x00, 0x01, 0x00, 0x01, 0x02, b't', b's', 0x00,
        ];
        assert!(
            decode_query(&query).is_ok(),
            "the query reaches the forwarder"
        );

        let mut echoed = query.clone();
        echoed[2] |= 0x80;
        assert!(
            response_matches_query(&query, &echoed),
            "a verbatim echo of a compressed question must match"
        );

        let mut recased = build_query(0x0001, &["HOST", "Ts"], 1, 1);
        recased[2] |= 0x80;
        assert!(
            response_matches_query(&query, &recased),
            "the same question, uncompressed and in another case, must match"
        );

        let mut other = build_query(0x0001, &["host", "tt"], 1, 1);
        other[2] |= 0x80;
        assert!(
            !response_matches_query(&query, &other),
            "a different name must still be rejected"
        );
        let mut other_class = build_query(0x0001, &["host", "ts"], 1, 3);
        other_class[2] |= 0x80;
        assert!(
            !response_matches_query(&query, &other_class),
            "a different QCLASS must still be rejected"
        );
    }

    #[test]
    fn suffix_matches_handles_boundaries_and_empty() {
        // Exact and label-boundary matches.
        assert!(suffix_matches("corp", "corp"));
        assert!(suffix_matches("a.corp", "corp"));
        assert!(suffix_matches("a.b.corp", "corp"));
        // Not a label boundary.
        assert!(!suffix_matches("acorp", "corp"));
        // Empty suffix never matches (defense-in-depth against `ends_with("")`).
        assert!(!suffix_matches("anything.example", ""));
        assert!(!suffix_matches("", ""));
    }

    #[test]
    fn empty_search_domain_does_not_capture_everything() {
        // Defense-in-depth: an empty search domain must NOT make every name look like a tailnet
        // name (which would fail-close legitimate recursive queries / mis-route). With an empty
        // suffix present alongside a real resolver, an off-tailnet name still forwards.
        let mut view = view_with_routes(
            std::collections::BTreeMap::new(),
            vec![udp("8.8.8.8:53")],
            vec![],
        );
        view.cfg.search_domains = vec![String::new()];
        let buf = build_query(0x400, &["example", "com"], 1, 1);

        match decide(&view, &buf).expect("decides") {
            Decision::Forward { upstreams, .. } => {
                assert_eq!(upstreams, vec!["8.8.8.8:53".parse().unwrap()]);
            }
            Decision::Reply(_) => {
                panic!("empty search domain must not treat every name as tailnet")
            }
        }
    }

    #[test]
    fn empty_route_suffix_does_not_capture_everything() {
        // Defense-in-depth: an empty route suffix must not match every name (which would route all
        // queries to that route's upstreams). With an empty-suffix route present, an unrelated name
        // still falls through to the global resolver.
        let mut routes = std::collections::BTreeMap::new();
        routes.insert(String::new(), vec![udp("10.9.9.9:53")]);
        let view = view_with_routes(routes, vec![udp("8.8.8.8:53")], vec![]);
        let buf = build_query(0x401, &["example", "com"], 1, 1);

        match decide(&view, &buf).expect("decides") {
            Decision::Forward { upstreams, .. } => {
                assert_eq!(
                    upstreams,
                    vec!["8.8.8.8:53".parse().unwrap()],
                    "empty route suffix must not capture; falls through to global"
                );
            }
            Decision::Reply(_) => panic!("expected forward to global resolver"),
        }
    }

    fn udp_exit(addr: &str) -> DnsResolver {
        DnsResolver {
            transport: ts_control::ResolverTransport::Udp(addr.parse().unwrap()),
            use_with_exit_node: true,
        }
    }

    #[test]
    fn recursive_forward_is_flagged_route_forward_is_not() {
        // A recursive (global/fallback) forward sets `recursive = true` (eligible for DoH
        // delegation); a deliberately-configured split-DNS route sets `recursive = false`.
        let mut routes = std::collections::BTreeMap::new();
        routes.insert("corp.example".to_string(), vec![udp("10.0.0.53:53")]);
        let view = view_with_routes(routes, vec![udp("8.8.8.8:53")], vec![]);

        let routed = build_query(0x500, &["api", "corp", "example"], 1, 1);
        match decide(&view, &routed).expect("decides") {
            Decision::Forward { recursive, .. } => {
                assert!(!recursive, "split-DNS route is not a recursive forward")
            }
            Decision::Reply(_) => panic!("expected route forward"),
        }

        let global = build_query(0x501, &["example", "com"], 1, 1);
        match decide(&view, &global).expect("decides") {
            Decision::Forward { recursive, .. } => {
                assert!(recursive, "unrouted name is a recursive forward")
            }
            Decision::Reply(_) => panic!("expected recursive forward"),
        }
    }

    #[test]
    fn recursive_plan_keeps_udp_without_exit_node() {
        // No active exit node: a recursive forward stays on its default UDP upstreams.
        let view = view_with_routes(
            std::collections::BTreeMap::new(),
            vec![udp("8.8.8.8:53")],
            vec![],
        );
        let default = vec!["8.8.8.8:53".parse().unwrap()];
        assert_eq!(
            recursive_plan(&view, default.clone()),
            RecursivePlan::Udp(default)
        );
    }

    #[test]
    fn recursive_plan_delegates_to_doh_with_exit_node() {
        // Exit node active, no kept-local resolvers: recursive queries delegate to the exit node's
        // DoH endpoint so resolution egresses from the exit node, not this host.
        let mut view = view_with_routes(
            std::collections::BTreeMap::new(),
            vec![udp("8.8.8.8:53")],
            vec![],
        );
        let doh: SocketAddr = "100.64.0.5:8080".parse().unwrap();
        view.exit_doh = Some(doh);
        view.exit_proxies_dns = true;
        assert_eq!(
            recursive_plan(&view, vec!["8.8.8.8:53".parse().unwrap()]),
            RecursivePlan::Doh(doh)
        );
    }

    // Go v1.106.0 ipn/ipnlocal/node_backend.go:1674-1690: an exit node that proxies DNS is the
    // default resolver even when control sends no resolver of its own. Without it the name has
    // nowhere to go and is a SERVFAIL.
    #[test]
    fn exit_node_doh_is_the_default_resolver_without_configured_resolvers() {
        let mut view = view_with_routes(std::collections::BTreeMap::new(), vec![], vec![]);
        let global = build_query(0x502, &["example", "com"], 1, 1);
        assert!(
            matches!(decide(&view, &global), Some(Decision::Reply(_))),
            "no resolver and no exit node: nothing to forward to"
        );

        let doh: SocketAddr = "100.64.0.5:8080".parse().unwrap();
        view.exit_doh = Some(doh);
        view.exit_proxies_dns = true;
        match decide(&view, &global).expect("decides") {
            Decision::Forward {
                upstreams,
                recursive,
                ..
            } => {
                assert!(recursive);
                assert_eq!(
                    forward_plan(&view, upstreams, recursive),
                    RecursivePlan::Doh(doh)
                );
            }
            Decision::Reply(_) => panic!("expected a forward to the exit node"),
        }
    }

    #[test]
    fn recursive_plan_keeps_use_with_exit_node_resolvers_local() {
        // Even with an exit node active, resolvers flagged `use_with_exit_node` stay local (Go keeps
        // UseWithExitNode resolvers). The plan forwards to those over UDP, never delegating to DoH.
        let mut view = view_with_routes(
            std::collections::BTreeMap::new(),
            vec![udp_exit("10.0.0.53:53"), udp("8.8.8.8:53")],
            vec![],
        );
        view.exit_doh = Some("100.64.0.5:8080".parse().unwrap());
        view.exit_proxies_dns = true;
        // The default upstreams the caller computed are irrelevant when kept-local resolvers exist;
        // the plan must use the kept-local ones.
        assert_eq!(
            recursive_plan(&view, vec!["8.8.8.8:53".parse().unwrap()]),
            RecursivePlan::Udp(vec!["10.0.0.53:53".parse().unwrap()])
        );
    }

    // --- SOA on authoritative negative answers (RFC 2308) -----------------------------------

    /// Read an uncompressed name at `off`, returning it dotted and the offset just past it.
    fn read_name(resp: &[u8], mut off: usize) -> (String, usize) {
        let mut labels: Vec<String> = Vec::new();
        loop {
            let len = resp[off] as usize;
            assert_eq!(len & 0xC0, 0, "no compression pointer expected here");
            off += 1;
            if len == 0 {
                break;
            }
            labels.push(String::from_utf8(resp[off..off + len].to_vec()).expect("ascii label"));
            off += len;
        }
        (labels.join("."), off)
    }

    /// The number of records in a response's authority section (NSCOUNT).
    fn nscount(resp: &[u8]) -> u16 {
        u16::from_be_bytes([resp[8], resp[9]])
    }

    /// Walk an answer-less response to its authority section and read the SOA there, returning
    /// `(zone, record TTL, SERIAL, MINIMUM)`. `None` when the authority section is empty.
    ///
    /// Also asserts the record's shape as it goes: TYPE=SOA, CLASS=IN, and MNAME/RNAME both equal
    /// the owner name (the placeholders Go writes).
    fn parse_soa(resp: &[u8]) -> Option<(String, u32, u32, u32)> {
        let (.., ancount) = parse_header(resp);
        assert_eq!(ancount, 0, "parse_soa only walks answer-less responses");
        if nscount(resp) == 0 {
            return None;
        }
        assert_eq!(nscount(resp), 1, "at most one SOA");

        // Question: QNAME then QTYPE + QCLASS.
        let (_, off) = read_name(resp, 12);
        // Authority record: NAME, TYPE, CLASS, TTL, RDLENGTH, RDATA.
        let (zone, off) = read_name(resp, off + 4);
        let u16_at = |at: usize| u16::from_be_bytes([resp[at], resp[at + 1]]);
        let u32_at = |at: usize| u32::from_be_bytes(resp[at..at + 4].try_into().unwrap());
        assert_eq!(u16_at(off), 6, "TYPE = SOA");
        assert_eq!(u16_at(off + 2), 1, "CLASS = IN");
        let ttl = u32_at(off + 4);
        let rdlength = u16_at(off + 8) as usize;

        // RDATA: MNAME, RNAME, SERIAL, REFRESH, RETRY, EXPIRE, MINIMUM.
        let rdata_start = off + 10;
        let (mname, off) = read_name(resp, rdata_start);
        let (rname, off) = read_name(resp, off);
        assert_eq!(mname, zone, "MNAME is the zone (placeholder)");
        assert_eq!(rname, zone, "RNAME is the zone (placeholder)");
        let serial = u32_at(off);
        let minimum = u32_at(off + 16);
        assert_eq!(
            off + 20 - rdata_start,
            rdlength,
            "RDLENGTH covers exactly the SOA fields"
        );
        assert_eq!(resp.len(), off + 20, "the SOA is the last record");
        Some((zone, ttl, serial, minimum))
    }

    /// Roughly-now, for asserting the SOA SERIAL is a unix timestamp rather than a constant.
    fn now_unix() -> u32 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after the epoch")
            .as_secs() as u32
    }

    /// An NXDOMAIN for a name under a tailnet search domain is authoritative, so it carries that
    /// search domain's SOA with the 10-second negative TTL. Without it a downstream cache picks its
    /// own (much longer) negative lifetime and a node renamed to that name stays unresolvable.
    #[test]
    fn nxdomain_for_tailnet_name_carries_the_search_domain_soa() {
        let view = view_with_peer();
        let buf = build_query(0x1111, &["nope", "user", "ts", "net"], 1, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 3, "NXDOMAIN");
        assert_eq!(ancount, 0);

        let (zone, ttl, serial, minimum) =
            parse_soa(&resp).expect("an SOA in the authority section");
        assert_eq!(zone, "user.ts.net", "the search domain containing the name");
        assert_eq!(ttl, 10, "negative TTL");
        assert_eq!(minimum, 10, "MINIMUM also bounds negative caching");
        // The serial is the response time in unix seconds, not a fixed placeholder.
        assert!(
            serial.abs_diff(now_unix()) < 60,
            "SERIAL should be about now, got {serial}"
        );
    }

    /// A NODATA — the name exists but we hold no address of the queried family, which is what an
    /// AAAA query for a peer becomes with the IPv6 gate off — is negative too, and takes the SOA.
    #[test]
    fn nodata_aaaa_for_known_peer_carries_the_soa() {
        let view = view_with_peer();
        assert!(!view.tailnet_ipv6, "default gate is off");
        let buf = build_query(0x2222, &["host", "user", "ts", "net"], 28, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 0, "NoError (NODATA)");
        assert_eq!(ancount, 0);
        let (zone, ttl, _, minimum) = parse_soa(&resp).expect("an SOA in the authority section");
        assert_eq!(zone, "user.ts.net");
        assert_eq!((ttl, minimum), (10, 10));
    }

    /// A reverse query for an unmatched IP in the tailnet CGNAT range is authoritatively absent, so
    /// it carries the SOA of the reverse zone that covers it — the same per-/16 `in-addr.arpa`
    /// chunk real tailscaled advertises, not the search domain.
    #[test]
    fn cgnat_reverse_miss_carries_the_reverse_zone_soa() {
        let view = view_with_peer();
        // Reverse name for an unclaimed 100.64.0.0/10 address, least-significant octet first.
        let buf = build_query(0x3333, &["9", "0", "64", "100", "in-addr", "arpa"], 12, 1);

        let resp = answer(&view, &buf).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!(rcode, 3, "NXDOMAIN");
        assert_eq!(ancount, 0);
        let (zone, ttl, _, minimum) = parse_soa(&resp).expect("an SOA in the authority section");
        assert_eq!(zone, "64.100.in-addr.arpa", "the CGNAT reverse zone");
        assert_eq!((ttl, minimum), (10, 10));
    }

    /// The exotic-qtype path re-applies the CGNAT reverse guard, and its NXDOMAIN is just as
    /// authoritative — so it carries the same reverse-zone SOA the PTR arm does.
    #[test]
    fn exotic_qtype_cgnat_reverse_nxdomain_carries_the_soa() {
        let view = view_with_peer();
        // TXT (16) for a CGNAT reverse name.
        let buf = build_query(0x4444, &["9", "0", "64", "100", "in-addr", "arpa"], 16, 1);

        let resp = answer(&view, &buf).expect("answers");
        assert_eq!(parse_header(&resp).1, 3, "NXDOMAIN");
        let (zone, ..) = parse_soa(&resp).expect("an SOA in the authority section");
        assert_eq!(zone, "64.100.in-addr.arpa");
    }

    /// A negative split-DNS route (a route with no resolvers) is Go's `localDomains` verbatim: the
    /// NXDOMAIN it produces is authoritative and names the route's own suffix as its zone.
    #[test]
    fn negative_route_nxdomain_carries_the_route_zone_soa() {
        let mut routes = std::collections::BTreeMap::new();
        routes.insert("corp.example".to_string(), vec![]);
        let view = view_with_routes(routes, vec![], vec![]);
        let buf = build_query(0x5555, &["intranet", "corp", "example"], 1, 1);

        let resp = answer(&view, &buf).expect("answers");
        assert_eq!(parse_header(&resp).1, 3, "NXDOMAIN");
        let (zone, ttl, _, minimum) = parse_soa(&resp).expect("an SOA in the authority section");
        assert_eq!(zone, "corp.example");
        assert_eq!((ttl, minimum), (10, 10));
    }

    /// Answers we are NOT authoritative for carry no SOA: a SERVFAIL is a soft failure with nothing
    /// to cache, for an `ip6.arpa` name outside the tailnet's range too.
    #[test]
    fn non_authoritative_negative_answers_carry_no_soa() {
        let view = view_with_peer();

        // Off-tailnet name, no upstream configured => SERVFAIL.
        let servfail =
            answer(&view, &build_query(0x6, &["example", "com"], 1, 1)).expect("answers");
        assert_eq!(parse_header(&servfail).1, 2, "ServFail");
        assert_eq!(nscount(&servfail), 0, "SERVFAIL carries no SOA");

        // An ip6.arpa reverse name outside the tailnet's range.
        let ip6 = answer(&view, &reverse_query(&ip6_arpa("2001:db8::1"), 12, 1)).expect("answers");
        assert_eq!(parse_header(&ip6).1, 2, "ServFail");
        assert_eq!(nscount(&ip6), 0, "SERVFAIL carries no SOA");

        // DNS not accepted => REFUSED, which asserts nothing about the name.
        let mut off = view_with_peer();
        off.accept_dns = false;
        let refused = answer(
            &off,
            &build_query(0x8, &["host", "user", "ts", "net"], 1, 1),
        )
        .expect("answers");
        assert_eq!(parse_header(&refused).1, 5, "Refused");
        assert_eq!(nscount(&refused), 0, "REFUSED carries no SOA");
    }

    /// A NODATA for a type we simply do not serve on a name we do (TXT on a tailnet name) carries
    /// no SOA: Go sets `SOAZone` on a no-data answer only for an A/AAAA/ALL question.
    #[test]
    fn nodata_for_an_unserved_qtype_carries_no_soa() {
        let view = view_with_peer();
        let resp = answer(
            &view,
            &build_query(0x9, &["host", "user", "ts", "net"], 16, 1),
        )
        .expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!((rcode, ancount), (0, 0), "NODATA");
        assert_eq!(nscount(&resp), 0);
    }

    /// A positive answer has an empty authority section and a 5-second TTL. The short TTL is the
    /// positive half of the same argument: the netmap is local and in-memory, so a re-query is
    /// nearly free, while a downstream cache would otherwise hide a node rename for the full TTL.
    #[test]
    fn positive_answer_has_ttl_5_and_no_authority_section() {
        let view = view_with_peer();
        let resp = answer(
            &view,
            &build_query(0xA, &["host", "user", "ts", "net"], 1, 1),
        )
        .expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!((rcode, ancount), (0, 1), "one A record");
        assert_eq!(nscount(&resp), 0, "a positive answer claims no zone");
        // The single A record's tail is TTL, RDLENGTH, RDATA.
        let ttl_at = resp.len() - 10;
        let ttl = u32::from_be_bytes(resp[ttl_at..ttl_at + 4].try_into().unwrap());
        assert_eq!(ttl, 5, "positive TTL");
    }

    /// An authoritative negative answer with its SOA attached must still fit the classic 512-byte
    /// UDP limit, so the client-limit check leaves TC clear on it for a client that advertised no
    /// EDNS buffer.
    #[test]
    fn nxdomain_with_soa_stays_within_the_client_udp_limit() {
        let view = view_with_peer();
        let long = "a".repeat(63);
        let buf = build_query(0xB, &[&long, "user", "ts", "net"], 1, 1);

        let resp = answer(&view, &buf).expect("answers");
        assert_eq!(nscount(&resp), 1, "the SOA fits beside this question");
        assert!(resp.len() <= 512, "still one classic UDP datagram");

        let marked = check_response_size_and_set_tc(&buf, resp.clone(), ClientTransport::Udp);
        assert_eq!(marked, resp, "nothing to mark: an authoritative reply fits");
        assert_eq!(
            u16::from_be_bytes([marked[2], marked[3]]) & 0x0200,
            0,
            "TC must stay clear"
        );
    }

    /// When the zone is so long that the NXDOMAIN + SOA exceeds 512 bytes, `decide` keeps the SOA
    /// (Go v1.106.0 `marshalResponse` does not truncate local answers at 512 bytes). A TCP client
    /// receives the full reply with TC clear, while a UDP client without EDNS gets a truncated one
    /// from `check_response_size_and_set_tc` so it retries over TCP.
    #[test]
    fn an_soa_over_512_is_kept_for_tcp_and_marked_tc_for_udp() {
        let long = "a".repeat(63);
        let zone = [long.as_str(), long.as_str(), long.as_str()].join(".");
        let mut view = view_with_peer();
        view.cfg.search_domains = vec![zone.clone()];
        view.self_node = Some(self_node_in(&zone));

        let buf = build_query(0xC, &["x", &long, &long, &long], 1, 1);
        let resp = answer(&view, &buf).expect("answers");

        assert_eq!(parse_header(&resp).1, 3, "NXDOMAIN");
        assert_eq!(nscount(&resp), 1, "SOA is kept in the un-capped reply");
        assert!(
            resp.len() > 512,
            "response exceeds classic 512-byte UDP limit"
        );
        let tcp = check_response_size_and_set_tc(&buf, resp.clone(), ClientTransport::Tcp);
        assert_eq!(
            u16::from_be_bytes([tcp[2], tcp[3]]) & 0x0200,
            0,
            "TCP client gets full NXDOMAIN+SOA with TC clear"
        );
        let udp = check_response_size_and_set_tc(&buf, resp.clone(), ClientTransport::Udp);
        assert_minimal_truncated(&udp, &resp, false);
    }

    /// The zone is the *longest* authoritative suffix containing the name, so a name under a
    /// sub-zone gets the sub-zone's SOA rather than the shorter search domain's.
    #[test]
    fn the_longest_authoritative_zone_wins() {
        let mut routes = std::collections::BTreeMap::new();
        routes.insert("sub.user.ts.net".to_string(), vec![]);
        let mut view = view_with_routes(routes, vec![], vec![]);
        view.cfg.search_domains = vec!["user.ts.net".to_string()];

        let buf = build_query(0xD, &["nope", "sub", "user", "ts", "net"], 1, 1);
        let resp = answer(&view, &buf).expect("answers");
        assert_eq!(parse_header(&resp).1, 3, "NXDOMAIN");
        let (zone, ..) = parse_soa(&resp).expect("an SOA in the authority section");
        assert_eq!(zone, "sub.user.ts.net");
    }

    /// A name we resolved only by search-domain qualification (a short name like `host`) is not
    /// itself inside a zone we serve, so its negative answer names no zone — matching Go, whose
    /// `authoritativeZoneFor` is given the query name as asked.
    #[test]
    fn a_short_name_outside_every_zone_gets_no_soa() {
        let mut view = view_with_peer();
        view.tailnet_ipv6 = false;
        // `host` resolves to the peer via search-domain qualification, and with IPv6 off the AAAA
        // is a NODATA — but `host` sits under no zone we serve.
        let resp = answer(&view, &build_query(0xE, &["host"], 28, 1)).expect("answers");
        let (_, rcode, ancount) = parse_header(&resp);
        assert_eq!((rcode, ancount), (0, 0), "NODATA");
        assert_eq!(nscount(&resp), 0, "no zone contains a single-label name");
    }

    // ---- S6: Bonjour browse names (_dns-sd._udp.*) ----

    #[test]
    fn bonjour_browse_names_return_local_nxdomain_and_never_forward() {
        let mut routes = std::collections::BTreeMap::new();
        routes.insert("example.org".to_string(), vec![udp("192.0.2.53:53")]);
        let view = view_with_routes(routes, vec![udp("192.0.2.54:53")], vec![]);

        // Go v1.106.0 net/dns/resolver/tsdns_test.go:1232-1251 + forwarder_test.go:2165-2203.
        for prefix in ["b", "db", "r", "dr", "lb", "LB"] {
            for (domain, qtype) in [
                (
                    &[
                        prefix, "_dns-sd", "_udp", "0", "10", "20", "172", "in-addr", "arpa",
                    ][..],
                    12,
                ),
                (&[prefix, "_dns-sd", "_udp", "example", "org"][..], 12),
                (&[prefix, "_dns-sd", "_udp", "example", "org"][..], 1),
                (&[prefix, "_dns-sd", "_udp", "example", "org"][..], 16),
                (&[prefix, "_dns-sd", "_udp", "user", "ts", "net"][..], 12),
            ] {
                let mut query = build_query(0x710, domain, qtype, 1);
                query[2] |= 0x01; // RD=1
                let resp = match decide(&view, &query).expect("decides") {
                    Decision::Reply(resp) => resp,
                    Decision::Forward { .. } => {
                        panic!("Bonjour browse query {domain:?} qtype={qtype} must not forward")
                    }
                };
                let (id, rcode, ancount) = parse_header(&resp);
                assert_eq!(id, 0x710);
                assert_eq!(rcode, 3, "NXDOMAIN for {domain:?}");
                assert_eq!(ancount, 0);
                assert_eq!(nscount(&resp), 0, "forwarder NXDOMAIN carries no SOA");
                assert_eq!(
                    u16::from_be_bytes([resp[4], resp[5]]),
                    1,
                    "NXDOMAIN must echo the question (Go #13511)"
                );
                // Go forwarder.go:1639-1642: QR=1, AA=0, RD=1, RA=1, RCODE=3.
                assert_eq!(resp[2] & 0x85, 0x81, "QR=1, AA=0, RD=1");
                assert_eq!(resp[3] & 0x8F, 0x83, "RA=1, RCODE=NXDOMAIN");
            }
        }

        // With RD=0, RA stays 0 (matches Go forwarder_test.go:2165-2203).
        let rd0 = build_query(0x713, &["lb", "_dns-sd", "_udp", "example", "org"], 12, 1);
        let Decision::Reply(resp) = decide(&view, &rd0).expect("decides") else {
            panic!("must not forward");
        };
        assert_eq!(resp[2], 0x80, "QR=1, AA=0, RD=0");
        assert_eq!(resp[3], 0x03, "RA=0, RCODE=NXDOMAIN");
    }

    #[test]
    fn bonjour_browse_names_return_nxdomain_even_without_upstream_resolvers() {
        let view = view_with_routes(std::collections::BTreeMap::new(), vec![], vec![]);
        let query = build_query(0x711, &["lb", "_dns-sd", "_udp", "example", "org"], 12, 1);
        let resp = match decide(&view, &query).expect("decides") {
            Decision::Reply(resp) => resp,
            Decision::Forward { .. } => panic!("must not forward"),
        };
        assert_eq!(
            parse_header(&resp).1,
            3,
            "NXDOMAIN (not SERVFAIL) before upstream lookup, matching Go forwarder.go:1370-1399"
        );
    }

    /// A Bonjour name under a negative split-DNS route is answered by Go's `resolveLocal`
    /// (net/dns/resolver/tsdns.go:803-810) before the forwarder's Bonjour drop: an authoritative
    /// NXDOMAIN with the zone's SOA. A Bonjour PTR skips `resolveLocalReverse` instead
    /// (tsdns.go:1446-1450), so it still gets the forwarder's bare NXDOMAIN.
    #[test]
    fn bonjour_name_under_a_negative_route_is_answered_by_the_local_zone() {
        let mut routes = std::collections::BTreeMap::new();
        routes.insert("corp.example".to_string(), vec![]);
        let view = view_with_routes(routes, vec![udp("192.0.2.54:53")], vec![]);

        let a = build_query(0x720, &["b", "_dns-sd", "_udp", "corp", "example"], 1, 1);
        let Decision::Reply(resp) = decide(&view, &a).expect("decides") else {
            panic!("a name under a negative route must not forward");
        };
        assert_eq!(parse_header(&resp).1, 3, "NXDOMAIN");
        assert_ne!(resp[2] & 0x04, 0, "AA: answered by the local zone");
        assert_eq!(nscount(&resp), 1, "with the zone's SOA");

        let ptr = build_query(0x721, &["b", "_dns-sd", "_udp", "corp", "example"], 12, 1);
        let Decision::Reply(resp) = decide(&view, &ptr).expect("decides") else {
            panic!("a Bonjour PTR must not forward");
        };
        assert_eq!(parse_header(&resp).1, 3, "NXDOMAIN");
        assert_eq!(resp[2] & 0x04, 0, "AA clear: the forwarder's reply");
        assert_eq!(nscount(&resp), 0, "no SOA");
    }

    /// Go's forwarder matches the lowercased name (forwarder.go:1622-1623 `rawNameToLower`), takes
    /// the root domain too (`b._dns-sd._udp.`, tsdns.go:1335-1346), ignores the class, and echoes
    /// the question exactly as sent (forwarder.go:1646-1647).
    #[test]
    fn bonjour_match_is_case_blind_covers_the_root_and_echoes_the_question() {
        let view = view_with_routes(
            std::collections::BTreeMap::new(),
            vec![udp("192.0.2.54:53")],
            vec![],
        );
        for (labels, qclass) in [
            (&["DB", "_DNS-SD", "_UDP", "Example", "ORG"][..], 1),
            (&["b", "_dns-sd", "_udp"][..], 1),
            (&["lb", "_dns-sd", "_udp", "example", "org"][..], 255),
        ] {
            let query = build_query(0x722, labels, 12, qclass);
            let Decision::Reply(resp) = decide(&view, &query).expect("decides") else {
                panic!("Bonjour name {labels:?} class {qclass} must not forward");
            };
            assert_eq!(parse_header(&resp).1, 3, "NXDOMAIN for {labels:?}");
            assert_eq!(resp[12..], query[12..], "question echoed byte for byte");
        }
    }

    #[test]
    fn non_bonjour_dns_sd_names_still_forward() {
        let view = view_with_routes(
            std::collections::BTreeMap::new(),
            vec![udp("192.0.2.54:53")],
            vec![],
        );
        for domain in [
            &[
                "qq", "_dns-sd", "_udp", "0", "10", "20", "172", "in-addr", "arpa",
            ][..],
            &["b", "_dns-sd", "_tcp", "example", "org"][..],
            &["_dns-sd", "_udp", "example", "org"][..],
            &["b", "_dns-sd", "_udpx", "example", "org"][..],
        ] {
            let query = build_query(0x712, domain, 12, 1);
            assert!(
                matches!(decide(&view, &query), Some(Decision::Forward { .. })),
                "non-Bonjour name {domain:?} must still forward"
            );
        }
    }

    // ---- C22: header flag echo, un-capped local answers, FORMERR, compressed truncated QNAME ----

    #[test]
    fn c22_decide_echoes_query_header_flags_like_go() {
        let view = view_with_peer();
        // Query with OPCODE=2 (0x1000), RD=1 (0x0100), Z=1 (0x0040), AD=1 (0x0020), CD=1 (0x0010).
        let mut buf = build_query(0x901, &["host", "user", "ts", "net"], 1, 1);
        buf[2] = 0x11; // OPCODE=2, RD=1
        buf[3] = 0x70; // Z=1, AD=1, CD=1

        let resp = answer(&view, &buf).expect("answers");
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        // Go tsdns.go:1233-1240: QR=1, AA=1, RA=1 (from RD), OPCODE/RD/AD/CD echoed, Z dropped.
        assert_eq!(
            flags, 0x95B0,
            "expected QR|OPCODE=2|AA|RD|RA|AD|CD, Z clear"
        );
    }

    #[test]
    fn c22_long_local_answer_is_not_truncated_at_512_for_tcp() {
        // A long name (~230+ wire bytes) whose A record pushes the reply past 512 bytes when
        // combined with a long zone SOA: Go does not cap local answers at 512 bytes in
        // marshalResponse; check_response_size_and_set_tc sets TC only for UDP.
        let long = "a".repeat(63);
        let zone = [long.as_str(), long.as_str(), long.as_str()].join(".");
        let mut view = view_with_peer();
        view.cfg.search_domains = vec![zone.clone()];
        view.self_node = Some(self_node_in(&zone));

        let buf = build_query(0x902, &["x", &long, &long, &long], 1, 1);
        let resp = answer(&view, &buf).expect("answers");
        assert_eq!(parse_header(&resp).1, 3, "NXDOMAIN");
        assert_eq!(
            nscount(&resp),
            1,
            "SOA must not be dropped by a 512-byte cap"
        );
        assert!(resp.len() > 512, "reply exceeds 512 bytes");

        let tcp = check_response_size_and_set_tc(&buf, resp.clone(), ClientTransport::Tcp);
        assert_eq!(
            u16::from_be_bytes([tcp[2], tcp[3]]) & 0x0200,
            0,
            "TCP client gets full reply without TC"
        );
        let udp = check_response_size_and_set_tc(&buf, resp, ClientTransport::Udp);
        assert_ne!(
            u16::from_be_bytes([udp[2], udp[3]]) & 0x0200,
            0,
            "UDP client without EDNS gets TC set"
        );
    }

    #[test]
    fn c22_malformed_query_with_header_returns_formerr_with_id_and_no_question() {
        let view = view_with_peer();

        // 1. QDCOUNT == 0
        let mut no_q = vec![0u8; 12];
        no_q[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        no_q[2] = 0x01; // RD=1
        no_q[3] = 0x20; // AD=1
        let resp = answer(&view, &no_q).expect("QDCOUNT=0 must answer FORMERR");
        assert_eq!(resp.len(), 12, "no question section");
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x1234);
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]), 0x85A1); // QR|AA|RD|RA|AD|FORMERR
        assert_eq!(u16::from_be_bytes([resp[4], resp[5]]), 0, "QDCOUNT=0");

        // 2. Truncated QNAME (header present, label length exceeds buffer)
        let mut trunc = no_q.clone();
        trunc[0..2].copy_from_slice(&0x5678u16.to_be_bytes());
        trunc[5] = 1; // QDCOUNT=1
        trunc.extend_from_slice(&[10, b'a', b'b']);
        let resp = answer(&view, &trunc).expect("truncated QNAME must answer FORMERR");
        assert_eq!(resp.len(), 12);
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x5678);
        assert_eq!(parse_header(&resp).1, 1, "FORMERR");
        assert_eq!(u16::from_be_bytes([resp[4], resp[5]]), 0, "QDCOUNT=0");

        // 3. QR=1 (not a query) with valid header
        let mut not_q = build_query(0x9ABC, &["host"], 1, 1);
        not_q[2] = 0x81; // QR=1, RD=1
        let resp = answer(&view, &not_q).expect("QR=1 must answer FORMERR");
        assert_eq!(resp.len(), 12);
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x9ABC);
        assert_eq!(parse_header(&resp).1, 1, "FORMERR");
        assert_eq!(u16::from_be_bytes([resp[4], resp[5]]), 0, "QDCOUNT=0");

        // 4. Literal dot in label also echoes AD/CD flags on FORMERR
        let mut dot_q = build_query(0xDEF0, &["a.b", "example", "com"], 1, 1);
        dot_q[2] = 0x01; // RD=1
        dot_q[3] = 0x30; // AD=1, CD=1
        let resp = answer(&view, &dot_q).expect("dot in label must answer FORMERR");
        assert_eq!(resp.len(), 12);
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]), 0x85B1); // QR|AA|RD|RA|AD|CD|FORMERR

        // 5. Shorter than a 12-byte DNS header: dropped (None)
        assert!(answer(&view, &[0xFF, 0x00]).is_none());
    }

    #[cfg(feature = "tun")]
    #[test]
    fn c22_truncated_response_preserves_compressed_question_uncompressed() {
        // Build a DNS response whose QNAME at offset 12 is a compression pointer to offset 20
        // (inside the answer/trailing bytes).
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x4321u16.to_be_bytes()); // ID
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR|RD|RA
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
        resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
        // Question at offset 12: pointer to offset 18 (0xC0 0x12), QTYPE=1 (A), QCLASS=1 (IN)
        resp.extend_from_slice(&[0xC0, 0x12, 0x00, 0x01, 0x00, 0x01]);
        // At offset 18: uncompressed "host.example.com."
        resp.extend_from_slice(&[
            4, b'h', b'o', b's', b't', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o',
            b'm', 0,
        ]);

        let trunc = truncated_response(&resp, None);
        assert_eq!(
            u16::from_be_bytes([trunc[4], trunc[5]]),
            1,
            "compressed question must be preserved, not dropped"
        );
        assert_ne!(trunc[2] & 0x02, 0, "TC bit set");
        assert_eq!(u16::from_be_bytes([trunc[6], trunc[7]]), 0, "ANCOUNT=0");
        assert!(
            same_question(&resp, &trunc),
            "truncated response must decode to the same question without dangling pointers"
        );
    }

    #[tokio::test]
    async fn magic_dns_actor_updates_exit_node_selected_and_wg_resolvers_across_all_handlers() {
        use kameo::actor::Spawn;
        use netstack::HasChannel;
        use tokio::time::timeout;

        let deadline = Duration::from_secs(5);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let cfg = crate::env::ForwarderConfig::from_control_config(&ts_control::Config::default());
        let (env, prefs) =
            Env::new_with_runtime_txs(ts_keys::NodeState::generate(), shutdown_rx, cfg);
        let (ns, _pipe) = netstack::piped(netstack::netcore::Config::default());
        let channel = ns.command_channel();
        drop(ns);
        let actor = MagicDnsActor::spawn((
            env.clone(),
            channel,
            watch::channel(None).1,
            watch::channel(Default::default()).1,
            None,
        ));
        timeout(deadline, actor.wait_for_startup())
            .await
            .expect("MagicDnsActor startup timed out");

        let v0 = timeout(deadline, actor.ask(GetView))
            .await
            .expect("GetView timed out")
            .unwrap();
        assert!(v0.exit_selector.is_none());
        assert!(!v0.exit_node_is_selected());

        // Flip preference to Some: live check sees it immediately even before any message.
        prefs
            .exit_node
            .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                ts_control::StableNodeId("n-wg".into()),
            )));
        assert!(v0.exit_node_is_selected());

        // 1. StateUpdate refreshes the selector.
        timeout(
            deadline,
            actor.ask(Arc::new(ts_control::StateUpdate {
                session_handle: None,
                seq: 0,
                keep_alive: false,
                derp: None,
                node: None,
                peer_update: None,
                peer_patches: Vec::new(),
                user_profiles: Vec::new(),
                ping: None,
                packetfilter: None,
                cap_grants: None,
                pop_browser_url: None,
                dial_plan: None,
                dns_config: None,
                ssh_policy: None,
                tka: None,
                online_change: Default::default(),
                peer_seen_change: Default::default(),
                control_time: None,
                netmap_cache: None,
            })),
        )
        .await
        .expect("StateUpdate timed out")
        .unwrap();
        let v1 = timeout(deadline, actor.ask(GetView))
            .await
            .expect("GetView timed out")
            .unwrap();
        assert!(v1.exit_selector.is_some());

        // 2. PeerState refreshes the selector (toggle off -> false).
        prefs.exit_node.send_replace(None);
        timeout(
            deadline,
            actor.ask(Arc::new(PeerState {
                deletions: Default::default(),
                upserts: Default::default(),
                peers: Arc::new(PeerDb::default()),
                silent_disco: false,
                withdrawn: false,
                self_key: None,
                map: None,
            })),
        )
        .await
        .expect("PeerState timed out")
        .unwrap();
        let v2 = timeout(deadline, actor.ask(GetView))
            .await
            .expect("GetView timed out")
            .unwrap();
        assert!(v2.exit_selector.is_none());

        // 3. PeerState brings the WireGuard-only resolvers of the selected peer, and takes them away
        // with it.
        prefs
            .exit_node
            .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                ts_control::StableNodeId("n-wg".into()),
            )));
        let mut wg_peer = test_node();
        wg_peer.stable_id = StableNodeId("n-wg".into());
        wg_peer.is_wireguard_only = true;
        wg_peer.exit_node_dns_resolvers = vec![udp("10.0.0.53:53")];
        actor.ask(state_of(&[wg_peer])).await.unwrap();
        let v3 = actor.ask(GetView).await.unwrap();
        assert!(v3.exit_selector.is_some());
        assert_eq!(v3.exit_node_dns_resolvers, vec![udp("10.0.0.53:53")]);

        actor.ask(state_of(&[])).await.unwrap();
        let v4 = actor.ask(GetView).await.unwrap();
        assert!(v4.exit_node_dns_resolvers.is_empty());
    }

    fn state_of(peers: &[Node]) -> Arc<PeerState> {
        let mut db = PeerDb::default();
        for peer in peers {
            db.upsert(peer);
        }
        Arc::new(PeerState {
            deletions: Default::default(),
            upserts: Default::default(),
            peers: Arc::new(db),
            silent_disco: false,
            withdrawn: false,
            self_key: None,
            map: None,
        })
    }

    /// While an exit node is selected, no forwarded query is planned over the host's own network,
    /// whether or not a peer answers to the selection: from the start, before the first map, for a
    /// selector that matches nothing and after the peer left. Clearing the selection ends that at once.
    #[tokio::test]
    async fn a_selected_exit_node_keeps_queries_off_the_host_network_without_a_peer() {
        use kameo::actor::Spawn as _;
        use netstack::HasChannel as _;

        use crate::dns_forward_encrypted::{UpstreamTarget, plan_scheduled_upstreams};

        let host_dials = |view: &DnsView| {
            let public = udp_resolver_for_test("1.1.1.1:53");
            let (scheduled, _) = plan_scheduled_upstreams(Some(view), &[public]);
            scheduled.iter().any(|entry| {
                matches!(&entry.target, UpstreamTarget::Encrypted(up)
                    if up.dial_addrs.iter().any(|to| to.transport.is_outside()))
            })
        };

        let selector = ts_control::ExitNodeSelector::StableId(StableNodeId("exit".into()));
        let config = ts_control::Config {
            exit_node: Some(selector),
            ..Default::default()
        };
        let (_shutdown, shutdown_rx) = watch::channel(false);
        let (env, prefs) = Env::new_with_runtime_txs(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            crate::env::ForwarderConfig::from_control_config(&config),
        );
        let (stack, _pipe) = netstack::piped(netstack::netcore::Config::default());
        let channel = stack.command_channel();
        drop(stack);
        let actor = MagicDnsActor::spawn((
            env,
            channel,
            watch::channel(None).1,
            watch::channel(Default::default()).1,
            None,
        ));
        let view = async || actor.ask(GetView).await.unwrap();

        assert!(!host_dials(&*view().await), "before the first map");
        let mut exit = test_node();
        exit.stable_id = StableNodeId("exit".into());
        for peers in [vec![], vec![exit], vec![]] {
            actor.ask(state_of(&peers)).await.unwrap();
            assert!(!host_dials(&*view().await), "{} peers", peers.len());
        }

        prefs.exit_node.send_replace(None);
        assert!(host_dials(&*view().await), "the user cleared the selection");
    }

    fn udp_resolver_for_test(addr: &str) -> DnsResolver {
        DnsResolver {
            transport: ts_control::ResolverTransport::Udp(addr.parse().unwrap()),
            use_with_exit_node: false,
        }
    }

    fn self_node_in(tailnet: &str) -> Node {
        let mut node = test_node();
        node.id = 9999;
        node.stable_id = StableNodeId("self-node".to_string());
        node.hostname = "self-host".to_string();
        node.tailnet = Some(tailnet.to_string());
        node.tailnet_address = TailnetAddress {
            ipv4: "100.64.254.254/32".parse().unwrap(),
            ipv6: "fd7a:115c:a1e0::fe/128".parse().unwrap(),
        };
        node.addresses = vec![
            "100.64.254.254/32".parse().unwrap(),
            "fd7a:115c:a1e0::fe/128".parse().unwrap(),
        ];
        node
    }

    #[test]
    fn custom_search_domain_decision_table() {
        const A: u16 = 1;
        const SOA: u16 = 6;
        const PTR: u16 = 12;
        const MX: u16 = 15;
        const TXT: u16 = 16;
        const AAAA: u16 = 28;

        #[derive(Debug, PartialEq, Eq)]
        enum Expect {
            Forward { addr: &'static str, recursive: bool },
            NxDomain { soa: Option<&'static str> },
            NoData { soa: Option<&'static str> },
            NotImpl,
            ServFail,
            AnswerV4([u8; 4]),
            AnswerPtr(&'static str),
        }

        let make_view = |self_tailnet: Option<&str>,
                         search_domains: &[&str],
                         routes: &[(&str, &[&str])],
                         resolvers: &[&str],
                         exit_proxies_dns: bool| {
            let mut db = PeerDb::default();
            db.upsert(&test_node()); // host.user.ts.net -> 100.64.0.1
            let mut shared = test_node();
            shared.id = 42;
            shared.stable_id = StableNodeId("shared-peer".to_string());
            shared.hostname = "alice".to_string();
            shared.tailnet = Some("other.ts.net".to_string());
            shared.tailnet_address = TailnetAddress {
                ipv4: "100.64.0.42/32".parse().unwrap(),
                ipv6: "fd7a:115c:a1e0::42/128".parse().unwrap(),
            };
            shared.addresses = vec![
                "100.64.0.42/32".parse().unwrap(),
                "fd7a:115c:a1e0::42/128".parse().unwrap(),
            ];
            db.upsert(&shared);

            let route_map = routes
                .iter()
                .map(|(suffix, addrs)| {
                    (
                        (*suffix).to_string(),
                        addrs.iter().map(|a| udp(a)).collect(),
                    )
                })
                .collect();

            DnsView {
                cfg: DnsConfig {
                    magic_dns: true,
                    search_domains: search_domains.iter().map(|s| (*s).to_string()).collect(),
                    routes: route_map,
                    resolvers: resolvers.iter().map(|a| udp(a)).collect(),
                    ..Default::default()
                },
                peers: Some(Arc::new(db)),
                self_node: self_tailnet.map(self_node_in),
                exit_proxies_dns,
                exit_doh: exit_proxies_dns.then(|| "100.64.0.99:41234".parse().unwrap()),
                accept_dns: true,
                ..Default::default()
            }
        };

        let query_name = |name: &str, qtype: u16| {
            let trimmed = name.trim_end_matches('.');
            let labels: Vec<&str> = trimmed.split('.').collect();
            build_query(0x7001, &labels, qtype, 1)
        };

        struct Case<'a> {
            desc: &'a str,
            self_tailnet: Option<&'a str>,
            search: &'a [&'a str],
            routes: &'a [(&'a str, &'a [&'a str])],
            resolvers: &'a [&'a str],
            exit_proxies_dns: bool,
            name: &'a str,
            qtype: u16,
            expect: Expect,
        }

        let cases = [
            // Custom search domain with a split-DNS route: forwards for every record type.
            Case {
                desc: "custom search domain with split route A",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net", "corp.example.com"],
                routes: &[("corp.example.com", &["10.0.0.53:53"])],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "wiki.corp.example.com",
                qtype: A,
                expect: Expect::Forward {
                    addr: "10.0.0.53:53",
                    recursive: false,
                },
            },
            Case {
                desc: "custom search domain with split route AAAA",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net", "corp.example.com"],
                routes: &[("corp.example.com", &["10.0.0.53:53"])],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "wiki.corp.example.com",
                qtype: AAAA,
                expect: Expect::Forward {
                    addr: "10.0.0.53:53",
                    recursive: false,
                },
            },
            Case {
                desc: "custom search domain with split route MX",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net", "corp.example.com"],
                routes: &[("corp.example.com", &["10.0.0.53:53"])],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "wiki.corp.example.com",
                qtype: MX,
                expect: Expect::Forward {
                    addr: "10.0.0.53:53",
                    recursive: false,
                },
            },
            Case {
                desc: "custom search domain with split route TXT",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net", "corp.example.com"],
                routes: &[("corp.example.com", &["10.0.0.53:53"])],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "wiki.corp.example.com",
                qtype: TXT,
                expect: Expect::Forward {
                    addr: "10.0.0.53:53",
                    recursive: false,
                },
            },
            Case {
                desc: "custom search domain with split route PTR",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net", "corp.example.com"],
                routes: &[("corp.example.com", &["10.0.0.53:53"])],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "wiki.corp.example.com",
                qtype: PTR,
                expect: Expect::Forward {
                    addr: "10.0.0.53:53",
                    recursive: false,
                },
            },
            Case {
                desc: "custom search domain with split route SOA",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net", "corp.example.com"],
                routes: &[("corp.example.com", &["10.0.0.53:53"])],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "wiki.corp.example.com",
                qtype: SOA,
                expect: Expect::Forward {
                    addr: "10.0.0.53:53",
                    recursive: false,
                },
            },
            // Trailing dot and mixed case on custom search domain.
            Case {
                desc: "custom search domain mixed case and trailing dot",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net", "corp.example.com"],
                routes: &[("corp.example.com", &["10.0.0.53:53"])],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "WiKi.CoRp.ExAmPlE.CoM.",
                qtype: A,
                expect: Expect::Forward {
                    addr: "10.0.0.53:53",
                    recursive: false,
                },
            },
            // Custom search domain without a split route goes to default resolvers.
            Case {
                desc: "custom search domain without route uses default resolver",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net", "corp.example.com"],
                routes: &[],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "wiki.corp.example.com",
                qtype: A,
                expect: Expect::Forward {
                    addr: "1.1.1.1:53",
                    recursive: true,
                },
            },
            Case {
                desc: "custom search domain without route and without resolvers is SERVFAIL",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net", "corp.example.com"],
                routes: &[],
                resolvers: &[],
                exit_proxies_dns: false,
                name: "wiki.corp.example.com",
                qtype: A,
                expect: Expect::ServFail,
            },
            // Name that only ends in the same letters (no label boundary) does not match route.
            Case {
                desc: "notcorp.example.com does not match corp.example.com route",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net", "corp.example.com"],
                routes: &[("corp.example.com", &["10.0.0.53:53"])],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "notcorp.example.com",
                qtype: A,
                expect: Expect::Forward {
                    addr: "1.1.1.1:53",
                    recursive: true,
                },
            },
            // Own MagicDNS suffix stays local and never leaks to a shorter route or default resolver.
            Case {
                desc: "own MagicDNS suffix unknown A stays NXDOMAIN with SOA",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net", "corp.example.com"],
                routes: &[("ts.net", &["10.0.0.99:53"])],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "nosuch.user.ts.net",
                qtype: A,
                expect: Expect::NxDomain {
                    soa: Some("user.ts.net"),
                },
            },
            Case {
                desc: "own MagicDNS suffix unknown AAAA stays NXDOMAIN with SOA",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net", "corp.example.com"],
                routes: &[("ts.net", &["10.0.0.99:53"])],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "nosuch.user.ts.net",
                qtype: AAAA,
                expect: Expect::NxDomain {
                    soa: Some("user.ts.net"),
                },
            },
            Case {
                desc: "own MagicDNS suffix unknown MX stays NXDOMAIN with SOA",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net", "corp.example.com"],
                routes: &[],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "nosuch.user.ts.net",
                qtype: MX,
                expect: Expect::NxDomain {
                    soa: Some("user.ts.net"),
                },
            },
            Case {
                desc: "own MagicDNS suffix unknown TXT stays NXDOMAIN with SOA",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net", "corp.example.com"],
                routes: &[],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "nosuch.user.ts.net",
                qtype: TXT,
                expect: Expect::NxDomain {
                    soa: Some("user.ts.net"),
                },
            },
            Case {
                desc: "own MagicDNS suffix unknown SOA stays NXDOMAIN with SOA",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net", "corp.example.com"],
                routes: &[],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "nosuch.user.ts.net",
                qtype: SOA,
                expect: Expect::NxDomain {
                    soa: Some("user.ts.net"),
                },
            },
            Case {
                desc: "own MagicDNS suffix unknown PTR stays NXDOMAIN with SOA",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net", "corp.example.com"],
                routes: &[],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "nosuch.user.ts.net",
                qtype: PTR,
                expect: Expect::NxDomain {
                    soa: Some("user.ts.net"),
                },
            },
            Case {
                desc: "own MagicDNS suffix mixed case trailing dot unknown A",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net"],
                routes: &[],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "NoSuCh.UsEr.Ts.NeT.",
                qtype: A,
                expect: Expect::NxDomain {
                    soa: Some("user.ts.net"),
                },
            },
            // Known host in own MagicDNS suffix.
            Case {
                desc: "known host A",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net"],
                routes: &[],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "host.user.ts.net",
                qtype: A,
                expect: Expect::AnswerV4([100, 64, 0, 1]),
            },
            Case {
                desc: "known host AAAA with tailnet_ipv6 off is NODATA with SOA",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net"],
                routes: &[],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "host.user.ts.net",
                qtype: AAAA,
                expect: Expect::NoData {
                    soa: Some("user.ts.net"),
                },
            },
            Case {
                desc: "known host MX is NODATA without SOA",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net"],
                routes: &[],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "host.user.ts.net",
                qtype: MX,
                expect: Expect::NoData { soa: None },
            },
            Case {
                desc: "known host SOA is NOTIMP",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net"],
                routes: &[],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "host.user.ts.net",
                qtype: SOA,
                expect: Expect::NotImpl,
            },
            Case {
                desc: "known host reverse PTR answers fqdn",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net"],
                routes: &[],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "1.0.64.100.in-addr.arpa",
                qtype: PTR,
                expect: Expect::AnswerPtr("host.user.ts.net"),
            },
            // Control route for the MagicDNS suffix itself wins over the local zone.
            Case {
                desc: "control route for MagicDNS suffix itself wins for unknown A",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net"],
                routes: &[("user.ts.net", &["10.0.0.53:53"])],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "nosuch.user.ts.net",
                qtype: A,
                expect: Expect::Forward {
                    addr: "10.0.0.53:53",
                    recursive: false,
                },
            },
            Case {
                desc: "control route for MagicDNS suffix itself wins for unknown TXT",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net"],
                routes: &[("user.ts.net", &["10.0.0.53:53"])],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "nosuch.user.ts.net",
                qtype: TXT,
                expect: Expect::Forward {
                    addr: "10.0.0.53:53",
                    recursive: false,
                },
            },
            // A control route for a longer suffix under the MagicDNS suffix does NOT override the
            // local zone: Go checks localDomains in resolveLocal before forwarding (tsdns.go:803).
            Case {
                desc: "control route for longer suffix under MagicDNS suffix stays NXDOMAIN",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net"],
                routes: &[("sub.user.ts.net", &["10.0.0.53:53"])],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "app.sub.user.ts.net",
                qtype: A,
                expect: Expect::NxDomain {
                    soa: Some("user.ts.net"),
                },
            },
            // Shorter negative route (ts.net -> []) still wins in resolveLocal even with an exact
            // route on user.ts.net.
            Case {
                desc: "shorter negative route beats exact route on MagicDNS suffix",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net"],
                routes: &[("ts.net", &[]), ("user.ts.net", &["10.0.0.53:53"])],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "nosuch.user.ts.net",
                qtype: A,
                expect: Expect::NxDomain {
                    soa: Some("ts.net"),
                },
            },
            // Longer route below a negative route still gets NXDOMAIN from the negative route.
            Case {
                desc: "longer route below a negative route stays NXDOMAIN",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net"],
                routes: &[("neg.example", &[]), ("sub.neg.example", &["10.0.0.53:53"])],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "a.sub.neg.example",
                qtype: A,
                expect: Expect::NxDomain {
                    soa: Some("neg.example"),
                },
            },
            // Exact route replacing the MagicDNS suffix removes its SOA on a known-host NODATA.
            Case {
                desc: "exact route on MagicDNS suffix clears SOA on known host AAAA NODATA",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net"],
                routes: &[("user.ts.net", &["10.0.0.53:53"])],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "host.user.ts.net",
                qtype: AAAA,
                expect: Expect::NoData { soa: None },
            },
            // Upper-case and trailing-dot self tailnet suffixes still act as the local zone.
            Case {
                desc: "upper-case self tailnet suffix stays local NXDOMAIN with lowercase SOA",
                self_tailnet: Some("USER.TS.NET"),
                search: &["user.ts.net"],
                routes: &[],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "nosuch.user.ts.net",
                qtype: A,
                expect: Expect::NxDomain {
                    soa: Some("user.ts.net"),
                },
            },
            Case {
                desc: "trailing-dot self tailnet suffix stays local NXDOMAIN with clean SOA",
                self_tailnet: Some("user.ts.net."),
                search: &["user.ts.net"],
                routes: &[],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "nosuch.user.ts.net",
                qtype: A,
                expect: Expect::NxDomain {
                    soa: Some("user.ts.net"),
                },
            },
            Case {
                desc: "sibling outside longer control route stays NXDOMAIN with local SOA",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net"],
                routes: &[("sub.user.ts.net", &["10.0.0.53:53"])],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "other.user.ts.net",
                qtype: A,
                expect: Expect::NxDomain {
                    soa: Some("user.ts.net"),
                },
            },
            // With exit node proxying DNS, a non-UseWithExitNode route on user.ts.net does not
            // override the local zone (never leaks to exit node).
            Case {
                desc: "exit node drops non-exit route on suffix so local zone still blocks",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net"],
                routes: &[("user.ts.net", &["10.0.0.53:53"])],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: true,
                name: "nosuch.user.ts.net",
                qtype: A,
                expect: Expect::NxDomain {
                    soa: Some("user.ts.net"),
                },
            },
            // Without a self node there is no local zone.
            Case {
                desc: "no self node means no local zone",
                self_tailnet: None,
                search: &["user.ts.net"],
                routes: &[],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "nosuch.user.ts.net",
                qtype: A,
                expect: Expect::Forward {
                    addr: "1.1.1.1:53",
                    recursive: true,
                },
            },
            // Shared-in node from another tailnet: known peer resolves, unknown sibling does not
            // belong to a local zone.
            Case {
                desc: "shared-in node resolves A locally",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net"],
                routes: &[],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "alice.other.ts.net",
                qtype: A,
                expect: Expect::AnswerV4([100, 64, 0, 42]),
            },
            Case {
                desc: "shared-in node MX is NODATA without SOA",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net"],
                routes: &[],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "alice.other.ts.net",
                qtype: MX,
                expect: Expect::NoData { soa: None },
            },
            Case {
                desc: "unknown sibling of shared-in node is not a local zone and forwards",
                self_tailnet: Some("user.ts.net"),
                search: &["user.ts.net"],
                routes: &[],
                resolvers: &["1.1.1.1:53"],
                exit_proxies_dns: false,
                name: "nosuch.other.ts.net",
                qtype: A,
                expect: Expect::Forward {
                    addr: "1.1.1.1:53",
                    recursive: true,
                },
            },
        ];

        for case in cases {
            let view = make_view(
                case.self_tailnet,
                case.search,
                case.routes,
                case.resolvers,
                case.exit_proxies_dns,
            );
            let q = query_name(case.name, case.qtype);
            let dec = decide(&view, &q).expect("decides");
            match (case.expect, dec) {
                (
                    Expect::Forward { addr, recursive },
                    Decision::Forward {
                        upstreams,
                        recursive: got_rec,
                        ..
                    },
                ) => {
                    assert_eq!(
                        upstreams,
                        vec![addr.parse::<SocketAddr>().unwrap()],
                        "{}",
                        case.desc
                    );
                    assert_eq!(got_rec, recursive, "{}", case.desc);
                }
                (Expect::NxDomain { soa }, Decision::Reply(resp)) => {
                    let (_, rcode, ancount) = parse_header(&resp);
                    assert_eq!((rcode, ancount), (3, 0), "{}", case.desc);
                    let got_soa = parse_soa(&resp).map(|(z, ..)| z);
                    assert_eq!(got_soa.as_deref(), soa, "{}", case.desc);
                }
                (Expect::NoData { soa }, Decision::Reply(resp)) => {
                    let (_, rcode, ancount) = parse_header(&resp);
                    assert_eq!((rcode, ancount), (0, 0), "{}", case.desc);
                    let got_soa = parse_soa(&resp).map(|(z, ..)| z);
                    assert_eq!(got_soa.as_deref(), soa, "{}", case.desc);
                }
                (Expect::NotImpl, Decision::Reply(resp)) => {
                    let (_, rcode, ancount) = parse_header(&resp);
                    assert_eq!((rcode, ancount), (4, 0), "{}", case.desc);
                }
                (Expect::ServFail, Decision::Reply(resp)) => {
                    let (_, rcode, _) = parse_header(&resp);
                    assert_eq!(rcode, 2, "{}", case.desc);
                }
                (Expect::AnswerV4(ip), Decision::Reply(resp)) => {
                    let (_, rcode, ancount) = parse_header(&resp);
                    assert_eq!((rcode, ancount), (0, 1), "{}", case.desc);
                    assert_eq!(&resp[resp.len() - 4..], &ip, "{}", case.desc);
                }
                (Expect::AnswerPtr(target), Decision::Reply(resp)) => {
                    let (_, rcode, ancount) = parse_header(&resp);
                    assert_eq!((rcode, ancount), (0, 1), "{}", case.desc);
                    let mut expected = Vec::new();
                    for label in target.split('.') {
                        expected.push(label.len() as u8);
                        expected.extend_from_slice(label.as_bytes());
                    }
                    expected.push(0);
                    assert_eq!(
                        &resp[resp.len() - expected.len()..],
                        expected.as_slice(),
                        "{}",
                        case.desc
                    );
                }
                (expect, Decision::Reply(resp)) => {
                    panic!(
                        "{}: expected {expect:?}, got Reply rcode={} ancount={}",
                        case.desc,
                        parse_header(&resp).1,
                        parse_header(&resp).2
                    );
                }
                (
                    expect,
                    Decision::Forward {
                        upstreams,
                        recursive,
                        ..
                    },
                ) => {
                    panic!(
                        "{}: expected {expect:?}, got Forward({upstreams:?}, recursive={recursive})",
                        case.desc
                    );
                }
            }
        }
    }

    #[test]
    fn symbolic_magicdns_name_answers_a_and_aaaa() {
        let mut view = view_with_peer();
        view.cfg.resolvers = vec![udp("1.1.1.1:53")];

        // A -> 100.100.100.100
        for labels in [
            &["magicdns", "localhost-tailscale-daemon"][..],
            &["MagicDNS", "Localhost-Tailscale-Daemon"][..],
        ] {
            let q = build_query(0x7101, labels, 1, 1);
            let Decision::Reply(resp) = decide(&view, &q).expect("decides") else {
                panic!("expected local A reply for {labels:?}");
            };
            assert_eq!(parse_header(&resp), (0x7101, 0, 1));
            assert_eq!(&resp[resp.len() - 4..], &MAGIC_DNS_IP.octets());
        }

        // AAAA -> fd7a:115c:a1e0::53 (even with tailnet_ipv6 off, matching Go resolveLocal)
        let q6 = build_query(0x7102, &["magicdns", "localhost-tailscale-daemon"], 28, 1);
        let Decision::Reply(resp6) = decide(&view, &q6).expect("decides") else {
            panic!("expected local AAAA reply");
        };
        assert_eq!(parse_header(&resp6), (0x7102, 0, 1));
        assert_eq!(&resp6[resp6.len() - 16..], &MAGIC_DNS_IP_V6.octets());

        // Also works with magic_dns disabled (Go checks dnsSymbolicFQDN unconditionally).
        let mut no_magic = view.clone();
        no_magic.cfg.magic_dns = false;
        let q_off = build_query(0x7103, &["magicdns", "localhost-tailscale-daemon"], 1, 1);
        let Decision::Reply(resp_off) = decide(&no_magic, &q_off).expect("decides") else {
            panic!("expected local A reply with magic_dns off");
        };
        assert_eq!(parse_header(&resp_off), (0x7103, 0, 1));
        assert_eq!(&resp_off[resp_off.len() - 4..], &MAGIC_DNS_IP.octets());

        // Still gated by accept_dns = false -> REFUSED.
        let mut declined = view.clone();
        declined.accept_dns = false;
        let Decision::Reply(resp_ref) = decide(&declined, &q_off).expect("decides") else {
            panic!("expected REFUSED when accept_dns is false");
        };
        assert_eq!(parse_header(&resp_ref).1, 5, "REFUSED");

        // Non-A/AAAA types (e.g. TXT) fall through to forwarding as in Go.
        let q_txt = build_query(0x7104, &["magicdns", "localhost-tailscale-daemon"], 16, 1);
        assert!(matches!(
            decide(&view, &q_txt),
            Some(Decision::Forward { .. })
        ));

        // Symbolic name beats an ExtraRecord for the same FQDN (Go checks dnsSymbolicFQDN first).
        let mut with_extra = view.clone();
        with_extra.cfg.extra_records.push(ts_control::ExtraRecord {
            name: MAGIC_DNS_SYMBOLIC_NAME.to_string(),
            addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
        });
        let q_a = build_query(0x7105, &["magicdns", "localhost-tailscale-daemon"], 1, 1);
        let Decision::Reply(resp_extra) = decide(&with_extra, &q_a).expect("decides") else {
            panic!("expected symbolic A reply over extra record");
        };
        assert_eq!(parse_header(&resp_extra), (0x7105, 0, 1));
        assert_eq!(&resp_extra[resp_extra.len() - 4..], &MAGIC_DNS_IP.octets());
    }

    #[test]
    fn via_4via6_domain_resolution_table() {
        const A: u16 = 1;
        const TXT: u16 = 16;
        const AAAA: u16 = 28;
        const ALL: u16 = QTYPE_ANY;

        #[derive(Debug, PartialEq, Eq)]
        enum Expect {
            V6(&'static str),
            NoData { soa: Option<&'static str> },
            Forward,
        }

        let mut view = view_with_peer();
        view.cfg.resolvers = vec![udp("1.1.1.1:53")];

        // Exact Go TestResolveLocal 4via6 table (net/dns/resolver/tsdns_test.go:397-417)
        // plus extra boundary cases (octal/binary/overflow/signed/TXT/local-zone SOA).
        let cases: &[(&str, &str, u16, Expect)] = &[
            ("via_invalid", "via-.", AAAA, Expect::Forward),
            ("via_invalid_2", "2-3-4-5-via-.", AAAA, Expect::Forward),
            (
                "via_form3_hex_bare",
                "1-2-3-4-via-0xff.",
                AAAA,
                Expect::V6("fd7a:115c:a1e0:b1a:0:ff:1.2.3.4"),
            ),
            (
                "via_form3_dec_bare",
                "1-2-3-4-via-1.",
                AAAA,
                Expect::V6("fd7a:115c:a1e0:b1a:0:1:1.2.3.4"),
            ),
            (
                "via_form3_dec_ts.net",
                "1-2-3-4-via-1.foo.ts.net.",
                AAAA,
                Expect::V6("fd7a:115c:a1e0:b1a:0:1:1.2.3.4"),
            ),
            (
                "via_form3_dec_tailscale.net",
                "1-2-3-4-via-1.foo.tailscale.net.",
                AAAA,
                Expect::V6("fd7a:115c:a1e0:b1a:0:1:1.2.3.4"),
            ),
            (
                "via_form3_dec_example.com",
                "1-2-3-4-via-1.example.com.",
                AAAA,
                Expect::Forward,
            ),
            (
                "via_form3_dec_examplets.net",
                "1-2-3-4-via-1.examplets.net.",
                AAAA,
                Expect::Forward,
            ),
            (
                "via_type_a",
                "1-2-3-4-via-1.",
                A,
                Expect::NoData { soa: None },
            ),
            ("via_invalid_type_a", "1-2-3-4-via-.", A, Expect::Forward),
            (
                "via_type_all",
                "1-2-3-4-via-1.",
                ALL,
                Expect::V6("fd7a:115c:a1e0:b1a:0:1:1.2.3.4"),
            ),
            (
                "via_invalid_type_all",
                "1-2-3-4-via-.",
                ALL,
                Expect::Forward,
            ),
            // Extra edge cases.
            (
                "via_192_168_1_2_via_7",
                "192-168-1-2-via-7",
                AAAA,
                Expect::V6("fd7a:115c:a1e0:b1a:0:7:192.168.1.2"),
            ),
            (
                "via_type_a_in_local_zone_has_soa",
                "192-168-1-2-via-7.user.ts.net.",
                A,
                Expect::NoData {
                    soa: Some("user.ts.net"),
                },
            ),
            (
                "via_octal_010",
                "1-2-3-4-via-010",
                AAAA,
                Expect::V6("fd7a:115c:a1e0:b1a:0:8:1.2.3.4"),
            ),
            (
                "via_binary_0b101",
                "1-2-3-4-via-0b101",
                AAAA,
                Expect::V6("fd7a:115c:a1e0:b1a:0:5:1.2.3.4"),
            ),
            (
                "via_octal_0o10",
                "1-2-3-4-via-0o10",
                AAAA,
                Expect::V6("fd7a:115c:a1e0:b1a:0:8:1.2.3.4"),
            ),
            (
                "via_zero",
                "1-2-3-4-via-0",
                AAAA,
                Expect::V6("fd7a:115c:a1e0:b1a:0:0:1.2.3.4"),
            ),
            (
                "via_u32_overflow",
                "1-2-3-4-via-4294967296",
                AAAA,
                Expect::Forward,
            ),
            ("via_plus_sign", "1-2-3-4-via-+1", AAAA, Expect::Forward),
            (
                "via_txt_falls_through",
                "1-2-3-4-via-1",
                TXT,
                Expect::Forward,
            ),
            // Go dnsname.HasSuffix requires a label before "ts.net" / "tailscale.net".
            (
                "via_bare_ts_net_suffix_not_matched",
                "1-2-3-4-via-7.ts.net.",
                AAAA,
                Expect::Forward,
            ),
            (
                "via_bare_tailscale_net_suffix_not_matched",
                "1-2-3-4-via-7.tailscale.net.",
                AAAA,
                Expect::Forward,
            ),
            // Underscores in site IDs (Go strconv.ParseUint base-0 / underscoreOK).
            (
                "via_underscore_dec",
                "1-2-3-4-via-1_0",
                AAAA,
                Expect::V6("fd7a:115c:a1e0:b1a:0:a:1.2.3.4"),
            ),
            (
                "via_underscore_hex_after_prefix",
                "1-2-3-4-via-0x_1f",
                AAAA,
                Expect::V6("fd7a:115c:a1e0:b1a:0:1f:1.2.3.4"),
            ),
            (
                "via_underscore_octal_leading_zero",
                "1-2-3-4-via-0_7",
                AAAA,
                Expect::V6("fd7a:115c:a1e0:b1a:0:7:1.2.3.4"),
            ),
            (
                "via_underscore_bin_after_prefix",
                "1-2-3-4-via-0b_101",
                AAAA,
                Expect::V6("fd7a:115c:a1e0:b1a:0:5:1.2.3.4"),
            ),
            (
                "via_underscore_oct_prefix",
                "1-2-3-4-via-0o_10",
                AAAA,
                Expect::V6("fd7a:115c:a1e0:b1a:0:8:1.2.3.4"),
            ),
            (
                "via_underscore_leading_rejected",
                "1-2-3-4-via-_1",
                AAAA,
                Expect::Forward,
            ),
            (
                "via_underscore_trailing_rejected",
                "1-2-3-4-via-1_",
                AAAA,
                Expect::Forward,
            ),
            (
                "via_underscore_double_rejected",
                "1-2-3-4-via-1__0",
                AAAA,
                Expect::Forward,
            ),
            (
                "via_underscore_hex_trailing_rejected",
                "1-2-3-4-via-0x_",
                AAAA,
                Expect::Forward,
            ),
            (
                "via_underscore_hex_double_rejected",
                "1-2-3-4-via-0x__1",
                AAAA,
                Expect::Forward,
            ),
            (
                "via_underscore_between_0_and_x_rejected",
                "1-2-3-4-via-0_x1",
                AAAA,
                Expect::Forward,
            ),
            (
                "via_underscore_zero_trailing_rejected",
                "1-2-3-4-via-0_",
                AAAA,
                Expect::Forward,
            ),
        ];

        for &(name, qname, qtype, ref expect) in cases {
            let trimmed = qname.trim_end_matches('.');
            let labels: Vec<&str> = trimmed.split('.').collect();
            let q = build_query(0x7201, &labels, qtype, 1);
            let dec = decide(&view, &q).expect("decides");
            match (expect, dec) {
                (Expect::V6(addr), Decision::Reply(resp)) => {
                    let (_, rcode, ancount) = parse_header(&resp);
                    assert_eq!((rcode, ancount), (0, 1), "{name}");
                    let expected: Ipv6Addr = addr.parse().unwrap();
                    assert_eq!(&resp[resp.len() - 16..], &expected.octets(), "{name}");
                }
                (Expect::NoData { soa }, Decision::Reply(resp)) => {
                    let (_, rcode, ancount) = parse_header(&resp);
                    assert_eq!((rcode, ancount), (0, 0), "{name}");
                    let got_soa = parse_soa(&resp).map(|(z, ..)| z);
                    assert_eq!(got_soa.as_deref(), *soa, "{name}");
                }
                (Expect::Forward, Decision::Forward { .. }) => {}
                (expect, Decision::Reply(resp)) => {
                    panic!(
                        "{name}: expected {expect:?}, got Reply rcode={} ancount={}",
                        parse_header(&resp).1,
                        parse_header(&resp).2
                    );
                }
                (expect, Decision::Forward { .. }) => {
                    panic!("{name}: expected {expect:?}, got Forward");
                }
            }
        }

        // 4via6 beats an ExtraRecord or host with the same name (Go checks resolveViaDomain before
        // hosts/magicHosts).
        let mut with_extra = view.clone();
        with_extra.cfg.extra_records.push(ts_control::ExtraRecord {
            name: "1-2-3-4-via-1.user.ts.net".to_string(),
            addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77)),
        });
        let q_aaaa = build_query(0x7202, &["1-2-3-4-via-1", "user", "ts", "net"], AAAA, 1);
        let Decision::Reply(resp_aaaa) = decide(&with_extra, &q_aaaa).expect("decides") else {
            panic!("expected 4via6 AAAA over extra record");
        };
        assert_eq!(parse_header(&resp_aaaa), (0x7202, 0, 1));
        let expected: Ipv6Addr = "fd7a:115c:a1e0:b1a:0:1:1.2.3.4".parse().unwrap();
        assert_eq!(
            &resp_aaaa[resp_aaaa.len() - 16..],
            &expected.octets(),
            "4via6 AAAA wins over extra record"
        );
        let q_a = build_query(0x7203, &["1-2-3-4-via-1", "user", "ts", "net"], A, 1);
        let Decision::Reply(resp_a) = decide(&with_extra, &q_a).expect("decides") else {
            panic!("expected 4via6 A NODATA over extra record");
        };
        assert_eq!(parse_header(&resp_a), (0x7203, 0, 0), "4via6 A is NODATA");
    }

    #[test]
    fn extra_record_zone_and_longer_route_match_go_local_domains() {
        // 1. An extra record inside the MagicDNS zone is NOT a zone of its own: a missing name
        //    below it gets the MagicDNS zone's SOA, not the extra record's name.
        let mut view = view_with_peer();
        view.cfg.extra_records.push(ts_control::ExtraRecord {
            name: "db.user.ts.net".to_string(),
            addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        });
        let q_in = build_query(0x7301, &["sub", "db", "user", "ts", "net"], 1, 1);
        let Decision::Reply(resp_in) = decide(&view, &q_in).expect("decides") else {
            panic!("expected NXDOMAIN");
        };
        assert_eq!(parse_header(&resp_in).1, 3, "NXDOMAIN");
        assert_eq!(
            parse_soa(&resp_in).map(|(z, ..)| z).as_deref(),
            Some("user.ts.net"),
            "extra record inside MagicDNS zone must not replace the zone's SOA"
        );

        // 2. A longer split-DNS route below an uncovered extra record does NOT beat the extra
        //    record's local zone: Go checks localDomains in resolveLocal before forwarding.
        let mut view2 = view_with_peer();
        view2.cfg.extra_records.push(ts_control::ExtraRecord {
            name: "extra.example".to_string(),
            addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        });
        view2
            .cfg
            .routes
            .insert("sub.extra.example".to_string(), vec![udp("10.0.0.53:53")]);
        let q_sub = build_query(0x7302, &["a", "sub", "extra", "example"], 1, 1);
        let Decision::Reply(resp_sub) = decide(&view2, &q_sub).expect("decides") else {
            panic!("longer route below uncovered extra record must stay NXDOMAIN");
        };
        assert_eq!(parse_header(&resp_sub).1, 3, "NXDOMAIN");
        assert_eq!(
            parse_soa(&resp_sub).map(|(z, ..)| z).as_deref(),
            Some("extra.example"),
            "uncovered extra record zone supplies the SOA"
        );
    }
}

//! peerAPI listener + request router.
//!
//! Go tsnet runs **one** peerAPI HTTP server per node that multiplexes many routes (`/dns-query`,
//! `/v0/put/<name>`, …). This module is the Rust equivalent: it owns the single TCP listener on the
//! node's overlay IPv4 at [`Config::peerapi_port`][ts_control::Config::peerapi_port], reads each
//! request's headers, and dispatches by path:
//!
//! - `/dns-query` → the exit-node DoH handler ([`crate::peerapi_doh`]), unchanged byte-for-byte.
//! - `/v0/put/<name>` → the Taildrop receive handler ([`handle_taildrop_put`]), writing the file
//!   into the configured [`TaildropStore`](crate::taildrop::TaildropStore).
//! - `POST /v0/ingress` → the client-side Funnel ingress handler ([`handle_ingress`]): a Tailscale
//!   ingress-relay hand-off, gated on the `https://tailscale.com/cap/ingress` peer capability
//!   ([`INGRESS_PEER_CAP`], Go `ipn/ipnlocal/peerapi.go:634-636`, `ipn/ipnlocal/serve.go:1684-1688`),
//!   then `101`-hijacked into a raw stream and pushed to the active funnel listener's sink (see
//!   [`crate::funnel`]); `404` when no funnel listener is active.
//! - anything else → `404`.
//!
//! ## Anti-leak
//!
//! The listener binds `0.0.0.0:port` on the netstack, never a host socket. The netstack takes that
//! for every address of the node, so its tailnet IPv6 address answers too, although only IPv4 is
//! advertised. The packet filter and the gates below apply to both families. This holds
//! in netstack mode and in TUN mode ([`Server`]). Requests are size-capped; a saturated server or
//! node drops the flow (fail-closed, [`MAX_INFLIGHT`] / [`MAX_INFLIGHT_PER_NODE`]); header reads
//! time out after [`HEADER_TIMEOUT`], Taildrop uploads time out when idle for [`IDLE_TIMEOUT`],
//! and other requests time out after [`REQUEST_TIMEOUT`].
//!
//! ## Taildrop access gate (fail-closed)
//!
//! A `PUT /v0/put/<name>` is only accepted when **all** hold (Go v1.106.0
//! `feature/taildrop/peerapi.go:27-71`, `feature/taildrop/ext.go:139`,
//! `ipn/ipnlocal/peerapi.go:220-276`):
//!
//! 1. A Taildrop store is configured (`taildrop_dir` set; no store ⇒ `403`).
//! 2. This node holds the node-level capability `https://tailscale.com/cap/file-sharing`
//!    ([`FILE_SHARING_NODE_CAP`]), checked against the self node's cap map
//!    ([`Node::has_node_attr`][ts_control::Node::has_node_attr]).
//! 3. The source IP resolves to a known tailnet node (peer or self) that is **not**
//!    `UnsignedPeerAPIOnly` (`feature/taildrop/peerapi.go:28-31`).
//! 4. Either the sender is an untagged node owned by the same user as this untagged node
//!    (`IsSelfUntagged`, `ipn/ipnlocal/peerapi.go:274-276`), **or** control's packet-filter
//!    capability grants award the sender `https://tailscale.com/cap/file-send`
//!    ([`FILE_SHARING_SEND_PEER_CAP`], `tailcfg/peercap/peercap.go:33`). When no filter or grants
//!    are available, capability lookup returns empty (deny by default).

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll, ready},
    time::Duration,
};

use futures::future::{AbortHandle, AbortRegistration, Abortable};
use kameo::actor::ActorRef;
use netstack::{
    CreateSocket,
    netcore::{Channel, NetstackControl},
    netsock::{TcpListener, TcpStream},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::watch,
    task::JoinSet,
    time::timeout,
};

use crate::{
    Error,
    env::Env,
    funnel::{FunnelIngressSlot, IngressConn},
    magic_dns::DnsView,
    overlay_dialer::OverlayDialer,
    packetfilter::{CapGrants, LiveFilterRx},
    peerapi_doh::{find_header_end, write_status_with_headers},
    taildrop::{TaildropError, TaildropStore},
};

/// The node-level capability that authorizes this node to participate in Taildrop file sharing
/// (Go `nodecap.FileSharing`, `feature/taildrop/ext.go:139`). Checked against the self node's cap
/// map.
pub(crate) const FILE_SHARING_NODE_CAP: &str = "https://tailscale.com/cap/file-sharing";

/// The peer-level capability that authorizes a peer owned by another user (or a tagged node) to
/// send Taildrop files to this node (Go `peercap.FileSharingSend`, `tailcfg/peercap/peercap.go:33`,
/// `feature/taildrop/peerapi.go:32`).
pub(crate) const FILE_SHARING_SEND_PEER_CAP: &str = "https://tailscale.com/cap/file-send";

/// The peer-level capability that authorizes a Funnel ingress relay peer to send `/v0/ingress`
/// hand-offs to this node (Go `peercap.Ingress`, `tailcfg/peercap/peercap.go:40`,
/// `ipn/ipnlocal/peerapi.go:634-636`).
pub(crate) const INGRESS_PEER_CAP: &str = crate::status::PEER_CAPABILITY_INGRESS;

/// Max concurrent in-flight peerAPI requests served at once across all nodes.
///
/// Memory per in-flight connection:
/// - Netstack TCP socket buffers: `tcp_buffer_size` in each direction (default 256 KiB RX +
///   256 KiB TX = 512 KiB per socket in `ts_netstack_smoltcp_core/src/config.rs:94`).
/// - Header read buffer: up to [`MAX_HEADERS`] (16 KiB) + 1 KiB read scratch.
/// - Async task frame: ~4–5 KiB (Taildrop's 64 KiB copy buffer is heap-allocated only while a
///   body is being copied, not embedded in the future).
/// - Active handler state: DoH up to 8 KiB (`peerapi_doh::MAX_REQUEST`); Taildrop PUT up to
///   64 KiB copy buffer + 16 KiB chunk-framing/trailer scratch (~80 KiB).
///
/// With the default 256 KiB socket buffers, 1024 concurrent connections hold ~532 MiB in socket
/// and header buffers (~616 MiB worst case if every connection is an active Taildrop upload),
/// while 4 nodes can each hold their full [`MAX_INFLIGHT_PER_NODE`] quota. Small devices should
/// lower `ts_netstack_smoltcp_core::Config::tcp_buffer_size` to reduce per-socket memory.
/// Saturated => drop the flow (fail-closed).
const MAX_INFLIGHT: usize = 1024;

/// Max concurrent in-flight peerAPI requests allowed from a single node (keyed by
/// [`ts_control::StableNodeId`], across all of its addresses).
///
/// Matches Go's DNS manager concurrency cap (`net/dns/manager.go:60,663`, `maxActiveQueries = 256`)
/// so an exit node does not refuse honest DNS clients, while preventing one node from exhausting
/// [`MAX_INFLIGHT`]. Connections from unknown source addresses are closed immediately on accept
/// (matching Go `ipn/ipnlocal/peerapi.go:220-226`) and consume no slot.
const MAX_INFLIGHT_PER_NODE: usize = 256;

/// How long a newly accepted peerAPI connection may take to deliver its HTTP request headers
/// (up to `\r\n\r\n`) before it is closed and its request slot released.
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// How long an in-progress Taildrop upload may remain idle (waiting for body bytes to arrive) or
/// stalled writing its reply before it is closed and its request slot released. Active uploads
/// that keep making progress (or pause for less than 5 minutes, e.g. a slow piped producer) are
/// not cut off by a total duration cap.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// How long a non-upload peerAPI request may take before we give up, and the retention window for
/// `peerapi_only_sources`.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

/// Global and per-node concurrency limiter for in-flight peerAPI connections.
///
/// Keyed by [`ts_control::StableNodeId`]: all addresses belonging to one node share a single
/// bucket. Each accepted connection from a known node acquires an [`InflightPermit`] that
/// releases both the global and per-node counts on drop, so slots are returned on every exit path
/// (normal completion, timeout, address-move abort, or panic).
#[derive(Clone)]
struct InflightSlots {
    inner: Arc<Mutex<InflightState>>,
    max_total: usize,
    max_per_node: usize,
}

#[derive(Default)]
struct InflightState {
    total: usize,
    per_node: HashMap<ts_control::StableNodeId, usize>,
}

struct InflightPermit {
    inner: Arc<Mutex<InflightState>>,
    node: ts_control::StableNodeId,
}

impl Drop for InflightPermit {
    fn drop(&mut self) {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.total = state.total.saturating_sub(1);
        if let Some(count) = state.per_node.get_mut(&self.node) {
            if *count <= 1 {
                state.per_node.remove(&self.node);
            } else {
                *count -= 1;
            }
        }
    }
}

impl InflightSlots {
    fn new(max_total: usize, max_per_node: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(InflightState::default())),
            max_total,
            max_per_node,
        }
    }

    fn try_acquire(&self, node: ts_control::StableNodeId) -> Option<InflightPermit> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if state.total >= self.max_total {
            return None;
        }
        let node_count = state.per_node.get(&node).copied().unwrap_or(0);
        if node_count >= self.max_per_node {
            return None;
        }
        state.total += 1;
        *state.per_node.entry(node.clone()).or_insert(0) += 1;
        Some(InflightPermit {
            inner: self.inner.clone(),
            node,
        })
    }
}

/// Largest header block we will read before the `\r\n\r\n` terminator. The body is read separately
/// (DoH bounds its own; Taildrop streams the body straight to disk by `Content-Length`). Anything
/// past this with no header terminator is `400` and the connection closed.
const MAX_HEADERS: usize = 16 * 1024;

/// The peerAPI server of a node, before its start.
pub struct Server {
    pub(crate) port: u16,
    /// The netstack that listens. In TUN mode too: the kernel has no socket for the peerAPI, so
    /// only packets that came through the tunnel and the packet filter reach it. Go serves peers
    /// from its netstack as well (v1.106.0 `wgengine/netstack/netstack.go:1303-1322`). The kernel
    /// listener that Go has besides (`ipn/ipnlocal/peerapi.go:92-159`) is for programs of the host.
    pub(crate) channel: Channel,
    pub(crate) filter_rx: LiveFilterRx,
    pub(crate) cap_grants_rx: watch::Receiver<CapGrants>,
    pub(crate) app_connector: Option<Arc<crate::app_connector::AppConnector>>,
}

impl Server {
    /// Listen, and then serve in `tasks`. `view_rx` is the view that `actor` keeps, and `dialer`
    /// brings the DNS questions of peers to servers in the tailnet.
    ///
    /// `Runtime::spawn` waits for `actor` before it starts control, so a failed listen cannot leave
    /// a dead service in Hostinfo. When the server ends later, `actor` ends too, which stops the
    /// runtime.
    pub(crate) async fn start<A: kameo::Actor>(
        self,
        env: &Env,
        view_rx: watch::Receiver<Arc<DnsView>>,
        dialer: OverlayDialer,
        tasks: &mut JoinSet<()>,
        actor: &ActorRef<A>,
    ) -> Result<(), Error> {
        let port = self.port;
        let listener = bind(&self.channel, port).await.map_err(|e| {
            tracing::error!(error = %e, port, "peerapi: overlay TCP listen failed");
            Error {
                kind: crate::ErrorKind::ReplyErr,
                target_actor: Some(actor.into()),
                message_ty: None,
            }
        })?;
        let server = serve(
            self.channel,
            dialer,
            listener,
            view_rx,
            self.filter_rx,
            self.cap_grants_rx,
            env.exit_node_offer(),
            env.peer_dns_resolver(self.app_connector.is_some()),
            env.taildrop_store.clone(),
            env.funnel_ingress.clone(),
            self.app_connector,
            env.peerapi_only_sources.clone(),
            env.source_filter_of.subscribe(),
        );
        let actor = actor.downgrade();
        let shutdown = env.shutdown.clone();
        tasks.spawn(async move {
            server.await;
            if !*shutdown.borrow()
                && let Some(actor) = actor.upgrade()
            {
                actor.kill();
            }
        });
        Ok(())
    }
}

/// Bind before control can advertise the service. Go v1.106.0 ipn/ipnlocal/peerapi.go:122-150
/// and local.go:6852-6888,6026-6035 derive the advertised port from a successful listen.
/// Here control advertises a fixed port, so we cannot substitute an ephemeral one. Binding
/// the overlay wildcard works before the first netmap assigns our address.
async fn bind(channel: &Channel, port: u16) -> std::io::Result<TcpListener> {
    if port == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "peerAPI requires a nonzero port",
        ));
    }
    let addr = SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, port));
    let listener = channel
        .tcp_listen(addr)
        .await
        .map_err(std::io::Error::other)?;
    if listener.local_addr().port() != port {
        return Err(std::io::Error::other("peerAPI listener port mismatch"));
    }
    Ok(listener)
}

/// Serve on the listener acquired during startup. Returns on terminal accept failure.
///
/// `view_rx` is the live [`DnsView`] shared with the MagicDNS responder (same control/peer state);
/// the DoH handler resolves queries against it and the Taildrop handler reads the self-node cap and
/// peer set from it for the access gate. `filter_rx` is the live control-derived packet filter, which
/// the DoH handler consults to decide whether the *querying peer* may use this node's DNS proxy at
/// all (`peerapi_doh::dns_source_allowed`, Go `isPeerAPIDNSAllowed`).
/// `exit_node_offer` says whether this node is an exit node now. It gates DoH recursive resolution;
/// `host_resolver`, when set, is where it goes (this host's resolver, as Go's exit-node DNS uses the OS
/// resolver) instead of the overlay.
/// `taildrop` is the configured file store, or `None` when Taildrop is disabled (a `PUT` then `403`s).
/// `funnel_ingress` is the shared slot the client-side Funnel listener installs its ingress sink
/// into (see [`crate::funnel`]); a `POST /v0/ingress` is capability-gated on [`INGRESS_PEER_CAP`],
/// hijacked with `101 Switching Protocols`, and pushed to the sink when one is present, else `404`
/// (fail-closed).
///
/// `channel` is the netstack of `listener`. When an address goes to another peer, the server aborts the
/// connections from it there ([`Callers`]). `source_filter_of` is
/// [`Env::source_filter_of`](crate::env::Env::source_filter_of).
#[allow(clippy::too_many_arguments)]
async fn serve(
    channel: Channel,
    dialer: OverlayDialer,
    listener: TcpListener,
    view_rx: watch::Receiver<Arc<DnsView>>,
    filter_rx: LiveFilterRx,
    cap_grants_rx: watch::Receiver<CapGrants>,
    exit_node_offer: impl Fn() -> bool + Clone + Send + Sync + 'static,
    host_resolver: crate::peerapi_doh::PeerDnsResolver,
    taildrop: Option<Arc<TaildropStore>>,
    funnel_ingress: FunnelIngressSlot,
    app_connector: Option<Arc<crate::app_connector::AppConnector>>,
    peerapi_only_sources: ts_dataplane::PeerApiOnlySources,
    source_filter_of: watch::Receiver<u64>,
) {
    serve_with_hooks(
        channel,
        dialer,
        listener,
        view_rx,
        filter_rx,
        cap_grants_rx,
        exit_node_offer,
        host_resolver,
        taildrop,
        funnel_ingress,
        app_connector,
        peerapi_only_sources,
        source_filter_of,
        None,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn serve_with_hooks(
    channel: Channel,
    dialer: OverlayDialer,
    listener: TcpListener,
    mut view_rx: watch::Receiver<Arc<DnsView>>,
    filter_rx: LiveFilterRx,
    cap_grants_rx: watch::Receiver<CapGrants>,
    exit_node_offer: impl Fn() -> bool + Clone + Send + Sync + 'static,
    host_resolver: crate::peerapi_doh::PeerDnsResolver,
    taildrop: Option<Arc<TaildropStore>>,
    funnel_ingress: FunnelIngressSlot,
    app_connector: Option<Arc<crate::app_connector::AppConnector>>,
    peerapi_only_sources: ts_dataplane::PeerApiOnlySources,
    source_filter_of: watch::Receiver<u64>,
    on_request_done: Option<Arc<tokio::sync::Notify>>,
) {
    tracing::debug!(addr = %listener.local_addr(), taildrop = taildrop.is_some(), "peerapi server accepting");

    let inflight = InflightSlots::new(MAX_INFLIGHT, MAX_INFLIGHT_PER_NODE);
    // An address stays for two of these, so for longer than a non-upload request can take. After a
    // time in which the program stood still, only one tick is late.
    let mut forget = tokio::time::interval(REQUEST_TIMEOUT);
    forget.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let sources = peerapi_only_sources.clone();
    let mut with_server = tokio::task::JoinSet::new();
    with_server.spawn(async move {
        loop {
            forget.tick().await;
            sources.forget_oldest();
        }
    });
    let callers = Callers::new(view_rx.borrow_and_update().clone());
    let port = listener.local_addr().port();
    let abort = async move |remotes| channel.abort_tcp(remotes, port).await;
    with_server.spawn(abort_moved(
        callers.clone(),
        view_rx.clone(),
        source_filter_of,
        abort,
    ));

    loop {
        let stream = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "peerapi: accept failed, stopping server");
                return;
            }
        };

        let outside_lock = peerapi_only_sources.contains(stream.remote_addr().ip());
        let Some((call, registration)) = callers.enter(stream.remote_addr().ip(), &view_rx) else {
            // Dropping `stream` closes the flow, and it is about to be aborted.
            continue;
        };
        let Some(owner) = call.owner.clone() else {
            // Close unknown sources immediately without allocating a slot or reading headers,
            // matching Go `peerAPIListener.ServeConn` (`ipn/ipnlocal/peerapi.go:220-226`).
            tracing::debug!(
                peer = %stream.remote_addr(),
                "peerapi: closing connection from unknown source"
            );
            continue;
        };
        let Some(permit) = inflight.try_acquire(owner) else {
            tracing::debug!(peer = %stream.remote_addr(), "peerapi drop: too many requests");
            tracing::warn!(
                "peerapi drop: at max in-flight requests ({MAX_INFLIGHT} total, {MAX_INFLIGHT_PER_NODE} per node)"
            );
            // Dropping `call` and `stream` releases the registration and closes the flow; fail-closed.
            continue;
        };

        let dialer = dialer.clone();
        let view_rx = view_rx.clone();
        let filter_rx = filter_rx.clone();
        let cap_grants_rx = cap_grants_rx.clone();
        let exit_node_offer = exit_node_offer.clone();
        let host_resolver = host_resolver.clone();
        let taildrop = taildrop.clone();
        let funnel_ingress = funnel_ingress.clone();
        let app_connector = app_connector.clone();
        let peerapi_only_sources = peerapi_only_sources.clone();
        let on_request_done = on_request_done.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let request = route_conn(
                stream,
                &dialer,
                &view_rx,
                &filter_rx,
                &cap_grants_rx,
                exit_node_offer,
                &host_resolver,
                taildrop,
                &funnel_ingress,
                app_connector.as_deref(),
                outside_lock,
                &peerapi_only_sources,
                &call,
            );
            let request = Abortable::new(request, registration);
            drop(request.await);
            if let Some(done) = on_request_done {
                done.notify_one();
            }
        });
    }
}

/// Which node has each address, and the requests in progress.
///
/// An answer is for the peer that had the address when it was written. It can wait in the send buffer
/// long after its request ended. If the address goes to another peer meanwhile, that one would get it.
/// And a request from before would get the rights of that peer. So when an address goes to another
/// peer, its requests end, and its connections are aborted. That is also so when nobody had it before:
/// a connection can be set up then and accepted only when a peer has the address.
///
/// Only for the view here does [`abort_moved`] compare the owners with those of the next view. So a
/// request gets in only if the newest view gives the address to the same node as this one.
#[derive(Clone)]
struct Callers(Arc<Mutex<Known>>);

/// Per-address ownership generation stored on [`DnsView`].
///
/// A `watch` channel coalesces intermediate updates, so comparing only the last view PeerAPI saw
/// against the newest view would miss an address that moved away from a peer and returned before
/// PeerAPI woke up. Storing each live address's `(Owner, owned_since)` generation keeps the map
/// bounded to currently-live addresses while ensuring any move away and back (including through
/// nobody or merged views) assigns a newer `owned_since` generation and still aborts old requests.
#[derive(Clone, Default)]
pub(crate) struct AddressEpochs {
    owners: Arc<HashMap<IpAddr, (Owner, u64)>>,
    generation: u64,
    /// Whether [`record`](Self::record) has populated `owners` for this view. When `true`,
    /// `Callers` reuses `owners` directly without recomputing the map from `DnsView`.
    recorded: bool,
}

impl AddressEpochs {
    /// Update live per-address ownership generations from the current self node and peer database.
    pub(crate) fn record(
        &mut self,
        self_node: Option<&ts_control::Node>,
        peers: Option<&crate::peer_tracker::PeerDb>,
    ) {
        let now = owners_of(self_node, peers);
        let next_gen = self.generation.wrapping_add(1);
        let mut changed = self.owners.keys().any(|ip| !now.contains_key(ip));
        let mut next = HashMap::with_capacity(now.len());
        for (ip, new_owner) in now {
            let owned_since = match self.owners.get(&ip) {
                Some((was_owner, since)) if !was_owner.lost_to(Some(&new_owner)) => *since,
                _ => {
                    changed = true;
                    next_gen
                }
            };
            next.insert(ip, (new_owner, owned_since));
        }
        self.owners = Arc::new(next);
        self.recorded = true;
        if changed {
            self.generation = next_gen;
        }
    }

    fn owned_since(&self, ip: IpAddr) -> u64 {
        self.owners.get(&ip).map_or(0, |(_, since)| *since)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.owners.len()
    }
}

struct Known {
    /// The view that `owners` is from. Later ones with the [`same_nodes`] do not replace it.
    view: Arc<DnsView>,
    /// The [`owners`] in `view`, paired with each address's `owned_since` generation.
    owners: Arc<HashMap<IpAddr, (Owner, u64)>>,
    /// The addresses that went to another peer, and from which the earlier one can still have a
    /// connection.
    aborting: HashSet<IpAddr>,
    /// The requests in progress, each with its address.
    requests: HashMap<u64, (IpAddr, AbortHandle)>,
    next_request: u64,
}

#[derive(Clone, PartialEq)]
struct Owner {
    id: ts_control::StableNodeId,
    outside_lock: bool,
}

impl From<&ts_control::Node> for Owner {
    fn from(peer: &ts_control::Node) -> Self {
        Self {
            id: peer.stable_id.clone(),
            outside_lock: peer.unsigned_peer_api_only,
        }
    }
}

impl Owner {
    /// Whether `now` must not get what was meant for this peer.
    fn lost_to(&self, now: Option<&Self>) -> bool {
        now.is_none_or(|now| now.id != self.id || (now.outside_lock && !self.outside_lock))
    }
}

/// The addresses of this node that `view` names.
fn own_ips(view: &DnsView) -> impl Iterator<Item = (IpAddr, &ts_control::Node)> {
    let me = view.self_node.iter();
    me.flat_map(|me| crate::status::node_ips(me).map(move |ip| (ip.to_canonical(), me)))
}

/// The node of each address: what [`resolve_source_node`] gives for it.
fn owners(view: &DnsView) -> HashMap<IpAddr, Owner> {
    owners_of(view.self_node.as_ref(), view.peers.as_deref())
}

fn owners_of(
    self_node: Option<&ts_control::Node>,
    peers: Option<&crate::peer_tracker::PeerDb>,
) -> HashMap<IpAddr, Owner> {
    let mut owners: HashMap<_, _> = self_node
        .iter()
        .flat_map(|me| crate::status::node_ips(me).map(move |ip| (ip.to_canonical(), (*me).into())))
        .collect();
    if let Some(peers) = peers {
        let peer_at = crate::src_filter::peers_always_at(peers);
        let ips = peers.peers().values().flat_map(crate::status::node_ips);
        let ips = ips.map(|ip| ip.to_canonical());
        owners.extend(ips.filter_map(|ip| Some((ip, peer_at(ip)?.into()))));
    }
    owners
}

fn owners_with_epochs(view: &DnsView) -> Arc<HashMap<IpAddr, (Owner, u64)>> {
    if view.address_epochs.recorded {
        return view.address_epochs.owners.clone();
    }
    Arc::new(
        owners(view)
            .into_iter()
            .map(|(ip, owner)| (ip, (owner, view.address_epochs.owned_since(ip))))
            .collect(),
    )
}

/// Whether [`owners`] gives the same for both without a look at each peer. Many views change only
/// something else.
fn same_nodes(a: &DnsView, b: &DnsView) -> bool {
    let peers = |view: &DnsView| view.peers.as_ref().map(Arc::as_ptr);
    let own = |(ip, me): (IpAddr, &ts_control::Node)| (ip, Owner::from(me));
    a.address_epochs.generation == b.address_epochs.generation
        && peers(a) == peers(b)
        && own_ips(a).map(own).eq(own_ips(b).map(own))
}

impl Known {
    /// Whether `ip` belongs to a node here, and to the same one in `newest` without having left
    /// and returned in between.
    fn has(&self, ip: IpAddr, newest: &DnsView) -> bool {
        let Some((was, was_epoch)) = self.owners.get(&ip) else {
            return false;
        };
        if newest.address_epochs.owned_since(ip) != *was_epoch {
            return false;
        }
        // The search below looks at each peer, and this runs for each request.
        if same_nodes(&self.view, newest) {
            return true;
        }
        !was.lost_to(resolve_source_node(newest, ip).map(Owner::from).as_ref())
    }
}

/// A request in progress.
struct Call {
    callers: Callers,
    ip: IpAddr,
    id: u64,
    /// Whether the address belonged to a peer, or to this node, when the connection came in.
    known: bool,
    /// The node that owned `ip` when the connection came in, or `None` for an unknown address.
    owner: Option<ts_control::StableNodeId>,
    handle: AbortHandle,
}

impl Callers {
    fn new(view: Arc<DnsView>) -> Self {
        Self(Arc::new(Mutex::new(Known {
            owners: owners_with_epochs(&view),
            view,
            aborting: HashSet::new(),
            requests: HashMap::new(),
            next_request: 0,
        })))
    }

    fn lock(&self) -> MutexGuard<'_, Known> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A connection from `ip` came in. The request must run with the registration, which ends it when
    /// the address goes to another peer. `None` if that is happening now: the connection can be one of
    /// the earlier peer.
    fn enter(
        &self,
        ip: IpAddr,
        newest: &watch::Receiver<Arc<DnsView>>,
    ) -> Option<(Call, AbortRegistration)> {
        let ip = ip.to_canonical();
        let mut known = self.lock();
        if known.aborting.contains(&ip) {
            return None;
        }
        let id = known.next_request;
        known.next_request += 1;
        let (handle, registration) = AbortHandle::new_pair();
        known.requests.insert(id, (ip, handle.clone()));
        let is_known = known.has(ip, &newest.borrow());
        let owner = is_known
            .then(|| known.owners.get(&ip).map(|(o, _)| o.id.clone()))
            .flatten();
        let call = Call {
            callers: self.clone(),
            ip,
            id,
            known: is_known,
            owner,
            handle,
        };
        Some((call, registration))
    }

    /// Go on to `view`. Gives the addresses that went to another peer, or from or to nobody. Their
    /// requests end here, and no new one comes in until [`aborted`](Self::aborted).
    fn moved(&self, view: Arc<DnsView>) -> Vec<IpAddr> {
        let before = self.lock().view.clone();
        if same_nodes(&before, &view) {
            return Vec::new();
        }
        // Only `moved` changes what is replaced below.
        let now = owners_with_epochs(&view);
        let mut known = self.lock();
        let was = std::mem::replace(&mut known.owners, now);
        known.view = view;
        let lost = was
            .iter()
            .filter(|(ip, (was_owner, was_epoch))| match known.owners.get(ip) {
                None => true,
                Some((now_owner, now_epoch)) => {
                    was_owner.lost_to(Some(now_owner)) || now_epoch != was_epoch
                }
            });
        let gained = known.owners.keys().filter(|ip| !was.contains_key(ip));
        let moved: Vec<_> = lost.map(|(ip, _)| ip).chain(gained).copied().collect();
        known.aborting.extend(&moved);
        for (ip, request) in known.requests.values() {
            if known.aborting.contains(ip) {
                request.abort();
            }
        }
        moved
    }

    /// The connections that an earlier peer had from `ips` are aborted, and it cannot make new ones:
    /// the source filter refuses its packets, and those that passed before cannot complete a handshake
    /// ([`AbortTcp`](netstack::netcore::stack_control::Command::AbortTcp)).
    fn aborted(&self, ips: &[IpAddr]) {
        let mut known = self.lock();
        for ip in ips {
            known.aborting.remove(ip);
        }
    }
}

impl Call {
    /// The newest view, to judge the request by, or `None` if it must get no answer: nobody was known
    /// to have the address, or it went to another node. In the view, the address belongs to the node
    /// that had it when the connection came in.
    fn view(&self, newest: &watch::Receiver<Arc<DnsView>>) -> Option<Arc<DnsView>> {
        // Under the lock, `moved` cannot come in between.
        let known = self.callers.lock();
        let newest = newest.borrow().clone();
        let may = self.known && !self.handle.is_aborted() && known.has(self.ip, &newest);
        may.then_some(newest)
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        self.callers.lock().requests.remove(&self.id);
    }
}

/// Abort the connections from the addresses that go to another peer, with one call of `abort` for all
/// addresses of a view: the first network map alone can bring thousands. The abort drops what is still
/// in the buffers of the connections.
///
/// The source filter of the dataplane can be behind the view. Until it has the same peers, the earlier
/// peer can still set up a connection. So requests from these addresses get in only then, after one
/// more abort. The next views do not wait for that.
///
/// This does not cover a tunnel that is ahead of the view. Until the view is here too, the tunnel sends
/// to the new peer, and a request that it takes from the new peer is judged as one of the old. In TUN
/// mode, the actor that updates the view also runs the commands for the routes and the DNS of the host.
/// They have no time limit, and the next view waits for them.
async fn abort_moved(
    callers: Callers,
    mut view_rx: watch::Receiver<Arc<DnsView>>,
    mut source_filter_of: watch::Receiver<u64>,
    abort: impl AsyncFn(Vec<IpAddr>) -> Result<(), netstack::netcore::Error>,
) {
    // The addresses that wait for the source filter, with the snapshot that it must have.
    let mut behind = HashMap::<IpAddr, u64>::new();
    loop {
        let first = behind.values().min().copied();
        let caught_up = async {
            match first {
                Some(first) => source_filter_of
                    .wait_for(|of| *of >= first)
                    .await
                    .map(|of| *of),
                None => std::future::pending().await,
            }
        };
        let (moved, waits_for) = tokio::select! {
            biased;
            changed = view_rx.changed() => {
                if changed.is_err() {
                    return;
                }
                let view = view_rx.borrow_and_update().clone();
                let snapshot = view.peers.as_ref().map_or(0, |peers| peers.snapshot());
                let moved = callers.moved(view);
                // Before the abort: what comes in after it is then from the new peer.
                let is_behind = *source_filter_of.borrow() < snapshot;
                (moved, is_behind.then_some(snapshot))
            }
            of = caught_up => {
                let Ok(of) = of else {
                    return;
                };
                let ready = behind.iter().filter(|(_, snapshot)| **snapshot <= of);
                (ready.map(|(ip, _)| *ip).collect(), None)
            }
        };
        if moved.is_empty() {
            continue;
        }
        tracing::debug!(
            addresses = moved.len(),
            "peerapi: aborting the connections of addresses with another peer"
        );
        if let Err(error) = abort(moved.clone()).await {
            // The netstack is gone, and the listener with it.
            tracing::warn!(%error, "peerapi: cannot abort the connections of moved addresses");
            return;
        }
        if let Some(snapshot) = waits_for {
            behind.extend(moved.into_iter().map(|ip| (ip, snapshot)));
        } else {
            for ip in &moved {
                behind.remove(ip);
            }
            callers.aborted(&moved);
        }
    }
}

/// A connection that ends when its address goes to a peer outside tailnet lock.
///
/// The dataplane notes such a sender before it passes the packet on. So a look after each read finds
/// it before a request can use what that peer sent, and a look before each write keeps the rest of
/// the answer from it.
pub(crate) struct InsideLock<'a, S> {
    pub(crate) stream: S,
    pub(crate) peer: std::net::IpAddr,
    pub(crate) outside: &'a ts_dataplane::PeerApiOnlySources,
}

/// Marker error returned by [`InsideLock`] when an address moves to a peer outside tailnet lock.
#[derive(Debug)]
struct AddressMovedOutsideLock;

impl core::fmt::Display for AddressMovedOutsideLock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a peer outside tailnet lock has the address now")
    }
}

impl std::error::Error for AddressMovedOutsideLock {}

fn is_address_moved_outside_lock(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::PermissionDenied
        && err
            .get_ref()
            .is_some_and(|inner| inner.is::<AddressMovedOutsideLock>())
}

impl<S> InsideLock<'_, S> {
    fn check(&self) -> std::io::Result<()> {
        if self.outside.contains(self.peer) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                AddressMovedOutsideLock,
            ));
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for InsideLock<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let filled = buf.filled().len();
        let read = ready!(Pin::new(&mut self.stream).poll_read(cx, buf));
        let allowed = self.check();
        if allowed.is_err() {
            buf.set_filled(filled);
        }
        Poll::Ready(allowed.and(read))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for InsideLock<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.check()?;
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Read one request's headers off `stream`, classify the route, and dispatch. Reads only up to the
/// `\r\n\r\n` terminator here; each handler consumes its own body from the already-read `seed` plus
/// the remaining stream.
#[allow(clippy::too_many_arguments)]
async fn route_conn(
    mut stream: TcpStream,
    dialer: &OverlayDialer,
    view_rx: &watch::Receiver<Arc<DnsView>>,
    filter_rx: &LiveFilterRx,
    cap_grants_rx: &watch::Receiver<CapGrants>,
    exit_node_offer: impl Fn() -> bool,
    host_resolver: &crate::peerapi_doh::PeerDnsResolver,
    taildrop: Option<Arc<TaildropStore>>,
    funnel_ingress: &FunnelIngressSlot,
    app_connector: Option<&crate::app_connector::AppConnector>,
    outside_lock: bool,
    peerapi_only_sources: &ts_dataplane::PeerApiOnlySources,
    call: &Call,
) -> std::io::Result<()> {
    let (seed, header_end) = match timeout(HEADER_TIMEOUT, read_headers(&mut stream)).await {
        Ok(Ok(Some(v))) => v,
        Ok(Ok(None)) => return Ok(()), // peer closed before sending anything
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            tracing::debug!(peer = %stream.remote_addr(), "peerapi: header read timed out");
            return Ok(());
        }
    };

    // Parse just the request line + headers to learn the method and path.
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(&seed) {
        Ok(httparse::Status::Complete(_)) => {}
        // We already located \r\n\r\n, so Partial/Err here means malformed headers.
        Ok(httparse::Status::Partial) | Err(_) => {
            return write_http_status(&mut stream, "400 Bad Request", "").await;
        }
    }

    // Validate the request as a genuine peerAPI call (no browser Referer/Origin; Host is `peer` or a
    // self address) BEFORE dispatch, the way Go runs `validatePeerAPIRequest` in `ServeHTTP` ahead of
    // any route. This single chokepoint protects every route — taildrop, ingress, and DoH — against
    // DNS-rebinding / cross-origin drive-by, closing a gap where the DoH path in particular had no
    // such guard. Fail-closed: a request that does not validate gets `403`, never reaching a handler.
    // The `view` read-guard is confined to this `let` (dropped at the `;`) so it is never held across
    // the `await` below — the guard is not `Send`, and holding it across an await breaks the spawn.
    let valid = validate_peerapi_request(&req, &view_rx.borrow());
    if !valid {
        tracing::debug!(
            peer = %stream.remote_addr(),
            "peerapi: rejecting request that failed origin/host validation"
        );
        return write_http_status(&mut stream, "403 Forbidden", "").await;
    }

    let method = req.method.unwrap_or("").to_owned();
    let full_path = req.path.unwrap_or("");

    let route = classify_route(&method, full_path);
    let extra_headers = if request_should_get_security_headers(&req) {
        BROWSER_SECURITY_HEADERS
    } else {
        ""
    };
    let ingress_target = header_value(&req, INGRESS_TARGET_HEADER).map(str::to_owned);
    let ingress_src = header_value(&req, INGRESS_SRC_HEADER).map(str::to_owned);

    // A peer outside tailnet lock gets the greeting and, with the capability, Funnel ingress. Go
    // refuses it Taildrop by its address (`feature/taildrop/peerapi.go:28-31`), and DNS unless it is
    // of the same user (`ipn/ipnlocal/peerapi.go:757-765`). Which peer has an address can change
    // under an open connection. So it is enough that such a peer had it when the connection was
    // accepted, or that one has sent from it since.
    let peer = stream.remote_addr().ip();
    let outside_lock = outside_lock || peerapi_only_sources.contains(peer);
    let inside_lock = |stream| InsideLock {
        stream,
        peer,
        outside: peerapi_only_sources,
    };
    let open_to_all = matches!(
        route,
        Route::Root | Route::Ingress | Route::IngressMethodNotAllowed
    );
    let view = call.view(view_rx);
    if (outside_lock && !open_to_all) || (route != Route::Root && view.is_none()) {
        return write_http_status(&mut stream, "403 Forbidden", extra_headers).await;
    }
    // What the peer may do goes by this view, also when the address goes to another peer meanwhile.
    let view = view.unwrap_or_default();
    let judged = &watch::channel(view).1;

    let non_upload = match route {
        Route::TaildropPut { encoded_name } => {
            // Extract everything we need from the borrowed `req` into owned values *before* moving
            // `seed` into the handler (the parsed `req` borrows `seed`).
            let offset = parse_range_offset(&req);
            let framing = parse_put_body_framing(&req);
            let src = stream.remote_addr();
            // `req` (which borrows `seed`) is not used past here, so NLL ends the borrow and `seed`
            // can be moved into the handler below.
            // Taildrop uploads are bounded by `IDLE_TIMEOUT` per body read rather than a fixed
            // total duration, so large active transfers on slow links finish cleanly.
            return handle_taildrop_put(
                inside_lock(stream),
                seed,
                header_end,
                extra_headers,
                encoded_name,
                offset,
                framing,
                src,
                judged,
                filter_rx,
                cap_grants_rx,
                taildrop,
            )
            .await;
        }
        other => other,
    };

    let res = timeout(REQUEST_TIMEOUT, async {
        match non_upload {
            Route::TaildropGet { encoded_name } => {
                let src = stream.remote_addr();
                handle_taildrop_get(
                    inside_lock(stream),
                    extra_headers,
                    encoded_name,
                    src,
                    judged,
                    filter_rx,
                    cap_grants_rx,
                    taildrop,
                )
                .await
            }
            Route::TaildropPut { .. } => unreachable!("handled above"),
            // Go answers a wrong method only after the access gate (`feature/taildrop/peerapi.go:64-71`
            // before the method switch at `:84`, `ipn/ipnlocal/serve.go:1684-1688` before `:1696`), so
            // a peer without access learns nothing about which routes exist here.
            Route::TaildropMethodNotAllowed => {
                let src = stream.remote_addr();
                let allowed =
                    taildrop_allowed(judged, filter_rx, cap_grants_rx, src, taildrop.is_some());
                let status = if allowed {
                    "405 Method Not Allowed"
                } else {
                    "403 Forbidden"
                };
                write_status_with_headers(&mut inside_lock(stream), status, extra_headers).await
            }
            Route::Ingress => {
                let src = stream.remote_addr();
                handle_ingress(
                    stream,
                    extra_headers,
                    ingress_target,
                    ingress_src,
                    src,
                    judged,
                    filter_rx,
                    cap_grants_rx,
                    funnel_ingress,
                )
                .await
            }
            Route::IngressMethodNotAllowed => {
                let src = stream.remote_addr();
                let allowed = ingress_allowed(judged, filter_rx, cap_grants_rx, src);
                let status = if allowed {
                    "405 Method Not Allowed"
                } else {
                    "403 Forbidden"
                };
                write_status_with_headers(&mut stream, status, extra_headers).await
            }
            Route::Root => {
                let response = root_response(&method, stream.remote_addr().ip(), extra_headers);
                stream.write_all(response.as_bytes()).await?;
                stream.flush().await
            }
            // Everything else is handed to the DoH handler (which itself returns 404 for a path that
            // is not `/dns-query`).
            Route::DohOrOther => {
                crate::peerapi_doh::handle_conn(
                    inside_lock(stream),
                    seed,
                    header_end,
                    extra_headers,
                    dialer,
                    || call.view(view_rx),
                    view_rx,
                    filter_rx,
                    exit_node_offer,
                    host_resolver,
                    app_connector,
                )
                .await
            }
        }
    })
    .await;
    match res {
        Ok(io_res) => io_res,
        Err(_) => {
            tracing::debug!(peer = %peer, "peerapi: request timed out");
            Ok(())
        }
    }
}

/// The `Tailscale-Ingress-Target` request header: the `host:port` the public Funnel client hit (the
/// service this node should TLS-terminate + serve). Go `ipnlocal.serve`'s ingress target.
const INGRESS_TARGET_HEADER: &str = "Tailscale-Ingress-Target";

/// The `Tailscale-Ingress-Src` request header: the public Funnel client's `host:port` (informational
/// — carried through to the embedder, not used for the access decision). Go's ingress source.
const INGRESS_SRC_HEADER: &str = "Tailscale-Ingress-Src";

/// The route a peerAPI request maps to, derived purely from its method and path.
#[derive(Debug, PartialEq, Eq)]
enum Route {
    /// `GET /v0/put/` (list partials) or `GET /v0/put/<name>` (stream block checksums for resume).
    TaildropGet { encoded_name: String },
    /// `PUT /v0/put/<name>` — a Taildrop file upload; `encoded_name` is the raw path suffix before
    /// percent-decoding (Go `feature/taildrop/peerapi.go:73-82`).
    TaildropPut { encoded_name: String },
    /// A `/v0/put/` path with a method other than `GET` or `PUT` → `405`.
    TaildropMethodNotAllowed,
    /// `POST /v0/ingress` — a Tailscale ingress-relay Funnel hand-off to hijack + TLS-terminate.
    Ingress,
    /// A `/v0/ingress` path with a non-`POST` method → `405`.
    IngressMethodNotAllowed,
    /// `/`, with any method: the greeting a PeerAPI ping reads.
    Root,
    /// Anything else; handed to the DoH handler (`/dns-query`, else `404`).
    DohOrOther,
}

/// Classify a request by `method` and `full_path` (which may carry a `?query`). Mirrors Go's
/// `strings.CutPrefix(path, "/v0/put/")` for the Taildrop route (`GET` and `PUT`) and the exact
/// `/v0/ingress` match for the Funnel ingress route. Pure so the routing decision is unit-testable
/// without a live stream.
fn classify_route(method: &str, full_path: &str) -> Route {
    let raw_path = full_path.split('?').next().unwrap_or(full_path);
    if let Some(encoded_name) = raw_path.strip_prefix("/v0/put/") {
        return match method {
            "GET" => Route::TaildropGet {
                encoded_name: encoded_name.to_owned(),
            },
            "PUT" => Route::TaildropPut {
                encoded_name: encoded_name.to_owned(),
            },
            _ => Route::TaildropMethodNotAllowed,
        };
    }
    if raw_path == "/v0/ingress" {
        if method != "POST" {
            return Route::IngressMethodNotAllowed;
        }
        return Route::Ingress;
    }
    if raw_path == "/" {
        return Route::Root;
    }
    Route::DohOrOther
}

/// Browser-protection response headers sent on browser-like PeerAPI requests, matching Go
/// `ipn/ipnlocal/peerapi.go:408-413`.
const BROWSER_SECURITY_HEADERS: &str = "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; script-src 'none'; script-src-elem 'none'; script-src-attr 'none'; style-src 'unsafe-inline'\r\nX-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\n";

/// Whether a PeerAPI request looks like a browser and should receive [`BROWSER_SECURITY_HEADERS`],
/// matching Go `peerAPIRequestShouldGetSecurityHeaders` (`ipn/ipnlocal/peerapi.go:351-369`).
fn request_should_get_security_headers(req: &httparse::Request<'_, '_>) -> bool {
    let has_deflate = req
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("accept-encoding"))
        .filter_map(|h| std::str::from_utf8(h.value).ok())
        .flat_map(|v| v.split(','))
        .any(|tok| tok.trim().eq_ignore_ascii_case("deflate"));
    if has_deflate {
        return true;
    }
    if let Some(ua) = header_value(req, "user-agent")
        && (ua.starts_with("Mozilla/") || ua.bytes().filter(|&b| b == b' ').count() > 2)
    {
        return true;
    }
    if header_value(req, "accept-language").is_some_and(|v| !v.is_empty()) {
        return true;
    }
    false
}

/// The answer to `/`: Go greets every peer with a small page (v1.106.0
/// `ipn/ipnlocal/peerapi.go:453-467`), and a PeerAPI ping is a `HEAD` of it that expects a 200.
/// A `HEAD` gets the headers only.
fn root_response(method: &str, peer: std::net::IpAddr, extra_headers: &str) -> String {
    let body = format!(
        "<html>\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<body>\n\
         <h1>Hello, {peer}</h1>\nThis is my Tailscale device.\n"
    );
    let head = format!(
        "HTTP/1.1 200 OK\r\n{extra_headers}Content-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    if method == "HEAD" { head } else { head + &body }
}

/// Read from `stream` until the `\r\n\r\n` header terminator, returning the buffered bytes (which
/// may include the start of the body) and the offset just past the terminator. `Ok(None)` if the
/// peer closed before sending any bytes. Caps the header block at [`MAX_HEADERS`].
async fn read_headers(stream: &mut TcpStream) -> std::io::Result<Option<(Vec<u8>, usize)>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = find_header_end(&buf) {
            return Ok(Some((buf, pos)));
        }
        if buf.len() > MAX_HEADERS {
            // No terminator within the cap: treat as a malformed/abusive request. Returning the
            // oversized buffer with header_end past the end lets the caller emit 400 deterministically
            // — but simpler to signal here by returning an empty header_end sentinel is fragile, so
            // we just return what we have and let httparse fail (Partial) → 400.
            return Ok(Some((buf, 0)));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(if buf.is_empty() { None } else { Some((buf, 0)) });
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Look up a request header value case-insensitively.
fn header_value<'a>(req: &'a httparse::Request<'_, '_>, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .and_then(|h| std::str::from_utf8(h.value).ok())
}

/// Whether `addr` is one of this node's own tailnet addresses, mirroring Go
/// `peerAPIHandler.isAddressValid` (the `Host`-header destination check). The peerAPI is reachable
/// only on the node's own overlay IPs, so a request whose `Host` names any other address is not a
/// genuine peer call to us.
///
/// Tracking limitation vs Go: Go's `isAddressValid` first checks the per-peer masquerade addresses
/// (`SelfNodeV4MasqAddrForThisPeer`/`V6`) and, when set, validates the `Host` against *those* instead
/// of the node's own addresses. This fork does not thread per-peer masquerade into the runtime
/// [`Node`][ts_control::Node] (the wire field exists but is unused), so masquerade is not implemented
/// at all and there is no current divergence. If masquerade is ever added, this check MUST also
/// accept the masq address, or a masqueraded peer's legitimate request would be wrongly rejected.
fn is_self_address(view: &DnsView, addr: std::net::IpAddr) -> bool {
    view.self_node.as_ref().is_some_and(|n| {
        std::net::IpAddr::from(n.tailnet_address.ipv4.addr()) == addr
            || std::net::IpAddr::from(n.tailnet_address.ipv6.addr()) == addr
    })
}

/// Validate a peerAPI request before dispatch, mirroring Go `peerAPIHandler.validatePeerAPIRequest`
/// (`ipn/ipnlocal/peerapi.go`). The peerAPI is a private, peer-to-peer surface reachable only over
/// the tailnet; a browser or cross-origin caller must never be able to drive it (a DNS-rebinding /
/// CSRF guard). Three checks, all of which a genuine peer call passes and a hijacked browser request
/// fails:
///
/// 1. **No `Referer`** — a browser navigation/fetch sets one; a peer client does not.
/// 2. **No `Origin`** — likewise set by a browser for cross-origin requests.
/// 3. **`Host` is `peer` or one of our own tailnet addresses** — Go uses the literal `"peer"`
///    sentinel or an `addr:port` (`netip.ParseAddrPort`) that resolves to a self address
///    (`isAddressValid`); a rebinding attack arrives with the attacker's `Host`.
///
/// Returns `true` if the request is a legitimate peerAPI call. Applied to *every* route (taildrop,
/// ingress, DoH) at the single `route_conn` chokepoint, exactly as Go runs it in `ServeHTTP` before
/// any route dispatch.
fn validate_peerapi_request(req: &httparse::Request<'_, '_>, view: &DnsView) -> bool {
    // A browser sets Referer/Origin; a peer API client never does. Reject if either is present
    // (Go: non-empty Referer or Origin → "invalid peerapi request").
    if header_value(req, "referer").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if header_value(req, "origin").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    // Host must be the `peer` sentinel or an `addr:port` whose address is one of ours. We require the
    // `addr:port` form (parse as `SocketAddr`), exactly as Go's `netip.ParseAddrPort(r.Host)` does —
    // a bare IP with no port is rejected. Every real caller sends one (our own clients emit
    // `Host: <ip>:<port>`, and a Go peer dials `http://<ip>:<port>`), so this is strict-but-faithful.
    match header_value(req, "host") {
        Some("peer") => true,
        Some(host) => host
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|sa| is_self_address(view, sa.ip())),
        // A peer client always sends a Host (HTTP/1.1 requires it, and our own peers set it); a
        // missing Host is not a legitimate peerAPI call.
        None => false,
    }
}

/// The outcome of the Taildrop access gate.
#[derive(Debug, PartialEq, Eq)]
enum GateDecision {
    /// Accept the transfer.
    Allow,
    /// Reject with `403 Forbidden` (fail-closed): no store, missing node cap, or unknown source.
    Deny,
}

/// Snapshot the current retained peer-capability grants when a compiled packet filter is active, or
/// return `None` when no filter has been installed yet (Go `nodeBackend.peerCapsLocked` at
/// `ipn/ipnlocal/node_backend.go:459-462`: `if filt == nil { return nil }`).
fn current_cap_grants(
    filter_rx: &LiveFilterRx,
    cap_grants_rx: &watch::Receiver<CapGrants>,
) -> Option<CapGrants> {
    if filter_rx.borrow().is_none() {
        return None;
    }
    Some(cap_grants_rx.borrow().clone())
}

/// Resolve `ip` (after unmapping IPv4-mapped IPv6, Go `netaddr.Unmap` at
/// `ipn/ipnlocal/peerapi.go:210`) to the known tailnet node (peer or self) in `view`, by any single
/// address the node has, as WhoIs does (Go asks it, `peerapi.go:216`).
fn resolve_source_node(view: &DnsView, ip: std::net::IpAddr) -> Option<&ts_control::Node> {
    resolve_source_peer(view, ip).or_else(|| {
        let ip = ip.to_canonical();
        let me = view.self_node.as_ref()?;
        crate::status::node_ips(me).any(|a| a == ip).then_some(me)
    })
}

/// [`resolve_source_node`] without self: the peer whose packets come from `ip`
/// ([`peer_always_at`](crate::src_filter::peer_always_at)).
pub(crate) fn resolve_source_peer(
    view: &DnsView,
    ip: std::net::IpAddr,
) -> Option<&ts_control::Node> {
    crate::src_filter::peer_always_at(view.peers.as_ref()?, ip.to_canonical())
}

/// Whether `peer` is an untagged node owned by the same user as this untagged node — Go
/// `peerAPIHandler.IsSelfUntagged` (`ipn/ipnlocal/peerapi.go:236,274-276`,
/// `tailcfg/tailcfg.go:660-662`). Fail-closed: returns `false` when `user_id` is unset (`0`).
fn is_self_untagged(self_node: &ts_control::Node, peer: &ts_control::Node) -> bool {
    self_node.tags.is_empty()
        && peer.tags.is_empty()
        && self_node.user_id != 0
        && self_node.user_id == peer.user_id
}

/// Decide whether a `PUT /v0/put/` from `src` is authorized, given the live `view` and
/// `cap_grants`, mirroring Go `canPutFile` and `handlePeerPutWithBackend`
/// (`feature/taildrop/peerapi.go:27-33,64-71`, `feature/taildrop/ext.go:139`,
/// `ipn/ipnlocal/peerapi.go:220-276`). Fail-closed:
///
/// - No store configured ⇒ `Deny`.
/// - No self node or self node missing [`FILE_SHARING_NODE_CAP`] ⇒ `Deny`.
/// - Source IP does not resolve to a known tailnet peer or this node ⇒ `Deny`.
/// - Source peer is `UnsignedPeerAPIOnly` ⇒ `Deny` (`feature/taildrop/peerapi.go:28-31`).
/// - Otherwise allowed iff `IsSelfUntagged` holds **or** `cap_grants` grants
///   [`FILE_SHARING_SEND_PEER_CAP`] to `src` (`feature/taildrop/peerapi.go:32`).
///
/// Pure (no I/O) so it is unit-testable without a live stream.
fn gate_taildrop(
    view: &DnsView,
    cap_grants: &[ts_packetfilter_state::CapGrant],
    src: SocketAddr,
    store_configured: bool,
) -> GateDecision {
    if !store_configured {
        return GateDecision::Deny;
    }

    let Some(self_node) = view.self_node.as_ref() else {
        return GateDecision::Deny;
    };

    // Node-level opt-in: this node must hold the file-sharing capability
    // (Go `feature/taildrop/ext.go:139`, `feature/taildrop/peerapi.go:68-71`).
    if !self_node.has_node_attr(FILE_SHARING_NODE_CAP) {
        return GateDecision::Deny;
    }

    let Some(peer) = resolve_source_node(view, src.ip()) else {
        return GateDecision::Deny;
    };

    // Unsigned peers can never send files (Go `feature/taildrop/peerapi.go:28-31`).
    if peer.unsigned_peer_api_only {
        return GateDecision::Deny;
    }

    // Same-user untagged peer, OR peer holds `https://tailscale.com/cap/file-send`
    // (Go `feature/taildrop/peerapi.go:32`).
    if is_self_untagged(self_node, peer) {
        return GateDecision::Allow;
    }
    let caps = crate::status::peer_caps_for_src(cap_grants, src.ip(), peer, self_node);
    if caps.contains_key(FILE_SHARING_SEND_PEER_CAP) {
        GateDecision::Allow
    } else {
        GateDecision::Deny
    }
}

/// Decide whether a `POST /v0/ingress` from `src` is authorized, given the live `view` and
/// `cap_grants`, mirroring Go `peerAPIHandler.canIngress` (`ipn/ipnlocal/peerapi.go:634-636`,
/// `ipn/ipnlocal/serve.go:1684-1688`). Fail-closed:
///
/// - No self node or source IP does not resolve to a known tailnet node ⇒ `Deny`.
/// - Allowed iff `cap_grants` grants [`INGRESS_PEER_CAP`] to `src`. Tailscale Funnel ingress
///   relays are `UnsignedPeerAPIOnly` by design, and `peer_caps_for_src` preserves
///   [`INGRESS_PEER_CAP`] for them (Go `capsAllowedForUnsignedPeer`,
///   `ipn/ipnlocal/node_backend.go:448-453`). Any peer without the capability — including a
///   same-user peer or self — is refused.
///
/// Pure (no I/O) so it is unit-testable without a live stream.
fn gate_ingress(
    view: &DnsView,
    cap_grants: &[ts_packetfilter_state::CapGrant],
    src: SocketAddr,
) -> GateDecision {
    let Some(self_node) = view.self_node.as_ref() else {
        return GateDecision::Deny;
    };
    let Some(peer) = resolve_source_node(view, src.ip()) else {
        return GateDecision::Deny;
    };
    let caps = crate::status::peer_caps_for_src(cap_grants, src.ip(), peer, self_node);
    if caps.contains_key(INGRESS_PEER_CAP) {
        GateDecision::Allow
    } else {
        GateDecision::Deny
    }
}

/// Run [`gate_taildrop`] against the view of `view_rx` and the live grants, returning the authorized peer's
/// stable node ID (Go `clientID(h.Peer().StableID())`, `feature/taildrop/peerapi.go:86,125`) when
/// allowed.
fn taildrop_authorized_client_id(
    view_rx: &watch::Receiver<Arc<DnsView>>,
    filter_rx: &LiveFilterRx,
    cap_grants_rx: &watch::Receiver<CapGrants>,
    src: SocketAddr,
    store_configured: bool,
) -> Option<String> {
    let view = view_rx.borrow().clone();
    let grants = current_cap_grants(filter_rx, cap_grants_rx);
    let grants = grants.as_deref().map_or(&[][..], Vec::as_slice);
    if gate_taildrop(&view, grants, src, store_configured) != GateDecision::Allow {
        return None;
    }
    let peer = resolve_source_node(&view, src.ip())?;
    Some(peer.stable_id.0.clone())
}

/// Run [`gate_taildrop`] against the view of `view_rx` and the live grants.
fn taildrop_allowed(
    view_rx: &watch::Receiver<Arc<DnsView>>,
    filter_rx: &LiveFilterRx,
    cap_grants_rx: &watch::Receiver<CapGrants>,
    src: SocketAddr,
    store_configured: bool,
) -> bool {
    taildrop_authorized_client_id(view_rx, filter_rx, cap_grants_rx, src, store_configured)
        .is_some()
}

/// Run [`gate_ingress`] against the view of `view_rx` and the live grants.
fn ingress_allowed(
    view_rx: &watch::Receiver<Arc<DnsView>>,
    filter_rx: &LiveFilterRx,
    cap_grants_rx: &watch::Receiver<CapGrants>,
    src: SocketAddr,
) -> bool {
    let view = view_rx.borrow().clone();
    let grants = current_cap_grants(filter_rx, cap_grants_rx);
    let grants = grants.as_deref().map_or(&[][..], Vec::as_slice);
    gate_ingress(&view, grants, src) == GateDecision::Allow
}

/// The exact hijack reply written to a `/v0/ingress` connection before it becomes a raw bidi stream:
/// `HTTP/1.1 101 Switching Protocols\r\n\r\n` (Go writes the same to upgrade the relay conn). Pure so
/// the wire bytes are unit-testable.
fn ingress_101_response() -> &'static [u8] {
    b"HTTP/1.1 101 Switching Protocols\r\n\r\n"
}

/// Handle one `POST /v0/ingress` Funnel hand-off from the Tailscale ingress relay.
///
/// Fail-closed in order (Go `ipn/ipnlocal/serve.go:1684-1739`): (1) the source must hold
/// [`INGRESS_PEER_CAP`] ([`gate_ingress`]) else `403` (checked first so an unauthorized peer cannot
/// probe whether a funnel listener is active); (2) the `Tailscale-Ingress-Target` header must be
/// a `host:port` (a malformed relay POST → `400`); (3) a funnel listener must be active for exactly
/// that target — the shared slot must hold its [`FunnelIngressSink`](crate::funnel::FunnelIngressSink) — else `404` (no
/// `listen_funnel` was called, so we must NOT hijack a conn nothing will serve). Only then do we
/// write `101 Switching Protocols` to hijack the connection into a raw stream and push it (with the
/// parsed target/src) to the funnel manager's sink. If the sink is full/closed at push time, the
/// (already-hijacked) connection is dropped (fail-closed) — we never fall back to anything.
///
/// Anti-leak: the hijacked stream is the overlay peerAPI connection (never a host socket); TLS is
/// terminated downstream by the funnel manager on that same overlay stream.
#[allow(clippy::too_many_arguments)]
async fn handle_ingress(
    mut stream: TcpStream,
    extra_headers: &str,
    target: Option<String>,
    src_header: Option<String>,
    src: SocketAddr,
    view_rx: &watch::Receiver<Arc<DnsView>>,
    filter_rx: &LiveFilterRx,
    cap_grants_rx: &watch::Receiver<CapGrants>,
    funnel_ingress: &FunnelIngressSlot,
) -> std::io::Result<()> {
    // (1) Capability gate first (Go `ipn/ipnlocal/serve.go:1684-1688`): deny peers without
    // `https://tailscale.com/cap/ingress` before validating headers or leaking funnel state.
    if !ingress_allowed(view_rx, filter_rx, cap_grants_rx, src) {
        return write_status_with_headers(&mut stream, "403 Forbidden", extra_headers).await;
    }

    // (2) The target header is mandatory — it names the service this node must serve.
    let Some(target) = target.filter(|target| crate::funnel::is_host_port(target)) else {
        return write_status_with_headers(&mut stream, "400 Bad Request", extra_headers).await;
    };

    // (3) A funnel listener must be active for that target (sink installed). Snapshot the sink under the lock, then
    // release it before any await — never hold a std Mutex across `.await`.
    let sink = {
        let guard = funnel_ingress.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(&target).cloned()
    };
    let Some(sink) = sink else {
        return write_status_with_headers(&mut stream, "404 Not Found", extra_headers).await;
    };

    // Hijack: switch the connection into a raw bidirectional stream. From here on the bytes are the
    // public client's TLS, terminated downstream by the funnel manager.
    stream.write_all(ingress_101_response()).await?;
    stream.flush().await?;

    let conn = IngressConn {
        target,
        src: src_header.unwrap_or_default(),
        stream,
    };
    if sink.send(conn).await.is_err() {
        // The funnel manager (or its receiver) is gone, or the sink is saturated and the embedder
        // can't keep up: the connection is already hijacked, so we can only drop it (fail-closed).
        // `conn.stream` is moved into `send`; on error it is returned and dropped here, closing the
        // overlay flow.
        tracing::debug!(%src, "funnel ingress: sink closed/full; dropping hijacked conn");
    }
    Ok(())
}

/// Parse the optional resume `Range: bytes=<start>-` header into a starting offset (Go
/// `feature/taildrop/peerapi.go:129-135`).
///
/// Absent header → `Ok(0)`. When present, only a single `Range` header containing valid UTF-8 and
/// a single open-ended byte range (`bytes=<u64>-`) is accepted; invalid UTF-8, multiple `Range`
/// headers, closed ranges (`bytes=0-10`), suffix ranges (`bytes=-5`), multi-ranges, wrong units,
/// or overflowing offsets return `Err(())` so the handler replies `400 Bad Request`.
fn parse_range_offset(req: &httparse::Request<'_, '_>) -> Result<u64, ()> {
    let mut found: Option<&[u8]> = None;
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("range") {
            if found.is_some() {
                return Err(());
            }
            found = Some(h.value);
        }
    }
    let Some(raw) = found else {
        return Ok(0);
    };
    let val = std::str::from_utf8(raw).map_err(|_| ())?.trim();
    if val.is_empty() {
        return Ok(0);
    }
    let rest = val.strip_prefix("bytes=").ok_or(())?;
    // Reject multiple ranges or closed ranges (`Length != 0` in Go's `httphdr.ParseRange`).
    let (start, end) = rest.split_once('-').ok_or(())?;
    if !end.trim().is_empty() || start.is_empty() || !start.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    start.parse::<u64>().map_err(|_| ())
}

/// Strict percent-decode of a URL path segment (`%XX` → byte), matching Go `url.PathUnescape`
/// (`feature/taildrop/peerapi.go:78-82`). Returns `None` on malformed `%` escapes or invalid
/// UTF-8 so callers answer `400 Bad Request`.
fn percent_decode_strict(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push((hi * 16 + lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// Write an empty-body HTTP/1.1 status response to any async stream, with optional pre-formatted
/// headers (each ending in `\r\n`).
///
/// Has its own time limit, because some callers have none. A request gives its slot back also when
/// the peer does not read the answer.
async fn write_http_status<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    status: &str,
    extra_headers: &str,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\n{extra_headers}Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    write_bounded(stream, resp.as_bytes()).await
}

/// Write and flush `resp`, or fail with [`std::io::ErrorKind::TimedOut`] after [`IDLE_TIMEOUT`].
async fn write_bounded<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    resp: &[u8],
) -> std::io::Result<()> {
    timeout(IDLE_TIMEOUT, async {
        stream.write_all(resp).await?;
        stream.flush().await
    })
    .await?
}

/// Handle one `GET /v0/put/` (list partials) or `GET /v0/put/<name>` (stream block checksums)
/// Taildrop resume request (Go `feature/taildrop/peerapi.go:85-123`).
#[allow(clippy::too_many_arguments)]
async fn handle_taildrop_get(
    stream: InsideLock<'_, TcpStream>,
    extra_headers: &str,
    encoded_name: String,
    src: SocketAddr,
    view_rx: &watch::Receiver<Arc<DnsView>>,
    filter_rx: &LiveFilterRx,
    cap_grants_rx: &watch::Receiver<CapGrants>,
    taildrop: Option<Arc<TaildropStore>>,
) -> std::io::Result<()> {
    handle_taildrop_get_stream(
        stream,
        extra_headers,
        encoded_name,
        src,
        view_rx,
        filter_rx,
        cap_grants_rx,
        taildrop,
    )
    .await
}

/// Stream-generic implementation of [`handle_taildrop_get`] so tests drive the real production
/// handler over `tokio::io::duplex`.
#[allow(clippy::too_many_arguments)]
async fn handle_taildrop_get_stream<S: AsyncWriteExt + Unpin>(
    mut stream: S,
    extra_headers: &str,
    encoded_name: String,
    src: SocketAddr,
    view_rx: &watch::Receiver<Arc<DnsView>>,
    filter_rx: &LiveFilterRx,
    cap_grants_rx: &watch::Receiver<CapGrants>,
    taildrop: Option<Arc<TaildropStore>>,
) -> std::io::Result<()> {
    let Some(store) = taildrop else {
        return write_http_status(&mut stream, "403 Forbidden", extra_headers).await;
    };
    let Some(client_id) =
        taildrop_authorized_client_id(view_rx, filter_rx, cap_grants_rx, src, true)
    else {
        return write_http_status(&mut stream, "403 Forbidden", extra_headers).await;
    };

    if encoded_name.is_empty() {
        // `GET /v0/put/`: return JSON array of this peer's partial filenames, or `null\n` when
        // empty (matching Go `var ret []string`, `feature/taildrop/resume.go:61`, `peerapi.go:93`).
        let list_res = tokio::task::spawn_blocking(move || store.partial_files(&client_id))
            .await
            .map_err(std::io::Error::other)?;
        match list_res {
            Ok(files) => {
                let mut body = if files.is_empty() {
                    b"null".to_vec()
                } else {
                    serde_json::to_vec(&files).unwrap_or_else(|_| b"null".to_vec())
                };
                body.push(b'\n');
                let head = format!(
                    "HTTP/1.1 200 OK\r\n{extra_headers}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(head.as_bytes()).await?;
                stream.write_all(&body).await?;
                stream.flush().await
            }
            Err(TaildropError::InvalidFileName) => {
                write_http_status(&mut stream, "400 Bad Request", extra_headers).await
            }
            Err(TaildropError::Busy) => {
                write_http_status(&mut stream, "503 Service Unavailable", extra_headers).await
            }
            Err(e) => {
                tracing::warn!(error = %e, %src, "taildrop get partial list: error");
                write_http_status(&mut stream, "500 Internal Server Error", extra_headers).await
            }
        }
    } else {
        // `GET /v0/put/<name>`: stream newline-delimited `BlockChecksum` JSON objects.
        // Run file open, disk reads, and SHA-256 hashing on blocking threads so a peer cannot
        // starve the async runtime; enforce per-peer and global concurrency caps (`503`).
        let Some(name) = percent_decode_strict(&encoded_name) else {
            return write_http_status(&mut stream, "400 Bad Request", extra_headers).await;
        };
        let open_res =
            tokio::task::spawn_blocking(move || store.open_partial_hasher(&client_id, &name))
                .await
                .map_err(std::io::Error::other)?;
        let mut hasher = match open_res {
            Ok(h) => h,
            Err(TaildropError::InvalidFileName) => {
                return write_http_status(&mut stream, "400 Bad Request", extra_headers).await;
            }
            Err(TaildropError::Busy) => {
                return write_http_status(&mut stream, "503 Service Unavailable", extra_headers)
                    .await;
            }
            Err(e) => {
                tracing::warn!(error = %e, %src, "taildrop get partial hashes: open error");
                return write_http_status(&mut stream, "500 Internal Server Error", extra_headers)
                    .await;
            }
        };
        let head = format!(
            "HTTP/1.1 200 OK\r\n{extra_headers}Content-Type: application/x-ndjson\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await?;
        const BLOCKS_PER_BATCH: usize = 16;
        loop {
            let (returned_hasher, batch_res) = tokio::task::spawn_blocking(move || {
                let res = hasher.next_blocks(BLOCKS_PER_BATCH);
                (hasher, res)
            })
            .await
            .map_err(std::io::Error::other)?;
            hasher = returned_hasher;
            match batch_res {
                Ok(blocks) if blocks.is_empty() => break,
                Ok(blocks) => {
                    for cs in blocks {
                        let mut line = serde_json::to_vec(&cs).unwrap_or_default();
                        line.push(b'\n');
                        stream.write_all(&line).await?;
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, %src, "taildrop get partial hashes: read error");
                    break;
                }
            }
        }
        stream.flush().await
    }
}

/// Framing of an incoming `PUT /v0/put/<name>` request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PutBodyFraming {
    /// Explicit `Content-Length: <n>`.
    ContentLength(u64),
    /// `Transfer-Encoding: chunked` (unknown total length, Go `feature/taildrop/send.go:73,142`).
    Chunked,
}

/// Parse `Transfer-Encoding` / `Content-Length` for a Taildrop PUT. Rejects ambiguous requests
/// carrying both headers, duplicate `Content-Length`, or unsupported transfer codings.
fn parse_put_body_framing(req: &httparse::Request<'_, '_>) -> Result<PutBodyFraming, ()> {
    let mut te_values = Vec::new();
    let mut cl_values = Vec::new();
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            te_values.push(std::str::from_utf8(h.value).map_err(|_| ())?);
        } else if h.name.eq_ignore_ascii_case("content-length") {
            cl_values.push(std::str::from_utf8(h.value).map_err(|_| ())?);
        }
    }
    if !te_values.is_empty() {
        if !cl_values.is_empty() {
            return Err(());
        }
        let tokens: Vec<&str> = te_values
            .into_iter()
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .collect();
        if tokens.len() == 1 && tokens[0].eq_ignore_ascii_case("chunked") {
            return Ok(PutBodyFraming::Chunked);
        }
        return Err(());
    }
    if cl_values.len() != 1 {
        return Err(());
    }
    cl_values[0]
        .trim()
        .parse::<u64>()
        .map(PutBodyFraming::ContentLength)
        .map_err(|_| ())
}

/// Handle one `PUT /v0/put/<name>` Taildrop transfer.
///
/// On success writes `200 OK` with body `"{}\n"` (Go's `taildropResp`). The access gate
/// ([`gate_taildrop`]) is enforced first (fail-closed `403`). The file name is percent-decoded then
/// handed to [`TaildropStore::put_file_for_client_with_length`], whose
/// [`validate_base_name`][crate::taildrop::validate_base_name] is the security boundary. Error
/// mapping mirrors Go: `InvalidFileName` → `400`, `FileExists` → `409 Conflict`, `Io` → `500`.
#[allow(clippy::too_many_arguments)]
async fn handle_taildrop_put(
    stream: InsideLock<'_, TcpStream>,
    seed: Vec<u8>,
    header_end: usize,
    extra_headers: &str,
    encoded_name: String,
    offset: Result<u64, ()>,
    framing: Result<PutBodyFraming, ()>,
    src: SocketAddr,
    view_rx: &watch::Receiver<Arc<DnsView>>,
    filter_rx: &LiveFilterRx,
    cap_grants_rx: &watch::Receiver<CapGrants>,
    taildrop: Option<Arc<TaildropStore>>,
) -> std::io::Result<()> {
    handle_taildrop_put_stream(
        stream,
        seed,
        header_end,
        extra_headers,
        encoded_name,
        offset,
        framing,
        src,
        view_rx,
        filter_rx,
        cap_grants_rx,
        taildrop,
    )
    .await
}

/// Stream-generic implementation of [`handle_taildrop_put`] so tests drive the real production
/// handler over `tokio::io::duplex`.
#[allow(clippy::too_many_arguments)]
async fn handle_taildrop_put_stream<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    mut stream: S,
    seed: Vec<u8>,
    header_end: usize,
    extra_headers: &str,
    encoded_name: String,
    offset: Result<u64, ()>,
    framing: Result<PutBodyFraming, ()>,
    src: SocketAddr,
    view_rx: &watch::Receiver<Arc<DnsView>>,
    filter_rx: &LiveFilterRx,
    cap_grants_rx: &watch::Receiver<CapGrants>,
    taildrop: Option<Arc<TaildropStore>>,
) -> std::io::Result<()> {
    // Access gate first — before any name decode or filesystem path is built.
    let Some(store) = taildrop else {
        return write_http_status(&mut stream, "403 Forbidden", extra_headers).await;
    };
    let Some(client_id) =
        taildrop_authorized_client_id(view_rx, filter_rx, cap_grants_rx, src, true)
    else {
        return write_http_status(&mut stream, "403 Forbidden", extra_headers).await;
    };

    let Some(name) = percent_decode_strict(&encoded_name) else {
        return write_http_status(&mut stream, "400 Bad Request", extra_headers).await;
    };
    let Ok(offset) = offset else {
        return write_http_status(&mut stream, "400 Bad Request", extra_headers).await;
    };
    let Ok(framing) = framing else {
        return write_http_status(&mut stream, "400 Bad Request", extra_headers).await;
    };

    let body_seed = seed[header_end..].to_vec();
    let put_res = match framing {
        PutBodyFraming::ContentLength(content_length) => {
            let Some(expected_len) = offset.checked_add(content_length) else {
                return write_http_status(&mut stream, "400 Bad Request", extra_headers).await;
            };
            let reader = IdleTimeoutReader::new(
                BodyReader::new(body_seed, &mut stream, content_length),
                IDLE_TIMEOUT,
            );
            store
                .put_file_for_client_with_length(
                    &client_id,
                    &name,
                    reader,
                    offset,
                    Some(expected_len),
                )
                .await
        }
        PutBodyFraming::Chunked => {
            // The time limit is below the decoder: chunk framing also shows that the peer sends.
            let reader = ChunkedBodyReader::new(
                body_seed,
                IdleTimeoutReader::new(&mut stream, IDLE_TIMEOUT),
            );
            store
                .put_file_for_client_with_length(&client_id, &name, reader, offset, None)
                .await
        }
    };

    match put_res {
        Ok(_total) => {
            write_bounded(
                &mut stream,
                &taildrop_ok_response_with_headers(extra_headers),
            )
            .await
        }
        Err(TaildropError::InvalidFileName) => {
            write_http_status(&mut stream, "400 Bad Request", extra_headers).await
        }
        Err(TaildropError::FileExists) => {
            write_http_status(&mut stream, "409 Conflict", extra_headers).await
        }
        Err(TaildropError::Busy) => {
            write_http_status(&mut stream, "503 Service Unavailable", extra_headers).await
        }
        Err(TaildropError::Io(e)) if is_address_moved_outside_lock(&e) => Ok(()),
        Err(TaildropError::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut => {
            tracing::debug!(error = %e, %src, "taildrop put: upload timed out while idle");
            Ok(())
        }
        Err(TaildropError::Io(e)) => {
            tracing::warn!(error = %e, %src, "taildrop put: I/O error");
            write_http_status(&mut stream, "500 Internal Server Error", extra_headers).await
        }
    }
}

/// The full Taildrop success response bytes: `200 OK` with body exactly `"{}\n"` and
/// `Content-Length: 3` (Go `taildropResp`). Pure so the exact wire bytes are unit-testable.
#[cfg(test)]
fn taildrop_ok_response() -> Vec<u8> {
    taildrop_ok_response_with_headers("")
}

fn taildrop_ok_response_with_headers(extra_headers: &str) -> Vec<u8> {
    const BODY: &[u8] = b"{}\n";
    let head = format!(
        "HTTP/1.1 200 OK\r\n{extra_headers}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        BODY.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(BODY);
    out
}

/// Wraps an [`AsyncRead`] and arms an idle deadline only when a read has to wait (`Poll::Pending`).
///
/// Starting the timer on `Poll::Pending` and clearing it on `Poll::Ready` ensures slow disk writes
/// between reads do not consume the idle budget, while a peer that stops sending bytes times out
/// with [`std::io::ErrorKind::TimedOut`] instead of holding a request slot indefinitely.
struct IdleTimeoutReader<R> {
    inner: R,
    idle_timeout: Duration,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<R> IdleTimeoutReader<R> {
    fn new(inner: R, idle_timeout: Duration) -> Self {
        Self {
            inner,
            idle_timeout,
            sleep: None,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for IdleTimeoutReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(res) => {
                self.sleep = None;
                Poll::Ready(res)
            }
            Poll::Pending => {
                let idle_timeout = self.idle_timeout;
                let sleep = self
                    .sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(idle_timeout)));
                match sleep.as_mut().poll(cx) {
                    Poll::Ready(()) => Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "peerapi upload idle timeout",
                    ))),
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }
}

/// Maximum length of a single chunk-size line (`<hex>[;ext]\r\n`) accepted by [`ChunkedBodyReader`].
const MAX_CHUNK_LINE: usize = 4 * 1024;

/// Streaming RFC 9112 §7.1 HTTP/1.1 `Transfer-Encoding: chunked` body decoder over an already-read
/// seed buffer followed by an [`AsyncRead`] stream.
///
/// Errors with [`std::io::ErrorKind::UnexpectedEof`] if the stream ends before the terminating
/// `0\r\n...\r\n` chunk, so a cut-off chunked Taildrop upload is never finalized as complete.
struct ChunkedBodyReader<S> {
    buf: Vec<u8>,
    pos: usize,
    stream: S,
    state: ChunkState,
}

enum ChunkState {
    ReadSizeLine,
    ReadData { remaining: u64 },
    ReadDataCrlf,
    ReadTrailers { consumed: usize },
    Done,
}

impl<S> ChunkedBodyReader<S> {
    fn new(seed: Vec<u8>, stream: S) -> Self {
        Self {
            buf: seed,
            pos: 0,
            stream,
            state: ChunkState::ReadSizeLine,
        }
    }

    fn buffered(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn consume(&mut self, n: usize) {
        self.pos += n;
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
    }
}

impl<S: AsyncRead + Unpin> ChunkedBodyReader<S> {
    /// Pull at least one more byte from `self.stream` into `self.buf`. Returns `Ok(true)` if
    /// bytes were appended, or `Ok(false)` on underlying EOF.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<bool>> {
        if self.pos > 0 && self.pos * 2 >= self.buf.len() {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let mut tmp = [0u8; 4096];
        let mut read_buf = ReadBuf::new(&mut tmp);
        ready!(Pin::new(&mut self.stream).poll_read(cx, &mut read_buf))?;
        let n = read_buf.filled().len();
        if n == 0 {
            return Poll::Ready(Ok(false));
        }
        self.buf.extend_from_slice(read_buf.filled());
        Poll::Ready(Ok(true))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ChunkedBodyReader<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            match self.state {
                ChunkState::Done => return Poll::Ready(Ok(())),
                ChunkState::ReadSizeLine => {
                    if let Some(crlf) = self.buffered().windows(2).position(|w| w == b"\r\n") {
                        let line = std::str::from_utf8(&self.buffered()[..crlf]).map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "non-UTF-8 chunk size line",
                            )
                        })?;
                        let size_hex = line.split(';').next().unwrap_or("").trim();
                        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "malformed chunk size",
                            )));
                        }
                        let size = u64::from_str_radix(size_hex, 16).map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "chunk size overflow",
                            )
                        })?;
                        self.consume(crlf + 2);
                        self.state = if size == 0 {
                            ChunkState::ReadTrailers { consumed: 0 }
                        } else {
                            ChunkState::ReadData { remaining: size }
                        };
                        continue;
                    }
                    if self.buffered().len() > MAX_CHUNK_LINE {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "chunk size line too long",
                        )));
                    }
                    if !ready!(self.poll_fill(cx))? {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "eof before chunk size line",
                        )));
                    }
                }
                ChunkState::ReadData { remaining } => {
                    if out.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let want = remaining.min(out.remaining() as u64) as usize;
                    if !self.buffered().is_empty() {
                        let take = want.min(self.buffered().len());
                        out.put_slice(&self.buffered()[..take]);
                        self.consume(take);
                        let left = remaining - take as u64;
                        self.state = if left == 0 {
                            ChunkState::ReadDataCrlf
                        } else {
                            ChunkState::ReadData { remaining: left }
                        };
                        return Poll::Ready(Ok(()));
                    }
                    let n = {
                        let dst = out.initialize_unfilled_to(want);
                        let mut sub = ReadBuf::new(dst);
                        ready!(Pin::new(&mut self.stream).poll_read(cx, &mut sub))?;
                        sub.filled().len()
                    };
                    if n == 0 {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "eof in the middle of chunk data",
                        )));
                    }
                    out.advance(n);
                    let left = remaining - n as u64;
                    self.state = if left == 0 {
                        ChunkState::ReadDataCrlf
                    } else {
                        ChunkState::ReadData { remaining: left }
                    };
                    return Poll::Ready(Ok(()));
                }
                ChunkState::ReadDataCrlf => {
                    if self.buffered().len() >= 2 {
                        if &self.buffered()[..2] != b"\r\n" {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "missing CRLF after chunk data",
                            )));
                        }
                        self.consume(2);
                        self.state = ChunkState::ReadSizeLine;
                        continue;
                    }
                    if !ready!(self.poll_fill(cx))? {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "eof before chunk CRLF",
                        )));
                    }
                }
                ChunkState::ReadTrailers { consumed } => {
                    if let Some(crlf) = self.buffered().windows(2).position(|w| w == b"\r\n") {
                        let line_len = crlf + 2;
                        let total = consumed.saturating_add(line_len);
                        if total > MAX_HEADERS {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "chunked trailers too large",
                            )));
                        }
                        self.consume(line_len);
                        if crlf == 0 {
                            self.state = ChunkState::Done;
                            return Poll::Ready(Ok(()));
                        }
                        self.state = ChunkState::ReadTrailers { consumed: total };
                        continue;
                    }
                    if consumed.saturating_add(self.buffered().len()) > MAX_HEADERS {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "chunked trailers too large",
                        )));
                    }
                    if !ready!(self.poll_fill(cx))? {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "eof before terminating chunk trailer CRLF",
                        )));
                    }
                }
            }
        }
    }
}

/// An [`AsyncRead`] over a request body that yields exactly `remaining` bytes: first the bytes
/// already buffered while reading headers (`seed`), then bytes pulled from the underlying stream,
/// stopping at the declared `Content-Length`. This gives [`TaildropStore::put_file`] a reader that
/// hits EOF at the body boundary so it never blocks waiting for bytes past the body or over-reads
/// into a (non-existent here) next request.
/// Generic over the underlying byte source so the production `&mut TcpStream` (the netstack stream)
/// works by inference while tests can drive it over any `AsyncRead`, e.g. a `tokio::io::duplex`
/// half — the netstack `TcpStream` is a concrete, privately-constructed type that can't be built in
/// a test, so this is the only way to exercise the cap against a real async stream.
struct BodyReader<S> {
    seed: std::io::Cursor<Vec<u8>>,
    stream: S,
    remaining: u64,
}

impl<S> BodyReader<S> {
    fn new(seed: Vec<u8>, stream: S, content_length: u64) -> Self {
        // The seed may hold more than the body in pathological pipelined cases; cap it.
        let seed = if seed.len() as u64 > content_length {
            seed[..content_length as usize].to_vec()
        } else {
            seed
        };
        let remaining = content_length.saturating_sub(seed.len() as u64);
        Self {
            seed: std::io::Cursor::new(seed),
            stream,
            remaining,
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for BodyReader<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // Drain the seed first (synchronous, in-memory).
        if (self.seed.position() as usize) < self.seed.get_ref().len() {
            let dst = buf.initialize_unfilled();
            let n = std::io::Read::read(&mut self.seed, dst)?;
            buf.advance(n);
            return std::task::Poll::Ready(Ok(()));
        }

        if self.remaining == 0 {
            // Body fully delivered: report EOF so `put_file`'s copy loop terminates.
            return std::task::Poll::Ready(Ok(()));
        }

        // Read from the stream, but never past the remaining body length. `limited` is a sub-view
        // over `buf`'s unfilled region; read into it in a scope so its mutable borrow of `buf` ends
        // before we advance `buf` by however many bytes landed.
        let want = self.remaining.min(buf.remaining() as u64) as usize;
        let n = {
            let dst = buf.initialize_unfilled_to(want);
            let mut sub = ReadBuf::new(dst);
            let stream = std::pin::Pin::new(&mut self.stream);
            ready!(tokio::io::AsyncRead::poll_read(stream, cx, &mut sub))?;
            sub.filled().len()
        };
        buf.advance(n);
        self.remaining -= n as u64;
        std::task::Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use kameo::actor::Spawn;
    use netstack::HasChannel;

    use super::*;
    use crate::{env::ForwarderConfig, magic_dns::MagicDnsActor, security::SecurityGuard};

    fn start(
        config: &ts_control::Config,
        channel: Channel,
    ) -> (SecurityGuard, ActorRef<MagicDnsActor>, Env) {
        let (shutdown, rx) = watch::channel(false);
        let env = Env::new(
            ts_keys::NodeState::generate(),
            rx,
            ForwarderConfig::from_control_config(config),
        );
        let mut guard = SecurityGuard::new(shutdown);
        guard.watch(&env.bus);
        let actor = MagicDnsActor::spawn((
            env.clone(),
            channel,
            watch::channel(None).1,
            watch::channel(Default::default()).1,
            None,
        ));
        guard.watch(&actor);
        (guard, actor, env)
    }

    /// [`start`] for the actor of TUN mode.
    #[cfg(feature = "tun")]
    fn start_tun(
        config: &ts_control::Config,
        channel: Channel,
    ) -> (SecurityGuard, ActorRef<crate::tun_actor::TunActor>, Env) {
        let server = config.peerapi_port.map(|port| Server {
            port,
            channel,
            filter_rx: watch::channel(None).1,
            cap_grants_rx: watch::channel(Default::default()).1,
            app_connector: None,
        });
        let to_netstack = crate::tun_endpoints::ToNetstack {
            endpoints: Default::default(),
            queue: crate::dataplane::overlay_queue().0,
        };
        spawn_tun(config, server, to_netstack)
    }

    /// The actor of TUN mode, with a device that no platform can build.
    #[cfg(feature = "tun")]
    pub(crate) fn spawn_tun(
        config: &ts_control::Config,
        server: Option<Server>,
        to_netstack: crate::tun_endpoints::ToNetstack,
    ) -> (SecurityGuard, ActorRef<crate::tun_actor::TunActor>, Env) {
        let (shutdown, rx) = watch::channel(false);
        let mut env = Env::new(
            ts_keys::NodeState::generate(),
            rx,
            ForwarderConfig::from_control_config(config),
        );
        env.tailnet_ipv6 = true;
        let mut guard = SecurityGuard::new(shutdown);
        guard.watch(&env.bus);
        let (up, _) = crate::dataplane::OverlayToDataplane::for_test(env.datapath_activity.clone());
        let actor = crate::tun_actor::TunActor::spawn((
            env.clone(),
            ts_control::TunConfig {
                name: Some("a name that is too long for an interface".to_owned()),
                mtu: None,
            },
            up,
            crate::dataplane::overlay_queue().1,
            watch::channel(None).0,
            watch::channel(None).0,
            to_netstack,
            server,
        ));
        guard.watch(&actor);
        (guard, actor, env)
    }

    #[tokio::test]
    async fn startup_waits_for_the_advertised_listener() {
        waits_for_the_advertised_listener(start).await;
        #[cfg(feature = "tun")]
        waits_for_the_advertised_listener(start_tun).await;
    }

    async fn waits_for_the_advertised_listener<A: kameo::Actor>(
        start: fn(&ts_control::Config, Channel) -> (SecurityGuard, ActorRef<A>, Env),
    ) {
        use netstack::netcore::{Command, Request, smoltcp::time::Instant, tcp::listen};

        async fn next_tcp(stack: &mut netstack::CoreStack) -> Request {
            loop {
                let request = stack.wait_for_cmd().await.unwrap();
                if matches!(request.command, Command::TcpListen(_)) {
                    return request;
                }
                stack.process_one_cmd(request);
            }
        }

        let config = ts_control::Config {
            peerapi_port: Some(43210),
            accept_dns: false,
            ..Default::default()
        };
        let mut stack = netstack::CoreStack::new(Default::default(), Instant::ZERO);
        let (guard, actor, mut env) = start(&config, stack.command_channel());
        // Drive the overlay one command at a time. Withhold the TCP bind acknowledgement
        // and check the same startup barrier Runtime::spawn awaits before starting control.
        timeout(Duration::from_secs(5), async {
            let ready = guard.ready(&actor);
            tokio::pin!(ready);
            let bind = next_tcp(&mut stack).await;
            assert!(futures::poll!(&mut ready).is_pending());
            stack.process_one_cmd(bind);
            ready.await.unwrap();

            let accept = next_tcp(&mut stack).await;
            let Command::TcpListen(listen::Command::AcceptPending { handle, .. }) = accept.command
            else {
                panic!("expected accept on the original listener");
            };
            assert_eq!(handle.port(), config.advertised_services()[0].port);
            // Lose the listener after startup. The watched actor must stop with it.
            drop(accept.resp);
            drop(env.shutdown.wait_for(|stopping| *stopping).await.unwrap());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn startup_rejects_an_occupied_overlay_port() {
        rejects_an_occupied_overlay_port(start).await;
        #[cfg(feature = "tun")]
        rejects_an_occupied_overlay_port(start_tun).await;
    }

    async fn rejects_an_occupied_overlay_port<A: kameo::Actor>(
        start: fn(&ts_control::Config, Channel) -> (SecurityGuard, ActorRef<A>, Env),
    ) {
        let (mut stack, _pipe) = netstack::piped(Default::default());
        let channel = stack.command_channel();
        let task = tokio::spawn(async move { stack.run_tokio().await });
        let occupied = channel
            .tcp_listen("100.64.0.1:43210".parse().unwrap())
            .await
            .unwrap();
        let config = ts_control::Config {
            peerapi_port: Some(occupied.local_addr().port()),
            ..Default::default()
        };
        let (guard, actor, env) = start(&config, channel);
        assert!(guard.ready(&actor).await.is_err());
        assert!(*env.shutdown.borrow());
        task.abort();
    }

    #[tokio::test]
    async fn startup_rejects_zero_before_control() {
        let config = ts_control::Config {
            server_url: "http://127.0.0.1:0".parse().unwrap(),
            disable_port_mapper: true,
            peerapi_port: Some(0),
            ..Default::default()
        };
        let err = crate::Runtime::spawn(config, None, ts_keys::NodeState::generate())
            .await
            .err()
            .expect("a zero peerAPI port must stop runtime startup");
        assert_eq!(
            err.target_actor.unwrap().ty,
            std::any::type_name::<MagicDnsActor>()
        );
    }

    #[tokio::test]
    async fn startup_keeps_default_and_inbox_only_off_the_network() {
        let (mut stack, _pipe) = netstack::piped(Default::default());
        let channel = stack.command_channel();
        let task = tokio::spawn(async move { stack.run_tokio().await });
        let (root, _store) = tmp_store();
        std::fs::write(root.join("received"), b"abc").unwrap();
        for taildrop_dir in [None, Some(root.clone())] {
            let config = ts_control::Config {
                taildrop_dir,
                ..Default::default()
            };
            let (guard, actor, env) = start(&config, channel.clone());
            guard.ready(&actor).await.unwrap();
            assert!(config.advertised_services().is_empty());
            assert!(channel.bound_tcp_ports().await.unwrap().is_empty());
            assert_eq!(env.taildrop_store.is_some(), config.taildrop_dir.is_some());
            if let Some(store) = env.taildrop_store {
                assert_eq!(store.open_file("received").unwrap().1, 3);
            }
        }
        task.abort();
        std::fs::remove_dir_all(root).unwrap();
    }

    fn req_with<'a>(
        buf: &'a [u8],
        headers: &'a mut [httparse::Header<'a>],
    ) -> httparse::Request<'a, 'a> {
        let mut req = httparse::Request::new(headers);
        let _ = req.parse(buf);
        req
    }

    #[test]
    fn percent_decode_strict_decodes_and_rejects_malformed() {
        assert_eq!(
            percent_decode_strict("photo.jpg").as_deref(),
            Some("photo.jpg")
        );
        assert_eq!(
            percent_decode_strict("my%20file.txt").as_deref(),
            Some("my file.txt")
        );
        // Decodes to a slash; put_file / open_partial_hasher then rejects it.
        assert_eq!(percent_decode_strict("a%2Fb").as_deref(), Some("a/b"));
        // Invalid percent-escape or invalid UTF-8 is rejected (Go `url.PathUnescape` → 400).
        assert_eq!(percent_decode_strict("100%done"), None);
        assert_eq!(percent_decode_strict("bad%2"), None);
        assert_eq!(percent_decode_strict("%FF"), None);
    }

    #[test]
    fn parse_range_offset_reads_resume_start() {
        let buf = b"PUT /v0/put/x HTTP/1.1\r\nRange: bytes=1024-\r\n\r\n";
        let mut headers = [httparse::EMPTY_HEADER; 8];
        let req = req_with(buf, &mut headers);
        assert_eq!(parse_range_offset(&req), Ok(1024));
    }

    #[test]
    fn parse_range_offset_defaults_zero_and_rejects_hostile_ranges() {
        let buf = b"PUT /v0/put/x HTTP/1.1\r\nContent-Length: 3\r\n\r\n";
        let mut headers = [httparse::EMPTY_HEADER; 8];
        let req = req_with(buf, &mut headers);
        assert_eq!(parse_range_offset(&req), Ok(0));

        // Go `feature/taildrop/peerapi.go:129-135` rejects any malformed, closed, suffix,
        // multi-range, or overflowing Range header with 400 Bad Request.
        for bad in [
            "items=1-2",
            "bytes=0-10",
            "bytes=-5",
            "bytes=10-, 20-",
            "bytes=abc-",
            "bytes=999999999999999999999999999999-",
        ] {
            let raw = format!("PUT /v0/put/x HTTP/1.1\r\nRange: {bad}\r\n\r\n");
            let mut h = [httparse::EMPTY_HEADER; 8];
            let r = req_with(raw.as_bytes(), &mut h);
            assert_eq!(
                parse_range_offset(&r),
                Err(()),
                "expected Err(()) for Range: {bad}"
            );
        }

        // Non-UTF-8 Range header must return Err(()) (400), never Ok(0).
        let raw_non_utf8: &[u8] = b"PUT /v0/put/x HTTP/1.1\r\nRange: bytes=\xff\xfe-\r\n\r\n";
        let mut h = [httparse::EMPTY_HEADER; 8];
        let r = req_with(raw_non_utf8, &mut h);
        assert_eq!(
            parse_range_offset(&r),
            Err(()),
            "non-UTF-8 Range must be rejected"
        );

        // Multiple Range headers must be rejected.
        let raw_dup = b"PUT /v0/put/x HTTP/1.1\r\nRange: bytes=0-\r\nRange: bytes=1-\r\n\r\n";
        let mut h2 = [httparse::EMPTY_HEADER; 8];
        let r2 = req_with(raw_dup, &mut h2);
        assert_eq!(parse_range_offset(&r2), Err(()));
    }

    /// Build a minimal tailnet `Node` at `ipv4` with the given stable id.
    fn node_at(stable: &str, ipv4: &str) -> ts_control::Node {
        use ts_control::{Node, NodeCapMap, StableNodeId, TailnetAddress};
        Node {
            id: 1,
            stable_id: StableNodeId(stable.to_string()),
            hostname: stable.to_string(),
            user_id: 0,
            tailnet: Some("user.ts.net".to_string()),
            tags: vec![],
            addresses: vec![
                format!("{ipv4}/32").parse().unwrap(),
                "fd7a::1/128".parse().unwrap(),
            ],
            tailnet_address: TailnetAddress {
                ipv4: format!("{ipv4}/32").parse().unwrap(),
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
            cap_map: NodeCapMap::new(),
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

    /// A `DnsView` whose self node holds (or not) the file-sharing node cap (owned by user 10),
    /// and a peer DB with the given peer IPs present (also owned by user 10, untagged).
    /// `peer` with the tunnel that a peer has as control sends it: one can reach it, and it has routes
    /// to its own addresses. A test that sets one of them gets the peer as it is.
    pub(crate) fn reachable(mut peer: ts_control::Node) -> ts_control::Node {
        if peer.accepted_routes.is_empty() && !peer.is_wireguard_only {
            peer.derp_region = Some(ts_derp::RegionId(core::num::NonZeroU32::MIN));
            peer.accepted_routes = crate::status::node_ips(&peer).map(Into::into).collect();
        }
        peer
    }

    fn view_with(node_has_cap: bool, peer_ips: &[Ipv4Addr]) -> DnsView {
        use crate::peer_tracker::PeerDb;

        let mut self_node = node_at("self", "100.64.0.1");
        self_node.user_id = 10;
        if node_has_cap {
            self_node
                .cap_map
                .insert(FILE_SHARING_NODE_CAP.to_string(), Vec::new());
        }

        let mut db = PeerDb::default();
        for (i, ip) in peer_ips.iter().enumerate() {
            let mut peer = node_at(&format!("peer{i}"), &ip.to_string());
            peer.user_id = 10;
            peer.node_key = [i as u8 + 1; 32].into();
            db.upsert(&reachable(peer));
        }

        DnsView {
            self_node: Some(self_node),
            peers: Some(Arc::new(db)),
            // The accept-dns gate defaults to `false` (Default); set it true so these peerAPI tests
            // exercise the serving path, not the gated-off REFUSED path.
            accept_dns: true,
            ..Default::default()
        }
    }

    fn view_with_nodes(self_node: ts_control::Node, peers: &[ts_control::Node]) -> DnsView {
        use crate::peer_tracker::PeerDb;

        let mut db = PeerDb::default();
        for peer in peers {
            db.upsert(&reachable(peer.clone()));
        }
        DnsView {
            self_node: Some(self_node),
            peers: Some(Arc::new(db)),
            accept_dns: true,
            ..Default::default()
        }
    }

    fn cap_grant(src_cidr: &str, dst_cidr: &str, cap: &str) -> ts_packetfilter_state::CapGrant {
        use std::collections::BTreeMap;

        ts_packetfilter_state::CapGrant {
            src_pfxs: vec![src_cidr.parse().unwrap()],
            src_node_caps: Vec::new(),
            dst_pfxs: vec![dst_cidr.parse().unwrap()],
            caps: BTreeMap::from([(cap.to_string(), Vec::new())]),
        }
    }

    fn src(ip: &str) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(ip.parse().unwrap()), 41234)
    }

    #[test]
    fn gate_denies_without_store() {
        let v = view_with(true, &["100.64.0.9".parse().unwrap()]);
        assert_eq!(
            gate_taildrop(&v, &[], src("100.64.0.9"), false),
            GateDecision::Deny
        );
    }

    #[test]
    fn gate_denies_when_node_lacks_file_sharing_cap() {
        // Store configured + same-user untagged peer source, but the node lacks file-sharing cap.
        let v = view_with(false, &["100.64.0.9".parse().unwrap()]);
        let grants = [cap_grant(
            "100.64.0.9/32",
            "100.64.0.1/32",
            FILE_SHARING_SEND_PEER_CAP,
        )];
        assert_eq!(
            gate_taildrop(&v, &grants, src("100.64.0.9"), true),
            GateDecision::Deny
        );
    }

    #[test]
    fn gate_denies_unknown_source_ip() {
        let v = view_with(true, &["100.64.0.9".parse().unwrap()]);
        // Even if a cap grant covers the IP, an unknown source is refused (Go WhoIs check).
        let grants = [cap_grant(
            "198.51.100.7/32",
            "100.64.0.1/32",
            FILE_SHARING_SEND_PEER_CAP,
        )];
        assert_eq!(
            gate_taildrop(&v, &grants, src("198.51.100.7"), true),
            GateDecision::Deny
        );
    }

    #[test]
    fn gate_taildrop_allows_same_user_untagged_without_peer_cap() {
        let v = view_with(true, &["100.64.0.9".parse().unwrap()]);
        assert_eq!(
            gate_taildrop(&v, &[], src("100.64.0.9"), true),
            GateDecision::Allow
        );
    }

    #[test]
    fn gate_taildrop_denies_other_user_without_file_send_cap_and_allows_with_cap() {
        let mut self_node = node_at("self", "100.64.0.1");
        self_node.user_id = 10;
        self_node
            .cap_map
            .insert(FILE_SHARING_NODE_CAP.to_string(), Vec::new());

        let mut other = node_at("other", "100.64.0.9");
        other.user_id = 20;
        let v = view_with_nodes(self_node, &[other]);

        // No grants → Deny (fail-closed).
        assert_eq!(
            gate_taildrop(&v, &[], src("100.64.0.9"), true),
            GateDecision::Deny
        );

        // Unrelated peer cap → Deny.
        let wrong_cap = [cap_grant(
            "100.64.0.9/32",
            "100.64.0.1/32",
            INGRESS_PEER_CAP,
        )];
        assert_eq!(
            gate_taildrop(&v, &wrong_cap, src("100.64.0.9"), true),
            GateDecision::Deny
        );

        // Grant for a different peer or destination → Deny.
        let wrong_peer = [cap_grant(
            "100.64.0.10/32",
            "100.64.0.1/32",
            FILE_SHARING_SEND_PEER_CAP,
        )];
        assert_eq!(
            gate_taildrop(&v, &wrong_peer, src("100.64.0.9"), true),
            GateDecision::Deny
        );

        // Matching `file-send` peer cap → Allow (Go `feature/taildrop/peerapi.go:32`).
        let send_cap = [cap_grant(
            "100.64.0.9/32",
            "100.64.0.1/32",
            FILE_SHARING_SEND_PEER_CAP,
        )];
        assert_eq!(
            gate_taildrop(&v, &send_cap, src("100.64.0.9"), true),
            GateDecision::Allow
        );

        // IPv4-mapped IPv6 source unmaps to IPv4 (Go `netaddr.Unmap`, `peerapi.go:210`).
        let mapped = SocketAddr::new(IpAddr::V6("::ffff:100.64.0.9".parse().unwrap()), 41234);
        assert_eq!(
            gate_taildrop(&v, &send_cap, mapped, true),
            GateDecision::Allow
        );
    }

    #[test]
    fn gate_taildrop_requires_peer_cap_for_tagged_nodes_and_unset_user() {
        let mut self_node = node_at("self", "100.64.0.1");
        self_node.user_id = 10;
        self_node
            .cap_map
            .insert(FILE_SHARING_NODE_CAP.to_string(), Vec::new());

        let mut tagged_peer = node_at("tagged", "100.64.0.9");
        tagged_peer.user_id = 10;
        tagged_peer.tags = vec!["tag:server".to_string()];

        let v = view_with_nodes(self_node.clone(), &[tagged_peer]);
        // Same user_id, but peer is tagged → IsSelfUntagged is false → Deny without file-send.
        assert_eq!(
            gate_taildrop(&v, &[], src("100.64.0.9"), true),
            GateDecision::Deny
        );
        // With file-send cap, tagged peer is allowed.
        let send_cap = [cap_grant(
            "100.64.0.9/32",
            "100.64.0.1/32",
            FILE_SHARING_SEND_PEER_CAP,
        )];
        assert_eq!(
            gate_taildrop(&v, &send_cap, src("100.64.0.9"), true),
            GateDecision::Allow
        );

        // Self is tagged → IsSelfUntagged is false even for an untagged peer with same user_id.
        let mut tagged_self = self_node;
        tagged_self.tags = vec!["tag:box".to_string()];
        let mut untagged_peer = node_at("untagged", "100.64.0.9");
        untagged_peer.user_id = 10;
        let v_tagged_self = view_with_nodes(tagged_self, &[untagged_peer]);
        assert_eq!(
            gate_taildrop(&v_tagged_self, &[], src("100.64.0.9"), true),
            GateDecision::Deny
        );

        // Unset user_id (0) on both self and peer → Deny by default without file-send cap.
        let mut zero_self = node_at("self", "100.64.0.1");
        zero_self
            .cap_map
            .insert(FILE_SHARING_NODE_CAP.to_string(), Vec::new());
        let zero_peer = node_at("peer", "100.64.0.9");
        let v_zero = view_with_nodes(zero_self, &[zero_peer]);
        assert_eq!(
            gate_taildrop(&v_zero, &[], src("100.64.0.9"), true),
            GateDecision::Deny
        );
    }

    #[test]
    fn gate_taildrop_denies_unsigned_peer_even_with_cap_or_same_user() {
        let mut self_node = node_at("self", "100.64.0.1");
        self_node.user_id = 10;
        self_node
            .cap_map
            .insert(FILE_SHARING_NODE_CAP.to_string(), Vec::new());

        let mut unsigned = node_at("unsigned", "100.64.0.9");
        unsigned.user_id = 10;
        unsigned.unsigned_peer_api_only = true;

        let v = view_with_nodes(self_node, &[unsigned]);
        let send_cap = [cap_grant(
            "100.64.0.9/32",
            "100.64.0.1/32",
            FILE_SHARING_SEND_PEER_CAP,
        )];
        // Go `feature/taildrop/peerapi.go:28-31`: UnsignedPeerAPIOnly peers can never send files.
        assert_eq!(
            gate_taildrop(&v, &send_cap, src("100.64.0.9"), true),
            GateDecision::Deny
        );
    }

    #[test]
    fn current_cap_grants_is_empty_without_compiled_filter() {
        let grants = Arc::new(vec![cap_grant(
            "100.64.0.9/32",
            "100.64.0.1/32",
            INGRESS_PEER_CAP,
        )]);
        let (filter_tx, filter_rx) = watch::channel(None);
        let (_grants_tx, cap_grants_rx) = watch::channel(grants.clone());
        assert!(current_cap_grants(&filter_rx, &cap_grants_rx).is_none());

        filter_tx.send_replace(Some(crate::packetfilter::PacketFilterState(Arc::new(
            ts_packetfilter::HashbrownFilter::default(),
        ))));
        assert_eq!(
            current_cap_grants(&filter_rx, &cap_grants_rx).as_deref(),
            Some(grants.as_ref())
        );
    }

    /// Parse a raw request head and run `validate_peerapi_request` against it. `view`'s self IP is
    /// `100.64.0.1` (from `view_with`/`node_at`).
    fn validates(raw: &[u8], view: &DnsView) -> bool {
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut req = httparse::Request::new(&mut headers);
        req.parse(raw).expect("parse test request");
        validate_peerapi_request(&req, view)
    }

    #[test]
    fn peerapi_validation_accepts_genuine_peer_calls() {
        let v = view_with(true, &["100.64.0.9".parse().unwrap()]);
        // Host == our own tailnet address:port (what the fork's own send + DoH clients emit:
        // `Host: <dst>` / `Host: <doh_addr>`, both `SocketAddr`), and what a Go peer dials.
        assert!(validates(
            b"PUT /v0/put/x HTTP/1.1\r\nHost: 100.64.0.1:443\r\n\r\n",
            &v
        ));
        assert!(validates(
            b"POST /dns-query HTTP/1.1\r\nHost: 100.64.0.1:8080\r\n\r\n",
            &v
        ));
        // The literal `peer` sentinel (Go's `validateHost` fast path).
        assert!(validates(
            b"GET /dns-query HTTP/1.1\r\nHost: peer\r\n\r\n",
            &v
        ));
    }

    #[test]
    fn peerapi_validation_rejects_browser_and_rebinding() {
        let v = view_with(true, &["100.64.0.9".parse().unwrap()]);
        // A browser fetch carries an Origin → reject (CSRF / drive-by guard).
        assert!(!validates(
            b"PUT /v0/put/x HTTP/1.1\r\nHost: 100.64.0.1\r\nOrigin: https://evil.example\r\n\r\n",
            &v
        ));
        // A navigation carries a Referer → reject.
        assert!(!validates(
            b"PUT /v0/put/x HTTP/1.1\r\nHost: 100.64.0.1\r\nReferer: https://evil.example/\r\n\r\n",
            &v
        ));
        // DNS-rebinding: Host names some other (attacker) address, not one of ours → reject.
        assert!(!validates(
            b"POST /dns-query HTTP/1.1\r\nHost: 10.0.0.5:8080\r\n\r\n",
            &v
        ));
        // A non-self public address as Host → reject.
        assert!(!validates(
            b"PUT /v0/put/x HTTP/1.1\r\nHost: 198.51.100.7\r\n\r\n",
            &v
        ));
        // A bare self IP with NO port → reject: Go's `netip.ParseAddrPort` requires `addr:port`, and
        // every real caller sends one. This pins the strict-parse parity (a prior cut accepted it).
        assert!(!validates(
            b"POST /dns-query HTTP/1.1\r\nHost: 100.64.0.1\r\n\r\n",
            &v
        ));
        // No Host header at all → reject (not a legitimate peerAPI call).
        assert!(!validates(b"GET /dns-query HTTP/1.1\r\n\r\n", &v));
    }

    #[test]
    fn classify_route_maps_put_to_taildrop() {
        assert_eq!(
            classify_route("PUT", "/v0/put/photo.jpg"),
            Route::TaildropPut {
                encoded_name: "photo.jpg".to_string()
            }
        );
        assert_eq!(
            classify_route("PUT", "/v0/put/my%20file.txt"),
            Route::TaildropPut {
                encoded_name: "my%20file.txt".to_string()
            }
        );
        // A query string after the path is ignored when extracting the route.
        assert_eq!(
            classify_route("PUT", "/v0/put/a.bin?x=1"),
            Route::TaildropPut {
                encoded_name: "a.bin".to_string()
            }
        );
        // GET /v0/put/ and GET /v0/put/<name> serve resume metadata (Go `peerapi.go:85-123`).
        assert_eq!(
            classify_route("GET", "/v0/put/"),
            Route::TaildropGet {
                encoded_name: String::new()
            }
        );
        assert_eq!(
            classify_route("GET", "/v0/put/photo.jpg"),
            Route::TaildropGet {
                encoded_name: "photo.jpg".to_string()
            }
        );
    }

    #[test]
    fn classify_route_non_get_or_put_on_taildrop_is_405() {
        assert_eq!(
            classify_route("POST", "/v0/put/photo.jpg"),
            Route::TaildropMethodNotAllowed
        );
        assert_eq!(
            classify_route("DELETE", "/v0/put/photo.jpg"),
            Route::TaildropMethodNotAllowed
        );
    }

    #[test]
    fn classify_route_dns_query_falls_through_to_doh() {
        // The DoH path (and anything else) is handed to the DoH handler — the router does not steal
        // `/dns-query`, preserving the existing exit-node DoH behavior.
        assert_eq!(classify_route("POST", "/dns-query"), Route::DohOrOther);
        assert_eq!(
            classify_route("GET", "/dns-query?dns=abc"),
            Route::DohOrOther
        );
        assert_eq!(classify_route("GET", "/something-else"), Route::DohOrOther);
    }

    /// A PeerAPI ping is `HEAD /`: it gets a 200 with no body, and `GET /` gets the page.
    #[test]
    fn root_answers_a_peer_api_ping() {
        assert_eq!(classify_route("HEAD", "/"), Route::Root);
        assert_eq!(classify_route("GET", "/?x=1"), Route::Root);

        let peer = "192.0.2.1".parse().unwrap();
        let head = root_response("HEAD", peer, "");
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head.ends_with("\r\n\r\n"), "a HEAD answer has no body");
        let get = root_response("GET", peer, "");
        let body = get.strip_prefix(&head).expect("same headers");
        assert!(body.contains("Hello, 192.0.2.1"));
        assert!(head.contains(&format!("Content-Length: {}\r\n", body.len())));
    }

    #[test]
    fn taildrop_ok_response_is_exact() {
        // Success is HTTP 200 with body exactly `{}\n` and Content-Length 3 (Go `taildropResp`).
        let resp = taildrop_ok_response();
        let text = String::from_utf8(resp).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("Content-Length: 3\r\n"));
        assert!(text.ends_with("\r\n\r\n{}\n"));
    }

    // ---------------------------------------------------------------------------------------------
    // Request → response path coverage.
    //
    // The netstack `netsock::TcpStream` is a concrete struct with a `pub(crate)` constructor that
    // needs a live `netcore::Channel` + `SocketHandle`; it cannot be built from a
    // `tokio::io::duplex` half. `route_conn` / `handle_taildrop_put` are hard-typed to it, so a
    // single end-to-end duplex drive of those two functions is infeasible without changing their
    // production signatures (which we will not do gratuitously). Instead we exercise the request →
    // response path at the seams the types allow:
    //
    //  * `taildrop_request_path` below reproduces exactly the decision sequence that
    //    `route_conn` + `handle_taildrop_put` walk (classify → gate → content-length → name
    //    validation via `put_file`), driving the body over a real `tokio::io::duplex` async stream
    //    through the production `BodyReader` and the production `TaildropStore::put_file`, and
    //    emitting the production response bytes. This covers 200/403/400/405 and the file landing in
    //    the store.
    //  * `body_reader_caps_at_content_length` drives the production `BodyReader` (now generic) over
    //    a `tokio::io::duplex` half whose source is LARGER than the declared length, asserting only
    //    `content_length` bytes are delivered.
    //  * `dns_query_post_is_not_taildrop_405_or_404` asserts the DoH POST still reaches the DoH path
    //    (a `DohOrOther` route, never `405`/Taildrop), the regression guard requested for the
    //    refactor.

    use crate::taildrop::TaildropStore;

    fn tmp_store() -> (std::path::PathBuf, Arc<TaildropStore>) {
        // The time is not enough for a name: tests that start together can read the same one.
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("peerapi-test-{}-{n}", std::process::id()));
        let store = Arc::new(TaildropStore::new(&root).unwrap());
        (root, store)
    }

    /// Drive the real production `handle_taildrop_get_stream` / `handle_taildrop_put_stream`
    /// handlers (and `classify_route` + `taildrop_allowed` for method-not-allowed) over a real
    /// `tokio::io::duplex` stream, returning `(status_line, response_body)`.
    async fn drive_real_taildrop_handler(
        method: &str,
        full_path: &str,
        offset: Result<u64, ()>,
        content_length: Option<u64>,
        body: &[u8],
        store: Option<Arc<TaildropStore>>,
        view: &DnsView,
        cap_grants: &[ts_packetfilter_state::CapGrant],
        src: SocketAddr,
    ) -> (String, Vec<u8>) {
        let (_v_tx, view_rx) = watch::channel(Arc::new(view.clone()));
        let filter = (!cap_grants.is_empty()).then(|| {
            crate::packetfilter::PacketFilterState(Arc::new(
                ts_packetfilter::HashbrownFilter::default(),
            ))
        });
        let (_f_tx, filter_rx) = watch::channel(filter);
        let (_g_tx, grants_rx) = watch::channel(Arc::new(cap_grants.to_vec()));

        match classify_route(method, full_path) {
            Route::TaildropMethodNotAllowed => {
                let allowed =
                    taildrop_allowed(&view_rx, &filter_rx, &grants_rx, src, store.is_some());
                let code = if allowed {
                    "405 Method Not Allowed"
                } else {
                    "403 Forbidden"
                };
                (format!("HTTP/1.1 {code}"), Vec::new())
            }
            Route::TaildropGet { encoded_name } => {
                let (mut client, server) = tokio::io::duplex(64 * 1024);
                let h = tokio::spawn(async move {
                    handle_taildrop_get_stream(
                        server,
                        "",
                        encoded_name,
                        src,
                        &view_rx,
                        &filter_rx,
                        &grants_rx,
                        store,
                    )
                    .await
                    .unwrap();
                });
                let mut resp = Vec::new();
                client.read_to_end(&mut resp).await.unwrap();
                h.await.unwrap();
                let hdr_end = find_header_end(&resp).expect("complete HTTP response head");
                let line = std::str::from_utf8(&resp[..hdr_end])
                    .unwrap()
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                (line, resp[hdr_end..].to_vec())
            }
            Route::TaildropPut { encoded_name } => {
                let (mut client, server) = tokio::io::duplex(64 * 1024);
                let body = body.to_vec();
                let h = tokio::spawn(async move {
                    handle_taildrop_put_stream(
                        server,
                        Vec::new(),
                        0,
                        "",
                        encoded_name,
                        offset,
                        content_length.map(PutBodyFraming::ContentLength).ok_or(()),
                        src,
                        &view_rx,
                        &filter_rx,
                        &grants_rx,
                        store,
                    )
                    .await
                    .unwrap();
                });
                let write_task = tokio::spawn(async move {
                    drop(client.write_all(&body).await);
                    drop(client.shutdown().await);
                    let mut resp = Vec::new();
                    drop(client.read_to_end(&mut resp).await);
                    resp
                });
                h.await.unwrap();
                let resp = write_task.await.unwrap();
                let hdr_end = find_header_end(&resp).expect("complete HTTP response head");
                let line = std::str::from_utf8(&resp[..hdr_end])
                    .unwrap()
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                (line, resp[hdr_end..].to_vec())
            }
            other => panic!("unexpected route {other:?}"),
        }
    }

    /// The address goes to a peer outside tailnet lock just as its first bytes arrive.
    #[tokio::test]
    async fn a_connection_passes_nothing_on_from_or_to_a_peer_outside_the_lock() {
        struct TakenOver(ts_dataplane::PeerApiOnlySources, IpAddr);
        impl AsyncRead for TakenOver {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.0.add(self.1);
                buf.put_slice(b"theirs");
                Poll::Ready(Ok(()))
            }
        }

        let denied = std::io::ErrorKind::PermissionDenied;
        let peer = src("100.64.0.9").ip();
        let outside = ts_dataplane::PeerApiOnlySources::default();
        let mut conn = InsideLock {
            stream: TakenOver(outside.clone(), peer),
            peer,
            outside: &outside,
        };
        let mut got = Vec::new();
        assert_eq!(conn.read_buf(&mut got).await.unwrap_err().kind(), denied);
        assert_eq!(got, b"");

        let outside = ts_dataplane::PeerApiOnlySources::default();
        let mut conn = InsideLock {
            stream: Vec::new(),
            peer,
            outside: &outside,
        };
        conn.write_all(b"before").await.unwrap();
        outside.add(peer);
        assert_eq!(conn.write_all(b"after").await.unwrap_err().kind(), denied);
        assert_eq!(conn.stream, b"before");
    }

    #[tokio::test]
    async fn put_request_allowed_writes_file_and_200() {
        let (root, store) = tmp_store();
        let view = view_with(true, &["100.64.0.9".parse().unwrap()]);
        let body = b"hello over the wire";

        let (line, resp_body) = drive_real_taildrop_handler(
            "PUT",
            "/v0/put/wire.txt",
            Ok(0),
            Some(body.len() as u64),
            body,
            Some(store.clone()),
            &view,
            &[],
            src("100.64.0.9"),
        )
        .await;

        assert_eq!(line, "HTTP/1.1 200 OK");
        assert_eq!(resp_body, b"{}\n");
        // The file landed in the store with the exact body.
        assert_eq!(std::fs::read(root.join("wire.txt")).unwrap(), body);

        // A bad Range header (Err(())) must return 400 Bad Request, never fall back to offset 0.
        let (line, _) = drive_real_taildrop_handler(
            "PUT",
            "/v0/put/bad_range.txt",
            Err(()),
            Some(1),
            b"x",
            Some(store.clone()),
            &view,
            &[],
            src("100.64.0.9"),
        )
        .await;
        assert_eq!(line, "HTTP/1.1 400 Bad Request");
        assert!(!root.join("bad_range.txt").exists());

        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn put_and_get_denied_for_other_user_without_cap_and_allowed_with_cap() {
        let mut self_node = node_at("self", "100.64.0.1");
        self_node.user_id = 10;
        self_node
            .cap_map
            .insert(FILE_SHARING_NODE_CAP.to_string(), Vec::new());
        let mut other_user = node_at("other", "100.64.0.20");
        other_user.id = 2;
        other_user.user_id = 20;
        let view = view_with_nodes(self_node, &[other_user]);
        let (root, store) = tmp_store();

        // Without capability grant: both real GET and real PUT handlers return 403.
        let (get_line, _) = drive_real_taildrop_handler(
            "GET",
            "/v0/put/",
            Ok(0),
            None,
            b"",
            Some(store.clone()),
            &view,
            &[],
            src("100.64.0.20"),
        )
        .await;
        assert_eq!(get_line, "HTTP/1.1 403 Forbidden");

        let (put_line, _) = drive_real_taildrop_handler(
            "PUT",
            "/v0/put/denied.txt",
            Ok(0),
            Some(1),
            b"x",
            Some(store.clone()),
            &view,
            &[],
            src("100.64.0.20"),
        )
        .await;
        assert_eq!(put_line, "HTTP/1.1 403 Forbidden");
        assert!(!root.join("denied.txt").exists());

        // With `file-send` capability grant: both real GET and real PUT handlers return 200.
        let grants = [cap_grant(
            "100.64.0.20/32",
            "100.64.0.1/32",
            FILE_SHARING_SEND_PEER_CAP,
        )];
        let (get_line, get_body) = drive_real_taildrop_handler(
            "GET",
            "/v0/put/",
            Ok(0),
            None,
            b"",
            Some(store.clone()),
            &view,
            &grants,
            src("100.64.0.20"),
        )
        .await;
        assert_eq!(get_line, "HTTP/1.1 200 OK");
        assert_eq!(get_body, b"null\n");

        let (put_line, _) = drive_real_taildrop_handler(
            "PUT",
            "/v0/put/allowed.txt",
            Ok(0),
            Some(2),
            b"ok",
            Some(store.clone()),
            &view,
            &grants,
            src("100.64.0.20"),
        )
        .await;
        assert_eq!(put_line, "HTTP/1.1 200 OK");
        assert_eq!(std::fs::read(root.join("allowed.txt")).unwrap(), b"ok");

        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn put_request_denied_by_gate_is_403() {
        let view = view_with(true, &["100.64.0.9".parse().unwrap()]);

        // No store configured → 403.
        let (line, _) = drive_real_taildrop_handler(
            "PUT",
            "/v0/put/x.txt",
            Ok(0),
            Some(1),
            b"x",
            None,
            &view,
            &[],
            src("100.64.0.9"),
        )
        .await;
        assert_eq!(line, "HTTP/1.1 403 Forbidden");

        // Store present but node lacks the file-sharing cap → gate Deny → 403.
        let (root, store) = tmp_store();
        let no_cap = view_with(false, &["100.64.0.9".parse().unwrap()]);
        let (line, _) = drive_real_taildrop_handler(
            "PUT",
            "/v0/put/x.txt",
            Ok(0),
            Some(1),
            b"x",
            Some(store.clone()),
            &no_cap,
            &[],
            src("100.64.0.9"),
        )
        .await;
        assert_eq!(line, "HTTP/1.1 403 Forbidden");

        // Different-user peer without `file-send` cap → gate Deny → 403.
        let mut self_node = node_at("self", "100.64.0.1");
        self_node.user_id = 10;
        self_node
            .cap_map
            .insert(FILE_SHARING_NODE_CAP.to_string(), Vec::new());
        let mut other = node_at("other", "100.64.0.9");
        other.user_id = 20;
        let other_view = view_with_nodes(self_node, &[other]);
        let (line, _) = drive_real_taildrop_handler(
            "PUT",
            "/v0/put/x.txt",
            Ok(0),
            Some(1),
            b"x",
            Some(store),
            &other_view,
            &[],
            src("100.64.0.9"),
        )
        .await;
        assert_eq!(line, "HTTP/1.1 403 Forbidden");
        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn put_request_with_bad_name_is_400() {
        let (root, store) = tmp_store();
        let view = view_with(true, &["100.64.0.9".parse().unwrap()]);

        // `../escape` percent-encoded as `%2E%2E%2Fescape`; classify percent-decodes it to
        // `../escape`, which `put_file` rejects → InvalidFileName → 400.
        let (line, _) = drive_real_taildrop_handler(
            "PUT",
            "/v0/put/%2E%2E%2Fescape",
            Ok(0),
            Some(1),
            b"x",
            Some(store),
            &view,
            &[],
            src("100.64.0.9"),
        )
        .await;
        assert_eq!(line, "HTTP/1.1 400 Bad Request");
        // Nothing escaped the store root.
        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn post_on_taildrop_path_is_405() {
        let view = view_with(true, &["100.64.0.9".parse().unwrap()]);
        let (root, store) = tmp_store();
        let (line, _) = drive_real_taildrop_handler(
            "POST",
            "/v0/put/x.txt",
            Ok(0),
            Some(1),
            b"x",
            Some(store),
            &view,
            &[],
            src("100.64.0.9"),
        )
        .await;
        assert_eq!(line, "HTTP/1.1 405 Method Not Allowed");
        std::fs::remove_dir_all(&root).ok();
    }

    #[tokio::test]
    async fn get_on_taildrop_serves_partial_list_and_hashes_and_rejects_hostile_names() {
        let mut self_node = node_at("self", "100.64.0.1");
        self_node.user_id = 10;
        self_node
            .cap_map
            .insert(FILE_SHARING_NODE_CAP.to_string(), Vec::new());
        let mut peer_a_node = node_at("peerA", "100.64.0.9");
        peer_a_node.id = 2;
        peer_a_node.user_id = 10;
        let mut peer_b_node = node_at("peerB", "100.64.0.10");
        peer_b_node.id = 3;
        peer_b_node.node_key = [3; 32].into();
        peer_b_node.user_id = 10;
        let view = view_with_nodes(self_node, &[peer_a_node, peer_b_node]);
        let (_view_tx, view_rx) = watch::channel(Arc::new(view));
        let (_filter_tx, filter_rx) = watch::channel(None);
        let (_grants_tx, grants_rx) = watch::channel(Arc::new(Vec::new()));
        let (root, store) = tmp_store();

        // Drive the real production `handle_taildrop_get_stream` over a duplex stream.
        let run_get = |encoded: &str, peer_src: SocketAddr| {
            let encoded = encoded.to_string();
            let view_rx = view_rx.clone();
            let filter_rx = filter_rx.clone();
            let grants_rx = grants_rx.clone();
            let store = store.clone();
            async move {
                let (mut client, server) = tokio::io::duplex(64 * 1024);
                let h = tokio::spawn(async move {
                    handle_taildrop_get_stream(
                        server,
                        "",
                        encoded,
                        peer_src,
                        &view_rx,
                        &filter_rx,
                        &grants_rx,
                        Some(store),
                    )
                    .await
                    .unwrap();
                });
                let mut resp = Vec::new();
                client.read_to_end(&mut resp).await.unwrap();
                h.await.unwrap();
                let hdr_end = find_header_end(&resp).expect("complete HTTP response head");
                let head = std::str::from_utf8(&resp[..hdr_end]).unwrap();
                let line = head.lines().next().unwrap_or("").to_string();
                let body = resp[hdr_end..].to_vec();
                (line, body)
            }
        };

        // Empty partial list encodes as `null\n` in Go (resume.go:61, peerapi.go:93).
        let (line, body) = run_get("", src("100.64.0.9")).await;
        assert_eq!(line, "HTTP/1.1 200 OK");
        assert_eq!(body, b"null\n");

        // Write a 2-block partial owned by peer A so NDJSON line separation is exercised.
        let mut two_blocks = vec![0x42u8; crate::taildrop::BLOCK_SIZE + 5];
        two_blocks[crate::taildrop::BLOCK_SIZE..].copy_from_slice(b"hello");
        std::fs::write(root.join("resume.bin.peerA.partial"), &two_blocks).unwrap();

        // Peer A sees its partial in GET /v0/put/ and both NDJSON lines in GET /v0/put/resume.bin.
        let (line, body) = run_get("", src("100.64.0.9")).await;
        assert_eq!(line, "HTTP/1.1 200 OK");
        let list: Vec<String> = serde_json::from_slice(&body).unwrap();
        assert_eq!(list, vec!["resume.bin.peerA.partial"]);

        let (line, body) = run_get("resume.bin", src("100.64.0.9")).await;
        assert_eq!(line, "HTTP/1.1 200 OK");
        let lines: Vec<&str> = std::str::from_utf8(&body).unwrap().lines().collect();
        assert_eq!(lines.len(), 2);
        let b0: crate::taildrop::BlockChecksum = serde_json::from_str(lines[0]).unwrap();
        let b1: crate::taildrop::BlockChecksum = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(b0.algo, "sha256");
        assert_eq!(b0.size, crate::taildrop::BLOCK_SIZE as u64);
        assert_eq!(b1.size, 5);

        // Peer B cannot list or hash Peer A's partial.
        let (line, body) = run_get("", src("100.64.0.10")).await;
        assert_eq!(line, "HTTP/1.1 200 OK");
        assert_eq!(body, b"null\n");
        let (line, body) = run_get("resume.bin", src("100.64.0.10")).await;
        assert_eq!(line, "HTTP/1.1 200 OK");
        assert!(body.is_empty());

        // Hostile names in GET /v0/put/<name> return 400 (separators, `..`, bad escapes,
        // NUL, >255 bytes, reserved suffixes).
        let overlong = "a".repeat(256);
        for bad in [
            "%2E%2E%2Fescape",
            "bad%ZZname",
            "foo.partial",
            "foo.deleted",
            "bad%00name",
            "a%5Cb",
            overlong.as_str(),
        ] {
            let (line, _) = run_get(bad, src("100.64.0.9")).await;
            assert_eq!(line, "HTTP/1.1 400 Bad Request", "expected 400 for {bad}");
        }

        // Double percent-encoding (`%252E%252E%252Fescape`) is decoded once into literal
        // `%2E%2E%2Fescape` (no traversal) and returns 200 with empty body (no such partial),
        // never reading outside the store root.
        let (line, body) = run_get("%252E%252E%252Fescape", src("100.64.0.9")).await;
        assert_eq!(line, "HTTP/1.1 200 OK");
        assert!(body.is_empty());

        // Hostile Range overflow (`offset + content_length` overflows u64) via real PUT handler -> 400.
        let (mut client, server) = tokio::io::duplex(4096);
        let h = tokio::spawn({
            let view_rx = view_rx.clone();
            let filter_rx = filter_rx.clone();
            let grants_rx = grants_rx.clone();
            let store = store.clone();
            async move {
                handle_taildrop_put_stream(
                    server,
                    Vec::new(),
                    0,
                    "",
                    "ok.bin".to_string(),
                    Ok(u64::MAX),
                    Ok(PutBodyFraming::ContentLength(1)),
                    src("100.64.0.9"),
                    &view_rx,
                    &filter_rx,
                    &grants_rx,
                    Some(store),
                )
                .await
                .unwrap();
            }
        });
        let mut put_resp = Vec::new();
        client.read_to_end(&mut put_resp).await.unwrap();
        h.await.unwrap();
        assert!(
            std::str::from_utf8(&put_resp)
                .unwrap()
                .starts_with("HTTP/1.1 400 Bad Request\r\n")
        );

        std::fs::remove_dir_all(&root).ok();
    }

    /// Go runs the Taildrop access check before its method switch
    /// (`feature/taildrop/peerapi.go:64-71,84`): a source that may not send files gets `403` for any
    /// method, so it cannot tell the route exists.
    #[tokio::test]
    async fn get_on_taildrop_path_without_access_is_403() {
        let view = view_with(true, &["100.64.0.9".parse().unwrap()]);
        let (root, store) = tmp_store();
        let (line, _) = drive_real_taildrop_handler(
            "GET",
            "/v0/put/x.txt",
            Ok(0),
            None,
            b"",
            Some(store),
            &view,
            &[],
            src("100.64.0.77"),
        )
        .await;
        assert_eq!(line, "HTTP/1.1 403 Forbidden");
        std::fs::remove_dir_all(&root).ok();
    }

    /// The production wrappers `route_conn` calls for the method-mismatch routes and the handlers:
    /// no compiled filter means no grants (Go `peerCapsLocked` returns nil when `filt == nil`), and
    /// with one the grants decide.
    #[test]
    fn live_gates_read_grants_only_once_a_filter_is_compiled() {
        let self_node = node_at("self", "100.64.0.1");
        let mut relay = node_at("relay", "100.64.0.9");
        relay.user_id = 20;
        let view_rx = watch::channel(Arc::new(view_with_nodes(self_node, &[relay]))).1;
        let grants = Arc::new(vec![
            cap_grant("100.64.0.9/32", "100.64.0.1/32", INGRESS_PEER_CAP),
            cap_grant("100.64.0.9/32", "100.64.0.1/32", FILE_SHARING_SEND_PEER_CAP),
        ]);
        let (_grants_tx, grants_rx) = watch::channel(grants);
        let (filter_tx, filter_rx) = watch::channel(None);

        assert!(!ingress_allowed(
            &view_rx,
            &filter_rx,
            &grants_rx,
            src("100.64.0.9")
        ));

        filter_tx.send_replace(Some(crate::packetfilter::PacketFilterState(Arc::new(
            ts_packetfilter::HashbrownFilter::default(),
        ))));
        assert!(ingress_allowed(
            &view_rx,
            &filter_rx,
            &grants_rx,
            src("100.64.0.9")
        ));
        assert!(!ingress_allowed(
            &view_rx,
            &filter_rx,
            &grants_rx,
            src("100.64.0.8")
        ));
        // The self node lacks the file-sharing node cap, so the file-send grant is not enough.
        assert!(!taildrop_allowed(
            &view_rx,
            &filter_rx,
            &grants_rx,
            src("100.64.0.9"),
            true
        ));
    }

    /// Go unmaps the peer address before any lookup (`netaddr.Unmap`, `ipn/ipnlocal/peerapi.go:210`;
    /// `LocalBackend.WhoIs`, `ipn/ipnlocal/local.go:1802`), so an IPv4-mapped IPv6 source is the
    /// same peer, with the same grants, as its IPv4 form.
    #[test]
    fn gates_unmap_ipv4_mapped_sources() {
        let mut self_node = node_at("self", "100.64.0.1");
        self_node.user_id = 10;
        self_node
            .cap_map
            .insert(FILE_SHARING_NODE_CAP.to_string(), Vec::new());
        let mut other = node_at("other", "100.64.0.9");
        other.user_id = 20;
        let v = view_with_nodes(self_node, &[other]);
        let mapped = SocketAddr::new("::ffff:100.64.0.9".parse().unwrap(), 41234);
        let grants = [
            cap_grant("100.64.0.9/32", "100.64.0.1/32", FILE_SHARING_SEND_PEER_CAP),
            cap_grant("100.64.0.9/32", "100.64.0.1/32", INGRESS_PEER_CAP),
        ];

        assert_eq!(gate_taildrop(&v, &[], mapped, true), GateDecision::Deny);
        assert_eq!(
            gate_taildrop(&v, &grants, mapped, true),
            GateDecision::Allow
        );
        assert_eq!(gate_ingress(&v, &[], mapped), GateDecision::Deny);
        assert_eq!(gate_ingress(&v, &grants, mapped), GateDecision::Allow);
    }

    /// The wildcard is one for both families.
    #[tokio::test]
    async fn the_listener_answers_at_every_address_of_the_node() {
        use netstack::{CreateSocket, HasChannel, netcore::NetstackControl};

        let (mut server, mut client) = netstack::piped_pair(Default::default());
        let (srv, cli) = (server.command_channel(), client.command_channel());
        let mut stacks = tokio::task::JoinSet::new();
        stacks.spawn(async move {
            let _ = server.run_tokio().await;
        });
        stacks.spawn(async move {
            let _ = client.run_tokio().await;
        });
        let ips = |last: u8| -> [IpAddr; 2] {
            [
                Ipv4Addr::new(100, 64, 0, last).into(),
                Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, last.into()).into(),
            ]
        };
        srv.set_ips(ips(1)).await.unwrap();
        cli.set_ips(ips(9)).await.unwrap();
        let listener = bind(&srv, 4242).await.unwrap();
        for (from, to) in ips(9).into_iter().zip(ips(1)) {
            let both = async {
                tokio::join!(
                    listener.accept(),
                    cli.tcp_connect((from, 40000).into(), (to, 4242).into())
                )
            };
            let (accepted, dialed) = tokio::time::timeout(Duration::from_secs(10), both)
                .await
                .expect("a connection");
            assert_eq!(accepted.unwrap().local_addr().ip(), to);
            dialed.unwrap();
        }
    }

    /// Control can give a peer more than one address of a family, and each is that peer, with its own
    /// grants. A range is not an address of a peer, so nobody inside it is one (Go v1.106.0
    /// `ipn/ipnlocal/node_backend.go:749-771`).
    #[test]
    fn a_further_address_of_a_peer_is_that_peer() {
        let node = |id: i64, name: &str, further: &[&str]| {
            let own = format!("100.64.0.{id}");
            let mut node = node_at(name, &own);
            node.id = id;
            node.node_key = [id as u8; 32].into();
            node.user_id = id;
            node.addresses = further.iter().map(|ip| ip.parse().unwrap()).collect();
            node.addresses.push(format!("{own}/32").parse().unwrap());
            node
        };
        let mut self_node = node(1, "self", &[]);
        self_node
            .cap_map
            .insert(FILE_SHARING_NODE_CAP.to_string(), Vec::new());
        let shared = "100.64.1.1/32";
        let v = view_with_nodes(
            self_node,
            &[
                node(9, "last", &[shared]),
                node(8, "first", &[shared, "100.64.1.8/32", "100.64.2.0/24"]),
            ],
        );
        let id_of = |ip: &str| {
            let node = resolve_source_node(&v, ip.parse().unwrap());
            node.map(|node| node.stable_id.0.as_str())
        };
        assert_eq!(id_of("100.64.0.8"), Some("first"));
        assert_eq!(id_of("100.64.1.8"), Some("first"));
        assert_eq!(id_of("100.64.1.1"), Some("last"));
        assert_eq!(id_of("100.64.2.0"), None);
        assert_eq!(id_of("100.64.2.8"), None);

        // The peer still needs a grant for the address it comes from.
        let to = "100.64.0.1/32";
        let first_only = [cap_grant("100.64.0.8/32", to, FILE_SHARING_SEND_PEER_CAP)];
        let further = [cap_grant("100.64.1.8/32", to, FILE_SHARING_SEND_PEER_CAP)];
        let from = src("100.64.1.8");
        assert_eq!(gate_taildrop(&v, &[], from, true), GateDecision::Deny);
        assert_eq!(
            gate_taildrop(&v, &first_only, from, true),
            GateDecision::Deny
        );
        assert_eq!(gate_taildrop(&v, &further, from, true), GateDecision::Allow);
        let ingress = [cap_grant("100.64.1.8/32", to, INGRESS_PEER_CAP)];
        assert_eq!(gate_ingress(&v, &ingress, from), GateDecision::Allow);
    }

    /// The peer that the tunnel sends to at `ip`, and takes packets from.
    fn sender_at(v: &DnsView, accept_routes: bool, exit: Option<&str>, ip: IpAddr) -> Option<i64> {
        use ts_bart::RoutingTable;
        use ts_overlay_router::outbound::RouteAction as OutboundRouteAction;

        let peers = v.peers.as_ref().unwrap();
        let exit = exit.map(|id| ts_control::StableNodeId(id.to_owned()));
        let (routes, _) = crate::route_updater::overlay_routes(peers, accept_routes, exit.as_ref());
        routes.lookup(ip).map(|route| match route {
            OutboundRouteAction::Wireguard(id) => peers.peers()[id].id,
            other => panic!("{other:?}"),
        })
    }

    /// The PeerAPI means the peer whose packets the source filter takes from an address, or nobody. By
    /// another rule one peer would get what another may do. WhoIs also names a peer that cannot send.
    #[test]
    fn the_source_of_a_request_is_the_peer_the_tunnel_takes_it_from() {
        const SHARED: &str = "100.64.0.9";
        let node = |id: i64, first: &str| {
            let mut node = node_at(&format!("n{id}"), first);
            node.id = id;
            node.node_key = [id as u8; 32].into();
            node.is_wireguard_only = true;
            node.addresses = vec![format!("{first}/32").parse().unwrap()];
            if first != SHARED {
                node.addresses.push(format!("{SHARED}/32").parse().unwrap());
            }
            node.accepted_routes = node.addresses.clone();
            node
        };
        let with = |mut node: ts_control::Node, change: fn(&mut ts_control::Node)| {
            change(&mut node);
            node
        };
        let (one, two) = (node(1, SHARED), node(2, SHARED));
        let no_address = |n: &mut ts_control::Node| {
            n.addresses.retain(|a| a.addr().to_string() != SHARED);
        };
        let covers = |n: &mut ts_control::Node| {
            let ranges = ["0.0.0.0/0", "100.64.0.0/24"].map(|range| range.parse().unwrap());
            n.addresses.clear();
            n.addresses.push("100.64.0.1/32".parse().unwrap());
            n.accepted_routes = ranges.into();
        };
        // The peers, whose packets the tunnel takes, and who that is for WhoIs.
        let cases = [
            (
                "the highest ID",
                vec![one.clone(), two.clone()],
                Some(2),
                Some(2),
            ),
            (
                "a further address",
                vec![one.clone(), node(2, "100.64.0.2")],
                Some(2),
                Some(2),
            ),
            (
                "expired",
                vec![one.clone(), with(two.clone(), |n| n.expired = true)],
                Some(1),
                Some(1),
            ),
            (
                "cannot be reached",
                vec![
                    one.clone(),
                    with(two.clone(), |n| n.is_wireguard_only = false),
                ],
                Some(1),
                Some(1),
            ),
            (
                "the key is with another peer",
                vec![
                    one.clone(),
                    two.clone(),
                    with(node(3, "100.64.0.3"), |n| {
                        n.node_key = [2; 32].into();
                        n.addresses.truncate(1);
                        n.accepted_routes.truncate(1);
                    }),
                ],
                Some(1),
                Some(1),
            ),
            (
                "no route to the address",
                vec![
                    one.clone(),
                    with(two.clone(), |n| n.accepted_routes.clear()),
                ],
                Some(1),
                Some(1),
            ),
            (
                "a route without the address",
                vec![one.clone(), with(node(2, "100.64.0.2"), no_address)],
                Some(2),
                None,
            ),
            (
                "a route over an expired peer",
                vec![
                    with(one.clone(), |n| n.expired = true),
                    with(node(2, "100.64.0.2"), covers),
                ],
                Some(2),
                None,
            ),
            (
                "a shorter route of the highest ID",
                vec![one.clone(), with(node(2, "100.64.0.2"), covers)],
                Some(1),
                Some(1),
            ),
            (
                "nobody can send",
                vec![with(one.clone(), |n| n.expired = true)],
                None,
                Some(1),
            ),
            (
                "nobody can send, one is live",
                vec![
                    with(one.clone(), |n| n.is_wireguard_only = false),
                    with(two.clone(), |n| n.expired = true),
                ],
                None,
                Some(1),
            ),
            (
                "nobody can send, all are expired",
                vec![
                    with(one.clone(), |n| n.expired = true),
                    with(two.clone(), |n| n.expired = true),
                ],
                None,
                Some(2),
            ),
        ];
        let shared: IpAddr = SHARED.parse().unwrap();
        for (case, mut nodes, sender, named) in cases {
            for (accept_routes, exit) in [(true, None), (false, Some("n2")), (true, Some("n2"))] {
                // Each database has an order of its own.
                for _ in 0..8 {
                    nodes.rotate_left(1);
                    let v = view_with_nodes(node_at("self", "100.64.0.1"), &nodes);
                    assert_eq!(sender_at(&v, accept_routes, exit, shared), sender, "{case}");
                    let got = resolve_source_peer(&v, shared).map(|peer| peer.id);
                    assert_eq!(got, sender.filter(|_| sender == named), "{case}");
                    let peers = v.peers.as_ref().unwrap();
                    let many = crate::src_filter::peers_always_at(peers)(shared);
                    assert_eq!(many.map(|peer| peer.id), got, "{case}");
                    let got = crate::src_filter::peer_at(peers, shared);
                    assert_eq!(got.map(|peer| peer.id), named, "{case}");
                }
            }
        }
    }

    /// MagicDNS only names. It gives the name of an expired peer that no other peer shares its address
    /// with, and that peer still gets no tunnel and no PeerAPI rights there.
    #[test]
    fn the_name_of_an_expired_peer_gives_it_no_rights() {
        let ip: IpAddr = "100.64.0.9".parse().unwrap();
        let grants = [cap_grant(
            "100.64.0.9/32",
            "100.64.0.1/32",
            FILE_SHARING_SEND_PEER_CAP,
        )];
        for expired in [false, true] {
            let mut me = node_at("self", "100.64.0.1");
            me.cap_map.insert(FILE_SHARING_NODE_CAP.into(), vec![]);
            let mut peer = node_at("peer", "100.64.0.9");
            peer.id = 2;
            peer.node_key = [2; 32].into();
            peer.expired = expired;
            let v = view_with_nodes(me, &[peer]);
            assert_eq!(v.ptr_target(ip).as_deref(), Some("peer.user.ts.net"));

            let granted = (!expired).then_some(2);
            assert_eq!(sender_at(&v, true, None, ip), granted);
            assert_eq!(resolve_source_peer(&v, ip).map(|peer| peer.id), granted);
            let allowed = gate_taildrop(&v, &grants, src("100.64.0.9"), true);
            assert_eq!(allowed == GateDecision::Allow, !expired, "{allowed:?}");
        }
    }

    /// The source filter can still have the settings from before a change, or already those from after
    /// it. A peer gets rights at an address only if no setting gives the address to another one.
    #[test]
    fn no_setting_gives_a_peer_the_rights_of_another() {
        let owned = "192.0.2.9/32";
        let tailnet = "100.64.0.9/32";
        let node = |id: i64, own: &str, routes: &[&str]| {
            let mut node = node_at(&format!("n{id}"), &format!("100.64.0.{id}"));
            node.id = id;
            node.node_key = [id as u8; 32].into();
            node.is_wireguard_only = true;
            node.addresses = vec![own.parse().unwrap()];
            node.accepted_routes = routes.iter().map(|route| route.parse().unwrap()).collect();
            node
        };
        // Outside the tailnet range, an address of control's own choice, the first one of its peer.
        let first = |id: i64| {
            let mut node = node(id, owned, &[owned]);
            node.tailnet_address.ipv4 = owned.parse().unwrap();
            node
        };
        let (router, exit) = ([owned], ["0.0.0.0/0", "192.0.2.0/24"]);
        let cases = [
            (
                "a subnet route to it",
                first(1),
                node(2, tailnet, &router),
                None,
            ),
            (
                "its peer has the highest ID",
                first(3),
                node(2, tailnet, &router),
                Some(3),
            ),
            ("shorter routes", first(1), node(2, tailnet, &exit), Some(1)),
            // Only accepted routes give this address to its peer.
            (
                "a further address",
                node(3, owned, &[owned]),
                node(2, tailnet, &exit),
                None,
            ),
        ];
        let ip: IpAddr = "192.0.2.9".parse().unwrap();
        for (case, owner, other, expected) in cases {
            let v = view_with_nodes(node_at("self", "100.64.0.1"), &[owner, other]);
            let got = resolve_source_peer(&v, ip).map(|peer| peer.id);
            assert_eq!(got, expected, "{case}");
            let many = crate::src_filter::peers_always_at(v.peers.as_ref().unwrap())(ip);
            assert_eq!(many.map(|peer| peer.id), expected, "{case}");
            let settings = [
                (false, None),
                (true, None),
                (false, Some("n2")),
                (true, Some("n2")),
            ];
            let senders = settings.map(|(accept, exit)| sender_at(&v, accept, exit, ip));
            let always = senders.iter().all(|sender| *sender == senders[0]);
            assert_eq!(always, expected.is_some(), "{case}: {senders:?}");
        }
    }

    /// Each hand-off goes to the listener of the port the public client hit. A port without one
    /// answers 404 and a target without a port 400, both without a hijack.
    #[tokio::test]
    async fn an_ingress_connection_reaches_the_listener_of_its_port() {
        use netstack::{CreateSocket, HasChannel, netcore::NetstackControl};

        let (mut server, mut client) = netstack::piped_pair(Default::default());
        let (srv, cli) = (server.command_channel(), client.command_channel());
        let mut stacks = tokio::task::JoinSet::new();
        stacks.spawn(async move {
            let _ = server.run_tokio().await;
        });
        stacks.spawn(async move {
            let _ = client.run_tokio().await;
        });
        let local = src("100.64.0.1");
        srv.set_ips([local.ip()]).await.unwrap();
        cli.set_ips([src("100.64.0.9").ip()]).await.unwrap();
        let listener = srv.tcp_listen(local).await.unwrap();

        let mut relay = node_at("relay", "100.64.0.9");
        relay.user_id = 20;
        let view_rx = watch::channel(Arc::new(view_with_nodes(
            node_at("self", "100.64.0.1"),
            &[relay],
        )))
        .1;
        let filter_rx = watch::channel(Some(crate::packetfilter::PacketFilterState(Arc::new(
            ts_packetfilter::HashbrownFilter::default(),
        ))))
        .1;
        let grants_rx = watch::channel(Arc::new(vec![cap_grant(
            "100.64.0.9/32",
            "100.64.0.1/32",
            INGRESS_PEER_CAP,
        )]))
        .1;
        let slot = FunnelIngressSlot::default();
        let (https, mut on_443) = tokio::sync::mpsc::channel(1);
        let (alt, mut on_8443) = tokio::sync::mpsc::channel(1);
        slot.lock().unwrap().extend([
            ("node.example:443".to_owned(), https),
            ("node.example:8443".to_owned(), alt),
        ]);

        let mut port = 40000;
        let mut hand_off = async |target: &'static str| {
            port += 1;
            let from = SocketAddr::new(src("100.64.0.9").ip(), port);
            let (accepted, dialed) = tokio::join!(listener.accept(), cli.tcp_connect(from, local));
            let mut dialed = dialed.unwrap();
            handle_ingress(
                accepted.unwrap(),
                "",
                Some(target.to_owned()),
                None,
                from,
                &view_rx,
                &filter_rx,
                &grants_rx,
                &slot,
            )
            .await
            .unwrap();
            let mut status = [0; 12];
            dialed.read_exact(&mut status).await.unwrap();
            String::from_utf8(status.to_vec()).unwrap()
        };
        let all = async {
            assert_eq!(hand_off("node.example:8443").await, "HTTP/1.1 101");
            assert_eq!(on_8443.try_recv().unwrap().target, "node.example:8443");
            assert_eq!(hand_off("node.example:443").await, "HTTP/1.1 101");
            assert_eq!(on_443.try_recv().unwrap().target, "node.example:443");
            assert_eq!(hand_off("node.example:10000").await, "HTTP/1.1 404");
            assert_eq!(hand_off("other.example:443").await, "HTTP/1.1 404");
            assert_eq!(hand_off("node.example").await, "HTTP/1.1 400");
            assert_eq!(hand_off("a:node.example:443").await, "HTTP/1.1 400");
            assert!(on_443.try_recv().is_err() && on_8443.try_recv().is_err());
        };
        tokio::time::timeout(Duration::from_secs(20), all)
            .await
            .expect("every hand-off is answered");
    }

    /// A connection from a peer outside tailnet lock gets the greeting and Funnel ingress, also when
    /// the netmap here still gives its address to a peer that may do everything.
    #[tokio::test]
    async fn a_connection_from_outside_the_lock_gets_only_the_greeting_and_ingress() {
        use netstack::{CreateSocket, HasChannel, netcore::NetstackControl};

        let (mut server, mut client) = netstack::piped_pair(Default::default());
        let (srv, cli) = (server.command_channel(), client.command_channel());
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _ = server.run_tokio().await;
        });
        tasks.spawn(async move {
            let _ = client.run_tokio().await;
        });
        let (node, peer) = (src("100.64.0.1").ip(), src("100.64.0.9").ip());
        srv.set_ips([node]).await.unwrap();
        cli.set_ips([peer]).await.unwrap();

        let (root, store) = tmp_store();
        let view = view_with(true, &["100.64.0.9".parse().unwrap()]);
        let grants = vec![cap_grant(
            "100.64.0.9/32",
            "100.64.0.1/32",
            INGRESS_PEER_CAP,
        )];
        let filter =
            crate::packetfilter::PacketFilterState(Arc::new(crate::key_handoff::tests::AllowAll));
        let sources = ts_dataplane::PeerApiOnlySources::default();
        let slot = FunnelIngressSlot::default();
        let (sink, _on_443) = tokio::sync::mpsc::channel(10);
        slot.lock()
            .unwrap()
            .insert("node.example:443".to_owned(), sink);
        tasks.spawn(serve(
            srv.clone(),
            srv.clone().into(),
            bind(&srv, 8080).await.unwrap(),
            watch::channel(Arc::new(view)).1,
            watch::channel(Some(filter)).1,
            watch::channel(Arc::new(grants)).1,
            || true,
            watch::channel(None).1.into(),
            Some(store),
            slot,
            None,
            sources.clone(),
            watch::channel(0).1,
        ));

        let connect = async |port| {
            let (from, to) = (SocketAddr::new(peer, port), SocketAddr::new(node, 8080));
            cli.tcp_connect(from, to).await.unwrap()
        };
        let ask = async |conn: &mut TcpStream, request: &str| {
            let head = "Host: peer\r\nTailscale-Ingress-Target: node.example:443";
            let request = format!("{request} HTTP/1.1\r\n{head}\r\nContent-Length: 0\r\n\r\n");
            conn.write_all(request.as_bytes()).await.unwrap();
            let mut status = [0; 12];
            conn.read_exact(&mut status).await.unwrap();
            String::from_utf8(status[9..].to_vec()).unwrap()
        };
        let all = async {
            let requests = [
                ("GET /", "200", "200"),
                ("POST /v0/ingress", "101", "101"),
                ("GET /v0/ingress", "405", "405"),
                ("PUT /v0/put/file", "200", "403"),
                ("GET /v0/put/", "200", "403"),
                ("POST /v0/put/file", "405", "403"),
                ("GET /dns-query", "400", "403"),
                ("GET /other", "404", "403"),
            ];
            let mut ports = 40000..;
            // The server accepts in turn. Once it has answered a later connection, it has accepted all
            // earlier ones.
            let accepted = async |ports: &mut core::ops::RangeFrom<u16>| {
                let mut later = connect(ports.next().unwrap()).await;
                assert_eq!(ask(&mut later, "GET /").await, "200");
            };
            for (request, answer, _) in requests {
                let mut conn = connect(ports.next().unwrap()).await;
                assert_eq!(ask(&mut conn, request).await, answer, "{request}");
            }

            // The peer gets the address of a connection that is open already.
            let mut taken_over = connect(ports.next().unwrap()).await;
            // A request that is let in ends when its address goes to such a peer.
            let mut upload = connect(ports.next().unwrap()).await;
            let start = "PUT /v0/put/moved HTTP/1.1\r\nHost: peer\r\nContent-Length: 4\r\n\r\nab";
            upload.write_all(start.as_bytes()).await.unwrap();
            let head = "POST /dns-query HTTP/1.1\r\nHost: peer\r\n\
                        Content-Type: application/dns-message\r\nContent-Length: 1\r\n\r\n";
            let mut dns = [
                connect(ports.next().unwrap()).await,
                connect(ports.next().unwrap()).await,
            ];
            for conn in &mut dns {
                conn.write_all(head.as_bytes()).await.unwrap();
            }
            accepted(&mut ports).await;
            let rest_answer = async |conn: &mut TcpStream, rest: &[u8]| {
                conn.write_all(rest).await.unwrap();
                let mut answer = Vec::new();
                let _reset = conn.read_to_end(&mut answer).await;
                String::from_utf8_lossy(&answer)
                    .chars()
                    .skip(9)
                    .take(3)
                    .collect::<String>()
            };
            assert_eq!(rest_answer(&mut dns[0], &[0]).await, "200");
            sources.add(peer);
            assert_eq!(rest_answer(&mut dns[1], &[0]).await, "");
            assert_eq!(rest_answer(&mut upload, b"cd").await, "");
            assert!(
                !root.join("moved").exists(),
                "no file from outside the lock"
            );
            assert_eq!(ask(&mut taken_over, "PUT /v0/put/file").await, "403");

            for (request, _, answer) in requests {
                let mut conn = connect(ports.next().unwrap()).await;
                let got = ask(&mut conn, request).await;
                assert_eq!(got, answer, "{request} from outside the lock");
            }

            // The peer opens a connection, and the address goes to another one before it asks.
            let mut left_behind = connect(ports.next().unwrap()).await;
            accepted(&mut ports).await;
            for _ in 0..3 {
                sources.forget_oldest();
            }
            assert_eq!(ask(&mut left_behind, "PUT /v0/put/file").await, "403");
            let mut conn = connect(ports.next().unwrap()).await;
            assert_eq!(ask(&mut conn, "PUT /v0/put/file").await, "200");
        };
        timeout(Duration::from_secs(20), all).await.unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    /// An answer that waits in the send buffer is for the peer that asked. When the address goes to
    /// another peer, to nobody, or its peer falls out of tailnet lock, the rest does not go out. It
    /// does when the same peer keeps the address.
    #[tokio::test]
    async fn an_answer_in_the_send_buffer_does_not_reach_the_next_peer_at_the_address() {
        use netstack::HasChannel;

        let (node, address) = (src("100.64.0.1").ip(), src("100.64.0.9").ip());
        let view = |peer: Option<ts_control::Node>| {
            let mut me = node_at("self", "100.64.0.1");
            me.user_id = 10;
            me.cap_map.insert(FILE_SHARING_NODE_CAP.into(), vec![]);
            Arc::new(view_with_nodes(me, peer.as_slice()))
        };
        let peer = |id: i64| {
            let mut peer = node_at(&format!("n{id}"), "100.64.0.9");
            peer.id = id;
            peer.user_id = 10;
            peer
        };
        let unsigned = || {
            let mut peer = peer(2);
            peer.unsigned_peer_api_only = true;
            peer
        };
        let renamed = || {
            let mut peer = peer(2);
            peer.hostname = "renamed".into();
            peer
        };
        let cases = [
            ("another peer", Some(peer(2)), Some(peer(3)), true),
            ("nobody", Some(peer(2)), None, true),
            ("outside the lock", Some(peer(2)), Some(unsigned()), true),
            ("the same peer", Some(peer(2)), Some(renamed()), false),
        ];
        for (case, before, after, aborted) in cases {
            // The answer does not fit in the receive buffer of the client.
            let config = netstack::netcore::Config {
                tcp_receive_buffer_size: Some(64),
                ..Default::default()
            };
            let (mut server, mut client) = netstack::piped_pair(config);
            let (srv, cli) = (server.command_channel(), client.command_channel());
            let mut tasks = tokio::task::JoinSet::new();
            tasks.spawn(async move {
                let _ = server.run_tokio().await;
            });
            tasks.spawn(async move {
                let _ = client.run_tokio().await;
            });
            srv.set_ips([node]).await.unwrap();
            cli.set_ips([address]).await.unwrap();
            let (view_tx, view_rx) = watch::channel(view(before));
            let (_, store) = tmp_store();
            tasks.spawn(serve(
                srv.clone(),
                srv.clone().into(),
                bind(&srv, 8080).await.unwrap(),
                view_rx,
                watch::channel(None).1,
                watch::channel(Arc::new(Vec::new())).1,
                || false,
                watch::channel(None).1.into(),
                Some(store),
                FunnelIngressSlot::default(),
                None,
                Default::default(),
                watch::channel(0).1,
            ));

            let all = async {
                let connect = async |port| {
                    let (from, to) = (SocketAddr::new(address, port), SocketAddr::new(node, 8080));
                    cli.tcp_connect(from, to).await.unwrap()
                };
                let mut asked = connect(40000).await;
                let request = "GET / HTTP/1.1\r\nHost: peer\r\n\r\n";
                asked.write_all(request.as_bytes()).await.unwrap();
                let mut waits = connect(40001).await;
                let mut other = connect(40002).await;
                other.write_all(request.as_bytes()).await.unwrap();
                other.read_u8().await.unwrap();

                view_tx.send(view(after)).unwrap();
                if aborted {
                    // The abort is done when the connection that asked nothing ends.
                    let end = waits.read(&mut [0; 1]).await;
                    assert!(matches!(end, Err(_) | Ok(0)), "{case}");
                }
                let mut answer = Vec::new();
                let _reset = asked.read_to_end(&mut answer).await;
                if case == "nobody" {
                    // An unknown source is closed immediately on accept (Go peerapi.go:220-226).
                    let mut unknown = connect(40003).await;
                    let request = "GET /other HTTP/1.1\r\nHost: peer\r\n\r\n";
                    drop(unknown.write_all(request.as_bytes()).await);
                    let mut buf = [0; 1];
                    let end = unknown.read(&mut buf).await;
                    assert!(
                        matches!(end, Ok(0) | Err(_)),
                        "unknown source must be closed immediately, got {end:?}"
                    );
                }
                answer
            };
            let answer = timeout(Duration::from_secs(20), all).await.expect(case);
            assert_eq!(answer.ends_with(b"device.\n"), !aborted, "{case}");
        }
    }

    /// A request goes by the peer that had the address when its connection came in. When the address
    /// goes to another peer, the request ends, and no new one comes in before the abort.
    #[test]
    fn a_request_belongs_to_the_peer_it_came_from() {
        let ip = src("100.64.0.9").ip();
        let view = |peer: Option<(i64, bool)>| {
            let peer = peer.map(|(id, outside)| {
                let mut peer = node_at(&format!("n{id}"), "100.64.0.9");
                peer.unsigned_peer_api_only = outside;
                peer
            });
            Arc::new(view_with_nodes(
                node_at("self", "100.64.0.1"),
                peer.as_slice(),
            ))
        };
        let (a, b) = (Some((2, false)), Some((3, false)));
        let outside = Some((2, true));
        for (was, now, lost) in [
            (a, a, false),
            (a, b, true),
            (a, None, true),
            (a, outside, true),
            (outside, a, false),
            (outside, outside, false),
            (outside, b, true),
            (None, a, true),
            (None, None, false),
        ] {
            let case = format!("{was:?} {now:?}");
            let callers = Callers::new(view(was));
            let (newest, live) = watch::channel(view(was));
            let (call, registration) = callers.enter(ip, &live).unwrap();
            assert_eq!(call.view(&live).is_some(), was.is_some(), "{case}");

            // It does not matter whether a request is in progress.
            let idle = Callers::new(view(was));
            assert_eq!(idle.moved(view(now)).contains(&ip), lost, "{case}");
            // `moved` has not seen the newest view yet.
            let next = view(now);
            newest.send_replace(next.clone());
            let seen = call.view(&live);
            assert_eq!(seen.is_some(), was.is_some() && !lost, "{case}");
            assert!(seen.is_none_or(|seen| Arc::ptr_eq(&seen, &next)), "{case}");
            // A connection of the next peer. The address could go back before `moved` sees that.
            let (early, _registration) = callers.enter(ip, &live).unwrap();
            newest.send_replace(view(was));
            assert_eq!(
                early.view(&live).is_some(),
                was.is_some() && !lost,
                "{case}"
            );
            newest.send_replace(next.clone());
            assert_eq!(callers.moved(next.clone()).contains(&ip), lost, "{case}");

            assert_eq!(registration.handle().is_aborted(), lost, "{case}");
            let seen = call.view(&live);
            assert_eq!(seen.is_some(), was.is_some() && !lost, "{case}");
            assert!(seen.is_none_or(|seen| Arc::ptr_eq(&seen, &next)), "{case}");
            assert_eq!(callers.enter(ip, &live).is_none(), lost, "{case}");
            callers.aborted(&[ip]);
            let (new, _registration) = callers.enter(ip, &live).unwrap();
            assert_eq!(new.view(&live).is_some(), now.is_some(), "{case}");
            assert_eq!(call.view(&live).is_some(), was.is_some() && !lost, "{case}");

            drop((call, early, new));
            assert!(callers.lock().requests.is_empty(), "{case}");
        }

        // This node itself, also when only something else changes, and until a peer gets the address.
        let me = src("100.64.0.1").ip();
        let (newest, live) = watch::channel(view(None));
        let callers = Callers::new(live.borrow().clone());
        let (own, _registration) = callers.enter(me, &live).unwrap();
        let mut changed = view(None);
        Arc::make_mut(&mut changed).peers = live.borrow().peers.clone();
        assert!(callers.moved(changed.clone()).is_empty());
        assert!(own.view(&live).is_some());
        for (outside, lost) in [(true, true), (false, false), (true, true)] {
            let me_changed = Arc::make_mut(&mut changed).self_node.as_mut().unwrap();
            me_changed.unsigned_peer_api_only = outside;
            assert_eq!(callers.moved(changed.clone()).contains(&me), lost);
            callers.aborted(&[me]);
        }
        let node = node_at("n4", "100.64.0.1");
        newest.send_replace(Arc::new(view_with_nodes(
            node_at("self", "100.64.0.3"),
            &[node],
        )));
        assert!(callers.moved(live.borrow().clone()).contains(&me));
        assert!(own.view(&live).is_none());
    }

    /// Peers `n<id>` at the addresses `100.64.<id / 256>.<id % 256>`, from the snapshot with that number.
    fn peers_in(snapshot: u64, ids: impl IntoIterator<Item = i64>) -> Arc<DnsView> {
        let peers = ids.into_iter().map(|id| {
            let ip = format!("100.64.{}.{}", id / 256, id % 256);
            let mut peer = node_at(&format!("n{id}"), &ip);
            peer.id = id;
            peer.addresses.truncate(1);
            let mut key = [0; 32];
            key[..8].copy_from_slice(&id.to_be_bytes());
            peer.node_key = key.into();
            peer
        });
        let peers: Vec<_> = peers.collect();
        let mut view = view_with_nodes(node_at("self", "100.64.200.1"), &peers);
        view.peers = view
            .peers
            .map(|peers| Arc::new(peers.as_snapshot(snapshot)));
        Arc::new(view)
    }

    /// However many addresses a view changes, there is one abort with all of them.
    #[tokio::test]
    async fn one_view_with_many_moved_addresses_is_one_abort() {
        let (view_tx, view_rx) = watch::channel(peers_in(0, 1000..1200));
        let callers = Callers::new(view_rx.borrow().clone());
        let (aborts, mut aborted) = tokio::sync::mpsc::unbounded_channel();
        let abort = async |ips: Vec<IpAddr>| {
            aborts.send(ips).unwrap();
            Ok(())
        };
        let run = abort_moved(callers.clone(), view_rx, watch::channel(0).1, abort);
        let check = async {
            // 100 peers go, 300 come, and 100 stay.
            view_tx.send_replace(peers_in(0, 1100..1500));
            let mut ips = aborted.recv().await.unwrap();
            ips.sort();
            ips.dedup();
            assert_eq!(ips.len(), 400);
            while !callers.lock().aborting.is_empty() {
                tokio::task::yield_now().await;
            }
            assert!(aborted.try_recv().is_err(), "one abort for all");
            // The end of the updates ends the task.
            drop(view_tx);
        };
        timeout(Duration::from_secs(20), async { tokio::join!(run, check) })
            .await
            .unwrap();
    }

    /// The view can name the new peer of an address before the source filter of the dataplane does.
    /// Until then the earlier peer can still set up a connection. It is not let in, and aborted.
    #[tokio::test]
    async fn an_address_waits_until_the_source_filter_has_its_new_peer() {
        let ip = src("100.64.0.9").ip();
        for (applied, waits) in [(6, true), (7, false), (8, false)] {
            let (view_tx, view_rx) = watch::channel(peers_in(6, []));
            let (filter_tx, filter_rx) = watch::channel(applied);
            let callers = Callers::new(view_rx.borrow().clone());
            let (aborts, mut aborted) = tokio::sync::mpsc::unbounded_channel();
            let abort = async |ips: Vec<IpAddr>| {
                aborts.send(ips).unwrap();
                Ok(())
            };
            let run = abort_moved(callers.clone(), view_rx.clone(), filter_rx, abort);
            let check = async {
                view_tx.send_replace(peers_in(7, [9]));
                assert_eq!(aborted.recv().await.unwrap(), [ip]);
                if waits {
                    for _ in 0..100 {
                        tokio::task::yield_now().await;
                    }
                    assert!(
                        callers.enter(ip, &view_rx).is_none(),
                        "the filter is behind"
                    );
                    assert!(aborted.try_recv().is_err());
                    filter_tx.send_replace(7);
                    let again = aborted.recv().await.unwrap();
                    assert!(again.contains(&ip), "what came in meanwhile");
                }
                while !callers.lock().aborting.is_empty() {
                    tokio::task::yield_now().await;
                }
                assert!(aborted.try_recv().is_err());
                let (call, _registration) = callers.enter(ip, &view_rx).unwrap();
                assert!(call.view(&view_rx).is_some());
                drop(view_tx);
            };
            timeout(Duration::from_secs(20), async { tokio::join!(run, check) })
                .await
                .unwrap();
        }
    }

    /// While an address waits for the source filter, the next view still aborts the connections of others.
    /// Each address waits for the filter of its own view.
    #[tokio::test]
    async fn an_address_that_waits_for_the_source_filter_does_not_hold_up_the_next_view() {
        let (first, second) = (src("100.64.0.9").ip(), src("100.64.0.10").ip());
        let (view_tx, view_rx) = watch::channel(peers_in(6, []));
        let (filter_tx, filter_rx) = watch::channel(6);
        let callers = Callers::new(view_rx.borrow().clone());
        let (aborts, mut aborted) = tokio::sync::mpsc::unbounded_channel();
        let abort = async |ips: Vec<IpAddr>| {
            aborts.send(ips).unwrap();
            Ok(())
        };
        let run = abort_moved(callers.clone(), view_rx.clone(), filter_rx, abort);
        let check = async {
            view_tx.send_replace(peers_in(7, [9]));
            assert_eq!(aborted.recv().await.unwrap(), [first]);
            view_tx.send_replace(peers_in(8, [9, 10]));
            assert_eq!(aborted.recv().await.unwrap(), [second]);

            filter_tx.send_replace(7);
            assert_eq!(aborted.recv().await.unwrap(), [first]);
            while callers.lock().aborting.contains(&first) {
                tokio::task::yield_now().await;
            }
            assert!(callers.enter(first, &view_rx).is_some());
            assert!(callers.enter(second, &view_rx).is_none());

            filter_tx.send_replace(8);
            assert_eq!(aborted.recv().await.unwrap(), [second]);
            while !callers.lock().aborting.is_empty() {
                tokio::task::yield_now().await;
            }
            assert!(callers.enter(second, &view_rx).is_some());
            drop(view_tx);
        };
        timeout(Duration::from_secs(20), async { tokio::join!(run, check) })
            .await
            .unwrap();
    }

    /// Nobody has the address when a connection is set up from it. Then a peer gets the address, and
    /// only then does the server accept. It must not take that connection for one of the peer. This is
    /// about a connection set up before the change and accepted after it. One that is accepted while
    /// nobody has the address stays unknown, and gets `403`.
    #[tokio::test]
    async fn a_connection_set_up_before_its_address_has_a_peer_is_not_accepted_after() {
        use netstack::HasChannel;

        let (node, address) = (src("100.64.200.1").ip(), src("100.64.0.9").ip());
        let (mut server, mut client) = netstack::piped_pair(Default::default());
        let (srv, cli) = (server.command_channel(), client.command_channel());
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _ = server.run_tokio().await;
        });
        tasks.spawn(async move {
            let _ = client.run_tokio().await;
        });
        srv.set_ips([node]).await.unwrap();
        cli.set_ips([address]).await.unwrap();
        let listener = bind(&srv, 8080).await.unwrap();
        let (view_tx, view_rx) = watch::channel(peers_in(0, []));
        let callers = Callers::new(view_rx.borrow().clone());
        let abort = async move |ips| srv.abort_tcp(ips, 8080).await;
        let filter_rx = watch::channel(0).1;
        tasks.spawn(abort_moved(
            callers.clone(),
            view_rx.clone(),
            filter_rx,
            abort,
        ));

        let all = async {
            let connect = async |port| {
                let (from, to) = (SocketAddr::new(address, port), SocketAddr::new(node, 8080));
                cli.tcp_connect(from, to).await.unwrap()
            };
            let mut before = connect(40000).await;
            before.write_all(b"PUT").await.unwrap();
            view_tx.send_replace(peers_in(0, [9]));
            let end = before.read(&mut [0; 1]).await;
            assert!(matches!(end, Err(_) | Ok(0)), "the connection is aborted");
            while !callers.lock().aborting.is_empty() {
                tokio::task::yield_now().await;
            }

            let _after = connect(40001).await;
            let accepted = listener.accept().await.unwrap();
            assert_eq!(accepted.remote_addr().port(), 40001);
            let (call, _registration) = callers.enter(address, &view_rx).unwrap();
            assert!(call.view(&view_rx).is_some());
        };
        timeout(Duration::from_secs(20), all).await.unwrap();
    }

    /// The server lets the addresses be forgotten, but none before a request of that peer has timed
    /// out. When the program stood still, for instance because the machine slept, that counts once.
    #[tokio::test(start_paused = true)]
    async fn the_server_forgets_an_address_only_after_every_request_from_it() {
        use netstack::HasChannel;

        let (mut stack, _pipe) = netstack::piped(Default::default());
        let channel = stack.command_channel();
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _ = stack.run_tokio().await;
        });
        let sources = ts_dataplane::PeerApiOnlySources::default();
        let filter =
            crate::packetfilter::PacketFilterState(Arc::new(ts_packetfilter::DropAllFilter));
        tasks.spawn(serve(
            channel.clone(),
            channel.clone().into(),
            bind(&channel, 8080).await.unwrap(),
            watch::channel(Arc::new(view_with(true, &[]))).1,
            watch::channel(Some(filter)).1,
            watch::channel(Arc::new(Vec::new())).1,
            || false,
            watch::channel(None).1.into(),
            None,
            FunnelIngressSlot::default(),
            None,
            sources.clone(),
            watch::channel(0).1,
        ));
        let (asleep, peer) = (src("100.64.0.8").ip(), src("100.64.0.9").ip());
        tokio::time::sleep(Duration::from_secs(1)).await;

        sources.add(asleep);
        tokio::time::advance(REQUEST_TIMEOUT * 10).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        sources.add(peer);
        tokio::time::sleep(REQUEST_TIMEOUT).await;
        assert!(sources.contains(asleep));
        tokio::time::sleep(REQUEST_TIMEOUT).await;
        assert!(!sources.contains(asleep));
        assert!(sources.contains(peer));
        tokio::time::sleep(REQUEST_TIMEOUT).await;
        assert!(!sources.contains(peer));
    }

    #[test]
    fn classify_route_maps_post_to_ingress() {
        assert_eq!(classify_route("POST", "/v0/ingress"), Route::Ingress);
        // A query string after the path is ignored when extracting the route.
        assert_eq!(classify_route("POST", "/v0/ingress?x=1"), Route::Ingress);
    }

    #[test]
    fn classify_route_non_post_on_ingress_is_405() {
        assert_eq!(
            classify_route("GET", "/v0/ingress"),
            Route::IngressMethodNotAllowed
        );
        assert_eq!(
            classify_route("PUT", "/v0/ingress"),
            Route::IngressMethodNotAllowed
        );
    }

    #[test]
    fn ingress_101_response_is_exact() {
        // The hijack reply must be exactly the 101 status line + blank line, nothing else — those
        // bytes are written before the connection becomes the public client's raw TLS stream.
        assert_eq!(
            ingress_101_response(),
            b"HTTP/1.1 101 Switching Protocols\r\n\r\n"
        );
    }

    #[test]
    fn gate_ingress_requires_ingress_peer_cap() {
        let v = view_with(true, &["100.64.0.9".parse().unwrap()]);
        // Same-user known peer and self without `https://tailscale.com/cap/ingress` → Deny.
        assert_eq!(gate_ingress(&v, &[], src("100.64.0.9")), GateDecision::Deny);
        assert_eq!(gate_ingress(&v, &[], src("100.64.0.1")), GateDecision::Deny);

        // Unrelated cap → Deny.
        let other_cap = [cap_grant(
            "100.64.0.9/32",
            "100.64.0.1/32",
            FILE_SHARING_SEND_PEER_CAP,
        )];
        assert_eq!(
            gate_ingress(&v, &other_cap, src("100.64.0.9")),
            GateDecision::Deny
        );

        // Matching `ingress` peer cap → Allow (Go `ipn/ipnlocal/peerapi.go:634-636`).
        let ingress_cap = [cap_grant(
            "100.64.0.9/32",
            "100.64.0.1/32",
            INGRESS_PEER_CAP,
        )];
        assert_eq!(
            gate_ingress(&v, &ingress_cap, src("100.64.0.9")),
            GateDecision::Allow
        );

        // Unknown / off-tailnet source is denied even if a grant CIDR covers it.
        let wide_ingress = [cap_grant("0.0.0.0/0", "100.64.0.1/32", INGRESS_PEER_CAP)];
        assert_eq!(
            gate_ingress(&v, &wide_ingress, src("198.51.100.7")),
            GateDecision::Deny
        );
    }

    #[test]
    fn gate_ingress_allows_unsigned_funnel_relay_with_ingress_cap() {
        // Funnel ingress relays are `UnsignedPeerAPIOnly` by design; Go `capsAllowedForUnsignedPeer`
        // (`ipn/ipnlocal/node_backend.go:448-453`) keeps `peercap.Ingress` while stripping all other
        // capabilities.
        let self_node = node_at("self", "100.64.0.1");
        let mut relay = node_at("funnel-relay", "100.64.0.9");
        relay.unsigned_peer_api_only = true;
        let v = view_with_nodes(self_node, &[relay]);

        assert_eq!(gate_ingress(&v, &[], src("100.64.0.9")), GateDecision::Deny);

        let ingress_cap = [cap_grant(
            "100.64.0.9/32",
            "100.64.0.1/32",
            INGRESS_PEER_CAP,
        )];
        assert_eq!(
            gate_ingress(&v, &ingress_cap, src("100.64.0.9")),
            GateDecision::Allow
        );
    }

    #[test]
    fn gate_ingress_denies_when_no_peers_and_no_self() {
        // An empty view (no self node, no peers) denies every source — fail-closed before any
        // funnel listener could ever be reached.
        let v = DnsView::default();
        let wide_ingress = [cap_grant("0.0.0.0/0", "0.0.0.0/0", INGRESS_PEER_CAP)];
        assert_eq!(
            gate_ingress(&v, &wide_ingress, src("100.64.0.9")),
            GateDecision::Deny
        );
    }

    #[test]
    fn dns_query_post_is_not_taildrop_405_or_404() {
        // Regression guard for the refactor: a DoH POST must not be stolen by the Taildrop router; it
        // classifies as `DohOrOther` and is handed to the DoH handler (it never short-circuits to
        // 405 or a Taildrop response in `route_conn`).
        assert_eq!(classify_route("POST", "/dns-query"), Route::DohOrOther);
        assert_eq!(classify_route("POST", "/dns-query?x=1"), Route::DohOrOther);
    }

    #[tokio::test]
    async fn body_reader_caps_at_content_length() {
        // Feed a source LARGER than the declared length over a real async duplex stream and assert
        // the production `BodyReader` delivers exactly `content_length` bytes (the cap holds, so a
        // peer can't smuggle bytes past the declared body into `put_file`).
        let declared: u64 = 8;
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            // 20 bytes available, only 8 should be read.
            client.write_all(b"01234567OVERFLOW1234").await.ok();
            client.shutdown().await.ok();
        });

        let mut reader = BodyReader::new(Vec::new(), server, declared);
        let mut out = Vec::new();
        let mut chunk = [0u8; 4];
        loop {
            let n = tokio::io::AsyncReadExt::read(&mut reader, &mut chunk)
                .await
                .unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(out, b"01234567");
        assert_eq!(out.len() as u64, declared);
    }

    #[tokio::test]
    async fn body_reader_includes_seed_then_caps() {
        // The seed bytes (already read while parsing headers) count toward the cap: seed=3, declared
        // total=6, stream supplies more but is capped so total delivered == 6 (seed first, then 3
        // stream bytes). Drive it with the same fixed-buffer read loop `put_file` uses (production's
        // actual read pattern) rather than `read_to_end`.
        let declared: u64 = 6;
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            client.write_all(b"XXXXXXXXXX").await.ok(); // plenty, will be capped
            client.shutdown().await.ok();
        });
        let mut reader = BodyReader::new(b"abc".to_vec(), server, declared);
        let mut out = Vec::new();
        let mut chunk = [0u8; 4];
        loop {
            let n = tokio::io::AsyncReadExt::read(&mut reader, &mut chunk)
                .await
                .unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(out.len() as u64, declared);
        assert_eq!(out, b"abcXXX");
    }

    /// The clock is paused, so the time limits of the server and of the test do not depend on how
    /// fast the machine opens the connections.
    #[tokio::test(start_paused = true)]
    async fn one_peer_cannot_exhaust_all_peerapi_request_slots() {
        use netstack::HasChannel;

        let make_peer = |id: i64, ips: &[&str]| {
            let mut p = node_at(&format!("n{id}"), ips[0]);
            p.id = id;
            p.node_key = [id as u8; 32].into();
            p.tailnet_address.ipv6 = format!("fd7a::{id}/128").parse().unwrap();
            p.user_id = 10;
            p.addresses = ips
                .iter()
                .map(|ip| format!("{ip}/32").parse().unwrap())
                .collect();
            p
        };

        let node: IpAddr = src("100.64.0.1").ip();
        let peer_a1: IpAddr = "100.64.0.9".parse().unwrap();
        let peer_a2: IpAddr = "100.64.1.9".parse().unwrap();
        let peer_b: IpAddr = "100.64.0.10".parse().unwrap();
        let peer_c: IpAddr = "100.64.0.11".parse().unwrap();
        let peer_d: IpAddr = "100.64.0.12".parse().unwrap();
        let peer_e: IpAddr = "100.64.0.13".parse().unwrap();

        let mut me = node_at("self", "100.64.0.1");
        me.id = 1;
        me.node_key = [1u8; 32].into();
        me.user_id = 10;
        me.cap_map.insert(FILE_SHARING_NODE_CAP.into(), vec![]);

        let view = Arc::new(view_with_nodes(
            me,
            &[
                make_peer(2, &["100.64.0.9", "100.64.1.9"]),
                make_peer(3, &["100.64.0.10"]),
                make_peer(4, &["100.64.0.11"]),
                make_peer(5, &["100.64.0.12"]),
                make_peer(6, &["100.64.0.13"]),
            ],
        ));
        let (root, store) = tmp_store();

        // Use smaller socket buffers in the test so 1024+ simultaneous sockets stay light, and
        // split the 6 client IPs across two client stacks (smoltcp caps IPs per interface).
        let cfg = netstack::netcore::Config {
            tcp_buffer_size: 4096,
            ..Default::default()
        };
        let (mut server, srv_pipe) = netstack::piped(cfg.clone());
        let (mut client1, cli1_pipe) = netstack::piped(cfg.clone());
        let (mut client2, cli2_pipe) = netstack::piped(cfg);
        let (srv, cli1, cli2) = (
            server.command_channel(),
            client1.command_channel(),
            client2.command_channel(),
        );
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _ = server.run_tokio().await;
        });
        tasks.spawn(async move {
            let _ = client1.run_tokio().await;
        });
        tasks.spawn(async move {
            let _ = client2.run_tokio().await;
        });
        let (srv_tx, mut srv_rx) = (srv_pipe.tx, srv_pipe.rx);
        let (cli1_tx, mut cli1_rx) = (cli1_pipe.tx, cli1_pipe.rx);
        let (cli2_tx, mut cli2_rx) = (cli2_pipe.tx, cli2_pipe.rx);
        let srv_tx_from_1 = srv_tx.clone();
        tasks.spawn(async move {
            while let Some(pkt) = cli1_rx.recv_async().await {
                srv_tx_from_1.send_async(&pkt).await;
            }
        });
        tasks.spawn(async move {
            while let Some(pkt) = cli2_rx.recv_async().await {
                srv_tx.send_async(&pkt).await;
            }
        });
        tasks.spawn(async move {
            while let Some(pkt) = srv_rx.recv_async().await {
                cli1_tx.send_async(&pkt).await;
                cli2_tx.send_async(&pkt).await;
            }
        });

        srv.set_ips([node]).await.unwrap();
        cli1.set_ips([peer_a1, peer_a2, peer_b]).await.unwrap();
        cli2.set_ips([peer_c, peer_d, peer_e]).await.unwrap();
        tasks.spawn(serve(
            srv.clone(),
            srv.clone().into(),
            bind(&srv, 8080).await.unwrap(),
            watch::channel(view).1,
            watch::channel(None).1,
            watch::channel(Arc::new(Vec::new())).1,
            || false,
            watch::channel(None).1.into(),
            Some(store),
            FunnelIngressSlot::default(),
            None,
            Default::default(),
            watch::channel(0).1,
        ));

        let all = async {
            let to = SocketAddr::new(node, 8080);

            // Node A opens MAX_INFLIGHT_PER_NODE + 10 connections split across its two addresses.
            let extra = 10usize;
            let total_a = MAX_INFLIGHT_PER_NODE + extra;
            let mut conns_a = Vec::with_capacity(total_a);
            for i in 0..total_a {
                let ip = if i % 2 == 0 { peer_a1 } else { peer_a2 };
                let from = SocketAddr::new(ip, 20000 + i as u16);
                let mut conn = cli1.tcp_connect(from, to).await.unwrap();
                drop(conn.write_all(b"G").await);
                conns_a.push(conn);
            }
            // Fence: a GET / from node E proves the accept loop has processed all prior connects.
            let mut fence = cli2
                .tcp_connect(SocketAddr::new(peer_e, 39999), to)
                .await
                .unwrap();
            fence
                .write_all(b"GET / HTTP/1.1\r\nHost: peer\r\n\r\n")
                .await
                .unwrap();
            let mut fence_resp = Vec::new();
            fence.read_to_end(&mut fence_resp).await.unwrap();
            assert!(
                String::from_utf8_lossy(&fence_resp).starts_with("HTTP/1.1 200 OK\r\n"),
                "node E must succeed while node A is at its per-node cap"
            );

            // Exactly MAX_INFLIGHT_PER_NODE connections of node A must remain open across both
            // addresses; the excess must have been closed.
            let mut open_a = Vec::new();
            for mut conn in conns_a {
                let mut b = [0u8; 1];
                match timeout(Duration::from_millis(5), conn.read(&mut b)).await {
                    Err(_) => open_a.push(conn),
                    Ok(Ok(0) | Err(_)) => {}
                    Ok(Ok(n)) => panic!("unexpected {n} bytes on incomplete header conn"),
                }
            }
            assert_eq!(
                open_a.len(),
                MAX_INFLIGHT_PER_NODE,
                "node A must hold exactly {MAX_INFLIGHT_PER_NODE} slots across its two addresses"
            );

            // Fill the remaining global slots (3 more nodes * 256 = 768 -> 1024 total).
            let mut other_nodes = Vec::with_capacity(MAX_INFLIGHT - MAX_INFLIGHT_PER_NODE);
            for (cli, peer_ip) in [(&cli1, peer_b), (&cli2, peer_c), (&cli2, peer_d)] {
                for i in 0..MAX_INFLIGHT_PER_NODE {
                    let from = SocketAddr::new(peer_ip, 25000 + i as u16);
                    let mut conn = cli.tcp_connect(from, to).await.unwrap();
                    drop(conn.write_all(b"G").await);
                    other_nodes.push(conn);
                }
            }
            // Wait until the server is full by checking node E is refused.
            let mut blocked = cli2
                .tcp_connect(SocketAddr::new(peer_e, 40000), to)
                .await
                .unwrap();
            drop(
                blocked
                    .write_all(b"GET / HTTP/1.1\r\nHost: peer\r\n\r\n")
                    .await,
            );
            let mut blocked_resp = Vec::new();
            drop(blocked.read_to_end(&mut blocked_resp).await);
            assert!(
                blocked_resp.is_empty(),
                "node E must be rejected when all {MAX_INFLIGHT} slots are full"
            );

            // Hang up node A's connections so its slots are released, then verify node E gets in.
            for mut conn in open_a {
                drop(conn.shutdown().await);
            }
            let mut succeeded = false;
            for attempt in 0..40u16 {
                if let Ok(mut conn_e) = cli2
                    .tcp_connect(SocketAddr::new(peer_e, 41000 + attempt), to)
                    .await
                {
                    let req = "PUT /v0/put/from-e.txt HTTP/1.1\r\nHost: peer\r\nContent-Length: 5\r\n\r\nhello";
                    if conn_e.write_all(req.as_bytes()).await.is_ok() {
                        let mut resp = Vec::new();
                        drop(conn_e.read_to_end(&mut resp).await);
                        if String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK\r\n") {
                            succeeded = true;
                            break;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                succeeded,
                "node E must succeed once node A hangs up and releases its slots"
            );
            assert_eq!(std::fs::read(root.join("from-e.txt")).unwrap(), b"hello");
            drop(other_nodes);
        };
        timeout(Duration::from_secs(30), all).await.unwrap();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test(start_paused = true)]
    async fn slow_active_taildrop_upload_survives_past_five_minutes() {
        use netstack::HasChannel;

        let (node, peer_a) = (src("100.64.0.1").ip(), src("100.64.0.9").ip());
        let mut me = node_at("self", "100.64.0.1");
        me.user_id = 10;
        me.cap_map.insert(FILE_SHARING_NODE_CAP.into(), vec![]);
        let mut node_a = node_at("nA", "100.64.0.9");
        node_a.id = 2;
        node_a.user_id = 10;
        let view = Arc::new(view_with_nodes(me, &[node_a]));
        let (root, store) = tmp_store();

        let (mut server, mut client) = netstack::piped_pair(Default::default());
        let (srv, cli) = (server.command_channel(), client.command_channel());
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _ = server.run_tokio().await;
        });
        tasks.spawn(async move {
            let _ = client.run_tokio().await;
        });
        srv.set_ips([node]).await.unwrap();
        cli.set_ips([peer_a]).await.unwrap();
        tasks.spawn(serve(
            srv.clone(),
            srv.clone().into(),
            bind(&srv, 8080).await.unwrap(),
            watch::channel(view).1,
            watch::channel(None).1,
            watch::channel(Arc::new(Vec::new())).1,
            || false,
            watch::channel(None).1.into(),
            Some(store),
            FunnelIngressSlot::default(),
            None,
            Default::default(),
            watch::channel(0).1,
        ));

        let mut conn = cli
            .tcp_connect(SocketAddr::new(peer_a, 40000), SocketAddr::new(node, 8080))
            .await
            .unwrap();
        // Pause 120 seconds mid-upload (simulating a slow piped producer) plus 36 chunks every
        // 10 seconds = 480 seconds total (> 5 minutes). Must survive and finish with 200 OK.
        let chunks = 36usize;
        let head = format!(
            "PUT /v0/put/slow.bin HTTP/1.1\r\nHost: peer\r\nContent-Length: {chunks}\r\n\r\n"
        );
        conn.write_all(head.as_bytes()).await.unwrap();
        for i in 0..chunks {
            let gap = if i == 5 { 120 } else { 10 };
            tokio::time::sleep(Duration::from_secs(gap)).await;
            conn.write_all(&[b'a' + (i % 26) as u8]).await.unwrap();
        }
        let mut resp = Vec::new();
        conn.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 200 OK\r\n"),
            "active 6-minute upload must finish with 200 OK, got: {resp_str:?}"
        );
        assert_eq!(std::fs::read(root.join("slow.bin")).unwrap().len(), chunks);
        std::fs::remove_dir_all(root).ok();
    }

    #[test]
    fn inflight_slots_enforces_per_node_and_global_limits_and_releases_on_drop() {
        let slots = InflightSlots::new(3, 2);
        let node_a = ts_control::StableNodeId("nA".into());
        let node_b = ts_control::StableNodeId("nB".into());

        let p1 = slots.try_acquire(node_a.clone()).unwrap();
        let p2 = slots.try_acquire(node_a.clone()).unwrap();
        assert!(
            slots.try_acquire(node_a.clone()).is_none(),
            "per-node cap must block third slot for node A"
        );

        // Node B can still acquire the remaining global slot.
        let p3 = slots.try_acquire(node_b.clone()).unwrap();
        assert!(
            slots.try_acquire(node_b).is_none(),
            "global cap must block fourth total slot"
        );

        // Dropping a permit releases both per-node and global counts.
        drop(p1);
        let p4 = slots.try_acquire(node_a).unwrap();
        drop((p2, p3, p4));
        let state = slots.inner.lock().unwrap();
        assert_eq!(state.total, 0);
        assert!(state.per_node.is_empty());
    }

    #[test]
    fn callers_enter_resolves_multiple_addresses_of_one_node_to_same_owner_bucket() {
        let mut peer_a = node_at("nA", "100.64.0.9");
        peer_a.id = 2;
        peer_a.tailnet_address.ipv6 = "fd7a::9/128".parse().unwrap();
        peer_a.addresses = vec![
            "100.64.0.9/32".parse().unwrap(),
            "fd7a::9/128".parse().unwrap(),
            "100.64.1.9/32".parse().unwrap(),
        ];
        let view = Arc::new(view_with_nodes(node_at("self", "100.64.0.1"), &[peer_a]));
        let callers = Callers::new(view.clone());
        let (_tx, rx) = watch::channel(view);

        let ip_v4: IpAddr = "100.64.0.9".parse().unwrap();
        let ip_v6: IpAddr = "fd7a::9".parse().unwrap();
        let ip_extra: IpAddr = "100.64.1.9".parse().unwrap();
        let ip_unknown1: IpAddr = "100.64.99.1".parse().unwrap();
        let ip_unknown2: IpAddr = "100.64.99.2".parse().unwrap();

        let slots = InflightSlots::new(10, 2);
        let (c1, _r1) = callers.enter(ip_v4, &rx).unwrap();
        let (c2, _r2) = callers.enter(ip_v6, &rx).unwrap();
        let (c3, _r3) = callers.enter(ip_extra, &rx).unwrap();
        assert_eq!(c1.owner, c2.owner);
        assert_eq!(c1.owner, c3.owner);
        let owner = c1.owner.clone().expect("known node must resolve to owner");

        let _p1 = slots.try_acquire(owner.clone()).unwrap();
        let _p2 = slots.try_acquire(c2.owner.clone().unwrap()).unwrap();
        assert!(
            slots.try_acquire(c3.owner.clone().unwrap()).is_none(),
            "third address of the same node must share the node's slot bucket"
        );

        let (u1, _ur1) = callers.enter(ip_unknown1, &rx).unwrap();
        let (u2, _ur2) = callers.enter(ip_unknown2, &rx).unwrap();
        assert_eq!(u1.owner, None);
        assert_eq!(u2.owner, None);
    }

    #[tokio::test]
    async fn newly_joined_node_gets_in_as_soon_as_it_is_in_the_view() {
        use netstack::HasChannel;

        let (node, newcomer_ip) = (src("100.64.0.1").ip(), src("100.64.0.9").ip());
        let mut me = node_at("self", "100.64.0.1");
        me.id = 1;
        me.node_key = [1u8; 32].into();
        let view_without = Arc::new(view_with_nodes(me.clone(), &[]));
        let mut peer = node_at("newcomer", "100.64.0.9");
        peer.id = 2;
        peer.node_key = [2u8; 32].into();
        let view_with_peer = Arc::new(view_with_nodes(me, &[peer]));

        let (mut server, mut client) = netstack::piped_pair(Default::default());
        let (srv, cli) = (server.command_channel(), client.command_channel());
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _ = server.run_tokio().await;
        });
        tasks.spawn(async move {
            let _ = client.run_tokio().await;
        });
        srv.set_ips([node]).await.unwrap();
        cli.set_ips([newcomer_ip]).await.unwrap();
        let (view_tx, view_rx) = watch::channel(view_without);
        tasks.spawn(serve(
            srv.clone(),
            srv.clone().into(),
            bind(&srv, 8080).await.unwrap(),
            view_rx,
            watch::channel(None).1,
            watch::channel(Arc::new(Vec::new())).1,
            || false,
            watch::channel(None).1.into(),
            None,
            FunnelIngressSlot::default(),
            None,
            Default::default(),
            watch::channel(0).1,
        ));

        let to = SocketAddr::new(node, 8080);
        // Before joining, connections from the unknown address are closed at once.
        let mut before = cli
            .tcp_connect(SocketAddr::new(newcomer_ip, 40000), to)
            .await
            .unwrap();
        drop(
            before
                .write_all(b"GET / HTTP/1.1\r\nHost: peer\r\n\r\n")
                .await,
        );
        let mut b = [0u8; 1];
        assert!(matches!(before.read(&mut b).await, Ok(0) | Err(_)));

        // Publish the view containing the new peer; once abort_moved finishes, it gets 200 OK.
        view_tx.send(view_with_peer).unwrap();
        let mut got_ok = false;
        for attempt in 0..40u16 {
            if let Ok(mut conn) = cli
                .tcp_connect(SocketAddr::new(newcomer_ip, 40100 + attempt), to)
                .await
                && conn
                    .write_all(b"GET / HTTP/1.1\r\nHost: peer\r\n\r\n")
                    .await
                    .is_ok()
            {
                let mut resp = Vec::new();
                drop(conn.read_to_end(&mut resp).await);
                if String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK\r\n") {
                    got_ok = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            got_ok,
            "newly joined node must be served as soon as it is in the view"
        );
    }

    #[tokio::test]
    async fn body_reader_works_with_read_to_end() {
        let (mut client, server) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            client.write_all(b"world!EXTRA").await.ok();
            client.shutdown().await.ok();
        });
        let mut reader = BodyReader::new(b"hello ".to_vec(), server, 12);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello world!");
    }

    #[tokio::test]
    async fn chunked_body_reader_works_with_read_to_end() {
        let (mut client, server) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            client.write_all(b"world\r\n0\r\n\r\n").await.ok();
            client.shutdown().await.ok();
        });
        // Seed contains the first chunk and the header of the second chunk; the second chunk's
        // payload comes from the underlying stream into `read_to_end`'s uninitialised `ReadBuf`.
        let mut reader = ChunkedBodyReader::new(b"6\r\nhello \r\n5\r\n".to_vec(), server);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello world");
    }

    #[tokio::test(start_paused = true)]
    async fn idle_timeout_reader_starts_timer_on_wait_not_during_slow_write() {
        let (mut tx, rx) = tokio::io::duplex(64);
        let mut reader = IdleTimeoutReader::new(rx, IDLE_TIMEOUT);

        tx.write_all(b"first").await.unwrap();
        let mut buf = [0u8; 16];
        let n = reader.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"first");

        // Simulate a slow disk write longer than IDLE_TIMEOUT while not reading from the socket.
        tokio::time::sleep(IDLE_TIMEOUT + Duration::from_secs(10)).await;

        // Next read has to wait 1s before data arrives; it must NOT time out immediately.
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            tx.write_all(b"second").await.unwrap();
        });
        let n = reader.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"second");
        writer.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn idle_taildrop_upload_times_out_and_releases_slot() {
        use netstack::HasChannel;

        let (node, peer_a) = (src("100.64.0.1").ip(), src("100.64.0.9").ip());
        let mut me = node_at("self", "100.64.0.1");
        me.user_id = 10;
        me.cap_map.insert(FILE_SHARING_NODE_CAP.into(), vec![]);
        let mut node_a = node_at("nA", "100.64.0.9");
        node_a.id = 2;
        node_a.user_id = 10;
        let view = Arc::new(view_with_nodes(me, &[node_a]));
        let (root, store) = tmp_store();

        let (mut server, mut client) = netstack::piped_pair(Default::default());
        let (srv, cli) = (server.command_channel(), client.command_channel());
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _ = server.run_tokio().await;
        });
        tasks.spawn(async move {
            let _ = client.run_tokio().await;
        });
        srv.set_ips([node]).await.unwrap();
        cli.set_ips([peer_a]).await.unwrap();
        tasks.spawn(serve(
            srv.clone(),
            srv.clone().into(),
            bind(&srv, 8080).await.unwrap(),
            watch::channel(view).1,
            watch::channel(None).1,
            watch::channel(Arc::new(Vec::new())).1,
            || false,
            watch::channel(None).1.into(),
            Some(store),
            FunnelIngressSlot::default(),
            None,
            Default::default(),
            watch::channel(0).1,
        ));

        let mut conn = cli
            .tcp_connect(SocketAddr::new(peer_a, 40000), SocketAddr::new(node, 8080))
            .await
            .unwrap();
        let req =
            "PUT /v0/put/stalled.bin HTTP/1.1\r\nHost: peer\r\nContent-Length: 100\r\n\r\nabc";
        conn.write_all(req.as_bytes()).await.unwrap();
        // Advance past IDLE_TIMEOUT without sending the remaining bytes.
        tokio::time::sleep(IDLE_TIMEOUT + Duration::from_secs(5)).await;
        let mut buf = [0u8; 16];
        let end = timeout(Duration::from_secs(1), conn.read(&mut buf))
            .await
            .expect("idle upload must close within 1s after IDLE_TIMEOUT");
        assert!(
            matches!(end, Ok(0) | Err(_)),
            "idle upload must be closed after IDLE_TIMEOUT, got {end:?}"
        );
        assert!(
            !root.join("stalled.bin").exists(),
            "incomplete upload must not be finalized"
        );
        std::fs::remove_dir_all(root).ok();
    }

    /// The peer sends a request that is refused and never reads the answer, which is larger than
    /// the buffers.
    #[tokio::test(start_paused = true)]
    async fn unread_refusal_times_out_and_releases_slot() {
        use netstack::HasChannel;

        let (node, peer_a) = (src("100.64.0.1").ip(), src("100.64.0.9").ip());
        let view = Arc::new(view_with(true, &[Ipv4Addr::new(100, 64, 0, 9)]));
        let (mut server, mut client) = netstack::piped_pair(netstack::netcore::Config {
            tcp_buffer_size: 16,
            ..Default::default()
        });
        let (srv, cli) = (server.command_channel(), client.command_channel());
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _ = server.run_tokio().await;
        });
        tasks.spawn(async move {
            let _ = client.run_tokio().await;
        });
        srv.set_ips([node]).await.unwrap();
        cli.set_ips([peer_a]).await.unwrap();
        let done = Arc::new(tokio::sync::Notify::new());
        tasks.spawn(serve_with_hooks(
            srv.clone(),
            srv.clone().into(),
            bind(&srv, 8080).await.unwrap(),
            watch::channel(view).1,
            watch::channel(None).1,
            watch::channel(Arc::new(Vec::new())).1,
            || false,
            watch::channel(None).1.into(),
            None,
            FunnelIngressSlot::default(),
            None,
            Default::default(),
            watch::channel(0).1,
            Some(done.clone()),
        ));

        for (port, request) in [
            (40300, "not http\r\n\r\n"),
            (40301, "GET / HTTP/1.1\r\nHost: elsewhere.example\r\n\r\n"),
            (
                40302,
                "PUT /v0/put/a.txt HTTP/1.1\r\nHost: peer\r\nContent-Length: 1\r\n\r\n",
            ),
        ] {
            let mut conn = cli
                .tcp_connect(SocketAddr::new(peer_a, port), SocketAddr::new(node, 8080))
                .await
                .unwrap();
            conn.write_all(request.as_bytes()).await.unwrap();
            assert!(
                timeout(IDLE_TIMEOUT / 2, done.notified()).await.is_err(),
                "the answer to {request:?} must still wait for the peer"
            );
            timeout(IDLE_TIMEOUT, done.notified())
                .await
                .unwrap_or_else(|_| panic!("the refusal of {request:?} must end"));
            drop(conn);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn idle_header_read_times_out_and_releases_slot() {
        use netstack::HasChannel;

        let (node, peer_a) = (src("100.64.0.1").ip(), src("100.64.0.9").ip());
        let view = Arc::new(view_with(true, &[Ipv4Addr::new(100, 64, 0, 9)]));

        let (mut server, mut client) = netstack::piped_pair(Default::default());
        let (srv, cli) = (server.command_channel(), client.command_channel());
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _ = server.run_tokio().await;
        });
        tasks.spawn(async move {
            let _ = client.run_tokio().await;
        });
        srv.set_ips([node]).await.unwrap();
        cli.set_ips([peer_a]).await.unwrap();
        tasks.spawn(serve(
            srv.clone(),
            srv.clone().into(),
            bind(&srv, 8080).await.unwrap(),
            watch::channel(view).1,
            watch::channel(None).1,
            watch::channel(Arc::new(Vec::new())).1,
            || false,
            watch::channel(None).1.into(),
            None,
            FunnelIngressSlot::default(),
            None,
            Default::default(),
            watch::channel(0).1,
        ));

        let mut conn = cli
            .tcp_connect(SocketAddr::new(peer_a, 40000), SocketAddr::new(node, 8080))
            .await
            .unwrap();
        // Send incomplete headers (no \r\n\r\n) and stall.
        conn.write_all(b"GET / HTTP/1.1\r\nHost: peer\r\n")
            .await
            .unwrap();
        tokio::time::sleep(HEADER_TIMEOUT + Duration::from_secs(5)).await;
        let mut buf = [0u8; 16];
        let end = timeout(Duration::from_secs(1), conn.read(&mut buf))
            .await
            .expect("stalled header read must close within 1s after HEADER_TIMEOUT");
        assert!(
            matches!(end, Ok(0) | Err(_)),
            "stalled header read must be closed after HEADER_TIMEOUT, got {end:?}"
        );
    }

    #[tokio::test]
    async fn browser_like_peerapi_requests_get_security_headers_and_go_clients_do_not() {
        use netstack::HasChannel;

        let (node, peer_a) = (src("100.64.0.1").ip(), src("100.64.0.9").ip());
        let view = Arc::new(view_with(true, &[Ipv4Addr::new(100, 64, 0, 9)]));

        let (mut server, mut client) = netstack::piped_pair(Default::default());
        let (srv, cli) = (server.command_channel(), client.command_channel());
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _ = server.run_tokio().await;
        });
        tasks.spawn(async move {
            let _ = client.run_tokio().await;
        });
        srv.set_ips([node]).await.unwrap();
        cli.set_ips([peer_a]).await.unwrap();
        tasks.spawn(serve(
            srv.clone(),
            srv.clone().into(),
            bind(&srv, 8080).await.unwrap(),
            watch::channel(view).1,
            watch::channel(None).1,
            watch::channel(Arc::new(Vec::new())).1,
            || false,
            watch::channel(None).1.into(),
            None,
            FunnelIngressSlot::default(),
            None,
            Default::default(),
            watch::channel(0).1,
        ));

        let send = |port: u16, req: &'static str| {
            let cli = cli.clone();
            async move {
                let mut conn = cli
                    .tcp_connect(SocketAddr::new(peer_a, port), SocketAddr::new(node, 8080))
                    .await
                    .unwrap();
                conn.write_all(req.as_bytes()).await.unwrap();
                let mut resp = Vec::new();
                conn.read_to_end(&mut resp).await.unwrap();
                String::from_utf8(resp).unwrap()
            }
        };

        let expected_csp = "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; script-src 'none'; script-src-elem 'none'; script-src-attr 'none'; style-src 'unsafe-inline'\r\n";
        let cases = [
            (
                40100,
                "GET / HTTP/1.1\r\nHost: peer\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
                true,
            ),
            (
                40101,
                "GET / HTTP/1.1\r\nHost: peer\r\nAccept-Encoding: gzip, deflate\r\n\r\n",
                true,
            ),
            (
                40102,
                "GET / HTTP/1.1\r\nHost: peer\r\nAccept-Language: en-US\r\n\r\n",
                true,
            ),
            (
                40103,
                "GET / HTTP/1.1\r\nHost: peer\r\nUser-Agent: one two three four\r\n\r\n",
                true,
            ),
            (
                40104,
                "GET / HTTP/1.1\r\nHost: peer\r\nUser-Agent: Go-http-client/1.1\r\n\r\n",
                false,
            ),
        ];

        for (port, req, want_headers) in cases {
            let resp = timeout(Duration::from_secs(10), send(port, req))
                .await
                .unwrap();
            assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "resp: {resp:?}");
            assert_eq!(
                resp.contains(expected_csp),
                want_headers,
                "CSP header mismatch for {req:?}: {resp:?}"
            );
            assert_eq!(
                resp.contains("X-Frame-Options: DENY\r\n"),
                want_headers,
                "X-Frame-Options mismatch for {req:?}: {resp:?}"
            );
            assert_eq!(
                resp.contains("X-Content-Type-Options: nosniff\r\n"),
                want_headers,
                "X-Content-Type-Options mismatch for {req:?}: {resp:?}"
            );
        }
    }

    #[tokio::test]
    async fn chunked_taildrop_upload_succeeds_and_truncated_chunked_upload_is_not_finalized() {
        use netstack::HasChannel;

        let (node, peer_a) = (src("100.64.0.1").ip(), src("100.64.0.9").ip());
        let mut me = node_at("self", "100.64.0.1");
        me.user_id = 10;
        me.cap_map.insert(FILE_SHARING_NODE_CAP.into(), vec![]);
        let mut node_a = node_at("nA", "100.64.0.9");
        node_a.id = 2;
        node_a.user_id = 10;
        let view = Arc::new(view_with_nodes(me, &[node_a]));
        let (root, store) = tmp_store();

        let (mut server, mut client) = netstack::piped_pair(Default::default());
        let (srv, cli) = (server.command_channel(), client.command_channel());
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _ = server.run_tokio().await;
        });
        tasks.spawn(async move {
            let _ = client.run_tokio().await;
        });
        srv.set_ips([node]).await.unwrap();
        cli.set_ips([peer_a]).await.unwrap();
        tasks.spawn(serve(
            srv.clone(),
            srv.clone().into(),
            bind(&srv, 8080).await.unwrap(),
            watch::channel(view).1,
            watch::channel(None).1,
            watch::channel(Arc::new(Vec::new())).1,
            || false,
            watch::channel(None).1.into(),
            Some(store),
            FunnelIngressSlot::default(),
            None,
            Default::default(),
            watch::channel(0).1,
        ));

        let all = async {
            // Complete chunked upload (including a chunk extension and trailing header).
            let mut conn = cli
                .tcp_connect(SocketAddr::new(peer_a, 40200), SocketAddr::new(node, 8080))
                .await
                .unwrap();
            let req = "PUT /v0/put/a.txt HTTP/1.1\r\nHost: peer\r\nTransfer-Encoding: chunked\r\n\r\n\
                       5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: ok\r\n\r\n";
            conn.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            conn.read_to_end(&mut resp).await.unwrap();
            let resp_str = String::from_utf8_lossy(&resp);
            assert!(
                resp_str.starts_with("HTTP/1.1 200 OK\r\n") && resp_str.ends_with("\r\n\r\n{}\n"),
                "chunked PUT must return 200 OK, got: {resp_str:?}"
            );
            assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"hello world");

            // Cut-off chunked upload (no terminating 0-length chunk) must NOT be finalized.
            let mut cut = cli
                .tcp_connect(SocketAddr::new(peer_a, 40201), SocketAddr::new(node, 8080))
                .await
                .unwrap();
            let cut_req = "PUT /v0/put/cut.txt HTTP/1.1\r\nHost: peer\r\nTransfer-Encoding: chunked\r\n\r\n\
                           5\r\nhello\r\n";
            cut.write_all(cut_req.as_bytes()).await.unwrap();
            cut.shutdown().await.unwrap();
            let mut cut_resp = Vec::new();
            drop(cut.read_to_end(&mut cut_resp).await);
            assert!(
                !root.join("cut.txt").exists(),
                "cut-off chunked body must not be stored as complete"
            );

            // Ambiguous Transfer-Encoding + Content-Length must be refused with 400.
            let mut both = cli
                .tcp_connect(SocketAddr::new(peer_a, 40202), SocketAddr::new(node, 8080))
                .await
                .unwrap();
            let both_req = "PUT /v0/put/both.txt HTTP/1.1\r\nHost: peer\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
            both.write_all(both_req.as_bytes()).await.unwrap();
            let mut both_resp = Vec::new();
            both.read_to_end(&mut both_resp).await.unwrap();
            assert!(
                String::from_utf8_lossy(&both_resp).starts_with("HTTP/1.1 400 Bad Request\r\n"),
                "both TE and CL must be 400"
            );
        };
        timeout(Duration::from_secs(15), all).await.unwrap();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn address_that_leaves_and_returns_between_views_still_aborts_old_request() {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env = Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            ForwarderConfig::from_control_config(&ts_control::Config::default()),
        );
        let ip = src("100.64.0.9").ip();
        let make_state = |peer: ts_control::Node| {
            let mut db = crate::peer_tracker::PeerDb::default();
            db.upsert(&reachable(peer));
            crate::peer_tracker::PeerState {
                upserts: Default::default(),
                deletions: Default::default(),
                peers: Arc::new(db),
                silent_disco: false,
                withdrawn: false,
                map: None,
                self_key: None,
            }
        };
        let peer = |id: i64, hostname: &str| {
            let mut p = node_at(&format!("n{id}"), "100.64.0.9");
            p.id = id;
            p.hostname = hostname.to_owned();
            p
        };

        let mut view = DnsView::new(&env, false);
        let state_a = make_state(peer(2, "alpha"));
        view.update(&env, None, Some(&state_a));
        let v1 = Arc::new(view.clone());

        let callers = Callers::new(v1.clone());
        let (view_tx, view_rx) = watch::channel(v1);
        let (call, _reg) = callers.enter(ip, &view_rx).unwrap();
        assert!(call.view(&view_rx).is_some());

        // Move the address to peer B and immediately back to peer A before `callers.moved` runs.
        let state_b = make_state(peer(3, "beta"));
        view.update(&env, None, Some(&state_b));
        let state_a2 = make_state(peer(2, "alpha"));
        view.update(&env, None, Some(&state_a2));
        let v3 = Arc::new(view.clone());
        view_tx.send_replace(v3.clone());

        // Even before `moved` runs, `call.view` must see the address left and returned.
        assert!(
            call.view(&view_rx).is_none(),
            "old call must not get a view after its address left and returned"
        );
        let moved = callers.moved(v3);
        assert!(
            moved.contains(&ip),
            "address that left and returned between views must be aborted, got {moved:?}"
        );
        assert!(call.handle.is_aborted());
        callers.aborted(&moved);

        // A rename of the same peer without losing the address must NOT abort a new call.
        let (call2, _reg2) = callers.enter(ip, &view_rx).unwrap();
        let state_a_renamed = make_state(peer(2, "alpha-renamed"));
        view.update(&env, None, Some(&state_a_renamed));
        let v4 = Arc::new(view.clone());
        view_tx.send_replace(v4.clone());
        assert!(call2.view(&view_rx).is_some());
        assert!(callers.moved(v4).is_empty());
        assert!(!call2.handle.is_aborted());

        // Moving to nobody and back between views also aborts old requests, and removed addresses
        // do not accumulate in `address_epochs`.
        let empty_state = crate::peer_tracker::PeerState {
            upserts: Default::default(),
            deletions: Default::default(),
            peers: Arc::new(crate::peer_tracker::PeerDb::default()),
            silent_disco: false,
            withdrawn: false,
            map: None,
            self_key: None,
        };
        for i in 10..210i64 {
            let mut ep = node_at(&format!("e{i}"), &format!("100.64.2.{i}"));
            ep.id = i;
            let st = make_state(ep);
            view.update(&env, None, Some(&st));
        }
        view.update(&env, None, Some(&empty_state));
        assert_eq!(
            view.address_epochs.len(),
            0,
            "removed addresses must not accumulate in address_epochs"
        );
        let state_a_back = make_state(peer(2, "alpha-back"));
        view.update(&env, None, Some(&state_a_back));
        assert_eq!(view.address_epochs.len(), 2);
        let v5 = Arc::new(view);
        view_tx.send_replace(v5.clone());
        assert!(call2.view(&view_rx).is_none());
        let moved2 = callers.moved(v5);
        assert!(moved2.contains(&ip));
        assert!(call2.handle.is_aborted());
    }

    /// Bytes of a chunk extension carry no file data, but the peer is not idle while it sends them.
    #[tokio::test(start_paused = true)]
    async fn slow_chunk_framing_is_not_idle() {
        let (root, store) = tmp_store();
        let view = view_with(true, &["100.64.0.9".parse().unwrap()]);
        let (_v_tx, view_rx) = watch::channel(Arc::new(view));
        let (_f_tx, filter_rx) = watch::channel(None);
        let (_g_tx, grants_rx) = watch::channel(Arc::new(Vec::new()));

        let (mut client, server) = tokio::io::duplex(4096);
        let handler = tokio::spawn(async move {
            handle_taildrop_put_stream(
                server,
                Vec::new(),
                0,
                "",
                "slow.txt".to_owned(),
                Ok(0),
                Ok(PutBodyFraming::Chunked),
                src("100.64.0.9"),
                &view_rx,
                &filter_rx,
                &grants_rx,
                Some(store),
            )
            .await
        });

        for part in ["5", ";e", "xt", "=1", "\r\nhello\r\n0\r\n\r\n"] {
            client.write_all(part.as_bytes()).await.unwrap();
            tokio::time::sleep(IDLE_TIMEOUT / 2).await;
        }
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        handler.await.unwrap().unwrap();
        assert!(
            resp.starts_with(b"HTTP/1.1 200 OK\r\n"),
            "{:?}",
            String::from_utf8_lossy(&resp)
        );
        assert_eq!(std::fs::read(root.join("slow.txt")).unwrap(), b"hello");
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn upload_ended_by_moved_address_writes_no_500_and_returns_ok() {
        let (root, store) = tmp_store();
        let peer_ip = src("100.64.0.9").ip();
        let view = view_with(true, &["100.64.0.9".parse().unwrap()]);
        let (_v_tx, view_rx) = watch::channel(Arc::new(view));
        let (_f_tx, filter_rx) = watch::channel(None);
        let (_g_tx, grants_rx) = watch::channel(Arc::new(Vec::new()));
        let outside = ts_dataplane::PeerApiOnlySources::default();

        let (mut client, server) = tokio::io::duplex(4096);
        let outside_for_handler = outside.clone();
        let store_for_handler = store.clone();
        let handler = tokio::spawn(async move {
            let checked = InsideLock {
                stream: server,
                peer: peer_ip,
                outside: &outside_for_handler,
            };
            handle_taildrop_put_stream(
                checked,
                Vec::new(),
                0,
                "",
                "moved.bin".to_owned(),
                Ok(0),
                Ok(PutBodyFraming::ContentLength(10)),
                src("100.64.0.9"),
                &view_rx,
                &filter_rx,
                &grants_rx,
                Some(store_for_handler),
            )
            .await
        });

        client.write_all(b"abc").await.unwrap();
        // Move the address to a peer outside tailnet lock mid-upload, then send more bytes so
        // `InsideLock::poll_read` fires `PermissionDenied`.
        outside.add(peer_ip);
        let _unused = client.write_all(b"def").await;
        let res = handler.await.unwrap();
        assert!(
            res.is_ok(),
            "moved-address upload end must return Ok(()) quietly without attempting 500, got {res:?}"
        );
        let mut resp = Vec::new();
        drop(client.read_to_end(&mut resp).await);
        assert!(
            resp.is_empty(),
            "moved-address upload end must not write a 500 reply, got {:?}",
            String::from_utf8_lossy(&resp)
        );
        assert!(!root.join("moved.bin").exists());
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn taildrop_download_answer_in_send_buffer_is_cut_off_when_address_moves() {
        use netstack::HasChannel;

        let (node, address) = (src("100.64.0.1").ip(), src("100.64.0.9").ip());
        let view = |peer_id: i64| {
            let mut me = node_at("self", "100.64.0.1");
            me.user_id = 10;
            me.cap_map.insert(FILE_SHARING_NODE_CAP.into(), vec![]);
            let mut peer = node_at(&format!("n{peer_id}"), "100.64.0.9");
            peer.id = peer_id;
            peer.user_id = 10;
            Arc::new(view_with_nodes(me, &[peer]))
        };

        // Small receive buffer so the NDJSON block-checksum reply stays in the send buffer.
        let config = netstack::netcore::Config {
            tcp_receive_buffer_size: Some(64),
            ..Default::default()
        };
        let (mut server, mut client) = netstack::piped_pair(config);
        let (srv, cli) = (server.command_channel(), client.command_channel());
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _ = server.run_tokio().await;
        });
        tasks.spawn(async move {
            let _ = client.run_tokio().await;
        });
        srv.set_ips([node]).await.unwrap();
        cli.set_ips([address]).await.unwrap();
        let (view_tx, view_rx) = watch::channel(view(2));
        let (root, store) = tmp_store();
        // Create a 5-block partial file owned by peer n2 so `GET /v0/put/big.bin` produces ~500
        // bytes of NDJSON — far larger than the 64-byte receive window.
        let data = vec![0x5Au8; crate::taildrop::BLOCK_SIZE * 4 + 10];
        std::fs::write(root.join("big.bin.n2.partial"), &data).unwrap();

        let request_done = Arc::new(tokio::sync::Notify::new());
        let listener = bind(&srv, 8080).await.unwrap();
        tasks.spawn(serve_with_hooks(
            srv.clone(),
            srv.clone().into(),
            listener,
            view_rx,
            watch::channel(None).1,
            watch::channel(Arc::new(Vec::new())).1,
            || false,
            watch::channel(None).1.into(),
            Some(store),
            FunnelIngressSlot::default(),
            None,
            Default::default(),
            watch::channel(0).1,
            Some(request_done.clone()),
        ));

        let all = async {
            let connect = async |port| {
                let (from, to) = (SocketAddr::new(address, port), SocketAddr::new(node, 8080));
                cli.tcp_connect(from, to).await.unwrap()
            };
            let mut asked = connect(41000).await;
            let request = "GET /v0/put/big.bin HTTP/1.1\r\nHost: peer\r\n\r\n";
            asked.write_all(request.as_bytes()).await.unwrap();
            // Wait until the handler has written and flushed all 5 NDJSON blocks into the TCP
            // send buffer (on a condition, never a fixed sleep).
            request_done.notified().await;
            let mut waits = connect(41001).await;

            // Move the address to peer n3 while the full NDJSON reply sits in the send buffer.
            view_tx.send(view(3)).unwrap();
            let end = waits.read(&mut [0; 1]).await;
            assert!(matches!(end, Err(_) | Ok(0)));

            let mut answer = Vec::new();
            let _reset = asked.read_to_end(&mut answer).await;
            let lines = String::from_utf8_lossy(&answer)
                .lines()
                .filter(|l| l.starts_with('{'))
                .count();
            assert!(
                lines < 5,
                "cut-off Taildrop download must not deliver all 5 checksum blocks, got {lines}"
            );
        };
        timeout(Duration::from_secs(20), all).await.unwrap();
        std::fs::remove_dir_all(root).ok();
    }

    #[tokio::test]
    async fn doh_answer_in_send_buffer_is_cut_off_when_address_moves() {
        use netstack::HasChannel;
        use ts_dns_wire::{Name, QType, encode_query};

        #[derive(Debug)]
        struct AllowAll;
        impl ts_packetfilter::Filter for AllowAll {
            fn match_for(
                &self,
                _info: &ts_packetfilter::PacketInfo,
                _caps: ts_packetfilter::filter::CapIter,
            ) -> Option<&str> {
                Some("allow")
            }
        }

        let (node, address) = (src("100.64.0.1").ip(), src("100.64.0.9").ip());
        let view = |peer_id: i64| {
            let mut me = node_at("self", "100.64.0.1");
            me.hostname = "selfhost".into();
            me.extra.name = "selfhost.tailnet.ts.net.".into();
            let mut peer = node_at(&format!("n{peer_id}"), "100.64.0.9");
            peer.id = peer_id;
            let mut v = view_with_nodes(me, &[peer]);
            v.cfg.magic_dns = true;
            Arc::new(v)
        };

        // Small receive buffer so the HTTP 200 + DNS answer stays in the send buffer.
        let config = netstack::netcore::Config {
            tcp_receive_buffer_size: Some(64),
            ..Default::default()
        };
        let (mut server, mut client) = netstack::piped_pair(config);
        let (srv, cli) = (server.command_channel(), client.command_channel());
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let _ = server.run_tokio().await;
        });
        tasks.spawn(async move {
            let _ = client.run_tokio().await;
        });
        srv.set_ips([node]).await.unwrap();
        cli.set_ips([address]).await.unwrap();
        let (view_tx, view_rx) = watch::channel(view(2));
        let filter = crate::packetfilter::PacketFilterState(Arc::new(AllowAll));

        let request_done = Arc::new(tokio::sync::Notify::new());
        tasks.spawn(serve_with_hooks(
            srv.clone(),
            srv.clone().into(),
            bind(&srv, 8080).await.unwrap(),
            view_rx,
            watch::channel(Some(filter)).1,
            watch::channel(Arc::new(Vec::new())).1,
            || true,
            watch::channel(None).1.into(),
            None,
            FunnelIngressSlot::default(),
            None,
            Default::default(),
            watch::channel(0).1,
            Some(request_done.clone()),
        ));

        let all = async {
            let connect = async |port| {
                let (from, to) = (SocketAddr::new(address, port), SocketAddr::new(node, 8080));
                cli.tcp_connect(from, to).await.unwrap()
            };
            let qname = Name(vec![
                "selfhost".into(),
                "tailnet".into(),
                "ts".into(),
                "net".into(),
            ]);
            let query = encode_query(0x1234, &qname, &QType::A, 1);
            let req_head = format!(
                "POST /dns-query HTTP/1.1\r\nHost: peer\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                query.len()
            );
            let mut asked = connect(42000).await;
            asked.write_all(req_head.as_bytes()).await.unwrap();
            asked.write_all(&query).await.unwrap();
            // Wait until the DoH handler has written and flushed the full reply into the TCP send
            // buffer before moving the address.
            request_done.notified().await;
            let mut waits = connect(42001).await;

            // Move the address to peer n3 while the DoH reply is waiting in the send buffer.
            view_tx.send(view(3)).unwrap();
            let end = waits.read(&mut [0; 1]).await;
            assert!(matches!(end, Err(_) | Ok(0)));

            let mut answer = Vec::new();
            let _reset = asked.read_to_end(&mut answer).await;
            let complete = find_header_end(&answer).is_some_and(|hdr_end| {
                let head = String::from_utf8_lossy(&answer[..hdr_end]);
                let cl = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .and_then(|v| v.trim().parse::<usize>().ok());
                cl.is_some_and(|len| answer.len() >= hdr_end + len)
            });
            assert!(
                !complete,
                "cut-off DoH answer must not be delivered in full after address move"
            );
        };
        timeout(Duration::from_secs(20), all).await.unwrap();
    }
}

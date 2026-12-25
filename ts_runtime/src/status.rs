//! Netmap status aggregation, WhoIs lookups, and a netmap-change watcher.
//!
//! These surface the internal netmap state ([`ts_control::StateUpdate`], consumed by the
//! [`PeerTracker`](crate::peer_tracker::PeerTracker)) to embedders, mirroring tsnet's
//! `LocalClient::Status`, `WhoIs`, and `WatchIPNBus`.
//!
//! ## Capability / user / online surfacing (do not fabricate)
//!
//! tsnet's `Status`/`WhoIs` also carry per-node *online* state, the owning *user* (login/profile),
//! and a *capability map*. Status of each in this fork:
//! - **Capabilities** — surfaced: [`WhoIs::capabilities`] is populated from the domain
//!   [`Node`](ts_control::Node)'s `cap_map` (the control-pushed `CapMap`), which the domain model
//!   retains.
//! - **User (login/profile)** — surfaced when the netmap provided it: [`WhoIs::user_profile`] is
//!   the owning user's whole profile (login name, display name, group membership), resolved by
//!   joining the node's owning user id against the netmap's `UserProfiles` table (accumulated by
//!   the [`PeerTracker`](crate::peer_tracker::PeerTracker) across delta updates). `None` when
//!   control sent no profile for that user. [`WhoIs::user`] flattens it to one display label and
//!   [`WhoIs::user_groups`] reaches the groups an embedder authorises on.
//! - **Online state** — surfaced: [`StatusNode::online`] / [`StatusNode::last_seen`] reflect the
//!   domain [`Node`](ts_control::Node)'s retained `online`/`last_seen`, populated from the netmap
//!   node and its online deltas (`PeerChange`, `MapResponse.online_change`/`peer_seen_change`).
//!   `online` stays tri-state (`None` = unknown), never fabricated to `false`.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, SocketAddr},
};

pub use ts_control::Location;
use ts_control::{Node, NodeId, StableNodeId, StableTailnetId, UserId, UserProfile};

use crate::{
    DeviceState,
    peer_state::{Protocols, SessionProtocol},
};

/// A snapshot of the local netmap: this node plus every known peer.
///
/// Analogous to tsnet's `ipnstate.Status`. Built by [`Runtime::status`](crate::Runtime::status)
/// from the self node held by the control runner and the peers held by the peer tracker.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// What the node is doing. [`DeviceState::auth_url`] is Go's `Status.AuthURL`.
    pub state: DeviceState,
    /// [`state`](Self::state) as Go names it (Go `Status.BackendState`).
    pub backend_state: BackendState,
    /// Whether the node uses a kernel TUN interface instead of the userspace netstack (Go
    /// `Status.TUN`).
    pub tun: bool,
    /// This node, if a netmap has been received from control yet.
    pub self_node: Option<StatusNode>,
    /// Every peer currently known in the netmap.
    pub peers: Vec<StatusNode>,
    /// The stable id of the selected exit node present in the netmap, if any (Go's
    /// `Status.ExitNodeStatus.ID`, `ipn/ipnlocal/local.go:1592-1599`). This is `None` when no exit
    /// node is configured or the configured selector matches no peer. It stays `Some` whenever the
    /// matched peer is in the netmap — including when it advertises no default route, is expired,
    /// unreachable (no disco key and no home DERP), or withheld due to a duplicate node key
    /// (internet-bound traffic is dropped fail-closed while its `/0` route is absent or withheld).
    /// Match this id against [`peers`](Status::peers) and check [`StatusNode::expired`] and
    /// [`StatusNode::online`] to see whether the peer is currently usable.
    pub active_exit_node: Option<StableNodeId>,
    /// The tailnet's MagicDNS suffix (e.g. `"tail0123.ts.net"`) — Go `ipnstate.Status.MagicDNSSuffix`.
    /// Derived (like Go's `NetworkMap.MagicDNSSuffix`) from the self node's FQDN minus its host label,
    /// **not** from the DNS config and **not** from the tailnet `Domain` name. `None` before the first
    /// netmap, or when the self FQDN has no tailnet component (a bare hostname).
    pub magic_dns_suffix: Option<String>,
    /// The tailnet this node is in (Go `ipnstate.Status.CurrentTailnet`). `Some` once a netmap
    /// with a self node has arrived, as Go's is non-nil once there is a netmap; `None` before.
    pub current_tailnet: Option<TailnetStatus>,
    /// The text of every health warning currently raised (Go `ipnstate.Status.Health`). Empty when
    /// healthy. Includes a disconnected control map poll and Go's `invalid-packet-filter`
    /// warning for a filter granting an unlocked peer access.
    pub health: Vec<String>,
    /// The names control can help this node get TLS certificates for (Go `Status.CertDomains`).
    pub cert_domains: Vec<String>,
    /// Extra DNS records from the netmap's DNS config (Go `Status.ExtraRecords`,
    /// `ipn/ipnlocal/local.go:1579`, `tailcfg/tailcfg.go:1882-1897`), verbatim including record
    /// type and non-address records such as `TXT`.
    pub extra_records: Vec<ts_control::DnsRecord>,
    /// The users control described, by id: the owners [`StatusNode::user_id`] and
    /// [`StatusNode::sharer`] name (Go `Status.User`).
    pub users: BTreeMap<UserId, UserProfile>,
    /// The version control offers this node (Go `Status.ClientVersion`). `None` until control sends
    /// one, and always while the update-check preference
    /// ([`Runtime::set_auto_update_check`](crate::Runtime::set_auto_update_check)) is off, as in Go (`ipn/ipnlocal/local.go:1566-1568`).
    pub client_version: Option<ts_control::ClientVersion>,
}

/// Whether a peer can receive files over Taildrop (Go `ipnstate.TaildropTargetStatus`,
/// `ipn/ipnstate/ipnstate.go:348-360`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
#[repr(i64)]
pub enum TaildropTargetStatus {
    /// Eligibility was not evaluated (for example on `Self`, or before a status snapshot fills it).
    #[default]
    Unknown = 0,
    /// The peer is eligible to receive Taildrop files.
    Available = 1,
    /// No netmap is available yet.
    NoNetmapAvailable = 2,
    /// The node is not in [`BackendState::Running`].
    IpnStateNotRunning = 3,
    /// This node does not hold the file-sharing capability.
    MissingCap = 4,
    /// The peer is offline.
    Offline = 5,
    /// Peer info is missing.
    NoPeerInfo = 6,
    /// The peer runs an OS that does not support Taildrop (`tvOS`).
    UnsupportedOs = 7,
    /// The peer advertises no PeerAPI URL.
    NoPeerApi = 8,
    /// The peer belongs to another user and has no `file-sharing-target` capability grant.
    OwnedByOtherUser = 9,
}

impl TaildropTargetStatus {
    /// The numeric wire value matching Go's `ipnstate.TaildropTargetStatus`.
    pub fn as_i64(self) -> i64 {
        self as i64
    }
}

/// What Go calls the state of a node: its `ipn.State`, less `Stopped`, which a node here is never
/// in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum BackendState {
    /// First contact with control: whether a login is needed is not known yet.
    #[default]
    NoState,
    /// Nothing works until someone logs in: there is no netmap, the key expired or control removed
    /// the node.
    NeedsLogin,
    /// The node waits for an admin's approval.
    NeedsMachineAuth,
    /// The node has a netmap and is still connecting.
    Starting,
    /// The node is up. [`DeviceState::auth_url`] can still name a URL then: the old key works until
    /// its replacement is approved.
    Running,
}

impl BackendState {
    /// Go's `nextStateLocked` (`ipn/ipnlocal/local.go:7251-7332`). `usable` is whether there is a
    /// netmap that is not withdrawn, as it is after the key expires or control removes the node.
    pub(crate) fn new(state: &DeviceState, usable: bool) -> Self {
        match state {
            DeviceState::Connecting if usable => Self::Starting,
            DeviceState::Connecting => Self::NoState,
            DeviceState::Running => Self::Running,
            DeviceState::NeedsMachineAuth => Self::NeedsMachineAuth,
            // A URL alone does not stop a session that still works.
            DeviceState::NeedsLogin(_) if usable => Self::Running,
            DeviceState::NeedsLogin(_)
            | DeviceState::Reauthenticating
            | DeviceState::Expired
            | DeviceState::NodeRemoved
            | DeviceState::Failed(_) => Self::NeedsLogin,
        }
    }

    /// Go's name for the state, e.g. `"Running"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoState => "NoState",
            Self::NeedsLogin => "NeedsLogin",
            Self::NeedsMachineAuth => "NeedsMachineAuth",
            Self::Starting => "Starting",
            Self::Running => "Running",
        }
    }
}

/// What a [`Status`] takes from the peer tracker, all from one moment.
///
/// Public only because the peer tracker's messages are.
#[doc(hidden)]
#[derive(Debug, kameo::Reply)]
pub struct StatusSnapshot {
    pub(crate) peers: Vec<(ts_transport::PeerId, StatusNode)>,
    pub(crate) unsigned_peers: HashSet<ts_transport::PeerId>,
    pub(crate) facts: NetmapFacts,
    /// Whether there is a netmap and the control runner has not withdrawn it.
    pub(crate) usable: bool,
}

/// What a [`Status`] takes from the installed netmap besides its nodes.
///
/// Public only because the peer tracker's messages are.
#[doc(hidden)]
#[derive(Debug, Default, kameo::Reply)]
pub struct NetmapFacts {
    /// The tailnet's name (Go `NetworkMap.Domain`).
    pub(crate) domain: Option<String>,
    pub(crate) magic_dns: bool,
    pub(crate) cert_domains: Vec<String>,
    pub(crate) extra_records: Vec<ts_control::DnsRecord>,
    pub(crate) users: BTreeMap<UserId, UserProfile>,
}

impl From<&ts_control::FoldedMap> for NetmapFacts {
    fn from(map: &ts_control::FoldedMap) -> Self {
        Self {
            domain: map.domain.clone(),
            magic_dns: map.dns.as_ref().is_some_and(|dns| dns.magic_dns),
            cert_domains: map
                .dns
                .as_ref()
                .map(|dns| dns.cert_domains.clone())
                .unwrap_or_default(),
            extra_records: map
                .dns
                .as_ref()
                .map(|dns| dns.raw_extra_records.clone())
                .unwrap_or_default(),
            users: map
                .user_profiles
                .iter()
                .map(|(&id, profile)| (id, (**profile).clone()))
                .collect(),
        }
    }
}

impl Status {
    /// Assemble a snapshot from the self node, the peer entries, the active exit node and the
    /// health warnings. The self-node projections (the [`StatusNode`], the MagicDNS suffix and
    /// [`current_tailnet`](Status::current_tailnet)) are all taken from `self_node`, as Go's
    /// status builder takes them from the netmap's self node.
    pub(crate) fn from_parts(
        self_node: Option<&Node>,
        mut peers: Vec<StatusNode>,
        active_exit_node: Option<StableNodeId>,
        health: Vec<String>,
        facts: NetmapFacts,
    ) -> Self {
        for peer in &mut peers {
            // An empty id names no node, so it never matches (Go `ipn/ipnlocal/local.go:1702`).
            peer.exit_node =
                !peer.stable_id.0.is_empty() && active_exit_node.as_ref() == Some(&peer.stable_id);
        }
        Self {
            state: DeviceState::default(),
            backend_state: BackendState::default(),
            tun: false,
            self_node: self_node.map(StatusNode::from_node),
            peers,
            active_exit_node,
            // The MagicDNS suffix is the self node's FQDN minus its host label — already split
            // into `Node.tailnet` at decode time (Go derives it the same way in
            // `NetworkMap.MagicDNSSuffix`).
            magic_dns_suffix: self_node.and_then(|n| n.tailnet.clone()),
            current_tailnet: TailnetStatus::from_self_node(self_node).map(|tailnet| {
                TailnetStatus {
                    name: facts.domain,
                    magic_dns_enabled: facts.magic_dns,
                    ..tailnet
                }
            }),
            health,
            cert_domains: facts.cert_domains,
            extra_records: facts.extra_records,
            users: facts.users,
            client_version: None,
        }
    }
}

/// The tailnet this node is a member of — Go `ipnstate.TailnetStatus`, the subset carried here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TailnetStatus {
    /// The tailnet's stable, opaque identifier, as the Tailscale API names it (Go
    /// `TailnetStatus.StableID`, from `Node.StableTailnetID` on the self node, capability version
    /// 148). `None` when control sent none (Go's empty string), e.g. a control server older than
    /// 148 or one that does not implement it.
    pub stable_id: Option<StableTailnetId>,
    /// The tailnet's name, for example the organization's domain (Go `TailnetStatus.Name`).
    pub name: Option<String>,
    /// Whether MagicDNS is on for the tailnet (Go `TailnetStatus.MagicDNSEnabled`).
    pub magic_dns_enabled: bool,
}

impl TailnetStatus {
    /// The part of the tailnet status that comes from the self node `self_node`: its
    /// [`stable_id`](Self::stable_id) (Go
    /// `NetworkMap.StableTailnetID`): `None` without a self node, otherwise the self node's
    /// tailnet id. Only the self node is read, as in Go.
    pub fn from_self_node(self_node: Option<&Node>) -> Option<Self> {
        self_node.map(|node| Self {
            stable_id: node.stable_tailnet_id.clone(),
            ..Self::default()
        })
    }
}

/// A single node entry in a [`Status`] snapshot.
///
/// Analogous to tsnet's `ipnstate.PeerStatus`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusNode {
    /// The node's stable id (stable across re-registration).
    pub stable_id: StableNodeId,
    /// A display name for the node: its fqdn if a tailnet component is known, else its bare
    /// hostname.
    pub display_name: String,
    /// The node's tailnet IPv4 address: the **first** IPv4 prefix control assigned it (the identity
    /// projection the overlay, MagicDNS and exit-node selection reason about). See
    /// [`tailscale_ips`](Self::tailscale_ips) for every address control assigned.
    pub ipv4: IpAddr,
    /// The node's tailnet IPv6 address: the **first** IPv6 prefix control assigned it. See
    /// [`tailscale_ips`](Self::tailscale_ips) for every address control assigned.
    pub ipv6: IpAddr,
    /// Every tailnet address control assigned this node (Go `ipnstate.PeerStatus.TailscaleIPs`), in
    /// wire order.
    ///
    /// Normally the same two addresses as [`ipv4`](Self::ipv4) / [`ipv6`](Self::ipv6), but
    /// `tailcfg.Node.Addresses` is a variable-length list: an IPv6-off tailnet assigns only the v4
    /// prefix, and nothing in the protocol stops control assigning more than one prefix of a family.
    /// Built from the domain [`Node::addresses`](ts_control::Node::addresses), keeping each
    /// single-IP prefix's address exactly as Go's status builder does
    /// (`ipn/ipnlocal/local.go`). This — not the first-of-family pair — is what
    /// [`is_router`](Self::is_router) asks "is this route one of my own addresses?" of.
    pub tailscale_ips: Vec<IpAddr>,
    /// Whether the node is online, if known (`ipnstate.PeerStatus.Online`). Tri-state: `Some(true)`
    /// connected to control, `Some(false)` offline, `None` unknown (control sent no online status or
    /// the local node lacks permission to know). Reflects control's liveness state, retained from the
    /// netmap node + its online deltas — `None` is *unknown*, never fabricated to `false`.
    ///
    /// For [`Status::self_node`] it is whether this node's own map poll is open, as in Go
    /// (`ipn/ipnlocal/local.go:1618`), and never `None`.
    pub online: Option<bool>,
    /// When control last saw this node online (`ipnstate.PeerStatus.LastSeen`). Per Go, only
    /// meaningful while the node is not currently online. `None` when unknown or never seen.
    pub last_seen: Option<chrono::DateTime<chrono::Utc>>,
    /// The routes this node accepts traffic for (its own `/32` and `/128`, plus any advertised
    /// subnet routes and possibly the exit-node default route).
    pub allowed_routes: Vec<ipnet::IpNet>,
    /// Whether this node advertises a default route (`0.0.0.0/0` or `::/0`), making it eligible to
    /// be selected as an exit node.
    pub is_exit_node: bool,
    /// The trusted direct UDP endpoint magicsock holds for this peer right now (Go
    /// `ipnstate.PeerStatus.CurAddr`). It is a snapshot of magicsock's path state, not of the
    /// route: a fresh address can show before the route updater moves the peer onto the magicsock
    /// transport, and `None` can coincide with a route that is stale until the next rebuild, or
    /// with no resolved route at all. `None` means no trusted direct address; the peer may still
    /// send over a confirmed peer relay (see [`peer_relay`](Self::peer_relay)). The path can
    /// expire or re-confirm between calls. Always `None` for the self node and a whois lookup (no
    /// path to oneself; whois is an ownership query).
    pub cur_addr: Option<SocketAddr>,
    /// The trusted confirmed peer-relay path magicsock sends this peer's traffic over right now,
    /// in Go's form `"{ip}:{port}:vni:{vni}"` (Go `ipnstate.PeerStatus.PeerRelay`, filled by
    /// `endpoint.populatePeerStatus`). `Some` only when [`cur_addr`](Self::cur_addr) is `None`:
    /// magicsock prefers a trusted direct address, as Go's `betterAddr` does. Like `cur_addr`, it
    /// is a snapshot of magicsock's path state, not of the route. Always `None` for the self node
    /// and a whois lookup.
    pub peer_relay: Option<String>,
    /// The peer's inferred DERP region code (Go `ipnstate.PeerStatus.Relay`, e.g. `"nyc"`), when
    /// one is known: its observed region, else this node's own home region. It does not name the
    /// active transport: a peer with a [`peer_relay`](Self::peer_relay) sends over that, and Go's
    /// CLI prints the DERP region only when `CurAddr` and `PeerRelay` are both empty. Go can
    /// report it alongside `CurAddr`; this crate fills it only for a peer with no trusted direct
    /// address (`cur_addr` is `None`), which is Rust's choice and not Go's. Carries the region
    /// **code**, not its numeric id.
    pub relay: Option<String>,
    /// The node's advertised SSH host public keys in known_hosts format (Go
    /// `ipnstate.PeerStatus.SSH_HostKeys`), used by `tailscale ssh` to pin the peer's host key.
    /// Mirrors the domain [`Node::ssh_host_keys`](ts_control::Node::ssh_host_keys); empty when
    /// control advertised none (never fabricated).
    pub ssh_host_keys: Vec<String>,
    /// Whether this node's key has expired (Go `ipnstate.PeerStatus.Expired`).
    ///
    /// Set either by control on the wire or by this node's own expiry pass
    /// ([`ts_control::ExpiryManager::flag_expired_peer`]) once the node's key expiry has passed —
    /// judged against control's clock, not this host's. An expired peer is deliberately still
    /// listed: it keeps its identity so a watcher can tell "expired" apart from "gone", but it has
    /// no endpoints, no home DERP, and a broken node key, so nothing routes to it and a peerAPI
    /// dial to it is refused ([`ts_control::PEER_KEY_EXPIRED`]).
    pub expired: bool,
    /// The routes control made this node the primary router for (Go
    /// `ipnstate.PeerStatus.PrimaryRoutes`, from `tailcfg.Node.PrimaryRoutes`,
    /// `ipn/ipnlocal/local.go:1741-1744`). Of several routers advertising one subnet, only the
    /// primary carries it, so this, not [`allowed_routes`](Self::allowed_routes), says which
    /// router a subnet's traffic goes to. Empty when control sent none.
    pub primary_routes: Vec<ipnet::IpNet>,
    /// Where the node says it is (Go `ipnstate.PeerStatus.Location`, from `Hostinfo.Location`,
    /// `ipn/ipnlocal/local.go:1704`). `None` when the node declared none, which is the common case
    /// outside exit nodes. Go's `exit-node list` groups, ranks and filters exit nodes by it.
    pub location: Option<Location>,
    /// Whether this node sent the peer a WireGuard packet in the last 45 s (Go
    /// `ipnstate.PeerStatus.Active`, `wgengine/magicsock/endpoint.go:2272`, with
    /// `sessionActiveTimeout`). Received packets do not count. A disco ping does not count either,
    /// unlike in Go. Filled by [`Runtime::status`](crate::Runtime::status) for peers; always
    /// `false` for the self node, a whois lookup and the
    /// [`watch_netmap`](crate::Runtime::watch_netmap) view.
    pub active: bool,
    /// Bytes received from the peer (Go `ipnstate.PeerStatus.RxBytes`). See
    /// [`PeerTraffic::rx_bytes`]. Filled, like the next three fields, by
    /// [`Runtime::status`](crate::Runtime::status) for a peer that is
    /// [`in_engine`](Self::in_engine).
    pub rx_bytes: u64,
    /// Bytes sent to the peer (Go `ipnstate.PeerStatus.TxBytes`). See [`PeerTraffic::tx_bytes`].
    pub tx_bytes: u64,
    /// When the last WireGuard handshake with the peer completed (Go
    /// `ipnstate.PeerStatus.LastHandshake`).
    pub last_handshake: Option<chrono::DateTime<chrono::Utc>>,
    /// Whether the WireGuard engine holds state for the peer (Go `ipnstate.PeerStatus.InEngine`):
    /// from its first handshake message until 540 s pass with no new keys.
    pub in_engine: bool,
    /// The protocol of the current WireGuard session with the peer (Go
    /// `ipnstate.PeerStatus.Protocol`): whether its handshake was a hybrid post-quantum one. It is what
    /// the two nodes negotiated, not what this node would choose now. `None` if there is no session.
    /// Filled, like the next field, by [`Runtime::status`](crate::Runtime::status) for peers.
    pub protocol: Option<SessionProtocol>,
    /// The protocol of the last WireGuard session established with the peer (Go
    /// `ipnstate.PeerStatus.LastProtocol`). Unlike [`protocol`](Self::protocol) it stays after the
    /// session ends. `None` if there was no session since this node started or since the peer changed
    /// its node key.
    pub last_protocol: Option<SessionProtocol>,
    /// The node's numeric id (Go `ipnstate.PeerStatus.NodeID`).
    pub node_id: NodeId,
    /// The node's public key (Go `ipnstate.PeerStatus.PublicKey`).
    pub node_key: ts_keys::NodePublicKey,
    /// The host name the node reports (Go `ipnstate.PeerStatus.HostName`, from Hostinfo). Not a
    /// DNS name, and two nodes can share one. Empty when unknown.
    pub host_name: String,
    /// The operating system the node reports, in Go's `GOOS` form (Go `ipnstate.PeerStatus.OS`,
    /// from Hostinfo). Empty when unknown.
    pub os: String,
    /// The user the node belongs to (Go `ipnstate.PeerStatus.UserID`). See [`Status::users`].
    pub user_id: UserId,
    /// The user who shared the node into this tailnet, when that is someone other than its owner
    /// (Go `ipnstate.PeerStatus.AltSharerUserID`).
    pub sharer: Option<UserId>,
    /// The node's ACL tags (Go `ipnstate.PeerStatus.Tags`).
    pub tags: Vec<String>,
    /// When the node was added to the tailnet (Go `ipnstate.PeerStatus.Created`).
    pub created: Option<chrono::DateTime<chrono::Utc>>,
    /// When the node's key expires (Go `ipnstate.PeerStatus.KeyExpiry`). `None` for never.
    pub key_expiry: Option<chrono::DateTime<chrono::Utc>>,
    /// The names of the node's capabilities, sorted (Go `ipnstate.PeerStatus.CapMap`). Only the
    /// names, which is narrower than Go: Go gives the values too, less the ones it knows are
    /// secret. [`WhoIs::capabilities`] has the values.
    pub capabilities: Vec<String>,
    /// The URLs of the node's PeerAPI servers (Go `ipnstate.PeerStatus.PeerAPIURL`), covering
    /// both IPv4 (`peerapi4`) and IPv6 (`peerapi6`) when advertised.
    pub peerapi_urls: Vec<String>,
    /// Whether the node is here only because its owner was given access to a node of this tailnet
    /// (Go `ipnstate.PeerStatus.ShareeNode`). Go's CLI hides such nodes by default.
    pub sharee_node: bool,
    /// Whether this peer is the selected exit node present in the netmap, that is, whether it is
    /// [`Status::active_exit_node`] (Go `ipnstate.PeerStatus.ExitNode`,
    /// `ipn/ipnlocal/local.go:1592-1599`). Filled by [`Runtime::status`](crate::Runtime::status)
    /// for peers. Stays `true` while the peer is in the netmap even if it advertises no `/0`, is
    /// expired, unreachable, or withheld due to a duplicate node key (traffic is dropped while
    /// withheld); check [`expired`](Self::expired) and [`online`](Self::online) for its live state.
    pub exit_node: bool,
    /// Whether this peer can receive Taildrop files from this node (Go
    /// `ipnstate.PeerStatus.TaildropTarget`, `feature/taildrop/ext.go:390-421`). Filled by
    /// [`Runtime::status`](crate::Runtime::status) for peers; [`TaildropTargetStatus::Unknown`]
    /// for the self node and bare [`StatusNode::from_node`] conversions.
    pub taildrop_target: TaildropTargetStatus,
}

/// A peer-relay path in Go's `epAddr.String` form, `"{ip}:{port}:vni:{vni}"`
/// (`wgengine/magicsock/endpoint.go:2065-2070`); the address part is `netip.AddrPort.String`, which
/// brackets an IPv6 address as [`SocketAddr`]'s `Display` does.
pub(crate) fn peer_relay_string(addr: SocketAddr, vni: u32) -> String {
    format!("{addr}:vni:{vni}")
}

/// Fill each peer's path state from the direct manager's and multiderp's batched reads, for
/// [`Runtime::status`](crate::Runtime::status). A peer with a trusted direct address gets
/// `cur_addr` only. One without gets its confirmed peer-relay path as `peer_relay`, when it has
/// one, and its inferred DERP region code as `relay`, when one is known.
pub(crate) fn join_path_state(
    peers: Vec<(ts_transport::PeerId, StatusNode)>,
    best_addrs: &HashMap<ts_transport::PeerId, SocketAddr>,
    peer_relays: &HashMap<ts_transport::PeerId, (SocketAddr, u32)>,
    relay_codes: &HashMap<ts_transport::PeerId, String>,
    active: &HashSet<ts_transport::PeerId>,
) -> Vec<StatusNode> {
    peers
        .into_iter()
        .map(|(id, mut node)| {
            node.active = active.contains(&id);
            match best_addrs.get(&id) {
                Some(addr) => node.cur_addr = Some(*addr),
                None => {
                    node.peer_relay = peer_relays
                        .get(&id)
                        .map(|(addr, vni)| peer_relay_string(*addr, *vni));
                    node.relay = relay_codes.get(&id).cloned();
                }
            }
            node
        })
        .collect()
}

/// What the WireGuard engine counted for each active peer, with the node key it has the peer under.
pub(crate) type EngineTraffic =
    HashMap<ts_transport::PeerId, (ts_keys::NodePublicKey, PeerTraffic)>;

/// Fill the WireGuard engine's part of each peer's status (Go `userspaceEngine.UpdateStatus`,
/// `wgengine/userspace.go:1262-1280`).
///
/// Of several rows with one node key the engine has only one, so a row is found by its id. Its key
/// must match too: the engine may still have the row under its previous key.
pub(crate) fn join_traffic(
    peers: &mut [(ts_transport::PeerId, StatusNode)],
    traffic: &EngineTraffic,
) {
    for (id, peer) in peers {
        let Some((_, counted)) = traffic.get(id).filter(|(key, _)| *key == peer.node_key) else {
            continue;
        };
        peer.rx_bytes = counted.rx_bytes;
        peer.tx_bytes = counted.tx_bytes;
        peer.last_handshake = counted.last_handshake;
        peer.in_engine = true;
    }
}

/// Fill the protocol of each peer's session, and of its last one (Go `LocalBackend.populatePeerStatusLocked`,
/// `ipn/ipnlocal/local.go`).
pub(crate) fn join_protocols(
    peers: &mut [(ts_transport::PeerId, StatusNode)],
    protocols: &Protocols,
) {
    for (id, peer) in peers {
        (peer.protocol, peer.last_protocol) = protocols.of(*id, &peer.node_key);
    }
}

/// What the WireGuard engine counted for one peer (Go `ipnstate.PeerStatusLite`).
///
/// The counts start at zero when the peer becomes active, which is its first handshake message. They
/// start again after the peer was removed, changed its node key, or had no new keys for 540 s.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerTraffic {
    /// Bytes received: WireGuard messages that were accepted, keepalives and handshakes included,
    /// without IP and UDP headers.
    pub rx_bytes: u64,
    /// Bytes sent: WireGuard messages, keepalives and handshakes included, without IP and UDP
    /// headers. As in Go, each message counts 8 bytes more than its size.
    pub tx_bytes: u64,
    /// When the last handshake completed. `None` when none has.
    pub last_handshake: Option<chrono::DateTime<chrono::Utc>>,
}

impl From<ts_tunnel::PeerStats> for PeerTraffic {
    fn from(stats: ts_tunnel::PeerStats) -> Self {
        Self {
            rx_bytes: stats.rx_bytes,
            tx_bytes: stats.tx_bytes,
            last_handshake: stats.last_handshake.map(Into::into),
        }
    }
}

/// The state of the WireGuard engine (Go `ipn.EngineStatus`, `ipn/backend.go:64-70`), from
/// [`Runtime::engine_status`](crate::Runtime::engine_status).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EngineStatus {
    /// Bytes received from every active peer (Go `RBytes`). It goes down when a peer stops being
    /// active, as in Go.
    pub rx_bytes: u64,
    /// Bytes sent to every active peer (Go `WBytes`), with the same caveat.
    pub tx_bytes: u64,
    /// How many DERP connections there are (Go `LiveDERPs`).
    pub live_derps: usize,
    /// The active peers a handshake completed with, by node key (Go `LivePeers`). Their number is
    /// Go's `NumLive`.
    pub live_peers: HashMap<ts_keys::NodePublicKey, PeerTraffic>,
}

impl EngineStatus {
    /// Go `parseWgStatusLocked` (`ipn/ipnlocal/local.go:5121-5150`): the totals count every active
    /// peer, the list only the peers with a handshake.
    pub(crate) fn new(
        peers: impl IntoIterator<Item = (ts_keys::NodePublicKey, PeerTraffic)>,
        live_derps: usize,
    ) -> Self {
        let mut peers: HashMap<_, _> = peers.into_iter().collect();
        let rx_bytes = peers.values().map(|peer| peer.rx_bytes).sum();
        let tx_bytes = peers.values().map(|peer| peer.tx_bytes).sum();
        peers.retain(|_, peer| peer.last_handshake.is_some());
        Self {
            rx_bytes,
            tx_bytes,
            live_derps,
            live_peers: peers,
        }
    }
}

/// Whether `prefix` covers exactly one address (a `/32` or a `/128`) — Go `netip.Prefix.IsSingleIP`.
fn is_single_ip(prefix: &ipnet::IpNet) -> bool {
    let host_prefix = match prefix {
        ipnet::IpNet::V4(_) => 32,
        ipnet::IpNet::V6(_) => 128,
    };
    prefix.prefix_len() == host_prefix
}

impl StatusNode {
    /// Report whether this node is a **router**: it routes addresses besides its own. An exit
    /// node, a subnet router and an app connector are all routers.
    ///
    /// Mirrors Go's `ipnstate.PeerStatus.IsRouter` (`ipn/ipnstate/ipnstate.go`, added upstream in
    /// `8d830599b` alongside `tailcfg.Node.IsRouter`, which
    /// [`Node::is_router`](ts_control::Node::is_router) mirrors): a route in
    /// [`allowed_routes`](Self::allowed_routes) that is not a single host IP, or that is a host IP
    /// other than one of this node's own [`tailscale_ips`](Self::tailscale_ips), makes the node a
    /// router. Upstream spells both as *methods*, not wire fields — control sends nothing new for
    /// this, so it is a pure projection of the netmap a peer already gave us.
    ///
    /// The comparison is against the **whole** [`tailscale_ips`](Self::tailscale_ips) list, as Go's
    /// `slices.Contains(ps.TailscaleIPs, r.Addr())` is, and not against the first-of-family
    /// [`ipv4`](Self::ipv4)/[`ipv6`](Self::ipv6) pair. A node control handed two prefixes of one
    /// family would otherwise have the second read as a routed address and be misreported as a
    /// router — the same narrowing [`Node::is_router`](ts_control::Node::is_router) had.
    ///
    /// Strictly wider than [`is_exit_node`](Self::is_exit_node), which asks only about the default
    /// route: every exit node is a router, but a subnet router advertising no `/0` is not an exit
    /// node.
    pub fn is_router(&self) -> bool {
        self.allowed_routes.iter().any(|route| {
            // Not a single host IP, or a host IP that is not one of this node's own addresses.
            !is_single_ip(route) || !self.tailscale_ips.contains(&route.addr())
        })
    }

    /// Build a [`StatusNode`] from a domain [`Node`].
    pub fn from_node(node: &Node) -> Self {
        let is_exit_node = node
            .accepted_routes
            .iter()
            .any(|route| route.prefix_len() == 0);
        let host = &node.extra.host;

        Self {
            stable_id: node.stable_id.clone(),
            display_name: node
                .fqdn_opt(false)
                .unwrap_or_else(|| node.hostname.clone()),
            ipv4: node.tailnet_address.ipv4.addr().into(),
            ipv6: node.tailnet_address.ipv6.addr().into(),
            // Go's status builder fills `PeerStatus.TailscaleIPs` from the node's whole
            // `Node.Addresses` list, keeping the address of each single-IP prefix
            // (`ipn/ipnlocal/local.go`). Take the same list, not the first-of-family pair above:
            // `is_router` compares against it.
            tailscale_ips: node
                .addresses
                .iter()
                .filter(|prefix| is_single_ip(prefix))
                .map(|prefix| prefix.addr())
                .collect(),
            online: node.online,
            last_seen: node.last_seen,
            allowed_routes: node.accepted_routes.clone(),
            is_exit_node,
            // A bare `Node` carries no live path state, so connectivity is unknown here. The peer
            // tracker overwrites these in `status_peers` by joining against the direct manager; the
            // self node and whois lookups (which also use `from_node`) correctly keep `None`.
            cur_addr: None,
            peer_relay: None,
            relay: None,
            ssh_host_keys: node.ssh_host_keys.clone(),
            expired: node.expired,
            primary_routes: node.extra.primary_routes.clone(),
            location: host.location.clone(),
            // Traffic is runtime state a bare `Node` does not carry; `status` fills it for peers.
            active: false,
            rx_bytes: 0,
            tx_bytes: 0,
            last_handshake: None,
            in_engine: false,
            protocol: None,
            last_protocol: None,
            node_id: node.id,
            node_key: node.node_key,
            host_name: host.hostname.clone(),
            os: host.os.clone(),
            user_id: node.user_id,
            sharer: Some(node.extra.sharer).filter(|&id| id != 0 && id != node.user_id),
            tags: node.tags.clone(),
            // Control always sends one; the zero value means this node came from elsewhere.
            created: Some(node.extra.created).filter(|at| at.timestamp() > 0),
            key_expiry: node.node_key_expiry,
            capabilities: node.cap_map.keys().cloned().collect(),
            peerapi_urls: {
                let mut urls = Vec::new();
                if let Some(port) = node.peerapi_port.filter(|&p| p != 0) {
                    let v4 = node.tailnet_address.ipv4.addr();
                    if !v4.is_unspecified() {
                        urls.push(format!("http://{v4}:{port}"));
                    }
                }
                if let Some(port) = node.extra.peerapi6_port.filter(|&p| p != 0) {
                    let v6 = node.tailnet_address.ipv6.addr();
                    if !v6.is_unspecified() {
                        urls.push(format!("http://[{v6}]:{port}"));
                    }
                }
                urls
            },
            sharee_node: host.sharee_node,
            // Which exit node is in use is runtime state too.
            exit_node: false,
            taildrop_target: TaildropTargetStatus::Unknown,
        }
    }
}

/// The result of a [`Runtime::whois`](crate::Runtime::whois) lookup: the node that owns a tailnet
/// source address, plus its user and capabilities.
///
/// Analogous to tsnet's `apitype.WhoIsResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhoIs {
    /// The node that owns the queried source IP.
    pub node: Node,
    /// The profile of the user that owns the node — Go `apitype.WhoIsResponse.UserProfile`.
    ///
    /// Resolved by joining the node's owning user id against the netmap's `UserProfiles` table
    /// (accumulated by the [`PeerTracker`](crate::peer_tracker::PeerTracker) across delta updates).
    /// `None` when control sent no profile for that user — a tagged node with no human owner, or a
    /// profile not yet delivered. Carries the whole profile rather than one flattened label so an
    /// embedder can authorise on [`UserProfile::groups`], which is the one owner attribute a node
    /// cannot re-derive locally; [`user`](Self::user) is still there for the display case.
    pub user_profile: Option<UserProfile>,
    /// The node's **node-level** capability map (Go `Node.CapMap` — node attributes like
    /// `can-funnel`), as `(capability, args)` pairs, populated from the domain
    /// [`Node`]'s `cap_map`, sorted by capability name. Distinct from
    /// [`cap_map`](Self::cap_map), which is the flow-scoped *peer-capability* grants.
    pub capabilities: Vec<(String, Vec<String>)>,
    /// The **flow-scoped** peer-capability grants — Go `apitype.WhoIsResponse.CapMap`
    /// (`tailcfg.PeerCapMap`). The grants control's packet-filter application rules authorize for
    /// traffic from the looked-up node to this node, keyed by capability name with raw-JSON
    /// values. The first address of the looked-up node selects the source IP and family.
    /// Only IP prefixes match the source. Empty when no grant applies or this node lacks
    /// that family. Distinct from the node-level [`capabilities`](Self::capabilities).
    pub cap_map: BTreeMap<String, Vec<String>>,
}

impl WhoIs {
    /// Build a [`WhoIs`] from the owning node and its resolved owner profile (if the netmap's
    /// `UserProfiles` table mapped the node's owning user id to one; `None` when control sent no
    /// profile — e.g. a tagged node with no human owner).
    ///
    /// `capabilities` is the node-level cap map; `cap_map` (the flow-scoped grants) is filled
    /// separately by [`Runtime::whois`](crate::Runtime::whois) and defaults to empty here.
    pub(crate) fn from_node_with_profile(node: Node, user_profile: Option<UserProfile>) -> Self {
        let capabilities = node
            .cap_map
            .iter()
            .map(|(cap, args)| (cap.clone(), args.clone()))
            .collect();
        Self {
            node,
            user_profile,
            capabilities,
            cap_map: BTreeMap::new(),
        }
    }

    /// The best human-facing label for the owning user: the profile's login name when present,
    /// else its display name, else `None` (no profile, or a profile with neither).
    ///
    /// This is the flattened view [`user_profile`](Self::user_profile) replaced; use the profile
    /// itself for anything but display.
    pub fn user(&self) -> Option<String> {
        self.user_profile.as_ref().and_then(UserProfile::best_label)
    }

    /// The groups control reported for the owning user — Go
    /// `apitype.WhoIsResponse.UserProfile.Groups`. SCIM groups (e.g. `engineering@example.com`) or
    /// tailnet-policy group names (e.g. `group:eng`).
    ///
    /// The authorisation shortcut: `whois.user_groups().iter().any(|g| g == "group:eng")`.
    ///
    /// **Empty** both when there is no profile at all and when control reported no groups — which
    /// includes every control server that does not send the field. An empty list is therefore
    /// "control told this node nothing", not a proof of non-membership: fail closed on it (deny),
    /// never treat it as a negative assertion.
    pub fn user_groups(&self) -> &[String] {
        self.user_profile
            .as_ref()
            .map_or(&[], |profile| profile.groups.as_slice())
    }
}

/// The IP a WhoIs lookup resolves: the query's address, with an IPv4-mapped IPv6 address
/// (`::ffff:100.64.0.1`) unmapped to its IPv4 form so it matches the node's IPv4 address (Go
/// `LocalBackend.WhoIs`, `ipn/ipnlocal/local.go:1800-1802`). The port is ignored.
pub(crate) fn whois_addr(addr: SocketAddr) -> IpAddr {
    addr.ip().to_canonical()
}

/// The single-IP, specified addresses of `node`, in wire order: what Go indexes a node under
/// (`nodeBackend.updateNodeByAddrLocked`, `ipn/ipnlocal/node_backend.go:757-761`). A node built
/// without `addresses` falls back to its `tailnet_address`, whose unspecified placeholder for a
/// missing family is never an address.
pub(crate) fn node_ips(node: &Node) -> impl Iterator<Item = IpAddr> + '_ {
    let projected = node.addresses.is_empty().then_some([
        ipnet::IpNet::V4(node.tailnet_address.ipv4),
        ipnet::IpNet::V6(node.tailnet_address.ipv6),
    ]);
    node.addresses
        .iter()
        .copied()
        .chain(projected.into_iter().flatten())
        .filter(is_single_ip)
        .map(|prefix| prefix.addr())
        .filter(|ip| !ip.is_unspecified())
}

/// The Tailscale Funnel ingress peer capability, the one capability an unsigned peer may hold (Go
/// `tailcfg.PeerCapabilityIngress`, `tailcfg/peercap/peercap.go:40`).
pub(crate) const PEER_CAPABILITY_INGRESS: &str = "https://tailscale.com/cap/ingress";

/// The flow-scoped capability map for a connection from `src` (resolved to `peer`) talking to this
/// node (`self_node`), mirroring Go `nodeBackend.peerCapsLocked`
/// (`ipn/ipnlocal/node_backend.go:455-479`) and `Filter.CapsWithValues`
/// (`wgengine/filter/filter.go:410-435`).
///
/// Unmaps IPv4-mapped IPv6 sources (Go `netaddr.Unmap`, `ipn/ipnlocal/peerapi.go:210`), selects the
/// first single-IP self address of `src`'s IP family, evaluates IP-prefix sources only (Go v1.106.0
/// `capMatchesFunc` drops `SrcCaps`, `wgengine/filter/filter.go:292-312`), ignores empty capability
/// names (`wgengine/filter/filter.go:424`), and clamps an `UnsignedPeerAPIOnly` peer to
/// [`PEER_CAPABILITY_INGRESS`] only (`capsAllowedForUnsignedPeer`,
/// `ipn/ipnlocal/node_backend.go:448-453`).
pub(crate) fn peer_caps_for_src(
    grants: &[ts_packetfilter_state::CapGrant],
    src: IpAddr,
    peer: &Node,
    self_node: &Node,
) -> BTreeMap<String, Vec<String>> {
    peer_caps_for_src_inner(grants, src, peer.unsigned_peer_api_only, self_node)
}

fn peer_caps_for_src_inner(
    grants: &[ts_packetfilter_state::CapGrant],
    src: IpAddr,
    unsigned_peer_api_only: bool,
    self_node: &Node,
) -> BTreeMap<String, Vec<String>> {
    let src = src.to_canonical();
    let Some(dst) = node_ips(self_node).find(|ip| ip.is_ipv4() == src.is_ipv4()) else {
        return BTreeMap::new();
    };
    let mut caps = ts_packetfilter_state::caps_for(grants, src, dst, |_| false);
    caps.retain(|cap, _| {
        !cap.is_empty() && (!unsigned_peer_api_only || cap == PEER_CAPABILITY_INGRESS)
    });
    caps
}

/// Go `peercap.FileSharingTarget` (`tailcfg/peercap/peercap.go:28-30`): the peer capability that
/// makes a peer owned by another user a Taildrop target.
pub(crate) const PEER_CAPABILITY_FILE_SHARING_TARGET: &str =
    "https://tailscale.com/cap/file-sharing-target";

/// Whether the packet filter grants `peer` the capability `cap` toward this node from any of its
/// addresses: Go `nodeBackend.PeerHasCap` (`ipn/ipnlocal/node_backend.go:531-548`), which asks
/// `peerCapsLocked` for every address of the peer, not only the first as WhoIs does.
pub(crate) fn peer_has_cap(
    grants: &[ts_packetfilter_state::CapGrant],
    peer: &Node,
    self_node: &Node,
    cap: &str,
) -> bool {
    let projected = peer.addresses.is_empty().then_some([
        IpAddr::V4(peer.tailnet_address.ipv4.addr()),
        IpAddr::V6(peer.tailnet_address.ipv6.addr()),
    ]);
    peer.addresses
        .iter()
        .map(ipnet::IpNet::addr)
        .chain(projected.into_iter().flatten())
        .filter(|ip| !ip.is_unspecified())
        .any(|src| peer_caps_for_src(grants, src, peer, self_node).contains_key(cap))
}

/// Same as [`peer_has_cap`] for a [`StatusNode`] whose `unsigned_peer_api_only` bit is tracked
/// alongside it in [`StatusSnapshot`].
pub(crate) fn peer_status_has_cap(
    grants: &[ts_packetfilter_state::CapGrant],
    peer: &StatusNode,
    unsigned_peer_api_only: bool,
    self_node: &Node,
    cap: &str,
) -> bool {
    let projected = peer
        .tailscale_ips
        .is_empty()
        .then_some([peer.ipv4, peer.ipv6]);
    peer.tailscale_ips
        .iter()
        .copied()
        .chain(projected.into_iter().flatten())
        .filter(|ip| !ip.is_unspecified())
        .any(|src| {
            peer_caps_for_src_inner(grants, src, unsigned_peer_api_only, self_node)
                .contains_key(cap)
        })
}

/// Compute a peer's [`TaildropTargetStatus`] matching Go `feature/taildrop/ext.go:390-421` and
/// `ipn/ipnlocal/peerapi.go:1128-1153`.
pub(crate) fn taildrop_target_status(
    backend_state: BackendState,
    self_node: Option<&Node>,
    enable_ipv6: bool,
    peer: &StatusNode,
    has_file_sharing_target_cap: impl FnOnce() -> bool,
) -> TaildropTargetStatus {
    if backend_state != BackendState::Running {
        return TaildropTargetStatus::IpnStateNotRunning;
    }
    // Go computes `capFileSharing = self.Valid() && self.CapMap().Contains(nodecap.FileSharing)`
    // (`feature/taildrop/ext.go:139`) and checks `!capFileSharing` first (`ext.go:401-403`), so a
    // running node without a self node yields `MissingCap`.
    let Some(self_node) = self_node.filter(|n| n.can_share_files()) else {
        return TaildropTargetStatus::MissingCap;
    };
    if !peer.online.unwrap_or(false) {
        return TaildropTargetStatus::Offline;
    }
    if peer.os == "tvOS" {
        return TaildropTargetStatus::UnsupportedOs;
    }
    if self_node.user_id != peer.user_id && !has_file_sharing_target_cap() {
        return TaildropTargetStatus::OwnedByOtherUser;
    }
    // Go `peerAPIBase` (`ipn/ipnlocal/peerapi.go:1128-1153`) checks both address families:
    // IPv4 if self has a v4 address and peer advertises peerapi4, else IPv6 if self has an
    // enabled v6 address and peer advertises peerapi6.
    let self_has_v4 = node_ips(self_node).any(|ip| ip.is_ipv4());
    let self_has_v6 = enable_ipv6 && node_ips(self_node).any(|ip| ip.is_ipv6());
    let has_peerapi = peer.peerapi_urls.iter().any(|url| {
        if url.starts_with("http://[") {
            self_has_v6
        } else {
            self_has_v4
        }
    });
    if !has_peerapi {
        return TaildropTargetStatus::NoPeerApi;
    }
    TaildropTargetStatus::Available
}

/// The flow-scoped capability map of a WhoIs answer for `node`: what `node` may do to this node
/// (`self_node`), Go `nodeBackend.peerCapsLocked` (`ipn/ipnlocal/node_backend.go:455-479`) as
/// LocalAPI whois calls it (`ipn/localapi/localapi.go:601-620`, no `dst_ip` or `svc_name`).
///
/// Go takes the first wire address as the source, then selects the first single-IP self
/// address of that family as the destination. An `UnsignedPeerAPIOnly` node keeps only the
/// Funnel ingress capability (`capsAllowedForUnsignedPeer`, `node_backend.go:447-452`).
pub(crate) fn whois_cap_map(
    grants: &[ts_packetfilter_state::CapGrant],
    node: &Node,
    self_node: &Node,
) -> BTreeMap<String, Vec<String>> {
    let Some(src) = node.addresses.first().map(ipnet::IpNet::addr) else {
        return BTreeMap::new();
    };
    peer_caps_for_src(grants, src, node, self_node)
}

/// A measured-latency entry for one DERP region in a [`NetcheckReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionLatency {
    /// The DERP region id (Go `tailcfg.DERPRegionID`).
    pub region_id: u32,
    /// The measured round-trip latency to the region's closest DERP node.
    pub latency: std::time::Duration,
}

/// A snapshot of this node's latest network conditions report — the Rust analog of Go's
/// `netcheck.Report` as `tailscale netcheck` surfaces it.
///
/// ## Surfaced subset (do not fabricate)
/// Go's `netcheck.Report` also carries UDP/IPv4/IPv6 reachability, port-mapping support
/// (UPnP/PMP/PCP), `MappingVariesByDestIP`, global-address discovery, etc. This type carries only
/// the **DERP-region latency** part (the data that drives home-region selection): the preferred
/// region and the per-region latency map. `Runtime::run_netcheck` returns the full report. Empty
/// before the first measurement.
#[derive(Debug, Clone, PartialEq, Eq, Default, kameo::Reply)]
pub struct NetcheckReport {
    /// The preferred DERP region after scoring and hysteresis (Go `Report.PreferredDERP`).
    /// `None` before the first measurement or when no region was reachable.
    pub preferred_derp: Option<u32>,
    /// Raw measurements in ascending latency order (Go `Report.RegionLatency`). The fastest
    /// probe can belong to a different region than [`preferred_derp`](Self::preferred_derp).
    pub region_latencies: Vec<RegionLatency>,
}

impl NetcheckReport {
    /// A first measurement without prior history or region scores.
    #[cfg(test)]
    pub(crate) fn from_region_results(results: &[ts_netcheck::RegionResult]) -> Self {
        Self::select_home(None, results, &HashMap::new(), None).1
    }

    /// Return the same choice for the runner and the report (Go net/netcheck/netcheck.go:1518-1522).
    /// The selected sample and the list both retain the raw latency.
    pub(crate) fn select_home<'a>(
        current: Option<ts_derp::RegionId>,
        results: &'a [ts_netcheck::RegionResult],
        best_recent: &HashMap<ts_derp::RegionId, std::time::Duration>,
        map: Option<&ts_control::FoldedDerpMap>,
    ) -> (Option<&'a ts_netcheck::RegionResult>, Self) {
        let selected = crate::derp_latency::select_home_region(current, results, best_recent, map);
        let region_latencies = results
            .iter()
            .map(|r| RegionLatency {
                region_id: r.id.0.get(),
                latency: r.latency,
            })
            .collect();
        let report = Self {
            preferred_derp: selected.map(|r| r.id.0.get()),
            region_latencies,
        };
        (selected, report)
    }
}

/// A tailnet peer this node can send a Taildrop file *to*, plus the peerAPI base URL to reach it.
///
/// Analogous to tsnet's `apitype.FileTarget`. The set is produced by
/// [`Runtime::file_targets`](crate::Runtime::file_targets) (exposed as `Device::file_targets`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTarget {
    /// The target peer's node record — pass straight to the Taildrop send path
    /// (`Device::send_file`), which re-derives the same peerAPI address.
    pub node: Node,
    /// The `http://ip:port` base URL of the peer's peerAPI, with no trailing path — the exact shape
    /// of Go's `apitype.FileTarget.PeerAPIURL`. Derived from
    /// [`Node::peerapi_addr`](ts_control::Node::peerapi_addr).
    pub peerapi_url: String,
}

/// Whether the peer's Hostinfo says it runs tvOS (Go `p.Hostinfo().OS() == "tvOS"`).
fn hostinfo_os_is_tvos(peer: &Node) -> bool {
    #[derive(serde::Deserialize)]
    struct HostinfoOs {
        #[serde(rename = "OS", default)]
        os: String,
    }
    peer.extra.hostinfo.as_deref().is_some_and(|text| {
        serde_json::from_str::<HostinfoOs>(text).is_ok_and(|hostinfo| hostinfo.os == "tvOS")
    })
}

/// Compute the sorted Taildrop send-target list from the peer set, given the local node's owning
/// user id. The pure core of [`Runtime::file_targets`](crate::Runtime::file_targets) — separated out
/// so the eligibility + ordering rules are unit-testable without spinning up the actor graph (the
/// node-level file-sharing gate is applied by the caller before this runs).
///
/// A peer is a target when it is not an Apple TV, advertises a reachable peerAPI (Go
/// `PeerAPIBase(p) != ""`) **and** is either owned by `self_user_id` **or** `is_target` says the
/// packet filter grants it the file-sharing-target peer capability — Go's two-way OR
/// (`feature/taildrop/ext.go:361-373`).
/// Sorted by MagicDNS name (Go sorts by `Node.Name`), falling back to the bare hostname.
pub(crate) fn build_file_targets(
    peers: Vec<Node>,
    self_user_id: UserId,
    self_has_v4: bool,
    self_has_v6: bool,
    is_target: impl Fn(&Node) -> bool,
) -> Vec<FileTarget> {
    let mut targets: Vec<FileTarget> = peers
        .into_iter()
        .filter_map(|peer| {
            // Go skips Apple TVs (`feature/taildrop/ext.go:362`).
            if hostinfo_os_is_tvos(&peer) {
                return None;
            }
            // Must advertise a reachable peerAPI in a family this node has (Go `PeerAPIBase(p) != ""`).
            let addr = peer.peerapi_addr_for(self_has_v4, self_has_v6)?;
            // Same owner OR explicitly an ACL file-sharing target (Go's two-way OR).
            let eligible = peer.user_id == self_user_id || is_target(&peer);
            if !eligible {
                return None;
            }
            Some(FileTarget {
                peerapi_url: format!("http://{addr}"),
                node: peer,
            })
        })
        .collect();
    // Sort by MagicDNS name (Go sorts by `Node.Name`), bare hostname as the fallback key.
    targets.sort_by(|a, b| {
        let name = |t: &FileTarget| {
            t.node
                .fqdn_opt(false)
                .unwrap_or_else(|| t.node.hostname.clone())
        };
        name(a).cmp(&name(b))
    });
    targets
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use ts_control::{Node, StableNodeId, TailnetAddress};

    use super::*;

    pub(crate) fn node(stable: &str, hostname: &str, tailnet: Option<&str>, ipv4: &str) -> Node {
        Node {
            id: 1,
            stable_id: StableNodeId(stable.to_string()),
            hostname: hostname.to_string(),
            user_id: 0,
            tailnet: tailnet.map(str::to_string),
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

    fn self_node_with(stable_tailnet_id: Option<&str>) -> Node {
        Node {
            stable_tailnet_id: stable_tailnet_id.map(|id| StableTailnetId(id.to_string())),
            ..node("nself", "self", Some("example.com"), "192.0.2.1")
        }
    }

    /// Go `types/netmap/netmap_test.go:TestStableTailnetID`, case for case, against
    /// [`TailnetStatus::from_self_node`] (Go `NetworkMap.StableTailnetID`). Go's `nil_map` and
    /// `invalid_self_node` are both "no self node" here: the runtime holds the self node as an
    /// `Option` and has no netmap without one.
    #[test]
    fn stable_tailnet_id_matches_go() {
        let stable_id = |self_node: Option<&Node>| {
            TailnetStatus::from_self_node(self_node).and_then(|tailnet| tailnet.stable_id)
        };
        // nil_map / invalid_self_node
        assert_eq!(TailnetStatus::from_self_node(None), None);
        assert_eq!(stable_id(None), None);
        // missing_id
        assert_eq!(stable_id(Some(&self_node_with(None))), None);
        // populated
        assert_eq!(
            stable_id(Some(&self_node_with(Some("tailnet-abcd")))),
            Some(StableTailnetId("tailnet-abcd".to_string()))
        );
    }

    /// Go `ipn/ipnlocal/local_test.go:TestStatusStableTailnetID`, the `populated` and `missing`
    /// cases, through [`Status::from_parts`], which `Runtime::status` returns. `current_tailnet` is
    /// present once there is a self node (Go: non-nil `CurrentTailnet`), and carries the self
    /// node's id or none. Go's `without_peers` subtests call `StatusWithoutPeers`
    /// (`StatusBuilder.WantPeers = false`), which has no Rust counterpart, so that call path is
    /// not ported; this test instead checks the builder both with peers and with an empty peer
    /// set. The peers are decoded from wire nodes that each carry a *different* `StableTailnetID`,
    /// which must not show up.
    #[test]
    fn status_stable_tailnet_id_matches_go() {
        let peers: Vec<StatusNode> = ["tailnet-peer-1", "tailnet-peer-2"]
            .iter()
            .enumerate()
            .map(|(i, id)| {
                let json = format!(
                    r#"{{"ID": {}, "StableID": "npeer{i}", "Name": "peer{i}.example.com.",
                        "Addresses": ["192.0.2.{}/32"], "StableTailnetID": "{id}"}}"#,
                    i + 2,
                    i + 2,
                );
                let wire: ts_control_serde::Node = serde_json::from_str(&json).unwrap();
                StatusNode::from_node(&Node::from(&wire))
            })
            .collect();

        for (name, stable_id) in [("populated", Some("tailnet-abcd")), ("missing", None)] {
            let self_node = self_node_with(stable_id);
            for (with, peers) in [("with_peers", peers.clone()), ("no_peers", vec![])] {
                let status =
                    Status::from_parts(Some(&self_node), peers, None, vec![], Default::default());
                let current = status
                    .current_tailnet
                    .unwrap_or_else(|| panic!("{name}/{with}: CurrentTailnet is nil"));
                assert_eq!(
                    current.stable_id,
                    stable_id.map(|id| StableTailnetId(id.to_string())),
                    "{name}/{with}"
                );
            }
        }

        // Before the first netmap there is no current tailnet (Go: nil `CurrentTailnet`).
        assert_eq!(
            Status::from_parts(None, peers, None, vec![], Default::default()).current_tailnet,
            None
        );
    }

    /// Go `ipn/ipnlocal/logauth_test.go:TestLogUploadAuthNotPublished`, for what this runtime
    /// publishes. The netmap is decoded from Go's own node (`log-upload-auth` and `debug` in both
    /// `Capabilities` and `CapMap`) by the live map poll's frame decoder, first as a full netmap and
    /// then as a self-only frame carrying a refreshed token (Go's `SelfChange` netmap):
    ///
    /// - the installed self node (what `retain_self_node` keeps and node-attribute gates read) lacks
    ///   the cap and keeps `debug` (Go `CapMap`/`AllCaps`/`Capabilities`);
    /// - the [`Status`] and its self [`StatusNode`] (what `Runtime::status` and the netmap watch
    ///   carry) do not contain the token;
    /// - a [`WhoIs`] for the self node (Go `WhoIs(self)`) lists `debug` but not the cap, and does
    ///   not contain the token. This is the builder `Runtime::whois` uses for the self node.
    #[test]
    fn log_upload_auth_not_published_matches_go() {
        const TOK: &str = "super-secret-log-token";
        let frame = |token: &str| {
            format!(
                r#"{{"Node": {{"ID": 7, "StableID": "nself", "Name": "self.example.com.",
                    "User": 1, "Addresses": ["192.0.2.7/32"],
                    "Capabilities": ["log-upload-auth", "debug"],
                    "CapMap": {{"log-upload-auth": ["{token}"], "debug": ["keep-me"]}}}},
                    "UserProfiles": [{{"ID": 1, "LoginName": "ada@example.com"}}]}}"#
            )
        };
        let mut decoder = ts_control::NetmapFrameDecoder::default();

        for (name, token) in [("netmap", TOK), ("self change", "refreshed-log-token")] {
            let update = decoder
                .state_update(frame(token).as_bytes())
                .expect("a decodable frame");
            let self_node = update.node.as_ref().expect("self node");

            assert!(
                !self_node.has_node_attr(ts_control::NODE_ATTR_LOG_UPLOAD_AUTH),
                "{name}: installed CapMap still contains log-upload-auth"
            );
            assert!(
                self_node.has_node_attr("debug"),
                "{name}: installed CapMap dropped debug"
            );

            let status =
                Status::from_parts(Some(self_node), vec![], None, vec![], Default::default());
            assert!(
                status.self_node.is_some(),
                "{name}: status self node is nil"
            );

            let profile = update.user_profiles.first().cloned();
            let whois = WhoIs::from_node_with_profile(self_node.clone(), profile);
            let caps: Vec<&str> = whois
                .capabilities
                .iter()
                .map(|(cap, _)| cap.as_str())
                .collect();
            assert_eq!(caps, ["debug"], "{name}: WhoIs capabilities");

            for (what, blob) in [
                ("update", format!("{update:?}")),
                ("status", format!("{status:?}")),
                ("WhoIs", format!("{whois:?}")),
            ] {
                assert!(
                    !blob.contains(token),
                    "{name}: {what} contains the log upload token"
                );
            }
        }
    }

    /// `from_parts` keeps the projections `Runtime::status` built inline before it: the self
    /// `StatusNode` and the MagicDNS suffix come from the self node.
    #[test]
    fn status_from_parts_projects_the_self_node() {
        let self_node = self_node_with(Some("tailnet-abcd"));
        let status = Status::from_parts(
            Some(&self_node),
            vec![],
            Some(StableNodeId("nexit".to_string())),
            vec!["warning".to_string()],
            Default::default(),
        );
        assert_eq!(status.self_node, Some(StatusNode::from_node(&self_node)));
        assert_eq!(status.magic_dns_suffix.as_deref(), Some("example.com"));
        assert_eq!(
            status.active_exit_node,
            Some(StableNodeId("nexit".to_string()))
        );
        assert_eq!(status.health, vec!["warning".to_string()]);

        let empty = Status::from_parts(None, vec![], None, vec![], Default::default());
        assert_eq!(empty.self_node, None);
        assert_eq!(empty.magic_dns_suffix, None);
    }

    #[test]
    fn status_node_display_name_prefers_fqdn() {
        let with_tailnet = node("n1", "host", Some("ts.net"), "100.64.0.1");
        assert_eq!(
            StatusNode::from_node(&with_tailnet).display_name,
            "host.ts.net"
        );

        let bare = node("n2", "solo", None, "100.64.0.2");
        assert_eq!(StatusNode::from_node(&bare).display_name, "solo");
    }

    #[test]
    fn status_node_addresses_and_online_surfaced() {
        let n = node("n1", "host", Some("ts.net"), "100.64.0.7");
        let s = StatusNode::from_node(&n);

        assert_eq!(s.ipv4, "100.64.0.7".parse::<IpAddr>().unwrap());
        assert_eq!(s.ipv6, "fd7a::1".parse::<IpAddr>().unwrap());
        // A node with no online data surfaces `None` (unknown) — never a fabricated `false`.
        assert_eq!(s.online, None);
        assert_eq!(s.last_seen, None);

        // A node whose domain online state is known surfaces it through StatusNode (no longer
        // hardwired to None).
        let mut online = node("n2", "up", Some("ts.net"), "100.64.0.8");
        online.online = Some(true);
        assert_eq!(StatusNode::from_node(&online).online, Some(true));

        let mut offline = node("n3", "down", Some("ts.net"), "100.64.0.9");
        offline.online = Some(false);
        assert_eq!(StatusNode::from_node(&offline).online, Some(false));
    }

    #[test]
    fn status_node_carries_ssh_host_keys() {
        // Absent on the domain node → empty on StatusNode (never fabricated).
        let bare = node("n1", "host", Some("ts.net"), "100.64.0.1");
        assert!(StatusNode::from_node(&bare).ssh_host_keys.is_empty());

        // Present → mirrored verbatim (the keys `tailscale ssh` pins).
        let mut with_keys = node("n2", "host", Some("ts.net"), "100.64.0.2");
        with_keys.ssh_host_keys = vec!["ssh-ed25519 AAAAC3Nz host".to_string()];
        assert_eq!(
            StatusNode::from_node(&with_keys).ssh_host_keys,
            vec!["ssh-ed25519 AAAAC3Nz host".to_string()]
        );
    }

    #[test]
    fn status_node_detects_exit_node() {
        let mut not_exit = node("n1", "a", Some("ts.net"), "100.64.0.1");
        not_exit.accepted_routes = vec!["100.64.0.1/32".parse().unwrap()];
        assert!(!StatusNode::from_node(&not_exit).is_exit_node);

        let mut exit = node("n2", "b", Some("ts.net"), "100.64.0.2");
        exit.accepted_routes = vec![
            "100.64.0.2/32".parse().unwrap(),
            "0.0.0.0/0".parse().unwrap(),
        ];
        assert!(StatusNode::from_node(&exit).is_exit_node);

        let mut exit6 = node("n3", "c", Some("ts.net"), "100.64.0.3");
        exit6.accepted_routes = vec!["::/0".parse().unwrap()];
        assert!(StatusNode::from_node(&exit6).is_exit_node);
    }

    /// Ported from upstream's `TestPeerStatusIsRouter` (`ipn/ipnstate/ipnstate_test.go`,
    /// `8d830599b`), and cross-checked against [`ts_control::Node::is_router`] the way upstream's
    /// `TestNodeIsRouter` cross-checks the two definitions: a peer is a router exactly when its
    /// allowed routes reach past its own tailnet addresses. Both the present and the absent case
    /// are pinned — a plain peer must keep answering `false`.
    #[test]
    fn status_node_is_router_reports_routes_beyond_own_addresses() {
        let self4: ipnet::IpNet = "100.64.0.1/32".parse().unwrap();
        let self6: ipnet::IpNet = "fd7a:115c:a1e0::1/128".parse().unwrap();

        let cases: &[(&str, Vec<ipnet::IpNet>, bool)] = &[
            ("empty", vec![], false),
            ("plain-ipv4", vec![self4], false),
            ("plain-ipv6", vec![self6], false),
            ("plain-ipv4-ipv6", vec![self4, self6], false),
            (
                "exit-node-ipv4",
                vec![self4, "0.0.0.0/0".parse().unwrap()],
                true,
            ),
            ("exit-node-ipv6", vec![self6, "::/0".parse().unwrap()], true),
            (
                "subnet-router-ipv4",
                vec![self4, "192.0.2.0/24".parse().unwrap()],
                true,
            ),
            (
                "subnet-router-ipv6",
                vec![self6, "2001:db8::/32".parse().unwrap()],
                true,
            ),
            (
                "subnet-router-ipv4-ipv6",
                vec![
                    self4,
                    self6,
                    "192.0.2.0/24".parse().unwrap(),
                    "2001:db8::/32".parse().unwrap(),
                ],
                true,
            ),
            // No Tailscale-range exception, matching Go: another peer's /32 is a routed address.
            (
                "other-tailnet-host",
                vec![self4, "100.64.5.5/32".parse().unwrap()],
                true,
            ),
        ];

        for (name, allowed, want) in cases {
            let mut n = node("n1", "host", Some("ts.net"), "100.64.0.1");
            n.addresses = vec![self4, self6];
            n.tailnet_address.ipv6 = "fd7a:115c:a1e0::1/128".parse().unwrap();
            n.accepted_routes = allowed.clone();

            let s = StatusNode::from_node(&n);
            assert_eq!(s.is_router(), *want, "{name}");
            // The status projection and the domain node must agree, as upstream asserts of
            // `ipnstate.PeerStatus.IsRouter` against `tailcfg.Node.IsRouter`.
            assert_eq!(
                s.is_router(),
                n.is_router(),
                "{name}: domain/status disagree"
            );
        }
    }

    /// Go's `PeerStatus.IsRouter` tests each allowed prefix against the node's **whole**
    /// `TailscaleIPs` slice, so every address control assigned is "its own". `Node.Addresses` is a
    /// variable-length list, not a v4/v6 pair, so a tailnet may hand a node more than one prefix of
    /// a family; such a node must not be reported as a router on account of the extra one — which
    /// comparing only against the first-of-family `ipv4`/`ipv6` pair does. The sibling
    /// `ts_control::Node::is_router` case is pinned in `ts_control`; this pins the status
    /// projection, which carries the same list one level up.
    #[test]
    fn status_node_is_router_tests_every_assigned_address_not_only_the_first_of_each_family() {
        let first4: ipnet::IpNet = "100.64.0.1/32".parse().unwrap();
        let second4: ipnet::IpNet = "100.64.0.9/32".parse().unwrap();
        let first6: ipnet::IpNet = "fd7a:115c:a1e0::1/128".parse().unwrap();
        let second6: ipnet::IpNet = "fd7a:115c:a1e0::9/128".parse().unwrap();

        let mut n = node("n1", "host", Some("ts.net"), "100.64.0.1");
        n.addresses = vec![first4, second4, first6, second6];
        n.tailnet_address.ipv6 = "fd7a:115c:a1e0::1/128".parse().unwrap();
        // With `AllowedIPs` absent, control's routes for a node are exactly its addresses.
        n.accepted_routes = n.addresses.clone();

        let s = StatusNode::from_node(&n);

        // The identity projection is still the first prefix of each family...
        assert_eq!(s.ipv4, first4.addr());
        assert_eq!(s.ipv6, first6.addr());
        // ...and every assigned address is carried, as Go's `TailscaleIPs` is.
        assert_eq!(
            s.tailscale_ips,
            vec![first4.addr(), second4.addr(), first6.addr(), second6.addr()]
        );
        assert!(
            !s.is_router(),
            "a node whose routes are exactly its own assigned addresses is not a router"
        );
        assert_eq!(s.is_router(), n.is_router(), "domain/status disagree");

        // Either second-of-family address on its own is still not a routed address.
        for extra in [second4, second6] {
            let mut one = n.clone();
            one.accepted_routes = vec![extra];
            let s = StatusNode::from_node(&one);
            assert!(
                !s.is_router(),
                "{extra} is one of this node's own addresses"
            );
            assert_eq!(s.is_router(), one.is_router(), "domain/status disagree");
        }

        // The predicate still fires for a route that does reach past every assigned address.
        let mut router = n.clone();
        router.accepted_routes.push("192.0.2.0/24".parse().unwrap());
        assert!(
            StatusNode::from_node(&router).is_router(),
            "a real subnet route makes it a router"
        );
    }

    /// An IPv6-off tailnet assigns a node only its IPv4 prefix, and the domain model fills the
    /// missing family with an unspecified placeholder. `TailscaleIPs` must carry what control
    /// actually assigned — not the placeholder — and the node must still not read as a router.
    #[test]
    fn status_node_tailscale_ips_omits_the_unassigned_family_placeholder() {
        let only4: ipnet::IpNet = "100.64.0.1/32".parse().unwrap();

        let mut n = node("n1", "host", Some("ts.net"), "100.64.0.1");
        n.addresses = vec![only4];
        n.tailnet_address.ipv6 = "::/128".parse().unwrap();
        n.accepted_routes = vec![only4];

        let s = StatusNode::from_node(&n);
        assert_eq!(s.tailscale_ips, vec![only4.addr()]);
        assert!(!s.is_router(), "its own /32 is not a routed address");
        assert!(
            s.ipv6.is_unspecified(),
            "the unassigned family stays a placeholder on the identity projection"
        );
    }

    /// `from_node` carries NO live connectivity: a bare domain `Node` has no path state, so
    /// `cur_addr`/`relay` default to `None`. `Runtime::status` overwrites `cur_addr` by joining the
    /// direct manager's `best_addrs`; the self node and whois (which also use `from_node`) keep
    /// `None`. This pins the default so the enrichment seam stays the single source of connectivity.
    #[test]
    fn status_node_from_node_has_no_connectivity_by_default() {
        let n = node("n1", "host", Some("ts.net"), "100.64.0.7");
        let s = StatusNode::from_node(&n);
        assert_eq!(s.cur_addr, None, "a bare Node has no direct endpoint");
        assert_eq!(s.peer_relay, None, "a bare Node has no peer-relay path");
        assert_eq!(s.relay, None, "a bare Node has no resolved relay");
    }

    /// A direct peer reports `cur_addr` alone; a relay-only peer reports its peer-relay path and
    /// its DERP region code, as Go's `PeerRelay` and `Relay`; a peer with neither path reports the
    /// region code alone.
    #[test]
    fn join_path_state_reports_a_relay_only_peer_as_peer_relay() {
        use ts_transport::PeerId;
        let (direct, relay, none) = (PeerId(1), PeerId(2), PeerId(3));
        let entry = |host: &str| StatusNode::from_node(&node("n", host, None, "100.64.0.7"));
        let peers = vec![
            (direct, entry("a")),
            (relay, entry("b")),
            (none, entry("c")),
        ];
        let direct_addr: SocketAddr = "192.0.2.1:41641".parse().unwrap();
        let relay_addr: SocketAddr = "192.0.2.9:7777".parse().unwrap();
        let codes = HashMap::from([
            (direct, "nyc".to_string()),
            (relay, "fra".to_string()),
            (none, "sea".to_string()),
        ]);

        let out = join_path_state(
            peers,
            &HashMap::from([(direct, direct_addr)]),
            &HashMap::from([(relay, (relay_addr, 42)), (direct, (relay_addr, 43))]),
            &codes,
            &HashSet::from([relay]),
        );

        assert!(!out[0].active && out[1].active && !out[2].active);
        assert_eq!(out[0].cur_addr, Some(direct_addr));
        assert_eq!(out[0].peer_relay, None, "a send prefers the direct address");
        assert_eq!(out[0].relay, None);
        assert_eq!(out[1].cur_addr, None);
        assert_eq!(out[1].peer_relay.as_deref(), Some("192.0.2.9:7777:vni:42"));
        assert_eq!(out[1].relay.as_deref(), Some("fra"));
        assert_eq!(out[2].peer_relay, None);
        assert_eq!(out[2].relay.as_deref(), Some("sea"));
    }

    /// The engine's counts land on the row the engine has: not on another row with the same node
    /// key, and not on a row whose key changed since.
    /// A row shows the protocols of its own node key only.
    #[test]
    fn join_protocols_fills_the_rows_with_a_session() {
        use ts_transport::PeerId;

        use crate::{SessionProtocol::*, peer_state::Protocols};

        let entry = |id: u32, key: u8| {
            let node = node("n", "host", None, "100.64.0.7");
            let node = StatusNode {
                node_key: [key; 32].into(),
                ..StatusNode::from_node(&node)
            };
            (PeerId(id), node)
        };
        let mut peers = [entry(1, 1), entry(2, 2), entry(3, 3), entry(4, 4)];
        let protocols = Protocols {
            current: HashMap::from([
                (PeerId(1), ([1; 32].into(), WireGuardV1PqHybridV1)),
                (PeerId(3), ([9; 32].into(), WireGuardV1)),
            ]),
            last: HashMap::from([
                ([1; 32].into(), WireGuardV1PqHybridV1),
                ([2; 32].into(), WireGuardV1),
            ]),
        };
        join_protocols(&mut peers, &protocols);
        let got = peers.each_ref().map(|(_, p)| (p.protocol, p.last_protocol));
        let hybrid = Some(WireGuardV1PqHybridV1);
        let ended = (None, Some(WireGuardV1));
        assert_eq!(got, [(hybrid, hybrid), ended, (None, None), (None, None)]);
    }

    #[test]
    fn join_traffic_fills_the_rows_the_engine_has() {
        use ts_transport::PeerId;

        let entry = |id: u32, key: u8| {
            let node = node("n", "host", None, "100.64.0.7");
            let node = StatusNode {
                node_key: [key; 32].into(),
                ..StatusNode::from_node(&node)
            };
            (PeerId(id), node)
        };
        let mut peers = [entry(1, 1), entry(2, 1), entry(3, 3), entry(4, 4)];
        let counted = PeerTraffic {
            rx_bytes: 5,
            tx_bytes: 6,
            last_handshake: Some(chrono::DateTime::UNIX_EPOCH),
        };
        join_traffic(
            &mut peers,
            &HashMap::from([
                (PeerId(2), ([1; 32].into(), counted)),
                (PeerId(3), ([9; 32].into(), counted)),
            ]),
        );
        let got = peers
            .each_ref()
            .map(|(_, p)| (p.rx_bytes, p.tx_bytes, p.last_handshake, p.in_engine));
        let none = (0, 0, None, false);
        let some = (5, 6, counted.last_handshake, true);
        assert_eq!(got, [none, some, none, none]);
    }

    /// Go `parseWgStatusLocked` (`ipn/ipnlocal/local.go:5121-5150`): a peer with no handshake is in
    /// the totals and not in the list.
    #[test]
    fn engine_status_totals_every_peer_and_lists_those_with_a_handshake() {
        let peer = |rx_bytes, tx_bytes, last_handshake| PeerTraffic {
            rx_bytes,
            tx_bytes,
            last_handshake,
        };
        let live = peer(10, 20, Some(chrono::DateTime::UNIX_EPOCH));
        let peers = [([1; 32].into(), live), ([2; 32].into(), peer(0, 156, None))];
        let status = EngineStatus::new(peers, 2);
        assert_eq!((status.rx_bytes, status.tx_bytes), (10, 176));
        assert_eq!(status.live_derps, 2);
        assert_eq!(status.live_peers, HashMap::from([([1; 32].into(), live)]));
    }

    /// The identity fields come from the node as control sent it, and a capability's value, which
    /// can be a secret, is left out (Go `peerStatusFromNode` and `populatePeerStatusLocked`,
    /// `ipn/ipnlocal/local.go:1649-1755`).
    #[test]
    fn status_node_carries_the_identity_fields_from_the_wire() {
        let wire: ts_control_serde::Node<'_> = serde_json::from_str(
            r#"{
                "ID": 2,
                "StableID": "peer-2",
                "Name": "peer.example.ts.net.",
                "User": 10,
                "Sharer": 11,
                "Key": "nodekey:0202020202020202020202020202020202020202020202020202020202020202",
                "KeyExpiry": "2027-01-02T03:04:05Z",
                "Addresses": ["100.64.0.2/32"],
                "Tags": ["tag:web"],
                "Created": "2026-01-02T03:04:05Z",
                "CapMap": {"b-cap": ["a value"], "a-cap": null},
                "Hostinfo": {
                    "Hostname": "Peer Two",
                    "OS": "linux",
                    "ShareeNode": true,
                    "Services": [{"Proto": "peerapi4", "Port": 4242}]
                }
            }"#,
        )
        .expect("a real node decodes");
        let entry = StatusNode::from_node(&Node::from(&wire));

        assert_eq!(entry.node_id, 2);
        assert_eq!(entry.node_key, ts_keys::NodePublicKey::from([2; 32]));
        assert_eq!(entry.host_name, "Peer Two");
        assert_eq!(entry.os, "linux");
        assert_eq!((entry.user_id, entry.sharer), (10, Some(11)));
        assert_eq!(entry.tags, ["tag:web"]);
        assert_eq!(entry.created.unwrap().timestamp(), 1_767_323_045);
        assert_eq!(entry.key_expiry.unwrap().timestamp(), 1_798_859_045);
        assert_eq!(entry.capabilities, ["a-cap", "b-cap"]);
        assert_eq!(entry.peerapi_urls, ["http://100.64.0.2:4242"]);
        assert!(entry.sharee_node);

        // Nothing reported: nothing invented. A sharer that is the owner is not a sharer.
        let mut bare = node("peer-3", "peer-3", None, "100.64.0.3");
        bare.user_id = 10;
        bare.extra.sharer = 10;
        let entry = StatusNode::from_node(&bare);
        assert_eq!((entry.host_name.as_str(), entry.os.as_str()), ("", ""));
        assert_eq!(entry.sharer, None);
        assert_eq!(entry.created, None);
        assert!(!entry.sharee_node && entry.peerapi_urls.is_empty());
    }

    /// The tailnet's name, its DNS facts and the users come from the installed map, and the exit
    /// node in use is marked on its peer.
    #[test]
    fn status_carries_the_netmap_facts_and_marks_the_exit_node() {
        let map = ts_control::FoldedMap::default()
            .with_response(
                br#"{
                    "Domain": "example.com",
                    "DNSConfig": {"Proxied": true, "CertDomains": ["self.example.ts.net"]},
                    "UserProfiles": [{"ID": 10, "LoginName": "alice@example.com"}]
                }"#,
            )
            .expect("a map response");
        let me = node("self", "self", Some("example.ts.net"), "100.64.0.1");
        let peers = ["exit-1", "peer-2"]
            .map(|id| StatusNode::from_node(&node(id, id, None, "100.64.0.2")))
            .to_vec();
        let exit = StableNodeId("exit-1".into());
        let status = Status::from_parts(Some(&me), peers, Some(exit), vec![], (&map).into());

        let tailnet = status.current_tailnet.expect("a tailnet");
        assert_eq!(tailnet.name.as_deref(), Some("example.com"));
        assert!(tailnet.magic_dns_enabled);
        assert_eq!(status.cert_domains, ["self.example.ts.net"]);
        assert_eq!(status.users[&10].login_name, "alice@example.com");
        assert!(status.peers[0].exit_node && !status.peers[1].exit_node);
    }

    /// Go `ipn/ipnlocal/local.go:1702`: a peer without a stable id is not the exit node, whatever
    /// the setting holds.
    #[test]
    fn a_peer_without_a_stable_id_is_never_the_exit_node() {
        let peers = vec![StatusNode::from_node(&node("", "p", None, "100.64.0.2"))];
        let empty = Some(StableNodeId(String::new()));
        let status = Status::from_parts(None, peers, empty, vec![], NetmapFacts::default());
        assert!(!status.peers[0].exit_node);
    }

    /// Go `nextStateLocked` (`ipn/ipnlocal/local.go:7251-7332`): first contact is `NoState`, and a
    /// login URL in a session that still works leaves it `Running`.
    #[test]
    fn backend_state_is_what_go_calls_it() {
        let url = || DeviceState::NeedsLogin("https://login.example.com/a/1".parse().unwrap());
        let failed = DeviceState::Failed(crate::RegistrationError::KeyExpired);
        for (state, without_map, with_map) in [
            (DeviceState::Connecting, "NoState", "Starting"),
            (url(), "NeedsLogin", "Running"),
            (
                DeviceState::NeedsMachineAuth,
                "NeedsMachineAuth",
                "NeedsMachineAuth",
            ),
            (DeviceState::Running, "Running", "Running"),
            (DeviceState::Reauthenticating, "NeedsLogin", "NeedsLogin"),
            (DeviceState::Expired, "NeedsLogin", "NeedsLogin"),
            (DeviceState::NodeRemoved, "NeedsLogin", "NeedsLogin"),
            (failed, "NeedsLogin", "NeedsLogin"),
        ] {
            assert_eq!(
                BackendState::new(&state, false).as_str(),
                without_map,
                "{state:?}"
            );
            assert_eq!(
                BackendState::new(&state, true).as_str(),
                with_map,
                "{state:?}"
            );
        }
    }

    /// `location` and `primary_routes` come from the node as control sent it: a real wire node
    /// with a Hostinfo `Location` and `PrimaryRoutes` (Go `ipn/ipnlocal/local.go:1704,1741-1744`).
    #[test]
    fn status_node_carries_location_and_primary_routes_from_the_wire() {
        let wire: ts_control_serde::Node<'_> = serde_json::from_str(
            r#"{
                "ID": 2,
                "StableID": "exit-2",
                "Name": "exit.example.ts.net.",
                "Addresses": ["100.64.0.2/32"],
                "AllowedIPs": ["100.64.0.2/32", "0.0.0.0/0", "10.0.0.0/24"],
                "PrimaryRoutes": ["10.0.0.0/24"],
                "Hostinfo": {
                    "Hostname": "exit",
                    "Location": {
                        "Country": "Canada",
                        "CountryCode": "CA",
                        "City": "Squamish",
                        "CityCode": "YSE",
                        "Latitude": 49.7,
                        "Priority": 100
                    }
                }
            }"#,
        )
        .expect("a real node decodes");
        let entry = StatusNode::from_node(&Node::from(&wire));

        assert_eq!(entry.primary_routes, vec!["10.0.0.0/24".parse().unwrap()]);
        assert_eq!(
            entry.location,
            Some(Location {
                country: "Canada".into(),
                country_code: "CA".into(),
                city: "Squamish".into(),
                city_code: "YSE".into(),
                latitude: Some(49.7),
                longitude: None,
                priority: 100,
            })
        );
        assert!(!entry.active, "a bare node carries no traffic state");

        // No Hostinfo: `None`, never a fabricated empty location.
        let bare = StatusNode::from_node(&node("bare", "bare", None, "100.64.0.3"));
        assert_eq!(bare.location, None);
    }

    /// The peer-relay string is Go's `epAddr.String` for an address with a VNI.
    #[test]
    fn peer_relay_string_is_go_ep_addr_form() {
        assert_eq!(
            peer_relay_string("192.0.2.7:7777".parse().unwrap(), 42),
            "192.0.2.7:7777:vni:42"
        );
        assert_eq!(
            peer_relay_string("[2001:db8::7]:7777".parse().unwrap(), 16_777_215),
            "[2001:db8::7]:7777:vni:16777215"
        );
    }

    #[test]
    fn whois_caps_empty_when_node_has_none() {
        // A node with no cap_map surfaces empty capabilities (not fabricated), and no user unless a
        // profile was joined in.
        let n = node("n1", "host", Some("ts.net"), "100.64.0.9");
        let whois = WhoIs::from_node_with_profile(n.clone(), None);

        assert_eq!(whois.node, n);
        assert_eq!(whois.user_profile, None);
        assert_eq!(whois.user(), None);
        assert!(whois.user_groups().is_empty());
        assert!(whois.capabilities.is_empty());
    }

    #[test]
    fn whois_populates_capabilities_from_cap_map() {
        // WhoIs surfaces the domain Node's cap_map verbatim, sorted by capability name (BTreeMap).
        let mut n = node("n1", "host", Some("ts.net"), "100.64.0.9");
        n.cap_map
            .insert("https://tailscale.com/cap/is-admin".to_string(), vec![]);
        n.cap_map.insert(
            "cap/ssh".to_string(),
            vec!["root".to_string(), "ubuntu".to_string()],
        );
        let whois = WhoIs::from_node_with_profile(n, None);

        // BTreeMap iteration is sorted: "cap/ssh" < "https://…".
        assert_eq!(
            whois.capabilities,
            vec![
                (
                    "cap/ssh".to_string(),
                    vec!["root".to_string(), "ubuntu".to_string()]
                ),
                ("https://tailscale.com/cap/is-admin".to_string(), vec![]),
            ]
        );
    }

    #[test]
    fn whois_from_node_with_profile_sets_profile_and_caps() {
        let mut n = node("n1", "host", Some("ts.net"), "100.64.0.9");
        n.cap_map.insert("cap/x".to_string(), vec!["y".to_string()]);
        let profile = UserProfile {
            id: 42,
            login_name: "alice@example.com".to_string(),
            display_name: Some("Alice Smith".to_string()),
            profile_pic_url: None,
            groups: vec!["group:eng".to_string(), "sre@example.com".to_string()],
        };
        let whois = WhoIs::from_node_with_profile(n, Some(profile.clone()));

        assert_eq!(whois.user_profile, Some(profile));
        // The flattened label the pre-widening `user` field carried is still what `user()` answers.
        assert_eq!(whois.user(), Some("alice@example.com".to_string()));
        assert_eq!(whois.user_groups(), ["group:eng", "sre@example.com"]);
        assert_eq!(
            whois.capabilities,
            vec![("cap/x".to_string(), vec!["y".to_string()])]
        );
    }

    /// A profile control sent with no `Groups` still resolves — the profile is present, the group
    /// list is merely empty. The absent case must never collapse to "no profile", because an
    /// embedder distinguishes "control named this owner but reported no groups" (deny, with a
    /// known owner) from "control named no owner at all".
    #[test]
    fn whois_with_a_groupless_profile_keeps_the_profile_and_reports_no_groups() {
        let n = node("n1", "host", Some("ts.net"), "100.64.0.9");
        let whois = WhoIs::from_node_with_profile(
            n,
            Some(UserProfile {
                id: 42,
                login_name: "alice@example.com".to_string(),
                display_name: None,
                profile_pic_url: None,
                groups: Vec::new(),
            }),
        );

        assert!(whois.user_profile.is_some(), "the profile itself survives");
        assert_eq!(whois.user(), Some("alice@example.com".to_string()));
        assert!(whois.user_groups().is_empty());
    }

    /// Build a peer with a reachable peerAPI on `ipv4`, owned by `user`.
    fn peer_with_peerapi(stable: &str, hostname: &str, ipv4: &str, user: UserId) -> Node {
        let mut n = node(stable, hostname, Some("ts.net"), ipv4);
        n.user_id = user;
        n.peerapi_port = Some(8089);
        n
    }

    #[test]
    fn file_targets_includes_same_owner_peer_with_peerapi() {
        let peer = peer_with_peerapi("p1", "host", "100.64.0.5", 42);
        let targets = build_file_targets(vec![peer], 42, true, false, |_| false);

        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].peerapi_url, "http://100.64.0.5:8089");
        assert_eq!(targets[0].node.hostname, "host");
    }

    #[test]
    fn file_targets_includes_ipv6_only_peer_when_self_has_v6() {
        let mut peer = peer_with_peerapi("p1", "v6host", "0.0.0.0", 42);
        peer.peerapi_port = None;
        peer.extra.peerapi6_port = Some(4242);
        peer.tailnet_address.ipv6 = "fd7a:115c:a1e0::2/128".parse().unwrap();

        let excluded = build_file_targets(vec![peer.clone()], 42, true, false, |_| false);
        assert!(
            excluded.is_empty(),
            "v4-only self must not list a v6-only peerAPI target"
        );

        let included = build_file_targets(vec![peer], 42, true, true, |_| false);
        assert_eq!(included.len(), 1);
        assert_eq!(included[0].peerapi_url, "http://[fd7a:115c:a1e0::2]:4242");
    }

    #[test]
    fn file_targets_includes_cross_owner_peer_with_target_cap() {
        // Different owner, but the filter grants the file-sharing-target cap → still a target
        // (Go's OR).
        let peer = peer_with_peerapi("p1", "host", "100.64.0.5", 99);
        let targets = build_file_targets(vec![peer], 42, true, false, |p| p.hostname == "host");

        assert_eq!(
            targets.len(),
            1,
            "cross-owner peer with the target cap qualifies"
        );
    }

    #[test]
    fn file_targets_excludes_cross_owner_peer_without_cap() {
        // Different owner and no target cap → excluded.
        let peer = peer_with_peerapi("p1", "host", "100.64.0.5", 99);
        let targets = build_file_targets(vec![peer], 42, true, false, |_| false);

        assert!(
            targets.is_empty(),
            "a different owner without the cap is not a target"
        );
    }

    /// Go leaves Apple TVs out of the targets (`feature/taildrop/ext.go:362`).
    #[test]
    fn file_targets_excludes_tvos_peer() {
        let mut tv = peer_with_peerapi("p1", "tv", "100.64.0.5", 42);
        tv.extra.hostinfo = Some(r#"{"OS":"tvOS"}"#.into());
        let mut mac = peer_with_peerapi("p2", "mac", "100.64.0.6", 42);
        mac.extra.hostinfo = Some(r#"{"OS":"macOS"}"#.into());
        let targets = build_file_targets(vec![tv, mac], 42, true, false, |_| false);
        let hosts: Vec<_> = targets.iter().map(|t| t.node.hostname.as_str()).collect();
        assert_eq!(hosts, ["mac"]);
    }

    #[test]
    fn file_targets_excludes_peer_without_peerapi() {
        // Same owner, but advertises no peerAPI (no port) → excluded (Go `PeerAPIBase(p) == ""`).
        let mut peer = peer_with_peerapi("p1", "host", "100.64.0.5", 42);
        peer.peerapi_port = None;
        let targets = build_file_targets(vec![peer], 42, true, false, |_| false);

        assert!(
            targets.is_empty(),
            "a peer with no peerAPI cannot be a Taildrop target"
        );
    }

    #[test]
    fn file_targets_sorted_by_magic_dns_name() {
        // Insert out of order; expect sorted by fqdn ("alpha.ts.net" < "zeta.ts.net").
        let zeta = peer_with_peerapi("p2", "zeta", "100.64.0.6", 42);
        let alpha = peer_with_peerapi("p1", "alpha", "100.64.0.5", 42);
        let targets = build_file_targets(vec![zeta, alpha], 42, true, false, |_| false);

        let names: Vec<_> = targets.iter().map(|t| t.node.hostname.clone()).collect();
        assert_eq!(names, vec!["alpha", "zeta"]);
    }

    fn region_result(id: u32, latency_ms: u64) -> ts_netcheck::RegionResult {
        ts_netcheck::RegionResult {
            latency: Duration::from_millis(latency_ms),
            id: ts_derp::RegionId(std::num::NonZeroU32::new(id).unwrap()),
            latency_map_key: format!("{id}-v4"),
            connected_remote: "1.2.3.4:443".parse().unwrap(),
        }
    }

    fn scored_map(id: ts_derp::RegionId, score: f64) -> ts_control::FoldedDerpMap {
        ts_control::FoldedDerpMap {
            home_params: Some(ts_control::DerpHomeParams {
                region_score: Some(BTreeMap::from([(id, score)])),
            }),
            ..Default::default()
        }
    }

    /// Go net/netcheck/netcheck_test.go:342-350. Only 3 ms separate the regions.
    #[test]
    fn netcheck_report_keeps_home_after_jitter() {
        let first = [region_result(1, 4), region_result(2, 5)];
        let second = [region_result(2, 1), region_result(1, 4)];
        let (home, initial) = NetcheckReport::select_home(None, &first, &HashMap::new(), None);
        assert_eq!(initial.preferred_derp, Some(1));
        let recent = second.iter().map(|m| (m.id, m.latency)).collect();
        let (selected, report) =
            NetcheckReport::select_home(home.map(|r| r.id), &second, &recent, None);
        assert_eq!(selected, Some(&second[1]));
        assert_eq!(report.preferred_derp, Some(1));
        assert_eq!(report.region_latencies[0].region_id, 2);
    }

    /// Go net/netcheck/netcheck_test.go:360-377. Region 1 wins at 10 s × 2/3.
    #[test]
    fn netcheck_report_uses_region_score_and_preserves_raw_latency() {
        let results = [region_result(2, 8_000), region_result(1, 10_000)];
        let map = scored_map(results[1].id, 2.0 / 3.0);
        let recent = results.iter().map(|m| (m.id, m.latency)).collect();
        let (selected, report) = NetcheckReport::select_home(None, &results, &recent, Some(&map));
        assert_eq!(selected, Some(&results[1]));
        assert_eq!(report.preferred_derp, Some(1));
        assert_eq!(report.region_latencies[0].region_id, 2);
        assert_eq!(report.region_latencies[0].latency, Duration::from_secs(8));
        assert_eq!(report.region_latencies[1].latency, Duration::from_secs(10));
    }

    /// Go net/netcheck/netcheck.go:1442-1467,1503-1517. Reuse the same raw history
    /// across score updates. The old region's current RTT and the candidate's recent
    /// minimum both matter at the two-thirds boundary.
    #[test]
    fn netcheck_report_rescores_history_and_current_home() {
        let results = [region_result(2, 70), region_result(1, 100)];
        let old = results[1].id;
        let recent = HashMap::from([
            (old, Duration::from_millis(90)),
            (results[0].id, Duration::from_millis(38)),
        ]);
        let preferred = |map: &ts_control::FoldedMap| {
            let (_, report) =
                NetcheckReport::select_home(Some(old), &results, &recent, map.derp_map.as_deref());
            report.preferred_derp
        };
        let scored = ts_control::FoldedMap::default()
            .with_response(br#"{"DERPMap":{"HomeParams":{"RegionScore":{"1":0.5}}}}"#)
            .unwrap();
        // 38 ms beats 45 ms, but does not beat two thirds of the current 50 ms.
        assert_eq!(preferred(&scored), Some(1));
        let changed = scored
            .with_response(br#"{"DERPMap":{"HomeParams":{"RegionScore":{"1":0.5,"2":0.8}}}}"#)
            .unwrap();
        // 30.4 ms beats two thirds of 50 ms, but would not beat two thirds of 45 ms.
        assert_eq!(preferred(&changed), Some(2));
        let cleared = scored
            .with_response(br#"{"DERPMap":{"HomeParams":{"RegionScore":{}}}}"#)
            .unwrap();
        assert_eq!(preferred(&cleared), Some(2));
    }

    /// Go net/netcheck/netcheck_test.go:378-405. A preference cannot make up an
    /// arbitrary gap, and zero or negative scores are ignored.
    #[test]
    fn netcheck_report_ignores_nonpositive_scores_and_allows_a_faster_region() {
        let results = [region_result(2, 10_000), region_result(1, 100_000)];
        for score in [2.0 / 3.0, 0.0, -1.0] {
            let map = scored_map(results[1].id, score);
            let (_, report) =
                NetcheckReport::select_home(None, &results, &HashMap::new(), Some(&map));
            assert_eq!(report.preferred_derp, Some(2), "score = {score}");
        }
    }

    #[test]
    fn netcheck_report_first_unscored_measurement_prefers_fastest() {
        let results = [
            region_result(5, 12),
            region_result(9, 40),
            region_result(2, 88),
        ];
        let report = NetcheckReport::from_region_results(&results);
        assert_eq!(
            report.preferred_derp,
            Some(5),
            "lowest-latency region is preferred"
        );
        assert_eq!(report.region_latencies.len(), 3);
        assert_eq!(report.region_latencies[0].region_id, 5);
        assert_eq!(
            report.region_latencies[0].latency,
            Duration::from_millis(12)
        );
        // Order is preserved as given (latency-ascending from the measurer).
        let ids: Vec<u32> = report
            .region_latencies
            .iter()
            .map(|r| r.region_id)
            .collect();
        assert_eq!(ids, vec![5, 9, 2]);
    }

    #[test]
    fn netcheck_report_empty_when_no_measurements() {
        // Before any measurement (or when none was reachable): no preferred region, empty list — not
        // a fabricated value.
        let report = NetcheckReport::from_region_results(&[]);
        assert_eq!(report, NetcheckReport::default());
        assert_eq!(report.preferred_derp, None);
        assert!(report.region_latencies.is_empty());
    }
}

#[cfg(test)]
mod whois_cap_map_tests {
    use std::collections::BTreeMap;

    use ts_control::Node;
    use ts_packetfilter_state::CapGrant;

    use super::whois_cap_map;
    use crate::peer_tracker::tka_tests::{at_addresses, peer_node};

    fn node_at(addrs: &[&str]) -> Node {
        at_addresses(peer_node("n", [7; 32], vec![]), addrs)
    }

    fn grant(src: &[&str], src_caps: &[&str], dst: &[&str], cap: &str) -> CapGrant {
        CapGrant {
            src_pfxs: src.iter().map(|p| p.parse().unwrap()).collect(),
            src_node_caps: src_caps.iter().map(|c| (*c).to_string()).collect(),
            dst_pfxs: dst.iter().map(|p| p.parse().unwrap()).collect(),
            caps: BTreeMap::from([(cap.to_string(), vec![r#"{"v":1}"#.to_string()])]),
        }
    }

    const SELF_V4: &str = "100.64.0.1/32";
    const SELF_V6: &str = "fd7a:115c:a1e0::1/128";
    const PEER_V4: &str = "100.64.0.2/32";
    const PEER_V6: &str = "fd7a:115c:a1e0::2/128";

    /// Go `nodeBackend.peerCapsLocked` (`ipn/ipnlocal/node_backend.go:455-479`), reached from
    /// LocalAPI whois (`ipn/localapi/localapi.go:601-620`) with `src` = the looked-up node's first
    /// address: the cap map says what the **peer** may do to **this** node. A grant from the peer
    /// to self shows; the reverse grant (self to the peer) does not.
    #[test]
    fn whois_cap_map_is_what_the_peer_may_do_to_self() {
        let me = node_at(&[SELF_V4, SELF_V6]);
        let peer = node_at(&[PEER_V4, PEER_V6]);
        let grants = [
            grant(&[PEER_V4], &[], &[SELF_V4], "example.com/cap/peer-to-self"),
            grant(&[SELF_V4], &[], &[PEER_V4], "example.com/cap/self-to-peer"),
        ];
        let caps = whois_cap_map(&grants, &peer, &me);
        assert_eq!(
            caps.keys().collect::<Vec<_>>(),
            ["example.com/cap/peer-to-self"],
            "only the grant whose source is the peer and whose destination is self applies"
        );
    }

    /// Go v1.106.0 drops SrcCaps in capMatchesFunc and tests only source prefixes in
    /// CapsWithValues (wgengine/filter/filter.go:292-311,410-434).
    #[test]
    fn whois_cap_map_requires_an_ip_match_even_with_source_attributes() {
        let mut me = node_at(&[SELF_V4]);
        let mut peer = node_at(&[PEER_V4]);
        let attrs = ["example.com/attr/x"];
        me.cap_map.insert(attrs[0].into(), vec![]);
        peer.cap_map.insert(attrs[0].into(), vec![]);
        let grants = [
            grant(&[], &attrs, &[SELF_V4], "by-attr"),
            grant(&[SELF_V4], &attrs, &[SELF_V4], "wrong-ip"),
            grant(&[PEER_V4], &attrs, &[SELF_V4], "by-ip"),
            grant(&[PEER_V4], &[], &[SELF_V4], ""),
        ];
        assert_eq!(whois_cap_map(&grants, &peer, &me), grants[2].caps);
    }

    /// Go `nodeBackend.PeerHasCap` (`ipn/ipnlocal/node_backend.go:531-548`) checks every address
    /// of the peer, so a capability granted only to its second address counts, unlike in WhoIs.
    /// A node attribute of the same name grants nothing: Go reads the packet filter.
    #[test]
    fn peer_has_cap_checks_every_address_of_the_peer() {
        use super::{PEER_CAPABILITY_FILE_SHARING_TARGET as TARGET, peer_has_cap};
        let me = node_at(&[SELF_V4, SELF_V6]);
        let mut peer = node_at(&[PEER_V4, PEER_V6]);
        let grants = [grant(&[PEER_V6], &[], &[SELF_V6], TARGET)];
        assert!(whois_cap_map(&grants, &peer, &me).is_empty());
        assert!(peer_has_cap(&grants, &peer, &me, TARGET));
        assert!(!peer_has_cap(&grants, &peer, &me, "other"));
        let reverse = [grant(&[SELF_V6], &[], &[PEER_V6], TARGET)];
        assert!(!peer_has_cap(&reverse, &peer, &me, TARGET));
        peer.cap_map
            .insert("tailscale.com/cap/file-sharing-target".into(), vec![]);
        assert!(!peer_has_cap(&[], &peer, &me, TARGET));
    }

    #[test]
    fn whois_cap_map_uses_the_first_wire_address_and_same_family_self_ip() {
        let me = node_at(&[SELF_V4, SELF_V6]);
        let grants = [
            grant(&[PEER_V4], &[], &[SELF_V4], "v4"),
            grant(&[PEER_V6], &[], &[SELF_V6], "v6"),
        ];
        let peer = node_at(&[PEER_V6, PEER_V4]);
        assert_eq!(whois_cap_map(&grants, &peer, &me), grants[1].caps);

        // LocalAPI takes Addresses().At(0).Addr() even when that prefix is not a host route.
        let peer = node_at(&["fd7a:115c:a1e0::2/64", PEER_V4]);
        assert_eq!(whois_cap_map(&grants, &peer, &me), grants[1].caps);
    }

    /// Go `peerCapsLocked` matches the self address of the source's family and returns nil when
    /// self has none (`node_backend.go:463-478`): the unspecified placeholder of a missing family
    /// must never stand in as a destination.
    #[test]
    fn whois_cap_map_is_empty_when_self_lacks_the_source_family() {
        let grants = [
            grant(&["0.0.0.0/0"], &[], &["0.0.0.0/0"], "any-v4"),
            grant(&["::/0"], &[], &["::/0"], "any-v6"),
        ];
        for (first, second, own) in [(PEER_V4, PEER_V6, SELF_V6), (PEER_V6, PEER_V4, SELF_V4)] {
            let me = node_at(&[own]);
            let peer = node_at(&[first, second]);
            assert!(whois_cap_map(&grants, &peer, &me).is_empty());
        }
    }

    /// Go keeps the exact Funnel ingress key and its values for an unsigned peer
    /// (ipn/ipnlocal/node_backend.go:447-452, tailcfg/peercap/peercap.go:40).
    #[test]
    fn whois_cap_map_of_an_unsigned_peer_keeps_only_ingress() {
        let me = node_at(&[SELF_V4, SELF_V6]);
        let mut peer = node_at(&[PEER_V4, PEER_V6]);
        peer.unsigned_peer_api_only = true;
        let grants = [
            grant(
                &[PEER_V4],
                &[],
                &[SELF_V4],
                "https://tailscale.com/cap/ingress",
            ),
            grant(&[PEER_V4], &[], &[SELF_V4], "tailscale.com/cap/ingress"),
            grant(&[PEER_V4], &[], &[SELF_V4], "example.com/cap/other"),
        ];
        assert_eq!(whois_cap_map(&grants, &peer, &me), grants[0].caps);
        assert!(whois_cap_map(&grants[1..], &peer, &me).is_empty());
    }

    /// Self lookup: Go's src is self's first address and dst the self address of that family.
    #[test]
    fn whois_cap_map_of_self_uses_self_as_both_ends() {
        let me = node_at(&[SELF_V4, SELF_V6]);
        let grants = [grant(&[SELF_V4], &[], &[SELF_V4], "example.com/cap/self")];
        assert!(whois_cap_map(&grants, &me, &me).contains_key("example.com/cap/self"));
    }

    #[test]
    fn taildrop_target_status_follows_go_precedence() {
        use super::{
            BackendState, PEER_CAPABILITY_FILE_SHARING_TARGET, StatusNode, TaildropTargetStatus,
            peer_status_has_cap, taildrop_target_status,
        };

        let mut self_node = node_at(&[SELF_V4]);
        self_node.user_id = 10;
        self_node
            .cap_map
            .insert("https://tailscale.com/cap/file-sharing".into(), Vec::new());

        let mut peer = StatusNode::from_node(&node_at(&[PEER_V4]));
        peer.user_id = 10;
        peer.online = Some(true);
        peer.os = "linux".into();
        peer.peerapi_urls = vec!["http://100.64.0.2:4242".into()];

        assert_eq!(
            taildrop_target_status(
                BackendState::Starting,
                Some(&self_node),
                true,
                &peer,
                || false
            ),
            TaildropTargetStatus::IpnStateNotRunning
        );
        assert_eq!(
            taildrop_target_status(BackendState::Running, None, true, &peer, || false),
            TaildropTargetStatus::MissingCap
        );

        let mut no_cap_self = self_node.clone();
        no_cap_self.cap_map.clear();
        assert_eq!(
            taildrop_target_status(
                BackendState::Running,
                Some(&no_cap_self),
                true,
                &peer,
                || false
            ),
            TaildropTargetStatus::MissingCap
        );

        let mut offline_peer = peer.clone();
        offline_peer.online = Some(false);
        assert_eq!(
            taildrop_target_status(
                BackendState::Running,
                Some(&self_node),
                true,
                &offline_peer,
                || { false }
            ),
            TaildropTargetStatus::Offline
        );
        offline_peer.online = None;
        assert_eq!(
            taildrop_target_status(
                BackendState::Running,
                Some(&self_node),
                true,
                &offline_peer,
                || { false }
            ),
            TaildropTargetStatus::Offline
        );

        let mut tvos_peer = peer.clone();
        tvos_peer.os = "tvOS".into();
        assert_eq!(
            taildrop_target_status(
                BackendState::Running,
                Some(&self_node),
                true,
                &tvos_peer,
                || { false }
            ),
            TaildropTargetStatus::UnsupportedOs
        );

        let mut other_user_peer = peer.clone();
        other_user_peer.user_id = 20;
        assert_eq!(
            taildrop_target_status(
                BackendState::Running,
                Some(&self_node),
                true,
                &other_user_peer,
                || false
            ),
            TaildropTargetStatus::OwnedByOtherUser
        );
        let grants = [grant(
            &[PEER_V4],
            &[],
            &[SELF_V4],
            PEER_CAPABILITY_FILE_SHARING_TARGET,
        )];
        assert_eq!(
            taildrop_target_status(
                BackendState::Running,
                Some(&self_node),
                true,
                &other_user_peer,
                || {
                    peer_status_has_cap(
                        &grants,
                        &other_user_peer,
                        false,
                        &self_node,
                        PEER_CAPABILITY_FILE_SHARING_TARGET,
                    )
                }
            ),
            TaildropTargetStatus::Available
        );
        // Unsigned peers cannot hold file-sharing-target.
        assert_eq!(
            taildrop_target_status(
                BackendState::Running,
                Some(&self_node),
                true,
                &other_user_peer,
                || {
                    peer_status_has_cap(
                        &grants,
                        &other_user_peer,
                        true,
                        &self_node,
                        PEER_CAPABILITY_FILE_SHARING_TARGET,
                    )
                }
            ),
            TaildropTargetStatus::OwnedByOtherUser
        );

        let mut no_peerapi = peer.clone();
        no_peerapi.peerapi_urls.clear();
        assert_eq!(
            taildrop_target_status(
                BackendState::Running,
                Some(&self_node),
                true,
                &no_peerapi,
                || { false }
            ),
            TaildropTargetStatus::NoPeerApi
        );

        assert_eq!(
            taildrop_target_status(BackendState::Running, Some(&self_node), true, &peer, || {
                false
            }),
            TaildropTargetStatus::Available
        );

        // A peer offering only `peerapi6` is Available when both nodes have IPv6 and IPv6 is
        // enabled, and NoPeerApi when self only has IPv4 or has IPv6 disabled.
        let mut peer_v6_node = node_at(&[PEER_V6]);
        peer_v6_node.user_id = 10;
        peer_v6_node.online = Some(true);
        peer_v6_node.extra.host.os = "linux".into();
        peer_v6_node.extra.peerapi6_port = Some(4242);
        let peer_v6 = StatusNode::from_node(&peer_v6_node);
        assert_eq!(
            peer_v6.peerapi_urls,
            vec!["http://[fd7a:115c:a1e0::2]:4242"]
        );
        assert_eq!(
            taildrop_target_status(
                BackendState::Running,
                Some(&self_node),
                true,
                &peer_v6,
                || false
            ),
            TaildropTargetStatus::NoPeerApi,
            "v4-only self cannot reach v6-only peerAPI"
        );
        let mut dual_self = node_at(&[SELF_V4, SELF_V6]);
        dual_self.user_id = 10;
        dual_self
            .cap_map
            .insert("https://tailscale.com/cap/file-sharing".into(), Vec::new());
        assert_eq!(
            taildrop_target_status(
                BackendState::Running,
                Some(&dual_self),
                false,
                &peer_v6,
                || false
            ),
            TaildropTargetStatus::NoPeerApi,
            "dual-stack self with enable_ipv6=false cannot reach v6-only peerAPI"
        );
        assert_eq!(
            taildrop_target_status(
                BackendState::Running,
                Some(&dual_self),
                true,
                &peer_v6,
                || false
            ),
            TaildropTargetStatus::Available,
            "dual-stack self with enable_ipv6=true can reach v6-only peerAPI"
        );
    }
}

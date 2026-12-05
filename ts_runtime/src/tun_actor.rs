//! TUN transport-mode actor: rides the same dataplane overlay seam as [`NetstackActor`], but
//! moves application packets between the dataplane and a real kernel TUN interface instead of a
//! userspace smoltcp netstack.
//!
//! In TUN mode there is no userspace application *transport* netstack: application packets flow
//! `OS-TUN <-> dataplane <-> overlay`. There IS, however, an in-datapath MagicDNS responder: the UP
//! pump peels off UDP queries destined to the MagicDNS service IP `100.100.100.100:53`, answers them
//! in-process via the shared [`magic_dns::decide`](crate::magic_dns::decide) responder, and writes
//! the reply back into the TUN — mirroring Go's `handleLocalPackets`. No host loopback socket and no
//! overlay egress is used for the DNS itself (anti-leak). Other netstack-only public APIs surface
//! [`ErrorKind::UnsupportedInTunMode`](crate::ErrorKind::UnsupportedInTunMode).
//!
//! The IPv6 service IP `fd7a:115c:a1e0::53` is absorbed the same way, and with `Config::enable_ipv6`
//! served the same way. It is not registered with the host resolver or routed into the TUN: see
//! [`MAGIC_DNS_IP_V6`].
//!
//! The service IP absorbs EVERYTHING, not just DNS. `100.100.100.100` is this node's own address:
//! no peer owns it, and nothing outside this host may ever see a packet addressed to it. So the UP
//! pump consumes every quad-100 packet whatever its IP protocol or port ([`classify_service_ip`]) —
//! UDP/53 goes to the responder, TCP/53 goes to the service netstack that terminates DNS over TCP
//! ([`spawn_dns_tcp_service`]), any other TCP port is answered with a RST, everything else is
//! dropped — and none of them reach the overlay. Mirrors Go `wgengine/netstack`'s
//! `handleLocalPackets`, which absorbs the service IP unconditionally "so such traffic never reaches
//! the conntrack / peer-routing layers", plus `acceptTCP`'s split between the `hittingDNS` handler
//! for port 53 and the `r.Complete(true)` RST for a quad-100 port the node does not serve.

use core::num::NonZeroU16;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use netstack::{
    CreateSocket, HasChannel,
    netcore::{Channel, NetstackControl},
};
use tokio::{sync::watch, task::JoinSet};
// The tailnet's CGNAT range `100.64.0.0/10` (Go `tsaddr.CGNATRange`). Every node address control
// hands out comes from it, so the host route set carries one `/32` out of this range per peer —
// and `collapse_cgnat_routes` folds them back into this one prefix once there are too many. Taken
// from `ts_host_net` rather than spelled again here: the same range is what
// `ts_host_net::has_cgnat_interface` scans the host's OTHER interfaces for, and a second copy of
// the literal is a second thing to keep in step.
use ts_host_net::CGNAT_RANGE;
use ts_transport::OverlayTransport;
use ts_transport_tun::{AsyncTunTransport, Config as TunDeviceConfig};

use crate::{
    Error,
    dataplane::{OverlayFromDataplane, OverlayToDataplane},
    env::Env,
    magic_dns::{
        ClientTransport, Decision, DnsView, RecursivePlan, TcpRetry,
        check_response_size_and_set_tc, decide, forward_plan, forward_query,
    },
    peer_tracker::PeerState,
};

/// The MagicDNS service IP. Mirrors `magic_dns::MAGIC_DNS_IP` (kept private to that module). In TUN
/// mode the host routes queries to this address into the TUN (see [`host_routes_from_node`]) where
/// the UP pump intercepts them. Its IPv6 twin is [`MAGIC_DNS_IP_V6`], absorbed like it and served
/// only with `Config::enable_ipv6`.
const MAGIC_DNS_IP: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

/// The IPv6 MagicDNS service IP, Go `tsaddr.TailscaleServiceIPv6` (`fd7a:115c:a1e0::53`).
///
/// The UP pump absorbs every packet to it, as it does quad-100, and with `Config::enable_ipv6`
/// answers DNS on its port 53 (UDP inline, TCP through the service netstack). It is **not**
/// registered with the host resolver and no route to it is installed: `ts_host_net` is IPv4-only,
/// and the TUN has no IPv6 address to source host queries from. So the host registers
/// `100.100.100.100` alone, which is what Go registers under control's
/// `force-register-magicdns-ipv4-only` (capability version 133) for a node that is not IPv6-only.
/// A packet reaches this address in the TUN only over a route the operator installs.
///
/// Only plain TCP and UDP are served on it: a packet with an IPv6 extension header (a fragment
/// included) or a payload length that does not match the packet is absorbed silently, and a TCP or
/// UDP packet with a wrong checksum is absorbed unanswered (Go `gro.RXChecksumOffload`). See
/// [`ipv6_plain_tcp_or_udp`].
///
/// The application netstack does not own it: an interface address there is also a source-address
/// candidate, and smoltcp's longest-prefix choice would pick it over the node's own IPv6 address
/// for some tailnet destinations.
const MAGIC_DNS_IP_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);

/// Whether `ip` is one of the two MagicDNS service IPs (Go `tsaddr.TailscaleServiceIP` and
/// `TailscaleServiceIPv6`), the addresses the UP pump absorbs.
fn is_service_ip(ip: IpAddr) -> bool {
    ip == IpAddr::V4(MAGIC_DNS_IP) || ip == IpAddr::V6(MAGIC_DNS_IP_V6)
}

/// The DNS service port.
const MAGIC_DNS_PORT: u16 = 53;
/// How many peer `/32`s out of [`CGNAT_RANGE`] the host route set carries before they are collapsed
/// into the single `100.64.0.0/10`. Go `net/routemanager`'s `cgnatThreshold`, same value: below it
/// a per-peer route table is both small enough to program and more precise, above it a host FIB
/// with one entry per peer stops scaling. This ceiling always applies; the one thing that moves it
/// is [`should_use_one_cgnat_route`]'s answer, and only down to `1` ([`cgnat_threshold`]).
const CGNAT_THRESHOLD: usize = 10_000;

/// TTL for a synthesized IPv4 packet written back into the TUN (a MagicDNS reply, or the RST that
/// answers an unserved quad-100 TCP port). The packet is consumed by the local host one hop away
/// (the TUN endpoint), so the exact value is immaterial; 64 is the conventional default.
const SERVICE_IP_REPLY_TTL: u8 = 64;

/// The TUN transport-mode actor.
///
/// Lazily creates the TUN device on the first [`ts_control::StateUpdate`] that carries a self-node
/// (the device prefix is the runtime-assigned tailnet `/32`, unknown before then). Once created,
/// two pump tasks held in the [`JoinSet`] move packets up to and down from the dataplane; they die
/// with the actor.
pub struct TunActor {
    /// Tasks pumping packets between the device and the dataplane. Dropped with the actor, which
    /// aborts them — the device handle they hold is then dropped, tearing down the interface.
    _joinset: JoinSet<()>,

    /// The runtime [`Env`], retained so the StateUpdate handler can resolve the configured exit
    /// node against the live peer set when rebuilding the MagicDNS [`DnsView`] (populating
    /// `exit_doh` for recursive / exit-node-DoH forwarding). See [`build_dns_view`].
    env: Env,

    /// The control-supplied TUN knobs (name/MTU), used to build the device on the first
    /// StateUpdate. The tailnet prefix is supplied at that point from the self-node.
    tun_config: ts_control::TunConfig,

    /// `Some` until the device is created on the first StateUpdate; `.take()`n into the up-pump
    /// task at that point so the device is built exactly once.
    overlay_to_dataplane: Option<OverlayToDataplane>,

    /// `Some` until the device is created on the first StateUpdate; `.take()`n into the down-pump
    /// task at that point so the device is built exactly once.
    overlay_from_dataplane: Option<OverlayFromDataplane>,

    /// Reverses host route/DNS programming on drop. `Some` once the device is built and the host
    /// has been programmed; shares the actor's lifetime with the pump tasks in `_joinset`.
    host_guard: Option<HostGuard>,

    /// The latest peer database, fed from the [`PeerState`] subscription. Retained so the host-FIB
    /// peer-route fold ([`host_routes_from_node`]) can be recomputed on every peer change (the fix
    /// for the consumer-blocking bug: without the peer fold the OS had no route to any peer). `None`
    /// until the first [`PeerState`].
    peers: Option<Arc<crate::peer_tracker::PeerDb>>,

    /// The self node from the most recent control `StateUpdate` that carried one. Stored once the
    /// device is built so the [`PeerState`] re-apply path can rebuild the host route set (self fold
    /// + peer fold) without a fresh `StateUpdate`. `None` until the device is built.
    self_node: Option<Arc<ts_control::Node>>,

    /// The built device's interface name. Stored so the [`PeerState`] re-apply path re-applies
    /// routes under the SAME `if_name` the device was built with (the host-net `apply_routes`
    /// `debug_assert`s a stable interface name across applies). `None` until the device is built.
    if_name: Option<String>,

    /// Whether MagicDNS was enabled (`--accept-dns` AND the control DNS config's `magic_dns`) as of
    /// the last build/StateUpdate. Stored so the [`PeerState`] re-apply path keeps the
    /// `100.100.100.100/32` route present/absent consistently with the resolver programming, without
    /// a fresh `StateUpdate`. `false` until the first StateUpdate sets it.
    last_magic_dns: bool,

    /// The latest MagicDNS view, shared with the UP pump's in-datapath responder. Built here from
    /// the same control `StateUpdate` / peer `PeerState` the actor already subscribes to, mirroring
    /// [`MagicDnsActor`](crate::magic_dns)'s view construction. The UP task holds the receiver and
    /// reads it fresh for every intercepted query; `exit_doh` is populated from the active exit
    /// peer (see [`build_dns_view`]) so recursive / exit-node-DoH forwarding works in TUN mode.
    dns_view: watch::Sender<Arc<DnsView>>,

    /// The overlay netstack `Channel` (the forwarder netstack's, reused — TUN mode has no
    /// application netstack of its own) used by the UP pump's spawned [`run_forward`] to forward
    /// recursive / split-DNS queries over the overlay (anti-leak: a fresh `0.0.0.0:0` overlay UDP
    /// socket per query, never a host socket). Cloned into the UP pump when the device is built.
    channel: Channel,
}

/// RAII wrapper that reverses host route/DNS programming when the actor dies. Held in
/// [`TunActor::host_guard`] alongside the device pump tasks in `_joinset`, so when the actor is
/// dropped the interface is torn down and its host-FIB/resolver state is reversed together.
struct HostGuard(Box<dyn ts_host_net::HostNet>);

impl HostGuard {
    /// Re-program the host FIB to `routes` against the already-built device, delegating to the inner
    /// [`HostNet::apply_routes`]. `apply_routes` is an idempotent add-new/remove-gone diff with
    /// per-call rollback, so re-applying with a fresh set is safe, non-flapping, and fail-closed; it
    /// `debug_assert`s the interface name is stable across applies, so callers MUST re-apply under
    /// the same `if_name` the device was built with. Used by the [`PeerState`] handler to re-steer
    /// the host routing table when the peer set (or a runtime accept-routes / exit-node toggle)
    /// changes, without rebuilding the device. RAII teardown ([`Drop`]) is unaffected.
    fn apply_routes(
        &mut self,
        routes: &ts_host_net::HostRoutes,
    ) -> Result<(), ts_host_net::HostNetError> {
        self.0.apply_routes(routes)
    }
}

impl Drop for HostGuard {
    fn drop(&mut self) {
        self.0.teardown();
    }
}

/// Build the device config from the control-supplied [`ts_control::TunConfig`] plus the
/// runtime-assigned tailnet `/32` prefix. Mirrors [`env::exit_proxy_to_forwarder`](crate::env)
/// (conversion at the `ts_runtime` boundary).
///
/// Defaults: name `"tailscale0"`, MTU `1280` (Tailscale's overlay MTU). `mtu` is `Option<u16>`;
/// `0` is invalid so `and_then(NonZeroU16::new)` rejects a stray `0` and falls back to `1280`.
pub(crate) fn tun_config_from_control(
    cfg: &ts_control::TunConfig,
    prefix: ipnet::Ipv4Net,
) -> TunDeviceConfig {
    TunDeviceConfig {
        name: cfg.name.clone().unwrap_or_else(|| "tailscale0".to_owned()),
        mtu: cfg
            .mtu
            .and_then(NonZeroU16::new)
            .unwrap_or(NonZeroU16::new(1280).unwrap()),
        prefix: ipnet::IpNet::V4(prefix),
    }
}

/// Whether this node's host route set should prefer the single `100.64.0.0/10` over one `/32` per
/// peer, i.e. collapse as soon as there is more than one peer route ([`cgnat_threshold`]).
///
/// Ports Go `ipn/ipnlocal`'s `shouldUseOneCGNATRoute`, whose result becomes the route manager's
/// `TailnetConfig.OneCGNAT` — a plain `bool`, not the `opt.Bool` the knob is stored in. The
/// tri-state is collapsed to a bool HERE, which is the whole reason an explicit `false` cannot
/// disable the peer-count ceiling downstream: see [`cgnat_threshold`].
///
/// The order of the three branches is Go's, and each one matters:
///
/// 1. An explicit attribute ([`ts_control::Node::one_cgnat`]) is **terminal** in both directions —
///    `one-cgnat?v=true` returns `true` and `one-cgnat?v=false` returns `false` without consulting
///    the platform. `false` means "do not use the coarse route *because I was told to*", which is
///    weaker than "never collapse".
/// 2. With control silent, macOS and Android prefer the one route, because changing the VPN route
///    set is disruptive there (Go cites tailscale/tailscale#3102 for macOS; on Android a new
///    `VpnService` configuration tears down long-lived TCP connections) — unless another interface
///    already uses the CGNAT range, where per-peer `/32`s are what keep both reachable. **A failed
///    probe returns `false`**, matching Go — not knowing is not permission.
/// 3. Everywhere else, `false`.
///
/// Go also answers `true` on plan9 during its bring-up; Rust has no plan9 target, so that branch
/// has nothing to port. The Android arm is ported though nothing reaches it yet:
/// `ts_host_net::host_net()` answers `Unsupported` on Android (its `target_os` is `android`, not
/// `linux`), so the actor fail-closes before any route set exists — the branch is inert until a
/// backend exists, and then it already matches Go.
///
/// `os` is [`std::env::consts::OS`]: Go's `version.OS()` spells the two platforms `"macOS"` and
/// `"android"`, Rust spells them `"macos"` and `"android"`. `has_cgnat_interface` is only called on
/// those two, so no other platform enumerates interfaces for this.
///
/// `false` does NOT mean "never collapse": it leaves the automatic [`CGNAT_THRESHOLD`] in force,
/// exactly as Go's plain-bool `TailnetConfig.OneCGNAT = false` does.
fn should_use_one_cgnat_route(
    one_cgnat: Option<bool>,
    os: &str,
    has_cgnat_interface: impl FnOnce() -> Result<bool, ts_host_net::HostNetError>,
) -> bool {
    // Explicit enabling or disabling always takes precedence.
    if let Some(explicit) = one_cgnat {
        tracing::debug!(explicit, "should_use_one_cgnat_route: control attribute");
        return explicit;
    }
    if matches!(os, "macos" | "android") {
        match has_cgnat_interface() {
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "could not determine whether another interface uses CGNAT; \
                     keeping per-peer routes"
                );
                return false;
            }
            Ok(has) => {
                tracing::debug!(os, automatic = !has, "should_use_one_cgnat_route");
                if !has {
                    return true;
                }
            }
        }
    }
    false
}

/// The number of CGNAT peer `/32`s the host route set tolerates before collapsing them, given
/// [`should_use_one_cgnat_route`]'s answer.
///
/// Mirrors Go `net/routemanager`'s `RouteManager.cgnatThreshold`: `1` when the plain-bool
/// `TailnetConfig.OneCGNAT` is set, the `cgnatThreshold` constant otherwise. Asking for the
/// collapsed route is expressed as a threshold of one, not as a separate branch, so a single peer
/// still gets its own `/32`.
///
/// There is no third value. The peer-count ceiling is **not** something control can switch off:
/// `one-cgnat?v=false` declines the *forced* collapse and nothing more, so a node holding it still
/// folds into the `/10` once it has more than [`CGNAT_THRESHOLD`] CGNAT peer routes. That ceiling
/// is what keeps the host FIB bounded on a large tailnet, and upstream guards it from control.
fn cgnat_threshold(one_cgnat_route: bool) -> usize {
    if one_cgnat_route { 1 } else { CGNAT_THRESHOLD }
}

/// The one-CGNAT decision as this actor makes it at an apply: control's tri-state attribute off the
/// SELF node, this build's platform, and the real host-interface probe scoped to our own TUN
/// `tun_if_name` (the name the kernel gave the device, which on macOS is a `utun<N>` the device
/// builder picked, not the configured name).
///
/// Both apply paths — the device build and the [`PeerState`] re-apply — go through this one
/// function, so the two cannot drift, and each of them re-decides rather than caching, like Go's
/// per-reconfig `shouldUseOneCGNATRoute` call: another interface may have taken a CGNAT address
/// since the last apply, and a stale answer would outlive the interface that justified it.
///
/// Splitting the decision ([`should_use_one_cgnat_route`]) from the wiring keeps the decision pure
/// and host-free; this is the wiring, and it is what the two callers use. The probe itself is
/// [`ts_host_net::has_cgnat_interface`] — enumerating the host's interfaces is host integration, so
/// it lives in the crate that already programs the host routing table and resolver, and there is
/// exactly one copy of Go's `HasCGNATInterface` in the tree.
fn one_cgnat_route_for(self_node: &ts_control::Node, tun_if_name: &str) -> bool {
    should_use_one_cgnat_route(self_node.one_cgnat(), std::env::consts::OS, || {
        ts_host_net::has_cgnat_interface(tun_if_name)
    })
}

/// Whether `net` is one of the per-peer CGNAT host routes [`collapse_cgnat_routes`] may fold into
/// `100.64.0.0/10`: a `/32` inside the CGNAT range that is NOT the MagicDNS service IP.
///
/// The two exclusions are what keeps the collapse from costing connectivity, and both are
/// routed-to-self rather than routed-to-a-peer:
///
/// * the self `/32` is never in the routed set at all — `host_routes_from_node`'s `push_v4` drops
///   it, because the TUN device builder owns the on-link prefix;
/// * the MagicDNS `/32` `100.100.100.100` is inside the CGNAT range, but it is this node's own
///   service IP, is installed on the MagicDNS gate rather than on any peer, and must stay a
///   distinct entry — folding it would make the quad-100 route come and go with the peer count.
fn is_collapsible_cgnat_route(net: ipnet::Ipv4Net) -> bool {
    net.prefix_len() == 32 && CGNAT_RANGE.contains(&net.addr()) && net.addr() != MAGIC_DNS_IP
}

/// Collapse the per-peer CGNAT `/32`s in `routed` into the single `100.64.0.0/10` when there are
/// more than `threshold` of them; leave the set untouched otherwise.
///
/// Mirrors Go `net/routemanager`, which keeps the OS route set as one `/32` per peer until the
/// number of distinct CGNAT routes exceeds `cgnatThreshold`, then installs the one `/10` instead.
/// The `/10` takes the position of the first `/32` it replaces, so the rest of the set keeps its
/// order and repeated applies converge on the same list.
///
/// What is NOT folded, because it is not a peer's CGNAT host route: a peer's advertised subnet
/// routes (they are not CGNAT prefixes — a CGNAT subnet route is not a thing control hands out —
/// and the `/10` would not cover them anyway), the selected exit peer's `/0`, the MagicDNS `/32`
/// and the self `/32`. See [`is_collapsible_cgnat_route`].
fn collapse_cgnat_routes(routed: &mut Vec<ipnet::Ipv4Net>, threshold: usize) {
    let collapsible = routed
        .iter()
        .filter(|net| is_collapsible_cgnat_route(**net))
        .count();
    if collapsible <= threshold {
        return;
    }
    // If the `/10` is somehow already routed (a peer advertising the CGNAT range as a subnet route
    // — control does not hand that out, but the fold must not install a second copy of a prefix
    // either way), drop the `/32`s onto the existing entry instead of adding another.
    let mut installed = routed.contains(&CGNAT_RANGE);
    routed.retain_mut(|net| {
        if !is_collapsible_cgnat_route(*net) {
            return true;
        }
        if installed {
            return false;
        }
        // First foldable route: become the `/10` in place, keeping the set's order stable.
        installed = true;
        *net = CGNAT_RANGE;
        true
    });
}

/// Translate the self-node's accepted routes **and the union of every peer's AllowedIPs** into the
/// host-FIB route set to steer into the TUN (the `ts_runtime` boundary, mirroring
/// [`tun_config_from_control`]).
///
/// IPv4-only by construction: every IPv6 prefix is dropped here (both from the self node and from
/// each peer), enforcing the fork's v4-only invariant (v6 on the tailnet is gated off) without a
/// separate `enable_ipv6` flag.
///
/// PEER FOLD (the fix for the consumer-blocking bug: a TUN node reached MagicDNS but not its peers
/// because the OS had no route to any peer). Go's `tailscaled` feeds the host router
/// `Config.Routes = union of every peer's AllowedIPs`; we mirror that by extending the routed set
/// with, for every peer, `peer.routes_to_install(accept_routes, exit_id)` — the SAME Go-faithful
/// per-peer filter the netstack [`RouteUpdater`](crate::route_updater) already uses for the overlay
/// route table and the source filter. It yields the peer's own host `/32` always, advertised subnet
/// routes gated on `accept_routes`, and the peer's `/0` ONLY when that peer is the selected
/// `exit_id`. Using the same filter keeps the host FIB coupled to the overlay route table + source
/// filter (the anti-leak cryptokey-routing coupling — we do NOT hand-roll a different filter).
///
/// The host `/0` is therefore now keyed on the **selected exit peer** (per-peer, via
/// `routes_to_install`), not a standalone `exit_node_configured` bool — eliminating the former
/// self-node-`/0` asymmetry (the self node's `accepted_routes` may echo a `/0`, but only the
/// selected exit peer's `/0` belongs in the host FIB). The self node still contributes its own
/// non-`/0` accepted routes (subnet routes gated on `accept_routes`); its `/0` is never installed
/// here (only a peer's, and only the exit peer's). The Linux impl expands `/0` into the
/// split-default pair; macOS installs `/0` directly.
///
/// `accept_routes` and `exit_id` are read live by the caller (from [`Env`]) on every apply — both
/// the build path and the [`PeerState`] re-apply path — so a runtime `set_accept_routes` /
/// `set_exit_node` toggle re-steers the host FIB on the next peer republish.
///
/// CGNAT COLLAPSE (Go `net/routemanager`). One host route per peer does not scale, so the peer
/// `/32`s out of `100.64.0.0/10` are folded into that single prefix once there are more than
/// [`CGNAT_THRESHOLD`] of them. `one_cgnat_route` lowers that threshold to `1` — i.e. fold from
/// the second peer route onward ([`cgnat_threshold`]). It is the already-resolved
/// [`should_use_one_cgnat_route`] decision, which the caller computes from control's `one-cgnat`
/// attribute off the SELF node and then the platform default (the platform half enumerates host
/// interfaces, which is why it is the caller's job and not this pure function's). It arrives here
/// as a plain bool for the same reason Go's route manager takes `TailnetConfig.OneCGNAT` as one:
/// the ceiling itself is not negotiable, so there is nothing a third state could say here. The
/// fold is the last step and touches only peer CGNAT host routes: the self `/32`, the MagicDNS
/// `/32` and every advertised subnet route or exit `/0` survive it unchanged
/// ([`collapse_cgnat_routes`]).
pub(crate) fn host_routes_from_node(
    node: &ts_control::Node,
    peers: Option<&crate::peer_tracker::PeerDb>,
    if_name: String,
    accept_routes: bool,
    exit_id: Option<&ts_control::StableNodeId>,
    magic_dns: bool,
    one_cgnat_route: bool,
) -> ts_host_net::HostRoutes {
    let self_v4 = node.tailnet_address.ipv4;

    // Push `net` into `routed` iff it is not the on-link self `/32` and is not already present
    // (dedup: a prefix advertised by multiple peers, or by both the self node and a peer, installs
    // exactly once).
    let push_v4 = |routed: &mut Vec<ipnet::Ipv4Net>, net: ipnet::Ipv4Net| {
        if net != self_v4 && !routed.contains(&net) {
            routed.push(net);
        }
    };

    // Self-node fold: its own non-`/0` accepted routes. Subnet routes are gated on
    // `--accept-routes`; non-self host routes (e.g. additional tailnet addrs) are always installed.
    // Mirrors `routes_to_install`. A self-node `/0` is NOT installed here — only the selected exit
    // peer's `/0` is (in the peer fold below), so the host default route is keyed on the exit peer.
    let mut routed: Vec<ipnet::Ipv4Net> = Vec::new();
    for route in &node.accepted_routes {
        // IPv4-only by construction: drop every v6 prefix unconditionally.
        let ipnet::IpNet::V4(v4) = route else {
            continue;
        };
        if v4.prefix_len() == 0 {
            continue;
        }
        if accept_routes || !node.is_subnet_route(route) {
            push_v4(&mut routed, *v4);
        }
    }

    // Peer fold: the union of every peer's AllowedIPs, filtered by the SAME per-peer
    // `routes_to_install` the overlay route table + source filter use (anti-leak coupling). v4-only;
    // dedup via `push_v4`. The peer's `/0` lands ONLY when it is the selected `exit_id`.
    if let Some(peers) = peers {
        for peer in peers.peers().values() {
            for route in peer.routes_to_install(accept_routes, exit_id) {
                if let ipnet::IpNet::V4(v4) = route {
                    push_v4(&mut routed, *v4);
                }
            }
        }
    }

    // Steer the MagicDNS service IP `100.100.100.100/32` into the TUN so the host's quad-100 DNS
    // queries enter the datapath where the UP pump intercepts them ([`plan_intercept`]). Added
    // unconditionally when MagicDNS is enabled — it's the device's own service IP, always
    // routed-to-self — unless control somehow advertised it as the self `/32` (it never is).
    if magic_dns {
        let magic_dns_net = ipnet::Ipv4Net::new(MAGIC_DNS_IP, 32).expect("/32 is a valid prefix");
        push_v4(&mut routed, magic_dns_net);
    }

    // CGNAT COLLAPSE. Fold the per-peer `/32`s into the single `100.64.0.0/10` once there are more
    // of them than the resolved one-CGNAT decision selects. Last, so it sees the whole set — and
    // after the MagicDNS push, whose `/32` it deliberately leaves alone.
    collapse_cgnat_routes(&mut routed, cgnat_threshold(one_cgnat_route));

    ts_host_net::HostRoutes {
        if_name,
        self_v4,
        routed,
    }
}

/// Translate the control DNS config into the host resolver programming for the TUN (the
/// `ts_runtime` boundary, mirroring [`tun_config_from_control`]).
///
/// When MagicDNS is enabled the host resolver is pointed at the MagicDNS service IP
/// `100.100.100.100` — Go's model: the host sends queries to quad-100, the UP pump intercepts them
/// in the datapath and answers in-process via the shared responder ([`plan_intercept`]). There
/// is NO host loopback socket. When MagicDNS is disabled, `nameservers` stays empty (a documented
/// no-op in both the macOS and Linux `apply_dns` impls) so we never point the resolver at a dead
/// address — fail-closed.
///
/// `accept_dns` (`--accept-dns` / `CorpDNS`) gates this exactly like `magic_dns`: when `false` the
/// node ignores the tailnet DNS config, so the host resolver is NOT pointed at quad-100 (the
/// responder would `REFUSED` every query anyway) and no search domains are programmed — fail-closed,
/// the same empty-config behavior as MagicDNS off.
///
/// `match_domains` carries the suffixes the host resolver is **scoped** to when MagicDNS is enabled
/// **and** accepted: the tailnet search domains UNION the split-DNS route suffixes (Go
/// `dns.OSConfig.MatchDomains`, which is the search domains plus the non-global `Routes` keys). The
/// host layer scopes the MagicDNS resolver to exactly these suffixes; a suffix it lists is sent into
/// the TUN datapath, everything else stays on the host's normal resolver. The route keys are already
/// canonicalized and the global `.`/empty route is dropped at `DnsConfig` parse time, so this can
/// never re-introduce a catch-all scope.
///
/// When this set is **empty** (MagicDNS on but no search domain and no split-DNS route — a valid
/// control state), the host layer installs **no** resolver rather than a global one (matching Go
/// `manager_darwin.go`, which writes zero `/etc/resolver/*` files and never a primary resolver). See
/// the `match_domains.is_empty()` guard in `ts_host_net`'s macOS `apply_dns`.
pub(crate) fn host_dns_from_dns_config(
    dns: Option<&ts_control::DnsConfig>,
    if_name: String,
    accept_dns: bool,
) -> ts_host_net::HostDns {
    let magic_dns = accept_dns && matches!(dns, Some(d) if d.magic_dns);
    let match_domains = if let Some(d) = dns.filter(|_| magic_dns) {
        // Search domains first, then any split-DNS route suffix not already covered, deduped while
        // preserving order (Go `MatchDomains` = SearchDomains ∪ Routes keys). The route keys are
        // canonicalized and the global `.`/empty route is filtered out at parse time, so no entry
        // here can scope the resolver globally. ALL route keys are included, incl. a negative route
        // (empty upstream list): a negative-route suffix is intentionally scoped to the MagicDNS
        // resolver, which then fail-closes it (NXDOMAIN/REFUSED) rather than leaving it on the host's
        // normal resolver — this matches Go, whose `MatchDomains` likewise carries negative-route
        // keys, and keeps such names off the host resolver. Adding a suffix only ever *narrows* what
        // the tailnet resolver answers to that suffix; it never widens host-DNS capture.
        let mut domains = d.search_domains.clone();
        for suffix in d.routes.keys() {
            if !domains.contains(suffix) {
                domains.push(suffix.clone());
            }
        }
        domains
    } else {
        vec![]
    };

    ts_host_net::HostDns {
        if_name,
        // Point the host resolver at the MagicDNS service IP when MagicDNS is enabled; the UP pump
        // intercepts quad-100/UDP/53 in the datapath and answers in-process. Empty (no-op) when
        // MagicDNS is off — never point at a dead address.
        nameservers: if magic_dns {
            vec![MAGIC_DNS_IP]
        } else {
            vec![]
        },
        match_domains,
    }
}

/// A MagicDNS query peeled off the TUN datapath: the inner DNS payload plus the original query's
/// source endpoint (so the synthesized reply can be addressed back to it). Returned by
/// [`classify_service_ip`] when (and only when) an inbound packet is UDP destined to port 53 of a
/// service IP (`100.100.100.100`, or `fd7a:115c:a1e0::53` over IPv6).
struct MagicDnsQuery<'a> {
    /// The original query's source `IP:port` (the host stub resolver). The reply's destination, and
    /// its family picks the service IP the reply comes from.
    src: SocketAddr,
    /// The DNS wire-format query payload (UDP body), fed verbatim to [`decide`].
    dns_payload: &'a [u8],
}

/// What an inbound TUN packet is, relative to the MagicDNS service IP `100.100.100.100`. Produced
/// by the pure [`classify_service_ip`].
enum ServiceIpPacket<'a> {
    /// Not addressed to the service IP: none of our business, forwarded to the overlay unchanged.
    Foreign,
    /// A MagicDNS query: UDP to port 53 of a service IP. Handed to the in-datapath responder.
    DnsQuery(MagicDnsQuery<'a>),
    /// A segment of a DNS-over-TCP connection: TCP to port 53 of a service IP. Absorbed like
    /// everything else addressed to the service IP, but *terminated* rather than dropped — it is
    /// injected into the service netstack, which runs the TCP state machine and hands the framed
    /// query to [`dns_over_tcp`](crate::dns_over_tcp). Mirrors upstream's
    /// `hittingDNS := hittingServiceIP && reqDetails.LocalPort == 53`.
    DnsStream,
    /// Addressed to the service IP but NOT a MagicDNS query — some other port, some other IP
    /// protocol. Absorbed here and never forwarded: the service IP is this node's own, no peer owns
    /// it, and handing it to the overlay would encrypt it to a selected exit node.
    Absorbed {
        /// A synthesized TCP RST to write back into the TUN, for an inbound TCP segment to an
        /// unserved quad-100 port. `None` for every non-TCP packet (and for a TCP RST, which is
        /// never answered with another RST).
        reset: Option<Vec<u8>>,
    },
}

/// Classify an inbound TUN packet against the MagicDNS service IP `100.100.100.100`. Pure (no I/O);
/// the parse mirrors `ts_dataplane`'s inbound classify.
///
/// A packet NOT addressed to the service IP is [`ServiceIpPacket::Foreign`] and is forwarded to the
/// overlay unchanged. Everything addressed to the service IP is consumed here whatever its port or
/// IP protocol — UDP to `:53` as a [`ServiceIpPacket::DnsQuery`] for the in-datapath responder,
/// TCP to `:53` as a [`ServiceIpPacket::DnsStream`] for the service netstack to terminate,
/// anything else as [`ServiceIpPacket::Absorbed`]. This is Go `wgengine/netstack`'s
/// `handleLocalPackets`, which absorbs the service IP unconditionally rather than for an allow-list
/// of ports, "so such traffic never reaches the conntrack / peer-routing layers". The absorb is what
/// keeps a speculative host probe — a stub resolver trying DoT on `100.100.100.100:853` is
/// upstream's own example — from being routed: `ts_overlay_router`'s outbound table carries a
/// selected exit node's `0.0.0.0/0` as `RouteAction::Wireguard(peer)`, which matches quad-100, so a
/// forwarded service-IP packet would be encrypted and sent to that peer.
///
/// Both service IPs are classified the same way, `100.100.100.100` over IPv4 and
/// `fd7a:115c:a1e0::53` over IPv6, as Go's `handleLocalPackets` absorbs both. This is the packet's
/// shape only: whether the IPv6 service IP is *served* (`Config::enable_ipv6`) is decided by
/// [`plan_intercept`], which absorbs it silently otherwise. Unparseable bytes are `Foreign`: we
/// cannot tell where they are addressed, and the overlay router drops what it cannot read a
/// destination from.
fn classify_service_ip(pkt: &[u8]) -> ServiceIpPacket<'_> {
    // The destination comes from the base IP header alone — the same fixed-offset read the overlay
    // router makes — so a packet to a service IP is ours even when what follows the base header
    // does not parse.
    let Some((src_ip, dst_ip)) = base_header_addrs(pkt) else {
        return ServiceIpPacket::Foreign;
    };
    if !is_service_ip(dst_ip) {
        return ServiceIpPacket::Foreign;
    }
    // Addressed to a service IP but malformed or unsupported past the base header (an IPv4 header
    // length, UDP length or TCP data offset that does not fit, an IPv6 extension header): still
    // absorbed, silently. Returning `Foreign` would hand it to the overlay router, whose
    // fixed-offset read of the destination matches a selected exit node's default route.
    //
    // Over IPv6 only the plain form is served: TCP or UDP directly after the fixed header, with a
    // payload length naming exactly the bytes that follow it. See [`ipv6_plain_tcp_or_udp`].
    if dst_ip.is_ipv6() && !ipv6_plain_tcp_or_udp(pkt) {
        return ServiceIpPacket::Absorbed { reset: None };
    }
    let Ok(sliced) = etherparse::SlicedPacket::from_ip(pkt) else {
        return ServiceIpPacket::Absorbed { reset: None };
    };
    // The UDP length must cover the whole datagram. Over IPv6 that is the whole payload, a rule
    // of Rust's own: Go checksums everything after the fixed header with that length in the
    // pseudo-header (`gro.RXChecksumOffload`), which catches most mismatches but checks no length,
    // while etherparse would cut the slice to the UDP length and check only that prefix. Over IPv4 a UDP length of zero, valid only in an IPv6 jumbogram, is
    // absorbed: etherparse falls back to the slice's length for it. Go's netstack drops a UDP
    // length under 8 (gVisor `header/parse.UDP`).
    if let Some(etherparse::TransportSlice::Udp(udp)) = &sliced.transport {
        let whole = if dst_ip.is_ipv6() {
            usize::from(udp.length()) == pkt.len() - IPV6_FIXED_HEADER_LEN
        } else {
            udp.length() != 0
        };
        if !whole {
            return ServiceIpPacket::Absorbed { reset: None };
        }
    }
    // An IPv6 TCP or UDP packet with a wrong checksum is absorbed with no answer: see
    // [`ipv6_transport_checksum_ok`].
    if !ipv6_transport_checksum_ok(src_ip, dst_ip, sliced.transport.as_ref()) {
        return ServiceIpPacket::Absorbed { reset: None };
    }

    match sliced.transport {
        Some(etherparse::TransportSlice::Udp(udp)) if udp.destination_port() == MAGIC_DNS_PORT => {
            ServiceIpPacket::DnsQuery(MagicDnsQuery {
                src: SocketAddr::new(src_ip, udp.source_port()),
                // The UDP payload is the DNS wire message.
                dns_payload: udp.payload(),
            })
        }
        // TCP/53 is the transport a stub resolver retries on when a UDP answer came back truncated
        // (RFC 1035 §4.2.1), and upstream serves it: `acceptTCP` computes
        // `hittingDNS := hittingServiceIP && reqDetails.LocalPort == 53` and installs the DNS
        // handler for it, reaching `r.Complete(true)` — the RST — only for a quad-100 port it does
        // NOT serve. So the segment is terminated, not reset: it goes to the service netstack.
        Some(etherparse::TransportSlice::Tcp(tcp)) if tcp.destination_port() == MAGIC_DNS_PORT => {
            ServiceIpPacket::DnsStream
        }
        // Any OTHER quad-100 TCP port is RST rather than dropped: nothing in this tree listens on
        // one, so a silent drop would leave the host retransmitting a SYN until its connect
        // timeout. This is upstream's `r.Complete(true)` fallthrough, and it matches what the
        // netstack transport of this fork already does — there quad-100 is a netstack interface
        // address, and smoltcp answers a segment no socket accepts with `rst_reply`.
        Some(etherparse::TransportSlice::Tcp(tcp)) => ServiceIpPacket::Absorbed {
            reset: build_tcp_reset(src_ip, &tcp),
        },
        // Every other IP protocol (and an IPv4 fragment whose transport header we cannot read) is
        // absorbed silently.
        _ => ServiceIpPacket::Absorbed { reset: None },
    }
}

/// The length of the fixed IPv6 header.
const IPV6_FIXED_HEADER_LEN: usize = 40;

/// Whether an IPv6 packet (at least [`IPV6_FIXED_HEADER_LEN`] bytes, as [`base_header_addrs`]
/// requires) is the plain form the IPv6 service IP serves: TCP or UDP directly after the fixed
/// header, and a payload length equal to the bytes that follow it. Anything else to the IPv6
/// service IP is absorbed silently, with no reply and no RST.
///
/// - **No extension headers, Hop-by-Hop included.** Serving one means honouring it: a
///   destination option whose action bits demand a discard, a routing header with segments left,
///   a fragment (RFC 8200 §4). And the private service netstack (smoltcp 0.14) accepts only a
///   leading Hop-by-Hop header before TCP, so a valid TCP/53 segment behind any other would be
///   dropped there. A host stub resolver does not send extension headers to a local DNS service.
///   Go's netstack (gVisor) parses them, so this is a narrower service than Go's.
/// - **An exact payload length.** Rust's own rule, stricter than Go's. Go checks no length here:
///   `gro.RXChecksumOffload` checksums the transport over the whole rest of the buffer with that
///   length in the pseudo-header, which drops the mismatched packets of the tests here but can
///   pass extra bytes that leave the sum unchanged. Requiring the length outright also turns away
///   a payload length of zero with transport bytes behind it, which etherparse would otherwise
///   read as a jumbogram (RFC 2675) running to the end of the buffer.
fn ipv6_plain_tcp_or_udp(pkt: &[u8]) -> bool {
    const TCP: u8 = 6;
    const UDP: u8 = 17;
    let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    matches!(pkt[6], TCP | UDP) && pkt.len() == IPV6_FIXED_HEADER_LEN + payload_len
}

/// Whether an IPv6 TCP or UDP packet to the IPv6 service IP carries a correct transport checksum.
/// `true` for IPv4 and for any other IP protocol.
///
/// The UDP query is answered inline from the raw packet, and a segment to an unserved TCP port is
/// answered with a RST built from it, so nothing else would check either. (TCP/53 goes to the
/// service netstack, whose smoltcp interface checks it too; one rule for the whole family is
/// simpler.) Go validates both before its netstack sees the packet
/// (`wgengine/netstack/gro.RXChecksumOffload`) and drops a failure without an answer. Rust also
/// refuses a zero IPv6 UDP checksum field, which RFC 8200 §8.1 forbids; Go's check does not single
/// it out. The IPv4 path keeps its behaviour from before this PR (no check).
fn ipv6_transport_checksum_ok(
    src: IpAddr,
    dst: IpAddr,
    transport: Option<&etherparse::TransportSlice<'_>>,
) -> bool {
    let (IpAddr::V6(src), IpAddr::V6(dst)) = (src, dst) else {
        return true;
    };
    let (src, dst) = (src.octets(), dst.octets());
    match transport {
        Some(etherparse::TransportSlice::Udp(udp)) => udp
            .to_header()
            .calc_checksum_ipv6_raw(src, dst, udp.payload())
            .is_ok_and(|sum| sum == udp.checksum()),
        // `0x0000` and `0xffff` are the same value in ones' complement; a TCP sender may write
        // either. (UDP has no such freedom over IPv6: etherparse already maps a computed zero to
        // `0xffff`, and a transmitted zero is invalid.)
        Some(etherparse::TransportSlice::Tcp(tcp)) => {
            tcp.calc_checksum_ipv6(src, dst).is_ok_and(|sum| {
                let got = tcp.checksum();
                sum == got || (sum | got == 0xffff && (sum == 0 || got == 0))
            })
        }
        _ => true,
    }
}

/// The source and destination of an IP packet, read at the fixed offsets of its base header — the
/// same read, with the same length requirement, as the overlay router's
/// (`ts_packet::PacketMut::get_dst_addr`), so nothing the router would send to a service IP escapes
/// this check. `None` when not even those bytes are there.
fn base_header_addrs(pkt: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match pkt.first()? >> 4 {
        4 => {
            let src: [u8; 4] = pkt.get(12..16)?.try_into().ok()?;
            let dst: [u8; 4] = pkt.get(16..20)?.try_into().ok()?;
            Some((Ipv4Addr::from(src).into(), Ipv4Addr::from(dst).into()))
        }
        6 => {
            let src: [u8; 16] = pkt.get(8..24)?.try_into().ok()?;
            let dst: [u8; 16] = pkt.get(24..40)?.try_into().ok()?;
            Some((Ipv6Addr::from(src).into(), Ipv6Addr::from(dst).into()))
        }
        _ => None,
    }
}

/// Build the TCP RST answering an inbound segment to an unserved quad-100 port, addressed back to
/// `dst_ip` (the segment's source). Returns the IP packet bytes ready to write into the TUN, or
/// `None` when no RST may be sent.
///
/// Sequence-number rules are the reset generation in RFC 9293 §3.10.7, CLOSED state (the same ones
/// smoltcp's `rst_reply` implements): an inbound RST is never answered with another RST; a segment
/// carrying ACK is answered with a bare
/// RST whose sequence number is that ACK; a segment without ACK is answered with RST|ACK carrying
/// `SEG.SEQ + SEG.LEN` (the payload plus one for each of SYN and FIN, which occupy sequence space).
/// A window of 0 is correct for a RST — the sender is being told to give up, not to send more.
fn build_tcp_reset(dst_ip: IpAddr, tcp: &etherparse::TcpSlice<'_>) -> Option<Vec<u8>> {
    // Never reply to a RST with a RST: that is how two ends ping-pong resets forever.
    if tcp.rst() {
        return None;
    }

    let builder = service_ip_packet(dst_ip)
        .tcp(
            tcp.destination_port(),
            tcp.source_port(),
            // Acknowledged data is where the peer already believes our send sequence is; an
            // unacknowledged segment gets a reply at sequence 0.
            if tcp.ack() {
                tcp.acknowledgment_number()
            } else {
                0
            },
            0,
        )
        .rst();
    // Only the un-ACKed case carries an ACK of its own (SYN and FIN each consume one sequence
    // number on top of the payload).
    let builder = if tcp.ack() {
        builder
    } else {
        let seg_len = tcp.payload().len() as u32 + u32::from(tcp.syn()) + u32::from(tcp.fin());
        builder.ack(tcp.sequence_number().wrapping_add(seg_len))
    };

    let mut out = Vec::with_capacity(builder.size(0));
    // Writing into a `Vec<u8>` is infallible; `PacketBuilder::write` only errors on I/O write
    // failures, which a `Vec` never produces.
    builder
        .write(&mut out, &[])
        .expect("writing an IP+TCP packet into a Vec is infallible");
    Some(out)
}

/// The IP layer of a packet from the service IP of `dst`'s family to `dst`: `100.100.100.100` for
/// an IPv4 querier, `fd7a:115c:a1e0::53` for an IPv6 one.
fn service_ip_packet(dst: IpAddr) -> etherparse::PacketBuilderStep<etherparse::IpHeaders> {
    match dst {
        IpAddr::V4(dst) => etherparse::PacketBuilder::ipv4(
            MAGIC_DNS_IP.octets(),
            dst.octets(),
            SERVICE_IP_REPLY_TTL,
        ),
        IpAddr::V6(dst) => etherparse::PacketBuilder::ipv6(
            MAGIC_DNS_IP_V6.octets(),
            dst.octets(),
            SERVICE_IP_REPLY_TTL,
        ),
    }
}

/// Build the UDP response packet carrying `dns_response` from the service IP's port 53 back to the
/// original query's source `dst` (the host stub resolver), recomputing the IP and UDP checksums.
/// The service IP is the one of `dst`'s family (`100.100.100.100` or `fd7a:115c:a1e0::53`).
/// Pure: the src/dst are swapped relative to the query (we answer FROM the service IP TO the
/// querier). The returned bytes are an IP packet ready to write into the TUN.
fn build_dns_response(dst: SocketAddr, dns_response: &[u8]) -> Vec<u8> {
    let builder = service_ip_packet(dst.ip()).udp(MAGIC_DNS_PORT, dst.port());

    let mut out = Vec::with_capacity(builder.size(dns_response.len()));
    // Writing into a `Vec<u8>` is infallible; `PacketBuilder::write` only errors on I/O write
    // failures, which a `Vec` never produces.
    builder
        .write(&mut out, dns_response)
        .expect("writing an IP+UDP packet into a Vec is infallible");
    out
}

/// Build a fresh [`DnsView`] from the latest control `StateUpdate` and (optional) peer database,
/// mirroring [`MagicDnsActor`](crate::magic_dns)'s view construction
/// (`magic_dns::MagicDnsActor`'s `StateUpdate`/`PeerState` handlers). `enable_ipv6` comes from the
/// runtime `Env`.
///
/// `exit_doh` is populated from the active exit peer's peerAPI DoH endpoint so recursive resolution
/// egresses from the exit node (not this host) — same source as the netstack
/// `MagicDnsActor`'s `ActiveExitNode` handler (`magic_dns.rs:751`:
/// `active_exit_peer.and_then(|n| n.peerapi_doh_addr())`). The netstack path receives the
/// already-resolved peer from the route updater's `ActiveExitNode` publication; the TunActor has no
/// such subscription, so it resolves the exit peer locally — exactly as the route updater does
/// (`route_updater.rs:191-272`): resolve [`Env::exit_node`](crate::env::Env::exit_node) against the
/// live peer set to a [`StableId`](ts_control::StableId), then find that peer in the db. No exit
/// node configured, an unmatched selector, or a peer that can't proxy DNS ⇒ `None` (recursion stays
/// local — fail-closed, no leak).
fn build_dns_view(
    env: &Env,
    update: &ts_control::StateUpdate,
    peers: Option<Arc<crate::peer_tracker::PeerDb>>,
    enable_ipv6: bool,
) -> DnsView {
    // Resolve the configured exit node to its peerAPI DoH address, mirroring the netstack path's
    // `active_exit_peer.and_then(|n| n.peerapi_doh_addr())` (`magic_dns.rs:751`). The two-line peer
    // resolution mirrors `route_updater.rs:191-272` (selector -> stable id -> peer); replicated
    // locally (no shared-fn extraction) to keep S3 inside `tun_actor.rs`.
    let exit_doh = env.exit_node().as_ref().and_then(|sel| {
        let peers = peers.as_ref()?;
        let id = sel.resolve(peers.peers().values())?;
        peers
            .peers()
            .values()
            .find(|peer| peer.stable_id == id)
            .and_then(|n| n.peerapi_doh_addr())
    });

    DnsView {
        cfg: update.dns_config.clone().unwrap_or_default(),
        peers,
        self_node: update.node.clone(),
        exit_doh,
        enable_ipv6,
        // Re-read the live accept-dns cell on every view rebuild (it is runtime-settable via
        // `Device::set_accept_dns`); the in-datapath responder's `decide` gate refuses every query
        // when false. Same trap as the netstack `PeerState` site — read at rebuild, never snapshot.
        accept_dns: env.accept_dns(),
    }
}

/// Rebuild the [`DnsView`] for a control `StateUpdate`, keeping the peer db and IPv6 gate from
/// `prev`, and also its DNS config and self node when the update leaves them out.
///
/// Most responses are deltas that carry neither; absent means "no change". Go keeps both in its
/// netmap until a response replaces them (`ms.lastDNSConfig`, `ms.lastNode`), and the netstack
/// `MagicDnsActor` does the same. Taking them from the update alone reset the view on every delta,
/// so MagicDNS in TUN mode stopped answering after the first one.
fn rebuild_dns_view(env: &Env, update: &ts_control::StateUpdate, prev: &DnsView) -> DnsView {
    let mut next = build_dns_view(env, update, prev.peers.clone(), prev.enable_ipv6);
    if update.dns_config.is_none() {
        next.cfg = prev.cfg.clone();
    }
    if update.node.is_none() {
        next.self_node = prev.self_node.clone();
    }
    next
}

/// Outcome of classifying an inbound TUN packet against the in-datapath MagicDNS responder.
/// Produced by the PURE [`plan_intercept`] (no I/O, unit-testable without a TUN device) and acted on
/// by the UP pump: the slow [`Decision::Forward`] path is handed back as [`Self::Forward`] for the
/// pump to SPAWN, never awaited inline — so one slow upstream cannot head-of-line-block the uplink.
enum Intercept {
    /// Not addressed to the MagicDNS service IP; the pump should forward the original packet to the
    /// overlay unchanged.
    NotIntercepted,
    /// A malformed MagicDNS query — consumed (it was quad-100/UDP/53) but dropped silently with no
    /// reply. The pump must NOT forward it to the overlay.
    Dropped,
    /// A quad-100 packet that is not a MagicDNS query at all: absorbed by the service IP whatever
    /// its port or IP protocol, so it never reaches the overlay router (where a selected exit
    /// node's `0.0.0.0/0` would match it). `reset` carries a synthesized TCP RST for the pump to
    /// write back into the TUN when the packet was a TCP segment to an unserved port; `None` means
    /// drop silently. Distinct from [`Self::Dropped`], which is the DNS responder refusing a query
    /// it did parse as its own.
    Absorbed {
        /// The RST reply packet, if one is owed.
        reset: Option<Vec<u8>>,
    },
    /// A segment of a DNS-over-TCP connection to a service IP's port 53. The pump injects the packet
    /// into the service netstack, which terminates the connection and answers through
    /// [`dns_over_tcp`](crate::dns_over_tcp); the reply segments come back out of that netstack and
    /// are written into the TUN. Never forwarded to the overlay — quad-100 is ours.
    DnsStream,
    /// An authoritative [`Decision::Reply`] (cache / in-tailnet name): the synthesized reply bytes
    /// are carried out for the pump to write back into the TUN INLINE (the fast path — no overlay
    /// round-trip). The pump must NOT forward the packet to the overlay.
    Reply {
        /// The DNS wire response to wrap in an IP+UDP packet (of `src`'s family) and write back
        /// into the TUN.
        response: Vec<u8>,
        /// The reply's destination (the host stub resolver) — the query's source endpoint.
        src: SocketAddr,
    },
    /// A [`Decision::Forward`] (recursive / split-DNS). The slow overlay round-trip must be SPAWNED
    /// by the pump rather than awaited inline (anti-HOL-blocking). Carries the already-resolved
    /// [`RecursivePlan`] (computed while the view borrow was held), the original query bytes, the
    /// `servfail` fallback, and the reply destination `src`. The pump must NOT forward the packet to
    /// the overlay.
    Forward {
        /// The resolved forwarding plan (UDP upstreams vs exit-node DoH over the overlay). The
        /// upstream `SocketAddr`s come only from `decide`/`recursive_plan`, which already
        /// `.filter(SocketAddr::is_ipv4)`; this path never constructs an upstream address, so the
        /// IPv4-only egress invariant is inherited.
        plan: RecursivePlan,
        /// The original query bytes to forward verbatim.
        query: Vec<u8>,
        /// SERVFAIL response written back if every upstream fails — an off-tailnet name the
        /// forwarder couldn't reach is a soft failure, not a cacheable non-existence (carried over
        /// from [`Decision::Forward`]; matches Go forwarder.go:1297-1307).
        servfail: Vec<u8>,
        /// Whether a truncated upstream answer may be re-asked over TCP
        /// ([`DnsView::upstream_tcp_retry`]). Read here, while the view borrow is held, for the
        /// same reason the plan is: the spawned forward no longer has the view.
        retry: TcpRetry,
        /// The reply's destination (the host stub resolver) — the query's source endpoint.
        src: SocketAddr,
    },
}

/// In-datapath MagicDNS classify+decide for the UP pump (Go's `handleLocalPackets`). PURE: no I/O,
/// factored out of the pump loop so the branch behavior — crucially, that a [`Decision::Forward`] is
/// handed back to be SPAWNED rather than awaited inline — is unit-testable without a TUN device
/// (mirrors `magic_dns::decide`'s "factored out of the socket loop" rationale).
///
/// Fast paths resolve synchronously: a packet not addressed to the service IP ⇒
/// [`Intercept::NotIntercepted`]; a quad-100 packet that is not a DNS query ⇒
/// [`Intercept::Absorbed`] (consumed, with a RST for TCP — see [`classify_service_ip`]); a
/// malformed query ⇒ [`Intercept::Dropped`]; an authoritative [`Decision::Reply`] ⇒
/// [`Intercept::Reply`] carrying the response bytes for the pump to write back into the TUN INLINE
/// (no overlay round-trip — no host loopback socket, anti-leak).
///
/// The SLOW path — [`Decision::Forward`] (recursive / split-DNS forwarding, a full overlay DNS
/// round-trip bounded only by a ~5s timeout) — is NOT awaited here. It is returned as
/// [`Intercept::Forward`] carrying the already-resolved [`RecursivePlan`] so the pump can SPAWN it
/// onto a [`JoinSet`] (see the UP pump in the StateUpdate handler), mirroring the netstack serve
/// loop (`magic_dns.rs:598-632`): "a slow upstream never blocks other queries". Awaiting the forward
/// inline (as this did historically) stalls the ENTIRE TUN uplink — all application traffic, not
/// just DNS — for up to the forward timeout while the pump cannot pull the next packet.
///
/// The plan (UDP upstreams vs exit-node DoH) is computed here from the current view; both branches
/// route through `recursive_plan`/the `decide`-built upstreams, so the IPv4-only filter at
/// `magic_dns.rs:385,429` is inherited (we never build a `SocketAddr` here). The `servfail` fallback
/// is carried into the spawned task and written on forward failure — same as before, just from the
/// spawned task rather than inline.
fn plan_intercept(view: &DnsView, pkt: &[u8]) -> Intercept {
    let class = classify_service_ip(pkt);
    // The IPv6 service IP is served only with `Config::enable_ipv6`. Without it a packet to it is
    // still ours (absorbed, never forwarded), but gets no answer: no DNS reply, no TCP stream, no
    // RST.
    if !view.enable_ipv6
        && !matches!(class, ServiceIpPacket::Foreign)
        && pkt.first().map(|b| b >> 4) == Some(6)
    {
        return Intercept::Absorbed { reset: None };
    }
    let query = match class {
        ServiceIpPacket::Foreign => return Intercept::NotIntercepted,
        // Addressed to the service IP but not DNS: absorbed without ever consulting the responder.
        ServiceIpPacket::Absorbed { reset } => return Intercept::Absorbed { reset },
        // DNS over TCP: the connection is terminated by the service netstack, which owns the TCP
        // state machine; the responder is consulted per framed query from there, not here.
        ServiceIpPacket::DnsStream => return Intercept::DnsStream,
        ServiceIpPacket::DnsQuery(query) => query,
    };
    // The reply destination (the query's source endpoint). Bound before the `Decision::Forward`
    // arm shadows `query` with the forward's own owned query bytes.
    let src = query.src;

    match decide(view, query.dns_payload) {
        // Malformed query: drop silently. We still consumed it (it was quad-100/UDP/53) so it must
        // NOT be forwarded to the overlay.
        None => Intercept::Dropped,
        // The size check upstream runs on a locally-composed answer too (Go `Resolver.Query`
        // calls `checkResponseSizeAndSetTC` right after `respond`): a quad-100 UDP client that
        // advertised an EDNS buffer smaller than the answer we built is owed the `TC` bit.
        Some(Decision::Reply(response)) => Intercept::Reply {
            response: check_response_size_and_set_tc(
                query.dns_payload,
                response,
                ClientTransport::Udp,
            ),
            src,
        },
        // Forward over the overlay, mirroring the netstack serve loop (`magic_dns.rs:598-632`). The
        // plan (UDP upstreams vs exit-node DoH) is computed from the current view; both branches
        // route through `recursive_plan`/the `decide`-built upstreams, so the IPv4-only filter at
        // `magic_dns.rs:385,429` is inherited (we never build a `SocketAddr` here). The overlay
        // round-trip is NOT awaited here — it is handed back for the pump to SPAWN (anti-HOL).
        Some(Decision::Forward {
            upstreams,
            query,
            servfail,
            recursive,
        }) => {
            let plan = forward_plan(view, upstreams, recursive);
            Intercept::Forward {
                plan,
                query,
                servfail,
                retry: view.upstream_tcp_retry(),
                src,
            }
        }
    }
}

/// Write an authoritative MagicDNS reply (the fast path) back into the TUN inline. The synthesized
/// IP+UDP packet, from the service IP of the querier's family, goes straight back to the querier
/// via `device` — no host loopback socket and no overlay egress for the DNS itself (anti-leak).
async fn send_dns_reply(device: &Arc<AsyncTunTransport>, src: SocketAddr, response: &[u8]) {
    send_local_reply(
        device,
        build_dns_response(src, response),
        "magic dns tun reply",
    )
    .await;
}

/// Write one locally-synthesized IP packet — a MagicDNS reply, or the RST answering an unserved
/// quad-100 TCP port — back into the TUN. `what` names the packet in the failure log.
async fn send_local_reply(device: &Arc<AsyncTunTransport>, pkt: Vec<u8>, what: &str) {
    if let Err(e) = device
        .send(core::iter::once(ts_packet::PacketMut::from(pkt)))
        .await
    {
        tracing::warn!(error = %e, what, "tun local reply send failed");
    }
}

/// Run the SLOW [`Decision::Forward`] overlay round-trip and write the synthesized DNS reply back
/// into the TUN. Spawned onto the pump's `JoinSet` so it never blocks the uplink (see
/// [`plan_intercept`] / the UP pump). Mirrors the spawned forward in the netstack serve loop
/// (`magic_dns.rs:614-627`): forward over the overlay (anti-leak: never a host socket), falling back
/// to the pre-built `servfail` on failure (a soft failure for an off-tailnet name we couldn't
/// forward), then write the reply packet into the TUN.
/// The upstreams are carried in `plan` (from `decide`/`recursive_plan`, already v4-only filtered);
/// this fn never constructs an upstream `SocketAddr`, so the IPv4-only egress invariant is inherited.
/// The TUN uplink pump: the highest-traffic datapath, run as a task spawned onto the actor's
/// [`JoinSet`] when the device is built (see the StateUpdate handler). It moves application
/// packets `device -> {in-datapath MagicDNS responder | dataplane}`:
///
/// - For every received packet it runs the PURE [`plan_intercept`] against the latest MagicDNS
///   [`DnsView`] (read fresh per packet; the borrow guard is never held across an `await`):
///   - [`Intercept::NotIntercepted`] — forward the original packet to the overlay (`up`) unchanged.
///   - [`Intercept::Absorbed`] — a packet to a service IP (`100.100.100.100`, or
///     `fd7a:115c:a1e0::53`) that is not a DNS query, or not served: consumed whatever its port
///     or protocol, never forwarded; a TCP segment gets a RST written back when one is owed.
///   - [`Intercept::DnsStream`] — a TCP/53 segment to a service IP: injected into the service
///     netstack (`dns_tcp_tx`), which terminates the connection and answers it over DNS-over-TCP.
///   - [`Intercept::Dropped`] — a malformed DNS query to a service IP: consumed, never forwarded.
///   - [`Intercept::Reply`] — an authoritative reply written straight back into the TUN INLINE
///     (the fast path — no overlay round-trip, no host socket; anti-leak).
///   - [`Intercept::Forward`] — the SLOW recursive / split-DNS overlay round-trip is SPAWNED onto
///     a local `JoinSet` ([`run_forward`]) so one slow upstream never head-of-line-blocks the
///     ENTIRE TUN uplink (all application traffic, not just DNS).
///
/// BACKPRESSURE: in-flight forwards are capped at `MAX_INFLIGHT_FORWARDS` to avoid trading
/// HOL-blocking for unbounded task growth under a DNS flood; at the cap one completed forward is
/// reaped synchronously (`join_next`) before spawning the next. This back-pressures *new DNS
/// forwards only* — the non-DNS uplink and the inline fast paths are never blocked. Returns when
/// the overlay send half (`up`) is closed (the dataplane went away).
async fn up_pump(
    dev_up: Arc<AsyncTunTransport>,
    up: OverlayToDataplane,
    dns_view_rx: watch::Receiver<Arc<DnsView>>,
    dns_channel: Channel,
    dns_tcp_tx: netstack::WakingPipeSender,
) {
    // In-flight MagicDNS forward tasks. The slow `Decision::Forward` overlay round-trip
    // (bounded only by a ~5s timeout) is SPAWNED here rather than awaited inline, so one
    // slow/hung upstream never head-of-line-blocks the ENTIRE TUN uplink (all application
    // traffic, not just DNS). Mirrors the netstack serve loop's `JoinSet`
    // (`magic_dns.rs:577,614-632`): spawn each forward, reap with `try_join_next`.
    //
    // CONCURRENCY BOUND: a `JoinSet` reaped with `try_join_next` matches `magic_dns.rs`
    // for consistency (the pump owns the set across loop iterations, so no separate
    // semaphore is needed). To avoid trading HOL-blocking for unbounded task growth under a
    // DNS flood, in-flight forwards are capped at `MAX_INFLIGHT_FORWARDS`: at the cap we
    // synchronously reap one completed forward (`join_next`) before spawning the next.
    // Worst case is one forward's latency of back-pressure on *new DNS forwards only* — the
    // non-DNS uplink and the authoritative/no-intercept fast paths are never blocked.
    const MAX_INFLIGHT_FORWARDS: usize = 256;
    let mut forwards: JoinSet<()> = JoinSet::new();
    loop {
        // Drain the (non-`Send`) recv iterator into an owned batch first, so no part of it
        // is held across the intercept's `await` (the iterator is not `Send`; `PacketMut`
        // is). Then process the batch, peeling off MagicDNS queries.
        let batch: Vec<_> = dev_up.recv().await.into_iter().collect();
        for pkt in batch {
            match pkt {
                Ok(p) => {
                    // Peel off quad-100/UDP/53 DNS queries and answer them in-process: an
                    // authoritative reply is written straight back into the TUN via `dev_up`
                    // (no overlay egress, no host socket) INLINE; a Forward (recursive /
                    // split-DNS) is SPAWNED so its overlay round-trip never blocks the pump.
                    // Everything else forwards to the overlay unchanged. The view is read
                    // fresh per packet (mirrors the netstack serve loop); the borrow guard
                    // is dropped at the end of this statement, never held across an `await`.
                    let plan = plan_intercept(&dns_view_rx.borrow(), p.as_ref());
                    match plan {
                        Intercept::NotIntercepted => {
                            if up.send(vec![p]).is_err() {
                                return;
                            }
                        }
                        // Malformed query: consumed but dropped silently; never forward to
                        // the overlay.
                        Intercept::Dropped => {}
                        // Quad-100, but not DNS. The service IP is ours; absorb it here so
                        // it never reaches the overlay router, where a selected exit node's
                        // `0.0.0.0/0` would match it and encrypt it to that peer. A TCP
                        // segment to an unserved port is answered with a RST inline so the
                        // host fails fast instead of retransmitting its SYN.
                        Intercept::Absorbed { reset } => {
                            if let Some(reset) = reset {
                                send_local_reply(&dev_up, reset, "service ip tcp reset").await;
                            }
                        }
                        // DNS over TCP: hand the segment to the service netstack, which owns the
                        // TCP state machine for `100.100.100.100:53`. Its replies come back out of
                        // that netstack's downlink and are written into the TUN there, so nothing
                        // is written back here. Never forwarded to the overlay.
                        Intercept::DnsStream => {
                            dns_tcp_tx.send_async(p.as_ref()).await;
                        }
                        // Authoritative reply (fast path): write it back into the TUN inline.
                        Intercept::Reply { response, src } => {
                            send_dns_reply(&dev_up, src, &response).await;
                        }
                        // Spawn the slow overlay round-trip; it writes the reply (or the
                        // servfail fallback) back into the TUN when it completes.
                        Intercept::Forward {
                            plan,
                            query,
                            servfail,
                            retry,
                            src,
                        } => {
                            // Bound in-flight forwards: reap one completed task at the cap
                            // before spawning, so a DNS flood can't grow tasks without
                            // limit. This back-pressures *new DNS forwards only*, never the
                            // non-DNS uplink or the inline fast paths.
                            if forwards.len() >= MAX_INFLIGHT_FORWARDS {
                                // Reap exactly one completed forward; the join result is
                                // intentionally discarded (the task is `()` and logs its
                                // own send failures).
                                drop(forwards.join_next().await);
                            }
                            forwards.spawn(run_forward(
                                dev_up.clone(),
                                dns_channel.clone(),
                                plan,
                                query,
                                servfail,
                                retry,
                                src,
                            ));
                        }
                    }
                }
                Err(e) => tracing::warn!(error = %e, "tun recv error"),
            }
        }
        // Reap finished forward tasks without blocking (mirrors `magic_dns.rs:632`).
        while forwards.try_join_next().is_some() {}
    }
}

async fn run_forward(
    device: Arc<AsyncTunTransport>,
    channel: Channel,
    plan: RecursivePlan,
    query: Vec<u8>,
    servfail: Vec<u8>,
    retry: TcpRetry,
    src: SocketAddr,
) {
    let response = match plan {
        RecursivePlan::Udp(ups) => {
            forward_query(
                &channel,
                &ups,
                &query,
                servfail,
                ClientTransport::Udp,
                retry,
            )
            .await
        }
        RecursivePlan::Doh(addr) => {
            crate::peerapi_doh::forward_doh(&channel, addr, &query, servfail, ClientTransport::Udp)
                .await
        }
    };
    send_local_reply(
        &device,
        build_dns_response(src, &response),
        "magic dns tun forwarded reply",
    )
    .await;
}

/// Per-direction TCP buffer for the service netstack's sockets.
///
/// The netstack allocates one buffer of this size for rx and another for tx on **every** TCP socket
/// it creates, eagerly (there is no window auto-tuning — see
/// [`Config::tcp_buffer_size`](netstack::netcore::Config::tcp_buffer_size)). The workspace default
/// is 256 KiB, sized for bulk application flows; the only thing this netstack ever carries is a DNS
/// message, which a `u16` length prefix caps at 64 KiB and which is in practice a few hundred bytes.
/// 16 KiB keeps a stalled connection's footprint at ~32 KiB instead of ~512 KiB, and cannot throttle
/// anything: a DNS exchange is one round trip, not a bandwidth-delay product.
const DNS_TCP_BUFFER: usize = 16 * 1024;

/// Accept-backlog for the service netstack's DNS listener.
///
/// Each queued half-open connection still pins two [`DNS_TCP_BUFFER`]-sized buffers, so the bound
/// is what stops
/// a SYN flood aimed at `100.100.100.100:53` — a *local* one, since only this host can reach the
/// service IP — from growing the socket set. The clients are this host's own stub resolvers, so
/// the queue never needs to be deep; the workspace default of 128 is sized for a public listener.
const DNS_TCP_BACKLOG: usize = 16;

/// Stand up the netstack that terminates quad-100 TCP, and start the DNS-over-TCP server on it.
///
/// TUN mode has no application netstack — that is the whole point of the mode — so a TCP connection
/// to `100.100.100.100:53` has nothing to terminate it, and before this every such segment was
/// answered with a RST. Upstream has a netstack in both modes and serves that port from it
/// (`acceptTCP`'s `hittingDNS` case, wgengine/netstack/netstack.go @
/// `9ea7cba44591e0cd840c6c94d23274dd222059bf`), so this puts one back — a small, dedicated stack
/// that owns exactly one address and one listener:
///
/// - packets in: the UP pump injects quad-100 TCP/53 segments into the returned pipe sender;
/// - packets out: this stack's downlink is written straight back into the TUN, never to the overlay;
/// - queries: [`dns_over_tcp::serve`] answers them through the same [`DnsView`] the UDP responder
///   uses, forwarding (when it must) over `forward_channel`, the OVERLAY netstack — anti-leak, a
///   host socket is never involved.
///
/// It is deliberately not the forwarder netstack: that one has any-IP acceptance on and its
/// downlink goes to the dataplane, which would put the node's own service-IP traffic on the wire.
///
/// Fail-safe rather than fail-closed, because there is nothing here to leak: if the listener cannot
/// be bound the server is not started, and the stack — which still owns `100.100.100.100` — resets
/// the connection exactly as the old code did.
async fn spawn_dns_tcp_service(
    joinset: &mut JoinSet<()>,
    device: Arc<AsyncTunTransport>,
    mtu: u16,
    dns_view_rx: watch::Receiver<Arc<DnsView>>,
    forward_channel: Channel,
) -> netstack::WakingPipeSender {
    let (up_tx, mut down_rx) =
        spawn_dns_tcp_netstack(joinset, mtu, dns_view_rx, forward_channel).await;

    // Everything this stack emits is addressed to the host that opened the connection, one hop away
    // across the TUN. Write it there — never to the overlay.
    joinset.spawn(async move {
        while let Some(buf) = down_rx.recv_async().await {
            send_local_reply(&device, buf.to_vec(), "magic dns tcp reply").await;
        }
    });

    up_tx
}

/// The half of [`spawn_dns_tcp_service`] that has no TUN in it: build the stack, give it the
/// service IP, start the server, and hand both ends of its packet pipe back.
///
/// With the view's [`DnsView::enable_ipv6`] (`Config::enable_ipv6`) the stack also owns
/// `fd7a:115c:a1e0::53` and serves DNS over TCP on its port 53 too (Go's netstack serves both
/// service IPs). The gate is read from `dns_view_rx`, the same view the UP pump hands
/// [`plan_intercept`], so the listener and the packet dispatch cannot disagree about it; the actor
/// seeds that view from `Env::enable_ipv6` and every rebuild keeps it.
///
/// Split out so the whole thing — address assignment, listener, TCP termination, the DNS-over-TCP
/// framing and the responder behind it — is exercisable by feeding raw IP packets in one end and
/// reading raw IP packets out the other, which is exactly what the UP pump and the TUN do to it.
async fn spawn_dns_tcp_netstack(
    joinset: &mut JoinSet<()>,
    mtu: u16,
    dns_view_rx: watch::Receiver<Arc<DnsView>>,
    forward_channel: Channel,
) -> (netstack::WakingPipeSender, netstack::WakingPipeReceiver) {
    let serve_ipv6 = dns_view_rx.borrow().enable_ipv6;
    let config = netstack::netcore::Config {
        // Match the TUN's MTU so the MSS this stack advertises fits the interface the segments
        // actually traverse.
        mtu: usize::from(mtu),
        tcp_buffer_size: DNS_TCP_BUFFER,
        tcp_listen_backlog: DNS_TCP_BACKLOG,
        ..Default::default()
    };
    let (
        mut netstack,
        netstack::WakingPipe {
            rx: down_rx,
            tx: up_tx,
        },
    ) = netstack::piped(config);
    let channel = netstack.command_channel();

    joinset.spawn(async move {
        netstack.run_tokio().await;
        tracing::warn!("magic dns tcp netstack stopped!");
    });

    // Assign the service IP before any segment is pumped in: a stack with no address drops what it
    // cannot claim, and the run loop is already up so this round-trips.
    let mut service_ips = vec![IpAddr::V4(MAGIC_DNS_IP)];
    if serve_ipv6 {
        service_ips.push(IpAddr::V6(MAGIC_DNS_IP_V6));
    }
    if let Err(e) = channel.set_ips(service_ips.iter().copied()).await {
        tracing::error!(error = %e, "magic dns tcp netstack address assignment failed; dns over tcp inert");
        return (up_tx, down_rx);
    }

    // Bind here rather than inside the server task so the listener exists before the pump can hand
    // this stack its first SYN. One listener, and one server, per service IP.
    for ip in service_ips {
        let addr = SocketAddr::new(ip, MAGIC_DNS_PORT);
        match channel.tcp_listen(addr).await {
            Ok(listener) => {
                joinset.spawn(crate::dns_over_tcp::serve(
                    listener,
                    dns_view_rx.clone(),
                    forward_channel.clone(),
                ));
            }
            Err(e) => {
                tracing::error!(error = %e, %addr, "magic dns tcp listen failed; dns over tcp inert");
            }
        }
    }

    (up_tx, down_rx)
}

/// The MagicDNS view the actor starts with: the runtime IPv6 gate (`Env::enable_ipv6`, default
/// off) and the current accept-dns value. Control and peer updates clone and modify it, re-reading
/// accept-dns each time and keeping the IPv6 gate ([`rebuild_dns_view`]). Mirrors
/// `MagicDnsActor::on_start`. No query is served before the first `StateUpdate`, but the IPv6 gate
/// set here is the one the UP pump and the service netstack's IPv6 listener keep for the device's
/// life.
fn initial_dns_view(env: &Env) -> DnsView {
    DnsView {
        enable_ipv6: env.enable_ipv6,
        accept_dns: env.accept_dns(),
        ..DnsView::default()
    }
}

impl kameo::Actor for TunActor {
    type Args = (
        Env,
        ts_control::TunConfig,
        OverlayToDataplane,
        OverlayFromDataplane,
        // The overlay netstack `Channel` (the forwarder netstack's, reused) used by
        // `plan_intercept`/`run_forward` to forward recursive / split-DNS queries over the overlay.
        Channel,
    );
    type Error = Error;

    async fn on_start(
        (env, tun_config, overlay_to_dataplane, overlay_from_dataplane, channel): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        // We need the tailnet /32 prefix to build the device, which control only assigns at
        // runtime. Subscribe and build the device lazily on the first StateUpdate carrying a node.
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        // Also track peer state so the in-datapath MagicDNS responder can resolve peer names
        // authoritatively — mirrors `MagicDnsActor`'s `PeerState` subscription.
        env.subscribe::<Arc<PeerState>>(&slf).await?;

        let (dns_view, _) = watch::channel(Arc::new(initial_dns_view(&env)));

        Ok(Self {
            _joinset: JoinSet::new(),
            env,
            tun_config,
            overlay_to_dataplane: Some(overlay_to_dataplane),
            overlay_from_dataplane: Some(overlay_from_dataplane),
            host_guard: None,
            peers: None,
            self_node: None,
            if_name: None,
            last_magic_dns: false,
            dns_view,
            channel,
        })
    }
}

impl Message<Arc<ts_control::StateUpdate>> for TunActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        // Refresh the MagicDNS view from this control update (DNS config + self node), preserving
        // the peer db and the IPv6 gate. Read by the UP pump's in-datapath responder. Done on EVERY
        // update, including ones with no node (so a DNS-config-only update still lands). The exit
        // node is re-resolved against the (preserved) peer db so `exit_doh` tracks the active exit.
        let env = &self.env;
        self.dns_view.send_modify(|view| {
            *view = Arc::new(rebuild_dns_view(env, &msg, view));
        });

        let Some(self_node) = &msg.node else {
            return;
        };

        // Build the device exactly once: the first StateUpdate with a node `.take()`s the overlay
        // halves; subsequent updates find them gone and short-circuit.
        let (Some(up), Some(down)) = (
            self.overlay_to_dataplane.take(),
            self.overlay_from_dataplane.take(),
        ) else {
            return;
        };

        let device_config =
            tun_config_from_control(&self.tun_config, self_node.tailnet_address.ipv4);

        // FAIL-CLOSED, no silent fallback: a message handler cannot return `Result` to propagate a
        // device-creation failure back to `Runtime::spawn`, and the device cannot be created
        // eagerly at spawn time (the tailnet prefix is unknown until this first StateUpdate). So on
        // failure we log a single clear error line and leave the actor up but idle — no packets
        // flow (no leak), and we never fall back to a netstack or a direct dial.
        let device = match AsyncTunTransport::new(&device_config) {
            Ok(d) => Arc::new(d),
            Err(e) => {
                tracing::error!(error = %e, "TUN device creation failed; no overlay data path (fail-closed)");
                return;
            }
        };

        let if_name = device.name();

        // FAIL-CLOSED host integration: program routes/DNS before any packet flows. If host
        // programming is unsupported or fails, tear down and stay idle — never pump on an
        // unrouted TUN (a half-configured host could leak or black-hole). `apply_*`/`teardown` are
        // synchronous (they shell out via `std::process`); called directly here rather than via
        // `block_in_place` because the commands are fast (device creation above is likewise
        // effectively blocking) and `block_in_place` would panic under a current-thread runtime.
        let mut host = match ts_host_net::host_net() {
            Ok(h) => h,
            Err(e) => {
                tracing::error!(error = %e, "host net unsupported; TUN idle (fail-closed)");
                return;
            }
        };
        // Whether MagicDNS is enabled AND accepted drives both the `100.100.100.100/32` route (so
        // quad-100 queries enter the TUN) and pointing the host resolver at the MagicDNS IP. With
        // `--accept-dns` off, the node ignores the tailnet DNS config: neither is programmed (the
        // responder would `REFUSED` every query anyway), mirroring Go's empty-config behavior.
        let accept_dns = self.env.accept_dns();
        let magic_dns = accept_dns && msg.dns_config.as_ref().is_some_and(|d| d.magic_dns);

        // Host-route gating read LIVE from `Env` (not a frozen spawn-time snapshot): subnet routes
        // are gated on `--accept-routes`, and the host `/0` comes only from the selected exit peer.
        // The exit-node selector is resolved against the live peer set to a stable id, exactly as
        // the route updater does (`route_updater.rs:219-222`) and the `build_dns_view`/`PeerState`
        // exit_doh resolution above — so the host FIB picks the SAME exit peer as the overlay route
        // table + source filter (anti-leak coupling). `None` (no exit node, or an unmatched
        // selector) ⇒ no peer receives a host `/0` (fail-closed).
        let accept_routes = self.env.accept_routes();
        let exit_id = self.env.exit_node().as_ref().and_then(|sel| {
            self.peers
                .as_ref()
                .and_then(|peers| sel.resolve(peers.peers().values()))
        });
        // One `/10` instead of per-peer `/32`s: control's attribute, else the platform default
        // (macOS/Android look for another interface already using the CGNAT range). Go
        // `shouldUseOneCGNATRoute`. The interface probe is deliberately not cached: it runs once
        // per host-FIB apply, which is a peer/netmap change, and a stale answer would outlive the
        // interface that justified it.
        let one_cgnat_route = one_cgnat_route_for(self_node, &if_name);
        let routes = host_routes_from_node(
            self_node,
            self.peers.as_deref(),
            if_name.clone(),
            accept_routes,
            exit_id.as_ref(),
            magic_dns,
            one_cgnat_route,
        );
        if let Err(e) = host.apply_routes(&routes) {
            tracing::error!(error = %e, "host route programming failed; TUN idle (fail-closed)");
            host.teardown();
            return; // device drops here -> interface torn down; overlay halves already taken -> idle.
        }
        // Store the bits the `PeerState` re-apply path needs to rebuild the route set without a
        // fresh `StateUpdate`: the self node, the (stable) interface name, and the MagicDNS bool.
        self.self_node = Some(Arc::new(self_node.clone()));
        self.if_name = Some(if_name.clone());
        self.last_magic_dns = magic_dns;
        if let Err(e) = host.apply_dns(&host_dns_from_dns_config(
            msg.dns_config.as_ref(),
            if_name,
            accept_dns,
        )) {
            // Best-effort: routes are already up. With MagicDNS on, the resolver now points at
            // `100.100.100.100` (intercepted in the UP pump below); with it off, nameservers are
            // empty (no-op).
            tracing::warn!(error = %e, "host dns programming failed (continuing; routes are up)");
        }
        self.host_guard = Some(HostGuard(host));

        // UP: device -> {in-datapath MagicDNS responder | dataplane}.
        let dev_up = device.clone();
        let dns_view_rx = self.dns_view.subscribe();
        // The overlay `Channel` used by the MagicDNS responder to forward recursive / split-DNS
        // queries (the forwarder netstack's; egresses over the overlay — anti-leak).
        let dns_channel = self.channel.clone();
        // Stand up the service netstack that terminates quad-100 TCP/53 (DNS over TCP), and take
        // the pipe the UP pump injects those segments into. Built before the pump is spawned so the
        // listener is already accepting when the first SYN arrives.
        let dns_tcp_tx = spawn_dns_tcp_service(
            &mut self._joinset,
            device.clone(),
            device_config.mtu.get(),
            self.dns_view.subscribe(),
            dns_channel.clone(),
        )
        .await;
        self._joinset
            .spawn(up_pump(dev_up, up, dns_view_rx, dns_channel, dns_tcp_tx));

        // DOWN: dataplane -> device.
        let dev_down = device.clone();
        let mut down = down;
        self._joinset.spawn(async move {
            while let Some(bufs) = down.recv().await {
                if let Err(e) = dev_down.send(bufs).await {
                    tracing::warn!(error = %e, "tun send error");
                }
            }

            tracing::warn!("tun downlink shut down!");
        });

        tracing::debug!(prefix = ?self_node.tailnet_address.ipv4, "TUN device created");
    }
}

impl Message<Arc<PeerState>> for TunActor {
    type Reply = ();

    async fn handle(&mut self, state: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        // Store the latest peer db so the host-FIB peer-route fold can be (re)computed: on the next
        // device build (if the device isn't up yet) and on this re-apply path (if it is).
        self.peers = Some(state.peers.clone());

        // Resolve the configured exit node to a stable id ONCE against this peer set, reused for both
        // the `exit_doh` (MagicDNS) and the host `/0` (route fold) below so they can't disagree within
        // one handler — mirroring `route_updater.rs:219-222`'s single per-rebuild resolution. The
        // netstack path learns the active exit node from a separate route-updater-published
        // `ActiveExitNode` message; the TunActor has no such subscription, so it resolves the selector
        // against the peer db here (and on every StateUpdate). Fail-closed `None` if unmatched.
        let exit_id = self
            .env
            .exit_node()
            .as_ref()
            .and_then(|sel| sel.resolve(state.peers.peers().values()));

        // Feed the peer database into the MagicDNS view so the in-datapath responder resolves peer
        // names authoritatively. Mirrors `MagicDnsActor`'s `PeerState` handler. `exit_doh` is the
        // resolved exit peer's peerAPI DoH endpoint (fail-closed `None` if it can't proxy DNS).
        let exit_doh = exit_id.as_ref().and_then(|id| {
            state
                .peers
                .peers()
                .values()
                .find(|peer| &peer.stable_id == id)
                .and_then(|n| n.peerapi_doh_addr())
        });
        // Re-read the live accept-dns cell on this rebuild (it is runtime-settable): a
        // `Device::set_accept_dns` republish lands here, re-applying the in-datapath `decide` gate.
        let accept_dns = self.env.accept_dns();
        self.dns_view.send_modify(|view| {
            let mut next = (**view).clone();
            next.peers = Some(state.peers.clone());
            next.exit_doh = exit_doh;
            next.accept_dns = accept_dns;
            *view = Arc::new(next);
        });

        // Re-steer the host FIB to reflect the new peer set / a runtime accept-routes / exit-node
        // toggle (closes the host-FIB re-steer follow-up). Only when the device is already built —
        // before that, the build path will fold the now-stored peers itself. `set_accept_routes` /
        // `set_exit_node` re-broadcast `Arc<PeerState>` (via `RepublishState`), so a runtime toggle
        // lands here too, re-applying with the live `accept_routes`/`exit_id`.
        if let (Some(guard), Some(self_node), Some(if_name)) = (
            self.host_guard.as_mut(),
            self.self_node.as_ref(),
            self.if_name.as_ref(),
        ) {
            // `apply_routes` is an idempotent add-new/remove-gone diff with per-call rollback, so
            // re-applying a fresh set is safe and non-flapping; re-apply under the SAME `if_name` the
            // device was built with (the host-net `debug_assert`). `accept_routes` is read live.
            //
            // The one-CGNAT decision is re-resolved on every apply rather than carried over from
            // the build path, like Go's per-reconfig `shouldUseOneCGNATRoute`: the attribute can
            // change under a new netmap, and another CGNAT interface may have come or gone since
            // the device was built.
            let one_cgnat_route = one_cgnat_route_for(self_node, if_name);
            let routes = host_routes_from_node(
                self_node,
                Some(&state.peers),
                if_name.clone(),
                self.env.accept_routes(),
                exit_id.as_ref(),
                self.last_magic_dns,
                one_cgnat_route,
            );
            if let Err(e) = guard.apply_routes(&routes) {
                // FAIL-CLOSED, exactly like the build path: drop the host guard so its `Drop`
                // reverses all host route/DNS state (no half-configured FIB can leak or black-hole);
                // the actor stays up but the TUN is now unrouted — idle. A subsequent peer/control
                // update will not re-program (the guard is gone), so this is a terminal idle, the
                // host-side analogue of the build path's `teardown(); return`.
                //
                // Unlike the build path (which returns before the pumps are spawned, so the device
                // Arc drops and the interface goes fully down), here the pump tasks keep the
                // interface UP with only its on-link self `/32`. That is still fail-closed: with
                // every peer/exit/subnet route removed from the host FIB, the OS steers no
                // peer/internet traffic into the TUN — the surviving on-link `/32` is just the
                // node's own address. Routes torn down ⟹ no leak, even though the iface lingers.
                tracing::error!(error = %e, "host route re-steer failed; tearing down host FIB (fail-closed)");
                self.host_guard = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
    use std::sync::Arc;

    use ipnet::Ipv4Net;
    use tokio::sync::watch;
    use ts_control::TunConfig;

    use super::{
        CGNAT_THRESHOLD, Intercept, MAGIC_DNS_IP, MAGIC_DNS_IP_V6, MAGIC_DNS_PORT, build_dns_view,
        cgnat_threshold, collapse_cgnat_routes, host_dns_from_dns_config, host_routes_from_node,
        initial_dns_view, one_cgnat_route_for, plan_intercept, rebuild_dns_view,
        should_use_one_cgnat_route, spawn_dns_tcp_netstack, tun_config_from_control,
    };
    use crate::{
        env::{Env, ForwarderConfig},
        magic_dns::{Decision, RecursivePlan, decide, recursive_plan},
        peer_tracker::PeerDb,
    };

    /// Build a benign [`Env`] for `build_dns_view`. Only `exit_node` matters for these tests; every
    /// other forwarding preference is a default. `exit_node` is the caller-supplied selector.
    fn test_env(exit_node: Option<ts_control::ExitNodeSelector>) -> Env {
        test_env_with(exit_node, false)
    }

    /// [`test_env`] with `enable_ipv6` chosen.
    fn test_env_with(exit_node: Option<ts_control::ExitNodeSelector>, enable_ipv6: bool) -> Env {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            ForwarderConfig {
                accept_routes: false,
                accept_dns: true,
                exit_node,
                forward_routes: Vec::new(),
                forward_tcp_ports: Vec::new(),
                forward_udp_ports: Vec::new(),
                forward_all_ports: false,
                forward_exit_egress: false,
                block_incoming: false,
                exit_proxy: None,
                exit_node_dns: None,
                peerapi_port: None,
                taildrop_dir: None,
                enable_ipv6,
                wireguard_listen_port: None,
                network_monitor: false,
                port_mapper: None,
                persistent_keepalive_interval: None,
                ingress_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            },
        )
    }

    /// A peer node that advertises a peerAPI DoH endpoint (so [`Node::peerapi_doh_addr`] is `Some`):
    /// `peerapi_port` set and `peerapi_dns_proxy` true. Stable id / address are caller-supplied so a
    /// selector can target it.
    fn exit_peer(stable_id: &str, ipv4: &str, peerapi_port: u16) -> ts_control::Node {
        use ts_control::{Node, StableNodeId, TailnetAddress};
        Node {
            id: 2,
            user_id: 0,
            stable_id: StableNodeId(stable_id.to_string()),
            hostname: stable_id.to_string(),
            tailnet: Some("ts.net".to_string()),
            tags: vec![],
            addresses: vec![
                format!("{ipv4}/32").parse().unwrap(),
                "fd7a::2/128".parse().unwrap(),
            ],
            tailnet_address: TailnetAddress {
                ipv4: format!("{ipv4}/32").parse().unwrap(),
                ipv6: "fd7a::2/128".parse().unwrap(),
            },
            node_key: [1u8; 32].into(),
            node_key_expiry: None,
            expired: false,
            key_signature: vec![],
            machine_key: None,
            disco_key: None,
            accepted_routes: vec!["0.0.0.0/0".parse().unwrap()],
            underlay_addresses: vec![],
            derp_region: None,
            cap: Default::default(),
            cap_map: Default::default(),
            peerapi_port: Some(peerapi_port),
            peerapi_dns_proxy: true,
            is_wireguard_only: false,
            exit_node_dns_resolvers: vec![],
            stable_tailnet_id: None,
            peer_relay: false,
            ssh_host_keys: vec![],
            service_vips: Default::default(),
            unsigned_peer_api_only: false,
            online: None,
            last_seen: None,
        }
    }

    /// A `PeerDb` containing exactly the given exit peer.
    fn peer_db_with(peer: &ts_control::Node) -> Arc<PeerDb> {
        let mut db = PeerDb::default();
        db.upsert(peer);
        Arc::new(db)
    }

    /// A UDP global resolver, for building a recursive-forward query in [`forward_decision`].
    fn udp_resolver(addr: &str) -> ts_control::DnsResolver {
        ts_control::DnsResolver {
            transport: ts_control::ResolverTransport::Udp(addr.parse().unwrap()),
            use_with_exit_node: false,
        }
    }

    /// Build a DNS A query for `labels` (mirrors `magic_dns::tests::build_query`).
    fn build_query(id: u16, labels: &[&str]) -> Vec<u8> {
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
        buf.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
        buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
        buf
    }

    /// [`build_query`] plus an EDNS(0) OPT record advertising `udp_size` bytes, in the only shape
    /// Go's `findOPTRecord` accepts: last record in the message, root NAME, version 0, no options.
    fn build_edns_query(id: u16, labels: &[&str], udp_size: u16) -> Vec<u8> {
        let mut buf = build_query(id, labels);
        buf[11] = 1; // ARCOUNT = 1
        buf.push(0); // NAME: root
        buf.extend_from_slice(&41u16.to_be_bytes()); // TYPE: OPT
        buf.extend_from_slice(&udp_size.to_be_bytes()); // CLASS: requestor's UDP payload size
        buf.extend_from_slice(&0u32.to_be_bytes()); // TTL: extended rcode + version + flags
        buf.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH: no options
        buf
    }

    /// A plain tailnet peer: its own host `/32` at `ipv4`, plus any `subnets` it advertises
    /// (e.g. a `/24`). No peerAPI / exit-node attributes — used to exercise the host-FIB peer fold
    /// in [`host_routes_from_node`] (the peer's `/32` is always installed; subnets gate on
    /// `accept_routes`; the peer gets a `/0` only when selected as the exit). `stable_id` is
    /// caller-supplied so a selector can target it as the exit node.
    fn tailnet_peer(stable_id: &str, id: u32, ipv4: &str, subnets: &[&str]) -> ts_control::Node {
        use ts_control::{Node, StableNodeId, TailnetAddress};
        let mut accepted_routes: Vec<ipnet::IpNet> =
            vec![format!("{ipv4}/32").parse::<ipnet::IpNet>().unwrap()];
        for s in subnets {
            accepted_routes.push(s.parse().unwrap());
        }
        Node {
            id: id as i64,
            user_id: 0,
            stable_id: StableNodeId(stable_id.to_string()),
            hostname: stable_id.to_string(),
            tailnet: Some("ts.net".to_string()),
            tags: vec![],
            addresses: vec![
                format!("{ipv4}/32").parse().unwrap(),
                // `:x` so an `id` past 0xffff still spells a valid v6 group (the CGNAT-threshold
                // test builds ten thousand peers).
                format!("fd7a::{id:x}/128").parse().unwrap(),
            ],
            tailnet_address: TailnetAddress {
                ipv4: format!("{ipv4}/32").parse().unwrap(),
                ipv6: format!("fd7a::{id:x}/128").parse().unwrap(),
            },
            node_key: [id as u8; 32].into(),
            node_key_expiry: None,
            expired: false,
            key_signature: vec![],
            machine_key: None,
            disco_key: None,
            accepted_routes,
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
            online: None,
            last_seen: None,
        }
    }

    /// A `PeerDb` containing the given peers.
    fn peer_db_from(peers: &[&ts_control::Node]) -> PeerDb {
        let mut db = PeerDb::default();
        for p in peers {
            db.upsert(p);
        }
        db
    }

    fn prefix() -> Ipv4Net {
        Ipv4Net::new(Ipv4Addr::new(100, 64, 0, 1), 32).unwrap()
    }

    /// A self-node fixture: own host `/32`, an advertised subnet `/24`, and the exit-node default
    /// route `/0` — plus a v6 prefix to prove the v4-only filter drops it. Field set mirrors
    /// `route_updater::tests::split_router_node`.
    fn fixture_node() -> ts_control::Node {
        use ts_control::{Node, StableNodeId, TailnetAddress};
        Node {
            id: 1,
            user_id: 0,
            stable_id: StableNodeId("n1".to_string()),
            hostname: "self".to_string(),
            tailnet: Some("ts.net".to_string()),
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
            // Cross-stream coupling (S4): `Node` gains `key_signature: Vec<u8>`. Empty here so this
            // fixture compiles after S4 lands; no TKA enforcement is exercised by tun_actor tests.
            key_signature: vec![],
            machine_key: None,
            disco_key: None,
            accepted_routes: vec![
                "100.64.0.1/32".parse().unwrap(),
                "fd7a::1/128".parse().unwrap(),
                "192.168.1.0/24".parse().unwrap(),
                "0.0.0.0/0".parse().unwrap(),
            ],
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
            online: None,
            last_seen: None,
        }
    }

    /// With `accept_routes` set, the routed set carries the self node's advertised subnet `/24` but
    /// never the self `/32` (the device builder owns the on-link prefix) and never the self node's
    /// own `/0` (the host `/0` is now keyed on the selected exit PEER, not the self node — see the
    /// per-peer-`/0` tests below). This is the post-fix asymmetry fix: a self-node `/0` echo is
    /// ignored.
    #[test]
    fn host_routes_includes_self_subnet_excludes_self_and_self_default() {
        let node = fixture_node();
        // No peers, no exit node: only the self node's own non-`/0` routes contribute.
        let routes =
            host_routes_from_node(&node, None, "utun9".to_owned(), true, None, false, false);

        assert_eq!(routes.if_name, "utun9");
        assert_eq!(routes.self_v4, "100.64.0.1/32".parse::<Ipv4Net>().unwrap());
        assert!(
            routes.routed.contains(&"192.168.1.0/24".parse().unwrap()),
            "self-advertised subnet /24 must be routed when accept_routes is set"
        );
        assert!(
            !routes.routed.contains(&"0.0.0.0/0".parse().unwrap()),
            "the self node's own /0 echo must NOT be installed (host /0 is per-exit-peer)"
        );
        assert!(
            !routes.routed.contains(&"100.64.0.1/32".parse().unwrap()),
            "self /32 must never be re-routed"
        );
    }

    /// `accept_routes = false` drops advertised subnet routes (fail-closed), for both the self node
    /// and the peer fold.
    #[test]
    fn host_routes_excludes_subnet_without_accept_routes() {
        let node = fixture_node();
        let peer = tailnet_peer("p", 2, "100.64.0.2", &["10.0.0.0/24"]);
        let db = peer_db_from(&[&peer]);
        let routes = host_routes_from_node(
            &node,
            Some(&db),
            "utun9".to_owned(),
            false,
            None,
            false,
            false,
        );
        assert!(
            !routes.routed.contains(&"192.168.1.0/24".parse().unwrap()),
            "self subnet /24 must be excluded when accept_routes is false"
        );
        assert!(
            !routes.routed.contains(&"10.0.0.0/24".parse().unwrap()),
            "peer subnet /24 must be excluded when accept_routes is false"
        );
        // The peer's own host /32 is ALWAYS installed regardless of accept_routes (so the peer stays
        // reachable) — this is the core of the consumer-blocking-bug fix.
        assert!(
            routes.routed.contains(&"100.64.0.2/32".parse().unwrap()),
            "peer /32 must always be routed even with accept_routes false"
        );
    }

    /// IPv6 prefixes are dropped by construction (v4-only invariant), from both the self node and
    /// any peer.
    #[test]
    fn host_routes_drops_ipv6() {
        // `HostRoutes.routed` is `Vec<Ipv4Net>`, so v6 cannot even be represented; assert
        // behaviorally that a v6 subnet route — on the self node OR on a peer — leaves the v4-only
        // routed set unchanged.
        let baseline = host_routes_from_node(
            &fixture_node(),
            None,
            "utun9".to_owned(),
            true,
            None,
            false,
            false,
        );

        let mut node_v6 = fixture_node();
        node_v6
            .accepted_routes
            .push("2001:db8::/32".parse().unwrap());
        let routes_v6 =
            host_routes_from_node(&node_v6, None, "utun9".to_owned(), true, None, false, false);
        assert_eq!(
            routes_v6.routed, baseline.routed,
            "adding a v6 subnet to the self node must not change the v4-only routed set"
        );

        // A peer whose only routes are v6 (beyond its v4 /32) contributes only its v4 /32.
        let mut v6_peer = tailnet_peer("v6p", 3, "100.64.0.3", &[]);
        v6_peer
            .accepted_routes
            .push("2001:db8:1::/48".parse().unwrap());
        let db = peer_db_from(&[&v6_peer]);
        let routes_peer_v6 = host_routes_from_node(
            &fixture_node(),
            Some(&db),
            "utun9".to_owned(),
            true,
            None,
            false,
            false,
        );
        assert!(
            routes_peer_v6
                .routed
                .contains(&"100.64.0.3/32".parse().unwrap()),
            "the peer's v4 /32 is installed"
        );
        assert!(
            !routes_peer_v6
                .routed
                .iter()
                .any(|n| n.to_string().contains("2001")),
            "no v6 prefix can appear in the v4-only routed set"
        );
    }

    /// PEER FOLD (the core regression guard for the consumer-blocking bug + the per-peer anti-leak
    /// `/0` gate): with a self node and a `PeerDb` of multiple peers, the routed set contains EACH
    /// peer's `/32` (so the OS can route to every peer), an advertised peer subnet ONLY when
    /// `accept_routes`, the self `/32` excluded, the MagicDNS `/32` present when `magic_dns`, and a
    /// peer `/0` ONLY when that peer is the resolved `exit_id` (never otherwise).
    #[test]
    fn host_routes_folds_peer_allowed_ips_and_gates_default_on_exit() {
        use ts_control::StableNodeId;

        let node = fixture_node();
        let p1 = tailnet_peer("p1", 2, "100.64.0.2", &[]); // plain peer, /32 only
        let p2 = tailnet_peer("p2", 3, "100.64.0.3", &["10.1.0.0/24"]); // advertises a subnet
        let exit = tailnet_peer("exit", 4, "100.64.0.4", &["0.0.0.0/0"]); // advertises default
        let db = peer_db_from(&[&p1, &p2, &exit]);

        let p1_32: Ipv4Net = "100.64.0.2/32".parse().unwrap();
        let p2_32: Ipv4Net = "100.64.0.3/32".parse().unwrap();
        let exit_32: Ipv4Net = "100.64.0.4/32".parse().unwrap();
        let p2_subnet: Ipv4Net = "10.1.0.0/24".parse().unwrap();
        let default: Ipv4Net = "0.0.0.0/0".parse().unwrap();
        let magic: Ipv4Net = "100.100.100.100/32".parse().unwrap();

        // accept_routes = true, NO exit node selected, MagicDNS on.
        let routes = host_routes_from_node(
            &node,
            Some(&db),
            "utun9".to_owned(),
            true,
            None,
            true,
            false,
        );
        // Every peer's /32 is present (the bug fix: the OS now has a route to each peer).
        assert!(routes.routed.contains(&p1_32), "peer p1 /32 must be routed");
        assert!(routes.routed.contains(&p2_32), "peer p2 /32 must be routed");
        assert!(
            routes.routed.contains(&exit_32),
            "peer exit /32 must be routed"
        );
        // The advertised subnet is present because accept_routes is true.
        assert!(
            routes.routed.contains(&p2_subnet),
            "peer-advertised subnet must be routed when accept_routes is true"
        );
        // The self /32 is never re-routed.
        assert!(!routes.routed.contains(&"100.64.0.1/32".parse().unwrap()));
        // MagicDNS /32 present.
        assert!(
            routes.routed.contains(&magic),
            "MagicDNS /32 must be present when magic_dns"
        );
        // No exit selected ⇒ NO /0 at all (fail-closed; the exit peer's /0 is gated out).
        assert!(
            !routes.routed.contains(&default),
            "no /0 may appear when no exit peer is selected (anti-leak)"
        );

        // accept_routes = false ⇒ the advertised subnet drops, but every peer /32 stays.
        let no_accept = host_routes_from_node(
            &node,
            Some(&db),
            "utun9".to_owned(),
            false,
            None,
            true,
            false,
        );
        assert!(no_accept.routed.contains(&p1_32));
        assert!(no_accept.routed.contains(&p2_32));
        assert!(no_accept.routed.contains(&exit_32));
        assert!(
            !no_accept.routed.contains(&p2_subnet),
            "peer subnet must drop when accept_routes is false"
        );

        // Select `exit` as the exit node ⇒ ITS /0 (and only its) appears.
        let exit_id = StableNodeId("exit".to_owned());
        let with_exit = host_routes_from_node(
            &node,
            Some(&db),
            "utun9".to_owned(),
            true,
            Some(&exit_id),
            true,
            false,
        );
        assert!(
            with_exit.routed.contains(&default),
            "the selected exit peer's /0 must be installed"
        );
        assert!(
            with_exit.routed.contains(&exit_32),
            "the exit peer's /32 stays routed"
        );

        // Select a NON-exit-advertising peer (p1, which has no /0) as the exit ⇒ still no /0 (it
        // advertises none), proving the /0 comes strictly from the chosen peer's AllowedIPs.
        let p1_id = StableNodeId("p1".to_owned());
        let wrong_exit = host_routes_from_node(
            &node,
            Some(&db),
            "utun9".to_owned(),
            true,
            Some(&p1_id),
            true,
            false,
        );
        assert!(
            !wrong_exit.routed.contains(&default),
            "a selected peer that advertises no /0 contributes no host /0"
        );

        // The load-bearing anti-leak gate: the `/0`-advertising peer (`exit`) IS in the db, but a
        // DIFFERENT peer (`p2`) is the selected exit. `exit`'s advertised `/0` must be gated out —
        // the host default route is keyed on WHICH peer is selected, never on "some peer advertises
        // /0 and an exit is configured". A regression here would route all internet traffic through
        // a non-selected peer = a real egress leak.
        let p2_id = StableNodeId("p2".to_owned());
        let other_exit = host_routes_from_node(
            &node,
            Some(&db),
            "utun9".to_owned(),
            true,
            Some(&p2_id),
            true,
            false,
        );
        assert!(
            !other_exit.routed.contains(&default),
            "the /0 advertised by `exit` must NOT be installed when a different peer (p2) is the \
             selected exit — the default route is keyed on the selected peer only (anti-leak)"
        );
        // p2 (the selected exit) advertises no /0, so still none; its own /32 + subnet stay.
        assert!(other_exit.routed.contains(&p2_32));
        assert!(other_exit.routed.contains(&p2_subnet));
    }

    /// DEDUP: two peers advertising the SAME subnet (and a subnet also advertised by the self node)
    /// install that prefix exactly once.
    #[test]
    fn host_routes_dedups_overlapping_peer_subnets() {
        let node = fixture_node(); // advertises 192.168.1.0/24
        let a = tailnet_peer("a", 2, "100.64.0.2", &["10.9.0.0/24"]);
        let b = tailnet_peer("b", 3, "100.64.0.3", &["10.9.0.0/24", "192.168.1.0/24"]);
        let db = peer_db_from(&[&a, &b]);

        let routes = host_routes_from_node(
            &node,
            Some(&db),
            "utun9".to_owned(),
            true,
            None,
            false,
            false,
        );

        let shared: Ipv4Net = "10.9.0.0/24".parse().unwrap();
        let self_subnet: Ipv4Net = "192.168.1.0/24".parse().unwrap();
        assert_eq!(
            routes.routed.iter().filter(|n| **n == shared).count(),
            1,
            "a subnet advertised by two peers must be installed exactly once"
        );
        assert_eq!(
            routes.routed.iter().filter(|n| **n == self_subnet).count(),
            1,
            "a subnet advertised by both the self node and a peer must be installed exactly once"
        );
    }

    /// A self-node fixture carrying one of the two `one-cgnat` node attributes control sets (or
    /// neither, for `None`). The key is the whole literal including its query string.
    fn node_with_one_cgnat(one_cgnat: Option<bool>) -> ts_control::Node {
        let mut node = fixture_node();
        if let Some(v) = one_cgnat {
            let key = if v {
                "one-cgnat?v=true"
            } else {
                "one-cgnat?v=false"
            };
            node.cap_map.insert(key.to_string(), vec![]);
        }
        node
    }

    /// `n` plain tailnet peers, addressed consecutively out of the CGNAT range from `100.64.0.2`
    /// (skipping `100.64.0.1`, which the self-node fixture owns).
    fn cgnat_peers(n: u32) -> Vec<ts_control::Node> {
        let base = u32::from(Ipv4Addr::new(100, 64, 0, 2));
        (0..n)
            .map(|i| {
                let addr = Ipv4Addr::from(base + i);
                tailnet_peer(&format!("p{i}"), i + 2, &addr.to_string(), &[])
            })
            .collect()
    }

    /// [`should_use_one_cgnat_route`] for `node` on Linux, which has no automatic one-CGNAT
    /// default: control's attribute decides and nothing else. The host-route tests below route
    /// through the production decision rather than a bool picked by hand, and the probe panics,
    /// pinning that a non-preferring platform never looks at the host's interfaces.
    fn one_cgnat_route_on_linux(node: &ts_control::Node) -> bool {
        should_use_one_cgnat_route(node.one_cgnat(), "linux", || {
            panic!("linux has no automatic one-CGNAT default and must not probe interfaces")
        })
    }

    /// THE DEFAULT: with control silent, the host route set stays one `/32` per peer — a handful of
    /// peers is far below the threshold, so nothing is collapsed and no `/10` is installed.
    #[test]
    fn host_routes_keep_one_route_per_peer_when_control_is_silent() {
        let node = node_with_one_cgnat(None);
        let peers = cgnat_peers(3);
        let db = peer_db_from(&peers.iter().collect::<Vec<_>>());

        let routes = host_routes_from_node(
            &node,
            Some(&db),
            "utun9".to_owned(),
            true,
            None,
            true,
            one_cgnat_route_on_linux(&node),
        );

        let cgnat: Ipv4Net = "100.64.0.0/10".parse().unwrap();
        assert!(
            !routes.routed.contains(&cgnat),
            "three peers is nowhere near the threshold: no /10 may appear"
        );
        for peer in &peers {
            assert!(
                routes.routed.contains(&peer.tailnet_address.ipv4),
                "every peer keeps its own /32 below the threshold"
            );
        }
    }

    /// Control silent is NOT simply "fall through to the ceiling". Upstream answers the
    /// no-attribute case from the platform (`shouldUseOneCGNATRoute`): on macOS, where the route
    /// set is pushed through a network extension that has to be updated whenever it changes, the
    /// single stable `/10` is preferred as soon as nothing else on the host uses CGNAT space — so
    /// three peers collapse, where the same three peers stay per-peer on Linux.
    ///
    /// Before this was ported, a silent control meant the ceiling and nothing else on every
    /// platform, so a macOS node installed one `/32` per peer at every count below 10000 — the
    /// configuration churn Go's comment cites as the reason for the gate.
    #[test]
    fn host_routes_collapse_when_the_platform_prefers_one_cgnat_and_control_is_silent() {
        let node = node_with_one_cgnat(None);
        let peers = cgnat_peers(3);
        let db = peer_db_from(&peers.iter().collect::<Vec<_>>());

        // A preferring platform, and no other interface overlapping 100.64.0.0/10.
        let one_cgnat_route = should_use_one_cgnat_route(node.one_cgnat(), "macos", || Ok(false));
        assert!(
            one_cgnat_route,
            "control silent on a preferring platform with CGNAT space free: take the /10"
        );

        let routes = host_routes_from_node(
            &node,
            Some(&db),
            "utun9".to_owned(),
            true,
            None,
            true,
            one_cgnat_route,
        );
        assert!(
            routes.routed.contains(&"100.64.0.0/10".parse().unwrap()),
            "three peers is more than a threshold of one: the /10 replaces their /32s"
        );
        for peer in &peers {
            assert!(
                !routes.routed.contains(&peer.tailnet_address.ipv4),
                "no peer /32 survives beside the /10"
            );
        }
        assert!(
            routes
                .routed
                .contains(&"100.100.100.100/32".parse().unwrap()),
            "the MagicDNS /32 still survives the collapse"
        );
    }

    /// `one-cgnat?v=true` forces the collapse whatever the peer count: the peer `/32`s become the
    /// single `100.64.0.0/10`.
    ///
    /// The load-bearing negatives are the routes that are NOT peer CGNAT host routes and must
    /// survive the fold untouched — the MagicDNS `/32` and the self `/32` (both routed-to-self,
    /// and the self `/32` is never installed at all), an advertised subnet route (not a CGNAT
    /// prefix, so the `/10` does not cover it) and the selected exit peer's `/0`.
    #[test]
    fn host_routes_collapse_to_one_cgnat_when_control_asks() {
        use ts_control::StableNodeId;

        let node = node_with_one_cgnat(Some(true));
        let p1 = tailnet_peer("p1", 2, "100.64.0.2", &[]);
        let p2 = tailnet_peer("p2", 3, "100.64.0.3", &["10.1.0.0/24"]);
        let exit = tailnet_peer("exit", 4, "100.64.0.4", &["0.0.0.0/0"]);
        let db = peer_db_from(&[&p1, &p2, &exit]);
        let exit_id = StableNodeId("exit".to_owned());

        let routes = host_routes_from_node(
            &node,
            Some(&db),
            "utun9".to_owned(),
            true,
            Some(&exit_id),
            true,
            one_cgnat_route_on_linux(&node),
        );

        let cgnat: Ipv4Net = "100.64.0.0/10".parse().unwrap();
        assert_eq!(
            routes.routed.iter().filter(|n| **n == cgnat).count(),
            1,
            "the collapsed /10 is installed exactly once"
        );
        for peer_32 in ["100.64.0.2/32", "100.64.0.3/32", "100.64.0.4/32"] {
            assert!(
                !routes.routed.contains(&peer_32.parse().unwrap()),
                "{peer_32} must be folded into the /10, not installed beside it"
            );
        }
        // Routed-to-self: never folded. The MagicDNS /32 sits inside 100.64.0.0/10 but is this
        // node's own service IP, and the self /32 is owned by the device builder.
        assert!(
            routes
                .routed
                .contains(&"100.100.100.100/32".parse().unwrap()),
            "the MagicDNS /32 must survive the collapse as a distinct route"
        );
        assert!(
            !routes.routed.contains(&"100.64.0.1/32".parse().unwrap()),
            "the self /32 is still never re-routed"
        );
        assert_eq!(
            routes.self_v4,
            "100.64.0.1/32".parse::<Ipv4Net>().unwrap(),
            "the on-link self prefix is untouched by the collapse"
        );
        // Not CGNAT prefixes: the collapse must not drop them.
        assert!(
            routes.routed.contains(&"10.1.0.0/24".parse().unwrap()),
            "a peer's advertised subnet route is not part of the collapse"
        );
        assert!(
            routes.routed.contains(&"192.168.1.0/24".parse().unwrap()),
            "the self node's advertised subnet route is not part of the collapse"
        );
        assert!(
            routes.routed.contains(&"0.0.0.0/0".parse().unwrap()),
            "the selected exit peer's /0 is not part of the collapse"
        );
    }

    /// `one-cgnat?v=true` lowers the threshold to one rather than collapsing unconditionally
    /// (Go's `cgnatThreshold()` returns `1`), so a tailnet with a single peer still gets that
    /// peer's `/32` — there is nothing for a `/10` to save.
    #[test]
    fn host_routes_one_cgnat_leaves_a_single_peer_route_alone() {
        let node = node_with_one_cgnat(Some(true));
        let peer = tailnet_peer("p1", 2, "100.64.0.2", &[]);
        let db = peer_db_from(&[&peer]);

        let routes = host_routes_from_node(
            &node,
            Some(&db),
            "utun9".to_owned(),
            true,
            None,
            true,
            one_cgnat_route_on_linux(&node),
        );

        assert!(
            routes.routed.contains(&"100.64.0.2/32".parse().unwrap()),
            "one peer is not MORE than a threshold of one: its /32 stays"
        );
        assert!(
            !routes.routed.contains(&"100.64.0.0/10".parse().unwrap()),
            "nothing to collapse, so no /10"
        );
    }

    /// THE CEILING, and what `one-cgnat?v=false` does NOT buy. Above `CGNAT_THRESHOLD` CGNAT peer
    /// routes the set collapses on its own, and it does so **whether or not control sent the
    /// disabling attribute**: Go carries the attribute into the route manager as the plain bool
    /// `TailnetConfig.OneCGNAT`, and `cgnatThreshold()` then chooses between `1` and `10_000` —
    /// there is no branch in which the ceiling is skipped.
    ///
    /// This is the test that would fail before the fix: `one-cgnat?v=false` used to map to a
    /// threshold of `usize::MAX`, so a tailnet of 10001 peers programmed 10001 host routes on
    /// control's say-so — the unbounded per-peer route table the ceiling exists to prevent.
    #[test]
    fn host_routes_collapse_above_the_threshold_even_when_control_disables_one_cgnat() {
        let peers = cgnat_peers(CGNAT_THRESHOLD as u32 + 1);
        let db = peer_db_from(&peers.iter().collect::<Vec<_>>());
        let cgnat: Ipv4Net = "100.64.0.0/10".parse().unwrap();

        for one_cgnat in [None, Some(false)] {
            let node = node_with_one_cgnat(one_cgnat);
            let routes = host_routes_from_node(
                &node,
                Some(&db),
                "utun9".to_owned(),
                true,
                None,
                true,
                one_cgnat_route_on_linux(&node),
            );
            assert!(
                routes.routed.contains(&cgnat),
                "more than {CGNAT_THRESHOLD} peer routes collapse into the /10 \
                 (one-cgnat {one_cgnat:?})"
            );
            assert!(
                !routes.routed.contains(&"100.64.0.2/32".parse().unwrap()),
                "no peer /32 survives the collapse (one-cgnat {one_cgnat:?})"
            );
            assert!(
                routes.routed.len() < peers.len(),
                "the whole point of the ceiling is a bounded route set, got {} entries \
                 (one-cgnat {one_cgnat:?})",
                routes.routed.len()
            );
            assert!(
                routes
                    .routed
                    .contains(&"100.100.100.100/32".parse().unwrap()),
                "the MagicDNS /32 survives the collapse too (one-cgnat {one_cgnat:?})"
            );
        }
    }

    /// `one-cgnat?v=false` is not inert: BELOW the ceiling it is what keeps a platform that would
    /// otherwise prefer the coarse route (macOS) on one `/32` per peer. That is the whole of the
    /// disabling attribute's job — declining the forced collapse, not lifting the ceiling.
    #[test]
    fn one_cgnat_disable_still_refuses_the_forced_collapse_below_the_ceiling() {
        let node = node_with_one_cgnat(Some(false));
        let peers = cgnat_peers(3);
        let db = peer_db_from(&peers.iter().collect::<Vec<_>>());

        // A platform that prefers the coarse route, and no other interface using CGNAT space:
        // without the attribute this node would collapse. The attribute is terminal, so it does
        // not, and the probe is never reached.
        let one_cgnat_route = should_use_one_cgnat_route(node.one_cgnat(), "macos", || {
            panic!("an explicit attribute is terminal: the probe must not run")
        });
        assert!(!one_cgnat_route);

        let routes = host_routes_from_node(
            &node,
            Some(&db),
            "utun9".to_owned(),
            true,
            None,
            true,
            one_cgnat_route,
        );
        assert!(
            !routes.routed.contains(&"100.64.0.0/10".parse().unwrap()),
            "`one-cgnat?v=false` declines the forced collapse on a platform that would force it"
        );
        for peer in &peers {
            assert!(
                routes.routed.contains(&peer.tailnet_address.ipv4),
                "every peer keeps its own /32 below the ceiling when control forbids the collapse"
            );
        }
    }

    /// The threshold is a strict `>` at exactly `CGNAT_THRESHOLD`, and it takes only the two values
    /// Go's `RouteManager.cgnatThreshold` returns: `1`, or the constant.
    #[test]
    fn cgnat_threshold_is_one_or_the_constant_and_the_fold_is_strictly_above_it() {
        assert_eq!(cgnat_threshold(true), 1);
        assert_eq!(
            cgnat_threshold(false),
            CGNAT_THRESHOLD,
            "declining the forced collapse still leaves the peer-count ceiling in place"
        );

        let base = u32::from(Ipv4Addr::new(100, 64, 0, 2));
        let routes: Vec<Ipv4Net> = (0..CGNAT_THRESHOLD as u32)
            .map(|i| Ipv4Net::new(Ipv4Addr::from(base + i), 32).unwrap())
            .collect();

        let mut at_threshold = routes.clone();
        collapse_cgnat_routes(&mut at_threshold, cgnat_threshold(false));
        assert_eq!(
            at_threshold, routes,
            "exactly CGNAT_THRESHOLD routes is not MORE than the threshold: no collapse"
        );

        let mut over_threshold = routes.clone();
        over_threshold
            .push(Ipv4Net::new(Ipv4Addr::from(base + CGNAT_THRESHOLD as u32), 32).unwrap());
        collapse_cgnat_routes(&mut over_threshold, cgnat_threshold(false));
        assert_eq!(
            over_threshold,
            vec!["100.64.0.0/10".parse::<Ipv4Net>().unwrap()],
            "one route past the threshold collapses the whole set into the /10"
        );
    }

    /// The fold keeps the route set's order and converges: the `/10` takes the position of the
    /// first `/32` it replaces, and re-folding an already-folded set is a no-op (no second `/10`).
    #[test]
    fn collapse_cgnat_routes_is_order_stable_and_idempotent() {
        let mut routed: Vec<Ipv4Net> = [
            "192.168.1.0/24",
            "100.64.0.2/32",
            "10.1.0.0/24",
            "100.64.0.3/32",
            "100.100.100.100/32",
            "0.0.0.0/0",
        ]
        .iter()
        .map(|n| n.parse().unwrap())
        .collect();

        collapse_cgnat_routes(&mut routed, cgnat_threshold(true));
        let expected: Vec<Ipv4Net> = [
            "192.168.1.0/24",
            "100.64.0.0/10",
            "10.1.0.0/24",
            "100.100.100.100/32",
            "0.0.0.0/0",
        ]
        .iter()
        .map(|n| n.parse().unwrap())
        .collect();
        assert_eq!(
            routed, expected,
            "the /10 replaces the first folded /32 in place; everything else keeps its order"
        );

        // Fold again (the actor re-applies the whole set on every peer change): unchanged.
        let once = routed.clone();
        collapse_cgnat_routes(&mut routed, cgnat_threshold(true));
        assert_eq!(
            routed, once,
            "re-folding a folded set installs no second /10"
        );
    }

    /// Control's attribute, when present, is terminal on every platform (Go: "explicit enabling or
    /// disabling always take precedence") — on macOS and Android too, where the interface probe
    /// must then not run at all.
    #[test]
    fn should_use_one_cgnat_route_obeys_an_explicit_attribute_everywhere() {
        for os in ["linux", "windows", "macos", "android"] {
            for explicit in [true, false] {
                assert_eq!(
                    should_use_one_cgnat_route(Some(explicit), os, || {
                        panic!("an explicit attribute must not probe interfaces")
                    }),
                    explicit,
                    "{os}: one-cgnat?v={explicit}"
                );
            }
        }
    }

    /// With control silent, macOS and Android prefer the one `/10` unless another interface already
    /// uses the CGNAT range, and fall back to per-peer routes if that probe fails. Every other
    /// platform answers `false` without probing.
    #[test]
    fn should_use_one_cgnat_route_defaults_on_for_macos_and_android_only() {
        for os in ["macos", "android"] {
            assert!(
                should_use_one_cgnat_route(None, os, || Ok(false)),
                "{os}: no other interface uses CGNAT, so one /10"
            );
            assert!(
                !should_use_one_cgnat_route(None, os, || Ok(true)),
                "{os}: another interface uses CGNAT, so per-peer /32s"
            );
            assert!(
                !should_use_one_cgnat_route(None, os, || Err(
                    ts_host_net::HostNetError::Interfaces("getifaddrs failed".to_owned())
                )),
                "{os}: a failed interface probe keeps per-peer /32s"
            );
        }
        for os in ["linux", "windows", "freebsd", "ios"] {
            assert!(
                !should_use_one_cgnat_route(None, os, || {
                    panic!("{os} has no automatic default and must not probe interfaces")
                }),
                "{os}: no automatic one-CGNAT default"
            );
        }
    }

    /// The macOS default end to end: with control silent, two peers already collapse into the `/10`
    /// (threshold `1`), where Linux keeps both `/32`s.
    #[test]
    fn host_routes_collapse_from_the_second_peer_on_macos_by_default() {
        let node = node_with_one_cgnat(None);
        let peers = cgnat_peers(2);
        let db = peer_db_from(&peers.iter().collect::<Vec<_>>());
        let cgnat: Ipv4Net = "100.64.0.0/10".parse().unwrap();

        let macos = host_routes_from_node(
            &node,
            Some(&db),
            "utun9".to_owned(),
            true,
            None,
            true,
            should_use_one_cgnat_route(node.one_cgnat(), "macos", || Ok(false)),
        );
        assert!(
            macos.routed.contains(&cgnat),
            "macOS with no other CGNAT interface installs the single /10"
        );
        for peer in &peers {
            assert!(
                !macos.routed.contains(&peer.tailnet_address.ipv4),
                "macOS folds every peer /32 into the /10"
            );
        }

        let linux = host_routes_from_node(
            &node,
            Some(&db),
            "utun9".to_owned(),
            true,
            None,
            true,
            one_cgnat_route_on_linux(&node),
        );
        assert!(
            !linux.routed.contains(&cgnat),
            "Linux has no automatic default: two peers stay below the threshold"
        );
        for peer in &peers {
            assert!(
                linux.routed.contains(&peer.tailnet_address.ipv4),
                "Linux keeps one /32 per peer"
            );
        }
    }

    /// THE WIRING both apply paths use, end to end: a self node carrying one of control's
    /// `one-cgnat` attributes, through [`one_cgnat_route_for`] (which reads the attribute, this
    /// build's platform and the real interface probe) and into the host route set.
    ///
    /// The two halves are the two things Go ties together and that must not come apart again:
    ///
    /// * `one-cgnat?v=true` collapses from the second peer on, whatever the platform;
    /// * `one-cgnat?v=false` declines the FORCED collapse but does NOT remove Go's ceiling — above
    ///   `CGNAT_THRESHOLD` peer routes the `/10` still replaces the `/32`s, because
    ///   `RouteManager.cgnatThreshold` has only the two values `1` and the constant.
    ///
    /// Platform-independent by construction: an explicit attribute is terminal in
    /// [`should_use_one_cgnat_route`], so neither case reaches the host probe and both assert the
    /// same thing on macOS, Linux and Android. The per-function tests above cover the decision
    /// itself; this one covers what the callers do with it.
    #[test]
    fn control_attribute_reaches_the_route_set_through_the_actor_wiring() {
        let cgnat: Ipv4Net = "100.64.0.0/10".parse().unwrap();

        // `v=true`: two peers are already more than a threshold of 1.
        let forced = node_with_one_cgnat(Some(true));
        let two = cgnat_peers(2);
        let two_db = peer_db_from(&two.iter().collect::<Vec<_>>());
        let routes = host_routes_from_node(
            &forced,
            Some(&two_db),
            "utun9".to_owned(),
            true,
            None,
            true,
            one_cgnat_route_for(&forced, "utun9"),
        );
        assert!(
            routes.routed.contains(&cgnat),
            "one-cgnat?v=true collapses from the second peer on"
        );

        // `v=false`: the ceiling survives the disabling attribute. One peer past it collapses.
        let declined = node_with_one_cgnat(Some(false));
        let many = cgnat_peers(CGNAT_THRESHOLD as u32 + 1);
        let many_db = peer_db_from(&many.iter().collect::<Vec<_>>());
        let routes = host_routes_from_node(
            &declined,
            Some(&many_db),
            "utun9".to_owned(),
            true,
            None,
            true,
            one_cgnat_route_for(&declined, "utun9"),
        );
        assert!(
            routes.routed.contains(&cgnat),
            "one-cgnat?v=false declines the forced collapse but keeps the {CGNAT_THRESHOLD} ceiling"
        );
        assert!(
            !routes.routed.contains(&"100.64.0.2/32".parse().unwrap()),
            "no peer /32 survives that collapse"
        );

        // ... and below the ceiling the same attribute keeps every peer /32.
        let routes = host_routes_from_node(
            &declined,
            Some(&two_db),
            "utun9".to_owned(),
            true,
            None,
            true,
            one_cgnat_route_for(&declined, "utun9"),
        );
        assert!(
            !routes.routed.contains(&cgnat),
            "below the ceiling one-cgnat?v=false installs no /10"
        );
        for peer in &two {
            assert!(
                routes.routed.contains(&peer.tailnet_address.ipv4),
                "below the ceiling one-cgnat?v=false keeps one /32 per peer"
            );
        }
    }

    /// DNS: with MagicDNS enabled the host resolver points at `100.100.100.100` and search domains
    /// map through; with it disabled both stay empty (fail-closed no-op).
    #[test]
    fn host_dns_nameservers_point_at_magic_dns_when_enabled() {
        // No DNS config ⇒ empty everything (MagicDNS not enabled). (accept_dns true throughout
        // unless noted — it only ever further restricts.)
        let none = host_dns_from_dns_config(None, "utun9".to_owned(), true);
        assert!(none.nameservers.is_empty());
        assert!(none.match_domains.is_empty());

        // MagicDNS on ⇒ resolver points at the MagicDNS IP + search domains carried.
        let on = ts_control::DnsConfig {
            magic_dns: true,
            search_domains: vec!["user.ts.net.".to_owned()],
            ..Default::default()
        };
        let dns_on = host_dns_from_dns_config(Some(&on), "utun9".to_owned(), true);
        assert_eq!(
            dns_on.nameservers,
            vec![Ipv4Addr::new(100, 100, 100, 100)],
            "nameservers must point at the MagicDNS IP when MagicDNS is enabled"
        );
        assert_eq!(dns_on.match_domains, vec!["user.ts.net.".to_owned()]);

        // accept_dns OFF ⇒ even with MagicDNS on, the host resolver is NOT pointed at quad-100 and
        // no search domains are programmed (the node ignores the tailnet DNS config — fail-closed,
        // same as MagicDNS off).
        let dns_no_accept = host_dns_from_dns_config(Some(&on), "utun9".to_owned(), false);
        assert!(
            dns_no_accept.nameservers.is_empty(),
            "accept_dns off must not point the resolver at the MagicDNS IP"
        );
        assert!(
            dns_no_accept.match_domains.is_empty(),
            "accept_dns off must program no search domains"
        );

        // MagicDNS off ⇒ empty nameservers (no dead address) AND no search domains.
        let off = ts_control::DnsConfig {
            magic_dns: false,
            search_domains: vec!["user.ts.net.".to_owned()],
            ..Default::default()
        };
        let dns_off = host_dns_from_dns_config(Some(&off), "utun9".to_owned(), true);
        assert!(
            dns_off.nameservers.is_empty(),
            "nameservers must stay empty when MagicDNS is disabled"
        );
        assert!(dns_off.match_domains.is_empty());
    }

    /// `match_domains` is the search domains UNION the split-DNS route suffixes (Go
    /// `OSConfig.MatchDomains`), deduped. This is what scopes the host resolver; a split-DNS route
    /// with no search domain must still produce a scoped match domain so the macOS host layer never
    /// falls back to a global resolver.
    #[test]
    fn host_dns_match_domains_union_search_and_routes() {
        use std::collections::BTreeMap;

        // Search domains + two split-DNS routes, one of which overlaps a search domain.
        let mut routes = BTreeMap::new();
        routes.insert("corp.example.com".to_owned(), vec![]);
        routes.insert("user.ts.net".to_owned(), vec![]); // overlaps the search domain below
        let cfg = ts_control::DnsConfig {
            magic_dns: true,
            search_domains: vec!["user.ts.net".to_owned()],
            routes,
            ..Default::default()
        };
        let host = host_dns_from_dns_config(Some(&cfg), "utun9".to_owned(), true);
        // Search domain first, then the route suffix not already present; the overlapping route is
        // deduped (not added twice).
        assert_eq!(
            host.match_domains,
            vec!["user.ts.net".to_owned(), "corp.example.com".to_owned()],
            "match_domains = search ∪ route suffixes, deduped, search-first"
        );
    }

    /// A split-DNS route with NO search domain still yields a scoped match domain (the route suffix),
    /// so the macOS host layer scopes the resolver instead of installing a global one. This is the
    /// exact case the global-capture bug hit: MagicDNS on, no search domain.
    #[test]
    fn host_dns_route_only_still_scopes() {
        use std::collections::BTreeMap;
        let mut routes = BTreeMap::new();
        routes.insert("internal.corp".to_owned(), vec![]);
        let cfg = ts_control::DnsConfig {
            magic_dns: true,
            search_domains: vec![], // no search domain — previously → empty match_domains → global
            routes,
            ..Default::default()
        };
        let host = host_dns_from_dns_config(Some(&cfg), "utun9".to_owned(), true);
        assert_eq!(
            host.match_domains,
            vec!["internal.corp".to_owned()],
            "a route-only config must still scope the resolver to the route suffix"
        );
    }

    /// MagicDNS on but NO search domain and NO route → `match_domains` is empty. The host layer then
    /// installs no resolver at all (macOS) rather than a global one — verified by the
    /// `match_domains.is_empty()` path; here we just pin that this config yields the empty set so a
    /// regression that re-introduced a default suffix would be caught.
    #[test]
    fn host_dns_no_domains_yields_empty_match_domains() {
        let cfg = ts_control::DnsConfig {
            magic_dns: true,
            search_domains: vec![],
            ..Default::default()
        };
        let host = host_dns_from_dns_config(Some(&cfg), "utun9".to_owned(), true);
        assert_eq!(
            host.nameservers,
            vec![Ipv4Addr::new(100, 100, 100, 100)],
            "MagicDNS on still points nameservers at quad-100"
        );
        assert!(
            host.match_domains.is_empty(),
            "no search domain and no route ⇒ empty match_domains (host layer installs no resolver)"
        );
    }

    /// The union never emits a global/empty match domain. `DnsConfig`'s parser drops the `.`/empty
    /// route key (proven by `ts_control`'s `from_serde_drops_empty_route_keys_*`), so a `DnsConfig`
    /// can never carry one; this pins the consuming side — even were a `.`/`""` key somehow present
    /// in `routes`, the resulting `match_domains` must contain no global/empty entry that would scope
    /// the host resolver globally. Defense-in-depth on the cross-module contract.
    #[test]
    fn host_dns_match_domains_never_global_or_empty() {
        use std::collections::BTreeMap;

        // Construct a config directly with a real suffix plus (hypothetically) a global/empty key —
        // the union must surface the real suffix and never a `.`/`""` entry.
        let mut routes = BTreeMap::new();
        routes.insert("corp.ts.net".to_owned(), vec![]);
        // (A `.`/`""` key cannot occur post-parse, but assert the consuming side is clean regardless.)
        let cfg = ts_control::DnsConfig {
            magic_dns: true,
            search_domains: vec![],
            routes,
            ..Default::default()
        };
        let host = host_dns_from_dns_config(Some(&cfg), "utun9".to_owned(), true);
        assert!(
            !host.match_domains.iter().any(|d| d == "." || d.is_empty()),
            "no global/empty match domain may ever reach the host resolver"
        );
        assert_eq!(host.match_domains, vec!["corp.ts.net".to_owned()]);
    }

    /// The MagicDNS service IP `100.100.100.100/32` is steered into the TUN exactly when MagicDNS is
    /// enabled (so the host's quad-100 queries enter the datapath), and never when it is disabled.
    #[test]
    fn host_routes_includes_magic_dns_when_enabled() {
        let node = fixture_node();
        let magic_dns_net: Ipv4Net = "100.100.100.100/32".parse().unwrap();

        let with = host_routes_from_node(&node, None, "utun9".to_owned(), true, None, true, false);
        assert!(
            with.routed.contains(&magic_dns_net),
            "100.100.100.100/32 must be routed when MagicDNS is enabled"
        );

        let without =
            host_routes_from_node(&node, None, "utun9".to_owned(), true, None, false, false);
        assert!(
            !without.routed.contains(&magic_dns_net),
            "100.100.100.100/32 must not be routed when MagicDNS is disabled"
        );
    }

    /// `classify_service_ip` extracts the DNS payload + source endpoint from a quad-100/UDP/53
    /// packet, and `build_dns_response` round-trips: the synthesized reply parses back as an
    /// IPv4/UDP datagram FROM `100.100.100.100:53` TO the original querier carrying the payload.
    #[test]
    fn classify_and_build_round_trip() {
        use super::{ServiceIpPacket, build_dns_response, classify_service_ip};

        let client: SocketAddrV4 = "100.64.0.7:34567".parse().unwrap();
        let payload = b"hello-dns-query";

        // Hand-build an IPv4/UDP packet: client -> 100.100.100.100:53.
        let query_pkt = {
            let b = etherparse::PacketBuilder::ipv4(client.ip().octets(), [100, 100, 100, 100], 64)
                .udp(client.port(), 53);
            let mut out = Vec::with_capacity(b.size(payload.len()));
            b.write(&mut out, payload).unwrap();
            out
        };

        let ServiceIpPacket::DnsQuery(q) = classify_service_ip(&query_pkt) else {
            panic!("quad-100/udp/53 is classified as DNS");
        };
        assert_eq!(q.src, SocketAddr::V4(client), "source endpoint extracted");
        assert_eq!(q.dns_payload, payload, "DNS payload extracted");

        // Build a response carrying a (different) payload and confirm src/dst swap + payload.
        let resp_payload = b"a-dns-answer";
        let reply_pkt = build_dns_response(SocketAddr::V4(client), resp_payload);
        let sliced = etherparse::SlicedPacket::from_ip(&reply_pkt).expect("reply parses");
        match sliced.net {
            Some(etherparse::NetSlice::Ipv4(ip)) => {
                assert_eq!(
                    ip.header().source_addr(),
                    Ipv4Addr::new(100, 100, 100, 100),
                    "reply is FROM the MagicDNS service IP"
                );
                assert_eq!(
                    ip.header().destination_addr(),
                    *client.ip(),
                    "reply is TO the original querier"
                );
            }
            _ => panic!("reply must be IPv4"),
        }
        match sliced.transport {
            Some(etherparse::TransportSlice::Udp(udp)) => {
                assert_eq!(udp.source_port(), 53, "reply source port is 53");
                assert_eq!(
                    udp.destination_port(),
                    client.port(),
                    "reply dest port is the querier's source port"
                );
                assert_eq!(udp.payload(), resp_payload, "reply carries the DNS answer");
            }
            _ => panic!("reply must be UDP"),
        }
    }

    /// A UDP datagram from `client` to `dst:dport`.
    fn udp_packet(client: SocketAddrV4, dst: [u8; 4], dport: u16) -> Vec<u8> {
        let b = etherparse::PacketBuilder::ipv4(client.ip().octets(), dst, 64)
            .udp(client.port(), dport);
        let mut out = Vec::new();
        b.write(&mut out, b"x").unwrap();
        out
    }

    /// A bare SYN from `client` to `dst:dport`, carrying the given initial sequence number.
    fn syn_packet(client: SocketAddrV4, dst: [u8; 4], dport: u16, seq: u32) -> Vec<u8> {
        let b = etherparse::PacketBuilder::ipv4(client.ip().octets(), dst, 64)
            .tcp(client.port(), dport, seq, 1024)
            .syn();
        let mut out = Vec::new();
        b.write(&mut out, &[]).unwrap();
        out
    }

    /// An ICMP echo request from `client`'s IP to `dst` — a non-TCP, non-UDP quad-100 packet.
    fn icmp_packet(client: SocketAddrV4, dst: [u8; 4]) -> Vec<u8> {
        let b = etherparse::PacketBuilder::ipv4(client.ip().octets(), dst, 64)
            .icmpv4_echo_request(1, 1);
        let mut out = Vec::new();
        b.write(&mut out, b"ping").unwrap();
        out
    }

    /// Packets addressed somewhere other than the service IP are `Foreign` and go to the overlay
    /// unchanged — the absorb must not swallow ordinary traffic. Unparseable bytes are `Foreign`
    /// too: we cannot tell where they are addressed, so we do not claim them.
    #[test]
    fn classify_passthrough_for_foreign_destinations() {
        use super::{ServiceIpPacket, classify_service_ip};

        let client: SocketAddrV4 = "100.64.0.7:1234".parse().unwrap();

        assert!(
            matches!(
                classify_service_ip(&udp_packet(client, [8, 8, 8, 8], 53)),
                ServiceIpPacket::Foreign
            ),
            "UDP/53 to a non-quad-100 IP must pass through"
        );
        assert!(
            matches!(
                classify_service_ip(&syn_packet(client, [192, 0, 2, 10], 853, 7)),
                ServiceIpPacket::Foreign
            ),
            "a TCP SYN to a non-quad-100 IP must pass through"
        );
        assert!(
            matches!(classify_service_ip(&[0u8; 4]), ServiceIpPacket::Foreign),
            "unparseable bytes must pass through"
        );
    }

    /// The service IP absorbs EVERYTHING addressed to it, not just UDP/53: any other UDP port, any
    /// TCP port this node does not serve, and any other IP protocol. None of these may be handed to
    /// the overlay — quad-100 is this node's own address and no peer owns it. TCP earns a RST; the
    /// rest are dropped silently.
    #[test]
    fn service_ip_absorbs_every_non_dns_packet() {
        use super::{ServiceIpPacket, classify_service_ip};

        let client: SocketAddrV4 = "100.64.0.7:1234".parse().unwrap();
        const QUAD_100: [u8; 4] = [100, 100, 100, 100];

        // A speculative DoT probe on quad-100:853 — upstream's own cited example.
        for (pkt, what) in [
            (syn_packet(client, QUAD_100, 853, 7), "a DoT SYN on :853"),
            (syn_packet(client, QUAD_100, 80, 7), "an HTTP SYN on :80"),
        ] {
            let ServiceIpPacket::Absorbed { reset } = classify_service_ip(&pkt) else {
                panic!("{what} to quad-100 must be absorbed, never forwarded to the overlay");
            };
            assert!(reset.is_some(), "{what} must be answered with a RST");
        }

        for (pkt, what) in [
            (udp_packet(client, QUAD_100, 443), "UDP to a non-53 port"),
            (icmp_packet(client, QUAD_100), "an ICMP echo request"),
        ] {
            let ServiceIpPacket::Absorbed { reset } = classify_service_ip(&pkt) else {
                panic!("{what} to quad-100 must be absorbed, never forwarded to the overlay");
            };
            assert!(reset.is_none(), "{what} is dropped silently — no RST");
        }
    }

    /// TCP/53 to the service IP is the transport a stub resolver retries on after a truncated UDP
    /// answer, and upstream serves it: `acceptTCP` computes
    /// `hittingDNS := hittingServiceIP && reqDetails.LocalPort == 53` and installs the DNS handler,
    /// reaching its `r.Complete(true)` RST only for a quad-100 port it does not serve
    /// (wgengine/netstack/netstack.go @ `9ea7cba44591e0cd840c6c94d23274dd222059bf`). So the segment
    /// must be terminated, not reset — while every neighbouring port keeps its RST, which is what
    /// stops this being a blanket "stop resetting quad-100 TCP".
    #[tokio::test]
    async fn service_ip_tcp_dns_is_terminated_not_reset() {
        use super::{ServiceIpPacket, classify_service_ip};

        let client: SocketAddrV4 = "100.64.0.7:44321".parse().unwrap();
        const QUAD_100: [u8; 4] = [100, 100, 100, 100];

        assert!(
            matches!(
                classify_service_ip(&syn_packet(client, QUAD_100, 53, 7)),
                ServiceIpPacket::DnsStream
            ),
            "a SYN to quad-100:53 must be handed to the DNS-over-TCP service, never RST"
        );

        // And the pump sees the same verdict through `plan_intercept`: hand it to the service
        // netstack, never to the overlay and never a RST.
        let view = build_dns_view(&test_env(None), &dns_update(vec![]), None, false);
        assert!(
            matches!(
                plan_intercept(&view, &syn_packet(client, QUAD_100, 53, 7)),
                Intercept::DnsStream
            ),
            "the UP pump must route a quad-100:53 segment into the DNS-over-TCP service"
        );

        // The neighbours on either side of 53 are still unserved ports, and still get a RST.
        for port in [52, 54, 853] {
            let ServiceIpPacket::Absorbed { reset } =
                classify_service_ip(&syn_packet(client, QUAD_100, port, 7))
            else {
                panic!("quad-100:{port} is not served and must be absorbed with a RST");
            };
            assert!(
                reset.is_some(),
                "quad-100:{port} is not served and must be answered with a RST"
            );
        }
    }

    /// End to end over the real service netstack: a TCP client on the far side of the TUN opens
    /// `100.100.100.100:53`, sends a length-prefixed query, and gets a length-prefixed answer back.
    ///
    /// Everything between the two ends is production code — `spawn_dns_tcp_netstack` builds the
    /// stack, assigns the service IP, binds the listener and starts `dns_over_tcp::serve` — driven
    /// exactly as the UP pump and the TUN drive it: raw IP packets in one end, raw IP packets out
    /// the other. The client is a second netstack standing in for the host's stub resolver, and the
    /// two pumps between them stand in for the TUN. Before this change the same SYN was answered
    /// with a RST and the exchange could not begin.
    #[tokio::test]
    async fn service_netstack_answers_a_dns_query_over_tcp() {
        use netstack::{CreateSocket, HasChannel, netcore::NetstackControl};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // The client stands in for the host's stub resolver, at this node's own tailnet address.
        const CLIENT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(100, 64, 0, 1), 44321);

        let mut joinset = tokio::task::JoinSet::new();

        // The view the responder answers from: one peer, `peer.user.ts.net` at `100.64.0.9`, so the
        // query resolves authoritatively and no upstream is ever consulted.
        let mut peer = exit_peer("peer", "100.64.0.9", 1080);
        peer.tailnet = Some("user.ts.net".to_owned());
        let view = build_dns_view(
            &test_env(None),
            &dns_update(vec![]),
            Some(peer_db_with(&peer)),
            false,
        );
        let (_view_tx, view_rx) = watch::channel(Arc::new(view));

        // The forwarding channel: a netstack that is never run, because nothing here forwards.
        let (unused_stack, _unused_pipe) = netstack::piped(netstack::netcore::Config::default());
        let forward_channel = unused_stack.command_channel();

        let (service_tx, mut service_rx) =
            spawn_dns_tcp_netstack(&mut joinset, 1280, view_rx, forward_channel).await;

        // The client: a second netstack holding this node's tailnet address, wired to the service
        // stack by the two pumps that stand in for the TUN.
        let (mut client_stack, mut client_pipe) = netstack::piped(netstack::netcore::Config {
            mtu: 1280,
            ..Default::default()
        });
        let client_channel = client_stack.command_channel();
        joinset.spawn(async move { client_stack.run_tokio().await });
        client_channel
            .set_ips([core::net::IpAddr::V4(*CLIENT.ip())])
            .await
            .expect("client netstack takes its address");

        let client_out = client_pipe.tx.clone();
        joinset.spawn(async move {
            while let Some(pkt) = service_rx.recv_async().await {
                client_out.send_async(&pkt).await;
            }
        });
        joinset.spawn(async move {
            while let Some(pkt) = client_pipe.rx.recv_async().await {
                service_tx.send_async(&pkt).await;
            }
        });

        let mut stream = client_channel
            .tcp_connect(
                SocketAddr::V4(CLIENT),
                SocketAddr::V4(SocketAddrV4::new(MAGIC_DNS_IP, MAGIC_DNS_PORT)),
            )
            .await
            .expect("the service netstack completes the handshake instead of resetting it");

        // RFC 1035 §4.2.2 framing: two-byte big-endian length, then the message.
        let query = build_query(0x7777, &["peer", "user", "ts", "net"]);
        let len = u16::try_from(query.len()).expect("a query fits a length prefix");
        stream
            .write_all(&len.to_be_bytes())
            .await
            .expect("write the length prefix");
        stream.write_all(&query).await.expect("write the query");

        let mut len_buf = [0u8; 2];
        stream
            .read_exact(&mut len_buf)
            .await
            .expect("the answer carries its own length prefix");
        let mut answer = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
        stream
            .read_exact(&mut answer)
            .await
            .expect("read the answer");

        assert_eq!(
            answer[0..2],
            query[0..2],
            "the answer echoes the query's transaction id"
        );
        assert_eq!(answer[3] & 0x0F, 0, "NOERROR");
        assert_eq!(
            u16::from_be_bytes([answer[6], answer[7]]),
            1,
            "one answer record"
        );
        assert_eq!(
            &answer[answer.len() - 4..],
            &[100, 64, 0, 9],
            "and it is the peer's tailnet address"
        );
    }

    /// `build_tcp_reset` answers an unserved quad-100 TCP port per the reset generation in RFC 9293
    /// §3.10.7, CLOSED state (the rules smoltcp's `rst_reply` implements, so the TUN transport resets
    /// exactly as the netstack transport does): a SYN gets RST|ACK at sequence 0 acknowledging
    /// `SEG.SEQ + 1`; a segment
    /// carrying ACK gets a bare RST at that ACK; an inbound RST is never answered at all.
    #[test]
    fn unserved_service_ip_tcp_port_is_reset() {
        use super::{ServiceIpPacket, classify_service_ip};

        let client: SocketAddrV4 = "100.64.0.7:44321".parse().unwrap();
        const QUAD_100: [u8; 4] = [100, 100, 100, 100];

        // A bare SYN to :853.
        let ServiceIpPacket::Absorbed { reset: Some(rst) } =
            classify_service_ip(&syn_packet(client, QUAD_100, 853, 1000))
        else {
            panic!("a SYN to an unserved quad-100 port must produce a RST");
        };
        let sliced = etherparse::SlicedPacket::from_ip(&rst).expect("the RST parses");
        match sliced.net {
            Some(etherparse::NetSlice::Ipv4(ip)) => {
                assert_eq!(
                    ip.header().source_addr(),
                    Ipv4Addr::new(100, 100, 100, 100),
                    "the RST comes FROM the service IP"
                );
                assert_eq!(
                    ip.header().destination_addr(),
                    *client.ip(),
                    "the RST goes back TO the host that probed"
                );
            }
            _ => panic!("the RST must be IPv4"),
        }
        match sliced.transport {
            Some(etherparse::TransportSlice::Tcp(tcp)) => {
                assert!(tcp.rst(), "RST flag set");
                assert_eq!(tcp.source_port(), 853, "RST comes from the probed port");
                assert_eq!(
                    tcp.destination_port(),
                    client.port(),
                    "RST goes to the prober's port"
                );
                assert!(tcp.ack(), "an un-ACKed SYN is answered with RST|ACK");
                assert_eq!(tcp.sequence_number(), 0, "RST|ACK carries sequence 0");
                assert_eq!(
                    tcp.acknowledgment_number(),
                    1001,
                    "SYN occupies one sequence number: ack = SEG.SEQ + 1"
                );
            }
            _ => panic!("the RST must be TCP"),
        }

        // A segment already carrying ACK (a stray data segment from a half-open connection) gets a
        // bare RST seeded from its acknowledgment number.
        let acked = {
            let b = etherparse::PacketBuilder::ipv4(client.ip().octets(), QUAD_100, 64)
                .tcp(client.port(), 853, 5, 1024)
                .ack(4242);
            let mut out = Vec::new();
            b.write(&mut out, b"payload").unwrap();
            out
        };
        let ServiceIpPacket::Absorbed { reset: Some(rst) } = classify_service_ip(&acked) else {
            panic!("an ACKed segment to an unserved quad-100 port must produce a RST");
        };
        let sliced = etherparse::SlicedPacket::from_ip(&rst).expect("the RST parses");
        match sliced.transport {
            Some(etherparse::TransportSlice::Tcp(tcp)) => {
                assert!(tcp.rst(), "RST flag set");
                assert!(
                    !tcp.ack(),
                    "an ACKed segment gets a bare RST, no ACK of ours"
                );
                assert_eq!(
                    tcp.sequence_number(),
                    4242,
                    "the bare RST sits at the sequence the sender already acknowledged"
                );
            }
            _ => panic!("the RST must be TCP"),
        }

        // An inbound RST is absorbed but never answered — otherwise two ends trade resets forever.
        let inbound_rst = {
            let b = etherparse::PacketBuilder::ipv4(client.ip().octets(), QUAD_100, 64)
                .tcp(client.port(), 853, 9, 0)
                .rst();
            let mut out = Vec::new();
            b.write(&mut out, &[]).unwrap();
            out
        };
        let ServiceIpPacket::Absorbed { reset } = classify_service_ip(&inbound_rst) else {
            panic!("an inbound RST to quad-100 is still absorbed");
        };
        assert!(reset.is_none(), "a RST is never answered with another RST");
    }

    /// Build a `StateUpdate` carrying the self node + a MagicDNS-on config with the given global
    /// resolvers (used to drive a recursive forward).
    fn dns_update(resolvers: Vec<ts_control::DnsResolver>) -> ts_control::StateUpdate {
        ts_control::StateUpdate {
            session_handle: None,
            seq: 0,
            keep_alive: false,
            derp: None,
            node: Some(fixture_node()),
            peer_update: None,
            peer_patches: Vec::new(),
            user_profiles: Vec::new(),
            ping: None,
            packetfilter: None,
            cap_grants: None,
            pop_browser_url: None,
            dial_plan: None,
            dns_config: Some(ts_control::DnsConfig {
                magic_dns: true,
                search_domains: vec!["user.ts.net".to_owned()],
                resolvers,
                ..Default::default()
            }),
            ssh_policy: None,
            tka: None,
            online_change: Default::default(),
            peer_seen_change: Default::default(),
            control_time: None,
            netmap_cache: None,
        }
    }

    /// A delta carrying neither a DNS config nor the self node keeps both from the previous view
    /// (Go keeps them in its netmap until a response replaces them); a later full response still
    /// replaces them. The IPv6 gate survives every rebuild: the view starts from the actor's own
    /// start-up view ([`initial_dns_view`]) with `Env::enable_ipv6` on, and a seed or rebuild that
    /// dropped it would stop the pump serving `fd7a:115c:a1e0::53` (and, at start-up, the IPv6
    /// DNS-over-TCP listener with it) although the embedder enabled IPv6.
    #[tokio::test]
    async fn rebuild_dns_view_keeps_dns_config_and_self_node_across_deltas() {
        let env = test_env_with(None, true);
        let seeded = initial_dns_view(&env);
        assert!(seeded.enable_ipv6, "the start-up view takes IPv6 from Env");
        assert!(
            seeded.accept_dns,
            "the start-up view takes accept-dns from Env"
        );
        assert!(
            !initial_dns_view(&test_env_with(None, false)).enable_ipv6,
            "IPv6 stays off when the embedder left it off"
        );
        let full = dns_update(vec![]);
        let view = rebuild_dns_view(&env, &full, &seeded);
        assert!(view.cfg.magic_dns);
        assert!(view.enable_ipv6, "IPv6 kept across a full update");

        let mut delta = dns_update(vec![]);
        delta.dns_config = None;
        delta.node = None;
        let view = rebuild_dns_view(&env, &delta, &view);
        assert_eq!(Some(&view.cfg), full.dns_config.as_ref(), "dns config kept");
        assert_eq!(view.self_node, full.node, "self node kept");
        assert!(view.enable_ipv6, "IPv6 kept across a delta");

        let mut replaced = dns_update(vec![]);
        replaced.dns_config = Some(ts_control::DnsConfig::default());
        let view = rebuild_dns_view(&env, &replaced, &view);
        assert!(
            !view.cfg.magic_dns,
            "a present config replaces the kept one"
        );
        assert!(
            view.enable_ipv6,
            "IPv6 kept when the DNS config is replaced"
        );
    }

    /// `build_dns_view` mirrors `MagicDnsActor`'s construction: cfg + self_node from the update,
    /// `enable_ipv6` threaded. `exit_doh` covers BOTH cases: no exit node configured (or unresolved)
    /// ⇒ `None`; a configured selector that resolves to an active exit peer with a peerAPI DoH
    /// endpoint ⇒ `Some(addr)`.
    #[tokio::test]
    async fn build_dns_view_maps_update() {
        let update = dns_update(vec![]);

        // No exit node configured ⇒ exit_doh None (even with a peer db present).
        let no_exit_env = test_env(None);
        let peer = exit_peer("exit", "100.64.0.9", 1080);
        let db = peer_db_with(&peer);
        let view = build_dns_view(&no_exit_env, &update, Some(db.clone()), true);
        assert!(view.cfg.magic_dns, "dns config carried");
        assert!(view.self_node.is_some(), "self node carried");
        assert!(view.peers.is_some(), "peer db passed through");
        assert!(
            view.exit_doh.is_none(),
            "no exit node configured ⇒ exit_doh None"
        );
        assert!(view.enable_ipv6, "ipv6 gate threaded from Env");

        // Active exit node configured + a peer with a peerAPI DoH endpoint ⇒ exit_doh Some(addr),
        // resolved from the selector against the peer db (mirrors magic_dns.rs:751 + route_updater).
        let exit_env = test_env(Some(ts_control::ExitNodeSelector::StableId(
            ts_control::StableNodeId("exit".to_owned()),
        )));
        let view = build_dns_view(&exit_env, &update, Some(db), true);
        assert_eq!(
            view.exit_doh,
            peer.peerapi_doh_addr(),
            "exit_doh resolves to the active exit peer's peerAPI DoH address"
        );
        assert_eq!(
            view.exit_doh,
            Some("100.64.0.9:1080".parse().unwrap()),
            "exit_doh is the peer's tailnet IPv4 + peerAPI port"
        );

        // A configured selector that matches no peer ⇒ exit_doh None (fail-closed, recursion local).
        let ghost_env = test_env(Some(ts_control::ExitNodeSelector::StableId(
            ts_control::StableNodeId("ghost".to_owned()),
        )));
        let view = build_dns_view(&ghost_env, &update, Some(peer_db_with(&peer)), true);
        assert!(
            view.exit_doh.is_none(),
            "unresolved selector ⇒ exit_doh None (fail-closed)"
        );
    }

    /// A `Decision::Forward` for a public name now produces a real forwarded plan (recursive ⇒
    /// `RecursivePlan::Udp` of the configured upstreams when no exit node is active, or
    /// `RecursivePlan::Doh` when one is). This asserts the plan branch the UP pump dispatches on, not
    /// live socket I/O (a full forward needs a netstack) — same convention as the `serve.rs` tests.
    /// Critically: the upstreams come only from `decide`/`recursive_plan`, both of which already
    /// `.filter(SocketAddr::is_ipv4)`, so this path never constructs an upstream `SocketAddr`.
    #[tokio::test]
    async fn forward_decision_produces_udp_then_doh_plan() {
        // Public name + a global UDP resolver ⇒ recursive Forward.
        let update = dns_update(vec![udp_resolver("8.8.8.8:53")]);
        let env = test_env(None);
        let peer = exit_peer("exit", "100.64.0.9", 1080);
        let view = build_dns_view(&env, &update, Some(peer_db_with(&peer)), true);
        let query = build_query(0x4242, &["example", "com"]);

        let (upstreams, recursive) = match decide(&view, &query).expect("decides") {
            Decision::Forward {
                upstreams,
                recursive,
                ..
            } => (upstreams, recursive),
            Decision::Reply(_) => panic!("a public name with a global resolver must Forward"),
        };
        assert!(recursive, "an unrouted public name is a recursive forward");
        assert_eq!(
            upstreams,
            vec!["8.8.8.8:53".parse().unwrap()],
            "the IPv4 global resolver is the upstream (v4-only filter inherited)"
        );

        // No exit node active ⇒ the recursive plan keeps the UDP upstreams.
        match recursive_plan(&view, upstreams.clone()) {
            RecursivePlan::Udp(ups) => assert_eq!(ups, upstreams, "no exit node ⇒ UDP plan"),
            RecursivePlan::Doh(_) => panic!("no exit node configured ⇒ must not delegate to DoH"),
        }

        // With an active exit node (DoH-capable) and no use-with-exit-node resolvers, the recursive
        // plan delegates to the exit node's DoH endpoint — the overlay-egress branch.
        let exit_env = test_env(Some(ts_control::ExitNodeSelector::StableId(
            ts_control::StableNodeId("exit".to_owned()),
        )));
        let exit_view = build_dns_view(&exit_env, &update, Some(peer_db_with(&peer)), true);
        match recursive_plan(&exit_view, upstreams) {
            RecursivePlan::Doh(addr) => assert_eq!(
                Some(addr),
                peer.peerapi_doh_addr(),
                "active exit node ⇒ delegate recursion to its peerAPI DoH endpoint"
            ),
            RecursivePlan::Udp(_) => panic!("active exit node with no kept-local resolvers ⇒ DoH"),
        }
    }

    /// Wrap a DNS payload in an IPv4/UDP packet `client -> 100.100.100.100:53` — a packet the UP
    /// pump's intercept classifies as a MagicDNS query.
    fn quad100_query_packet(client: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
        let b = etherparse::PacketBuilder::ipv4(client.ip().octets(), [100, 100, 100, 100], 64)
            .udp(client.port(), 53);
        let mut out = Vec::with_capacity(b.size(payload.len()));
        b.write(&mut out, payload).unwrap();
        out
    }

    /// The in-datapath intercept answers a tailnet-authoritative name inline, and that answer is
    /// held to the client's advertised EDNS buffer just like a forwarded one. Go runs
    /// `checkResponseSizeAndSetTC` in `Resolver.Query` right after `respond` succeeds, so the local
    /// fast path is not exempt: a client advertising 20 bytes gets `TC` on the NXDOMAIN+SOA we
    /// composed, and goes to TCP, instead of being handed a datagram it said it could not receive.
    #[tokio::test]
    async fn an_inline_authoritative_reply_honours_the_clients_edns_size() {
        let client: SocketAddrV4 = "100.64.0.7:34567".parse().unwrap();
        let update = dns_update(vec![udp_resolver("8.8.8.8:53")]);
        let env = test_env(None);
        let view = build_dns_view(&env, &update, None, true);

        // An unknown name inside the tailnet search domain: authoritative NXDOMAIN with the zone's
        // SOA, answered inline and never forwarded.
        let query = build_edns_query(0x9001, &["nope", "user", "ts", "net"], 20);
        let pkt = quad100_query_packet(client, &query);

        match plan_intercept(&view, &pkt) {
            Intercept::Reply { src, response } => {
                assert_eq!(src, SocketAddr::V4(client));
                assert!(
                    response.len() > 20,
                    "the fixture only works if the answer overflows the advertised 20 bytes"
                );
                assert_ne!(
                    response[2] & 0x02,
                    0,
                    "an answer over the advertised EDNS size must carry TC, even on the local path"
                );
            }
            _ => panic!("an unknown name in the tailnet search domain is answered authoritatively"),
        }

        // The same name asked without EDNS fits the classic 512-byte limit, so TC stays clear —
        // the check is the client's advertised size, not a blanket mark on every local answer.
        let plain = build_query(0x9002, &["nope", "user", "ts", "net"]);
        match plan_intercept(&view, &quad100_query_packet(client, &plain)) {
            Intercept::Reply { response, .. } => {
                assert!(response.len() <= 512);
                assert_eq!(
                    response[2] & 0x02,
                    0,
                    "TC must stay clear on an answer that fits"
                );
            }
            _ => panic!("an unknown name in the tailnet search domain is answered authoritatively"),
        }
    }

    /// HOL-blocking regression: the UP pump's intercept must hand a `Decision::Forward` back as
    /// [`Intercept::Forward`] (a plan to SPAWN) rather than awaiting the overlay round-trip inline —
    /// so one slow/hung upstream can never head-of-line-block the entire TUN uplink. `plan_intercept`
    /// is the pure, synchronous decision seam (no device, no `await`): if it ever returned only after
    /// the forward completed, a forward could not be a synchronous return value at all. This also
    /// pins the fast-path classifications the pump relies on: a non-MagicDNS packet forwards to the
    /// overlay, an authoritative reply is carried out for an inline write, and a malformed query is
    /// dropped. The forward's upstreams come only from `decide`/`recursive_plan` (v4-only filtered),
    /// so this path never constructs an upstream `SocketAddr` (IPv4-only egress invariant inherited).
    #[tokio::test]
    async fn intercept_plan_spawns_forward_and_classifies_fast_paths() {
        let client: SocketAddrV4 = "100.64.0.7:34567".parse().unwrap();

        // A public name with a global UDP resolver and no exit node ⇒ a recursive Forward whose plan
        // is `RecursivePlan::Udp` of the configured upstream. Crucially this is RETURNED, not awaited
        // — the pump spawns it (see the UP pump's `forwards.spawn(run_forward(...))`).
        let update = dns_update(vec![udp_resolver("8.8.8.8:53")]);
        let env = test_env(None);
        let peer = exit_peer("exit", "100.64.0.9", 1080);
        let view = build_dns_view(&env, &update, Some(peer_db_with(&peer)), true);

        let fwd_pkt = quad100_query_packet(client, &build_query(0x4242, &["example", "com"]));
        match plan_intercept(&view, &fwd_pkt) {
            Intercept::Forward {
                plan, src, query, ..
            } => {
                assert_eq!(
                    src,
                    SocketAddr::V4(client),
                    "forward reply is addressed back to the querier"
                );
                assert!(
                    !query.is_empty(),
                    "the original query bytes are carried verbatim"
                );
                match plan {
                    RecursivePlan::Udp(ups) => assert_eq!(
                        ups,
                        vec!["8.8.8.8:53".parse().unwrap()],
                        "no exit node ⇒ UDP plan of the v4-only-filtered upstream (never built here)"
                    ),
                    RecursivePlan::Doh(_) => panic!("no exit node configured ⇒ must not be DoH"),
                }
            }
            _ => panic!("a public name with a global resolver must yield a SPAWNED Forward plan"),
        }

        // A tailnet self-name `A` query is answered authoritatively from the view (an INLINE Reply
        // carried out for the pump to write back), or — lacking overlay address data in this
        // fixture — Forwarded; either way it is consumed, never passed through.
        let reply_pkt =
            quad100_query_packet(client, &build_query(0x1, &["self", "user", "ts", "net"]));
        match plan_intercept(&view, &reply_pkt) {
            Intercept::Reply { src, response } => {
                assert_eq!(
                    src,
                    SocketAddr::V4(client),
                    "the inline reply is addressed back to the querier"
                );
                assert!(
                    !response.is_empty(),
                    "an authoritative reply carries response bytes"
                );
            }
            other => assert!(
                matches!(other, Intercept::Forward { .. }),
                "a tailnet self-name is answered authoritatively (Reply) or, lacking overlay data, \
                 Forwarded — never NotIntercepted/Dropped"
            ),
        }

        // A non-MagicDNS packet (UDP/53 to a real upstream IP) forwards to the overlay unchanged.
        let passthrough = {
            let b = etherparse::PacketBuilder::ipv4(client.ip().octets(), [8, 8, 8, 8], 64)
                .udp(client.port(), 53);
            let mut out = Vec::new();
            b.write(&mut out, b"x").unwrap();
            out
        };
        assert!(
            matches!(
                plan_intercept(&view, &passthrough),
                Intercept::NotIntercepted
            ),
            "a packet not destined to quad-100:53 must pass through to the overlay"
        );

        // A malformed query to quad-100:53 is consumed but dropped silently (never forwarded).
        let malformed = quad100_query_packet(client, &[0xff, 0x00]);
        assert!(
            matches!(plan_intercept(&view, &malformed), Intercept::Dropped),
            "a malformed quad-100/UDP/53 query is dropped, never forwarded to the overlay"
        );
    }

    /// Anti-leak, the whole point of the absorb. A selected exit node puts `0.0.0.0/0` into the
    /// overlay's outbound table as `RouteAction::Wireguard(peer)`, and `0.0.0.0/0` matches
    /// `100.100.100.100` — so ANY quad-100 packet the pump forwards is encrypted and sent to that
    /// peer. This test proves both halves against the real router: routed unfiltered, the node's own
    /// service-IP probes land on the exit peer; routed through what the pump actually forwards
    /// (`Intercept::NotIntercepted` only), nothing does.
    #[tokio::test]
    async fn exit_node_default_route_never_sees_service_ip_traffic() {
        use ts_bart::{RoutingTable, Table};
        use ts_overlay_router::outbound::{RouteAction, Router};
        use ts_packet::PacketMut;
        use ts_transport::PeerId;

        let client: SocketAddrV4 = "100.64.0.7:44321".parse().unwrap();
        const QUAD_100: [u8; 4] = [100, 100, 100, 100];

        // The exit node's default route, exactly as `route_updater` builds it.
        let exit = PeerId(7);
        let mut table = Table::default();
        table.insert("0.0.0.0/0".parse().unwrap(), RouteAction::Wireguard(exit));
        let mut router = Router::default();
        router.swap(table);

        // Quad-100 traffic a host really emits that is not a MagicDNS query.
        let probes = [
            syn_packet(client, QUAD_100, 853, 7),
            syn_packet(client, QUAD_100, 80, 7),
            udp_packet(client, QUAD_100, 443),
            icmp_packet(client, QUAD_100),
        ];

        // The premise: with the exit node's `/0` installed, these DO route to the peer.
        let leaked = router.route(probes.iter().cloned().map(PacketMut::from));
        assert_eq!(
            leaked.to_wireguard.get(&exit).map(Vec::len),
            Some(probes.len()),
            "0.0.0.0/0 matches 100.100.100.100 — every probe would be encrypted to the exit peer"
        );

        // The fix: none of them survive the pump's classification, so the router never sees them.
        // `Intercept::NotIntercepted` is the one and only arm on which the pump calls `up.send`.
        let update = dns_update(vec![udp_resolver("8.8.8.8:53")]);
        let env = test_env(None);
        let view = build_dns_view(&env, &update, None, true);
        let forwarded: Vec<PacketMut> = probes
            .iter()
            .filter(|pkt| matches!(plan_intercept(&view, pkt), Intercept::NotIntercepted))
            .cloned()
            .map(PacketMut::from)
            .collect();
        assert!(
            forwarded.is_empty(),
            "no quad-100 packet may reach the overlay: {} of {} were still forwarded",
            forwarded.len(),
            probes.len()
        );
        assert_eq!(
            router.route(forwarded),
            ts_overlay_router::outbound::Result::default(),
            "with the absorb in place the exit peer receives nothing addressed to the service IP"
        );
    }

    /// The two transports must agree that the service IP is local. The netstack transport gets it
    /// for free — `overlay_addresses` hands `100.100.100.100` to the netstack as an interface
    /// address, so quad-100 terminates there whatever the port or protocol (and smoltcp resets a TCP
    /// segment no socket accepts). The TUN transport has no application netstack, so
    /// `plan_intercept` must reach the same verdict for the same packets: consumed, never forwarded.
    ///
    /// "Consumed" is the shared property, not "reset": TCP/53 is now *served* on the TUN side (see
    /// `service_ip_tcp_dns_is_terminated_not_reset`), while the application netstack still has no
    /// TCP listener on `100.100.100.100:53` and resets it. What this test pins is the one invariant
    /// both transports must never break — no quad-100 packet reaches the overlay.
    #[tokio::test]
    async fn both_transports_absorb_service_ip_traffic() {
        use core::net::IpAddr;

        let client: SocketAddrV4 = "100.64.0.7:44321".parse().unwrap();
        const QUAD_100: [u8; 4] = [100, 100, 100, 100];

        assert!(
            crate::netstack_actor::overlay_addresses(&fixture_node(), false)
                .contains(&IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100))),
            "netstack mode: the service IP is a netstack interface address, so it absorbs quad-100"
        );

        let update = dns_update(vec![udp_resolver("8.8.8.8:53")]);
        let env = test_env(None);
        let view = build_dns_view(&env, &update, None, true);
        for pkt in [
            syn_packet(client, QUAD_100, 853, 7),
            syn_packet(client, QUAD_100, 53, 7),
            udp_packet(client, QUAD_100, 443),
            icmp_packet(client, QUAD_100),
        ] {
            assert!(
                !matches!(plan_intercept(&view, &pkt), Intercept::NotIntercepted),
                "tun mode must absorb the same quad-100 traffic the netstack terminates"
            );
        }
    }

    /// Defaults must apply when control supplies no knobs: name `tailscale0`, MTU `1280`, and the
    /// device prefix must be exactly the runtime-assigned `/32` passed in.
    #[test]
    fn defaults_and_prefix() {
        let cfg = TunConfig {
            name: None,
            mtu: None,
        };
        let dev = tun_config_from_control(&cfg, prefix());

        assert_eq!(dev.name, "tailscale0");
        assert_eq!(dev.mtu.get(), 1280);
        assert_eq!(dev.prefix, ipnet::IpNet::V4(prefix()));
    }

    /// `mtu = Some(0)` is invalid (NonZeroU16 rejects it) and must fall back to the 1280 default,
    /// while a real MTU is honored. A custom name is honored verbatim.
    #[test]
    fn mtu_zero_falls_back_and_overrides_honored() {
        let zero = TunConfig {
            name: Some("tun9".to_owned()),
            mtu: Some(0),
        };
        let dev_zero = tun_config_from_control(&zero, prefix());
        assert_eq!(dev_zero.name, "tun9");
        assert_eq!(
            dev_zero.mtu.get(),
            1280,
            "mtu=Some(0) must fall back to 1280"
        );

        let big = TunConfig {
            name: None,
            mtu: Some(9000),
        };
        let dev_big = tun_config_from_control(&big, prefix());
        assert_eq!(dev_big.mtu.get(), 9000, "a valid mtu must be honored");
    }

    // ---- The IPv6 MagicDNS service IP `fd7a:115c:a1e0::53` ----

    /// An IPv6/UDP query to `[fd7a:115c:a1e0::53]:53` is a MagicDNS query, and its reply comes
    /// back FROM that address over IPv6 TO the querier.
    #[tokio::test]
    async fn ipv6_service_ip_udp_query_round_trips() {
        use super::{ServiceIpPacket, build_dns_response, classify_service_ip};

        let client: SocketAddr = "[fd7a:115c:a1e0::1]:34567".parse().unwrap();
        let payload = b"hello-dns-query";
        let IpAddr::V6(client_ip) = client.ip() else {
            unreachable!()
        };
        let query_pkt = {
            let b =
                etherparse::PacketBuilder::ipv6(client_ip.octets(), MAGIC_DNS_IP_V6.octets(), 64)
                    .udp(client.port(), 53);
            let mut out = Vec::new();
            b.write(&mut out, payload).unwrap();
            out
        };
        let ServiceIpPacket::DnsQuery(q) = classify_service_ip(&query_pkt) else {
            panic!("[fd7a:115c:a1e0::53]:53/udp is a MagicDNS query");
        };
        assert_eq!(q.src, client);
        assert_eq!(q.dns_payload, payload);

        let reply = build_dns_response(client, b"an-answer");
        let sliced = etherparse::SlicedPacket::from_ip(&reply).expect("reply parses");
        let Some(etherparse::NetSlice::Ipv6(ip)) = sliced.net else {
            panic!("the reply to an IPv6 querier is IPv6");
        };
        assert_eq!(ip.header().source_addr(), MAGIC_DNS_IP_V6);
        assert_eq!(ip.header().destination_addr(), client_ip);
        assert_eq!(ip.header().hop_limit(), 64, "the reply's hop limit");
        let Some(etherparse::TransportSlice::Udp(udp)) = sliced.transport else {
            panic!("the reply is UDP");
        };
        assert_eq!(udp.source_port(), 53);
        assert_eq!(udp.destination_port(), client.port());
        assert_eq!(udp.payload(), b"an-answer");
        assert_eq!(
            udp.to_header()
                .calc_checksum_ipv6_raw(MAGIC_DNS_IP_V6.octets(), client_ip.octets(), udp.payload())
                .unwrap(),
            udp.checksum(),
            "the IPv6 UDP checksum (mandatory) covers the pseudo-header"
        );

        // And the pump answers it inline, like quad-100, with IPv6 enabled.
        let view = build_dns_view(&test_env_with(None, true), &dns_update(vec![]), None, true);
        let query = build_query(0x6006, &["nope", "user", "ts", "net"]);
        let pkt = {
            let b =
                etherparse::PacketBuilder::ipv6(client_ip.octets(), MAGIC_DNS_IP_V6.octets(), 64)
                    .udp(client.port(), 53);
            let mut out = Vec::new();
            b.write(&mut out, &query).unwrap();
            out
        };
        assert!(
            matches!(plan_intercept(&view, &pkt), Intercept::Reply { src, .. } if src == client),
            "an IPv6 MagicDNS query is answered, never forwarded to the overlay"
        );
    }

    /// The IPv6 service IP absorbs everything, as quad-100 does (Go `handleLocalPackets` absorbs
    /// both): TCP/53 goes to the DNS-over-TCP service, another TCP port gets an IPv6 RST from the
    /// service IP, other UDP is dropped. An IPv6 packet to any other address is not ours.
    #[test]
    fn ipv6_service_ip_absorbs_everything() {
        use super::{ServiceIpPacket, classify_service_ip};

        let client: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
        let tcp = |dst: Ipv6Addr, port: u16| {
            let b = etherparse::PacketBuilder::ipv6(client.octets(), dst.octets(), 64)
                .tcp(44321, port, 1000, 1024)
                .syn();
            let mut out = Vec::new();
            b.write(&mut out, &[]).unwrap();
            out
        };
        let udp = |dst: Ipv6Addr, port: u16| {
            let b =
                etherparse::PacketBuilder::ipv6(client.octets(), dst.octets(), 64).udp(44321, port);
            let mut out = Vec::new();
            b.write(&mut out, b"x").unwrap();
            out
        };

        assert!(matches!(
            classify_service_ip(&tcp(MAGIC_DNS_IP_V6, 53)),
            ServiceIpPacket::DnsStream
        ));
        let ServiceIpPacket::Absorbed { reset: Some(rst) } =
            classify_service_ip(&tcp(MAGIC_DNS_IP_V6, 853))
        else {
            panic!("an unserved IPv6 service IP TCP port is reset");
        };
        let sliced = etherparse::SlicedPacket::from_ip(&rst).unwrap();
        let Some(etherparse::NetSlice::Ipv6(ip)) = sliced.net else {
            panic!("the RST to an IPv6 prober is IPv6");
        };
        assert_eq!(ip.header().source_addr(), MAGIC_DNS_IP_V6);
        assert_eq!(ip.header().destination_addr(), client);
        assert_eq!(ip.header().hop_limit(), 64, "the RST's hop limit");
        let Some(etherparse::TransportSlice::Tcp(seg)) = sliced.transport else {
            panic!("the RST is TCP");
        };
        assert!(seg.rst() && seg.ack(), "an un-ACKed SYN gets RST|ACK");
        assert_eq!((seg.source_port(), seg.destination_port()), (853, 44321));
        assert_eq!(seg.sequence_number(), 0);
        assert_eq!(
            seg.acknowledgment_number(),
            1001,
            "SYN occupies one sequence number"
        );
        assert_eq!(
            seg.calc_checksum_ipv6(MAGIC_DNS_IP_V6.octets(), client.octets())
                .unwrap(),
            seg.checksum(),
            "the IPv6 TCP checksum covers the pseudo-header"
        );
        assert!(matches!(
            classify_service_ip(&udp(MAGIC_DNS_IP_V6, 443)),
            ServiceIpPacket::Absorbed { reset: None }
        ));

        let elsewhere: Ipv6Addr = "fd7a:115c:a1e0::2".parse().unwrap();
        assert!(matches!(
            classify_service_ip(&udp(elsewhere, 53)),
            ServiceIpPacket::Foreign
        ));
        assert!(matches!(
            classify_service_ip(&tcp(elsewhere, 53)),
            ServiceIpPacket::Foreign
        ));
    }

    /// Go `net/dns/manager_tcp_test.go:TestDNSOverTCP`, over the IPv6 service IP: two
    /// length-prefixed `A` queries written back to back on one connection to
    /// `[fd7a:115c:a1e0::53]:53` are both answered on it, each with its name's address. Driven
    /// through the UP pump's admission (`plan_intercept`) and the production service netstack
    /// exactly as the TUN drives them.
    #[tokio::test]
    async fn dns_over_tcp_on_the_ipv6_service_ip() {
        use netstack::{CreateSocket, HasChannel, netcore::NetstackControl};
        use std::sync::atomic::{AtomicBool, Ordering};

        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let client: SocketAddr = "[fd7a:115c:a1e0::1]:44321".parse().unwrap();
        let mut joinset = tokio::task::JoinSet::new();

        // Go's two hosts, `dave` and `bradfitz`, as two tailnet peers.
        let mut dave = exit_peer("dave", "100.64.0.4", 1080);
        dave.tailnet = Some("user.ts.net".to_owned());
        let mut brad = exit_peer("bradfitz", "100.64.0.5", 1080);
        brad.tailnet = Some("user.ts.net".to_owned());
        brad.id = 3;
        brad.node_key = [2u8; 32].into();
        brad.tailnet_address.ipv6 = "fd7a:115c:a1e0::3/128".parse().unwrap();
        let mut db = PeerDb::default();
        db.upsert(&dave);
        db.upsert(&brad);
        // `enable_ipv6` on in the view: that is what gives the service netstack its IPv6 listener.
        let view = build_dns_view(
            &test_env(None),
            &dns_update(vec![]),
            Some(Arc::new(db)),
            true,
        );
        let (_view_tx, view_rx) = watch::channel(Arc::new(view));
        // The bridge below stands in for the UP pump: each IPv6 segment the client sends goes
        // through `plan_intercept` first, as the pump's admission does, so a classifier that
        // turned away ordinary segments (a SYN carrying MSS or window-scale options, a segment
        // with data) fails here. Records that both kinds were seen.
        let pump_view = view_rx.clone();
        let saw_syn_with_options = Arc::new(AtomicBool::new(false));
        let saw_data = Arc::new(AtomicBool::new(false));
        let (pump_syn, pump_data) = (saw_syn_with_options.clone(), saw_data.clone());

        let (unused_stack, _unused_pipe) = netstack::piped(netstack::netcore::Config::default());
        let forward_channel = unused_stack.command_channel();
        let (service_tx, mut service_rx) =
            spawn_dns_tcp_netstack(&mut joinset, 1280, view_rx, forward_channel).await;

        let (mut client_stack, mut client_pipe) = netstack::piped(netstack::netcore::Config {
            mtu: 1280,
            ..Default::default()
        });
        let client_channel = client_stack.command_channel();
        joinset.spawn(async move { client_stack.run_tokio().await });
        // The client holds both families, so the same stack also checks quad-100 with IPv6 on.
        client_channel
            .set_ips([client.ip(), IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))])
            .await
            .expect("client netstack takes its addresses");
        let client_out = client_pipe.tx.clone();
        joinset.spawn(async move {
            while let Some(pkt) = service_rx.recv_async().await {
                client_out.send_async(&pkt).await;
            }
        });
        joinset.spawn(async move {
            while let Some(pkt) = client_pipe.rx.recv_async().await {
                if pkt.first().map(|b| b >> 4) == Some(6) {
                    let parsed = etherparse::SlicedPacket::from_ip(&pkt).expect("an IPv6 packet");
                    let Some(etherparse::TransportSlice::Tcp(tcp)) = parsed.transport else {
                        panic!("the client sends only TCP");
                    };
                    if tcp.syn() && tcp.data_offset() > 5 {
                        pump_syn.store(true, Ordering::Relaxed);
                    }
                    if !tcp.payload().is_empty() {
                        pump_data.store(true, Ordering::Relaxed);
                    }
                    assert!(
                        matches!(
                            plan_intercept(&pump_view.borrow(), &pkt),
                            Intercept::DnsStream
                        ),
                        "the UP pump admits every client segment to [fd7a:115c:a1e0::53]:53"
                    );
                }
                service_tx.send_async(&pkt).await;
            }
        });

        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client_channel.tcp_connect(
                client,
                SocketAddr::new(MAGIC_DNS_IP_V6.into(), MAGIC_DNS_PORT),
            ),
        )
        .await
        .expect("the handshake completes")
        .expect("the service netstack accepts on the IPv6 service IP");

        let want = [
            (0x0d0d_u16, "dave", [100, 64, 0, 4]),
            (0x0b0b_u16, "bradfitz", [100, 64, 0, 5]),
        ];
        for (id, host, _) in want {
            // Go's requests carry an EDNS(0) OPT record (`addEDNS`).
            let query = build_edns_query(id, &[host, "user", "ts", "net"], 4095);
            let len = u16::try_from(query.len()).unwrap();
            stream.write_all(&len.to_be_bytes()).await.unwrap();
            stream.write_all(&query).await.unwrap();
        }
        for (id, host, addr) in want {
            let mut len_buf = [0u8; 2];
            stream
                .read_exact(&mut len_buf)
                .await
                .expect("length prefix");
            let mut answer = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
            stream.read_exact(&mut answer).await.expect("answer");
            assert_eq!(
                u16::from_be_bytes([answer[0], answer[1]]),
                id,
                "{host}: in order"
            );
            assert_eq!(answer[3] & 0x0F, 0, "{host}: NOERROR");
            assert_eq!(
                u16::from_be_bytes([answer[6], answer[7]]),
                1,
                "{host}: one answer"
            );
            // Go parses the question back, then the first answer's type and A data.
            let question = build_query(id, &[host, "user", "ts", "net"]);
            assert_eq!(
                answer[12..question.len()],
                question[12..],
                "{host}: the question is echoed"
            );
            let rr = question.len();
            let rr = if answer[rr] & 0xC0 == 0xC0 {
                rr + 2
            } else {
                rr + answer[rr..].iter().position(|b| *b == 0).unwrap() + 1
            };
            assert_eq!(
                u16::from_be_bytes([answer[rr], answer[rr + 1]]),
                1,
                "{host}: an A record"
            );
            assert_eq!(
                u16::from_be_bytes([answer[rr + 8], answer[rr + 9]]),
                4,
                "{host}: four bytes of A data"
            );
            assert_eq!(answer[rr + 10..rr + 14], addr, "{host}: its address");
        }

        assert!(
            saw_syn_with_options.load(Ordering::Relaxed),
            "admission saw a SYN carrying TCP options"
        );
        assert!(
            saw_data.load(Ordering::Relaxed),
            "admission saw a segment carrying data"
        );

        // With IPv6 on the service stack still serves quad-100.
        let v4_client = SocketAddr::from((Ipv4Addr::new(100, 64, 0, 1), 44323));
        let mut v4 = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client_channel.tcp_connect(
                v4_client,
                SocketAddr::new(MAGIC_DNS_IP.into(), MAGIC_DNS_PORT),
            ),
        )
        .await
        .expect("the handshake completes")
        .expect("quad-100 is still accepted with IPv6 on");
        let query = build_query(0x0404, &["dave", "user", "ts", "net"]);
        let len = u16::try_from(query.len()).unwrap();
        v4.write_all(&len.to_be_bytes()).await.unwrap();
        v4.write_all(&query).await.unwrap();
        let mut len_buf = [0u8; 2];
        v4.read_exact(&mut len_buf).await.expect("length prefix");
        let mut answer = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
        v4.read_exact(&mut answer).await.expect("answer");
        assert_eq!(u16::from_be_bytes([answer[0], answer[1]]), 0x0404);
        assert_eq!(&answer[answer.len() - 4..], &[100, 64, 0, 4]);
    }

    /// Without `enable_ipv6` the service netstack owns only quad-100: a connection to the IPv6
    /// service IP is never accepted (nothing routes it there either).
    #[tokio::test]
    async fn dns_over_tcp_is_not_served_on_ipv6_when_ipv6_is_off() {
        use netstack::{CreateSocket, HasChannel, netcore::NetstackControl};

        let client: SocketAddr = "[fd7a:115c:a1e0::1]:44322".parse().unwrap();
        let mut joinset = tokio::task::JoinSet::new();
        let view = build_dns_view(&test_env(None), &dns_update(vec![]), None, false);
        let (_view_tx, view_rx) = watch::channel(Arc::new(view));
        let (unused_stack, _unused_pipe) = netstack::piped(netstack::netcore::Config::default());
        let (service_tx, mut service_rx) =
            spawn_dns_tcp_netstack(&mut joinset, 1280, view_rx, unused_stack.command_channel())
                .await;

        let (mut client_stack, mut client_pipe) = netstack::piped(netstack::netcore::Config {
            mtu: 1280,
            ..Default::default()
        });
        let client_channel = client_stack.command_channel();
        joinset.spawn(async move { client_stack.run_tokio().await });
        client_channel.set_ips([client.ip()]).await.unwrap();
        let client_out = client_pipe.tx.clone();
        joinset.spawn(async move {
            while let Some(pkt) = service_rx.recv_async().await {
                client_out.send_async(&pkt).await;
            }
        });
        joinset.spawn(async move {
            while let Some(pkt) = client_pipe.rx.recv_async().await {
                service_tx.send_async(&pkt).await;
            }
        });

        let connected = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client_channel.tcp_connect(
                client,
                SocketAddr::new(MAGIC_DNS_IP_V6.into(), MAGIC_DNS_PORT),
            ),
        )
        .await;
        assert!(
            !matches!(connected, Ok(Ok(_))),
            "the IPv6 service IP is not served without enable_ipv6"
        );
    }

    /// Go `net/tsaddr/tsaddr_test.go:TestTailscaleServiceIPv6`: the IPv6 service IP prints as
    /// `fd7a:115c:a1e0::53`.
    #[test]
    fn tailscale_service_ipv6() {
        assert_eq!(MAGIC_DNS_IP_V6.to_string(), "fd7a:115c:a1e0::53");
    }

    /// A packet to a service IP whose base header parses but whose transport does not is still
    /// absorbed — never `Foreign`, which would hand it to the overlay router (whose fixed-offset
    /// destination read matches an exit node's default route). The same corruption aimed
    /// elsewhere keeps its old disposition, and bytes with no readable base header stay `Foreign`.
    #[tokio::test]
    async fn malformed_service_ip_packets_are_absorbed_not_forwarded() {
        use super::{ServiceIpPacket, classify_service_ip};

        // A TCP SYN with its data offset set to 15 words (60 bytes), past the end of the packet.
        let bad_offset = |mut pkt: Vec<u8>, ip_len: usize| {
            pkt[ip_len + 12] = 0xF0;
            pkt
        };
        let v4_client = [100, 64, 0, 7];
        let v6_client: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
        let syn4 = |dst: [u8; 4]| {
            let b = etherparse::PacketBuilder::ipv4(v4_client, dst, 64)
                .tcp(44321, 53, 7, 1024)
                .syn();
            let mut out = Vec::new();
            b.write(&mut out, &[]).unwrap();
            bad_offset(out, 20)
        };
        let syn6 = |dst: Ipv6Addr| {
            let b = etherparse::PacketBuilder::ipv6(v6_client.octets(), dst.octets(), 64)
                .tcp(44321, 53, 7, 1024)
                .syn();
            let mut out = Vec::new();
            b.write(&mut out, &[]).unwrap();
            bad_offset(out, 40)
        };

        // An IPv4 header whose IHL (15 words) promises options the packet does not carry: the
        // overlay router still reads the destination from the fixed 20 bytes.
        let truncated_options = {
            let b =
                etherparse::PacketBuilder::ipv4(v4_client, [100, 100, 100, 100], 64).udp(44321, 53);
            let mut out = Vec::new();
            b.write(&mut out, b"q").unwrap();
            out[0] = 0x4F;
            out
        };
        for (pkt, what) in [
            (syn4([100, 100, 100, 100]), "IPv4 to quad-100"),
            (syn6(MAGIC_DNS_IP_V6), "IPv6 to fd7a:115c:a1e0::53"),
            (truncated_options, "IPv4 to quad-100 with truncated options"),
        ] {
            assert!(
                etherparse::SlicedPacket::from_ip(&pkt).is_err(),
                "{what}: the fixture must not parse"
            );
            assert!(
                matches!(
                    classify_service_ip(&pkt),
                    ServiceIpPacket::Absorbed { reset: None }
                ),
                "{what}: absorbed silently"
            );
            let view = build_dns_view(&test_env(None), &dns_update(vec![]), None, false);
            assert!(matches!(
                plan_intercept(&view, &pkt),
                Intercept::Absorbed { reset: None }
            ));
        }

        for pkt in [syn4([192, 0, 2, 10]), syn6("2001:db8::10".parse().unwrap())] {
            assert!(matches!(
                classify_service_ip(&pkt),
                ServiceIpPacket::Foreign
            ));
        }
        assert!(matches!(
            classify_service_ip(&[0x45, 0]),
            ServiceIpPacket::Foreign
        ));
        assert!(matches!(
            classify_service_ip(&[0x60; 8]),
            ServiceIpPacket::Foreign
        ));
    }

    /// One packet to `dst:port` over `proto` (a bare SYN for TCP, a one-byte datagram for UDP),
    /// from a client of `dst`'s family. Go's `ShouldNotLeakQuad100` cases build the same shapes.
    fn service_probe(dst: IpAddr, tcp: bool, port: u16) -> Vec<u8> {
        let b = match dst {
            IpAddr::V4(dst) => etherparse::PacketBuilder::ipv4([100, 64, 0, 7], dst.octets(), 64),
            IpAddr::V6(dst) => etherparse::PacketBuilder::ipv6(
                "fd7a:115c:a1e0::1".parse::<Ipv6Addr>().unwrap().octets(),
                dst.octets(),
                64,
            ),
        };
        let mut out = Vec::new();
        if tcp {
            b.tcp(9999, port, 1000, 1024)
                .syn()
                .write(&mut out, &[])
                .unwrap();
        } else {
            b.udp(9999, port).write(&mut out, b"x").unwrap();
        }
        out
    }

    /// Go `wgengine/netstack:TestHandleLocalPackets`'s seven named `ShouldNotLeakQuad100_*` cases:
    /// each is absorbed by the UP pump, never forwarded to the overlay. An unserved TCP port is
    /// answered with a RST from the service IP (Go's `acceptTCP` RST); UDP is dropped.
    #[tokio::test]
    async fn service_ip_go_leak_cases_are_absorbed() {
        let view = build_dns_view(&test_env_with(None, true), &dns_update(vec![]), None, true);
        for (name, tcp, dst, port) in [
            ("TCP-853-DoT-v4", true, IpAddr::V4(MAGIC_DNS_IP), 853),
            ("TCP-443-DoH-v4", true, IpAddr::V4(MAGIC_DNS_IP), 443),
            ("TCP-9000-stray-v4", true, IpAddr::V4(MAGIC_DNS_IP), 9000),
            ("UDP-853-DoQ-v4", false, IpAddr::V4(MAGIC_DNS_IP), 853),
            ("UDP-443-v4", false, IpAddr::V4(MAGIC_DNS_IP), 443),
            ("TCP-853-DoT-v6", true, IpAddr::V6(MAGIC_DNS_IP_V6), 853),
            ("UDP-443-v6", false, IpAddr::V6(MAGIC_DNS_IP_V6), 443),
        ] {
            match plan_intercept(&view, &service_probe(dst, tcp, port)) {
                Intercept::Absorbed { reset } => {
                    assert_eq!(reset.is_some(), tcp, "{name}: RST for TCP only");
                }
                _ => panic!("{name}: leaked (not absorbed)"),
            }
        }
    }

    /// Go `TestHandleLocalPackets/ShouldNotLeakQuad100_AllPorts`: every port 1–65535, TCP and UDP,
    /// on both service IPs, stays in the pump. Port 53 is served (UDP answered or dropped as
    /// malformed, TCP handed to the DNS-over-TCP netstack); every other port is absorbed. With
    /// `enable_ipv6` off the IPv6 service IP is still absorbed on every port, with no answer at all.
    #[tokio::test]
    async fn service_ip_absorbs_every_port_on_both_families() {
        for enable_ipv6 in [true, false] {
            let view = build_dns_view(
                &test_env_with(None, enable_ipv6),
                &dns_update(vec![]),
                None,
                enable_ipv6,
            );
            for dst in [IpAddr::V4(MAGIC_DNS_IP), IpAddr::V6(MAGIC_DNS_IP_V6)] {
                let served = dst.is_ipv4() || enable_ipv6;
                for tcp in [true, false] {
                    for port in 1..=u16::MAX {
                        let plan = plan_intercept(&view, &service_probe(dst, tcp, port));
                        let ok = match (&plan, served, port == MAGIC_DNS_PORT, tcp) {
                            (Intercept::Absorbed { reset: None }, false, _, _) => true,
                            (Intercept::DnsStream, true, true, true) => true,
                            (Intercept::Dropped | Intercept::Reply { .. }, true, true, false) => {
                                true
                            }
                            (Intercept::Absorbed { reset }, true, false, _) => {
                                reset.is_some() == tcp
                            }
                            _ => false,
                        };
                        assert!(
                            ok,
                            "dst={dst} tcp={tcp} port={port} enable_ipv6={enable_ipv6}: \
                             unexpected plan (leaked or wrongly served)"
                        );
                    }
                }
            }
        }
    }

    /// Without `Config::enable_ipv6` the IPv6 service IP is absorbed but not served: a UDP/53
    /// query gets no reply, a TCP/53 SYN is not handed to the DNS-over-TCP netstack and an unserved
    /// port gets no RST. Quad-100 is served either way.
    #[tokio::test]
    async fn ipv6_service_ip_is_not_served_when_ipv6_is_off() {
        let off = build_dns_view(
            &test_env_with(None, false),
            &dns_update(vec![]),
            None,
            false,
        );
        let on = build_dns_view(&test_env_with(None, true), &dns_update(vec![]), None, true);
        let query = build_query(0x6007, &["nope", "user", "ts", "net"]);
        let udp6 = {
            let b = etherparse::PacketBuilder::ipv6(
                "fd7a:115c:a1e0::1".parse::<Ipv6Addr>().unwrap().octets(),
                MAGIC_DNS_IP_V6.octets(),
                64,
            )
            .udp(34567, 53);
            let mut out = Vec::new();
            b.write(&mut out, &query).unwrap();
            out
        };
        assert!(matches!(
            plan_intercept(&on, &udp6),
            Intercept::Reply { .. }
        ));
        assert!(matches!(
            plan_intercept(&off, &udp6),
            Intercept::Absorbed { reset: None }
        ));
        let v6 = IpAddr::V6(MAGIC_DNS_IP_V6);
        assert!(matches!(
            plan_intercept(&on, &service_probe(v6, true, 53)),
            Intercept::DnsStream
        ));
        for (tcp, port) in [(true, 53), (true, 853), (false, 443)] {
            assert!(
                matches!(
                    plan_intercept(&off, &service_probe(v6, tcp, port)),
                    Intercept::Absorbed { reset: None }
                ),
                "tcp={tcp} port={port}: absorbed silently with IPv6 off"
            );
        }
        let v4 = IpAddr::V4(MAGIC_DNS_IP);
        assert!(matches!(
            plan_intercept(&off, &service_probe(v4, true, 53)),
            Intercept::DnsStream
        ));
        assert!(matches!(
            plan_intercept(&off, &service_probe(v4, true, 853)),
            Intercept::Absorbed { reset: Some(_) }
        ));
    }

    /// Go validates the TCP and UDP checksum of every packet before its netstack sees it
    /// (`gro.RXChecksumOffload`; `Test_RXChecksumOffload`'s bad-checksum rows) and drops a failure
    /// unanswered. Here that holds for the IPv6 service IP: a UDP/53 query with a wrong checksum
    /// (or a zero checksum field, which Rust refuses outright over IPv6 and Go does not single
    /// out) gets no reply and no forward, a TCP/53 segment with a wrong checksum is not injected
    /// into the service netstack, and one to an unserved port gets no RST. The IPv4 path is
    /// unchanged by this PR: a quad-100 UDP query with no checksum (legal over IPv4) is still
    /// answered.
    #[tokio::test]
    async fn ipv6_service_ip_packets_with_a_bad_checksum_are_absorbed_unanswered() {
        use super::{ServiceIpPacket, classify_service_ip};

        let on = build_dns_view(&test_env_with(None, true), &dns_update(vec![]), None, true);
        let client: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
        let query = build_query(0x6008, &["nope", "user", "ts", "net"]);
        let udp6 = {
            let b = etherparse::PacketBuilder::ipv6(client.octets(), MAGIC_DNS_IP_V6.octets(), 64)
                .udp(34567, 53);
            let mut out = Vec::new();
            b.write(&mut out, &query).unwrap();
            out
        };
        assert!(
            matches!(plan_intercept(&on, &udp6), Intercept::Reply { .. }),
            "the fixture with its correct checksum is answered"
        );
        // The UDP checksum is at bytes 6..8 of the UDP header, after the 40-byte IPv6 header.
        for (bad, what) in [
            ([0, 0], "zero (invalid over IPv6)"),
            ([0xde, 0xad], "wrong"),
        ] {
            let mut pkt = udp6.clone();
            pkt[46..48].copy_from_slice(&bad);
            assert!(
                matches!(
                    classify_service_ip(&pkt),
                    ServiceIpPacket::Absorbed { reset: None }
                ),
                "UDP/53 with a {what} checksum: absorbed"
            );
            assert!(
                matches!(
                    plan_intercept(&on, &pkt),
                    Intercept::Absorbed { reset: None }
                ),
                "UDP/53 with a {what} checksum: no reply, no forward"
            );
        }

        // The TCP checksum is at bytes 16..18 of the TCP header.
        let v6 = IpAddr::V6(MAGIC_DNS_IP_V6);
        for port in [53, 853] {
            let mut pkt = service_probe(v6, true, port);
            pkt[56] ^= 0xff;
            assert!(
                matches!(
                    plan_intercept(&on, &pkt),
                    Intercept::Absorbed { reset: None }
                ),
                "TCP/{port} with a wrong checksum: not injected, no RST"
            );
        }

        // IPv4 keeps its behaviour: a UDP checksum of zero means "none" and is answered.
        let mut udp4 = {
            let b = etherparse::PacketBuilder::ipv4([100, 64, 0, 7], MAGIC_DNS_IP.octets(), 64)
                .udp(34567, 53);
            let mut out = Vec::new();
            b.write(&mut out, &query).unwrap();
            out
        };
        udp4[26..28].copy_from_slice(&[0, 0]);
        assert!(matches!(
            plan_intercept(&on, &udp4),
            Intercept::Reply { .. }
        ));
    }

    /// Go `wgengine/netstack/gro:Test_RXChecksumOffload`'s two IPv6 rows, `tcp6 with ext header
    /// valid csum` and `tcp6 with ext header invalid csum`, on the IPv6 service IP: Go's segment
    /// (ACK|PSH, seq 1, ack 1, window 3000, 100 bytes of data) behind an 8-byte destination-options
    /// header, sent to TCP/53. The invalid row matches Go: byte 16 of the TCP header inverted, the
    /// segment is absorbed with no injection and no RST (Go's `wantPB = false`). The valid row is
    /// not ported. It shows only that Go admits the packet to gVisor, which parses the extension
    /// header; it runs no TCP/53 exchange. Here any extension header to the IPv6 service IP is
    /// absorbed silently ([`super::ipv6_plain_tcp_or_udp`]), because the private service netstack
    /// (smoltcp 0.14) drops a TCP segment behind a destination-options header. The same segment
    /// without the extension header is injected, so the extension header alone decides it. On an unserved port neither gets a RST. Go's four
    /// IPv4 rows are out of scope: this PR leaves the IPv4 checksum policy and fragment handling as
    /// they were.
    #[tokio::test]
    async fn ipv6_service_ip_tcp_behind_destination_options_is_absorbed() {
        use super::{ServiceIpPacket, classify_service_ip};

        let on = build_dns_view(&test_env_with(None, true), &dns_update(vec![]), None, true);
        let client: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
        let payload = [0x5a_u8; 100];
        // Go's `tcp6ExtHeader`: IPv6 (next header 60) + destination options (next header TCP,
        // length 0, six Pad1 bytes) + TCP + payload.
        let segment = |dst_port: u16| {
            let mut tcp = etherparse::TcpHeader::new(1, dst_port, 1, 3000);
            tcp.ack = true;
            tcp.psh = true;
            tcp.acknowledgment_number = 1;
            tcp.checksum = tcp
                .calc_checksum_ipv6_raw(client.octets(), MAGIC_DNS_IP_V6.octets(), &payload)
                .unwrap();
            let tcp = tcp.to_bytes();
            assert_eq!(tcp.len(), 20, "Go's DataOffset 20");
            let mut out = vec![0x60, 0, 0, 0];
            out.extend_from_slice(&u16::try_from(8 + 20 + payload.len()).unwrap().to_be_bytes());
            out.extend_from_slice(&[60, 64]);
            out.extend_from_slice(&client.octets());
            out.extend_from_slice(&MAGIC_DNS_IP_V6.octets());
            out.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&tcp);
            out.extend_from_slice(&payload);
            out
        };
        // Go's `tcp6ExtHeaderInvalidCsum`: `at = 40 + 8 + 16`, inverted.
        let invalid = |mut pkt: Vec<u8>| {
            pkt[40 + 8 + 16] = !pkt[40 + 8 + 16];
            pkt
        };
        // The same packet with the extension header taken out: next header TCP, 8 bytes shorter.
        let bare = |pkt: &[u8]| {
            let mut out = pkt[..40].to_vec();
            out[6] = 6;
            let plen = u16::from_be_bytes([pkt[4], pkt[5]]) - 8;
            out[4..6].copy_from_slice(&plen.to_be_bytes());
            out.extend_from_slice(&pkt[48..]);
            out
        };

        assert!(
            matches!(
                plan_intercept(&on, &bare(&segment(53))),
                Intercept::DnsStream
            ),
            "the segment itself is valid: bare, it is injected"
        );
        assert!(matches!(
            plan_intercept(&on, &bare(&segment(853))),
            Intercept::Absorbed { reset: Some(_) }
        ));
        for (pkt, what) in [
            (segment(53), "a valid TCP/53 segment (Go: delivered)"),
            (
                invalid(segment(53)),
                "an invalid TCP/53 segment (Go: dropped)",
            ),
            (segment(853), "a valid TCP/853 segment"),
            (invalid(segment(853)), "an invalid TCP/853 segment"),
        ] {
            assert!(
                matches!(
                    classify_service_ip(&pkt),
                    ServiceIpPacket::Absorbed { reset: None }
                ),
                "{what} behind destination options: absorbed"
            );
            assert!(
                matches!(
                    plan_intercept(&on, &pkt),
                    Intercept::Absorbed { reset: None }
                ),
                "{what} behind destination options: not injected, no RST"
            );
        }
    }

    /// The IPv6 UDP and TCP checksums when the computed value is zero. A TCP sender may write it
    /// as `0x0000` or `0xffff` (the two zeros of ones' complement), and both are accepted. A UDP
    /// sender must write `0xffff`: over IPv6 `0x0000` means "no checksum", which is invalid
    /// (RFC 8200 §8.1), so it is absorbed unanswered. The fixtures put the value that makes the
    /// sum come out zero in a 16-bit field the classifier does not otherwise read: the TCP window
    /// and the DNS message ID.
    #[tokio::test]
    async fn ipv6_service_ip_computed_zero_checksum_encodings() {
        use super::{ServiceIpPacket, classify_service_ip};

        let on = build_dns_view(&test_env_with(None, true), &dns_update(vec![]), None, true);
        let client: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
        let builder =
            || etherparse::PacketBuilder::ipv6(client.octets(), MAGIC_DNS_IP_V6.octets(), 64);

        // TCP: the checksum is at bytes 16..18 of the TCP header (56..58 of the packet).
        let syn = |window: u16| {
            let mut out = Vec::new();
            builder()
                .tcp(9999, 53, 1000, window)
                .syn()
                .write(&mut out, &[])
                .unwrap();
            out
        };
        let filler = u16::from_be_bytes(syn(0)[56..58].try_into().unwrap());
        let zero_tcp = syn(filler);
        assert_eq!(
            zero_tcp[56..58],
            [0, 0],
            "the TCP checksum computes to zero"
        );
        let mut ones_tcp = zero_tcp.clone();
        ones_tcp[56..58].copy_from_slice(&[0xff, 0xff]);
        for (pkt, what) in [(&zero_tcp, "0x0000"), (&ones_tcp, "0xffff")] {
            assert!(
                matches!(classify_service_ip(pkt), ServiceIpPacket::DnsStream),
                "TCP/53 with a zero sum written as {what}: injected"
            );
        }
        let mut wrong_tcp = zero_tcp.clone();
        wrong_tcp[56..58].copy_from_slice(&[0xff, 0xfe]);
        assert!(matches!(
            classify_service_ip(&wrong_tcp),
            ServiceIpPacket::Absorbed { reset: None }
        ));

        // UDP: the checksum is at bytes 6..8 of the UDP header (46..48 of the packet).
        let query = |id: u16| {
            let mut out = Vec::new();
            builder()
                .udp(34567, 53)
                .write(&mut out, &build_query(id, &["nope", "user", "ts", "net"]))
                .unwrap();
            out
        };
        let filler = u16::from_be_bytes(query(0)[46..48].try_into().unwrap());
        let ones_udp = query(filler);
        assert_eq!(
            ones_udp[46..48],
            [0xff, 0xff],
            "a UDP sum of zero is written as 0xffff"
        );
        assert!(matches!(
            classify_service_ip(&ones_udp),
            ServiceIpPacket::DnsQuery(_)
        ));
        assert!(matches!(
            plan_intercept(&on, &ones_udp),
            Intercept::Reply { .. }
        ));
        let mut zero_udp = ones_udp.clone();
        zero_udp[46..48].copy_from_slice(&[0, 0]);
        assert!(
            matches!(
                plan_intercept(&on, &zero_udp),
                Intercept::Absorbed { reset: None }
            ),
            "UDP/53 with a zero sum written as 0x0000: no reply, no forward"
        );
    }

    /// The IPv6 payload length must name exactly the bytes after the fixed header, and the UDP
    /// length must be all of them. Go checksums the whole rest of the buffer with that length in
    /// the pseudo-header (`gro.RXChecksumOffload`), so it drops both cases below, while etherparse
    /// would cut each to its declared length and check only that. Rust requires the exact lengths
    /// outright, which is stricter than Go: Go's sum can pass extra bytes that leave it unchanged.
    /// Each is absorbed unanswered, with the UDP header and checksum left as they were for the
    /// query itself.
    #[tokio::test]
    async fn ipv6_service_ip_length_mismatches_are_absorbed_unanswered() {
        use super::{ServiceIpPacket, classify_service_ip};

        let on = build_dns_view(&test_env_with(None, true), &dns_update(vec![]), None, true);
        let client: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
        let udp6 = {
            let mut out = Vec::new();
            etherparse::PacketBuilder::ipv6(client.octets(), MAGIC_DNS_IP_V6.octets(), 64)
                .udp(34567, 53)
                .write(
                    &mut out,
                    &build_query(0x600b, &["nope", "user", "ts", "net"]),
                )
                .unwrap();
            out
        };
        assert!(matches!(
            plan_intercept(&on, &udp6),
            Intercept::Reply { .. }
        ));
        let plen = u16::from_be_bytes([udp6[4], udp6[5]]);

        // Two more bytes inside the IPv6 payload, past the UDP length (review 71's case).
        let mut longer_payload = udp6.clone();
        longer_payload[4..6].copy_from_slice(&(plen + 2).to_be_bytes());
        longer_payload.extend_from_slice(&[0, 0]);
        // Two bytes after the IPv6 payload.
        let mut trailing = udp6.clone();
        trailing.extend_from_slice(&[0, 0]);
        // The same for a TCP/53 SYN, which would otherwise be injected.
        let mut trailing_tcp = service_probe(IpAddr::V6(MAGIC_DNS_IP_V6), true, 53);
        assert!(matches!(
            plan_intercept(&on, &trailing_tcp),
            Intercept::DnsStream
        ));
        trailing_tcp.extend_from_slice(&[0, 0]);

        for (pkt, what) in [
            (longer_payload, "a UDP length shorter than the IPv6 payload"),
            (trailing, "UDP bytes after the IPv6 payload"),
            (trailing_tcp, "TCP bytes after the IPv6 payload"),
        ] {
            assert!(
                matches!(
                    classify_service_ip(&pkt),
                    ServiceIpPacket::Absorbed { reset: None }
                ),
                "{what}: absorbed"
            );
            assert!(
                matches!(
                    plan_intercept(&on, &pkt),
                    Intercept::Absorbed { reset: None }
                ),
                "{what}: no reply, no forward"
            );
        }
    }

    /// Zero lengths with transport bytes behind them: an IPv6 payload length of zero (a jumbogram's,
    /// RFC 2675, but with no Jumbo Payload option) in front of a UDP query or a TCP SYN, and a UDP
    /// length of zero on either family. Each is absorbed unanswered, even when the transport
    /// checksum matches. Etherparse reads each as "use the rest of the buffer", so without the
    /// checks a query that is otherwise ordinary would be answered, or forwarded upstream.
    #[tokio::test]
    async fn service_ip_zero_length_transport_forms_are_absorbed_unanswered() {
        use super::{ServiceIpPacket, classify_service_ip};

        let on = build_dns_view(&test_env_with(None, true), &dns_update(vec![]), None, true);
        let client: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
        let query = build_query(0x600a, &["nope", "user", "ts", "net"]);
        let udp6 = {
            let b = etherparse::PacketBuilder::ipv6(client.octets(), MAGIC_DNS_IP_V6.octets(), 64)
                .udp(34567, 53);
            let mut out = Vec::new();
            b.write(&mut out, &query).unwrap();
            out
        };
        let udp4 = {
            let b = etherparse::PacketBuilder::ipv4([100, 64, 0, 7], MAGIC_DNS_IP.octets(), 64)
                .udp(34567, 53);
            let mut out = Vec::new();
            b.write(&mut out, &query).unwrap();
            out
        };
        for (pkt, what) in [(&udp6, "IPv6"), (&udp4, "IPv4")] {
            assert!(
                matches!(plan_intercept(&on, pkt), Intercept::Reply { .. }),
                "the {what} fixture is answered"
            );
        }

        // IPv6 payload length (bytes 4..6) zeroed; nothing else changes, so the UDP checksum
        // still matches.
        let mut zero_plen = udp6.clone();
        zero_plen[4..6].copy_from_slice(&[0, 0]);
        // The same for a TCP/53 SYN, which would otherwise be injected.
        let mut zero_plen_tcp = service_probe(IpAddr::V6(MAGIC_DNS_IP_V6), true, 53);
        assert!(matches!(
            plan_intercept(&on, &zero_plen_tcp),
            Intercept::DnsStream
        ));
        zero_plen_tcp[4..6].copy_from_slice(&[0, 0]);

        // IPv6 UDP length (bytes 44..46) zeroed, with the checksum recomputed the way etherparse
        // computes it for that header, so only the length check can reject it.
        let mut zero_udp6 = udp6.clone();
        zero_udp6[44..46].copy_from_slice(&[0, 0]);
        let sum = etherparse::UdpHeader {
            source_port: 34567,
            destination_port: 53,
            length: 0,
            checksum: 0,
        }
        .calc_checksum_ipv6_raw(client.octets(), MAGIC_DNS_IP_V6.octets(), &query)
        .unwrap();
        zero_udp6[46..48].copy_from_slice(&sum.to_be_bytes());

        // IPv4 UDP length (bytes 24..26) zeroed, with no UDP checksum (allowed over IPv4).
        let mut zero_udp4 = udp4.clone();
        zero_udp4[24..26].copy_from_slice(&[0, 0]);
        zero_udp4[26..28].copy_from_slice(&[0, 0]);

        for (pkt, what) in [
            (zero_plen, "a UDP/53 query with IPv6 payload length 0"),
            (zero_plen_tcp, "a TCP/53 SYN with IPv6 payload length 0"),
            (zero_udp6, "an IPv6 UDP/53 query with UDP length 0"),
            (zero_udp4, "an IPv4 UDP/53 query with UDP length 0"),
        ] {
            assert!(
                matches!(
                    classify_service_ip(&pkt),
                    ServiceIpPacket::Absorbed { reset: None }
                ),
                "{what}: absorbed"
            );
            assert!(
                matches!(
                    plan_intercept(&on, &pkt),
                    Intercept::Absorbed { reset: None }
                ),
                "{what}: no reply, no forward"
            );
        }
    }

    /// IPv6 extension headers in front of a query to the IPv6 service IP. Only TCP or UDP
    /// directly after the fixed header is served ([`super::ipv6_plain_tcp_or_udp`]), so each of
    /// these, in front of an otherwise valid UDP/53 query, is absorbed with no reply and no forward:
    /// Hop-by-Hop and destination options with only padding, a destination option whose action
    /// bits demand a silent discard, a routing header with segments left, an authentication
    /// header, an atomic fragment (offset 0, More Fragments clear), a well-formed first fragment
    /// (More Fragments set, 16 aligned bytes, the whole datagram's UDP length and checksum) and a
    /// destination-options header longer than the packet. The bare query is answered. TCP behind
    /// an extension header is covered by [`ipv6_service_ip_tcp_behind_destination_options_is_absorbed`].
    #[tokio::test]
    async fn ipv6_service_ip_extension_headers_and_fragments_are_absorbed() {
        use super::{ServiceIpPacket, classify_service_ip};

        let on = build_dns_view(&test_env_with(None, true), &dns_update(vec![]), None, true);
        let client: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
        let query = build_query(0x6009, &["nope", "user", "ts", "net"]);

        // The 40-byte IPv6 header, then `ext` (whose first byte names UDP), then UDP + `query`.
        let with_ext = |next_header: u8, ext: &[u8]| {
            let udp_len = u16::try_from(8 + query.len()).unwrap();
            let udp = etherparse::UdpHeader {
                source_port: 34567,
                destination_port: 53,
                length: udp_len,
                checksum: 0,
            };
            let checksum = udp
                .calc_checksum_ipv6_raw(client.octets(), MAGIC_DNS_IP_V6.octets(), &query)
                .unwrap();
            let mut out = vec![0x60, 0, 0, 0];
            out.extend_from_slice(&(u16::try_from(ext.len()).unwrap() + udp_len).to_be_bytes());
            out.extend_from_slice(&[next_header, 64]);
            out.extend_from_slice(&client.octets());
            out.extend_from_slice(&MAGIC_DNS_IP_V6.octets());
            out.extend_from_slice(ext);
            out.extend_from_slice(&34567u16.to_be_bytes());
            out.extend_from_slice(&53u16.to_be_bytes());
            out.extend_from_slice(&udp_len.to_be_bytes());
            out.extend_from_slice(&checksum.to_be_bytes());
            out.extend_from_slice(&query);
            out
        };

        let bare = with_ext(17, &[]);
        let ServiceIpPacket::DnsQuery(q) = classify_service_ip(&bare) else {
            panic!("the bare query is a MagicDNS query");
        };
        assert_eq!(q.dns_payload, &query[..]);
        assert!(matches!(
            plan_intercept(&on, &bare),
            Intercept::Reply { .. }
        ));

        // A first fragment (44): next header UDP, offset 0, More Fragments set, carrying the UDP
        // header and the first 8 bytes of the query (16 bytes, a multiple of 8). The UDP length
        // and checksum are those of the whole datagram, which the full `with_ext` packet carries.
        let first_fragment = {
            let whole = with_ext(44, &[17, 0, 0, 1, 0, 0, 0, 8]);
            let mut pkt = whole[..40 + 8 + 16].to_vec();
            pkt[4..6].copy_from_slice(&(8u16 + 16).to_be_bytes());
            pkt
        };
        assert_eq!((first_fragment.len() - 48) % 8, 0);
        assert!(
            usize::from(u16::from_be_bytes([first_fragment[52], first_fragment[53]]))
                > first_fragment.len() - 48,
            "the UDP length names the whole datagram"
        );
        for (pkt, what) in [
            // Hop-by-Hop (0): next header UDP, length 0 (8 bytes), one PadN option.
            (
                with_ext(0, &[17, 0, 1, 4, 0, 0, 0, 0]),
                "Hop-by-Hop padding",
            ),
            // Destination options (60), the same padding.
            (
                with_ext(60, &[17, 0, 1, 4, 0, 0, 0, 0]),
                "destination-options padding",
            ),
            // Destination options with option type 0x5e: action bits 01, "discard the packet".
            (
                with_ext(60, &[17, 0, 0x5e, 4, 0, 0, 0, 0]),
                "a discard-required destination option",
            ),
            // Routing (43): type 4 (segment routing), Segments Left 1, one 16-byte segment.
            (
                with_ext(43, &{
                    let mut rh = vec![17, 2, 4, 1, 0, 0, 0, 0];
                    rh.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
                    rh
                }),
                "a routing header with segments left",
            ),
            // Authentication header (51): payload length 2 (16 bytes), SPI 0x100, sequence 1, and
            // a 4-byte ICV nobody checks.
            (
                with_ext(51, &[17, 2, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0]),
                "an authentication header",
            ),
            // Fragment (44): next header UDP, offset 0, More Fragments clear.
            (
                with_ext(44, &[17, 0, 0, 0, 0, 0, 0, 7]),
                "an atomic fragment",
            ),
            (first_fragment, "a first fragment"),
            // A destination-options header claiming 200 × 8 more bytes than the packet has.
            (
                with_ext(60, &[17, 200, 1, 4, 0, 0, 0, 0]),
                "an overlong extension",
            ),
        ] {
            assert!(
                matches!(
                    classify_service_ip(&pkt),
                    ServiceIpPacket::Absorbed { reset: None }
                ),
                "{what}: absorbed"
            );
            assert!(
                matches!(
                    plan_intercept(&on, &pkt),
                    Intercept::Absorbed { reset: None }
                ),
                "{what}: no reply, no forward"
            );
        }
    }
}

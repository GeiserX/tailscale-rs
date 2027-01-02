//! TUN transport-mode actor: rides the same dataplane overlay seam as [`NetstackActor`], but
//! moves application packets between the dataplane and a real kernel TUN interface instead of a
//! userspace smoltcp netstack.
//!
//! Application packets flow `OS-TUN <-> dataplane <-> overlay`. The DOWN pump gives the packets for
//! the sockets of this process to their own netstack ([`ToNetstack`]). There is also an in-datapath
//! MagicDNS responder: the UP pump peels off UDP queries destined to either MagicDNS service IP
//! (`100.100.100.100:53` or `[fd7a:115c:a1e0::53]:53`), answers them in-process via the shared
//! [`magic_dns::decide`](crate::magic_dns::decide) responder, and writes the reply back into the
//! TUN — mirroring Go's `handleLocalPackets`. No host loopback socket and no overlay egress is used
//! for the DNS itself (anti-leak). The APIs that TUN mode does not have surface
//! [`ErrorKind::UnsupportedInTunMode`](crate::ErrorKind::UnsupportedInTunMode).
//!
//! Both service IPs absorb EVERYTHING, not just DNS. `100.100.100.100` and `fd7a:115c:a1e0::53`
//! are this node's own addresses: no peer owns them, and nothing outside this host may ever see a
//! packet addressed to them. So the UP pump consumes every service-IP packet whatever its IP
//! protocol or port ([`classify_service_ip`]) — UDP/53 goes to the responder, TCP/53 goes to the
//! service netstack that terminates DNS over TCP ([`spawn_dns_tcp_service`]), any other TCP port is
//! answered with a RST, an ICMP/ICMPv6 echo request gets an echo reply, everything else is dropped
//! — and none of them reach the overlay. Mirrors Go v1.106.0 `wgengine/netstack/netstack.go`
//! (`handleLocalPackets` at lines 896-917, `acceptTCP` at lines 1741-1751, `acceptUDP` at lines
//! 2053-2069).

use core::num::NonZeroU16;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    sync::Arc,
};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
    reply::DelegatedReply,
};
use netstack::{CreateSocket, HasChannel, netcore::NetstackControl};
use tokio::{sync::watch, task::JoinSet};
// The tailnet's CGNAT range `100.64.0.0/10` (Go `tsaddr.CGNATRange`). Every node address control
// hands out comes from it, so the host route set carries one `/32` out of this range per peer —
// and `collapse_cgnat_routes` folds them back into this one prefix once there are too many. Taken
// from `ts_host_net` rather than spelled again here: the same range is what
// `ts_host_net::has_cgnat_interface` scans the host's OTHER interfaces for, and a second copy of
// the literal is a second thing to keep in step.
use ts_host_net::{CGNAT_RANGE, TAILSCALE_ULA_RANGE};
use ts_transport::OverlayTransport;
use ts_transport_tun::{AsyncTunTransport, Config as TunDeviceConfig};

use crate::{
    Error,
    dataplane::{OverlayFromDataplane, OverlayToDataplane},
    dns_forward_encrypted::LivePlan,
    env::Env,
    failure::{FailureTx, publish_failure},
    magic_dns::{
        ClientTransport, Decision, DnsQueryResult, DnsView, MAGIC_DNS_IP, MAGIC_DNS_IP_V6, Queries,
        Query, RecursivePlan, check_response_size_and_set_tc, decide, truncated_response,
    },
    netstack_actor::node_dial_sources,
    overlay_dialer::{OverlayDialer, TunDialer},
    peer_tracker::{MapInstalled, PeerState},
    tun_endpoints::{ToNetstack, TunEndpoints},
};

/// The DNS service port.
const MAGIC_DNS_PORT: u16 = 53;
/// How many peer `/32`s out of [`CGNAT_RANGE`] the host route set carries before they are collapsed
/// into the single `100.64.0.0/10`. Go `net/routemanager`'s `cgnatThreshold`, same value: below it
/// a per-peer route table is both small enough to program and more precise, above it a host FIB
/// with one entry per peer stops scaling. This ceiling always applies; the one thing that moves it
/// is [`should_use_one_cgnat_route`]'s answer, and only down to `1` ([`cgnat_threshold`]).
const CGNAT_THRESHOLD: usize = 10_000;

/// TTL (IPv4) / hop limit (IPv6) for a synthesized packet written back into the TUN (a MagicDNS
/// reply, echo reply, or the RST that answers an unserved service-IP TCP port). The packet is
/// consumed by the local host one hop away (the TUN endpoint), so the exact value is immaterial;
/// 64 is the conventional default.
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
    joinset: JoinSet<()>,
    /// The peerAPI. It ends after `joinset`: the DOWN pump gives the kernel what no listener takes.
    peerapi: JoinSet<()>,

    /// The runtime [`Env`], retained so that [`TunActor::take_in`] can resolve the configured exit
    /// node against the live peer set when rebuilding the MagicDNS [`DnsView`] (populating
    /// `exit_doh` for recursive / exit-node-DoH forwarding). See [`DnsView::refresh_exit`].
    env: Env,

    /// The control-supplied TUN knobs (name/MTU), used to build the device on the first
    /// StateUpdate. The tailnet prefix is supplied at that point from the self-node.
    tun_config: ts_control::TunConfig,

    /// `Some` until the device is created on the first StateUpdate; `.take()`n into the up-pump
    /// task at that point so the device is built exactly once.
    overlay_to_dataplane: Option<OverlayToDataplane>,

    /// `Some` until the device is created on the first StateUpdate; `.take()`n into the down-pump
    /// task at that point so the device is built exactly once.
    overlay_from_dataplane: Option<(OverlayFromDataplane, ToNetstack)>,

    /// Where the DOWN pump looks up which packets are for the sockets of this process.
    endpoints: TunEndpoints,

    /// Reverses host route/DNS programming on drop. `Some` once the device is built and the host
    /// has been programmed; shares the actor's lifetime with the pump tasks in `joinset`.
    host_guard: Option<HostGuard>,

    /// The latest peer database, fed from the [`PeerState`] subscription. Retained so the host-FIB
    /// peer-route fold ([`host_routes_from_node`]) can be recomputed on every peer change (the fix
    /// for the consumer-blocking bug: without the peer fold the OS had no route to any peer). `None`
    /// until the first [`PeerState`].
    peers: Option<Arc<crate::peer_tracker::PeerDb>>,

    /// The host's external LAN subnets from the last scan that succeeded. A failed scan reuses
    /// them, so a transient error does not drop the LAN routes or exceptions that are in place.
    last_lan_subnets: Vec<ipnet::IpNet>,

    /// The self node from the most recent control `StateUpdate` that carried one. Stored once the
    /// device is built (and updated on every subsequent `StateUpdate` that carries a node) so both
    /// the [`PeerState`] route re-apply path and host DNS reconciliation (which checks self-key
    /// expiry per Go `ipn/ipnlocal/node_backend.go:1515-1517`) see live self state. `None` until
    /// the first `StateUpdate` with a node.
    self_node: Option<Arc<ts_control::Node>>,

    /// The latest control-pushed DNS config, retained across deltas even if it arrives before the
    /// first self node (mirrors Go `ms.lastDNSConfig` and [`DnsView::update`]). Used to compute the
    /// desired [`ts_host_net::HostDns`] on every state update and preference change.
    dns_config: Option<ts_control::DnsConfig>,

    /// Reapply peer routes and host DNS on the same interface used at device creation.
    if_name: Option<String>,

    /// Health-warning cell for host DNS apply failures (Go v1.106.0 `net/dns/manager.go:325-333`,
    /// `wgengine/userspace.go:947-948`). `Some(msg)` while the last `apply_dns` failed; cleared to
    /// `None` on the next successful apply or clean withdrawal.
    dns_health_tx: FailureTx,

    /// Health-warning cell for host route apply failures (Go v1.106.0
    /// `wgengine/userspace.go:916-918`, `e.health.SetRouterHealth(routerErr)`). `Some(msg)` while
    /// the last route apply failed; cleared to `None` on the next successful apply.
    router_health_tx: FailureTx,

    /// The timer that reconciles host DNS when the self key expires with no event to carry it
    /// (`SelfKeyExpiryWake`). Replaced (and so aborted) whenever the self node changes.
    self_expiry_wake: Option<AbortOnDrop>,

    /// The last [`PeerState`] was withdrawn: the self key expired, an automatic re-auth is under
    /// way, or control removed the node. While it is set the host gets no routes into the TUN and
    /// no DNS, as Go empties the router and DNS config on `NeedsLogin` (v1.106.0
    /// `ipn/ipnlocal/local.go:7199-7204`). The next snapshot that is not withdrawn restores them.
    withdrawn: bool,

    /// The routes now in the host are a withdrawn set: the last route apply that went in was
    /// for a withdrawn snapshot. It differs from [`Self::withdrawn`] after a failed recovery:
    /// the rollback keeps the withdrawn routes, so nothing routes `100.100.100.100` into the TUN
    /// and host DNS must stay withdrawn until a route apply for a live snapshot goes in.
    routes_withdrawn: bool,

    /// The last host route apply returned an error (for example `RouteCleanup` left an obsolete
    /// route installed, whether withdrawn or live), so `MajorLinkChange` and the bounded-backoff
    /// retry scheduler must retry the apply until it succeeds (Go v1.106.0
    /// `ipn/ipnlocal/local.go:1258-1279,7194-7204`, `wgengine/userspace.go:913-951`, and
    /// `router_linux.go` keeps undeleted routes tracked for retry).
    route_apply_pending: bool,

    /// Whether an exit node had its routes in the host, while the tunnel was not withdrawn, since the
    /// last time that one was selected and none before it. Without that the host has no exit node to
    /// keep, so it gets [`ts_host_net::HostRoutes::new_exit_node`], whatever triggers the apply.
    /// Only this actor selects one in TUN mode, so no other call can come between the selection and
    /// this flag.
    exit_node_applied: bool,

    /// Which host DNS operation last failed and still needs a bounded-backoff retry, if any.
    ///
    /// Unified retry invariant: each failed host-programming step (route apply/cleanup via
    /// [`Self::route_apply_pending`], or DNS withdrawal / restoration via
    /// [`Self::dns_retry_pending`]) stays armed with bounded backoff until it succeeds or is
    /// superseded, and [`Self::sync_withdrawal_cleanup_retry`] arms iff `host_guard` is installed
    /// and any of them is pending.
    dns_retry_pending: Option<PendingDnsRetry>,

    /// Pending bounded-backoff retry task for failed withdrawal route/DNS cleanup or failed live
    /// recovery from withdrawal; aborted on drop, after recovery/cleanup succeeds, or on mode
    /// transition.
    withdrawal_cleanup_retry: Option<AbortOnDrop>,

    /// Whether the currently armed retry task was scheduled for withdrawn cleanup (`Some(true)`)
    /// or live recovery from withdrawal (`Some(false)`), so a transition between the two cancels
    /// the old timer, bumps [`Self::withdrawal_cleanup_gen`], and resets backoff.
    withdrawal_cleanup_for_withdrawn: Option<bool>,

    /// Exponential backoff attempt counter for pending withdrawal cleanup / live-recovery retries.
    withdrawal_cleanup_attempt: u32,
    /// The last failure of a route apply that is in the log, until an apply succeeds.
    logged_route_failure: Option<String>,

    /// Generation counter for [`WithdrawalCleanupRetry`] messages so a retry already queued in
    /// the actor mailbox when cleanup succeeds or the tunnel becomes live is ignored.
    withdrawal_cleanup_gen: u64,

    /// The latest MagicDNS view, shared with the UP pump's in-datapath responder, kept as
    /// [`MagicDnsActor`](crate::magic_dns) keeps its own. The UP task holds the receiver and
    /// reads it fresh for every intercepted query; `exit_doh` is populated from the active exit
    /// peer (see [`DnsView::refresh_exit`]) so recursive / exit-node-DoH forwarding works in TUN mode.
    dns_view: watch::Sender<Arc<DnsView>>,

    /// The DNS questions of this process.
    queries: Queries,

    /// Optional deterministic LAN-subnet scan result for unit tests, bypassing `getifaddrs`.
    #[cfg(test)]
    lan_subnets_override: Option<Result<Vec<ipnet::IpNet>, String>>,
}

/// RAII wrapper that reverses host route/DNS programming when the actor dies. Held in
/// [`TunActor::host_guard`] alongside the device pump tasks in `joinset`, so when the actor is
/// dropped the interface is torn down and its host-FIB/resolver state is reversed together.
///
/// Tracks the last successfully applied and last desired [`ts_host_net::HostDns`] so unchanged
/// configs are skipped (Go v1.106.0 `wgengine/userspace.go:858`), failed applies are retried on
/// the next update and surfaced as a health warning (`userspace.go:947-948`,
/// `net/dns/manager.go:325-333`), and major link changes re-apply the last desired config
/// (`userspace.go:1183-1215`).
struct HostGuard {
    host: Box<dyn ts_host_net::HostNet>,
    /// MagicDNS, which gets the resolvers of a host that cannot split DNS.
    dns_view: watch::Sender<Arc<DnsView>>,
    /// The last [`ts_host_net::HostDns`] that `apply_dns` applied without error, without the
    /// nameservers that the host could not reach then. Cleared to `None` on any apply error so the
    /// next update retries even if desired returns to a prior value.
    last_applied_dns: Option<ts_host_net::HostDns>,
    /// The last desired [`ts_host_net::HostDns`] handed to [`Self::reconcile_dns`], kept so a
    /// major link change can re-apply it unconditionally (Go `e.lastDNSConfig`).
    last_desired_dns: Option<ts_host_net::HostDns>,
    /// What the applied config leaves out, published as a health warning while it is in place.
    dns_gaps: DnsGaps,
}

/// The parts of the tailnet's DNS config that this host does not get.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct DnsGaps {
    /// See [`ts_host_net::HostDns::drop_invalid_domains`].
    invalid_domains: Vec<String>,
    /// See [`unreachable_resolvers`].
    unreachable_resolvers: Vec<String>,
}

impl DnsGaps {
    fn warning(&self) -> Option<String> {
        let mut gaps = Vec::new();
        if !self.invalid_domains.is_empty() {
            gaps.push(format!(
                "skipped invalid domains {:?}",
                self.invalid_domains
            ));
        }
        if !self.unreachable_resolvers.is_empty() {
            gaps.push(format!(
                "cannot reach the DNS server {} through the tailnet, so this device keeps using its \
                 own DNS server for names outside the tailnet",
                self.unreachable_resolvers.join(" or ")
            ));
        }
        (!gaps.is_empty()).then(|| {
            format!(
                "Tailscale failed to set the DNS configuration of your device: {}",
                gaps.join("; ")
            )
        })
    }
}

/// Which host DNS operation last failed and still needs a bounded-backoff retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingDnsRetry {
    /// An empty `HostDns` (withdrawal/revert) failed and must be retried.
    Withdraw,
    /// A non-empty `HostDns` (install/restore) failed and must be retried once the route gate
    /// (`!withdrawn && !routes_withdrawn`) allows host DNS.
    Restore,
}

impl HostGuard {
    fn new(host: Box<dyn ts_host_net::HostNet>, dns_view: watch::Sender<Arc<DnsView>>) -> Self {
        Self {
            host,
            dns_view,
            last_applied_dns: None,
            last_desired_dns: None,
            dns_gaps: DnsGaps::default(),
        }
    }

    /// Reapply routes on the built device even for identical peer snapshots. The backend
    /// may need to retry a previous deletion. Dropping this guard still tears down host state.
    ///
    /// Records the outcome as router health, as Go does after every `router.Set` (v1.106.0
    /// `wgengine/userspace.go:916-918`): the error while it lasts, `None` once an apply succeeds.
    fn apply_routes(
        &mut self,
        routes: &ts_host_net::HostRoutes,
        router_health_tx: &FailureTx,
    ) -> Result<(), ts_host_net::HostNetError> {
        let result = off_worker(|| self.host.apply_routes(routes));
        set_router_health(router_health_tx, result.as_ref().err());
        result
    }

    fn has_exit_routes(&self) -> bool {
        self.host.has_exit_routes()
    }

    /// Reconcile host DNS toward `desired`. Applies only when `desired` differs from the last
    /// successful apply (Go v1.106.0 `wgengine/userspace.go:858`), or when the interface got or lost
    /// the IPv6 address that an IPv6 nameserver needs. Passing an empty config withdraws host DNS.
    /// Returns `None` when `desired` is in place (or already applied), or the pending retry kind for
    /// the config that failed.
    ///
    /// `unreachable_resolvers` can change alone, so the warning about them is updated even then.
    fn reconcile_dns(
        &mut self,
        desired: ts_host_net::HostDns,
        unreachable_resolvers: Vec<String>,
        dns_health_tx: &FailureTx,
    ) -> Option<PendingDnsRetry> {
        let changed = self.dns_gaps.unreachable_resolvers != unreachable_resolvers;
        self.dns_gaps.unreachable_resolvers = unreachable_resolvers;
        self.last_desired_dns = Some(desired.clone());
        if self.last_applied_dns.as_ref() == Some(&self.host.reachable_dns(&desired)) {
            if changed {
                self.publish_dns_warning(dns_health_tx);
            }
            return None;
        }
        self.apply_dns_now(desired, dns_health_tx)
    }

    /// Report what does not work although the config is in place.
    fn publish_dns_warning(&self, dns_health_tx: &FailureTx) {
        let all = [self.dns_gaps.warning(), self.host.dns_warning()];
        let all: Vec<_> = all.into_iter().flatten().collect();
        let warning = (!all.is_empty()).then(|| all.join("; "));
        let shown = dns_health_tx.borrow().as_ref().map(|f| f.error.clone());
        if warning != shown {
            publish_failure(dns_health_tx, warning);
        }
    }

    /// Unconditionally re-apply the last desired host DNS config after a major link change
    /// (Go v1.106.0 `wgengine/userspace.go:1183-1215`), in case NetworkManager or suspend/resume
    /// wiped per-link resolver state.
    ///
    /// `withdraw` is the live gate (an expired self key or `accept_dns` off): it empties the
    /// config before the reapply, so a link change that lands between the gate closing and the
    /// event that reconciles it does not reinstall the enabled config. An explicitly empty
    /// config stays empty either way. Returns `None` when the reapply succeeded (or nothing was
    /// desired yet), or the pending retry kind derived from the config actually attempted.
    fn reapply_dns(
        &mut self,
        withdraw: bool,
        dns_health_tx: &FailureTx,
    ) -> Option<PendingDnsRetry> {
        let mut desired = self.last_desired_dns.clone()?;
        if withdraw {
            desired.nameservers.clear();
            desired.search_domains.clear();
            desired.match_domains.clear();
            self.last_desired_dns = Some(desired.clone());
            self.dns_gaps.unreachable_resolvers.clear();
        }
        self.apply_dns_now(desired, dns_health_tx)
    }

    fn apply_dns_now(
        &mut self,
        desired: ts_host_net::HostDns,
        dns_health_tx: &FailureTx,
    ) -> Option<PendingDnsRetry> {
        // One bad domain from control must not take DNS away from the others. It is reported, but
        // not retried: only a new config can fix it.
        let mut config = desired.clone();
        let skipped = config.drop_invalid_domains();
        if !skipped.is_empty() {
            tracing::warn!(?skipped, "skipping invalid host DNS domains");
        }
        let withdraws = config.is_withdrawal();
        let applied = off_worker(|| {
            if !withdraws {
                self.widen(&mut config)?;
            }
            (self.host.apply_dns(&config)).map_err(|e| {
                format!("Tailscale failed to set the DNS configuration of your device: {e}")
            })?;
            if withdraws {
                // Not before: until its own settings are back, the host asks MagicDNS for all names. Go
                // forgets them first (v1.106.8 `net/dns/manager.go`, `setLocked`).
                self.set_base_resolvers(Vec::new());
                self.set_hidden_resolver(None);
            }
            Ok(())
        });
        match applied {
            Ok(()) => {
                self.last_applied_dns = Some(self.host.reachable_dns(&desired));
                self.dns_gaps.invalid_domains = skipped;
                self.publish_dns_warning(dns_health_tx);
                None
            }
            Err(e) => {
                // Backend rolled back on error; drop last_applied_dns so the next event retries
                // even if desired reverts to a previously applied config.
                self.last_applied_dns = None;
                tracing::warn!(
                    error = e,
                    "host dns programming failed (continuing; routes are up)"
                );
                // Mirrors Go v1.106.0 net/dns/manager.go:325-333 (osConfigurationSetWarnable) and
                // wgengine/userspace.go:947-948 (e.health.SetDNSHealth(dnsErr)).
                publish_failure(dns_health_tx, Some(e));
                Some(if withdraws {
                    PendingDnsRetry::Withdraw
                } else {
                    PendingDnsRetry::Restore
                })
            }
        }
    }

    /// On a host that cannot send only some names to MagicDNS, make `config` one for all names, and
    /// let MagicDNS pass the names that are not in the tailnet on to the resolvers of the host. On
    /// any other host, and with resolvers of the tailnet for all names, only forget those of the host
    /// (Go v1.106.8 `net/dns/manager.go`, `compileConfig`).
    ///
    /// The error is a health warning. The DNS settings of the host then stay as they are: without a
    /// resolver to ask, MagicDNS would break all other names.
    fn widen(&mut self, config: &mut ts_host_net::HostDns) -> Result<(), String> {
        let primary = ts_host_net::PRIMARY_RESOLVER_DOMAIN;
        let unreadable =
            |e| format!("Tailscale failed to fetch the DNS configuration of your device: {e}");
        let mut base = Vec::new();
        let has_primary = config.match_domains.iter().any(|d| d == primary);
        let host = match self.host.splits_dns(&config.if_name) {
            Ok(true) => None,
            Ok(false) => Some(self.host.base_dns(&config.if_name)),
            Err(e) => Some(Err(e)),
        };
        // An exit node asks it for its peers. Without it, the resolvers of the tailnet answer them.
        let hidden = match &host {
            Some(Ok(host)) => host.nameservers.first().copied(),
            _ => None,
        };
        // Also without a server for MagicDNS below: the one from before may be gone.
        self.set_hidden_resolver(hidden);
        if let Some(host) = host.filter(|_| !has_primary) {
            let host = host.map_err(unreadable)?;
            if host.nameservers.is_empty() {
                return Err(
                    "Your device has no system DNS servers for Tailscale to forward queries to, so \
                     Tailscale has left DNS alone. MagicDNS stays inactive until the system has DNS \
                     servers of its own."
                        .to_owned(),
                );
            }
            base = host.nameservers;
            for domain in host.search_domains {
                if !config.search_domains.contains(&domain) {
                    config.search_domains.push(domain);
                }
            }
            config.match_domains = vec![primary.to_owned()];
        }
        let resolver = |ip| ts_control::DnsResolver {
            transport: ts_control::ResolverTransport::Udp(SocketAddr::new(ip, MAGIC_DNS_PORT)),
            use_with_exit_node: false,
        };
        // Before the host asks MagicDNS for all names.
        self.set_base_resolvers(base.into_iter().map(resolver).collect());
        Ok(())
    }

    /// The resolvers of the host that MagicDNS asks.
    fn set_base_resolvers(&self, base: Vec<ts_control::DnsResolver>) {
        self.dns_view.send_if_modified(|view| {
            let changed = view.base_resolvers != base;
            if changed {
                Arc::make_mut(view).base_resolvers = base;
            }
            changed
        });
    }

    /// The resolver of the host that an exit node asks for its peers while its file names this node.
    fn set_hidden_resolver(&self, hidden: Option<std::net::IpAddr>) {
        let hidden = hidden.map(|ip| SocketAddr::new(ip, MAGIC_DNS_PORT));
        self.dns_view.send_if_modified(|view| {
            let changed = view.hidden_host_resolver != hidden;
            if changed {
                Arc::make_mut(view).hidden_host_resolver = hidden;
            }
            changed
        });
    }
}

// [`TunActor::on_stop`] drops the guard where waiting is allowed. This covers an actor whose task is
// gone before that, with its Tokio runtime.
impl Drop for HostGuard {
    fn drop(&mut self) {
        self.host.teardown();
    }
}

/// Do `work` that waits for other programs. The other tasks of this worker thread go to another one,
/// except on a current-thread runtime, which has no other.
fn off_worker<T>(work: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current().map(|handle| handle.runtime_flavor()) {
        Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(work),
        _ => work(),
    }
}

/// Record a host route apply outcome as router health. The warning is the bare error: Go's legacy
/// `router` warnable (code `"router"`, no title) shows the error itself as its text (v1.106.0
/// `health/health.go:182-194,561-569,682-689`).
fn set_router_health(router_health_tx: &FailureTx, error: Option<&ts_host_net::HostNetError>) {
    publish_failure(router_health_tx, error.map(ToString::to_string));
}

/// Build the device config from the control-supplied [`ts_control::TunConfig`] plus the
/// runtime-assigned tailnet `/32` prefix. Mirrors [`env::exit_proxy_to_forwarder`](crate::env)
/// (conversion at the `ts_runtime` boundary).
///
/// Defaults: the platform's name ([`default_tun_name`]), MTU `1280` (Tailscale's overlay MTU).
/// `mtu` is `Option<u16>`; `0` is invalid so `and_then(NonZeroU16::new)` rejects a stray `0` and
/// falls back to `1280`.
pub(crate) fn tun_config_from_control(
    cfg: &ts_control::TunConfig,
    prefix: ipnet::Ipv4Net,
) -> TunDeviceConfig {
    TunDeviceConfig {
        name: tun_name(cfg),
        mtu: cfg
            .mtu
            .and_then(NonZeroU16::new)
            .unwrap_or(NonZeroU16::new(1280).unwrap()),
        prefix: ipnet::IpNet::V4(prefix),
    }
}

/// The name of the TUN interface to ask for.
pub(crate) fn tun_name(cfg: &ts_control::TunConfig) -> String {
    let name = cfg.name.clone();
    name.unwrap_or_else(|| default_tun_name(std::env::consts::OS).to_owned())
}

/// The TUN interface name for `os` ([`std::env::consts::OS`]) when the config names none (Go
/// v1.106.0 `cmd/tailscaled/tailscaled.go:72-105`, `defaultTunName`).
///
/// `"utun"` asks macOS for the next free `utunN` ([`ts_transport_tun::Config::name`]). Go also
/// answers `"userspace-networking"` on some systems (Crostini, and Synology as a fallback). That
/// value selects the netstack instead of a TUN, which here is the caller's
/// [`ts_control::TransportMode`], so it has no counterpart in this function.
fn default_tun_name(os: &str) -> &'static str {
    match os {
        "macos" => "utun",
        "windows" => "Tailscale",
        "openbsd" => "tun",
        _ => "tailscale0",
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
/// * `100.100.100.100/32` is the local service route. It must stay distinct regardless of
///   the number of peers or the host resolver settings.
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

/// Collapse per-peer Tailscale ULA `/128`s (`fd7a:115c:a1e0::/48`) in `routed_v6` into the single
/// `fd7a:115c:a1e0::/48` prefix.
///
/// Ports Go v1.106.0 `net/routemanager/routemanager.go:881-883,962-965`: unlike CGNAT (which uses
/// a threshold because another local interface might share `100.64.0.0/10`), Tailscale's private
/// ULA `/48` is always collapsed into one `/48` route as soon as any peer `/128` inside it is
/// present. Non-ULA peer/subnet routes, LAN IPv6 subnets, and `::/0` survive untouched.
fn collapse_ula_routes(routed_v6: &mut Vec<ipnet::Ipv6Net>) {
    let is_ula_host =
        |net: ipnet::Ipv6Net| net.prefix_len() == 128 && TAILSCALE_ULA_RANGE.contains(&net.addr());
    if !routed_v6.iter().any(|net| is_ula_host(*net)) {
        return;
    }
    let mut installed = routed_v6.contains(&TAILSCALE_ULA_RANGE);
    routed_v6.retain_mut(|net| {
        if !is_ula_host(*net) {
            return true;
        }
        if installed {
            return false;
        }
        installed = true;
        *net = TAILSCALE_ULA_RANGE;
        true
    });
}

/// Exit-node host-routing policy for [`host_routes_from_node`].
///
/// Mirrors Go v1.106.0 `ipn/ipnlocal/local.go:6959-6998`: whenever an exit node is configured
/// (`Some`), both `0.0.0.0/0` and `::/0` are routed into the TUN unconditionally, and the host's
/// external LAN subnets are routed into the TUN when `allow_lan_access` is `false` or recorded in
/// `local_routes` (staying on the local network) when `allow_lan_access` is `true`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ExitNodeHostRoutes<'a> {
    /// Whether local LAN subnets remain directly reachable (`--exit-node-allow-lan-access`).
    pub allow_lan_access: bool,
    /// Host external (non-loopback, non-Tailscale) LAN subnets discovered via
    /// [`ts_host_net::external_lan_subnets`].
    pub lan_subnets: &'a [ipnet::IpNet],
}

/// Translate the self-node's accepted routes **and the union of every peer's AllowedIPs** into the
/// host-FIB route set to steer into the TUN (the `ts_runtime` boundary, mirroring
/// [`tun_config_from_control`]).
///
/// Supports both IPv4 and IPv6 routes (Go v1.106.0 `ipn/ipnlocal/local.go:6937-7012`):
/// * Self-node non-`/0` accepted routes and peer AllowedIPs (via `peer.routes_to_install`) are
///   folded into `routed` (IPv4) and `routed_v6` (IPv6).
/// * Whenever an exit node is configured (`exit_node.is_some()`, i.e.
///   [`Env::exit_node`](crate::env::Env::exit_node) is `Some`), both `0.0.0.0/0` and `::/0` are
///   installed into the TUN unconditionally (Go `local.go:6959-6977`) so neither IPv4 nor IPv6
///   traffic leaks out the local network when the exit selector is unmatched, offline, or expired.
/// * When an exit node is configured and `allow_lan_access` is `false`, external LAN subnets go
///   in `lan_routes` / `lan_routes_v6`, routed into the TUN best effort (`local.go:6988-6991`);
///   when `true`, they go in `local_routes` / `local_routes_v6` and stay on the local network
///   (`local.go:6985-6986`).
/// * Peer CGNAT `/32`s collapse into `100.64.0.0/10` past the threshold, and peer Tailscale ULA
///   `/128`s collapse into `fd7a:115c:a1e0::/48` (Go `net/routemanager/routemanager.go:962-975`).
pub(crate) fn host_routes_from_node(
    node: &ts_control::Node,
    peers: Option<&crate::peer_tracker::PeerDb>,
    if_name: String,
    accept_routes: bool,
    exit_node: Option<ExitNodeHostRoutes<'_>>,
    one_cgnat_route: bool,
) -> ts_host_net::HostRoutes {
    let self_v4 = node.tailnet_address.ipv4;
    let self_v6 = node.tailnet_address.ipv6;

    // Push `net` into `routed` iff it is not the on-link self `/32` and is not already present.
    let push_v4 = |routed: &mut Vec<ipnet::Ipv4Net>, net: ipnet::Ipv4Net| {
        if net != self_v4 && !routed.contains(&net) {
            routed.push(net);
        }
    };

    // Push `net` into `routed_v6` iff it is not the on-link self `/128` and is not already present.
    let push_v6 = |routed_v6: &mut Vec<ipnet::Ipv6Net>, net: ipnet::Ipv6Net| {
        if net != self_v6 && !routed_v6.contains(&net) {
            routed_v6.push(net);
        }
    };

    // Self-node fold: its own non-`/0` accepted routes. Subnet routes are gated on
    // `--accept-routes`; non-self host routes are always installed. A self-node `/0` is NOT
    // installed here — host default routes are governed strictly by `exit_node` below.
    let mut routed: Vec<ipnet::Ipv4Net> = Vec::new();
    let mut routed_v6: Vec<ipnet::Ipv6Net> = Vec::new();
    for route in &node.accepted_routes {
        if route.prefix_len() == 0 {
            continue;
        }
        if accept_routes || !node.is_subnet_route(route) {
            match route {
                ipnet::IpNet::V4(v4) => push_v4(&mut routed, *v4),
                ipnet::IpNet::V6(v6) => push_v6(&mut routed_v6, *v6),
            }
        }
    }

    // Peer fold: the union of every peer's non-`/0` AllowedIPs, filtered by `routes_to_install`
    // (the peer's `/32` and `/128` always, subnets gated on `accept_routes`, expired peers
    // excluded).
    if let Some(peers) = peers {
        for peer in peers.peers().values() {
            for route in peer.routes_to_install(accept_routes, None) {
                match route {
                    ipnet::IpNet::V4(v4) => push_v4(&mut routed, *v4),
                    ipnet::IpNet::V6(v6) => push_v6(&mut routed_v6, *v6),
                }
            }
        }
    }

    // Go v1.106.0 ipn/ipnlocal/local.go:6953-6998: whenever an exit node is configured, install
    // both `0.0.0.0/0` and `::/0` into the TUN unconditionally, and route external LAN subnets
    // into the TUN iff `!allow_lan_access` (otherwise record them in `local_routes`). LAN routes
    // are best effort (`HostRoutes::lan_routes`): an OS that refuses one keeps that subnet local.
    let mut lan_routes: Vec<ipnet::Ipv4Net> = Vec::new();
    let mut lan_routes_v6: Vec<ipnet::Ipv6Net> = Vec::new();
    let mut local_routes: Vec<ipnet::Ipv4Net> = Vec::new();
    let mut local_routes_v6: Vec<ipnet::Ipv6Net> = Vec::new();
    if let Some(exit) = exit_node {
        let default_v4 =
            ipnet::Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0).expect("0.0.0.0/0 is a valid prefix");
        push_v4(&mut routed, default_v4);
        let default_v6 = ipnet::Ipv6Net::new(core::net::Ipv6Addr::UNSPECIFIED, 0)
            .expect("::/0 is a valid prefix");
        push_v6(&mut routed_v6, default_v6);

        let (v4_out, v6_out) = if exit.allow_lan_access {
            (&mut local_routes, &mut local_routes_v6)
        } else {
            (&mut lan_routes, &mut lan_routes_v6)
        };
        for lan in exit.lan_subnets {
            match lan.trunc() {
                ipnet::IpNet::V4(v4) => {
                    if !v4_out.contains(&v4) {
                        v4_out.push(v4);
                    }
                }
                ipnet::IpNet::V6(v6) => {
                    if !v6_out.contains(&v6) {
                        v6_out.push(v6);
                    }
                }
            }
        }
    }

    // Go v1.106.0 ipn/ipnlocal/local.go:7003-7012 adds the service route for each local
    // address family, even when the host opts out of DNS. This TUN always has IPv4; IPv6 follows
    // below.
    let service = ipnet::Ipv4Net::new(MAGIC_DNS_IP, 32).expect("/32 is a valid prefix");
    push_v4(&mut routed, service);

    // Collapse peer host routes: CGNAT /32s past threshold -> 100.64.0.0/10, and Tailscale ULA
    // /128s -> fd7a:115c:a1e0::/48.
    collapse_cgnat_routes(&mut routed, cgnat_threshold(one_cgnat_route));
    collapse_ula_routes(&mut routed_v6);
    // After the collapse, which would fold it into the `/48` as if it were a peer.
    if assigned_v6(node).is_some() {
        push_v6(
            &mut routed_v6,
            ipnet::Ipv6Net::new_assert(MAGIC_DNS_IP_V6, 128),
        );
    }

    ts_host_net::HostRoutes {
        netfilter: Default::default(),
        new_exit_node: false,
        if_name,
        self_v4,
        routed,
        self_v6: assigned_v6(node),
        routed_v6,
        lan_routes,
        lan_routes_v6,
        local_routes,
        local_routes_v6,
        service_addrs: Some(node.service_addresses()),
    }
}

/// The node's IPv6 address, or `None` on an IPv4-only tailnet, where
/// [`tailnet_address`](ts_control::Node::tailnet_address) holds `::/128` instead.
fn assigned_v6(node: &ts_control::Node) -> Option<ipnet::Ipv6Net> {
    Some(node.tailnet_address.ipv6).filter(|net| !net.addr().is_unspecified())
}

/// The host routes of a withdrawn tunnel: none into the TUN, and no LAN or local exceptions.
///
/// Go reconfigures the router with an empty `router.Config` when it blocks on `NeedsLogin`
/// (v1.106.0 `ipn/ipnlocal/local.go:7199-7204`), so no tailnet, subnet, exit or service route
/// stays. Host traffic then follows the host's own routes until the block lifts. The interface
/// keeps its own address, which routes nothing else into it.
fn withdrawn_host_routes(node: &ts_control::Node, if_name: String) -> ts_host_net::HostRoutes {
    ts_host_net::HostRoutes {
        netfilter: Default::default(),
        new_exit_node: false,
        if_name,
        self_v4: node.tailnet_address.ipv4,
        self_v6: assigned_v6(node),
        routed: Vec::new(),
        routed_v6: Vec::new(),
        lan_routes: Vec::new(),
        lan_routes_v6: Vec::new(),
        local_routes: Vec::new(),
        local_routes_v6: Vec::new(),
        // Go sends an empty config here, which skips the search for stale addresses.
        service_addrs: None,
    }
}

/// Whether quad-100 must be the host's **primary** resolver rather than a split-DNS one.
///
/// It must when there are [`default_resolvers`](crate::magic_dns::default_resolvers), which is when
/// Go fills `DefaultResolvers`; `net/dns/manager.go:394-400` turns those into quad-100 as the OS's
/// only nameserver.
///
/// Unlike Go, it also asks whether quad-100 can answer every other name: through the exit node's
/// DoH proxy or over one of the default resolvers ([`can_reach`]). A primary resolver that can only
/// answer SERVFAIL would break every lookup on the host, so otherwise the host keeps its own resolver
/// and quad-100 stays split. [`unreachable_resolvers`] reports that.
fn has_default_resolvers(
    dns: &ts_control::DnsConfig,
    exit_node: Option<&ts_control::Node>,
    enable_ipv6: bool,
    routed: &dyn Fn(IpAddr) -> bool,
    view: Option<&DnsView>,
) -> bool {
    let exit_node_selected =
        exit_node.is_some() || view.is_some_and(DnsView::exit_node_is_selected);
    let Some(resolvers) = host_default_resolvers(dns, exit_node, view) else {
        return false;
    };
    // With an exit node selected, stay primary whenever Go would set DefaultResolvers even if
    // nothing is currently dialable (exit node gone, unmatched, expired, or IPv4-only): dropping
    // to split DNS would leak all other names to the host's LAN resolver
    // (Go `node_backend.go:1674-1730`, `net/dns/manager.go:394-400`).
    if exit_node_selected {
        return true;
    }
    resolvers.is_empty() || can_reach(resolvers, exit_node_selected, enable_ipv6, routed, view)
}

/// The names of the default resolvers of the tailnet if this node can use none of them, so the
/// host's own resolver stays in place of them.
fn unreachable_resolvers(
    dns: &ts_control::DnsConfig,
    exit_node: Option<&ts_control::Node>,
    enable_ipv6: bool,
    routed: &dyn Fn(IpAddr) -> bool,
    view: Option<&DnsView>,
) -> Vec<String> {
    let exit_node_selected =
        exit_node.is_some() || view.is_some_and(DnsView::exit_node_is_selected);
    // While an exit node is selected, the host stays on quad-100 rather than keeping its own
    // resolver, so no "fell back to host resolver" warning is owed.
    if exit_node_selected {
        return Vec::new();
    }
    let resolvers = host_default_resolvers(dns, exit_node, view).unwrap_or_default();
    if can_reach(resolvers, exit_node_selected, enable_ipv6, routed, view) {
        return Vec::new();
    }
    let name = |resolver: &ts_control::DnsResolver| match &resolver.transport {
        ts_control::ResolverTransport::Udp(addr) if addr.port() == 53 => addr.ip().to_string(),
        ts_control::ResolverTransport::Udp(addr) => addr.to_string(),
        ts_control::ResolverTransport::Doh { url, .. }
        | ts_control::ResolverTransport::Http(url)
        | ts_control::ResolverTransport::Dot { url, .. } => url.clone(),
    };
    resolvers.iter().map(name).collect()
}

fn host_default_resolvers<'a>(
    dns: &'a ts_control::DnsConfig,
    exit_node: Option<&'a ts_control::Node>,
    view: Option<&DnsView>,
) -> Option<&'a [ts_control::DnsResolver]> {
    let wg_resolvers: &'a [ts_control::DnsResolver] = exit_node
        .filter(|n| n.is_wireguard_only)
        .map(|n| n.exit_node_dns_resolvers.as_slice())
        .unwrap_or(&[]);
    crate::magic_dns::default_resolvers(
        dns,
        // Go does not look at the expiry here (v1.106.0 `ipn/ipnlocal/local.go:8359-8416`).
        exit_node.is_some_and(ts_control::Node::can_proxy_dns),
        exit_node.is_some() || view.is_some_and(DnsView::exit_node_is_selected),
        wg_resolvers,
    )
}

/// Whether the responder can ask one of `resolvers`. It sends plain DNS only through the overlay, so
/// `routed` must cover the address: the selected exit node's default route or an installed peer
/// route. Go's forwarder may use the host's own network. Encrypted DNS also goes out of a host socket
/// that bypasses the TUN, but not past an exit node.
fn can_reach(
    resolvers: &[ts_control::DnsResolver],
    exit_node_selected: bool,
    enable_ipv6: bool,
    routed: &dyn Fn(IpAddr) -> bool,
    view: Option<&DnsView>,
) -> bool {
    let (scheduled, _) = crate::dns_forward_encrypted::plan_scheduled_upstreams(view, resolvers);
    scheduled.iter().any(|entry| match &entry.target {
        crate::dns_forward_encrypted::UpstreamTarget::Encrypted(up) => {
            if view.is_some() {
                // `plan_scheduled_upstreams(Some(view), ..)` already filtered `dial_addrs` against
                // the live view's `enable_ipv6` and exit node.
                !up.dial_addrs.is_empty()
            } else {
                up.dial_addrs.iter().any(|target| {
                    let ip = target.addr.ip();
                    if routed(ip) {
                        ip.is_ipv4() || enable_ipv6
                    } else {
                        !exit_node_selected
                    }
                })
            }
        }
        crate::dns_forward_encrypted::UpstreamTarget::Udp(addr) => {
            // With a view, `plan_scheduled_upstreams` has left out the IPv6 servers out of reach.
            let ip = addr.ip();
            routed(ip) && (ip.is_ipv4() || enable_ipv6 || view.is_some())
        }
    })
}

#[cfg(test)]
pub(crate) fn host_dns_from_dns_config(
    dns: Option<&ts_control::DnsConfig>,
    if_name: String,
    accept_dns: bool,
) -> ts_host_net::HostDns {
    host_dns_from_dns_config_with_exit(
        dns,
        if_name,
        accept_dns,
        None,
        false,
        &|_| false,
        None,
        None,
    )
}

/// Translate the control DNS config into the host resolver programming for the TUN (the
/// `ts_runtime` boundary, mirroring [`tun_config_from_control`]).
///
/// The host resolver is pointed at the MagicDNS service IP
/// `100.100.100.100` — Go's model: the host sends queries to quad-100, the UP pump intercepts them
/// in the datapath and answers in-process via the shared responder ([`plan_intercept`]). There
/// is NO host loopback socket.
///
/// MagicDNS (`magic_dns`, Go `Proxied`) decides only whether the tailnet's own zones are routed
/// there. The default resolvers, split-DNS routes and extra records count without it too (Go
/// v1.106.0 `ipn/ipnlocal/node_backend.go:1587-1615,1695-1706`). With MagicDNS off and none of
/// those, nothing is installed.
///
/// `accept_dns` (`--accept-dns` / `CorpDNS`) gates all of it: when `false` the
/// node ignores the tailnet DNS config, so the host resolver is NOT pointed at quad-100 (the
/// responder would `REFUSED` every query anyway) and no search domains are programmed — fail-closed,
/// an empty config.
///
/// `search_domains` are control's search domains, in its order (Go `OSConfig.SearchDomains`,
/// `net/dns/manager.go:363-367`).
///
/// With default resolvers ([`has_default_resolvers`]) quad-100 is the primary resolver:
/// `match_domains` is only [`ts_host_net::PRIMARY_RESOLVER_DOMAIN`] (Go `OSConfig` with no
/// `MatchDomains`, `net/dns/manager.go:394-400`).
///
/// Otherwise `match_domains` holds the routing-only suffixes the host resolver is **scoped** to (Go
/// `dns.Config.matchDomains`, the `Routes` keys): the split-DNS route suffixes, then the MagicDNS
/// suffix `magic_dns_suffix` and the tailnet reverse zones, which Go routes to quad-100 whenever
/// MagicDNS is on (`ipn/ipnlocal/node_backend.go:1603-1606`, `local.go:6892-6914`). Last come the
/// names of control's extra records that none of these covers: only the responder can answer them
/// (`node_backend.go:1643-1669`, `coverExtraRecords`). The route keys
/// are already canonicalized and the global `.`/empty route is dropped at `DnsConfig` parse time,
/// so this can never re-introduce a catch-all scope. When there is no search domain and no match
/// domain, the result is empty and the host layer installs **no** resolver rather than a global
/// one.
fn host_dns_from_dns_config_with_exit(
    dns: Option<&ts_control::DnsConfig>,
    if_name: String,
    accept_dns: bool,
    exit_node: Option<&ts_control::Node>,
    enable_ipv6: bool,
    routed: &dyn Fn(IpAddr) -> bool,
    magic_dns_suffix: Option<&str>,
    view: Option<&DnsView>,
) -> ts_host_net::HostDns {
    let empty = |if_name| ts_host_net::HostDns {
        if_name,
        nameservers: vec![],
        search_domains: vec![],
        match_domains: vec![],
    };
    let Some(d) = dns.filter(|_| accept_dns) else {
        return empty(if_name);
    };

    let search_domains = d.search_domains.clone();
    let mut match_domains = Vec::new();
    if has_default_resolvers(d, exit_node, enable_ipv6, routed, view) {
        match_domains.push(ts_host_net::PRIMARY_RESOLVER_DOMAIN.to_owned());
    } else {
        let root_domains = magic_dns_suffix
            .filter(|suffix| d.magic_dns && !suffix.is_empty())
            .map(|suffix| {
                let mut zones = vec![suffix.to_owned()];
                zones.extend(ts_host_net::tailnet_reverse_zones());
                zones
            })
            .unwrap_or_default();
        for suffix in d.routes.keys().cloned().chain(root_domains) {
            if !match_domains.contains(&suffix) {
                match_domains.push(suffix);
            }
        }
        for record in &d.extra_records {
            let covered = match_domains.iter().any(|domain| {
                record
                    .name
                    .strip_suffix(domain.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            });
            if !covered && !record.name.is_empty() {
                match_domains.push(record.name.clone());
            }
        }
        if match_domains.is_empty() && (search_domains.is_empty() || !d.magic_dns) {
            return empty(if_name);
        }
    }

    ts_host_net::HostDns {
        if_name,
        nameservers: vec![MAGIC_DNS_IP.into()],
        search_domains,
        match_domains,
    }
}

/// Compute the desired [`ts_host_net::HostDns`] for the current control DNS config, `accept_dns`
/// preference, self-node expiry state, active exit peer, and which IPv4 addresses the overlay
/// routes (`routed`, see [`has_default_resolvers`]).
///
/// Mirrors Go v1.106.0 `ipn/ipnlocal/node_backend.go:1515-1517` (an expired self key yields an
/// empty DNS config so a Tailscale-only resolver cannot break connectivity), `:1587-1589`
/// (`!CorpDNS` yields no OS DNS settings), and `:1674-1730` + `net/dns/manager.go:394-400`
/// (split vs primary host resolver).
#[allow(clippy::too_many_arguments)]
pub(crate) fn desired_host_dns(
    dns: Option<&ts_control::DnsConfig>,
    if_name: String,
    accept_dns: bool,
    self_expired: bool,
    exit_node: Option<&ts_control::Node>,
    enable_ipv6: bool,
    routed: &dyn Fn(IpAddr) -> bool,
    magic_dns_suffix: Option<&str>,
    view: Option<&DnsView>,
) -> ts_host_net::HostDns {
    if self_expired {
        return ts_host_net::HostDns {
            if_name,
            nameservers: vec![],
            search_domains: vec![],
            match_domains: vec![],
        };
    }
    host_dns_from_dns_config_with_exit(
        dns,
        if_name,
        accept_dns,
        exit_node,
        enable_ipv6,
        routed,
        magic_dns_suffix,
        view,
    )
}

/// Whether the OS also gets the IPv6 address of MagicDNS as a nameserver: this node has an IPv6
/// address, and control does not ask for IPv4 alone (Go v1.106.0 `net/dns/config.go:79-94`).
fn registers_ipv6_magic_dns(node: &ts_control::Node) -> bool {
    assigned_v6(node).is_some() && !node.has_node_attr("force-register-magicdns-ipv4-only")
}

/// Whether `self_node`'s key is expired either by control's flag or by its expiry timestamp.
fn is_self_expired(self_node: Option<&ts_control::Node>, now_unix_secs: i64) -> bool {
    self_node.is_some_and(|n| n.expired || n.key_expired_at_unix(now_unix_secs))
}

fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// A MagicDNS query peeled off the TUN datapath: the inner DNS payload plus the original query's
/// source endpoint (so the synthesized reply can be addressed back to it). Returned by
/// [`classify_service_ip`] when (and only when) an inbound packet is IPv4/UDP to
/// `100.100.100.100:53` or IPv6/UDP to `[fd7a:115c:a1e0::53]:53`.
struct MagicDnsQuery<'a> {
    /// The original query's source `IP:port` (the host stub resolver). The reply's destination.
    src: SocketAddr,
    /// The DNS wire-format query payload (UDP body), fed verbatim to [`decide`].
    dns_payload: &'a [u8],
}

/// What an inbound TUN packet is, relative to the MagicDNS service IPs (`100.100.100.100` and
/// `fd7a:115c:a1e0::53`). Produced by the pure [`classify_service_ip`].
enum ServiceIpPacket<'a> {
    /// Not addressed to either service IP: none of our business, forwarded to the overlay unchanged.
    Foreign,
    /// A MagicDNS query: IPv4/UDP to `100.100.100.100:53` or IPv6/UDP to
    /// `[fd7a:115c:a1e0::53]:53`. Handed to the in-datapath responder.
    DnsQuery(MagicDnsQuery<'a>),
    /// A segment of a DNS-over-TCP connection: IPv4/TCP to `100.100.100.100:53` or IPv6/TCP to
    /// `[fd7a:115c:a1e0::53]:53`. Absorbed like everything else addressed to a service IP, but
    /// *terminated* rather than dropped — it is injected into the service netstack, which runs the
    /// TCP state machine and hands the framed query to [`dns_over_tcp`](crate::dns_over_tcp).
    /// Mirrors upstream's `hittingDNS := hittingServiceIP && reqDetails.LocalPort == 53` (Go
    /// v1.106.0 `wgengine/netstack/netstack.go:1741-1749`).
    DnsStream,
    /// An ICMP or ICMPv6 echo request to either service IP. Answered here with the echo reply this
    /// carries, ready to write back into the TUN, and never forwarded. Go answers both service IPs
    /// the same way (`filterPacketOutboundToWireGuard`, net/tstun/wrap.go).
    EchoReply(Vec<u8>),
    /// Addressed to a service IP but NOT a MagicDNS query — some other port, some other IP
    /// protocol. Absorbed here and never forwarded: the service IPs are this node's own, no peer
    /// owns them, and handing them to the overlay would encrypt them to a selected exit node.
    Absorbed {
        /// A synthesized TCP RST to write back into the TUN, for an inbound TCP segment to an
        /// unserved service-IP port (IPv4 or IPv6). `None` for every non-TCP packet (and for a TCP
        /// RST, which is never answered with another RST).
        reset: Option<Vec<u8>>,
    },
}

/// Classify an inbound TUN packet against the MagicDNS service IPs (`100.100.100.100` and
/// `fd7a:115c:a1e0::53`). Pure (no I/O); the parse mirrors `ts_dataplane`'s inbound classify.
///
/// A packet NOT addressed to either service IP is [`ServiceIpPacket::Foreign`] and is forwarded to
/// the overlay unchanged. Everything addressed to either service IP is consumed here whatever its
/// port or IP protocol — UDP to `:53` as a [`ServiceIpPacket::DnsQuery`] for the in-datapath
/// responder (Go v1.106.0 `wgengine/netstack/netstack.go:2053-2058`), TCP to `:53` as a
/// [`ServiceIpPacket::DnsStream`] for the service netstack to terminate (Go v1.106.0
/// `wgengine/netstack/netstack.go:1741-1749`), anything else as [`ServiceIpPacket::Absorbed`]. This
/// is Go v1.106.0 `wgengine/netstack/netstack.go:896-917` (`handleLocalPackets`), which absorbs
/// both service IPs unconditionally rather than for an allow-list of ports, "so such traffic never
/// reaches the conntrack / peer-routing layers". The absorb is what keeps a speculative host probe
/// — a stub resolver trying DoT on `100.100.100.100:853` or `[fd7a:115c:a1e0::53]:853` is
/// upstream's own example — from being routed: `ts_overlay_router`'s outbound table carries a
/// selected exit node's default route as `RouteAction::Wireguard(peer)`, which matches the service
/// IPs, so a forwarded service-IP packet would be encrypted and sent to that peer.
///
/// An ICMP/ICMPv6 echo request to either service IP is answered first, as Go's TUN wrapper answers
/// it before anything else sees the packet ([`ServiceIpPacket::EchoReply`]).
///
/// The destination is read at the fixed offsets of the base IP header, the same read the overlay
/// router makes ([`base_header_addrs`]). So a packet to a service IP is absorbed even when what
/// follows the base header does not parse: Go never forwards one either (`handleLocalPackets`
/// absorbs it, and Go's packet filter drops one cut short of its IP length). Bytes with no readable
/// base header are `Foreign`: the overlay router cannot read a destination from them either, and
/// drops them.
fn classify_service_ip(pkt: &[u8]) -> ServiceIpPacket<'_> {
    let Some((src_ip, dst_ip)) = base_header_addrs(pkt) else {
        return ServiceIpPacket::Foreign;
    };
    match (src_ip, dst_ip) {
        (IpAddr::V4(_), IpAddr::V4(dst)) if dst == MAGIC_DNS_IP => {}
        (IpAddr::V6(_), IpAddr::V6(dst)) if dst == MAGIC_DNS_IP_V6 => {}
        _ => return ServiceIpPacket::Foreign,
    }
    // Malformed past the base header (an IHL, TCP data offset or UDP length that does not fit):
    // still ours, absorbed silently.
    let Ok(sliced) = etherparse::SlicedPacket::from_ip(pkt) else {
        return ServiceIpPacket::Absorbed { reset: None };
    };
    // An IPv4 or IPv6 Authentication Header: still ours, absorbed silently. etherparse reads past
    // it to the transport header; Go's decoder does not (`decode4` takes the protocol byte as is,
    // and gVisor's `parse.IPv6` does not walk past protocol 51), so Go neither answers an echo
    // request behind one nor treats the packet as TCP or UDP, and its netstack has no handler for
    // protocol 51.
    let has_auth_header = match &sliced.net {
        Some(etherparse::NetSlice::Ipv4(ip)) => ip.extensions().auth.is_some(),
        Some(etherparse::NetSlice::Ipv6(ip)) => ip
            .extensions()
            .clone()
            .into_iter()
            .any(|ext| matches!(ext, etherparse::Ipv6ExtensionSlice::Authentication(_))),
        _ => false,
    };
    if has_auth_header {
        return ServiceIpPacket::Absorbed { reset: None };
    }
    // The echo arm comes first, as in Go: `filterPacketOutboundToWireGuard` answers an echo request
    // from the decoded packet before netstack sees it, and its decoder checks no checksum.
    if let Some(reply) = build_echo_reply(&sliced) {
        return ServiceIpPacket::EchoReply(reply);
    }
    // A bad IPv4 header checksum: still ours, absorbed silently. Go checks it before a packet
    // enters its netstack (`RXChecksumOffload`, wgengine/netstack/gro/gro.go:48), and drops the
    // packet when it fails.
    if let Some(etherparse::NetSlice::Ipv4(ip)) = &sliced.net
        && !ipv4_header_checksum_ok(ip.header().slice())
    {
        return ServiceIpPacket::Absorbed { reset: None };
    }
    // An IPv6 Payload Length of zero: still ours, absorbed silently. etherparse reads it as a
    // jumbogram and takes the rest of the slice as payload; Go's netstack caps the packet at the
    // 40-byte header (gVisor `header/parse.IPv6` `CapLength`), so no transport header is left and
    // nothing is served.
    if let Some(etherparse::NetSlice::Ipv6(ip)) = &sliced.net
        && ip.header().payload_length() == 0
    {
        return ServiceIpPacket::Absorbed { reset: None };
    }
    // A bad TCP or UDP checksum: absorbed silently too. `RXChecksumOffload` checks it for every
    // non-fragmented IPv4 or IPv6 TCP/UDP packet (`wgengine/netstack/gro/gro.go:91-102`;
    // etherparse reads no transport header from a fragment). This TUN runs without offload, so the
    // host hands over complete checksums. Over IPv4, as in Go, a UDP checksum of zero (RFC 768
    // "none") fails the sum unless the datagram's own sum happens to be zero and is dropped too.
    // Over IPv6, RFC 8200 §8.1 forbids a zero UDP checksum unconditionally.
    if matches!(
        sliced.transport,
        Some(etherparse::TransportSlice::Tcp(_) | etherparse::TransportSlice::Udp(_))
    ) {
        let checksum_ok = match &sliced.net {
            Some(etherparse::NetSlice::Ipv4(ip)) => ipv4_transport_checksum_ok(ip),
            Some(etherparse::NetSlice::Ipv6(ip)) => {
                let nonzero_udp = match &sliced.transport {
                    Some(etherparse::TransportSlice::Udp(udp)) => udp.checksum() != 0,
                    _ => true,
                };
                nonzero_udp && ipv6_transport_checksum_ok(ip)
            }
            _ => false,
        };
        if !checksum_ok {
            return ServiceIpPacket::Absorbed { reset: None };
        }
    }
    // A UDP length of zero is absorbed too: etherparse reads it as "the rest of the slice" (the
    // IPv6 jumbogram rule), while Go's netstack drops a UDP length under 8 (gVisor
    // `header/parse.UDP`).
    if let Some(etherparse::TransportSlice::Udp(udp)) = &sliced.transport
        && udp.length() == 0
    {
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
        // (RFC 1035 §4.2.1), and upstream serves it on both service IPs: `acceptTCP` computes
        // `hittingDNS := hittingServiceIP && reqDetails.LocalPort == 53` (Go v1.106.0
        // `wgengine/netstack/netstack.go:1741-1749`) and installs the DNS handler for it, reaching
        // `r.Complete(true)` — the RST — only for a service-IP port it does NOT serve. So the
        // segment is terminated, not reset: it goes to the service netstack.
        Some(etherparse::TransportSlice::Tcp(tcp)) if tcp.destination_port() == MAGIC_DNS_PORT => {
            ServiceIpPacket::DnsStream
        }
        // Any OTHER service-IP TCP port is RST rather than dropped: nothing in this tree listens on
        // one, so a silent drop would leave the host retransmitting a SYN until its connect
        // timeout. This is upstream's `r.Complete(true)` fallthrough, and it matches what the
        // netstack transport of this fork already does — there the service IP is a netstack
        // interface address, and smoltcp answers a segment no socket accepts with `rst_reply`.
        Some(etherparse::TransportSlice::Tcp(tcp)) => ServiceIpPacket::Absorbed {
            reset: build_tcp_reset(src_ip, &tcp),
        },
        // Every other IP protocol (and a fragment whose transport header we cannot read) is
        // absorbed silently.
        _ => ServiceIpPacket::Absorbed { reset: None },
    }
}

/// The source and destination of an IP packet, read at the fixed offsets of its base header: the
/// same read, with the same length requirement, as the overlay router's
/// (`ts_packet::PacketMut::get_dst_addr`), so nothing the router would send to a service IP escapes
/// [`classify_service_ip`]. `None` when not even those bytes are there.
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

/// The RFC 1071 sum of `bytes` on top of `initial`, folded to 16 bits: Go's `tun.Checksum` before
/// its final complement. Over bytes that carry their own checksum it is `0xFFFF` exactly when that
/// checksum is right, whichever of the two encodings of zero the sender used.
fn rfc1071_sum(bytes: &[u8], initial: u64) -> u16 {
    let mut chunks = bytes.chunks_exact(2);
    let mut sum = initial
        + (&mut chunks)
            .map(|w| u64::from(u16::from_be_bytes([w[0], w[1]])))
            .sum::<u64>();
    if let [last] = chunks.remainder() {
        sum += u64::from(*last) << 8;
    }
    while sum > 0xFFFF {
        sum = (sum >> 16) + (sum & 0xFFFF);
    }
    sum as u16
}

/// Whether an IPv4 header, options included, carries a right checksum. The sum runs over the raw
/// bytes, as Go's `RXChecksumOffload` does (`^tun.Checksum(buf[:csumStart], 0) != 0`), so every bit
/// counts, the reserved flag bit included.
fn ipv4_header_checksum_ok(header: &[u8]) -> bool {
    rfc1071_sum(header, 0) == 0xFFFF
}

/// Whether the TCP or UDP segment an IPv4 packet carries has a right checksum over its
/// pseudo-header and bytes, as Go's `RXChecksumOffload` checks it (`tun.PseudoHeaderChecksum`, then
/// `tun.Checksum` over the rest of the packet).
fn ipv4_transport_checksum_ok(ip: &etherparse::Ipv4Slice<'_>) -> bool {
    let header = ip.header();
    let segment = ip.payload().payload;
    let Ok(len) = u16::try_from(segment.len()) else {
        return false;
    };
    let [s0, s1, s2, s3] = header.source();
    let [d0, d1, d2, d3] = header.destination();
    let pseudo = [
        u16::from_be_bytes([s0, s1]),
        u16::from_be_bytes([s2, s3]),
        u16::from_be_bytes([d0, d1]),
        u16::from_be_bytes([d2, d3]),
        u16::from(ip.payload().ip_number.0),
        len,
    ]
    .into_iter()
    .map(u64::from)
    .sum();
    rfc1071_sum(segment, pseudo) == 0xFFFF
}

/// Whether the TCP or UDP segment an IPv6 packet carries has a right checksum over its RFC 8200
/// §8.1 pseudo-header and bytes, as Go's `RXChecksumOffload` checks it
/// (`wgengine/netstack/gro/gro.go:91-102`).
///
/// The sum covers every byte from the transport header to the end of the IPv6 payload, with that
/// span as the pseudo-header length, for UDP too: Go sums `buf[csumStart:]` with
/// `lenForPseudo := len(buf) - csumStart` (`gro.go:92-98`), not the UDP Length, and gVisor then
/// skips its own check (`pkg/tcpip/stack/nic.go:904`, `RXChecksumValidated`) before
/// `header/parse.UDP` trims the datagram to its UDP Length.
fn ipv6_transport_checksum_ok(ip: &etherparse::Ipv6Slice<'_>) -> bool {
    let header = ip.header();
    let segment = ip.payload().payload;
    let Ok(len) = u32::try_from(segment.len()) else {
        return false;
    };
    let mut pseudo: u64 = 0;
    for pair in header
        .source()
        .chunks_exact(2)
        .chain(header.destination().chunks_exact(2))
    {
        pseudo += u64::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    pseudo += u64::from(len >> 16);
    pseudo += u64::from(len & 0xFFFF);
    pseudo += u64::from(ip.payload().ip_number.0);
    rfc1071_sum(segment, pseudo) == 0xFFFF
}

/// Strip the IPv6 extension headers that the DNS-over-TCP service netstack cannot process but that
/// need no processing: any atomic Fragment header (Fragment Offset 0 and M flag clear, RFC 6946 /
/// RFC 8200 §4.5) and any Destination Options header whose options may all be skipped. Updates the
/// preceding header's Next Header field and shrinks the IPv6 Payload Length by each removed
/// header's size.
///
/// `etherparse` exposes the TCP segment behind these headers, so [`classify_service_ip`] routes it
/// to `DnsStream`. `smoltcp` 0.14.0 unwraps neither `IpProtocol::Fragment` nor
/// `IpProtocol::Ipv6Opts` before TCP dispatch, so handing it the raw packet would drop the SYN
/// with an ICMPv6 Parameter Problem. Go's netstack (gVisor) processes both: an atomic fragment via
/// `IPv6FragmentExtHdr.IsAtomic`, and Destination Options by skipping Pad1, PadN and any unknown
/// option whose action bits are `00` (`pkg/tcpip/network/ipv6/ipv6.go`; RFC 8200 §4.2). A Destination Options header holding an option that
/// must not be skipped is left in place, so the stack still refuses the packet.
///
/// Non-IPv6 packets, packets with neither header, and fragments that still require reassembly
/// (`fragment_offset != 0 || more_fragments`) are returned unchanged.
fn normalize_ipv6_service_segment(pkt: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    use std::borrow::Cow;

    if pkt.len() < 40 || (pkt[0] >> 4) != 6 || pkt[6] == etherparse::IpNumber::TCP.0 {
        return Cow::Borrowed(pkt);
    }
    let Ok(ip) = etherparse::Ipv6Slice::from_slice(pkt) else {
        return Cow::Borrowed(pkt);
    };
    let orig_payload_len = ip.header().payload_length();
    if orig_payload_len == 0 || ip.payload().fragmented {
        return Cow::Borrowed(pkt);
    }
    let mut strips_any = false;
    for ext in ip.extensions().clone() {
        match ext {
            etherparse::Ipv6ExtensionSlice::Fragment(frag) => {
                if frag.is_fragmenting_payload() {
                    return Cow::Borrowed(pkt);
                }
                strips_any = true;
            }
            etherparse::Ipv6ExtensionSlice::DestinationOptions(opts) => {
                strips_any |= ipv6_options_all_skippable(opts.slice());
            }
            _ => {}
        }
    }
    if !strips_any {
        return Cow::Borrowed(pkt);
    }

    let mut new_payload_len = orig_payload_len;
    let mut out = Vec::with_capacity(pkt.len());
    out.extend_from_slice(&pkt[..40]);
    let mut next_hdr_offset = 6usize;
    for ext in ip.extensions().clone() {
        match ext {
            etherparse::Ipv6ExtensionSlice::Fragment(frag) => {
                let Some(updated) = new_payload_len.checked_sub(8) else {
                    return Cow::Borrowed(pkt);
                };
                new_payload_len = updated;
                out[next_hdr_offset] = frag.next_header().0;
            }
            etherparse::Ipv6ExtensionSlice::DestinationOptions(ext)
                if ipv6_options_all_skippable(ext.slice()) =>
            {
                let Some(updated) = u16::try_from(ext.slice().len())
                    .ok()
                    .and_then(|len| new_payload_len.checked_sub(len))
                else {
                    return Cow::Borrowed(pkt);
                };
                new_payload_len = updated;
                out[next_hdr_offset] = ext.next_header().0;
            }
            etherparse::Ipv6ExtensionSlice::HopByHop(ext)
            | etherparse::Ipv6ExtensionSlice::Routing(ext)
            | etherparse::Ipv6ExtensionSlice::DestinationOptions(ext) => {
                next_hdr_offset = out.len();
                out.extend_from_slice(ext.slice());
            }
            etherparse::Ipv6ExtensionSlice::Authentication(ext) => {
                next_hdr_offset = out.len();
                out.extend_from_slice(ext.slice());
            }
        }
    }
    out[4..6].copy_from_slice(&new_payload_len.to_be_bytes());
    out.extend_from_slice(ip.payload().payload);
    Cow::Owned(out)
}

/// Whether every option in an IPv6 Hop-by-Hop or Destination Options header (`header`, starting at
/// its Next Header byte) may be skipped by a node that does not know it: Pad1, PadN, or any type
/// whose two high-order action bits are `00` (RFC 8200 §4.2). A malformed option area is not.
fn ipv6_options_all_skippable(header: &[u8]) -> bool {
    let Some(mut opts) = header.get(2..) else {
        return false;
    };
    while let Some((&kind, rest)) = opts.split_first() {
        // Pad1 is a single byte with no length field.
        if kind == 0 {
            opts = rest;
            continue;
        }
        if kind >> 6 != 0 {
            return false;
        }
        let Some((&len, data)) = rest.split_first() else {
            return false;
        };
        let Some(after) = data.get(usize::from(len)..) else {
            return false;
        };
        opts = after;
    }
    true
}

/// Build the echo reply to an ICMP echo request (IPv4) or ICMPv6 echo request, or `None` when the
/// packet is not one. The reply goes from the address the request was sent to back to its sender,
/// and keeps the request's identifier, sequence number and payload. Both checksums are computed.
///
/// This is Go's `filterPacketOutboundToWireGuard` echo arm (net/tstun/wrap.go): `IsEchoRequest`
/// (type echo request, code 0), then `ToResponse` and `packet.Generate`. So, as in Go, the reply
/// has a fixed IP header with no options, TTL or hop limit 64, and the request's IPv4
/// identification or IPv6 flow label with every bit flipped. An IPv6 request behind an extension
/// header other than a Fragment header is not answered, because Go's decoder does not read past
/// one to find the ICMPv6 header. A fragment is never answered here. Go does answer the first
/// fragment of an echo request (IPv4, or IPv6 behind a Fragment header): its decoder reads the
/// ICMP header of a fragment at offset 0, and the reply echoes only that fragment's payload. This
/// port deliberately does not answer one.
fn build_echo_reply(sliced: &etherparse::SlicedPacket<'_>) -> Option<Vec<u8>> {
    use etherparse::{
        IpHeaders, IpNumber, Ipv4Header, Ipv6FlowLabel, Ipv6Header, NetSlice, PacketBuilder,
        TransportSlice,
    };

    let mut out = Vec::new();
    match (sliced.net.as_ref()?, sliced.transport.as_ref()?) {
        (NetSlice::Ipv4(ip), TransportSlice::Icmpv4(icmp)) => {
            let etherparse::Icmpv4Type::EchoRequest(echo) = icmp.icmp_type() else {
                return None;
            };
            let request = ip.header();
            let mut header = Ipv4Header::new(
                0,
                SERVICE_IP_REPLY_TTL,
                IpNumber::ICMP,
                request.destination(),
                request.source(),
            )
            .ok()?;
            header.identification = !request.identification();
            header.dont_fragment = false;
            PacketBuilder::ip(IpHeaders::Ipv4(header, Default::default()))
                .icmpv4_echo_reply(echo.id, echo.seq)
                .write(&mut out, icmp.payload())
                .ok()?;
        }
        (NetSlice::Ipv6(ip), TransportSlice::Icmpv6(icmp)) if ip.extensions().is_empty() => {
            let etherparse::Icmpv6Type::EchoRequest(echo) = icmp.icmp_type() else {
                return None;
            };
            let request = ip.header();
            let header = Ipv6Header {
                traffic_class: 0,
                flow_label: Ipv6FlowLabel::try_new(!request.flow_label().value() & 0x000F_FFFF)
                    .ok()?,
                payload_length: 0,
                next_header: IpNumber::IPV6_ICMP,
                hop_limit: SERVICE_IP_REPLY_TTL,
                source: request.destination(),
                destination: request.source(),
            };
            PacketBuilder::ip(IpHeaders::Ipv6(header, Default::default()))
                .icmpv6_echo_reply(echo.id, echo.seq)
                .write(&mut out, icmp.payload())
                .ok()?;
        }
        _ => return None,
    }
    Some(out)
}

/// Build the TCP RST answering an inbound segment to an unserved service-IP port (IPv4
/// `100.100.100.100` or IPv6 `fd7a:115c:a1e0::53`), addressed back to `dst_ip` (the segment's
/// source). Returns the IP packet bytes ready to write into the TUN, or `None` when no RST may be
/// sent.
///
/// Sequence-number rules are the reset generation in RFC 9293 §3.10.7, CLOSED state (the same ones
/// smoltcp's `rst_reply` implements): an inbound RST is never answered with another RST; a segment
/// carrying ACK is answered with a bare RST whose sequence number is that ACK; a segment without
/// ACK is answered with RST|ACK carrying `SEG.SEQ + SEG.LEN` (the payload plus one for each of SYN
/// and FIN, which occupy sequence space). A window of 0 is correct for a RST — the sender is being
/// told to give up, not to send more.
fn build_tcp_reset(dst_ip: IpAddr, tcp: &etherparse::TcpSlice<'_>) -> Option<Vec<u8>> {
    // Never reply to a RST with a RST: that is how two ends ping-pong resets forever.
    if tcp.rst() {
        return None;
    }

    // Acknowledged data is where the peer already believes our send sequence is; an unacknowledged
    // segment gets a reply at sequence 0. Only the un-ACKed case carries an ACK of its own (SYN and
    // FIN each consume one sequence number on top of the payload).
    let seq = if tcp.ack() {
        tcp.acknowledgment_number()
    } else {
        0
    };
    let ack = (!tcp.ack()).then(|| {
        let seg_len = tcp.payload().len() as u32 + u32::from(tcp.syn()) + u32::from(tcp.fin());
        tcp.sequence_number().wrapping_add(seg_len)
    });

    let mut out = Vec::new();
    match dst_ip {
        IpAddr::V4(v4) => {
            let builder = etherparse::PacketBuilder::ipv4(
                MAGIC_DNS_IP.octets(),
                v4.octets(),
                SERVICE_IP_REPLY_TTL,
            )
            .tcp(tcp.destination_port(), tcp.source_port(), seq, 0)
            .rst();
            let builder = match ack {
                Some(ack_num) => builder.ack(ack_num),
                None => builder,
            };
            out.reserve(builder.size(0));
            // Writing into a `Vec<u8>` is infallible; `PacketBuilder::write` only errors on I/O
            // write failures, which a `Vec` never produces.
            builder
                .write(&mut out, &[])
                .expect("writing an IPv4+TCP packet into a Vec is infallible");
        }
        IpAddr::V6(v6) => {
            let builder = etherparse::PacketBuilder::ipv6(
                MAGIC_DNS_IP_V6.octets(),
                v6.octets(),
                SERVICE_IP_REPLY_TTL,
            )
            .tcp(tcp.destination_port(), tcp.source_port(), seq, 0)
            .rst();
            let builder = match ack {
                Some(ack_num) => builder.ack(ack_num),
                None => builder,
            };
            out.reserve(builder.size(0));
            builder
                .write(&mut out, &[])
                .expect("writing an IPv6+TCP packet into a Vec is infallible");
        }
    }
    Some(out)
}

/// Build the IP+UDP response packet carrying `dns_response` from `100.100.100.100:53` (IPv4) or
/// `[fd7a:115c:a1e0::53]:53` (IPv6) back to the original query's source `dst` (the host stub
/// resolver), recomputing IP/UDP checksums. Pure: the src/dst are swapped relative to the query
/// (we answer FROM the service IP TO the querier). The returned bytes are an IP packet ready to
/// write into the TUN.
///
/// `None` when `dns_response` does not fit: an IPv4 packet with a 20-byte header has room for at
/// most 65,507 bytes of UDP payload, an IPv6 non-jumbogram packet has room for at most 65,527
/// bytes of UDP payload, and a DNS message can be up to 65,535 bytes long (a DoH body, or an
/// answer fetched over TCP). [`dns_reply_packet`] turns that case into a truncated reply.
fn build_dns_response(dst: SocketAddr, dns_response: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    match dst {
        SocketAddr::V4(v4) => {
            let builder = etherparse::PacketBuilder::ipv4(
                MAGIC_DNS_IP.octets(),
                v4.ip().octets(),
                SERVICE_IP_REPLY_TTL,
            )
            .udp(MAGIC_DNS_PORT, v4.port());
            out.reserve(builder.size(dns_response.len()));
            // Writing into a `Vec<u8>` cannot fail on I/O, so the only error left is a payload too
            // large for the IPv4 and UDP length fields.
            builder.write(&mut out, dns_response).ok()?;
        }
        SocketAddr::V6(v6) => {
            let builder = etherparse::PacketBuilder::ipv6(
                MAGIC_DNS_IP_V6.octets(),
                v6.ip().octets(),
                SERVICE_IP_REPLY_TTL,
            )
            .udp(MAGIC_DNS_PORT, v6.port());
            out.reserve(builder.size(dns_response.len()));
            // Same for IPv6: fails only when payload exceeds the 16-bit IPv6/UDP length limit.
            builder.write(&mut out, dns_response).ok()?;
        }
    }
    Some(out)
}

/// The packet answering a UDP query to `100.100.100.100:53` or `[fd7a:115c:a1e0::53]:53` from
/// `dst` with `dns_response`.
///
/// A response that fits goes out as it is. One too large for a UDP packet of `dst`'s family is
/// replaced by a short response with the `TC` bit set ([`truncated_response`]): the header and
/// question of `dns_response` and no records, so the stub resolver retries over TCP, where
/// [`spawn_dns_tcp_service`] serves the full answer. Setting `TC` on the full response would leave
/// it as large as before. `None` only when not even the short response can be built, which a
/// DNS message never causes.
///
/// The TCP retry works only for a query of at most 4,096 bytes: the TCP service closes the
/// connection on a longer one, as Go's `maxReqSizeTCP` does, while UDP takes queries up to a full
/// packet in both. A query that large is a question padded with EDNS options, not one a stub
/// resolver sends.
fn dns_reply_packet(dst: SocketAddr, dns_response: &[u8]) -> Option<Vec<u8>> {
    build_dns_response(dst, dns_response).or_else(|| {
        tracing::debug!(
            len = dns_response.len(),
            family = if dst.is_ipv4() { "ipv4" } else { "ipv6" },
            "magic dns reply does not fit a udp packet; sending a truncated reply"
        );
        build_dns_response(dst, &truncated_response(dns_response, None))
    })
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
    /// An ICMP or ICMPv6 echo request to either service IP. The pump writes the reply this carries
    /// back into the TUN. Never forwarded to the overlay.
    EchoReply(Vec<u8>),
    /// A packet the host sent to this node's own tailnet address. The pump writes it back into the
    /// TUN unchanged, so the host receives it. Never forwarded to the overlay. See
    /// [`plan_outbound`].
    ToSelf,
    /// A segment of a DNS-over-TCP connection to `100.100.100.100:53` or
    /// `[fd7a:115c:a1e0::53]:53`. The pump injects the packet into the service netstack, which
    /// terminates the connection and answers through [`dns_over_tcp`](crate::dns_over_tcp); the
    /// reply segments come back out of that netstack and are written into the TUN. Never forwarded
    /// to the overlay — both service IPs are ours.
    DnsStream,
    /// An authoritative [`Decision::Reply`] (cache / in-tailnet name): the synthesized reply bytes
    /// are carried out for the pump to write back into the TUN INLINE (the fast path — no overlay
    /// round-trip). The pump must NOT forward the packet to the overlay.
    Reply {
        /// The DNS wire response to wrap in an IPv4/IPv6+UDP packet and write back into the TUN.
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
        /// upstream `SocketAddr`s come only from `decide`/`recursive_plan`, which decide whether an
        /// IPv6 upstream may be used; this path never constructs an upstream address.
        plan: RecursivePlan,
        /// Per-resolver race schedule (DoH / HTTP-over-WireGuard / UDP with Go start delays).
        scheduled: Vec<crate::dns_forward_encrypted::ScheduledUpstream>,
        /// The original query bytes to forward verbatim.
        query: Vec<u8>,
        /// SERVFAIL response written back if every upstream fails — an off-tailnet name the
        /// forwarder couldn't reach is a soft failure, not a cacheable non-existence (carried over
        /// from [`Decision::Forward`]; matches Go forwarder.go:1297-1307).
        servfail: Vec<u8>,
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
/// onto a [`JoinSet`] (see [`up_pump`]), mirroring the netstack serve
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
    let query = match classify_service_ip(pkt) {
        ServiceIpPacket::Foreign => return Intercept::NotIntercepted,
        // Addressed to the service IP but not DNS: absorbed without ever consulting the responder.
        ServiceIpPacket::Absorbed { reset } => return Intercept::Absorbed { reset },
        ServiceIpPacket::EchoReply(reply) => return Intercept::EchoReply(reply),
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
        // advertised an EDNS buffer smaller than the answer we built is owed a truncated one.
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
            scheduled,
            query,
            servfail,
            recursive,
        }) => {
            let (plan, scheduled) = crate::magic_dns::forward_plan_with_encrypted(
                view, upstreams, scheduled, recursive,
            );
            Intercept::Forward {
                plan,
                scheduled,
                query,
                servfail,
                src,
            }
        }
    }
}

/// Whether this OS sends packets for the TUN interface's own address into the TUN, instead of
/// delivering them inside the kernel.
const HOST_SENDS_SELF_TRAFFIC_TO_TUN: bool = cfg!(any(target_os = "macos", target_os = "ios"));

/// Disco packet magic header (`"TS"` + UTF-8 speech bubble, Go `disco/disco.go:27`).
const DISCO_MAGIC: &[u8; 6] = b"TS\xf0\x9f\x92\xac";

/// Report whether `pkt` is a UDP disco packet carrying this node's own disco public key.
///
/// Mirrors Go v1.106.0 `net/tstun/wrap.go:357-369,777-781,1192-1197` (`isSelfDisco`):
/// if an underlay disco probe ever routes back into the TUN (for example an unbound IPv6 socket
/// on an IPv4-only host while an exit node's `::/0` is active), dropping it here prevents a
/// peer's endpoint from ever confirming a path that loops through the tunnel.
fn is_self_disco(pkt: &[u8], self_disco: ts_keys::DiscoPublicKey) -> bool {
    let Ok(sliced) = etherparse::SlicedPacket::from_ip(pkt) else {
        return false;
    };
    let Some(etherparse::TransportSlice::Udp(udp)) = sliced.transport else {
        return false;
    };
    let payload = udp.payload();
    if payload.len() < DISCO_MAGIC.len() + 32 || &payload[..DISCO_MAGIC.len()] != DISCO_MAGIC {
        return false;
    }
    let Ok(sender): Result<[u8; 32], _> =
        payload[DISCO_MAGIC.len()..DISCO_MAGIC.len() + 32].try_into()
    else {
        return false;
    };
    ts_keys::DiscoPublicKey::from(sender) == self_disco
}

/// What the UP pump does with one packet from the host: [`plan_intercept`], then
/// [`Intercept::ToSelf`] for a packet to an address of the interface: `own_ip` or the node's IPv6
/// address. `own_ip` is set where the OS needs this ([`HOST_SENDS_SELF_TRAFFIC_TO_TUN`]). Without
/// it, a ping or a connection from the host to its own tailnet IP is lost: no peer owns the address
/// (Go v1.106.0 `wgengine/userspace.go:654-672`, `handleLocalPackets`, which netstack's own check
/// precedes).
fn plan_outbound(view: &DnsView, pkt: &[u8], own_ip: Option<Ipv4Addr>) -> Intercept {
    match plan_intercept(view, pkt) {
        Intercept::NotIntercepted
            if own_ip.is_some_and(|own| {
                base_header_addrs(pkt).is_some_and(|(_, dst)| match dst {
                    IpAddr::V4(dst) => dst == own,
                    IpAddr::V6(dst) => view
                        .self_node
                        .as_ref()
                        .and_then(assigned_v6)
                        .is_some_and(|v6| v6.addr() == dst),
                })
            }) =>
        {
            Intercept::ToSelf
        }
        plan => plan,
    }
}

/// Write an authoritative MagicDNS reply (the fast path) back into the TUN inline. The synthesized
/// IPv4/IPv6+UDP packet goes straight back to the querier via `device` — no host loopback socket
/// and no overlay egress for the DNS itself (anti-leak).
async fn send_dns_reply(device: &Arc<AsyncTunTransport>, src: SocketAddr, response: &[u8]) {
    if let Some(pkt) = dns_reply_packet(src, response) {
        send_local_reply(device, pkt, "magic dns tun reply").await;
    }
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
/// (`magic_dns.rs:614-627`): forward over the overlay (anti-leak: [`OverlayDialer`]), falling back
/// to the pre-built `servfail` on failure (a soft failure for an off-tailnet name we couldn't
/// forward), then write the reply packet into the TUN.
/// The upstreams are carried in `plan` (from `decide`/`recursive_plan`, already v4-only filtered);
/// this fn never constructs an upstream `SocketAddr`, so the IPv4-only egress invariant is inherited.
/// The TUN uplink pump: the highest-traffic datapath, run as a task spawned onto the actor's
/// [`JoinSet`] when the device is built ([`TunActor::take_in`]). It moves application
/// packets `device -> {in-datapath MagicDNS responder | dataplane}`:
///
/// - For every received packet it runs the PURE [`plan_outbound`] against the latest MagicDNS
///   [`DnsView`] (read fresh per packet; the borrow guard is never held across an `await`):
///   - [`Intercept::NotIntercepted`] — forward the original packet to the overlay (`up`) unchanged.
///   - [`Intercept::Absorbed`] — a quad-100 packet that is not a DNS query, or any packet to the
///     IPv6 service IP: consumed whatever its port or protocol, never forwarded; a TCP segment to
///     quad-100 gets a RST written back.
///   - [`Intercept::EchoReply`] — an ICMP or ICMPv6 echo request to either service IP: the echo
///     reply is written straight back into the TUN, never forwarded.
///   - [`Intercept::ToSelf`] — on macOS, a packet for the interface's own address: written
///     straight back into the TUN, never forwarded.
///   - [`Intercept::DnsStream`] — a quad-100 TCP/53 segment: injected into the service netstack
///     (`dns_tcp_tx`), which terminates the connection and answers it over DNS-over-TCP.
///   - [`Intercept::Dropped`] — a malformed quad-100 query: consumed, never forwarded.
///   - [`Intercept::Reply`] — an authoritative reply written straight back into the TUN INLINE
///     (the fast path — no overlay round-trip, no host socket; anti-leak).
///   - [`Intercept::Forward`] — the SLOW recursive / split-DNS overlay round-trip is SPAWNED onto
///     a local `JoinSet` ([`run_forward`]) so one slow upstream never head-of-line-blocks the
///     ENTIRE TUN uplink (all application traffic, not just DNS).
///
/// BOUND: in-flight forwards are capped at [`MAX_TUN_INFLIGHT_FORWARDS`] so a DNS flood cannot grow
/// tasks without limit. At the cap the new query is dropped ([`admit_forward`]); the pump never
/// waits for a forward, so ordinary packets read in the same batch are not held behind DNS work.
/// Returns when the overlay send half (`up`) is closed (the dataplane went away).
async fn up_pump(
    dev_up: Arc<AsyncTunTransport>,
    up: OverlayToDataplane,
    dns_view_rx: watch::Receiver<Arc<DnsView>>,
    dns_channel: OverlayDialer,
    dns_tcp_tx: netstack::WakingPipeSender,
    own_ip: Option<Ipv4Addr>,
    self_disco: ts_keys::DiscoPublicKey,
) {
    // In-flight MagicDNS forward tasks. The slow `Decision::Forward` overlay round-trip
    // (bounded only by a ~5s timeout) is SPAWNED here rather than awaited inline, so one
    // slow/hung upstream never head-of-line-blocks the ENTIRE TUN uplink (all application
    // traffic, not just DNS). Mirrors the netstack serve loop's `JoinSet`
    // (`magic_dns.rs:577,614-632`): spawn each forward, reap with `try_join_next`.
    //
    // CONCURRENCY BOUND: a `JoinSet` reaped with `try_join_next` matches `magic_dns.rs`
    // for consistency (the pump owns the set across loop iterations, so no separate
    // semaphore is needed). See [`admit_forward`] for the cap.
    let mut forwards: JoinSet<()> = JoinSet::new();
    loop {
        // Drain the (non-`Send`) recv iterator into an owned batch first, so no part of it
        // is held across the intercept's `await` (the iterator is not `Send`; `PacketMut`
        // is). Then process the batch, peeling off MagicDNS queries.
        let batch: Vec<_> = dev_up.recv().await.into_iter().collect();
        // Packets bound for the overlay, handed to the dataplane in batches of at most
        // `EGRESS_BATCH`. The handoff waits for room in the bounded dataplane input, as Go's TUN
        // read waits for wireguard-go to ask for packets (`net/tstun/wrap.go:868-876`): a stalled
        // dataplane stops this pump reading the device, and the kernel queue sheds the overflow.
        // Never a non-blocking send that drops on full: one device read carries many packets, and
        // only the first would fit the one-batch queue.
        let mut overlay = Vec::new();
        for pkt in batch {
            match pkt {
                Ok(p) => {
                    if is_self_disco(p.as_ref(), self_disco) {
                        tracing::debug!(
                            "dropping own disco packet read from TUN (Go tstun isSelfDisco)"
                        );
                        continue;
                    }
                    // Peel off quad-100/UDP/53 DNS queries and answer them in-process: an
                    // authoritative reply is written straight back into the TUN via `dev_up`
                    // (no overlay egress, no host socket) INLINE; a Forward (recursive /
                    // split-DNS) is SPAWNED so its overlay round-trip never blocks the pump.
                    // Everything else forwards to the overlay unchanged. The view is read
                    // fresh per packet (mirrors the netstack serve loop); the borrow guard
                    // is dropped at the end of this statement, never held across an `await`.
                    let (plan, view) = {
                        let view = dns_view_rx.borrow();
                        let plan = plan_outbound(&view, p.as_ref(), own_ip);
                        let planned = matches!(plan, Intercept::Forward { .. });
                        (plan, planned.then(|| view.clone()))
                    };
                    match plan {
                        Intercept::NotIntercepted => {
                            overlay.push(p);
                            if overlay.len() >= crate::netstack_actor::EGRESS_BATCH
                                && up.send_async(std::mem::take(&mut overlay)).await.is_err()
                            {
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
                        // An echo request to a service IP: answer it inline, as Go's TUN
                        // wrapper does.
                        Intercept::EchoReply(reply) => {
                            send_local_reply(&dev_up, reply, "service ip echo reply").await;
                        }
                        // The host is talking to itself: hand its packet back.
                        Intercept::ToSelf => {
                            if let Err(e) = dev_up.send(core::iter::once(p)).await {
                                tracing::warn!(error = %e, "tun loopback of own traffic failed");
                            }
                        }
                        // DNS over TCP: hand the segment to the service netstack, which owns the
                        // TCP state machine for `100.100.100.100:53`. Its replies come back out of
                        // that netstack's downlink and are written into the TUN there, so nothing
                        // is written back here. Never forwarded to the overlay.
                        // The stack's input is a bounded receive ring: a full one drops the
                        // segment (TCP retransmits it) instead of holding up the TUN uplink.
                        Intercept::DnsStream => {
                            let normalized = normalize_ipv6_service_segment(p.as_ref());
                            dns_tcp_tx.try_send(&normalized);
                        }
                        // Authoritative reply (fast path): write it back into the TUN inline.
                        Intercept::Reply { response, src } => {
                            send_dns_reply(&dev_up, src, &response).await;
                        }
                        // Spawn the slow overlay round-trip; it writes the reply (or the
                        // servfail fallback) back into the TUN when it completes.
                        Intercept::Forward {
                            plan,
                            scheduled,
                            query,
                            servfail,
                            src,
                        } => {
                            // At the cap, drop this query rather than wait for a forward:
                            // the stub resolver retries, and the rest of the batch moves on.
                            if !admit_forward(&mut forwards) {
                                tracing::warn!(
                                    %src,
                                    max = MAX_TUN_INFLIGHT_FORWARDS,
                                    "magic dns drop: at max in-flight forwarded queries"
                                );
                                continue;
                            }
                            let live = LivePlan::new(
                                view.unwrap_or_default(),
                                dns_view_rx.clone(),
                                query.clone(),
                            );
                            forwards.spawn(run_forward(
                                dev_up.clone(),
                                dns_channel.clone(),
                                plan,
                                scheduled,
                                query,
                                servfail,
                                live,
                                src,
                            ));
                        }
                    }
                }
                Err(e) => tracing::warn!(error = %e, "tun recv error"),
            }
        }
        if !overlay.is_empty() && up.send_async(overlay).await.is_err() {
            return;
        }
        // Reap finished forward tasks without blocking (mirrors `magic_dns.rs:632`).
        while forwards.try_join_next().is_some() {}
    }
}

/// Packets dropped because the device did not take the ones before them.
static DEVICE_QUEUE_FULL_DROPPED: std::sync::LazyLock<&ts_metrics::Metric> =
    std::sync::LazyLock::new(|| {
        ts_metrics::Metric::new_counter("tun_device_queue_full_dropped_packets")
    });

/// The TUN downlink pump: gives the packets from peers to the sockets of this process and to the
/// device. The dataplane has checked their source and applied the packet filter.
async fn down_pump(
    device: Arc<impl OverlayTransport>,
    mut down: OverlayFromDataplane,
    to_netstack: ToNetstack,
    self_disco: ts_keys::DiscoPublicKey,
) {
    // Keep taking batches for local sockets while a device write is pending. Both futures
    // belong to the pump, so stopping the actor cancels a pending write too.
    let (to_device, mut writes) = crate::dataplane::overlay_queue();
    let dispatch = async move {
        while let Some(mut bufs) = down.recv().await {
            // Go tstun isSelfDisco.
            bufs.retain(|p| {
                let own = is_self_disco(p.as_ref(), self_disco);
                if own {
                    tracing::debug!("dropping own disco packet inbound to TUN");
                }
                !own
            });
            let bufs = to_netstack.divert(bufs);
            if bufs.is_empty() {
                continue;
            }
            match to_device.try_send(bufs) {
                Ok(0) => {}
                Ok(dropped) => {
                    DEVICE_QUEUE_FULL_DROPPED.add(dropped as i64);
                    tracing::trace!(dropped, "TUN device queue full, dropped packets");
                }
                Err(_) => return,
            }
        }
    };
    let write = async move {
        while let Some(bufs) = writes.recv().await {
            if let Err(e) = device.send(bufs).await {
                tracing::warn!(error = %e, "tun send error");
            }
        }
    };
    tokio::join!(dispatch, write);

    tracing::warn!("tun downlink shut down!");
}

/// Cap on MagicDNS forwards in flight from the TUN pump (Go v1.106.0 `net/dns/manager.go:60`,
/// `maxActiveQueries`).
const MAX_TUN_INFLIGHT_FORWARDS: usize = 256;

/// Whether the TUN pump may spawn one more MagicDNS forward.
///
/// Reaps finished forwards without waiting, then admits only below
/// [`MAX_TUN_INFLIGHT_FORWARDS`]. Over the cap Go fails the query with `errFullQueue` and the
/// netstack sends no answer (v1.106.0 `net/dns/manager.go:663-667`); the netstack-mode responder
/// drops it the same way (`magic_dns.rs`, `MAX_INFLIGHT_FORWARDS`). Never waiting here keeps a
/// full set from holding up the packets read in the same batch.
fn admit_forward(forwards: &mut JoinSet<()>) -> bool {
    // The join results are discarded: each task is `()` and logs its own send failures.
    while forwards.try_join_next().is_some() {}
    forwards.len() < MAX_TUN_INFLIGHT_FORWARDS
}

async fn run_forward(
    device: Arc<AsyncTunTransport>,
    channel: OverlayDialer,
    plan: RecursivePlan,
    scheduled: Vec<crate::dns_forward_encrypted::ScheduledUpstream>,
    query: Vec<u8>,
    servfail: Vec<u8>,
    live: LivePlan,
    src: SocketAddr,
) {
    let response = match plan {
        RecursivePlan::Udp(ups) => {
            let (resp, _) = crate::dns_forward_encrypted::forward_scheduled(
                &channel,
                &scheduled,
                &ups,
                &query,
                servfail,
                ClientTransport::Udp,
                &live,
            )
            .await;
            resp
        }
        RecursivePlan::Doh(addr) => {
            let client = ClientTransport::Udp;
            crate::peerapi_doh::forward_doh(&channel, addr, &query, servfail, client, &live).await
        }
    };
    if let Some(pkt) = dns_reply_packet(src, &response) {
        send_local_reply(&device, pkt, "magic dns tun forwarded reply").await;
    }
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
///   uses, forwarding (when it must) over `forward_channel`, which reaches only the
///   tailnet.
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
    forward_channel: OverlayDialer,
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
/// Split out so the whole thing — address assignment, listener, TCP termination, the DNS-over-TCP
/// framing and the responder behind it — is exercisable by feeding raw IP packets in one end and
/// reading raw IP packets out the other, which is exactly what the UP pump and the TUN do to it.
async fn spawn_dns_tcp_netstack(
    joinset: &mut JoinSet<()>,
    mtu: u16,
    dns_view_rx: watch::Receiver<Arc<DnsView>>,
    forward_channel: OverlayDialer,
) -> (netstack::WakingPipeSender, netstack::WakingPipeReceiver) {
    let config = netstack::netcore::Config {
        // Match the TUN's MTU so the MSS this stack advertises fits the interface the segments
        // actually traverse.
        mtu: usize::from(mtu),
        tcp_buffer_size: DNS_TCP_BUFFER,
        tcp_listen_backlog: DNS_TCP_BACKLOG,
        ..Default::default()
    };
    // Bounded both ways, as the application netstack is. Go serves this port from its one netstack,
    // whose `outboundToHost` queue holds 512 packets and drops the new packet when full, counted
    // in `netstack_outbound_queue_full_dropped_packets` (v1.106.0
    // `wgengine/netstack/netstack.go:435,508-518`, `link_endpoint.go:400-419`). An unbounded output
    // let a host that stops reading the TUN grow this stack's queue without limit. The input is a
    // receive ring: the UP pump drops a segment it has no room for, and TCP retransmits it.
    let (
        mut netstack,
        netstack::WakingPipe {
            rx: down_rx,
            tx: up_tx,
        },
    ) = crate::netstack_actor::piped_ingress_bounded(config);
    let channel = netstack.command_channel();

    joinset.spawn(async move {
        netstack.run_tokio().await;
        tracing::warn!("magic dns tcp netstack stopped!");
    });

    // Assign both service IPs before any segment is pumped in: a stack with no address drops what
    // it cannot claim, and the run loop is already up so this round-trips.
    if let Err(e) = channel
        .set_ips([
            core::net::IpAddr::V4(MAGIC_DNS_IP),
            core::net::IpAddr::V6(MAGIC_DNS_IP_V6),
        ])
        .await
    {
        tracing::error!(error = %e, "magic dns tcp netstack address assignment failed; dns over tcp inert");
        return (up_tx, down_rx);
    }

    // Bind both listeners here rather than inside the server task so both exist before the pump can
    // hand this stack its first SYN (Go v1.106.0 `wgengine/netstack/netstack.go:1741-1749`,
    // `net/dns/manager.go:715-821`).
    for addr in [
        SocketAddr::V4(SocketAddrV4::new(MAGIC_DNS_IP, MAGIC_DNS_PORT)),
        SocketAddr::V6(SocketAddrV6::new(MAGIC_DNS_IP_V6, MAGIC_DNS_PORT, 0, 0)),
    ] {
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

impl TunActor {
    fn active_exit_peer(&self) -> Option<&ts_control::Node> {
        let sel = self.env.exit_node()?;
        let peers = self.peers.as_ref()?;
        let id = sel.resolve(peers.peers().values())?;
        peers.peers().values().find(|peer| peer.stable_id == id)
    }

    /// Compute the desired [`ts_host_net::HostDns`] from the retained DNS config, live
    /// `accept_dns` preference, self-node expiry state, and active exit peer, and reconcile the
    /// host resolver.
    ///
    /// Mirrors Go v1.106.0 `ipn/ipnlocal/local.go:6455,6539` and
    /// `wgengine/userspace.go:858,913-951`.
    fn reconcile_host_dns(&mut self) {
        let Some(if_name) = self.if_name.clone() else {
            return;
        };
        // A withdrawn tunnel gets no host DNS, like an expired self key (Go v1.106.0
        // `ipn/ipnlocal/local.go:7204` reconfigures with an empty `dns.Config`).
        let self_expired = self.withdrawn
            || self.routes_withdrawn
            || is_self_expired(self.self_node.as_deref(), now_unix_secs());
        let exit_node = self.active_exit_peer();
        // The same per-peer routes the overlay route table installs (`host_routes_from_node`).
        let accept_routes = self.env.accept_routes();
        let exit_id = exit_node.map(|n| n.stable_id.clone());
        let peers = self.peers.as_deref();
        let own = self.self_node.as_deref().map(|n| &n.tailnet_address);
        let routed = |ip: IpAddr| {
            // A DNS server on this host itself. A family without an address has the unspecified one.
            own.is_some_and(|own| {
                !ip.is_unspecified() && (ip == own.ipv4.addr() || ip == own.ipv6.addr())
            }) || peers.is_some_and(|peers| {
                crate::src_filter::peer_routes(peers, accept_routes, exit_id.as_ref())
                    .any(|(_, route)| route.contains(&ip))
            })
        };
        let view = self.dns_view.borrow().clone();
        let mut desired = desired_host_dns(
            self.dns_config.as_ref(),
            if_name,
            self.env.accept_dns(),
            self_expired,
            exit_node,
            self.env.enable_ipv6,
            &routed,
            self.self_node.as_deref().and_then(|n| n.tailnet.as_deref()),
            Some(&view),
        );
        if !desired.nameservers.is_empty()
            && self
                .self_node
                .as_deref()
                .is_some_and(registers_ipv6_magic_dns)
        {
            desired.nameservers.push(MAGIC_DNS_IP_V6.into());
        }
        // Without the peers no route is known yet, so nothing can be said about a resolver.
        let unreachable = match &self.dns_config {
            Some(dns) if peers.is_some() && self.env.accept_dns() && !self_expired => {
                unreachable_resolvers(dns, exit_node, self.env.enable_ipv6, &routed, Some(&view))
            }
            _ => Vec::new(),
        };
        self.reconcile_host_dns_with(desired, unreachable);
    }

    /// Apply the last desired host DNS config again, although it did not change.
    fn reapply_host_dns(&mut self) {
        // The same live gates `reconcile_host_dns` applies (Go v1.106.0
        // `ipn/ipnlocal/node_backend.go:1515-1517,1587-1589`).
        let withdraw = self.withdrawn
            || self.routes_withdrawn
            || is_self_expired(self.self_node.as_deref(), now_unix_secs())
            || !self.env.accept_dns();
        if let Some(guard) = self.host_guard.as_mut() {
            self.dns_retry_pending = guard.reapply_dns(withdraw, &self.dns_health_tx);
        }
    }

    /// Reconcile the host resolver toward an explicit `desired` [`ts_host_net::HostDns`].
    ///
    /// Passing `HostDns::default()` withdraws host DNS and records the empty config as the last
    /// desired config (so a subsequent major link change does not resurrect stale settings).
    /// This is also the hook point for future key-expiry / node-removal engine-block withdrawal
    /// (Go v1.106.0 `ipn/ipnlocal/local.go:7199-7204`).
    fn reconcile_host_dns_with(
        &mut self,
        desired: ts_host_net::HostDns,
        unreachable_resolvers: Vec<String>,
    ) {
        if let Some(guard) = self.host_guard.as_mut() {
            self.dns_retry_pending =
                guard.reconcile_dns(desired, unreachable_resolvers, &self.dns_health_tx);
        }
    }

    /// Discover the host's external LAN subnets when an exit node is configured.
    ///
    /// Go logs a failed scan and goes on with none (v1.106.0 `ipn/ipnlocal/local.go:6978-6981`),
    /// which removes the LAN routes or exceptions in place until the next reconfig. We reuse the
    /// last successful scan instead, and scan again on the next apply. A successful scan that
    /// finds nothing still clears them.
    fn lan_subnets_for_apply(
        &mut self,
        if_name: &str,
        exit_node_configured: bool,
    ) -> Vec<ipnet::IpNet> {
        if !exit_node_configured {
            // Clear the cache when the exit node is turned off so a failed scan after
            // re-enabling on a different network cannot resurrect an old LAN subnet.
            self.last_lan_subnets.clear();
            return Vec::new();
        }
        #[cfg(test)]
        let scan = match &self.lan_subnets_override {
            Some(overridden) => overridden.clone().map_err(ts_host_net::HostNetError::Route),
            None => ts_host_net::external_lan_subnets(if_name),
        };
        #[cfg(not(test))]
        let scan = ts_host_net::external_lan_subnets(if_name);
        match scan {
            Ok(subnets) => {
                self.last_lan_subnets.clone_from(&subnets);
                subnets
            }
            Err(e) => {
                tracing::warn!(
                    %if_name,
                    error = %e,
                    "failed to discover external LAN subnets; keeping the last ones found"
                );
                self.last_lan_subnets.clone()
            }
        }
    }

    /// Take ownership of the host networking for a freshly built device and program its routes
    /// and DNS before any packet flows.
    ///
    /// A first route apply that leaves the routes out is a start failure: the error is returned, and
    /// the caller stops the actor, which tears the host state down. Go records a failed
    /// `router.Set` as health and still configures DNS (v1.106.0 `wgengine/userspace.go:913-920`);
    /// this tree deliberately never points the host resolver at a TUN that routes nothing (see
    /// PORTING.md). If the routes went in, a firewall, address or route cleanup error stays
    /// in router health and the retry scheduler handles it while DNS comes up.
    fn start_host(
        &mut self,
        host: Box<dyn ts_host_net::HostNet>,
        if_name: String,
        slf: kameo::actor::WeakActorRef<Self>,
    ) -> Result<(), ts_host_net::HostNetError> {
        // Retain the device identity for route and DNS updates on every `PeerState` / `StateUpdate`.
        self.if_name = Some(if_name);
        self.host_guard = Some(HostGuard::new(host, self.dns_view.clone()));
        // From before the routes go in, so that no change of the port is missed.
        #[cfg(any(target_os = "linux", test))]
        self.follow_underlay(slf.clone());
        // Host-route gating is read live from `Env` on every apply: subnet routes are gated on
        // `--accept-routes`, and the host `/0` is installed whenever an exit node is configured
        // (Go v1.106.0 ipn/ipnlocal/local.go:6953-6977), even before any peer list arrives, so
        // traffic blackholes in the overlay router instead of leaking out the host's local network.
        let exit_node_configured = self.env.exit_node().is_some();
        if let Some(applied) = self.apply_host_routes(exit_node_configured)
            && !routes_went_in(&applied)
        {
            return applied;
        }
        self.reconcile_host_dns();
        self.sync_withdrawal_cleanup_retry(slf);
        Ok(())
    }

    /// Apply the routes again whenever the underlay socket moves.
    #[cfg(any(target_os = "linux", test))]
    fn follow_underlay(&mut self, slf: kameo::actor::WeakActorRef<Self>) {
        let mut addr = self.env.underlay_addr.subscribe();
        self.joinset.spawn(async move {
            while addr.changed().await.is_ok() {
                let Some(slf) = slf.upgrade() else {
                    return;
                };
                if slf.tell(UnderlayMoved).await.is_err() {
                    return;
                }
            }
        });
    }

    /// [`log_resteer_failure`], but not again for each retry that fails for the same reason.
    fn log_route_failure(&mut self, error: &ts_host_net::HostNetError) {
        if error.is_new(&mut self.logged_route_failure) {
            log_resteer_failure(error);
        }
    }

    /// Apply the routes again. When they come back after a failed try, DNS comes back with them: no
    /// retry is left that could do it.
    #[cfg(any(target_os = "linux", test))]
    fn apply_routes_and_dns(&mut self) {
        let exit_node_configured = self.env.exit_node().is_some();
        if let Some(Err(e)) = self.apply_host_routes(exit_node_configured) {
            self.log_route_failure(&e);
        }
        if !self.routes_withdrawn {
            self.reconcile_host_dns();
        }
    }

    /// Recompute the host routes from the live preferences and the retained peers, and apply
    /// them on the built device. `None` before the device is built.
    ///
    /// `exit_node_configured` is the caller's snapshot of the exit-node preference, so a handler
    /// that also feeds DNS sees one configuration.
    fn apply_host_routes(
        &mut self,
        exit_node_configured: bool,
    ) -> Option<Result<(), ts_host_net::HostNetError>> {
        let (Some(self_node), Some(if_name)) = (self.self_node.clone(), self.if_name.clone())
        else {
            return None;
        };
        self.host_guard.as_ref()?;
        let new_exit_node = exit_node_configured && !self.exit_node_applied;
        // Even an unchanged snapshot can retry a failed route deletion on this interface.
        // While withdrawn, construct the empty route set directly from the interface and self
        // addresses without scanning LAN interfaces or folding peer host routes.
        let routes = if self.withdrawn {
            if !exit_node_configured {
                self.last_lan_subnets.clear();
            }
            withdrawn_host_routes(&self_node, if_name)
        } else {
            // The one-CGNAT decision is re-resolved on every apply rather than carried over from
            // the build path, like Go's per-reconfig `shouldUseOneCGNATRoute`: the attribute can
            // change under a new netmap, and another CGNAT interface may have come or gone since
            // the device was built.
            let one_cgnat_route = one_cgnat_route_for(&self_node, &if_name);
            let lan_subnets = self.lan_subnets_for_apply(&if_name, exit_node_configured);
            let exit_routes = exit_node_configured.then_some(ExitNodeHostRoutes {
                allow_lan_access: self.env.exit_node_allow_lan_access(),
                lan_subnets: &lan_subnets,
            });
            let mut routes = host_routes_from_node(
                &self_node,
                self.peers.as_deref(),
                if_name,
                self.env.accept_routes(),
                exit_routes,
                one_cgnat_route,
            );
            // Go v1.106.0 ipn/ipnlocal/local.go:6929-6945,7199-7204.
            // Withdrawal above uses the empty router config, including mode off.
            let prefs = *self.env.linux_netfilter_rx.borrow();
            let (udp_port_v4, udp_port_v6) = udp_ports(*self.env.underlay_addr.borrow());
            routes.new_exit_node = new_exit_node;
            routes.netfilter = ts_host_net::LinuxNetfilter {
                mode: match prefs.mode {
                    ts_control::NetfilterMode::Off => ts_host_net::NetfilterMode::Off,
                    ts_control::NetfilterMode::NoDivert => ts_host_net::NetfilterMode::NoDivert,
                    ts_control::NetfilterMode::On => ts_host_net::NetfilterMode::On,
                },
                snat_subnet_routes: prefs.snat_subnet_routes,
                stateful_filtering: prefs.stateful_filtering,
                remove_cgnat_drop_rule: self_node.has_node_attr("disable-linux-cgnat-drop-rule"),
                udp_port_v4,
                udp_port_v6,
            };
            routes
        };
        let guard = self.host_guard.as_mut()?;
        let result = guard.apply_routes(&routes, &self.router_health_tx);
        let mode = guard.host.firewall_mode();
        self.env
            .firewall_mode
            .send_if_modified(|held| std::mem::replace(held, mode) != mode);
        if routes_went_in(&result) {
            self.routes_withdrawn = self.withdrawn;
            if exit_node_configured && !self.withdrawn {
                self.exit_node_applied = true;
            }
        }
        self.update_bypass_warning();
        if result.is_ok() {
            self.logged_route_failure = None;
        }
        self.route_apply_pending = result
            .as_ref()
            .is_err_and(ts_host_net::HostNetError::should_retry);
        Some(result)
    }

    /// Say whether an exit node is selected while the host has the routes of a withdrawn tunnel. A
    /// selection can change there although the host refuses the routes, so this follows both.
    fn update_bypass_warning(&self) {
        let bypassed = self.routes_withdrawn && self.env.exit_node().is_some();
        let changed = self
            .env
            .exit_node_bypassed
            .send_if_modified(|held| std::mem::replace(held, bypassed) != bypassed);
        if changed && bypassed {
            tracing::warn!(
                "this node has no valid login; the traffic of the host does not go through the exit node until it has one"
            );
        }
    }
}

impl kameo::Actor for TunActor {
    type Args = (
        Env,
        ts_control::TunConfig,
        OverlayToDataplane,
        OverlayFromDataplane,
        // Health-warning cell for host DNS apply failures (Go `osConfigurationSetWarnable`).
        FailureTx,
        // Health-warning cell for host route apply failures (Go `SetRouterHealth`).
        FailureTx,
        // The packets that are for a socket of this process.
        ToNetstack,
        // The peerAPI, when the node has one.
        Option<crate::peerapi::Server>,
    );
    type Error = Error;

    async fn on_start(
        (
            env,
            tun_config,
            overlay_to_dataplane,
            overlay_from_dataplane,
            dns_health_tx,
            router_health_tx,
            to_netstack,
            peerapi,
        ): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        // We need the tailnet /32 prefix to build the device, which control only assigns at
        // runtime. Subscribe and build the device lazily on the first map with a self node.
        // The settings come with the peers they belong to, never on their own: with the peers of an
        // earlier map, the host could be told to use its own resolver for a moment.
        env.subscribe::<Arc<PeerState>>(&slf).await?;
        env.subscribe::<MapInstalled>(&slf).await?;
        // Re-apply the last desired host DNS config on a major online link change (Go v1.106.0
        // `wgengine/userspace.go:1183-1215`).
        env.subscribe::<crate::MajorLinkChange>(&slf).await?;

        let (dns_view, _) = watch::channel(Arc::new(DnsView::new(&env, true)));

        let mut actor = Self {
            joinset: JoinSet::new(),
            peerapi: JoinSet::new(),
            env,
            tun_config,
            overlay_to_dataplane: Some(overlay_to_dataplane),
            endpoints: to_netstack.endpoints.clone(),
            overlay_from_dataplane: Some((overlay_from_dataplane, to_netstack)),
            host_guard: None,
            peers: None,
            last_lan_subnets: Vec::new(),
            self_node: None,
            dns_config: None,
            if_name: None,
            dns_health_tx,
            router_health_tx,
            self_expiry_wake: None,
            withdrawn: false,
            routes_withdrawn: false,
            route_apply_pending: false,
            exit_node_applied: false,
            dns_retry_pending: None,
            withdrawal_cleanup_retry: None,
            withdrawal_cleanup_for_withdrawn: None,
            withdrawal_cleanup_attempt: 0,
            logged_route_failure: None,
            withdrawal_cleanup_gen: 0,
            dns_view,
            queries: Queries::default(),
            #[cfg(test)]
            lan_subnets_override: None,
        };
        // Here and not in an actor of its own: its access rules read the view that this one keeps.
        // No peer reaches it before the first map builds the device.
        if let Some(server) = peerapi {
            let (views, dialer) = (actor.dns_view.subscribe(), actor.dns_channel());
            let tasks = &mut actor.peerapi;
            server.start(&actor.env, views, dialer, tasks, &slf).await?;
        }
        Ok(actor)
    }

    async fn on_stop(
        &mut self,
        _: kameo::actor::WeakActorRef<Self>,
        _: kameo::error::ActorStopReason,
    ) -> Result<(), Self::Error> {
        // Withdraw the active TUN interface identity as soon as the TUN actor stops so no later
        // PeerAPI ping can bind to a stale name/index.
        self.env.tun_iface.send_replace(None);
        // The teardown can wait for another process (`ts_host_net` on macOS), which must not hold up
        // an async worker thread. The interface stays until it is done: `self` has the device.
        if let Some(guard) = self.host_guard.take()
            && let Err(error) = tokio::task::spawn_blocking(move || drop(guard)).await
        {
            tracing::warn!(%error, "host networking teardown did not finish");
        }
        // These tasks own the device, so the interface closes with them.
        self.joinset.shutdown().await;
        self.peerapi.shutdown().await;
        Ok(())
    }
}

impl TunActor {
    /// Stop `actor` and wait for the host teardown in its [`Actor::on_stop`]. The mailbox closes
    /// before that runs, so [`ActorRef::wait_for_shutdown`] would return too early.
    pub(crate) async fn stop(actor: &ActorRef<Self>) {
        actor.kill();
        actor.wait_for_shutdown_with_result(|_| ()).await;
    }
}

impl Drop for TunActor {
    fn drop(&mut self) {
        self.env.tun_iface.send_replace(None);
    }
}

/// Resolve the OS interface index for a newly created TUN device name.
#[cfg(unix)]
fn tun_if_index(name: &str) -> Option<core::num::NonZeroU32> {
    let c_name = std::ffi::CString::new(name).ok()?;
    // SAFETY: `c_name` is a valid NUL-terminated C string.
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    core::num::NonZeroU32::new(idx)
}

#[cfg(windows)]
fn tun_if_index(name: &str) -> Option<core::num::NonZeroU32> {
    ts_netns::interface_index_by_name(name)
}

#[cfg(not(any(unix, windows)))]
fn tun_if_index(_name: &str) -> Option<core::num::NonZeroU32> {
    None
}

/// Ask [`TunActor`] to apply the current host routes synchronously and report whether the new
/// routes went into the host (used by `Runtime::set_exit_node` so a caller sees an error if the
/// host refused the exit routes).
#[derive(Default)]
pub(crate) struct ApplyHostRoutesNow {
    /// Apply the routes for this exit node, and select it only if they went in.
    pub(crate) candidate: Option<Arc<crate::env::ExitNodeCandidate>>,
}

impl Message<ApplyHostRoutesNow> for TunActor {
    type Reply = Result<(), Error>;

    async fn handle(
        &mut self,
        ApplyHostRoutesNow { candidate }: ApplyHostRoutesNow,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // In this order: a clear that began after the caller gave up must not make it the first one.
        let none_selected = self.env.exit_node().is_none();
        let candidate = candidate.filter(|candidate| !candidate.is_given_up());
        if none_selected && candidate.is_some() {
            self.exit_node_applied = false;
        }
        let select = || {
            if let Some(candidate) = &candidate {
                candidate.select();
            }
        };
        let exit_node_configured = candidate.is_some() || !none_selected;
        if exit_node_configured
            && !self.withdrawn
            && let Some(guard) = self.host_guard.as_mut()
        {
            // The caller is told that the routes are there, and an apply skips those that it takes
            // for installed.
            off_worker(|| guard.host.restore_exit_routes());
        }
        let new_exit_node = !self.exit_node_applied;
        let result = self.apply_host_routes(exit_node_configured);
        self.sync_withdrawal_cleanup_retry(ctx.actor_ref().downgrade());
        let Some(result) = result else {
            select();
            return Ok(());
        };
        // While the tunnel is withdrawn, the selection is only stored. An old route that stays is no
        // reason to refuse it. An exit node that gets no IPv4 is refused, also when the one before it
        // has lost IPv4 already: the caller must not take it for one that works.
        let without_v4 = matches!(
            result,
            Err(ts_host_net::HostNetError::PartialFamily { ipv4: true, .. })
        );
        if (routes_went_in(&result) && !without_v4) || self.withdrawn {
            if let Err(ref e) = result {
                self.log_route_failure(e);
            }
            select();
            self.update_bypass_warning();
            self.reconcile_host_dns();
            self.sync_withdrawal_cleanup_retry(ctx.actor_ref().downgrade());
            Ok(())
        } else if !new_exit_node
            && !without_v4
            && self
                .host_guard
                .as_ref()
                .is_some_and(HostGuard::has_exit_routes)
        {
            // Ask the host backend directly whether complete exit routes are still in place (for
            // example, an unrelated peer subnet route conflicted with a local route while
            // switching exit nodes, and rollback kept the existing exit routes). If the host lost
            // its exit routes (such as IPv4 disabled on the Windows TUN adapter), `has_exit_routes`
            // returns false and we fail closed below.
            if let Err(ref e) = result {
                self.log_route_failure(e);
            }
            select();
            Ok(())
        } else {
            if let Err(ref e) = result {
                self.log_route_failure(e);
            }
            Err(Error {
                kind: crate::ErrorKind::HostRoutesFailed,
                target_actor: None,
                message_ty: Some(core::any::type_name::<ApplyHostRoutesNow>()),
            })
        }
    }
}

impl Message<Arc<PeerState>> for TunActor {
    type Reply = ();

    async fn handle(&mut self, state: Arc<PeerState>, ctx: &mut Context<Self, Self::Reply>) {
        self.take_in(state.map.clone(), Some(state), ctx).await;
    }
}

impl Message<MapInstalled> for TunActor {
    type Reply = ();

    async fn handle(&mut self, map: MapInstalled, ctx: &mut Context<Self, Self::Reply>) {
        self.take_in(Some(map.0), None, ctx).await;
    }
}

/// Test-only: a map that arrives on its own, as [`MapInstalled`] brings it.
#[cfg(test)]
impl Message<Arc<ts_control::StateUpdate>> for TunActor {
    type Reply = ();

    async fn handle(
        &mut self,
        map: Arc<ts_control::StateUpdate>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        self.take_in(Some(map), None, ctx).await;
    }
}

/// A DNS question of this process, answered as the UP pump answers the programs of the host.
impl Message<Query> for TunActor {
    type Reply = DelegatedReply<DnsQueryResult>;

    async fn handle(&mut self, query: Query, ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        let channel = self.dns_channel();
        self.queries
            .answer(query, self.dns_view.subscribe(), channel, ctx)
    }
}

impl TunActor {
    /// Forwards the questions of the MagicDNS responders. Not through the forwarder's netstack: it
    /// has none of the node's addresses, and the replies come here. Nothing is sent before the
    /// device is up.
    fn dns_channel(&self) -> OverlayDialer {
        OverlayDialer::Tun(TunDialer {
            iface: self.env.tun_iface.subscribe(),
            view: self.dns_view.subscribe(),
        })
    }

    /// Take in the settings of a map, the peers it left installed, or both, and bring the MagicDNS
    /// view and the host in line with them. The first map with a self node builds the device.
    async fn take_in(
        &mut self,
        map: Option<Arc<ts_control::StateUpdate>>,
        state: Option<Arc<PeerState>>,
        ctx: &mut Context<Self, ()>,
    ) {
        self.dns_view.send_modify(|view| {
            Arc::make_mut(view).update(&self.env, map.as_deref(), state.as_deref())
        });

        // Retain the latest DNS config across deltas, even before the first self node arrives.
        if let Some(cfg) = map.as_ref().and_then(|map| map.dns_config.as_ref()) {
            self.dns_config = Some(cfg.clone());
        }
        // Keep self_node live on every update that carries one (e.g. key expiry / renewal).
        let new_self = map.as_ref().and_then(|map| map.node.as_ref());
        if let Some(node) = new_self {
            // Here, and not where the netstack gets them: the DOWN pump starts below, and until it
            // knows an address, the packets for it go to the kernel.
            self.endpoints
                .add_addresses(node_dial_sources(node, self.env.tailnet_ipv6));
            self.self_node = Some(Arc::new(node.clone()));
            self.arm_self_expiry(ctx.actor_ref().downgrade());
        }
        if let Some(state) = &state {
            self.peers = Some(state.peers.clone());
            self.withdrawn = state.withdrawn;
        }

        // On the built device, re-steer the host routes to the new peer set or a runtime
        // `set_accept_routes` / `set_exit_node` toggle, and reconcile host DNS (Go v1.106.0
        // ipn/ipnlocal/local.go:6455,6539; wgengine/userspace.go:858,913-951), after a route error
        // too, so that it never suppresses a DNS withdrawal or its health warning.
        if self.host_guard.is_some() {
            let exit_node_configured = self.env.exit_node().is_some();
            let routes = state.and_then(|_| self.apply_host_routes(exit_node_configured));
            self.reconcile_host_dns();
            if let Some(Err(e)) = routes {
                self.log_route_failure(&e);
            }
        }
        if self.host_guard.is_some() || new_self.is_none() {
            self.sync_withdrawal_cleanup_retry(ctx.actor_ref().downgrade());
            return;
        }
        let Some(self_node) = self.self_node.clone() else {
            return;
        };

        // Build the device exactly once: the first map with a node `.take()`s the overlay
        // halves; subsequent updates find them gone and short-circuit.
        let (Some(up), Some((down, to_netstack))) = (
            self.overlay_to_dataplane.take(),
            self.overlay_from_dataplane.take(),
        ) else {
            return;
        };

        let device_config =
            tun_config_from_control(&self.tun_config, self_node.tailnet_address.ipv4);

        // The device cannot be created eagerly at spawn time (the tailnet prefix is unknown until
        // this first map), and a handler cannot return the error to `Runtime::spawn`. Go
        // fails tailscaled when the TUN cannot be created (v1.106.0
        // `cmd/tailscaled/tailscaled.go:900-905`), so stop this actor: the runtime's security guard
        // sees a watched actor stop and shuts the whole runtime down, instead of leaving a node
        // that reports Running with no data path. Never fall back to a netstack or a direct dial.
        let device = match AsyncTunTransport::new(&device_config) {
            Ok(d) => Arc::new(d),
            Err(e) => {
                stop_on_start_failure(ctx, "TUN device creation failed", &e);
                return;
            }
        };

        // Program host routes/DNS before any packet flows. Host networking that cannot start is
        // fatal, as Go's router creation and first `router.Set(nil)` are (v1.106.0
        // `wgengine/userspace.go:580-584`). `apply_*` wait for the programs they start, so they
        // go through [`off_worker`].
        let host = match host_net_for(&device) {
            Ok(h) => h,
            Err(e) => {
                stop_on_start_failure(ctx, "host networking is unavailable", &e);
                return;
            }
        };
        #[cfg(target_os = "linux")]
        let restore_rules = {
            let actor = ctx.actor_ref().downgrade();
            crate::netmon::restore_deleted_rules(async move || {
                let Some(actor) = actor.upgrade() else {
                    return false;
                };
                // Wait for the end of it: `ip` can hang, and the next ones must not wait in a line.
                actor.ask(RulesDeleted).await.is_ok()
            })
        };
        if let Err(e) = self.start_host(host, device.name(), ctx.actor_ref().downgrade()) {
            stop_on_start_failure(ctx, "host route programming failed", &e);
            return;
        }
        let tun_name = device.name();
        let tun_identity = tun_if_index(&tun_name).map(|index| crate::env::TunInterface {
            name: tun_name,
            index,
        });
        self.env.tun_iface.send_replace(tun_identity);

        #[cfg(target_os = "linux")]
        {
            let actor = ctx.actor_ref().downgrade();
            let check_dns = crate::netmon::watch_resolved(async move || {
                let Some(actor) = actor.upgrade() else {
                    return false;
                };
                actor.ask(CheckDns).await.is_ok()
            });
            let actor = ctx.actor_ref().downgrade();
            let check_file = crate::netmon::watch_resolv_conf(async move || {
                let Some(actor) = actor.upgrade() else {
                    return false;
                };
                actor.ask(CheckDns).await.is_ok()
            });
            let actor = ctx.actor_ref().downgrade();
            let check_servers = crate::netmon::watch_resolvconf(async move || {
                let Some(actor) = actor.upgrade() else {
                    return false;
                };
                actor.ask(CheckDns).await.is_ok()
            });
            spawn_watches(
                &mut self.joinset,
                [
                    Box::pin(restore_rules),
                    Box::pin(check_dns),
                    Box::pin(check_file),
                    Box::pin(check_servers),
                ],
            );
        }

        // UP: device -> {in-datapath MagicDNS responder | dataplane}.
        let dev_up = device.clone();
        let dns_view_rx = self.dns_view.subscribe();
        let dns_channel = self.dns_channel();
        // Stand up the service netstack that terminates quad-100 TCP/53 (DNS over TCP), and take
        // the pipe the UP pump injects those segments into. Built before the pump is spawned so the
        // listener is already accepting when the first SYN arrives.
        let dns_tcp_tx = spawn_dns_tcp_service(
            &mut self.joinset,
            device.clone(),
            device_config.mtu.get(),
            self.dns_view.subscribe(),
            dns_channel.clone(),
        )
        .await;
        // The IPv4 address the device was built with. It keeps this one if control assigns
        // another. The IPv6 address follows control.
        let own_ip =
            HOST_SENDS_SELF_TRAFFIC_TO_TUN.then_some(self_node.tailnet_address.ipv4.addr());
        let self_disco = self.env.keys.disco_keys.public;
        self.joinset.spawn(up_pump(
            dev_up,
            up,
            dns_view_rx,
            dns_channel,
            dns_tcp_tx,
            own_ip,
            self_disco,
        ));

        // DOWN: dataplane -> {sockets of this process | device}.
        self.joinset
            .spawn(down_pump(device, down, to_netstack, self_disco));

        tracing::debug!(prefix = ?self_node.tailnet_address.ipv4, "TUN device created");
    }
}

impl Message<crate::MajorLinkChange> for TunActor {
    type Reply = ();

    async fn handle(&mut self, _msg: crate::MajorLinkChange, ctx: &mut Context<Self, Self::Reply>) {
        self.dns_view.borrow().doh_connections.network_changed();
        // A new network can bring new LAN subnets. While an exit node is configured, re-scan and
        // re-apply routes on every major link change — both when LAN access is on (to move the
        // local exception to the new LAN, Go v1.106.0 `ipn/ipnlocal/local.go:1258-1279`) and when
        // LAN access is off (so on platforms without a firewall, like Windows, the new LAN's
        // on-link prefix is routed into the TUN immediately instead of going direct until the next
        // peer state). Also retry failed route recovery from withdrawal, or any incomplete route
        // apply (such as obsolete-route cleanup), on every link change independent of the LAN
        // rescan gate, so an unchanged continuing map does not stay stuck with stale routes.
        let exit_node_configured = self.env.exit_node().is_some();
        let rescan_lan = !self.withdrawn && exit_node_configured;
        let retry_recovery = self.routes_withdrawn && !self.withdrawn;
        // The last scan found the old network's subnets. Clear the cache on every major link
        // change (even with LAN access off or no rescan), so a failed scan on the new network
        // gives no stale LAN exception, as Go does when its scan fails
        // (`ipn/ipnlocal/local.go:6978-6986`).
        self.last_lan_subnets.clear();
        let routes_were_withdrawn = self.routes_withdrawn;
        if (rescan_lan || retry_recovery || self.route_apply_pending)
            && let Some(Err(e)) = self.apply_host_routes(exit_node_configured)
        {
            self.log_route_failure(&e);
        }

        // DNS after the routes, as on every other path: which nameservers the host can reach depends
        // on them.
        if routes_were_withdrawn && !self.routes_withdrawn {
            // The routes of a live snapshot went in after a failed recovery: DNS may follow.
            self.reconcile_host_dns();
        } else {
            self.reapply_host_dns();
        }
        self.sync_withdrawal_cleanup_retry(ctx.actor_ref().downgrade());
    }
}

/// Another program deleted policy rules of this device, or can have done so while nobody watched: put
/// back what is missing (Go v1.106.8 `wgengine/router/osrouter/router_linux.go:334-373`).
#[cfg(any(target_os = "linux", test))]
struct RulesDeleted;

#[cfg(any(target_os = "linux", test))]
impl Message<RulesDeleted> for TunActor {
    type Reply = ();

    async fn handle(&mut self, _msg: RulesDeleted, ctx: &mut Context<Self, Self::Reply>) {
        let Some(guard) = self.host_guard.as_mut() else {
            return;
        };
        guard.host.restore_exit_routes();
        self.apply_routes_and_dns();
        self.sync_withdrawal_cleanup_retry(ctx.actor_ref().downgrade());
    }
}

/// Run each watch of the host on its own. One that ends or panics leaves the others alone.
#[cfg(any(target_os = "linux", test))]
fn spawn_watches<const N: usize>(
    joinset: &mut JoinSet<()>,
    watches: [core::pin::Pin<Box<dyn Future<Output = ()> + Send>>; N],
) {
    for watch in watches {
        joinset.spawn(watch);
    }
}

/// The resolver of the host can have lost the DNS settings. If so, set them again.
#[cfg(any(target_os = "linux", test))]
struct CheckDns;

#[cfg(any(target_os = "linux", test))]
impl Message<CheckDns> for TunActor {
    type Reply = ();

    async fn handle(&mut self, _msg: CheckDns, ctx: &mut Context<Self, Self::Reply>) {
        let Some(guard) = &mut self.host_guard else {
            return;
        };
        if !off_worker(|| guard.host.dns_overwritten()) {
            // It can be the end of a fight with another program.
            if guard.last_applied_dns.is_some() {
                guard.publish_dns_warning(&self.dns_health_tx);
            }
            return;
        }
        tracing::info!("the DNS settings of the host can be gone or old; setting them again");
        self.reapply_host_dns();
        self.sync_withdrawal_cleanup_retry(ctx.actor_ref().downgrade());
    }
}

/// The underlay socket is at another port: let the firewall accept that one instead (Go v1.106.8
/// `wgengine/router/osrouter/router_linux.go:710-766`).
#[cfg(any(target_os = "linux", test))]
struct UnderlayMoved;

#[cfg(any(target_os = "linux", test))]
impl Message<UnderlayMoved> for TunActor {
    type Reply = ();

    async fn handle(&mut self, _msg: UnderlayMoved, ctx: &mut Context<Self, Self::Reply>) {
        self.apply_routes_and_dns();
        self.sync_withdrawal_cleanup_retry(ctx.actor_ref().downgrade());
    }
}

/// The UDP ports of the underlay socket for IPv4 and IPv6. A socket on `[::]` serves both.
fn udp_ports(underlay: Option<SocketAddr>) -> (Option<u16>, Option<u16>) {
    let port = |serves: bool| underlay.filter(|_| serves).map(|a| a.port());
    let ip = underlay.map(|a| a.ip());
    (
        port(ip.is_some_and(|ip| ip.is_ipv4() || ip.is_unspecified())),
        port(ip.is_some_and(|ip| ip.is_ipv6())),
    )
}

/// Stop the TUN actor after its data path failed to start.
///
/// The runtime's security guard watches this actor: a stop it did not ask for shuts the whole
/// runtime down, as Go fails tailscaled when the TUN or the router cannot start (v1.106.0
/// `cmd/tailscaled/tailscaled.go:900-905`, `wgengine/userspace.go:580-584`). Staying up idle would
/// leave a node that reports Running with no data path.
fn stop_on_start_failure<R: kameo::Reply>(
    ctx: &mut Context<TunActor, R>,
    what: &str,
    error: &dyn std::fmt::Display,
) {
    tracing::error!(error = %error, "{what}; stopping the runtime");
    ctx.stop();
}

/// The host networking for `device`. It has to know whether this start added the address.
fn host_net_for(
    device: &AsyncTunTransport,
) -> Result<Box<dyn ts_host_net::HostNet>, ts_host_net::HostNetError> {
    let mut host = ts_host_net::host_net()?;
    if device.had_address() {
        host.address_was_there();
    }
    Ok(host)
}

/// Whether the routes of an apply are in the host: it succeeded, or only something next to the
/// routes failed ([`ts_host_net::HostNetError::routes_in_place`]).
fn routes_went_in(result: &Result<(), ts_host_net::HostNetError>) -> bool {
    result.as_ref().err().is_none_or(|e| e.routes_in_place())
}

/// A live route update failed on a device whose routes were already in place.
///
/// The guard and its routes stay. `HostNet::apply_routes` rolls back its own partial state on
/// error, so the host keeps the routes of the last successful apply. The rollback is best
/// effort: a route it cannot delete is logged and stays tracked, so a later apply or the
/// teardown removes it. If the last successful apply had an exit node, its default routes keep
/// internet traffic in the TUN. Dropping the guard instead would remove them, and host traffic
/// would follow the uplink's default route around the exit node. It would also stop every later
/// retry. The next peer-state update applies the routes again, and so does a link change while
/// an exit node with LAN access is set (Go v1.106.0 `ipn/ipnlocal/local.go:1258-1262`).
///
/// Go does the same: a failed `router.Set` is logged and recorded as router health, and the
/// engine keeps its router (v1.106.0 `wgengine/userspace.go:913-921`). `HostGuard::apply_routes`
/// has already recorded the error in `Status::health`; the next successful apply clears it. The
/// build path still tears down, because nothing was routed before it.
fn log_resteer_failure(error: &ts_host_net::HostNetError) {
    if matches!(error, ts_host_net::HostNetError::PartialFamily { .. }) {
        tracing::warn!(%error, "host routes installed for one IP family only");
        return;
    }
    if error.routes_in_place() {
        tracing::warn!(%error, "host routes installed with errors, will retry");
        return;
    }
    tracing::error!(
        %error,
        "host route re-steer failed; keeping the previous host routes and retrying on the next update"
    );
}

/// The self key's expiry passed: reconcile host DNS, as Go's netmap expiry timer reruns the
/// netmap for the self node too (Go v1.106.0 `ipn/ipnlocal/local.go:1980-1988`,
/// `ipn/ipnlocal/expiry.go` `nextPeerExpiry` includes the self node). Without it, an expiry with
/// no later map, peer change or block edge (a removed node is already blocked) would leave host DNS
/// enabled past the expiry.
struct SelfKeyExpiryWake;

impl Message<SelfKeyExpiryWake> for TunActor {
    type Reply = ();

    async fn handle(&mut self, _msg: SelfKeyExpiryWake, ctx: &mut Context<Self, Self::Reply>) {
        self.reconcile_host_dns();
        self.sync_withdrawal_cleanup_retry(ctx.actor_ref().downgrade());
        // Early (the wall clock stepped back): wait again.
        if !is_self_expired(self.self_node.as_deref(), now_unix_secs()) {
            self.arm_self_expiry(ctx.actor_ref().downgrade());
        }
    }
}

/// Bounded backoff for retrying failed withdrawal route cleanup when no link or peer-state event
/// arrives (initial 1s, doubling up to 60s).
const WITHDRAWAL_CLEANUP_RETRY_INITIAL: std::time::Duration = std::time::Duration::from_secs(1);
const WITHDRAWAL_CLEANUP_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(60);

/// Scheduled retry for a withdrawn route apply that previously returned an error (for example
/// `RouteCleanup` left an exit `/1` installed while the tunnel is withdrawn).
struct WithdrawalCleanupRetry {
    generation: u64,
}

impl Message<WithdrawalCleanupRetry> for TunActor {
    type Reply = ();

    async fn handle(&mut self, msg: WithdrawalCleanupRetry, ctx: &mut Context<Self, Self::Reply>) {
        if msg.generation != self.withdrawal_cleanup_gen {
            return;
        }
        self.withdrawal_cleanup_retry = None;
        self.withdrawal_cleanup_for_withdrawn = None;
        if !self.withdrawal_retry_needed() {
            // State cleared the need for retries before this wake ran: reset, so the next failure
            // arms a fresh timer instead of seeing this finished one.
            self.sync_withdrawal_cleanup_retry(ctx.actor_ref().downgrade());
            return;
        }
        if self.withdrawn {
            if self.route_apply_pending {
                let exit_node_configured = self.env.exit_node().is_some();
                if let Some(Err(e)) = self.apply_host_routes(exit_node_configured) {
                    self.log_route_failure(&e);
                }
            }
            if self.dns_retry_pending.is_some() {
                self.reconcile_host_dns();
            }
        } else {
            // Live mode: retry routes only when routes are still withdrawn or a route apply /
            // obsolete-route cleanup is pending, so a DNS-only retry wake never re-applies healthy
            // routes. Reconcile DNS on any pending DNS withdrawal, and whenever the route gate
            // (`!routes_withdrawn`) allows it: a restore can be pending, the routes can have left
            // withdrawal, or the apply can have put an address on the interface that a nameserver
            // needs. Nothing happens when DNS is up to date.
            if self.routes_withdrawn || self.route_apply_pending {
                let exit_node_configured = self.env.exit_node().is_some();
                if let Some(Err(e)) = self.apply_host_routes(exit_node_configured) {
                    self.log_route_failure(&e);
                }
            }
            if !self.routes_withdrawn || self.dns_retry_pending == Some(PendingDnsRetry::Withdraw) {
                self.reconcile_host_dns();
            }
        }
        self.sync_withdrawal_cleanup_retry(ctx.actor_ref().downgrade());
    }
}

/// Aborts its task when dropped.
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl TunActor {
    /// Arm [`SelfKeyExpiryWake`] for the first second [`is_self_expired`] reads the current self
    /// node as expired. A self node with no expiry, or one already expired, arms nothing.
    fn arm_self_expiry(&mut self, slf: kameo::actor::WeakActorRef<Self>) {
        self.self_expiry_wake = None;
        let Some(node) = self.self_node.as_deref() else {
            return;
        };
        let now = now_unix_secs();
        if node.expired || node.key_expired_at_unix(now) {
            return;
        }
        let Some(expiry) = node.key_expiry_unix() else {
            return;
        };
        // `key_expired_at_unix` is `expiry < now`: the first expired second is `expiry + 1`.
        let delay = std::time::Duration::from_secs(
            u64::try_from(expiry.saturating_add(1).saturating_sub(now)).unwrap_or(0),
        );
        let task = tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            if let Some(actor) = slf.upgrade() {
                actor.tell(SelfKeyExpiryWake).await.ok();
            }
        });
        self.self_expiry_wake = Some(AbortOnDrop(task.abort_handle()));
    }

    /// Whether any failed host-programming step (route apply/cleanup, DNS withdrawal, or DNS
    /// restoration) still needs bounded-backoff retries.
    ///
    /// Invariant: each failed step stays armed with bounded backoff until it succeeds or is
    /// superseded, and the scheduler arms iff the host guard is installed and any step is pending.
    fn withdrawal_retry_needed(&self) -> bool {
        self.host_guard.is_some() && (self.route_apply_pending || self.dns_retry_pending.is_some())
    }

    /// Arm or cancel the bounded-backoff retry for pending host route/DNS work.
    ///
    /// Arms iff [`Self::withdrawal_retry_needed`] holds. Cancels and bumps
    /// [`Self::withdrawal_cleanup_gen`] when nothing is pending or when transitioning between
    /// withdrawn and live modes, so a stale queued retry cannot apply the wrong configuration.
    fn sync_withdrawal_cleanup_retry(&mut self, slf: kameo::actor::WeakActorRef<Self>) {
        if !self.withdrawal_retry_needed() {
            self.withdrawal_cleanup_retry = None;
            self.withdrawal_cleanup_for_withdrawn = None;
            self.withdrawal_cleanup_attempt = 0;
            self.withdrawal_cleanup_gen = self.withdrawal_cleanup_gen.wrapping_add(1);
            return;
        }
        if self.withdrawal_cleanup_retry.is_some() {
            if self.withdrawal_cleanup_for_withdrawn == Some(self.withdrawn) {
                return;
            }
            self.withdrawal_cleanup_retry = None;
            self.withdrawal_cleanup_attempt = 0;
        }
        let factor = 1u32 << self.withdrawal_cleanup_attempt.min(6);
        let delay = WITHDRAWAL_CLEANUP_RETRY_INITIAL
            .saturating_mul(factor)
            .min(WITHDRAWAL_CLEANUP_RETRY_MAX);
        self.withdrawal_cleanup_attempt = self.withdrawal_cleanup_attempt.saturating_add(1);
        self.withdrawal_cleanup_gen = self.withdrawal_cleanup_gen.wrapping_add(1);
        self.withdrawal_cleanup_for_withdrawn = Some(self.withdrawn);
        let generation = self.withdrawal_cleanup_gen;
        let task = tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            if let Some(actor) = slf.upgrade() {
                actor.tell(WithdrawalCleanupRetry { generation }).await.ok();
            }
        });
        self.withdrawal_cleanup_retry = Some(AbortOnDrop(task.abort_handle()));
    }
}

#[cfg(test)]
pub(crate) struct AttachHostForTest {
    pub(crate) host: Box<dyn ts_host_net::HostNet>,
    pub(crate) if_name: String,
    pub(crate) self_node: ts_control::Node,
}

#[cfg(test)]
impl Message<AttachHostForTest> for TunActor {
    type Reply = ();

    async fn handle(&mut self, msg: AttachHostForTest, ctx: &mut Context<Self, Self::Reply>) {
        drop(self.overlay_to_dataplane.take());
        drop(self.overlay_from_dataplane.take());
        self.self_node = Some(Arc::new(msg.self_node));
        self.arm_self_expiry(ctx.actor_ref().downgrade());
        self.if_name = Some(msg.if_name);
        self.host_guard = Some(HostGuard::new(msg.host, self.dns_view.clone()));
        self.reconcile_host_dns();
    }
}

/// Run the device-build host start ([`TunActor::start_host`]) on a fake host, as the first
/// `StateUpdate` with a node does once the TUN exists.
#[cfg(test)]
struct StartHostForTest {
    host: Box<dyn ts_host_net::HostNet>,
    if_name: String,
    self_node: ts_control::Node,
}

#[cfg(test)]
impl Message<StartHostForTest> for TunActor {
    type Reply = ();

    async fn handle(&mut self, msg: StartHostForTest, ctx: &mut Context<Self, Self::Reply>) {
        drop(self.overlay_to_dataplane.take());
        drop(self.overlay_from_dataplane.take());
        self.self_node = Some(Arc::new(msg.self_node));
        if let Err(e) = self.start_host(msg.host, msg.if_name, ctx.actor_ref().downgrade()) {
            stop_on_start_failure(ctx, "host route programming failed", &e);
        }
    }
}

#[cfg(test)]
struct SetSelfNodeForTest(ts_control::Node);

#[cfg(test)]
impl Message<SetSelfNodeForTest> for TunActor {
    type Reply = ();

    async fn handle(&mut self, msg: SetSelfNodeForTest, _ctx: &mut Context<Self, Self::Reply>) {
        self.self_node = Some(Arc::new(msg.0));
    }
}

#[cfg(test)]
struct ReconcileExplicitDnsForTest(ts_host_net::HostDns);

#[cfg(test)]
impl Message<ReconcileExplicitDnsForTest> for TunActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: ReconcileExplicitDnsForTest,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        self.reconcile_host_dns_with(msg.0, Vec::new());
    }
}

#[cfg(test)]
struct SetLanSubnetsForTest(Vec<ipnet::IpNet>);

#[cfg(test)]
impl Message<SetLanSubnetsForTest> for TunActor {
    type Reply = ();

    async fn handle(&mut self, msg: SetLanSubnetsForTest, _ctx: &mut Context<Self, Self::Reply>) {
        self.lan_subnets_override = Some(Ok(msg.0));
    }
}

#[cfg(test)]
struct DnsViewForTest;

#[cfg(test)]
impl Message<DnsViewForTest> for TunActor {
    type Reply = Arc<DnsView>;

    async fn handle(
        &mut self,
        _msg: DnsViewForTest,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.dns_view.borrow().clone()
    }
}

/// Make the next LAN-subnet scans fail.
#[cfg(test)]
struct FailLanScanForTest;

#[cfg(test)]
impl Message<FailLanScanForTest> for TunActor {
    type Reply = ();

    async fn handle(&mut self, _msg: FailLanScanForTest, _ctx: &mut Context<Self, Self::Reply>) {
        self.lan_subnets_override = Some(Err("interface scan failed".to_owned()));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::sync::Arc;

    use ipnet::Ipv4Net;
    use tokio::sync::watch;
    use ts_control::TunConfig;

    use super::{
        CGNAT_THRESHOLD, ExitNodeHostRoutes, Intercept, MAGIC_DNS_IP, MAGIC_DNS_IP_V6,
        MAGIC_DNS_PORT, cgnat_threshold, collapse_cgnat_routes, default_tun_name,
        host_dns_from_dns_config, host_routes_from_node, one_cgnat_route_for, plan_intercept,
        plan_outbound, should_use_one_cgnat_route, spawn_dns_tcp_netstack, tun_config_from_control,
    };
    use crate::{
        env::{Env, ForwarderConfig},
        magic_dns::{Decision, DnsView, RecursivePlan, decide, recursive_plan},
        peer_tracker::PeerDb,
    };

    /// The view after a first map.
    fn build_dns_view(
        env: &Env,
        update: &ts_control::StateUpdate,
        peers: Option<Arc<PeerDb>>,
        enable_ipv6: bool,
    ) -> DnsView {
        let view = DnsView {
            peers,
            enable_ipv6,
            ..DnsView::new(env, true)
        };
        rebuild_dns_view(env, update, &view)
    }

    /// The view after another map.
    fn rebuild_dns_view(env: &Env, update: &ts_control::StateUpdate, prev: &DnsView) -> DnsView {
        let mut view = prev.clone();
        view.update(env, Some(update), None);
        view
    }

    /// Build a benign [`Env`] for `build_dns_view`. Only `exit_node` matters for these tests; every
    /// other forwarding preference is a default. `exit_node` is the caller-supplied selector.
    fn test_env(exit_node: Option<ts_control::ExitNodeSelector>) -> Env {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            ForwarderConfig {
                accept_routes: false,
                accept_dns: true,
                exit_node,
                exit_node_allow_lan_access: false,
                forward_routes: Vec::new(),
                advertise_exit_node: false,
                forward_tcp_ports: Vec::new(),
                forward_udp_ports: Vec::new(),
                forward_all_ports: false,
                forward_exit_egress: false,
                block_incoming: false,
                exit_proxy: None,
                exit_node_dns: None,
                peerapi_port: None,
                taildrop_dir: None,
                enable_ipv6: false,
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
            derp_region: Some(ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap())),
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
            extra: Default::default(),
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
            derp_region: Some(ts_derp::RegionId(core::num::NonZeroU32::new(1).unwrap())),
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
            extra: Default::default(),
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
    pub(crate) fn fixture_node() -> ts_control::Node {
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
            extra: Default::default(),
        }
    }

    fn exit_no_lan() -> Option<ExitNodeHostRoutes<'static>> {
        Some(ExitNodeHostRoutes {
            allow_lan_access: false,
            lan_subnets: &[],
        })
    }

    /// With `accept_routes` set, the routed set carries the self node's advertised subnet `/24` but
    /// never the self `/32` (the device builder owns the on-link prefix) and never the self node's
    /// own `/0` (the host `/0` is now keyed on the selected exit PEER, not the self node — see the
    /// per-peer-`/0` tests below). This is the post-fix asymmetry fix: a self-node `/0` echo is
    /// ignored.
    #[test]
    fn host_routes_includes_self_subnet_excludes_self_and_self_default() {
        let node = fixture_node();
        let routes = host_routes_from_node(&node, None, "utun9".to_owned(), true, None, false);

        assert_eq!(routes.if_name, "utun9");
        assert_eq!(routes.self_v4, "100.64.0.1/32".parse::<Ipv4Net>().unwrap());
        assert!(
            routes.routed.contains(&"192.168.1.0/24".parse().unwrap()),
            "self-advertised subnet /24 must be routed when accept_routes is set"
        );
        assert!(
            !routes.routed.contains(&"0.0.0.0/0".parse().unwrap()),
            "the self node's own /0 echo must NOT be installed when no exit node is configured"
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
        let routes =
            host_routes_from_node(&node, Some(&db), "utun9".to_owned(), false, None, false);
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

    /// An IPv4-only tailnet has `::/128` in place of the address, which no host may assign.
    #[test]
    fn host_routes_of_an_ipv4_only_node_have_no_ipv6_address() {
        let mut node = fixture_node();
        let routes_of = |node: &ts_control::Node| {
            let name = || "utun9".to_owned();
            [
                host_routes_from_node(node, None, name(), false, None, false),
                super::withdrawn_host_routes(node, name()),
            ]
        };
        for routes in routes_of(&node) {
            assert_eq!(routes.self_v6, Some(node.tailnet_address.ipv6));
        }
        node.tailnet_address.ipv6 = "::/128".parse().unwrap();
        for routes in routes_of(&node) {
            assert_eq!(routes.self_v6, None);
        }
    }

    /// IPv6 prefixes are routed into `routed_v6` (self/peer non-`/0` subnets gated on
    /// `accept_routes`, peer Tailscale ULA `/128`s folded into `fd7a:115c:a1e0::/48`, and `::/0`
    /// gated on exit-node configuration), without affecting the IPv4 `routed` set.
    #[test]
    fn host_routes_routes_ipv6_prefixes_and_collapses_ula() {
        let baseline =
            host_routes_from_node(&fixture_node(), None, "utun9".to_owned(), true, None, false);

        let mut node_v6 = fixture_node();
        let self_v6_subnet: ipnet::Ipv6Net = "2001:db8::/32".parse().unwrap();
        node_v6
            .accepted_routes
            .push(ipnet::IpNet::V6(self_v6_subnet));
        let routes_v6 =
            host_routes_from_node(&node_v6, None, "utun9".to_owned(), true, None, false);
        assert_eq!(
            routes_v6.routed, baseline.routed,
            "adding a v6 subnet to the self node must not change the v4 routed set"
        );
        assert!(
            routes_v6.routed_v6.contains(&self_v6_subnet),
            "self v6 subnet must appear in routed_v6 when accept_routes is true"
        );
        let routes_v6_no_accept =
            host_routes_from_node(&node_v6, None, "utun9".to_owned(), false, None, false);
        assert!(
            !routes_v6_no_accept.routed_v6.contains(&self_v6_subnet),
            "self v6 subnet must be excluded when accept_routes is false"
        );

        // The IPv6 service IP has its own route, also without a peer, and only for a node with an
        // IPv6 address (Go local.go:7008-7012).
        let service: ipnet::Ipv6Net = "fd7a:115c:a1e0::53/128".parse().unwrap();
        assert!(routes_v6_no_accept.routed_v6.contains(&service));
        let mut v4_only = node_v6.clone();
        v4_only.tailnet_address.ipv6 = "::/128".parse().unwrap();
        let v4_only = host_routes_from_node(&v4_only, None, "utun9".into(), false, None, false);
        assert!(!v4_only.routed_v6.contains(&service));

        // Peer ULA /128 collapses into fd7a:115c:a1e0::/48 (Go routemanager.go:962-965), while
        // non-ULA v6 subnet routes remain distinct.
        let mut v6_peer = tailnet_peer("v6p", 3, "100.64.0.3", &[]);
        let peer_ula: ipnet::Ipv6Net = "fd7a:115c:a1e0::3/128".parse().unwrap();
        let peer_v6_subnet: ipnet::Ipv6Net = "2001:db8:1::/48".parse().unwrap();
        v6_peer.accepted_routes.push(ipnet::IpNet::V6(peer_ula));
        v6_peer
            .accepted_routes
            .push(ipnet::IpNet::V6(peer_v6_subnet));
        let db = peer_db_from(&[&v6_peer]);
        let routes_peer_v6 = host_routes_from_node(
            &fixture_node(),
            Some(&db),
            "utun9".to_owned(),
            true,
            None,
            false,
        );
        assert!(
            routes_peer_v6
                .routed
                .contains(&"100.64.0.3/32".parse().unwrap()),
            "the peer's v4 /32 is installed"
        );
        assert!(
            routes_peer_v6
                .routed_v6
                .contains(&ts_host_net::TAILSCALE_ULA_RANGE),
            "peer ULA /128 must fold into fd7a:115c:a1e0::/48"
        );
        assert!(
            !routes_peer_v6.routed_v6.contains(&peer_ula),
            "folded peer ULA /128 must not remain alongside the /48"
        );
        assert!(
            routes_peer_v6.routed_v6.contains(&peer_v6_subnet),
            "peer v6 subnet must be installed when accept_routes is true"
        );
        assert!(
            !routes_peer_v6
                .routed_v6
                .contains(&"::/0".parse::<ipnet::Ipv6Net>().unwrap()),
            "no ::/0 may appear when no exit node is configured"
        );
    }

    /// Go v1.106.0 `ipn/ipnlocal/local.go:6972-6997`: with an exit node configured, both
    /// `0.0.0.0/0` and `::/0` are routed into the TUN, and external LAN subnets are routed into
    /// the TUN iff `allow_lan_access == false` (otherwise kept in `local_routes`).
    #[test]
    fn host_routes_lan_access_gating_v4_and_v6() {
        let node = fixture_node();
        let lan_v4: Ipv4Net = "192.168.50.0/24".parse().unwrap();
        let lan_v6: ipnet::Ipv6Net = "2001:db8:50::/64".parse().unwrap();
        let lan_subnets = [ipnet::IpNet::V4(lan_v4), ipnet::IpNet::V6(lan_v6)];
        let default_v4: Ipv4Net = "0.0.0.0/0".parse().unwrap();
        let default_v6: ipnet::Ipv6Net = "::/0".parse().unwrap();

        // allow_lan_access = false: LAN subnets routed into the tunnel.
        let blocked = host_routes_from_node(
            &node,
            None,
            "utun9".to_owned(),
            false,
            Some(ExitNodeHostRoutes {
                allow_lan_access: false,
                lan_subnets: &lan_subnets,
            }),
            false,
        );
        assert!(blocked.routed.contains(&default_v4));
        assert!(blocked.routed_v6.contains(&default_v6));
        assert_eq!(blocked.lan_routes, vec![lan_v4]);
        assert_eq!(blocked.lan_routes_v6, vec![lan_v6]);
        assert!(!blocked.routed.contains(&lan_v4));
        assert!(!blocked.routed_v6.contains(&lan_v6));
        assert!(blocked.local_routes.is_empty());
        assert!(blocked.local_routes_v6.is_empty());

        // allow_lan_access = true: LAN subnets stay local, NOT in routed / routed_v6.
        let allowed = host_routes_from_node(
            &node,
            None,
            "utun9".to_owned(),
            false,
            Some(ExitNodeHostRoutes {
                allow_lan_access: true,
                lan_subnets: &lan_subnets,
            }),
            false,
        );
        assert!(allowed.routed.contains(&default_v4));
        assert!(allowed.routed_v6.contains(&default_v6));
        assert!(!allowed.routed.contains(&lan_v4));
        assert!(!allowed.routed_v6.contains(&lan_v6));
        assert!(allowed.lan_routes.is_empty() && allowed.lan_routes_v6.is_empty());
        assert_eq!(allowed.local_routes, vec![lan_v4]);
        assert_eq!(allowed.local_routes_v6, vec![lan_v6]);

        // No exit node: neither defaults nor LAN subnets appear.
        let cleared = host_routes_from_node(&node, None, "utun9".to_owned(), false, None, false);
        assert!(!cleared.routed.contains(&default_v4));
        assert!(!cleared.routed_v6.contains(&default_v6));
        assert!(cleared.lan_routes.is_empty() && cleared.lan_routes_v6.is_empty());
        assert!(cleared.local_routes.is_empty());
        assert!(cleared.local_routes_v6.is_empty());
    }

    /// PEER FOLD + EXIT-NODE DEFAULT ROUTE (Go v1.106.0 `ipn/ipnlocal/local.go:6953-6977`): with a
    /// self node and a `PeerDb` of multiple peers, the routed set contains EACH peer's `/32` (so
    /// the OS can route to every peer), an advertised peer subnet ONLY when `accept_routes`, the
    /// self `/32` excluded, the local service `/32` present, and `0.0.0.0/0` whenever an exit node
    /// is configured — even before peers arrive or when no peer advertises `/0`.
    #[test]
    fn host_routes_folds_peer_allowed_ips_and_gates_default_on_exit() {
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

        // accept_routes = true, NO exit node configured.
        let routes = host_routes_from_node(&node, Some(&db), "utun9".to_owned(), true, None, false);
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
        assert!(routes.routed.contains(&magic), "missing local service /32");
        // No exit configured ⇒ NO /0 at all (the exit peer's /0 is gated out).
        assert!(
            !routes.routed.contains(&default),
            "no /0 may appear when no exit node is configured"
        );

        // accept_routes = false ⇒ the advertised subnet drops, but every peer /32 stays.
        let no_accept =
            host_routes_from_node(&node, Some(&db), "utun9".to_owned(), false, None, false);
        assert!(no_accept.routed.contains(&p1_32));
        assert!(no_accept.routed.contains(&p2_32));
        assert!(no_accept.routed.contains(&exit_32));
        assert!(
            !no_accept.routed.contains(&p2_subnet),
            "peer subnet must drop when accept_routes is false"
        );

        // Exit node configured with peers present ⇒ 0.0.0.0/0 installed exactly once.
        let with_exit = host_routes_from_node(
            &node,
            Some(&db),
            "utun9".to_owned(),
            true,
            exit_no_lan(),
            false,
        );
        assert_eq!(
            with_exit.routed.iter().filter(|n| **n == default).count(),
            1,
            "configured exit node must install 0.0.0.0/0 once"
        );
        assert!(
            with_exit.routed.contains(&exit_32),
            "the exit peer's /32 stays routed"
        );

        // Exit node configured before any peer list arrives (`peers = None`) ⇒ 0.0.0.0/0 is STILL
        // installed so traffic blackholes instead of leaking out the local network
        // (Go v1.106.0 ipn/ipnlocal/local.go:6953-6977).
        let before_peers =
            host_routes_from_node(&node, None, "utun9".to_owned(), true, exit_no_lan(), false);
        assert_eq!(
            before_peers
                .routed
                .iter()
                .filter(|n| **n == default)
                .count(),
            1,
            "configured exit node with no peers yet must still install 0.0.0.0/0"
        );

        // Exit node configured when no peer advertises /0 ⇒ 0.0.0.0/0 is STILL installed in the
        // host FIB (overlay router drops the packets rather than forwarding them).
        let no_exit_db = peer_db_from(&[&p1, &p2]);
        let unmatched_exit = host_routes_from_node(
            &node,
            Some(&no_exit_db),
            "utun9".to_owned(),
            true,
            exit_no_lan(),
            false,
        );
        assert_eq!(
            unmatched_exit
                .routed
                .iter()
                .filter(|n| **n == default)
                .count(),
            1,
            "configured exit node with no /0-advertising peer must still install host 0.0.0.0/0"
        );
        assert!(unmatched_exit.routed.contains(&p2_32));
        assert!(unmatched_exit.routed.contains(&p2_subnet));
    }

    /// DEDUP: two peers advertising the SAME subnet (and a subnet also advertised by the self node)
    /// install that prefix exactly once.
    #[test]
    fn host_routes_dedups_overlapping_peer_subnets() {
        let node = fixture_node(); // advertises 192.168.1.0/24
        let a = tailnet_peer("a", 2, "100.64.0.2", &["10.9.0.0/24"]);
        let b = tailnet_peer("b", 3, "100.64.0.3", &["10.9.0.0/24", "192.168.1.0/24"]);
        let db = peer_db_from(&[&a, &b]);

        let routes = host_routes_from_node(&node, Some(&db), "utun9".to_owned(), true, None, false);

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
        let node = node_with_one_cgnat(Some(true));
        let p1 = tailnet_peer("p1", 2, "100.64.0.2", &[]);
        let p2 = tailnet_peer("p2", 3, "100.64.0.3", &["10.1.0.0/24"]);
        let exit = tailnet_peer("exit", 4, "100.64.0.4", &["0.0.0.0/0"]);
        let db = peer_db_from(&[&p1, &p2, &exit]);

        let routes = host_routes_from_node(
            &node,
            Some(&db),
            "utun9".to_owned(),
            true,
            exit_no_lan(),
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
        assert_eq!(dns_on.search_domains, vec!["user.ts.net.".to_owned()]);

        // accept_dns OFF ⇒ even with MagicDNS on, the host resolver is NOT pointed at quad-100 and
        // no search domains are programmed (the node ignores the tailnet DNS config — fail-closed,
        // same as an empty config).
        let dns_no_accept = host_dns_from_dns_config(Some(&on), "utun9".to_owned(), false);
        assert!(
            dns_no_accept.nameservers.is_empty(),
            "accept_dns off must not point the resolver at the MagicDNS IP"
        );
        assert!(
            dns_no_accept.match_domains.is_empty(),
            "accept_dns off must program no search domains"
        );

        // MagicDNS off and nothing else to serve ⇒ empty nameservers AND no search domains.
        let off = ts_control::DnsConfig {
            magic_dns: false,
            search_domains: vec!["user.ts.net.".to_owned()],
            ..Default::default()
        };
        let dns_off = host_dns_from_dns_config(Some(&off), "utun9".to_owned(), true);
        assert!(
            dns_off.nameservers.is_empty(),
            "nameservers must stay empty when there is nothing to serve"
        );
        assert!(dns_off.match_domains.is_empty());
    }

    /// Search domains stay search domains, and the split-DNS route suffixes are the routing-only
    /// match domains (Go `OSConfig.SearchDomains` and `MatchDomains`,
    /// `net/dns/manager.go:363-367`, `config.go:232-241`): a route suffix never becomes a search
    /// domain. A route that is also a search domain stays in both; the host layer installs it once.
    #[test]
    fn host_dns_keeps_search_domains_apart_from_route_suffixes() {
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
        assert_eq!(host.search_domains, vec!["user.ts.net".to_owned()]);
        assert_eq!(
            host.match_domains,
            vec!["corp.example.com".to_owned(), "user.ts.net".to_owned()],
            "match_domains are the route suffixes only"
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

    /// With MagicDNS on, the MagicDNS suffix and the tailnet reverse zones are match domains, so
    /// the host sends tailnet names and PTR lookups for tailnet addresses to quad-100 even with no
    /// search domain or route (Go v1.106.0 `ipn/ipnlocal/node_backend.go:1603-1606`,
    /// `local.go:6892-6914`). A primary resolver already gets every name, so it adds none.
    #[test]
    fn host_dns_routes_magic_dns_root_and_reverse_zones() {
        let cfg = ts_control::DnsConfig {
            magic_dns: true,
            ..Default::default()
        };
        let host = super::desired_host_dns(
            Some(&cfg),
            "tun0".into(),
            true,
            false,
            None,
            false,
            &|_| false,
            Some("user.ts.net"),
            None,
        );
        assert_eq!(host.nameservers, vec![MAGIC_DNS_IP]);
        assert!(host.search_domains.is_empty());
        assert_eq!(host.match_domains.len(), 66);
        assert_eq!(host.match_domains[0], "user.ts.net");
        assert_eq!(host.match_domains[1], "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa");
        assert!(
            host.match_domains
                .contains(&"64.100.in-addr.arpa".to_owned())
        );
        assert!(
            host.match_domains
                .contains(&"127.100.in-addr.arpa".to_owned())
        );

        let primary = ts_control::DnsConfig {
            resolvers: vec![udp_resolver("1.1.1.1:53")],
            ..cfg
        };
        let host = super::desired_host_dns(
            Some(&primary),
            "tun0".into(),
            true,
            false,
            None,
            false,
            &|_| true,
            Some("user.ts.net"),
            None,
        );
        assert_eq!(
            host.match_domains,
            vec![ts_host_net::PRIMARY_RESOLVER_DOMAIN]
        );
    }

    // Go v1.106.0 ipn/ipnlocal/node_backend.go:1643-1669: only quad-100 knows the extra records, so
    // the host must send it their names, but not those a wider match domain already covers.
    #[test]
    fn host_dns_covers_extra_records_outside_the_match_domains() {
        let record = |name: &str| ts_control::ExtraRecord {
            name: name.to_owned(),
            addr: "192.0.2.1".parse().unwrap(),
        };
        let mut d = ts_control::DnsConfig {
            magic_dns: true,
            extra_records: [
                "app.example",
                "app.example",
                "db.corp.example",
                "corp.example",
                "notcorp.example",
                "x.user.ts.net",
                "",
            ]
            .map(record)
            .to_vec(),
            ..Default::default()
        };
        d.routes.insert("corp.example".to_owned(), Vec::new());
        let host_dns = |d: &ts_control::DnsConfig| {
            super::host_dns_from_dns_config_with_exit(
                Some(d),
                "utun9".to_owned(),
                true,
                None,
                false,
                &|_| false,
                Some("user.ts.net"),
                None,
            )
            .match_domains
        };
        let with_records = host_dns(&d);
        d.extra_records.clear();
        let mut want = host_dns(&d);
        want.extend(["app.example".to_owned(), "notcorp.example".to_owned()]);
        assert_eq!(with_records, want);
    }

    // Go v1.106.0 ipn/ipnlocal/node_backend.go:1587-1615,1695-1706: `Proxied` decides only about the
    // tailnet's own zones.
    #[test]
    fn host_dns_keeps_routes_records_and_resolvers_with_magic_dns_off() {
        let mut d = ts_control::DnsConfig {
            magic_dns: false,
            search_domains: vec!["user.ts.net".to_owned()],
            extra_records: vec![ts_control::ExtraRecord {
                name: "app.example".to_owned(),
                addr: "192.0.2.1".parse().unwrap(),
            }],
            ..Default::default()
        };
        d.routes.insert("corp.example".to_owned(), Vec::new());
        let host_dns = |d: &ts_control::DnsConfig| {
            super::host_dns_from_dns_config_with_exit(
                Some(d),
                "utun9".to_owned(),
                true,
                None,
                false,
                &|_| true,
                Some("user.ts.net"),
                None,
            )
        };
        let split = host_dns(&d);
        assert_eq!(split.nameservers, [super::MAGIC_DNS_IP]);
        assert_eq!(split.search_domains, ["user.ts.net"]);
        assert_eq!(split.match_domains, ["corp.example", "app.example"]);

        d.resolvers = vec![ts_control::DnsResolver {
            transport: ts_control::ResolverTransport::Udp("1.1.1.1:53".parse().unwrap()),
            use_with_exit_node: false,
        }];
        let primary = host_dns(&d);
        assert_eq!(primary.nameservers, [super::MAGIC_DNS_IP]);
        assert_eq!(
            primary.match_domains,
            [ts_host_net::PRIMARY_RESOLVER_DOMAIN]
        );
    }

    /// MagicDNS on with NO global resolvers, NO exit node, NO search domain, and NO split route
    /// yields empty `nameservers` and empty `match_domains` so the host backend withdraws/installs
    /// nothing rather than installing a primary resolver.
    #[test]
    fn host_dns_no_domains_yields_empty_config() {
        let cfg = ts_control::DnsConfig {
            magic_dns: true,
            search_domains: vec![],
            ..Default::default()
        };
        let host = host_dns_from_dns_config(Some(&cfg), "utun9".to_owned(), true);
        assert!(
            host.nameservers.is_empty(),
            "no global resolvers and no split domains must not install a primary resolver"
        );
        assert!(host.match_domains.is_empty());
    }

    // Go v1.106.0 ipn/ipnlocal/node_backend.go:1674-1730 and net/dns/manager.go:363-367,394-400:
    // default resolvers make quad-100 the primary host resolver, with the search domains kept and
    // the root added. Split routes no longer matter then, because every name goes to quad-100.
    #[test]
    fn host_dns_promotes_to_primary_for_global_resolvers_and_exit_node_dns() {
        let primary = vec![
            "tailnet.ts.net".to_owned(),
            ts_host_net::PRIMARY_RESOLVER_DOMAIN.to_owned(),
        ];
        let split = vec!["tailnet.ts.net".to_owned(), "corp.example".to_owned()];
        let cfg = |resolvers: Vec<ts_control::DnsResolver>,
                   fallback: Vec<ts_control::DnsResolver>| {
            ts_control::DnsConfig {
                magic_dns: true,
                search_domains: vec!["tailnet.ts.net".to_owned()],
                routes: [(
                    "corp.example".to_owned(),
                    vec![udp_resolver("10.1.0.53:53")],
                )]
                .into(),
                resolvers,
                fallback_resolvers: fallback,
                ..Default::default()
            }
        };
        // `subnets` are accepted peer routes; the selected exit node routes everything else.
        let domains_via_v6 = |cfg: &ts_control::DnsConfig,
                              exit: Option<&ts_control::Node>,
                              subnets: &[&str],
                              enable_ipv6: bool| {
            let subnets: Vec<ipnet::IpNet> = subnets.iter().map(|r| r.parse().unwrap()).collect();
            let routed = |ip: IpAddr| {
                subnets.iter().any(|net| net.contains(&ip))
                    || exit.is_some_and(|n| {
                        n.routes_to_install(false, Some(&n.stable_id))
                            .any(|net| net.contains(&ip))
                    })
            };
            let dns = super::desired_host_dns(
                Some(cfg),
                "tun0".into(),
                true,
                false,
                exit,
                enable_ipv6,
                &routed,
                None,
                None,
            );
            assert_eq!(dns.nameservers, vec![MAGIC_DNS_IP]);
            // Search domains, then the scope: the primary marker or the route suffixes.
            dns.search_domains
                .iter()
                .chain(&dns.match_domains)
                .cloned()
                .collect::<Vec<_>>()
        };
        let domains_via =
            |cfg: &ts_control::DnsConfig, exit: Option<&ts_control::Node>, subnets: &[&str]| {
                domains_via_v6(cfg, exit, subnets, false)
            };
        let domains = |cfg: &ts_control::DnsConfig, exit: Option<&ts_control::Node>| {
            domains_via(cfg, exit, &[])
        };
        let doh_exit = exit_peer("exit1", "100.64.0.2", 41234);
        let plain_exit = tailnet_peer("old-exit", 4, "100.64.0.4", &["0.0.0.0/0"]);
        let mut wg_exit = tailnet_peer("wg-exit", 3, "100.64.0.3", &["0.0.0.0/0"]);
        wg_exit.is_wireguard_only = true;
        wg_exit.exit_node_dns_resolvers = vec![udp_resolver("10.0.0.53:53")];

        // 1. Control-pushed global resolvers:
        //    - Public DoH / upgraded public DNS (1.1.1.1, IPv6-only bootstrap DoH) is reachable
        //      through the host dialer when no exit node is active -> primary.
        //    - With an exit node selected, stay primary even when nothing is currently dialable
        //      (IPv6-only DoH on an IPv4-only exit, or a gone/expired exit node with LAN access
        //      on): dropping to split DNS would leak all other names to the host's LAN resolver
        //      (Go `node_backend.go:1695-1696`, `net/dns/manager.go:394-400`).
        //    - Non-public UDP (198.51.100.53 or fd7a::53) requires an overlay route (and
        //      enable_ipv6=true for IPv6) -> primary when usable, split otherwise.
        let public_global = cfg(vec![udp_resolver("1.1.1.1:53")], vec![]);
        assert_eq!(domains(&public_global, None), primary);
        let v6_bootstrap_doh = cfg(
            vec![ts_control::DnsResolver {
                transport: ts_control::ResolverTransport::Doh {
                    url: "https://dns.v6.example/dns-query".into(),
                    bootstrap_resolution: vec!["2001:db8::53".parse().unwrap()],
                },
                use_with_exit_node: false,
            }],
            vec![],
        );
        assert_eq!(domains(&v6_bootstrap_doh, None), primary);
        assert_eq!(domains(&v6_bootstrap_doh, Some(&plain_exit)), primary);
        // Same check through the live DnsView path (as `reconcile_host_dns` calls it).
        let live_v4_exit_view = DnsView {
            peers: Some(peer_db_with(&plain_exit)),
            exit_node_id: Some(plain_exit.stable_id.clone()),
            exit_selector: Some(ts_control::ExitNodeSelector::StableId(
                ts_control::StableNodeId("gone".into()),
            )),
            enable_ipv6: false,
            ..DnsView::default()
        };
        let live_dns = super::desired_host_dns(
            Some(&v6_bootstrap_doh),
            "tun0".into(),
            true,
            false,
            Some(&plain_exit),
            false,
            &|ip| ip.is_ipv4(),
            None,
            Some(&live_v4_exit_view),
        );
        assert_eq!(
            [live_dns.search_domains, live_dns.match_domains].concat(),
            primary
        );

        // Selected exit node is gone from the netmap (or expired), with 1.1.1.1 pushed and LAN
        // access on: nothing is dialable, yet host DNS must stay primary and report no
        // unreachable-resolver fallback warning so queries die at quad-100 instead of leaking to
        // the host's LAN resolver.
        let gone_exit_view = DnsView {
            exit_selector: Some(ts_control::ExitNodeSelector::StableId(
                ts_control::StableNodeId("gone".into()),
            )),
            exit_node_allow_lan_access: true,
            enable_ipv6: false,
            ..DnsView::default()
        };
        let gone_dns = super::desired_host_dns(
            Some(&public_global),
            "tun0".into(),
            true,
            false,
            None,
            false,
            &|_| false,
            None,
            Some(&gone_exit_view),
        );
        assert_eq!(
            [gone_dns.search_domains, gone_dns.match_domains].concat(),
            primary
        );
        assert!(
            super::unreachable_resolvers(
                &public_global,
                None,
                false,
                &|_| false,
                Some(&gone_exit_view)
            )
            .is_empty()
        );

        let private_global = cfg(vec![udp_resolver("198.51.100.53:53")], vec![]);
        assert_eq!(
            domains_via(&private_global, None, &["198.51.100.0/24"]),
            primary
        );
        assert_eq!(domains(&private_global, Some(&plain_exit)), primary);
        let v6_private_global = cfg(vec![udp_resolver("[fd7a::53]:53")], vec![]);
        assert_eq!(
            domains_via_v6(&v6_private_global, None, &["fd7a::/64"], true),
            primary
        );
        // With enable_ipv6=false, IPv6 UDP is dropped at forward time, so host DNS must stay split.
        assert_eq!(
            domains_via_v6(&v6_private_global, None, &["fd7a::/64"], false),
            split
        );
        assert_eq!(domains(&v6_private_global, None), split);
        // Except when the host has its tailnet IPv6 address and the server is behind a peer.
        let router = tailnet_peer("router", 5, "100.64.0.5", &["fd7a::/64"]);
        for (tailnet_ipv6, expected) in [(true, &primary), (false, &split)] {
            let view = DnsView {
                peers: Some(peer_db_with(&router)),
                accept_routes: true,
                tailnet_ipv6,
                ..DnsView::default()
            };
            let dns = super::desired_host_dns(
                Some(&v6_private_global),
                "tun0".into(),
                true,
                false,
                None,
                false,
                &|_| true,
                None,
                Some(&view),
            );
            let domains = [dns.search_domains, dns.match_domains].concat();
            assert_eq!(&domains, expected, "tailnet_ipv6: {tailnet_ipv6}");
        }

        // Global resolvers come before the fallback ones, so only they count.
        let private_and_fallback = cfg(
            vec![udp_resolver("198.51.100.53:53")],
            vec![udp_resolver("10.0.0.53:53")],
        );
        assert_eq!(
            domains_via(&private_and_fallback, None, &["10.0.0.0/8"]),
            split
        );
        assert_eq!(
            domains_via(&private_and_fallback, None, &["198.51.100.0/24"]),
            primary
        );

        // 2. An exit node that proxies DNS, even with no resolver configured.
        assert_eq!(domains(&cfg(vec![], vec![]), Some(&doh_exit)), primary);
        // 3. A WireGuard-only exit node's own resolvers promote quad-100 to primary even with no
        //    tailnet global or fallback resolvers configured (Go `node_backend.go:1680-1686`).
        assert_eq!(domains(&cfg(vec![], vec![]), Some(&wg_exit)), primary);
        let fallback = cfg(vec![], vec![udp_resolver("9.9.9.9:53")]);
        assert_eq!(domains(&fallback, Some(&wg_exit)), primary);
        // 4. Any exit node plus fallback resolvers (including when the exit peer is gone).
        assert_eq!(domains(&fallback, Some(&plain_exit)), primary);
        let gone_fallback_dns = super::desired_host_dns(
            Some(&fallback),
            "tun0".into(),
            true,
            false,
            None,
            false,
            &|_| false,
            None,
            Some(&gone_exit_view),
        );
        assert_eq!(
            [
                gone_fallback_dns.search_domains,
                gone_fallback_dns.match_domains
            ]
            .concat(),
            primary
        );

        // Split DNS stays when Go would not promote: no exit node, fallback resolvers only.
        assert_eq!(domains(&fallback, None), split);
        // ...and when the overlay has no route to a non-public UDP global resolver.
        assert_eq!(domains(&private_global, None), split);
        assert_eq!(domains_via(&private_global, None, &["10.0.0.0/8"]), split);
        // ...and when an unrouted non-public IPv6 UDP upstream has no host-dialable DoH upgrade.
        assert_eq!(
            domains(
                &cfg(vec![udp_resolver("[2606:4700::1111]:53")], vec![]),
                None
            ),
            split
        );

        // accept_dns=false or self_expired=true still withdraws even with global resolvers.
        for (accept_dns, expired) in [(false, false), (true, true)] {
            let dns = super::desired_host_dns(
                Some(&public_global),
                "tun0".into(),
                accept_dns,
                expired,
                Some(&doh_exit),
                false,
                &|_| true,
                None,
                None,
            );
            assert!(dns.nameservers.is_empty() && dns.match_domains.is_empty());
        }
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

    #[test]
    fn host_routes_keep_service_ip_with_dns_disabled() {
        let node = fixture_node();
        let routes = host_routes_from_node(&node, None, "utun9".to_owned(), false, None, false);
        let service: Ipv4Net = "100.100.100.100/32".parse().unwrap();
        assert_eq!(routes.routed, [service]);

        // Either DNS opt-out leaves the resolver alone while the service stays reachable.
        for (accept_dns, magic_dns) in [(false, true), (true, false)] {
            let config = ts_control::DnsConfig {
                magic_dns,
                search_domains: vec!["user.ts.net".to_owned()],
                ..Default::default()
            };
            let dns = host_dns_from_dns_config(Some(&config), routes.if_name.clone(), accept_dns);
            assert!(dns.nameservers.is_empty());
            assert!(dns.match_domains.is_empty());
        }
    }

    #[test]
    fn host_routes_keep_one_service_route_across_peer_collapse_and_withdrawal() {
        let node = fixture_node();
        let a = tailnet_peer("a", 2, "100.64.0.2", &["100.100.100.100/32"]);
        let b = tailnet_peer("b", 3, "100.64.0.3", &[]);
        let service: Ipv4Net = "100.100.100.100/32".parse().unwrap();
        let cgnat: Ipv4Net = "100.64.0.0/10".parse().unwrap();
        let routes = |db: &PeerDb| {
            host_routes_from_node(&node, Some(db), "utun9".to_owned(), true, None, true).routed
        };

        // The duplicate service advertisement cannot push one peer past the threshold.
        let mut db = PeerDb::default();
        let a_id = db.upsert(&a);
        let subnet: Ipv4Net = "192.168.1.0/24".parse().unwrap();
        assert_eq!(routes(&db), [subnet, a.tailnet_address.ipv4, service]);
        let b_id = db.upsert(&b);
        assert_eq!(routes(&db), [subnet, cgnat, service]);

        // Withdraw the advertising peer, then the last peer. Only peer routes go away.
        db.remove_peer(a_id).unwrap();
        assert_eq!(routes(&db), [subnet, b.tailnet_address.ipv4, service]);
        db.remove_peer(b_id).unwrap();
        assert_eq!(routes(&db), [subnet, service]);
    }

    #[test]
    fn host_routes_exclude_service_ip_when_already_on_link() {
        let node = tailnet_peer("self", 1, "100.100.100.100", &[]);
        let routes = host_routes_from_node(&node, None, "utun9".to_owned(), true, None, false);
        assert!(routes.routed.is_empty());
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
        let reply_pkt =
            build_dns_response(SocketAddr::V4(client), resp_payload).expect("a small reply fits");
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

    /// At the forward cap the TUN pump drops the new query instead of waiting for a forward to
    /// finish (Go v1.106.0 `net/dns/manager.go:663-667`), so the ordinary packets of the same batch
    /// never wait behind DNS work. Finished forwards are reaped first, so a slot frees at once.
    #[tokio::test]
    async fn forward_cap_drops_without_waiting_and_reaps_finished_forwards() {
        let mut forwards = tokio::task::JoinSet::new();
        let (release_tx, release_rx) = watch::channel(false);
        for _ in 0..super::MAX_TUN_INFLIGHT_FORWARDS {
            let mut release = release_rx.clone();
            forwards.spawn(async move {
                drop(release.wait_for(|go| *go).await);
            });
        }
        let full = tokio::time::timeout(core::time::Duration::from_millis(100), async {
            super::admit_forward(&mut forwards)
        })
        .await
        .expect("a full set answers at once");
        assert!(!full, "no room at the cap");

        // The forwards finish: the next admission reaps them and lets a new one in.
        release_tx.send_replace(true);
        tokio::time::timeout(core::time::Duration::from_secs(5), async {
            while !super::admit_forward(&mut forwards) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("finished forwards are reaped");
        assert!(forwards.len() < super::MAX_TUN_INFLIGHT_FORWARDS);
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

        // An ICMP echo request is answered (`service_ips_answer_icmp_echo`); any other ICMP message
        // is dropped like any other protocol.
        let icmp_echo_reply = {
            let b = etherparse::PacketBuilder::ipv4(client.ip().octets(), QUAD_100, 64)
                .icmpv4_echo_reply(1, 1);
            let mut out = Vec::new();
            b.write(&mut out, b"pong").unwrap();
            out
        };
        for (pkt, what) in [
            (udp_packet(client, QUAD_100, 443), "UDP to a non-53 port"),
            (icmp_echo_reply, "an ICMP echo reply"),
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

    /// The service netstack's output is bounded and lossy, as Go's `outboundToHost` queue is (512
    /// packets, the new packet dropped and counted when full; v1.106.0
    /// `wgengine/netstack/netstack.go:435`, `link_endpoint.go:400-419`). A host that stops reading
    /// the TUN must not grow this stack's queue: every SYN to a closed port on the service IP makes
    /// the stack emit a RST, and nobody reads them here.
    #[tokio::test]
    async fn service_netstack_output_is_bounded_and_counts_drops() {
        use netstack::HasChannel;

        const SYNS: u16 = 600;
        let mut joinset = tokio::task::JoinSet::new();
        let (_view_tx, view_rx) = watch::channel(Arc::new(DnsView::default()));
        let (unused_stack, _unused_pipe) = netstack::piped(netstack::netcore::Config::default());
        let (service_tx, mut service_rx) = spawn_dns_tcp_netstack(
            &mut joinset,
            1280,
            view_rx,
            unused_stack.command_channel().into(),
        )
        .await;

        for i in 0..SYNS {
            let client = SocketAddrV4::new(Ipv4Addr::new(100, 64, 0, 1), 20_000 + i);
            assert!(
                service_tx.try_send(&syn_packet(client, [100, 100, 100, 100], 54, 1)),
                "the input ring has room for every SYN"
            );
        }
        tokio::time::timeout(core::time::Duration::from_secs(10), async {
            while service_rx.dropped_full() == 0 {
                tokio::time::sleep(core::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("output past the bound is dropped and counted");
        tokio::time::sleep(core::time::Duration::from_millis(200)).await;
        let mut queued = 0usize;
        while service_rx.try_recv().is_some() {
            queued += 1;
        }
        assert!(
            queued <= crate::netstack_actor::EGRESS_QUEUE_PACKETS,
            "queued {queued} packets past the bound"
        );
        assert!(queued > 0);
        joinset.abort_all();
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
        let forward_channel = unused_stack.command_channel().into();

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

        // The service-to-client pump stands in for the TUN and the host behind it. The production
        // downlink writes the service stack's packets into the TUN unchanged, so their IPv4 header
        // and TCP checksums must be right. The stack fills both in itself: its smoltcp interface
        // takes its checksum capabilities when it is built (`NoopCapDev`, smoltcp's defaults), not
        // from the pipe. The pump checks every packet with an independent checksum reader and drops
        // a bad one, so a bad SYN-ACK or a bad answer segment never reaches the client and the
        // exchange below would stall. The pump therefore also signals `bad_checksum`, and the
        // exchange races that signal, so the test fails at once naming the checksum, not on a
        // timeout.
        let replies_checked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let replies_bad = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bad_checksum = Arc::new(tokio::sync::Notify::new());
        let (checked, bad, bad_seen) = (
            replies_checked.clone(),
            replies_bad.clone(),
            bad_checksum.clone(),
        );
        let client_out = client_pipe.tx.clone();
        joinset.spawn(async move {
            while let Some(buf) = service_rx.recv_async().await {
                let pkt = buf.to_vec();
                checked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if !ipv4_tcp_checksums_ok(&pkt) {
                    bad.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    // `notify_one` keeps a permit when nobody waits yet, so a bad packet sent
                    // before the race below starts is still reported.
                    bad_seen.notify_one();
                    continue;
                }
                client_out.send_async(&pkt).await;
            }
        });
        joinset.spawn(async move {
            while let Some(pkt) = client_pipe.rx.recv_async().await {
                service_tx.send_async(&pkt).await;
            }
        });

        let query = build_query(0x7777, &["peer", "user", "ts", "net"]);
        let exchange = async {
            let mut stream = client_channel
                .tcp_connect(
                    SocketAddr::V4(CLIENT),
                    SocketAddr::V4(SocketAddrV4::new(MAGIC_DNS_IP, MAGIC_DNS_PORT)),
                )
                .await
                .expect("the service netstack completes the handshake instead of resetting it");

            // RFC 1035 §4.2.2 framing: two-byte big-endian length, then the message.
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
            answer
        };
        let answer = tokio::select! {
            () = bad_checksum.notified() => panic!(
                "the service netstack sent the host a packet with a bad IPv4 or TCP checksum"
            ),
            answer = tokio::time::timeout(std::time::Duration::from_secs(10), exchange) => {
                answer.expect("the handshake and the DNS exchange complete within 10 s")
            }
        };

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
        assert!(
            replies_checked.load(std::sync::atomic::Ordering::SeqCst) >= 2,
            "the SYN-ACK and the answer both came back through the checked pump"
        );
        assert_eq!(
            replies_bad.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "every packet the service netstack sends to the host has valid IPv4 and TCP checksums"
        );
    }

    /// The RFC 1071 sum of `bytes`, folded to 16 bits. Over a field range that carries its own
    /// checksum it is `0xFFFF` exactly when the checksum is right. Written here independently of
    /// the production code's `rfc1071_sum`.
    fn ones_complement_sum(bytes: &[u8]) -> u16 {
        let mut sum: u32 = bytes
            .chunks(2)
            .map(|w| u32::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)])))
            .sum();
        while sum > 0xFFFF {
            sum = (sum >> 16) + (sum & 0xFFFF);
        }
        sum as u16
    }

    /// Whether an IPv4 packet's header checksum, and its TCP checksum when it carries TCP, are
    /// right, as the host's IP stack checks them.
    fn ipv4_tcp_checksums_ok(pkt: &[u8]) -> bool {
        let header_len = usize::from(pkt[0] & 0x0F) * 4;
        let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
        if ones_complement_sum(&pkt[..header_len]) != 0xFFFF {
            return false;
        }
        if pkt[9] != 6 {
            return true;
        }
        let segment = &pkt[header_len..total_len];
        let mut pseudo = Vec::with_capacity(12 + segment.len());
        pseudo.extend_from_slice(&pkt[12..20]);
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&u16::try_from(segment.len()).unwrap().to_be_bytes());
        pseudo.extend_from_slice(segment);
        ones_complement_sum(&pseudo) == 0xFFFF
    }

    /// A quad-100 packet whose IPv4 header checksum is wrong is absorbed silently: no DNS answer,
    /// no hand-off to the DNS-over-TCP netstack, no RST, and never the overlay. Go checks the header
    /// checksum before a packet enters its netstack (`RXChecksumOffload`,
    /// wgengine/netstack/gro/gro.go) and drops the packet when it fails. The same packets with the
    /// checksum intact are served as before.
    #[tokio::test]
    async fn quad100_bad_ipv4_header_checksum_is_absorbed_unanswered() {
        use super::{ServiceIpPacket, classify_service_ip};

        let view = build_dns_view(&test_env(None), &dns_update(vec![]), None, false);
        let client: SocketAddrV4 = "100.64.0.7:34567".parse().unwrap();
        let query =
            quad100_query_packet(client, &build_query(0x600b, &["nope", "user", "ts", "net"]));
        let syn53 = syn_packet(client, MAGIC_DNS_IP.octets(), 53, 7);
        let syn853 = syn_packet(client, MAGIC_DNS_IP.octets(), 853, 7);
        assert!(matches!(
            plan_intercept(&view, &query),
            Intercept::Reply { .. }
        ));
        assert!(matches!(
            plan_intercept(&view, &syn53),
            Intercept::DnsStream
        ));
        assert!(matches!(
            plan_intercept(&view, &syn853),
            Intercept::Absorbed { reset: Some(_) }
        ));

        for (mut pkt, what) in [
            (query, "a UDP/53 query"),
            (syn53, "a TCP/53 SYN"),
            (syn853, "a TCP/853 SYN"),
        ] {
            assert_eq!(
                ones_complement_sum(&pkt[..20]),
                0xFFFF,
                "{what}: fixture is valid"
            );
            pkt[10] ^= 0x01;
            assert!(
                matches!(
                    classify_service_ip(&pkt),
                    ServiceIpPacket::Absorbed { reset: None }
                ),
                "{what} with a bad header checksum is absorbed silently"
            );
            assert!(matches!(
                plan_intercept(&view, &pkt),
                Intercept::Absorbed { reset: None }
            ));
        }
    }

    /// The IPv4 header checksum is checked over the raw header bytes, as Go's `RXChecksumOffload`
    /// sums them. So a header that is valid on the wire is served even when it sets the reserved
    /// flag bit, which etherparse's header model drops, or carries `0xFFFF` where a sender would
    /// usually write `0x0000` (both are zero under RFC 1071).
    #[tokio::test]
    async fn quad100_header_checksum_is_summed_over_the_raw_header() {
        let view = build_dns_view(&test_env(None), &dns_update(vec![]), None, false);
        let client: SocketAddrV4 = "100.64.0.7:34567".parse().unwrap();
        let query =
            quad100_query_packet(client, &build_query(0x600c, &["nope", "user", "ts", "net"]));

        // The reserved flag bit set, and the checksum recomputed over the real bytes.
        let mut reserved = query.clone();
        reserved[6] |= 0x80;
        reserved[10..12].copy_from_slice(&[0, 0]);
        let checksum = !ones_complement_sum(&reserved[..20]);
        reserved[10..12].copy_from_slice(&checksum.to_be_bytes());
        assert_eq!(ones_complement_sum(&reserved[..20]), 0xFFFF);

        // An identification that makes the other header words sum to 0xFFFF, so the checksum is
        // zero, sent as 0xFFFF.
        let mut negative_zero = query.clone();
        negative_zero[10..12].copy_from_slice(&[0, 0]);
        let id = (0..=u16::MAX)
            .find(|id| {
                negative_zero[4..6].copy_from_slice(&id.to_be_bytes());
                ones_complement_sum(&negative_zero[..20]) == 0xFFFF
            })
            .expect("some identification sums to 0xFFFF");
        negative_zero[4..6].copy_from_slice(&id.to_be_bytes());
        negative_zero[10..12].copy_from_slice(&[0xFF, 0xFF]);
        assert_eq!(ones_complement_sum(&negative_zero[..20]), 0xFFFF);

        for (pkt, what) in [
            (reserved, "the reserved flag bit"),
            (negative_zero, "a checksum of 0xFFFF"),
        ] {
            assert!(
                matches!(plan_intercept(&view, &pkt), Intercept::Reply { .. }),
                "a query whose header is valid on the wire with {what} is answered"
            );
        }
    }

    /// A quad-100 TCP or UDP packet whose transport checksum is wrong is absorbed silently: no DNS
    /// answer, no hand-off to the DNS-over-TCP netstack, and no RST. Go's `RXChecksumOffload` checks
    /// the TCP and UDP checksums of every packet that is not a fragment before netstack sees it, and
    /// drops the packet when one fails. A UDP checksum of zero fails it the same way.
    #[tokio::test]
    async fn quad100_bad_transport_checksum_is_absorbed_unanswered() {
        use super::{ServiceIpPacket, classify_service_ip};

        let view = build_dns_view(&test_env(None), &dns_update(vec![]), None, false);
        let client: SocketAddrV4 = "100.64.0.7:34567".parse().unwrap();
        let query =
            quad100_query_packet(client, &build_query(0x600d, &["nope", "user", "ts", "net"]));
        let syn53 = syn_packet(client, MAGIC_DNS_IP.octets(), 53, 7);
        let syn853 = syn_packet(client, MAGIC_DNS_IP.octets(), 853, 7);
        assert!(matches!(
            plan_intercept(&view, &query),
            Intercept::Reply { .. }
        ));

        // UDP checksum at bytes 26..28, TCP checksum at bytes 36..38 (20-byte IPv4 header).
        let mut bad_udp = query.clone();
        bad_udp[26] ^= 0x01;
        let mut zero_udp = query;
        zero_udp[26..28].copy_from_slice(&[0, 0]);
        let mut bad_syn53 = syn53;
        bad_syn53[36] ^= 0x01;
        let mut bad_syn853 = syn853;
        bad_syn853[36] ^= 0x01;

        for (pkt, what) in [
            (bad_udp, "a UDP/53 query with a bad UDP checksum"),
            (zero_udp, "a UDP/53 query with a UDP checksum of zero"),
            (bad_syn53, "a TCP/53 SYN with a bad TCP checksum"),
            (bad_syn853, "a TCP/853 SYN with a bad TCP checksum"),
        ] {
            assert_eq!(
                ones_complement_sum(&pkt[..20]),
                0xFFFF,
                "{what}: the IPv4 header checksum is valid"
            );
            assert!(
                matches!(
                    classify_service_ip(&pkt),
                    ServiceIpPacket::Absorbed { reset: None }
                ),
                "{what} is absorbed silently"
            );
            assert!(matches!(
                plan_intercept(&view, &pkt),
                Intercept::Absorbed { reset: None }
            ));
        }
    }

    /// A quad-100 packet behind an IPv4 Authentication Header is absorbed silently, whatever it
    /// carries and whichever protocol its transport checksum was summed with: no echo reply, no DNS
    /// answer, no hand-off to the DNS-over-TCP netstack, no RST. Go's `decode4` takes protocol 51 as
    /// the packet's protocol and never reads past the AH, and its netstack has no handler for it.
    #[test]
    fn quad100_behind_ipv4_auth_header_is_absorbed_unanswered() {
        use super::{ServiceIpPacket, classify_service_ip};

        /// Insert a 12-byte AH (no ICV) after the 20-byte IPv4 header, and fix the IPv4 header.
        fn with_ah(pkt: &[u8]) -> Vec<u8> {
            let mut out = pkt[..20].to_vec();
            out.extend_from_slice(&[pkt[9], 1, 0, 0, 0, 0, 0x10, 0x01, 0, 0, 0, 1]);
            out.extend_from_slice(&pkt[20..]);
            out[9] = 51;
            let total = u16::try_from(out.len()).unwrap();
            out[2..4].copy_from_slice(&total.to_be_bytes());
            out[10..12].copy_from_slice(&[0, 0]);
            let csum = !ones_complement_sum(&out[..20]);
            out[10..12].copy_from_slice(&csum.to_be_bytes());
            out
        }
        /// Re-sum the transport checksum at `csum_at` (offset in the segment after the AH) with
        /// `proto` in the pseudo-header.
        fn resum(mut pkt: Vec<u8>, proto: u8, csum_at: usize) -> Vec<u8> {
            let seg = 32;
            pkt[seg + csum_at..seg + csum_at + 2].copy_from_slice(&[0, 0]);
            let mut pseudo = pkt[12..20].to_vec();
            pseudo.extend_from_slice(&[0, proto]);
            pseudo.extend_from_slice(&u16::try_from(pkt.len() - seg).unwrap().to_be_bytes());
            pseudo.extend_from_slice(&pkt[seg..]);
            let csum = !ones_complement_sum(&pseudo);
            pkt[seg + csum_at..seg + csum_at + 2].copy_from_slice(&csum.to_be_bytes());
            pkt
        }

        let client: SocketAddrV4 = "100.64.0.7:34567".parse().unwrap();
        let query = with_ah(&quad100_query_packet(
            client,
            &build_query(0x600d, &["nope", "user", "ts", "net"]),
        ));
        let syn853 = with_ah(&syn_packet(client, MAGIC_DNS_IP.octets(), 853, 7));
        let syn53 = with_ah(&syn_packet(client, MAGIC_DNS_IP.octets(), 53, 7));
        let echo = with_ah(&icmp_packet(client, MAGIC_DNS_IP.octets()));

        for (pkt, what) in [
            (query.clone(), "a UDP/53 query summed with protocol 17"),
            (
                resum(query, 51, 6),
                "a UDP/53 query summed with protocol 51",
            ),
            (syn853.clone(), "a TCP/853 SYN summed with protocol 6"),
            (
                resum(syn853, 51, 16),
                "a TCP/853 SYN summed with protocol 51",
            ),
            (resum(syn53, 51, 16), "a TCP/53 SYN summed with protocol 51"),
            (echo, "an ICMP echo request"),
        ] {
            let sliced = etherparse::SlicedPacket::from_ip(&pkt).expect("the AH packet parses");
            assert!(
                matches!(&sliced.net, Some(etherparse::NetSlice::Ipv4(ip)) if ip.extensions().auth.is_some()),
                "{what}: etherparse reads the AH"
            );
            assert!(
                sliced.transport.is_some(),
                "{what}: and the transport past it"
            );
            assert!(
                matches!(
                    classify_service_ip(&pkt),
                    ServiceIpPacket::Absorbed { reset: None }
                ),
                "{what} behind an AH is absorbed silently"
            );
        }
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

    /// With an exit node selected that no peer answers to, quad-100 stays the host's primary
    /// resolver, although it cannot reach a public one: the host's own resolver would otherwise see
    /// every query. Once the selection is cleared, a public DoH server is reachable again.
    #[tokio::test]
    async fn an_unresolved_exit_node_keeps_the_host_on_the_magic_dns_resolver() {
        let gone = ts_control::StableNodeId("gone".into());
        let selector = ts_control::ExitNodeSelector::StableId(gone);
        let resolver = |addr: &str| ts_control::DnsResolver {
            transport: ts_control::ResolverTransport::Udp(addr.parse().unwrap()),
            use_with_exit_node: false,
        };
        let globals = ts_control::DnsConfig {
            magic_dns: true,
            resolvers: vec![resolver("1.1.1.1:53")],
            ..Default::default()
        };
        let fallback = ts_control::DnsConfig {
            magic_dns: true,
            fallback_resolvers: vec![resolver("198.51.100.53:53")],
            ..Default::default()
        };
        let primary = |selected: bool, dns: &ts_control::DnsConfig| {
            let env = test_env(selected.then(|| selector.clone()));
            let view = build_dns_view(&env, &dns_update(vec![]), None, false);
            super::has_default_resolvers(dns, None, false, &|_| false, Some(&view))
        };
        assert!(primary(true, &globals) && primary(true, &fallback));
        assert!(primary(false, &globals));
        assert!(
            !primary(false, &fallback),
            "no exit node: the host keeps its resolver"
        );
    }

    /// The peer rows of an exit node decide that quad-100 is the host's only resolver, and an expired
    /// key does not change that. No resolver of the tailnet is needed. Go does not look at the expiry
    /// either (v1.106.0 `ipn/ipnlocal/local.go:8359-8416`).
    #[tokio::test]
    async fn an_expired_exit_node_keeps_the_host_on_the_magic_dns_resolver() {
        let dns = ts_control::DnsConfig {
            magic_dns: true,
            ..Default::default()
        };
        let primary = |exit: &ts_control::Node| {
            let selector = ts_control::ExitNodeSelector::StableId(exit.stable_id.clone());
            let peers = Some(peer_db_with(exit));
            let view = build_dns_view(&test_env(Some(selector)), &dns_update(vec![]), peers, false);
            super::has_default_resolvers(&dns, Some(exit), false, &|_| false, Some(&view))
        };
        let live = exit_peer("exit1", "100.64.0.2", 41234);
        let mut expired = live.clone();
        expired.expired = true;
        let mut no_port = live.clone();
        no_port.peerapi_port = None;
        let mut no_proxy = live.clone();
        no_proxy.peerapi_dns_proxy = false;
        no_proxy.cap = ts_capabilityversion::CapabilityVersion::V25;
        assert!(primary(&live));
        assert!(primary(&expired), "expired");
        assert!(primary(&no_port), "no peerAPI port");
        assert!(!primary(&no_proxy), "too old to proxy DNS");
    }

    /// A delta carrying neither a DNS config nor the self node keeps both from the previous view
    /// (Go keeps them in its netmap until a response replaces them); a later full response still
    /// replaces them.
    #[tokio::test]
    async fn rebuild_dns_view_keeps_dns_config_and_self_node_across_deltas() {
        let env = test_env(None);
        let full = dns_update(vec![]);
        let view = rebuild_dns_view(&env, &full, &DnsView::default());
        assert!(view.cfg.magic_dns);

        let mut delta = dns_update(vec![]);
        delta.dns_config = None;
        delta.node = None;
        let view = rebuild_dns_view(&env, &delta, &view);
        assert_eq!(Some(&view.cfg), full.dns_config.as_ref(), "dns config kept");
        assert_eq!(view.self_node, full.node, "self node kept");

        let mut replaced = dns_update(vec![]);
        replaced.dns_config = Some(ts_control::DnsConfig::default());
        let view = rebuild_dns_view(&env, &replaced, &view);
        assert!(
            !view.cfg.magic_dns,
            "a present config replaces the kept one"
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
        assert_eq!(view.exit_node_id, None);
        assert!(
            view.exit_node_is_selected(),
            "the exit node stays configured, so encrypted DNS never dials the host network"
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
    /// fast path is not exempt: a client without EDNS gets a truncated reply instead of the
    /// NXDOMAIN+SOA we composed if that is over 512 bytes, and goes to TCP.
    #[tokio::test]
    async fn an_inline_authoritative_reply_honours_the_clients_edns_size() {
        let client: SocketAddrV4 = "100.64.0.7:34567".parse().unwrap();
        let mut update = dns_update(vec![udp_resolver("192.0.2.53:53")]);
        let label = "a".repeat(63);
        let zone = [label.as_str(); 3].join(".");
        update.dns_config.as_mut().unwrap().search_domains = vec![zone.clone()];
        update.node.as_mut().unwrap().tailnet = Some(zone);
        let env = test_env(None);
        let view = build_dns_view(&env, &update, None, true);

        // An unknown name inside the tailnet search domain: authoritative NXDOMAIN with the zone's
        // SOA, answered inline and never forwarded.
        let name = ["nope", &label, &label, &label];
        let query = build_query(0x9001, &name);
        let pkt = quad100_query_packet(client, &query);

        match plan_intercept(&view, &pkt) {
            Intercept::Reply { src, response } => {
                assert_eq!(src, SocketAddr::V4(client));
                assert_ne!(response[2] & 0x02, 0, "TC, even on the local path");
                assert_eq!(response[12..], query[12..], "only the question is left");
            }
            _ => panic!("an unknown name in the tailnet search domain is answered authoritatively"),
        }

        // The same answer fits a client that advertised 4096 bytes, so TC stays clear —
        // the check is the client's advertised size, not a blanket mark on every local answer.
        let edns = build_edns_query(0x9002, &name, 4096);
        match plan_intercept(&view, &quad100_query_packet(client, &edns)) {
            Intercept::Reply { response, .. } => {
                assert!(response.len() > 512);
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
    /// `100.100.100.100`. Two layers keep quad-100 off that peer, and this test proves both against
    /// the real router: the pump forwards none of the node's own service-IP probes
    /// (`Intercept::NotIntercepted` only), and the router drops a service-IP packet that reaches it
    /// anyway, before the default route can match.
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

        // The router's own guard: handed these directly, it drops every one before the exit
        // node's `/0` can match, while ordinary traffic still takes that route.
        let routed = router.route(
            probes
                .iter()
                .cloned()
                .chain([syn_packet(client, [192, 0, 2, 10], 443, 7)])
                .map(PacketMut::from),
        );
        assert_eq!(
            routed.to_wireguard.get(&exit).map(Vec::len),
            Some(1),
            "only the packet to 192.0.2.10 reaches the exit peer; no quad-100 probe does"
        );

        // The fix: none of them survive the pump's classification, so the router never sees them.
        // `Intercept::NotIntercepted` is the one and only arm on which the pump calls `up.send`.
        let update = dns_update(vec![udp_resolver("8.8.8.8:53")]);
        let env = test_env(None);
        let mut view = build_dns_view(&env, &update, None, true);
        for accept_dns in [true, false] {
            view.accept_dns = accept_dns;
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
                "service traffic reached the exit peer with accept_dns={accept_dns}"
            );
        }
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

    // Go v1.106.0 cmd/tailscaled/tailscaled.go:72-105.
    #[test]
    fn default_tun_name_follows_the_platform() {
        for (os, name) in [
            ("macos", "utun"),
            ("windows", "Tailscale"),
            ("openbsd", "tun"),
            ("linux", "tailscale0"),
            ("freebsd", "tailscale0"),
        ] {
            assert_eq!(default_tun_name(os), name, "{os}");
        }
    }

    /// Defaults must apply when control supplies no knobs: the platform's name, MTU `1280`, and the
    /// device prefix must be exactly the runtime-assigned `/32` passed in.
    #[test]
    fn defaults_and_prefix() {
        let cfg = TunConfig {
            name: None,
            mtu: None,
        };
        let dev = tun_config_from_control(&cfg, prefix());

        assert_eq!(dev.name, default_tun_name(std::env::consts::OS));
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

    // ---- The IPv6 MagicDNS service IP `fd7a:115c:a1e0::53`, and malformed service-IP packets ----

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
    /// each is absorbed by the UP pump, never forwarded to the overlay. An unserved TCP port on
    /// either service IP (`100.100.100.100` or `fd7a:115c:a1e0::53`) is answered with a RST (Go
    /// v1.106.0 `wgengine/netstack/netstack.go:896-905,1741`); unserved UDP ports are absorbed
    /// silently.
    #[tokio::test]
    async fn service_ip_go_leak_cases_are_absorbed() {
        for enable_ipv6 in [false, true] {
            let view = build_dns_view(&test_env(None), &dns_update(vec![]), None, enable_ipv6);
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
                    Intercept::Absorbed { reset } => assert_eq!(
                        reset.is_some(),
                        tcp,
                        "{name}: RST for unserved TCP on both service IPs, silent drop for UDP"
                    ),
                    _ => panic!("{name} (enable_ipv6={enable_ipv6}): leaked (not absorbed)"),
                }
            }
        }
    }

    /// Go `TestHandleLocalPackets/ShouldNotLeakQuad100_AllPorts`: every port 1–65535, TCP and UDP,
    /// on both service IPs (`100.100.100.100` and `fd7a:115c:a1e0::53`), stays in the pump. Port
    /// 53 is served on both families (the one-byte UDP probe is a malformed query and dropped, TCP
    /// goes to the DNS-over-TCP netstack); every other port is absorbed (with a RST for TCP).
    #[tokio::test]
    async fn service_ip_absorbs_every_port_on_both_families() {
        for enable_ipv6 in [true, false] {
            let view = build_dns_view(&test_env(None), &dns_update(vec![]), None, enable_ipv6);
            for dst in [IpAddr::V4(MAGIC_DNS_IP), IpAddr::V6(MAGIC_DNS_IP_V6)] {
                for tcp in [true, false] {
                    for port in 1..=u16::MAX {
                        let plan = plan_intercept(&view, &service_probe(dst, tcp, port));
                        let ok = match (&plan, port == MAGIC_DNS_PORT, tcp) {
                            (Intercept::DnsStream, true, true) => true,
                            (Intercept::Dropped, true, false) => true,
                            (Intercept::Absorbed { reset }, false, _) => reset.is_some() == tcp,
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

    /// Whether an IPv6 packet's upper-layer TCP or UDP checksum is valid per RFC 8200 §8.1.
    fn ipv6_l4_checksum_ok(pkt: &[u8], expected_next_header: u8) -> bool {
        if pkt.len() < 40 || (pkt[0] >> 4) != 6 {
            return false;
        }
        let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
        if pkt[6] != expected_next_header || pkt.len() < 40 + payload_len {
            return false;
        }
        let segment = &pkt[40..40 + payload_len];
        let mut pseudo = Vec::with_capacity(40 + segment.len());
        pseudo.extend_from_slice(&pkt[8..40]);
        pseudo.extend_from_slice(&u32::try_from(segment.len()).unwrap().to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, expected_next_header]);
        pseudo.extend_from_slice(segment);
        ones_complement_sum(&pseudo) == 0xFFFF
    }

    /// Both `100.100.100.100` and `fd7a:115c:a1e0::53` serve MagicDNS over UDP/53 and TCP/53,
    /// reset unserved TCP ports, absorb unserved UDP ports, and leave packets to other IPv6
    /// addresses untouched (Go v1.106.0 `wgengine/netstack/netstack.go:896-912,1741-1749,2053-2058`).
    #[tokio::test]
    async fn ipv6_service_ip_serves_udp_dns_and_absorbs_non_dns() {
        let mut peer = exit_peer("peer", "100.64.0.9", 1080);
        peer.tailnet = Some("user.ts.net".to_owned());
        let client_v6: SocketAddrV6 = "[fd7a:115c:a1e0::1]:34567".parse().unwrap();
        let query = build_query(0x6007, &["peer", "user", "ts", "net"]);
        let udp53 = |dst: IpAddr| {
            let mut out = Vec::new();
            match dst {
                IpAddr::V4(dst) => {
                    etherparse::PacketBuilder::ipv4([100, 64, 0, 7], dst.octets(), 64)
                        .udp(34567, 53)
                        .write(&mut out, &query)
                        .unwrap()
                }
                IpAddr::V6(dst) => {
                    etherparse::PacketBuilder::ipv6(client_v6.ip().octets(), dst.octets(), 64)
                        .udp(client_v6.port(), 53)
                        .write(&mut out, &query)
                        .unwrap()
                }
            }
            out
        };
        let v4 = IpAddr::V4(MAGIC_DNS_IP);
        let v6 = IpAddr::V6(MAGIC_DNS_IP_V6);
        let elsewhere = IpAddr::V6("fd7a:115c:a1e0::2".parse().unwrap());
        for enable_ipv6 in [true, false] {
            let view = build_dns_view(
                &test_env(None),
                &dns_update(vec![]),
                Some(peer_db_with(&peer)),
                enable_ipv6,
            );
            // IPv4 regression check.
            assert!(
                matches!(plan_intercept(&view, &udp53(v4)), Intercept::Reply { .. }),
                "enable_ipv6={enable_ipv6}: quad-100 query is answered"
            );

            // IPv6 UDP/53 query yields a real authoritative reply addressed back to the client.
            let Intercept::Reply { src, response } = plan_intercept(&view, &udp53(v6)) else {
                panic!("enable_ipv6={enable_ipv6}: IPv6 service IP query must be answered");
            };
            assert_eq!(src, SocketAddr::V6(client_v6));
            assert_eq!(response[0..2], query[0..2], "transaction id echoed");
            assert_eq!(response[3] & 0x0F, 0, "NOERROR");
            assert_eq!(
                u16::from_be_bytes([response[6], response[7]]),
                1,
                "1 answer"
            );
            assert_eq!(
                &response[response.len() - 4..],
                &[100, 64, 0, 9],
                "A record for peer.user.ts.net"
            );

            // Synthesized IPv6+UDP reply packet has swapped addresses, hop limit 64, valid checksum.
            let reply_pkt = super::dns_reply_packet(src, &response).expect("IPv6 UDP reply fits");
            assert!(
                ipv6_l4_checksum_ok(&reply_pkt, 17),
                "IPv6 UDP checksum is valid"
            );
            let sliced = etherparse::SlicedPacket::from_ip(&reply_pkt).expect("reply parses");
            let (Some(etherparse::NetSlice::Ipv6(ip)), Some(etherparse::TransportSlice::Udp(udp))) =
                (&sliced.net, &sliced.transport)
            else {
                panic!("reply must be IPv6+UDP");
            };
            assert_eq!(ip.header().source_addr(), MAGIC_DNS_IP_V6);
            assert_eq!(ip.header().destination_addr(), *client_v6.ip());
            assert_eq!(ip.header().hop_limit(), 64);
            assert_eq!(udp.source_port(), MAGIC_DNS_PORT);
            assert_eq!(udp.destination_port(), client_v6.port());
            assert_ne!(udp.checksum(), 0, "RFC 8200 forbids zero UDP checksum");
            assert_eq!(udp.payload(), response.as_slice());

            // TCP/53 SYN to fd7a:115c:a1e0::53 goes to the service netstack.
            assert!(
                matches!(
                    plan_intercept(&view, &service_probe(v6, true, 53)),
                    Intercept::DnsStream
                ),
                "enable_ipv6={enable_ipv6}: IPv6 TCP/53 goes to the service netstack"
            );

            // Unserved TCP port gets an IPv6 TCP RST with valid checksum and RFC 9293 seq/ack.
            let Intercept::Absorbed {
                reset: Some(rst_pkt),
            } = plan_intercept(&view, &service_probe(v6, true, 853))
            else {
                panic!("enable_ipv6={enable_ipv6}: unserved IPv6 TCP port must be RST");
            };
            assert!(
                ipv6_l4_checksum_ok(&rst_pkt, 6),
                "IPv6 TCP RST checksum is valid"
            );
            let rst_sliced = etherparse::SlicedPacket::from_ip(&rst_pkt).expect("RST parses");
            let (Some(etherparse::NetSlice::Ipv6(ip)), Some(etherparse::TransportSlice::Tcp(tcp))) =
                (&rst_sliced.net, &rst_sliced.transport)
            else {
                panic!("RST must be IPv6+TCP");
            };
            assert_eq!(ip.header().source_addr(), MAGIC_DNS_IP_V6);
            assert_eq!(
                ip.header().destination_addr(),
                "fd7a:115c:a1e0::1".parse::<Ipv6Addr>().unwrap()
            );
            assert_eq!(tcp.source_port(), 853);
            assert_eq!(tcp.destination_port(), 9999);
            assert!(tcp.rst() && tcp.ack(), "SYN answered with RST|ACK");
            assert_eq!(tcp.sequence_number(), 0);
            assert_eq!(tcp.acknowledgment_number(), 1001, "SYN seq 1000 + 1");

            // Inbound IPv6 RST is absorbed with no RST reply (no reset loop).
            let inbound_rst = {
                let mut out = Vec::new();
                etherparse::PacketBuilder::ipv6(
                    client_v6.ip().octets(),
                    MAGIC_DNS_IP_V6.octets(),
                    64,
                )
                .tcp(9999, 853, 1000, 0)
                .rst()
                .write(&mut out, &[])
                .unwrap();
                out
            };
            assert!(matches!(
                plan_intercept(&view, &inbound_rst),
                Intercept::Absorbed { reset: None }
            ));

            // Unserved UDP port is absorbed silently.
            assert!(matches!(
                plan_intercept(&view, &service_probe(v6, false, 443)),
                Intercept::Absorbed { reset: None }
            ));

            // Another IPv6 address is forwarded untouched.
            for tcp in [true, false] {
                assert!(
                    matches!(
                        plan_intercept(&view, &service_probe(elsewhere, tcp, 53)),
                        Intercept::NotIntercepted
                    ),
                    "enable_ipv6={enable_ipv6} tcp={tcp}: another IPv6 address is forwarded"
                );
            }
        }
    }

    /// Recursive/split-DNS forward over IPv6 preserves the IPv6 client source in `Intercept::Forward`.
    #[tokio::test]
    async fn ipv6_service_ip_forward_preserves_ipv6_client() {
        let client_v6: SocketAddrV6 = "[fd7a:115c:a1e0::1]:54321".parse().unwrap();
        let update = dns_update(vec![udp_resolver("8.8.8.8:53")]);
        let view = build_dns_view(&test_env(None), &update, None, true);
        let query = build_query(0x4243, &["example", "com"]);
        let mut pkt = Vec::new();
        etherparse::PacketBuilder::ipv6(client_v6.ip().octets(), MAGIC_DNS_IP_V6.octets(), 64)
            .udp(client_v6.port(), MAGIC_DNS_PORT)
            .write(&mut pkt, &query)
            .unwrap();

        match plan_intercept(&view, &pkt) {
            Intercept::Forward { src, query: q, .. } => {
                assert_eq!(src, SocketAddr::V6(client_v6));
                assert_eq!(q, query);
            }
            _ => panic!("public name over IPv6 with global resolver must yield Forward"),
        }
    }

    /// Bad IPv6 TCP/UDP checksums, RFC 8200 zero UDP checksum, zero UDP length, and malformed DNS
    /// payloads to `fd7a:115c:a1e0::53` are absorbed or dropped and never answered or forwarded.
    #[tokio::test]
    async fn ipv6_service_ip_bad_checksums_and_malformed_packets() {
        use super::{ServiceIpPacket, classify_service_ip};

        let view = build_dns_view(&test_env(None), &dns_update(vec![]), None, true);
        let client_ip: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
        let query = build_query(0x600b, &["nope", "user", "ts", "net"]);

        let udp6 = {
            let mut out = Vec::new();
            etherparse::PacketBuilder::ipv6(client_ip.octets(), MAGIC_DNS_IP_V6.octets(), 64)
                .udp(34567, 53)
                .write(&mut out, &query)
                .unwrap();
            out
        };
        assert!(matches!(
            plan_intercept(&view, &udp6),
            Intercept::Reply { .. }
        ));

        // Corrupt IPv6 UDP checksum (bytes 46..48).
        let mut bad_udp_csum = udp6.clone();
        bad_udp_csum[46] ^= 0xFF;
        assert!(matches!(
            classify_service_ip(&bad_udp_csum),
            ServiceIpPacket::Absorbed { reset: None }
        ));

        // Zero UDP checksum over IPv6 (forbidden by RFC 8200 §8.1).
        let mut zero_udp_csum = udp6.clone();
        zero_udp_csum[46..48].copy_from_slice(&[0, 0]);
        assert!(matches!(
            classify_service_ip(&zero_udp_csum),
            ServiceIpPacket::Absorbed { reset: None }
        ));

        // Zero UDP length over IPv6 (bytes 44..46).
        let mut zero_udp_len = udp6.clone();
        zero_udp_len[44..46].copy_from_slice(&[0, 0]);
        assert!(matches!(
            classify_service_ip(&zero_udp_len),
            ServiceIpPacket::Absorbed { reset: None }
        ));

        // IPv6 Authentication Header (protocol 51) before UDP/53 is absorbed silently.
        let ah_udp6 = {
            let mut out = udp6[..40].to_vec();
            out.extend_from_slice(&[17, 1, 0, 0, 0, 0, 0x10, 0x01, 0, 0, 0, 1]);
            out.extend_from_slice(&udp6[40..]);
            out[6] = 51; // Next Header = AH
            let payload_len = u16::try_from(out.len() - 40).unwrap();
            out[4..6].copy_from_slice(&payload_len.to_be_bytes());
            out
        };
        assert!(matches!(
            classify_service_ip(&ah_udp6),
            ServiceIpPacket::Absorbed { reset: None }
        ));

        // Valid IPv6+UDP checksum with malformed DNS payload -> Dropped (never forwarded).
        let bad_dns = {
            let mut out = Vec::new();
            etherparse::PacketBuilder::ipv6(client_ip.octets(), MAGIC_DNS_IP_V6.octets(), 64)
                .udp(34567, 53)
                .write(&mut out, &[0x00, 0x01])
                .unwrap();
            out
        };
        assert!(matches!(
            plan_intercept(&view, &bad_dns),
            Intercept::Dropped
        ));

        // Corrupt IPv6 TCP checksum on port 53 (must NOT become DnsStream) and port 853 (no RST).
        for port in [53u16, 853] {
            let mut tcp6 = service_probe(IpAddr::V6(MAGIC_DNS_IP_V6), true, port);
            // TCP checksum is at bytes 56..58 (40-byte IPv6 header + 16-byte offset).
            tcp6[56] ^= 0xFF;
            assert!(
                matches!(
                    classify_service_ip(&tcp6),
                    ServiceIpPacket::Absorbed { reset: None }
                ),
                "bad IPv6 TCP checksum on port {port} must be absorbed silently"
            );
        }
    }

    /// Rewrite the UDP checksum of an IPv6+UDP packet with no extension headers so it is right for
    /// the bytes as they now stand (RFC 8200 §8.1 pseudo-header, a computed zero sent as `0xFFFF`).
    fn reseal_ipv6_udp_checksum(pkt: &mut [u8]) {
        pkt[46..48].copy_from_slice(&[0, 0]);
        let segment = &pkt[40..];
        let mut pseudo = Vec::with_capacity(40 + segment.len());
        pseudo.extend_from_slice(&pkt[8..40]);
        pseudo.extend_from_slice(&u32::try_from(segment.len()).unwrap().to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
        pseudo.extend_from_slice(segment);
        let checksum = match !ones_complement_sum(&pseudo) {
            0 => 0xFFFF,
            c => c,
        };
        pkt[46..48].copy_from_slice(&checksum.to_be_bytes());
    }

    /// Edge cases of an otherwise valid IPv6 UDP/53 query that the earlier fixtures could only
    /// reach with a broken checksum, so the checksum check, not the rule under test, absorbed them:
    /// - an IPv6 Payload Length of 0 (etherparse's jumbogram reading takes the rest of the slice;
    ///   gVisor `header/parse.IPv6` caps the packet at the 40-byte header, so Go serves nothing);
    /// - a UDP length of 0 under a right checksum (gVisor `header.UDPValid` drops a length under 8);
    /// - a zero UDP checksum over bytes whose sum would pass with it (RFC 8200 §8.1).
    #[tokio::test]
    async fn ipv6_service_ip_length_and_zero_checksum_rules_hold_under_a_right_checksum() {
        use super::{ServiceIpPacket, classify_service_ip};

        let view = build_dns_view(&test_env(None), &dns_update(vec![]), None, true);
        let client_ip: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
        let query = build_query(0x600c, &["nope", "user", "ts", "net"]);
        let udp6 = {
            let mut out = Vec::new();
            etherparse::PacketBuilder::ipv6(client_ip.octets(), MAGIC_DNS_IP_V6.octets(), 64)
                .udp(34567, 53)
                .write(&mut out, &query)
                .unwrap();
            out
        };
        assert!(
            matches!(plan_intercept(&view, &udp6), Intercept::Reply { .. }),
            "the fixture is answered"
        );
        let absorbed = |pkt: &[u8], what: &str| {
            assert!(
                ipv6_l4_checksum_ok(pkt, 17) || pkt[4..6] == [0, 0],
                "{what}: the fixture keeps a right UDP checksum"
            );
            assert!(
                matches!(
                    classify_service_ip(pkt),
                    ServiceIpPacket::Absorbed { reset: None }
                ),
                "{what}: absorbed unanswered"
            );
        };

        // IPv6 Payload Length 0 (bytes 4..6). The pseudo-header length is the segment's own, so
        // the UDP checksum is still right.
        let mut jumbo = udp6.clone();
        jumbo[4..6].copy_from_slice(&[0, 0]);
        absorbed(&jumbo, "IPv6 payload length 0, UDP/53");
        let mut jumbo_tcp = service_probe(IpAddr::V6(MAGIC_DNS_IP_V6), true, 53);
        jumbo_tcp[4..6].copy_from_slice(&[0, 0]);
        absorbed(&jumbo_tcp, "IPv6 payload length 0, TCP/53");

        // UDP length 0 (bytes 44..46) with the checksum resealed over it.
        let mut zero_len = udp6.clone();
        zero_len[44..46].copy_from_slice(&[0, 0]);
        reseal_ipv6_udp_checksum(&mut zero_len);
        absorbed(&zero_len, "UDP length 0");

        // A zero checksum the sum accepts: choose the DNS id (bytes 48..50) so the sum over the
        // packet with checksum 0 is `0xFFFF`. The same bytes with `0xFFFF`, the form RFC 768 sends
        // a computed zero in, are answered, so only the zero rule absorbs the first.
        let mut zero_csum = udp6.clone();
        zero_csum[46..48].copy_from_slice(&[0, 0]);
        let id = (0..=u16::MAX)
            .find(|id| {
                zero_csum[48..50].copy_from_slice(&id.to_be_bytes());
                ipv6_l4_checksum_ok(&zero_csum, 17)
            })
            .expect("some DNS id makes the zero checksum sum right");
        zero_csum[48..50].copy_from_slice(&id.to_be_bytes());
        absorbed(&zero_csum, "UDP checksum 0");
        let mut all_ones = zero_csum.clone();
        all_ones[46..48].copy_from_slice(&[0xFF, 0xFF]);
        assert!(
            matches!(classify_service_ip(&all_ones), ServiceIpPacket::DnsQuery(_)),
            "the same query with checksum 0xFFFF is served"
        );
    }

    /// An IPv6 UDP DNS response above 65,527 bytes (IPv6 65,535-byte payload limit minus 8-byte UDP
    /// header) falls back to a short `TC`-marked reply so the stub resolver retries over TCP.
    #[test]
    fn ipv6_dns_reply_too_large_for_udp_is_sent_truncated() {
        let client: SocketAddr = "[fd7a:115c:a1e0::1]:34567".parse().unwrap();
        let query = build_query(0x5252, &["big", "example", "com"]);
        let question = &query[12..];
        let response_of_len = |len: usize| {
            let mut resp = query.clone();
            resp[2] |= 0x80;
            resp[6..8].copy_from_slice(&1u16.to_be_bytes());
            resp.resize(len, 0xCD);
            resp
        };
        let udp_payload = |pkt: &[u8]| {
            assert!(ipv6_l4_checksum_ok(pkt, 17), "valid IPv6 UDP checksum");
            let sliced = etherparse::SlicedPacket::from_ip(pkt).expect("reply parses");
            let Some(etherparse::TransportSlice::Udp(udp)) = sliced.transport else {
                panic!("reply is UDP");
            };
            assert_eq!(udp.source_port(), MAGIC_DNS_PORT);
            assert_eq!(udp.destination_port(), client.port());
            udp.payload().to_vec()
        };

        let fits = response_of_len(65_527);
        let pkt = super::dns_reply_packet(client, &fits).expect("65,527 bytes fits IPv6 UDP");
        assert_eq!(udp_payload(&pkt), fits);

        let too_big = response_of_len(65_528);
        let pkt = super::dns_reply_packet(client, &too_big).expect("truncated fallback builds");
        let short = udp_payload(&pkt);
        assert_eq!(short[0..2], query[0..2]);
        assert_ne!(short[2] & 0x80, 0, "QR");
        assert_ne!(short[2] & 0x02, 0, "TC");
        assert_eq!(&short[12..], question);

        let max = response_of_len(usize::from(u16::MAX));
        let pkt = super::dns_reply_packet(client, &max).expect("65,535-byte fallback builds");
        assert_eq!(udp_payload(&pkt).len(), 12 + question.len());
    }

    /// End to end over the real service netstack over IPv6: a TCP client opens
    /// `[fd7a:115c:a1e0::53]:53`, sends a RFC 1035 §4.2.2 length-prefixed query, and gets a valid
    /// length-prefixed authoritative answer back, with every emitted packet carrying a valid IPv6
    /// TCP checksum (Go v1.106.0 `wgengine/netstack/netstack.go:1741-1749`,
    /// `net/dns/manager.go:715-821`). Also checks an IPv4 client on the same dual-stack service
    /// netstack for IPv4 regression.
    #[tokio::test]
    async fn service_netstack_answers_a_dns_query_over_ipv6_tcp() {
        use netstack::{CreateSocket, HasChannel, netcore::NetstackControl};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let client_v6: SocketAddrV6 = "[fd7a:115c:a1e0::1]:44322".parse().unwrap();
        let client_v4: SocketAddrV4 = "100.64.0.1:44323".parse().unwrap();

        let mut joinset = tokio::task::JoinSet::new();

        let mut peer = exit_peer("peer", "100.64.0.9", 1080);
        peer.tailnet = Some("user.ts.net".to_owned());
        let view = build_dns_view(
            &test_env(None),
            &dns_update(vec![]),
            Some(peer_db_with(&peer)),
            true,
        );
        let (_view_tx, view_rx) = watch::channel(Arc::new(view));

        let (unused_stack, _unused_pipe) = netstack::piped(netstack::netcore::Config::default());
        let forward_channel = unused_stack.command_channel().into();

        let (service_tx, mut service_rx) =
            spawn_dns_tcp_netstack(&mut joinset, 1280, view_rx, forward_channel).await;

        let (mut client_stack, mut client_pipe) = netstack::piped(netstack::netcore::Config {
            mtu: 1280,
            ..Default::default()
        });
        let client_channel = client_stack.command_channel();
        joinset.spawn(async move { client_stack.run_tokio().await });
        client_channel
            .set_ips([
                core::net::IpAddr::V6(*client_v6.ip()),
                core::net::IpAddr::V4(*client_v4.ip()),
            ])
            .await
            .expect("client netstack takes both addresses");

        let v6_checked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bad_checksum = Arc::new(tokio::sync::Notify::new());
        let (checked, bad_seen) = (v6_checked.clone(), bad_checksum.clone());
        let client_out = client_pipe.tx.clone();
        joinset.spawn(async move {
            while let Some(buf) = service_rx.recv_async().await {
                let pkt = buf.to_vec();
                let ok = match pkt.first().map(|b| b >> 4) {
                    Some(6) => {
                        checked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        ipv6_l4_checksum_ok(&pkt, 6)
                    }
                    Some(4) => ipv4_tcp_checksums_ok(&pkt),
                    _ => false,
                };
                if !ok {
                    bad_seen.notify_one();
                    continue;
                }
                client_out.send_async(&pkt).await;
            }
        });
        joinset.spawn(async move {
            while let Some(pkt) = client_pipe.rx.recv_async().await {
                service_tx.send_async(&pkt).await;
            }
        });

        let query = build_query(0x8888, &["peer", "user", "ts", "net"]);
        let run_exchange = |local: SocketAddr, remote: SocketAddr| {
            let client_channel = client_channel.clone();
            let query = query.clone();
            async move {
                let mut stream = client_channel
                    .tcp_connect(local, remote)
                    .await
                    .expect("service netstack completes TCP handshake");
                let len = u16::try_from(query.len()).unwrap();
                stream.write_all(&len.to_be_bytes()).await.unwrap();
                stream.write_all(&query).await.unwrap();
                let mut len_buf = [0u8; 2];
                stream.read_exact(&mut len_buf).await.unwrap();
                let mut answer = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
                stream.read_exact(&mut answer).await.unwrap();
                answer
            }
        };

        let exchange = async {
            let ans_v6 = run_exchange(
                SocketAddr::V6(client_v6),
                SocketAddr::V6(SocketAddrV6::new(MAGIC_DNS_IP_V6, MAGIC_DNS_PORT, 0, 0)),
            )
            .await;
            let ans_v4 = run_exchange(
                SocketAddr::V4(client_v4),
                SocketAddr::V4(SocketAddrV4::new(MAGIC_DNS_IP, MAGIC_DNS_PORT)),
            )
            .await;
            (ans_v6, ans_v4)
        };

        let (ans_v6, ans_v4) = tokio::select! {
            () = bad_checksum.notified() => panic!(
                "the service netstack sent a packet with a bad IPv4/IPv6 TCP checksum"
            ),
            res = tokio::time::timeout(std::time::Duration::from_secs(10), exchange) => {
                res.expect("IPv6 and IPv4 TCP DNS exchanges complete within 10 s")
            }
        };

        for (label, answer) in [("IPv6", ans_v6), ("IPv4", ans_v4)] {
            assert_eq!(answer[0..2], query[0..2], "{label}: transaction id echoed");
            assert_eq!(answer[3] & 0x0F, 0, "{label}: NOERROR");
            assert_eq!(
                u16::from_be_bytes([answer[6], answer[7]]),
                1,
                "{label}: 1 answer"
            );
            assert_eq!(
                &answer[answer.len() - 4..],
                &[100, 64, 0, 9],
                "{label}: A record for peer.user.ts.net"
            );
        }
        assert!(
            v6_checked.load(std::sync::atomic::Ordering::SeqCst) > 0,
            "at least one IPv6 TCP packet from the service netstack was checksum-verified"
        );
    }

    /// Go checks an IPv6 UDP checksum over the whole IPv6 payload, with that span as the
    /// pseudo-header length, not over the UDP Length (`wgengine/netstack/gro/gro.go:92-98`), and
    /// gVisor skips its own check after that (`pkg/tcpip/stack/nic.go:904`) before
    /// `header/parse.UDP` trims the datagram to its UDP Length. So with bytes after the datagram
    /// inside the IPv6 payload, a checksum computed over the UDP Length alone is dropped, and one
    /// computed over the whole payload is served, with the DNS message cut at the UDP Length.
    #[tokio::test]
    async fn ipv6_udp_checksum_covers_the_whole_ipv6_payload_as_go_does() {
        use super::{ServiceIpPacket, classify_service_ip};

        let view = build_dns_view(&test_env(None), &dns_update(vec![]), None, true);
        let client_ip: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
        let query = build_query(0x6011, &["nope", "user", "ts", "net"]);
        let udp6 = {
            let mut out = Vec::new();
            etherparse::PacketBuilder::ipv6(client_ip.octets(), MAGIC_DNS_IP_V6.octets(), 64)
                .udp(34568, 53)
                .write(&mut out, &query)
                .unwrap();
            out
        };
        let orig_ip_plen = u16::from_be_bytes([udp6[4], udp6[5]]);
        let trailing = [0xDE, 0xAD, 0xBE, 0xEF];

        // Case 1: checksum computed over the UDP Length only, then 4 bytes after the datagram
        // inside the IPv6 Payload Length. Go's sum covers those bytes and fails: absorbed.
        let mut padded_udp_len_sum = udp6.clone();
        padded_udp_len_sum.extend_from_slice(&trailing);
        padded_udp_len_sum[4..6].copy_from_slice(&(orig_ip_plen + 4).to_be_bytes());
        assert!(
            !ipv6_l4_checksum_ok(&padded_udp_len_sum, 17),
            "fixture does not sum right over the whole IPv6 payload"
        );
        assert!(
            matches!(
                classify_service_ip(&padded_udp_len_sum),
                ServiceIpPacket::Absorbed { reset: None }
            ),
            "a checksum over the UDP Length alone fails Go's whole-payload sum"
        );

        // Case 2: the same packet with its checksum computed over the whole IPv6 payload. Go
        // accepts it and gVisor trims it to the UDP Length: the query is answered, and the DNS
        // message excludes the trailing bytes.
        let mut padded_whole_sum = padded_udp_len_sum.clone();
        reseal_ipv6_udp_checksum(&mut padded_whole_sum);
        assert!(
            ipv6_l4_checksum_ok(&padded_whole_sum, 17),
            "fixture sums to 0xFFFF over the whole IPv6 payload"
        );
        match classify_service_ip(&padded_whole_sum) {
            ServiceIpPacket::DnsQuery(q) => assert_eq!(q.dns_payload, query.as_slice()),
            _ => panic!("a checksum over the whole IPv6 payload passes, as in Go"),
        }
        assert!(
            matches!(
                plan_intercept(&view, &padded_whole_sum),
                Intercept::Reply { .. }
            ),
            "the query is answered"
        );

        // Case 3: IPv6 TCP continues to validate the full upper-layer payload.
        let tcp6 = service_probe(IpAddr::V6(MAGIC_DNS_IP_V6), true, 53);
        assert!(
            matches!(classify_service_ip(&tcp6), ServiceIpPacket::DnsStream),
            "valid IPv6 TCP/53 still classifies as DnsStream"
        );
        let mut bad_tcp6 = tcp6;
        bad_tcp6[56] ^= 0x01;
        assert!(
            matches!(
                classify_service_ip(&bad_tcp6),
                ServiceIpPacket::Absorbed { reset: None }
            ),
            "corrupt IPv6 TCP/53 is still absorbed"
        );
    }

    /// Wrap a plain IPv6 packet (no extension headers) in an 8-byte IPv6 Fragment header with the
    /// given fragment offset (13-bit, in 8-byte units), `more_fragments` flag, and identification.
    fn wrap_ipv6_fragment(
        pkt: &[u8],
        frag_offset: u16,
        more_fragments: bool,
        ident: u32,
    ) -> Vec<u8> {
        let orig_next_hdr = pkt[6];
        let orig_plen = u16::from_be_bytes([pkt[4], pkt[5]]);
        let mut out = Vec::with_capacity(pkt.len() + 8);
        out.extend_from_slice(&pkt[..40]);
        out[4..6].copy_from_slice(&(orig_plen + 8).to_be_bytes());
        out[6] = etherparse::IpNumber::IPV6_FRAGMENTATION_HEADER.0;
        let off_m = (frag_offset << 3) | u16::from(more_fragments);
        out.push(orig_next_hdr);
        out.push(0);
        out.extend_from_slice(&off_m.to_be_bytes());
        out.extend_from_slice(&ident.to_be_bytes());
        out.extend_from_slice(&pkt[40..]);
        out
    }

    /// An IPv6 TCP/53 SYN behind an atomic Fragment header (offset 0, M=0, RFC 6946 / RFC 8200
    /// §4.5) classifies as `DnsStream` and must complete a TCP handshake and DNS exchange through
    /// the service netstack just like an unfragmented packet. Non-atomic fragments (M=1 or
    /// offset > 0) must NOT be normalized and must remain absorbed (not `DnsStream`).
    #[tokio::test]
    async fn service_netstack_handles_ipv6_tcp_dns_with_and_without_atomic_fragment() {
        use super::{ServiceIpPacket, classify_service_ip, normalize_ipv6_service_segment};
        use netstack::{CreateSocket, HasChannel, netcore::NetstackControl};
        use std::borrow::Cow;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Unit checks on non-atomic fragments vs atomic fragment (including behind Hop-by-Hop).
        let syn = service_probe(IpAddr::V6(MAGIC_DNS_IP_V6), true, 53);
        let atomic_syn = wrap_ipv6_fragment(&syn, 0, false, 0x1122_3344);
        assert!(
            matches!(classify_service_ip(&atomic_syn), ServiceIpPacket::DnsStream),
            "atomic Fragment TCP/53 SYN classifies as DnsStream"
        );
        let norm = normalize_ipv6_service_segment(&atomic_syn);
        assert!(
            matches!(norm, Cow::Owned(_)),
            "atomic Fragment header is stripped"
        );
        assert_eq!(norm.as_ref(), syn.as_slice());

        // Hop-by-Hop (next=44) -> atomic Fragment (next=6) -> TCP: only the Fragment header is stripped.
        let mut hbh_atomic = Vec::with_capacity(syn.len() + 16);
        let orig_plen = u16::from_be_bytes([syn[4], syn[5]]);
        hbh_atomic.extend_from_slice(&syn[..40]);
        hbh_atomic[4..6].copy_from_slice(&(orig_plen + 16).to_be_bytes());
        hbh_atomic[6] = etherparse::IpNumber::IPV6_HEADER_HOP_BY_HOP.0;
        // 8-byte Hop-by-Hop header with PadN(4) and next_header = Fragment (44).
        hbh_atomic.extend_from_slice(&[
            etherparse::IpNumber::IPV6_FRAGMENTATION_HEADER.0,
            0,
            1,
            4,
            0,
            0,
            0,
            0,
        ]);
        // 8-byte atomic Fragment header with next_header = TCP (6).
        hbh_atomic.extend_from_slice(&[etherparse::IpNumber::TCP.0, 0, 0, 0, 0, 0, 0, 1]);
        hbh_atomic.extend_from_slice(&syn[40..]);
        let norm_hbh = normalize_ipv6_service_segment(&hbh_atomic);
        assert!(matches!(norm_hbh, Cow::Owned(_)));
        assert_eq!(norm_hbh[6], etherparse::IpNumber::IPV6_HEADER_HOP_BY_HOP.0);
        assert_eq!(
            u16::from_be_bytes([norm_hbh[4], norm_hbh[5]]),
            orig_plen + 8
        );
        assert_eq!(norm_hbh[40], etherparse::IpNumber::TCP.0);
        assert_eq!(&norm_hbh[48..], &syn[40..]);

        // Non-atomic fragments (M=1, or offset > 0) must NOT be normalized and must stay absorbed.
        let first_frag = wrap_ipv6_fragment(&syn, 0, true, 0x5566_7788);
        let later_frag = wrap_ipv6_fragment(&syn, 1, false, 0x5566_7788);
        for (label, pkt) in [
            ("more-fragments (M=1)", first_frag),
            ("offset > 0", later_frag),
        ] {
            assert!(
                matches!(
                    classify_service_ip(&pkt),
                    ServiceIpPacket::Absorbed { reset: None }
                ),
                "{label}: non-atomic fragment must be absorbed, not DnsStream"
            );
            let unchanged = normalize_ipv6_service_segment(&pkt);
            assert!(
                matches!(unchanged, Cow::Borrowed(_)),
                "{label}: non-atomic fragment must not be normalized"
            );
            assert_eq!(unchanged.as_ref(), pkt.as_slice());
        }

        // 2. End-to-end TCP/53 handshake + DNS query through classifier and service netstack,
        // both without and with an atomic Fragment header on every client->service segment.
        let client_plain: SocketAddrV6 = "[fd7a:115c:a1e0::1]:45101".parse().unwrap();
        let client_atomic: SocketAddrV6 = "[fd7a:115c:a1e0::1]:45102".parse().unwrap();
        let mut joinset = tokio::task::JoinSet::new();

        let mut peer = exit_peer("peer", "100.64.0.9", 1080);
        peer.tailnet = Some("user.ts.net".to_owned());
        let view = Arc::new(build_dns_view(
            &test_env(None),
            &dns_update(vec![]),
            Some(peer_db_with(&peer)),
            true,
        ));
        let (_view_tx, view_rx) = watch::channel(view.clone());

        let (unused_stack, _unused_pipe) = netstack::piped(netstack::netcore::Config::default());
        let forward_channel = unused_stack.command_channel().into();

        let (service_tx, mut service_rx) =
            spawn_dns_tcp_netstack(&mut joinset, 1280, view_rx, forward_channel).await;

        let (mut client_stack, mut client_pipe) = netstack::piped(netstack::netcore::Config {
            mtu: 1280,
            ..Default::default()
        });
        let client_channel = client_stack.command_channel();
        joinset.spawn(async move { client_stack.run_tokio().await });
        client_channel
            .set_ips([core::net::IpAddr::V6(*client_plain.ip())])
            .await
            .expect("client netstack takes IPv6 address");

        let wrap_atomic = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let wrap_atomic_tx = wrap_atomic.clone();
        let client_out = client_pipe.tx.clone();
        joinset.spawn(async move {
            while let Some(buf) = service_rx.recv_async().await {
                client_out.send_async(&buf).await;
            }
        });
        let view_for_pump = view.clone();
        joinset.spawn(async move {
            let mut ident = 1u32;
            while let Some(pkt) = client_pipe.rx.recv_async().await {
                let wire = if wrap_atomic_tx.load(std::sync::atomic::Ordering::SeqCst) {
                    ident = ident.wrapping_add(1);
                    wrap_ipv6_fragment(&pkt, 0, false, ident)
                } else {
                    pkt.to_vec()
                };
                assert!(
                    matches!(plan_intercept(&view_for_pump, &wire), Intercept::DnsStream),
                    "client TCP/53 segment must classify as DnsStream"
                );
                let injected = normalize_ipv6_service_segment(&wire);
                service_tx.send_async(&injected).await;
            }
        });

        let query = build_query(0x9999, &["peer", "user", "ts", "net"]);
        let run_exchange = |local: SocketAddrV6| {
            let client_channel = client_channel.clone();
            let query = query.clone();
            async move {
                let mut stream = client_channel
                    .tcp_connect(
                        SocketAddr::V6(local),
                        SocketAddr::V6(SocketAddrV6::new(MAGIC_DNS_IP_V6, MAGIC_DNS_PORT, 0, 0)),
                    )
                    .await
                    .expect("TCP/53 handshake completes");
                let len = u16::try_from(query.len()).unwrap();
                stream.write_all(&len.to_be_bytes()).await.unwrap();
                stream.write_all(&query).await.unwrap();
                let mut len_buf = [0u8; 2];
                stream.read_exact(&mut len_buf).await.unwrap();
                let mut answer = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
                stream.read_exact(&mut answer).await.unwrap();
                answer
            }
        };

        // Without atomic Fragment header:
        wrap_atomic.store(false, std::sync::atomic::Ordering::SeqCst);
        let ans_plain = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            run_exchange(client_plain),
        )
        .await
        .expect("plain IPv6 TCP/53 exchange completes");
        assert_eq!(&ans_plain[ans_plain.len() - 4..], &[100, 64, 0, 9]);

        // With atomic Fragment header:
        wrap_atomic.store(true, std::sync::atomic::Ordering::SeqCst);
        let ans_atomic = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            run_exchange(client_atomic),
        )
        .await
        .expect("atomic-fragment IPv6 TCP/53 exchange completes");
        assert_eq!(&ans_atomic[ans_atomic.len() - 4..], &[100, 64, 0, 9]);
    }

    /// Wrap a plain IPv6 packet (no extension headers) in a Destination Options header carrying
    /// `options` (padded by the caller to make the header a multiple of 8 bytes).
    fn wrap_ipv6_dest_opts(pkt: &[u8], options: &[u8]) -> Vec<u8> {
        assert_eq!((2 + options.len()) % 8, 0);
        let orig_plen = u16::from_be_bytes([pkt[4], pkt[5]]);
        let ext_len = u16::try_from(2 + options.len()).unwrap();
        let mut out = Vec::with_capacity(pkt.len() + usize::from(ext_len));
        out.extend_from_slice(&pkt[..40]);
        out[4..6].copy_from_slice(&(orig_plen + ext_len).to_be_bytes());
        out[6] = etherparse::IpNumber::IPV6_DESTINATION_OPTIONS.0;
        out.push(pkt[6]);
        out.push(u8::try_from(usize::from(ext_len) / 8 - 1).unwrap());
        out.extend_from_slice(options);
        out.extend_from_slice(&pkt[40..]);
        out
    }

    /// A TCP/53 segment to the IPv6 service address behind a Destination Options header whose
    /// options may all be skipped (Pad1, PadN, an unknown type with action bits `00`) reaches the
    /// service netstack without the header, as gVisor skips such options (RFC 8200 §4.2), and the
    /// DNS exchange completes. A header with an option that must not be skipped stays in place.
    #[tokio::test]
    async fn service_netstack_handles_ipv6_tcp_dns_behind_skippable_destination_options() {
        use super::{ServiceIpPacket, classify_service_ip, normalize_ipv6_service_segment};
        use netstack::{CreateSocket, HasChannel, netcore::NetstackControl};
        use std::borrow::Cow;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Pad1, PadN(1), an unknown skip-type option (0x1e, 1 byte of data): 6 option bytes.
        const SKIPPABLE: [u8; 6] = [0, 1, 1, 0, 0x1e, 0];
        let syn = service_probe(IpAddr::V6(MAGIC_DNS_IP_V6), true, 53);
        let wrapped = wrap_ipv6_dest_opts(&syn, &SKIPPABLE);
        assert!(matches!(
            classify_service_ip(&wrapped),
            ServiceIpPacket::DnsStream
        ));
        let norm = normalize_ipv6_service_segment(&wrapped);
        assert!(matches!(norm, Cow::Owned(_)));
        assert_eq!(norm.as_ref(), syn.as_slice());

        // An unknown option with action bits `10` (discard, send Parameter Problem) or a malformed
        // option area must not be skipped: the packet is left as it is.
        for options in [[0x9e, 0, 1, 2, 0, 0], [1, 9, 0, 0, 0, 0]] {
            let pkt = wrap_ipv6_dest_opts(&syn, &options);
            let unchanged = normalize_ipv6_service_segment(&pkt);
            assert!(matches!(unchanged, Cow::Borrowed(_)), "{options:?}");
        }

        // End to end: every client segment carries the skippable header.
        let client: SocketAddrV6 = "[fd7a:115c:a1e0::1]:45201".parse().unwrap();
        let mut joinset = tokio::task::JoinSet::new();
        let mut peer = exit_peer("peer", "100.64.0.9", 1080);
        peer.tailnet = Some("user.ts.net".to_owned());
        let view = Arc::new(build_dns_view(
            &test_env(None),
            &dns_update(vec![]),
            Some(peer_db_with(&peer)),
            true,
        ));
        let (_view_tx, view_rx) = watch::channel(view.clone());
        let (unused_stack, _unused_pipe) = netstack::piped(netstack::netcore::Config::default());
        let (service_tx, mut service_rx) = spawn_dns_tcp_netstack(
            &mut joinset,
            1280,
            view_rx,
            unused_stack.command_channel().into(),
        )
        .await;
        let (mut client_stack, mut client_pipe) = netstack::piped(netstack::netcore::Config {
            mtu: 1280,
            ..Default::default()
        });
        let client_channel = client_stack.command_channel();
        joinset.spawn(async move { client_stack.run_tokio().await });
        client_channel
            .set_ips([core::net::IpAddr::V6(*client.ip())])
            .await
            .expect("client netstack takes IPv6 address");
        let client_out = client_pipe.tx.clone();
        joinset.spawn(async move {
            while let Some(buf) = service_rx.recv_async().await {
                client_out.send_async(&buf).await;
            }
        });
        joinset.spawn(async move {
            while let Some(pkt) = client_pipe.rx.recv_async().await {
                let wire = wrap_ipv6_dest_opts(&pkt, &SKIPPABLE);
                assert!(matches!(plan_intercept(&view, &wire), Intercept::DnsStream));
                service_tx
                    .send_async(&normalize_ipv6_service_segment(&wire))
                    .await;
            }
        });

        let query = build_query(0x9998, &["peer", "user", "ts", "net"]);
        let answer = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut stream = client_channel
                .tcp_connect(
                    SocketAddr::V6(client),
                    SocketAddr::V6(SocketAddrV6::new(MAGIC_DNS_IP_V6, MAGIC_DNS_PORT, 0, 0)),
                )
                .await
                .expect("TCP/53 handshake completes");
            let len = u16::try_from(query.len()).unwrap();
            stream.write_all(&len.to_be_bytes()).await.unwrap();
            stream.write_all(&query).await.unwrap();
            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf).await.unwrap();
            let mut answer = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
            stream.read_exact(&mut answer).await.unwrap();
            answer
        })
        .await
        .expect("IPv6 TCP/53 exchange behind Destination Options completes");
        assert_eq!(&answer[answer.len() - 4..], &[100, 64, 0, 9]);
        joinset.abort_all();
    }

    /// A UDP length of zero on a quad-100 query is absorbed unanswered. Etherparse reads it as
    /// "use the rest of the buffer", so without the check an otherwise ordinary query would be
    /// answered; Go's netstack drops a UDP length under 8 (gVisor `header/parse.UDP`).
    #[tokio::test]
    async fn quad100_udp_length_zero_is_absorbed_unanswered() {
        use super::{ServiceIpPacket, classify_service_ip};

        let view = build_dns_view(&test_env(None), &dns_update(vec![]), None, false);
        let query = build_query(0x600a, &["nope", "user", "ts", "net"]);
        let udp4 = {
            let b = etherparse::PacketBuilder::ipv4([100, 64, 0, 7], MAGIC_DNS_IP.octets(), 64)
                .udp(34567, 53);
            let mut out = Vec::new();
            b.write(&mut out, &query).unwrap();
            out
        };
        assert!(
            matches!(plan_intercept(&view, &udp4), Intercept::Reply { .. }),
            "the fixture is answered"
        );
        // UDP length (bytes 24..26) zeroed, with no UDP checksum (allowed over IPv4).
        let mut zero = udp4;
        zero[24..26].copy_from_slice(&[0, 0]);
        zero[26..28].copy_from_slice(&[0, 0]);
        assert!(matches!(
            classify_service_ip(&zero),
            ServiceIpPacket::Absorbed { reset: None }
        ));
        assert!(matches!(
            plan_intercept(&view, &zero),
            Intercept::Absorbed { reset: None }
        ));
    }

    /// An ICMP echo request to `100.100.100.100`, or an ICMPv6 echo request to
    /// `fd7a:115c:a1e0::53`, is answered in the pump with an echo reply and never forwarded, as
    /// Go's TUN wrapper answers both (`filterPacketOutboundToWireGuard`, net/tstun/wrap.go). The
    /// reply goes from the service IP back to the sender, keeps the identifier, sequence number and
    /// payload, carries valid checksums, and flips the request's IPv4 identification or IPv6 flow
    /// label as Go's `ToResponse` does. A request with a nonzero code is not an echo request in Go
    /// (`IsEchoRequest`) and is absorbed silently. A request with a bad IPv4 header checksum is
    /// still answered, because Go answers before netstack's checksum check.
    #[tokio::test]
    async fn service_ips_answer_icmp_echo() {
        use etherparse::{Icmpv4Type, Icmpv6Type, NetSlice, SlicedPacket, TransportSlice};

        let view = build_dns_view(&test_env(None), &dns_update(vec![]), None, false);
        let payload = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let v4_client = [100, 64, 0, 7];
        let v6_client: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();

        // IPv4: identification 0x1234, ID 0xbeef, sequence 7.
        let mut req4 = Vec::new();
        let mut ip4 = etherparse::Ipv4Header::new(
            0,
            64,
            etherparse::IpNumber::ICMP,
            v4_client,
            MAGIC_DNS_IP.octets(),
        )
        .unwrap();
        ip4.identification = 0x1234;
        etherparse::PacketBuilder::ip(etherparse::IpHeaders::Ipv4(ip4, Default::default()))
            .icmpv4_echo_request(0xbeef, 7)
            .write(&mut req4, payload)
            .unwrap();
        let Intercept::EchoReply(reply4) = plan_intercept(&view, &req4) else {
            panic!("an echo request to quad-100 is answered");
        };
        let sliced = SlicedPacket::from_ip(&reply4).expect("the reply parses");
        let (Some(NetSlice::Ipv4(ip)), Some(TransportSlice::Icmpv4(icmp))) =
            (&sliced.net, &sliced.transport)
        else {
            panic!("the reply is ICMP over IPv4");
        };
        assert_eq!(ip.header().source(), MAGIC_DNS_IP.octets());
        assert_eq!(ip.header().destination(), v4_client);
        assert_eq!(ip.header().identification(), !0x1234);
        assert_eq!(ip.header().ttl(), 64);
        assert_eq!(
            ones_complement_sum(&reply4[..20]),
            0xFFFF,
            "IPv4 header checksum"
        );
        assert_eq!(
            ones_complement_sum(&reply4[20..]),
            0xFFFF,
            "ICMP checksum over the whole message"
        );
        match icmp.icmp_type() {
            Icmpv4Type::EchoReply(echo) => {
                assert_eq!((echo.id, echo.seq), (0xbeef, 7));
            }
            other => panic!("expected an echo reply, got {other:?}"),
        }
        assert_eq!(icmp.payload(), payload);

        // Go answers in its TUN wrapper, before netstack, and checks no checksum on the way. So a
        // request whose IPv4 header checksum is wrong is still answered.
        let mut bad_header = req4.clone();
        bad_header[10] ^= 0x01;
        assert_ne!(ones_complement_sum(&bad_header[..20]), 0xFFFF);
        assert!(
            matches!(plan_intercept(&view, &bad_header), Intercept::EchoReply(_)),
            "an echo request with a bad IPv4 header checksum is answered, as in Go"
        );

        // IPv6: flow label 0x12345, ID 0xcafe, sequence 9.
        let mut req6 = Vec::new();
        let ip6 = etherparse::Ipv6Header {
            traffic_class: 0,
            flow_label: etherparse::Ipv6FlowLabel::try_new(0x12345).unwrap(),
            payload_length: 0,
            next_header: etherparse::IpNumber::IPV6_ICMP,
            hop_limit: 64,
            source: v6_client.octets(),
            destination: MAGIC_DNS_IP_V6.octets(),
        };
        etherparse::PacketBuilder::ip(etherparse::IpHeaders::Ipv6(ip6, Default::default()))
            .icmpv6_echo_request(0xcafe, 9)
            .write(&mut req6, payload)
            .unwrap();
        for enable_ipv6 in [false, true] {
            let view = build_dns_view(&test_env(None), &dns_update(vec![]), None, enable_ipv6);
            let Intercept::EchoReply(reply6) = plan_intercept(&view, &req6) else {
                panic!("an echo request to fd7a:115c:a1e0::53 is answered (ipv6 {enable_ipv6})");
            };
            let sliced = SlicedPacket::from_ip(&reply6).expect("the reply parses");
            let (Some(NetSlice::Ipv6(ip)), Some(TransportSlice::Icmpv6(icmp))) =
                (&sliced.net, &sliced.transport)
            else {
                panic!("the reply is ICMPv6 over IPv6");
            };
            assert_eq!(ip.header().source(), MAGIC_DNS_IP_V6.octets());
            assert_eq!(ip.header().destination(), v6_client.octets());
            assert_eq!(ip.header().flow_label().value(), !0x12345 & 0x000F_FFFF);
            assert_eq!(ip.header().hop_limit(), 64);
            assert!(
                icmp.is_checksum_valid(ip.header().source(), ip.header().destination()),
                "ICMPv6 checksum"
            );
            match icmp.icmp_type() {
                Icmpv6Type::EchoReply(echo) => {
                    assert_eq!((echo.id, echo.seq), (0xcafe, 9));
                }
                other => panic!("expected an echo reply, got {other:?}"),
            }
            assert_eq!(icmp.payload(), payload);
        }

        // A nonzero code is not an echo request. The ICMP checksum covers the code, so this
        // request carries a stale one; Go does not check it on this path, and neither do we.
        for (mut req, code_at, what) in [(req4, 21, "IPv4"), (req6, 41, "IPv6")] {
            req[code_at] = 1;
            assert!(
                matches!(
                    plan_intercept(&view, &req),
                    Intercept::Absorbed { reset: None }
                ),
                "{what}: an echo request with code 1 is absorbed silently"
            );
        }

        // An echo request to any other address is not the pump's business.
        let elsewhere = {
            let b = etherparse::PacketBuilder::ipv4(v4_client, [192, 0, 2, 10], 64)
                .icmpv4_echo_request(1, 1);
            let mut out = Vec::new();
            b.write(&mut out, payload).unwrap();
            out
        };
        assert!(matches!(
            plan_intercept(&view, &elsewhere),
            Intercept::NotIntercepted
        ));
    }

    /// Go v1.106.0 `net/dns/config.go:79-94`: the OS gets both MagicDNS addresses, unless control
    /// asks for IPv4 alone. A node without an IPv6 address registers only the IPv4 one.
    #[test]
    fn ipv6_magic_dns_is_registered_unless_control_says_ipv4_only() {
        let mut node = fixture_node();
        node.tailnet_address.ipv6 = "fd7a:115c:a1e0::1/128".parse().unwrap();
        assert!(super::registers_ipv6_magic_dns(&node));
        let mut v4_only = node.clone();
        v4_only.tailnet_address.ipv6 = "::/128".parse().unwrap();
        assert!(!super::registers_ipv6_magic_dns(&v4_only));
        let attr = "force-register-magicdns-ipv4-only".to_owned();
        node.cap_map.insert(attr, vec![]);
        assert!(!super::registers_ipv6_magic_dns(&node));
    }

    /// On an OS that sends the host's traffic for its own tailnet IP into the TUN, every such
    /// packet goes back to the host; elsewhere, and for any other address, it goes to the overlay.
    /// Go v1.106.0 `wgengine/userspace.go:654-672`.
    #[tokio::test]
    async fn traffic_to_the_nodes_own_ip_returns_to_the_host() {
        let view = build_dns_view(&test_env(None), &dns_update(vec![]), None, true);
        let node = &view.self_node.as_ref().unwrap().tailnet_address;
        let own = Some(node.ipv4.addr());
        for tcp in [false, true] {
            let pkt = service_probe(node.ipv4.addr().into(), tcp, 80);
            assert!(
                matches!(plan_outbound(&view, &pkt, own), Intercept::ToSelf),
                "tcp {tcp}"
            );
            assert!(
                matches!(plan_outbound(&view, &pkt, None), Intercept::NotIntercepted),
                "tcp {tcp}: this OS delivers it itself"
            );
        }
        let pkt = service_probe(node.ipv6.addr().into(), true, 80);
        assert!(matches!(plan_outbound(&view, &pkt, own), Intercept::ToSelf));
        assert!(matches!(
            plan_outbound(&view, &pkt, None),
            Intercept::NotIntercepted
        ));
        for dst in [
            "100.64.0.99".parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            "::".parse().unwrap(),
        ] {
            let pkt = service_probe(dst, true, 80);
            assert!(
                matches!(plan_outbound(&view, &pkt, own), Intercept::NotIntercepted),
                "{dst} is not an address of the interface"
            );
        }
        // The service IP keeps its own handling.
        let service = service_probe(MAGIC_DNS_IP.into(), true, 853);
        assert!(matches!(
            plan_outbound(&view, &service, Some(MAGIC_DNS_IP)),
            Intercept::Absorbed { reset: Some(_) }
        ));
    }

    /// Keeps what the pump writes.
    struct FakeDevice(tokio::sync::mpsc::Sender<Vec<ts_packet::PacketMut>>);

    impl ts_transport::OverlayTransport for FakeDevice {
        type Error = std::io::Error;

        async fn send<Iter>(&self, packets: Iter) -> Result<(), Self::Error>
        where
            Iter: IntoIterator<Item = ts_packet::PacketMut> + Send,
            Iter::IntoIter: Send,
        {
            self.0.send(packets.into_iter().collect()).await.unwrap();
            Ok(())
        }

        async fn recv(
            &self,
        ) -> impl IntoIterator<Item = Result<ts_packet::PacketMut, Self::Error>> {
            core::iter::empty()
        }
    }

    /// Hold a device write pending while another full queue of host packets arrives.
    #[tokio::test]
    async fn a_stalled_device_does_not_hold_up_a_ready_socket() {
        use netstack::netcore::{Endpoint, EndpointChange};
        use ts_dataplane::{async_tokio::OVERLAY_OUTPUT_BYTES, packet_queue::MIN_PACKET_COST};

        let own = Ipv4Addr::new(100, 64, 0, 1);
        let endpoints = crate::tun_endpoints::TunEndpoints::default();
        endpoints.add_addresses([own.into()]);
        endpoints.change(
            Endpoint::Udp {
                addr: None,
                port: 80,
            },
            EndpointChange::Opened,
        );
        let (queue, mut sockets) = crate::dataplane::overlay_queue();
        let to_netstack = crate::tun_endpoints::ToNetstack { endpoints, queue };
        let (dataplane, down) = crate::dataplane::overlay_queue();
        let (written, mut device) = tokio::sync::mpsc::channel(1);
        written.try_send(Vec::new()).unwrap();
        let mut pump = std::pin::pin!(super::down_pump(
            Arc::new(FakeDevice(written)),
            down,
            to_netstack,
            [0; 32].into(),
        ));
        let packet = |port| {
            let mut bytes = Vec::new();
            etherparse::PacketBuilder::ipv4([100, 64, 0, 2], own.octets(), 64)
                .udp(4000, port)
                .write(&mut bytes, b"data")
                .unwrap();
            ts_packet::PacketMut::from(bytes)
        };
        let mut read = std::pin::pin!(sockets.recv());
        assert!(futures::poll!(&mut read).is_pending());
        assert_eq!(dataplane.try_send(vec![packet(81)]).unwrap(), 0);
        assert!(futures::poll!(&mut pump).is_pending());

        let limit = OVERLAY_OUTPUT_BYTES / MIN_PACKET_COST;
        let host = (0..limit).map(|_| packet(81)).collect();
        assert_eq!(dataplane.try_send(host).unwrap(), 0);
        assert!(futures::poll!(&mut pump).is_pending());
        assert_eq!(
            dataplane.try_send(vec![packet(80)]).unwrap(),
            0,
            "ready socket lost its packet"
        );
        assert!(futures::poll!(&mut pump).is_pending());
        assert_eq!(
            futures::poll!(&mut read),
            std::task::Poll::Ready(Some(vec![packet(80)]))
        );

        // Only a full device queue drops the next host packet. Unblock it and drain in order.
        let before = super::DEVICE_QUEUE_FULL_DROPPED.value();
        assert_eq!(dataplane.try_send(vec![packet(82)]).unwrap(), 0);
        assert!(futures::poll!(&mut pump).is_pending());
        assert_eq!(super::DEVICE_QUEUE_FULL_DROPPED.value(), before + 1);
        assert!(device.try_recv().unwrap().is_empty());
        tokio::join!(pump, async {
            assert_eq!(device.recv().await.unwrap(), [packet(81)]);
            assert_eq!(device.recv().await.unwrap().len(), limit);
            // There is room again.
            assert_eq!(dataplane.try_send(vec![packet(83)]).unwrap(), 0);
            assert_eq!(device.recv().await.unwrap(), [packet(83)]);
            assert_eq!(super::DEVICE_QUEUE_FULL_DROPPED.value(), before + 1);
            drop(dataplane);
            assert!(device.recv().await.is_none());
        });
    }

    /// The pump gives a socket of this process its packets and the device all others, in order.
    #[tokio::test]
    async fn the_down_pump_shares_the_packets_between_the_sockets_and_the_device() {
        use netstack::netcore::{Endpoint, EndpointChange};

        let own = Ipv4Addr::new(100, 64, 0, 1);
        let endpoints = crate::tun_endpoints::TunEndpoints::default();
        endpoints.add_addresses([own.into()]);
        let listener = Endpoint::TcpListener {
            addr: None,
            port: 80,
        };
        endpoints.change(listener, EndpointChange::Opened);
        let (queue, mut sockets) = crate::dataplane::overlay_queue();
        let (written, mut device) = tokio::sync::mpsc::channel(2);
        let (dataplane, down) = crate::dataplane::overlay_queue();
        let packets = |ports: &[u16]| -> Vec<Vec<u8>> {
            let packet = |port| {
                let mut packet = Vec::new();
                etherparse::PacketBuilder::ipv4([100, 64, 0, 2], own.octets(), 64)
                    .tcp(4000, port, 1, 1024)
                    .write(&mut packet, b"data")
                    .unwrap();
                packet
            };
            ports.iter().copied().map(packet).collect()
        };
        // The node's own disco packets go to neither, not even for an open port.
        let own_disco = [0x42; 32];
        let udp = Endpoint::Udp {
            addr: None,
            port: 81,
        };
        endpoints.change(udp, EndpointChange::Opened);
        let disco = |port| {
            let mut payload = super::DISCO_MAGIC.to_vec();
            payload.extend(own_disco);
            payload.extend([0; 40]);
            let mut packet = Vec::new();
            etherparse::PacketBuilder::ipv4([100, 64, 0, 2], own.octets(), 64)
                .udp(4000, port)
                .write(&mut packet, &payload)
                .unwrap();
            packet
        };
        for ports in [&[22, 80, 443, 80][..], &[80], &[8080]] {
            let mut batch = packets(ports);
            batch.extend([disco(81), disco(9)]);
            let batch = batch.into_iter().map(Into::into).collect();
            dataplane.try_send(batch).unwrap();
        }
        drop(dataplane);
        let to_netstack = crate::tun_endpoints::ToNetstack { endpoints, queue };
        super::down_pump(
            Arc::new(FakeDevice(written)),
            down,
            to_netstack,
            own_disco.into(),
        )
        .await;

        let bytes = |batch: Vec<ts_packet::PacketMut>| -> Vec<Vec<u8>> {
            batch.iter().map(|p| p.as_ref().to_vec()).collect()
        };
        for expected in [packets(&[80, 80]), packets(&[80])] {
            assert_eq!(bytes(sockets.recv().await.unwrap()), expected);
        }
        assert!(sockets.recv().await.is_none());
        for expected in [packets(&[22, 443]), packets(&[8080])] {
            assert_eq!(bytes(device.recv().await.unwrap()), expected);
        }
        assert!(device.recv().await.is_none());
    }

    /// A real kernel puts fragments together for a program of the host. For the port of a socket of
    /// this process it gets no first fragment, and does nothing with the others.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "needs root"]
    async fn root_the_kernel_puts_no_packet_for_a_socket_together() {
        use netstack::netcore::{Endpoint, EndpointChange};
        use tokio::{net::UdpSocket, time::timeout};
        use ts_test_util::sh;

        if !ts_test_util::in_new_netns(
            "tun_actor::tests::root_the_kernel_puts_no_packet_for_a_socket_together",
        ) {
            return;
        }
        let config = super::TunDeviceConfig {
            name: "tsrs-fragments".to_owned(),
            mtu: 1280.try_into().unwrap(),
            prefix: "100.64.0.1/32".parse().unwrap(),
        };
        let device = Arc::new(super::AsyncTunTransport::new(&config).unwrap());
        for command in [
            "ip link set lo up",
            "ip link set tsrs-fragments up",
            "ip route replace 100.64.0.0/10 dev tsrs-fragments",
            "ip addr add fd7a:115c:a1e0::1/128 dev tsrs-fragments nodad",
            "ip route replace fd7a:115c:a1e0::/48 dev tsrs-fragments",
        ] {
            sh(command);
        }
        // The kernel takes packets to a new IPv6 address a moment after the command returns.
        while !sh("ip -6 route show table local").contains("fd7a:115c:a1e0::1 ") {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        /// A datagram to `dst`, as one IPv6 fragment or as two fragments.
        fn fragments(dst: SocketAddr, payload: &[u8], whole: bool) -> Vec<Vec<u8>> {
            use etherparse::{IpFragOffset, Ipv4Header, Ipv6Header, UdpHeader};

            let mut datagram = Vec::new();
            let mut parts = Vec::new();
            let (udp, protocol) = (etherparse::ip_number::UDP, etherparse::ip_number::IPV6_FRAG);
            let split = if whole { 8 + payload.len() } else { 80 };
            let id = dst.port() + u16::from(whole) * 2;
            match dst.ip() {
                IpAddr::V4(own) => {
                    let mut ip =
                        Ipv4Header::new(0, 64, udp, [100, 64, 0, 2], own.octets()).unwrap();
                    let header =
                        UdpHeader::with_ipv4_checksum(4000, dst.port(), &ip, payload).unwrap();
                    header.write(&mut datagram).unwrap();
                    datagram.extend_from_slice(payload);
                    for (n, body) in datagram.chunks(split).enumerate() {
                        ip.set_payload_len(body.len()).unwrap();
                        (ip.identification, ip.more_fragments) = (id, n < 2);
                        ip.dont_fragment = false;
                        ip.fragment_offset = IpFragOffset::try_new(n as u16 * 10).unwrap();
                        ip.header_checksum = ip.calc_header_checksum();
                        let mut part = Vec::new();
                        ip.write(&mut part).unwrap();
                        part.extend_from_slice(body);
                        parts.push(part);
                    }
                }
                IpAddr::V6(own) => {
                    let peer: Ipv6Addr = "fd7a:115c:a1e0::2".parse().unwrap();
                    let mut ip = Ipv6Header {
                        next_header: protocol,
                        hop_limit: 64,
                        source: peer.octets(),
                        destination: own.octets(),
                        ..Default::default()
                    };
                    let header =
                        UdpHeader::with_ipv6_checksum(4000, dst.port(), &ip, payload).unwrap();
                    header.write(&mut datagram).unwrap();
                    datagram.extend_from_slice(payload);
                    for (n, body) in datagram.chunks(split).enumerate() {
                        ip.payload_length = 8 + body.len() as u16;
                        let more = !whole && n < 2;
                        let mut part = Vec::new();
                        ip.write(&mut part).unwrap();
                        // By hand: `etherparse` puts the offset and the flag in the wrong bits.
                        part.extend([udp.0, 0]);
                        part.extend(((n as u16 * 80) | u16::from(more)).to_be_bytes());
                        part.extend(u32::from(id).to_be_bytes());
                        part.extend_from_slice(body);
                        parts.push(part);
                    }
                }
            }
            parts
        }

        let owns = ["100.64.0.1", "fd7a:115c:a1e0::1"].map(|ip| ip.parse::<IpAddr>().unwrap());
        let endpoints = crate::tun_endpoints::TunEndpoints::default();
        endpoints.add_addresses(owns);
        let socket = Endpoint::Udp {
            addr: None,
            port: 80,
        };
        endpoints.change(socket, EndpointChange::Opened);
        let (queue, _sockets) = crate::dataplane::overlay_queue();
        let (dataplane, down) = crate::dataplane::overlay_queue();
        let to_netstack = crate::tun_endpoints::ToNetstack { endpoints, queue };
        let pump = tokio::spawn(super::down_pump(device, down, to_netstack, [0; 32].into()));

        for (own, whole) in [(owns[0], false), (owns[1], false), (owns[1], true)] {
            let hidden = UdpSocket::bind((own, 80)).await.unwrap();
            let open = UdpSocket::bind((own, 81)).await.unwrap();
            let payload = [5; 160];
            for port in [80, 81] {
                let parts = fragments((own, port).into(), &payload, whole);
                assert_eq!(parts.len(), if whole { 1 } else { 3 });
                let parts = parts.into_iter().map(Into::into).collect();
                dataplane.send(parts).await.unwrap();
            }
            let mut buf = [0; 200];
            // The second datagram arrives, so the kernel is done with the first one.
            let got = timeout(std::time::Duration::from_secs(5), open.recv(&mut buf)).await;
            let len = got.expect("the kernel puts it together").unwrap();
            assert_eq!(buf[..len], payload);
            let none = hidden.try_recv(&mut buf);
            assert!(none.is_err(), "{own} {whole}: {none:?}");
        }
        drop(dataplane);
        pump.await.unwrap();
    }

    /// A DNS response too large for an IPv4 UDP packet (more than 65,507 bytes) is answered with a
    /// short response instead: the same ID and question, `TC` set and no records, in a valid
    /// IPv4+UDP packet, so the stub resolver retries over TCP. Setting `TC` alone would leave the
    /// response as large as before, and building the packet used to panic. A response at the
    /// limit still goes out whole.
    #[test]
    fn a_dns_reply_too_large_for_udp_is_sent_truncated() {
        let client: SocketAddrV4 = "100.64.0.7:34567".parse().unwrap();
        let query = build_query(0x5151, &["big", "example", "com"]);
        let question = &query[12..];
        // A response with this question and one answer record, padded to `len` bytes.
        let response_of_len = |len: usize| {
            let mut resp = query.clone();
            resp[2] |= 0x80; // QR
            resp[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT
            resp.resize(len, 0xAB);
            resp
        };
        let udp_payload = |pkt: &[u8]| {
            let sliced = etherparse::SlicedPacket::from_ip(pkt).expect("the reply parses");
            let Some(etherparse::TransportSlice::Udp(udp)) = sliced.transport else {
                panic!("the reply is UDP");
            };
            assert_eq!(udp.source_port(), MAGIC_DNS_PORT);
            assert_eq!(udp.destination_port(), client.port());
            udp.payload().to_vec()
        };

        let fits = response_of_len(65_507);
        let pkt = super::dns_reply_packet(SocketAddr::V4(client), &fits)
            .expect("a reply at the limit fits");
        assert_eq!(udp_payload(&pkt), fits, "a reply that fits goes out whole");

        let too_big = response_of_len(65_508);
        let pkt = super::dns_reply_packet(SocketAddr::V4(client), &too_big)
            .expect("a reply too large for UDP still gets an answer");
        assert!(
            ipv4_tcp_checksums_ok(&pkt),
            "the IPv4 header checksum is valid"
        );
        let short = udp_payload(&pkt);
        assert_eq!(short[0..2], query[0..2], "same transaction id");
        assert_ne!(short[2] & 0x80, 0, "QR: still a response");
        assert_ne!(short[2] & 0x02, 0, "TC: the client should retry over TCP");
        assert_eq!(short[3], too_big[3], "the response's RA and RCODE are kept");
        assert_eq!(&short[4..6], &[0, 1], "one question");
        assert_eq!(
            &short[6..12],
            &[0; 6],
            "no answer, authority or additional records"
        );
        assert_eq!(&short[12..], question, "the question is echoed");

        // The largest DNS message there is fits too, as a truncated reply.
        let max = response_of_len(usize::from(u16::MAX));
        let pkt =
            super::dns_reply_packet(SocketAddr::V4(client), &max).expect("a 65,535-byte reply");
        assert_eq!(udp_payload(&pkt).len(), 12 + question.len());
    }

    pub(crate) mod host_dns_reconcile_tests {
        use std::{
            collections::VecDeque,
            sync::{Arc, Mutex},
            time::Duration,
        };

        use kameo::actor::{ActorRef, Spawn};
        use tokio::sync::watch;
        use ts_control::{DnsConfig, StateUpdate, TunConfig};
        use ts_host_net::{HostDns, HostNet, HostNetError, HostRoutes};

        use super::{
            super::{
                AttachHostForTest, ReconcileExplicitDnsForTest, ToNetstack, TunActor, TunEndpoints,
                desired_host_dns,
            },
            Ipv4Addr, Ipv6Addr, MAGIC_DNS_IP, fixture_node,
        };
        use crate::{
            MajorLinkChange,
            dataplane::OverlayToDataplane,
            env::{Env, ForwarderConfig, RuntimePrefCells},
            peer_tracker::{PeerDb, PeerState},
        };

        /// Start a node with DNS settings on a host that first refuses its IPv6 address if
        /// `refused`. The IPv6 nameserver is registered only while the address is there.
        async fn start_with_dns(
            refused: bool,
        ) -> (ActorRef<TunActor>, Arc<Mutex<FakeHostLog>>, impl Sized) {
            let (actor, env, prefs, _health, shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            if refused {
                let refusal = Err("address: no buffer".to_owned());
                log.lock().unwrap().route_results.push_back(refusal);
            }
            let dns = Some(dns_cfg(&["tailnet.ts.net"]));
            actor.ask(state_update(None, dns)).await.unwrap();
            actor
                .ask(super::super::StartHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            let want = if refused { v4_only() } else { magic_dns() };
            assert_eq!(registered(&log), want);
            (actor, log, (env, prefs, shutdown))
        }

        /// The nameservers the host has.
        fn registered(log: &Mutex<FakeHostLog>) -> Vec<std::net::IpAddr> {
            log.lock().unwrap().dns_registered.clone()
        }

        fn v4_only() -> Vec<std::net::IpAddr> {
            vec![MAGIC_DNS_IP.into()]
        }

        /// IPv6 goes off on the interface and on again, with no change of the DNS config. The IPv6
        /// nameserver goes and comes back with the address.
        #[tokio::test]
        async fn the_ipv6_nameserver_follows_the_address_on_the_interface() {
            let (actor, log, _keep) = start_with_dns(false).await;
            for off in [true, false] {
                log.lock().unwrap().v6_off = off;
                actor.ask(empty_peer_state()).await.unwrap();
                let want = if off { v4_only() } else { magic_dns() };
                assert_eq!(registered(&log), want, "IPv6 off: {off}");
                let calls = log.lock().unwrap().dns_calls.len();
                actor.ask(empty_peer_state()).await.unwrap();
                assert_eq!(log.lock().unwrap().dns_calls.len(), calls, "up to date");
            }
        }

        /// The runtime learns which firewall an apply of the routes chose, also when the apply fails.
        #[tokio::test]
        async fn an_apply_of_the_routes_tells_the_firewall_mode() {
            let (actor, env, _prefs, _health, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            log.lock().unwrap().firewall_mode = "nft-inuse";
            assert_eq!(*env.firewall_mode.borrow(), "");
            actor
                .ask(super::super::StartHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            assert_eq!(*env.firewall_mode.borrow(), "nft-inuse");
            {
                let mut log = log.lock().unwrap();
                log.firewall_mode = "ipt-default";
                log.route_results.push_back(Err("route busy".into()));
            }
            actor.ask(empty_peer_state()).await.unwrap();
            assert_eq!(*env.firewall_mode.borrow(), "ipt-default");
        }

        /// The firewall accepts the UDP port of the node, and follows it to another one.
        #[tokio::test(start_paused = true)]
        async fn the_firewall_follows_the_underlay_port() {
            let (actor, env, _prefs, _health, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            let v4 = |port| core::net::SocketAddr::from(([0; 4], port));
            let v6 = |port| core::net::SocketAddr::from(([0; 16], port));
            env.underlay_addr.send_replace(Some(v4(41641)));
            actor
                .ask(super::super::StartHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            let ports = || {
                let log = log.lock().unwrap();
                let netfilter = log.route_calls.last().unwrap().netfilter;
                (netfilter.udp_port_v4, netfilter.udp_port_v6)
            };
            assert_eq!(ports(), (Some(41641), None));
            for (addr, expected) in [
                (Some(v4(41642)), (Some(41642), None)),
                (Some(v6(41643)), (Some(41643), Some(41643))),
                (None, (None, None)),
            ] {
                env.underlay_addr.send_replace(addr);
                tokio::time::sleep(core::time::Duration::from_secs(1)).await;
                assert_eq!(ports(), expected);
            }
        }

        /// A host that cannot split DNS asks MagicDNS for all names, and MagicDNS asks the resolvers of
        /// that host. While there are none, the DNS settings of the host stay as they are.
        #[tokio::test(start_paused = true)]
        async fn a_host_that_cannot_split_dns_keeps_its_resolvers_behind_magic_dns() {
            let (actor, _env, _prefs, health, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            log.lock().unwrap().base_dns = Some(Err("no such file".into()));
            let dns = Some(dns_cfg(&["tailnet.ts.net"]));
            actor.ask(state_update(None, dns)).await.unwrap();
            actor
                .ask(super::super::StartHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            let warning = || health.borrow().as_ref().map(|f| f.error.clone());
            let base = async || {
                let view = actor.ask(super::super::DnsViewForTest).await.unwrap();
                let base = view.base_resolvers.iter();
                base.map(|r| r.udp_addr().unwrap().to_string())
                    .collect::<Vec<_>>()
            };
            assert!(warning().unwrap().contains("no such file"));

            log.lock().unwrap().base_dns = Some(Ok(Default::default()));
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert!(warning().unwrap().contains("no system DNS servers"));
            assert!(log.lock().unwrap().dns_calls.is_empty());
            assert!(base().await.is_empty());

            log.lock().unwrap().base_dns = Some(Ok(ts_host_net::BaseDns {
                nameservers: vec!["192.0.2.53".parse().unwrap()],
                search_domains: vec!["lan".into(), "tailnet.ts.net".into()],
            }));
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert_eq!(warning(), None);
            assert_eq!(base().await, ["192.0.2.53:53"]);
            let applied = log.lock().unwrap().dns_calls.last().unwrap().clone();
            assert_eq!(applied.search_domains, ["tailnet.ts.net", "lan"]);
            assert_eq!(
                applied.match_domains,
                [ts_host_net::PRIMARY_RESOLVER_DOMAIN]
            );

            // Another program puts a resolver in the place of MagicDNS, which then asks that one. Our
            // own change of the file is none.
            {
                let mut log = log.lock().unwrap();
                log.dns_overwritten = true;
                log.base_dns = Some(Ok(ts_host_net::BaseDns {
                    nameservers: vec!["192.0.2.54".parse().unwrap()],
                    search_domains: Vec::new(),
                }));
            }
            let calls = || log.lock().unwrap().dns_calls.len();
            let before = calls();
            for _ in 0..2 {
                actor.ask(super::super::CheckDns).await.unwrap();
                assert_eq!(calls(), before + 1);
                assert_eq!(base().await, ["192.0.2.54:53"]);
            }

            // The host asks MagicDNS until its own settings are back, and so its file still names this node.
            let hidden = async || {
                let view = actor.ask(super::super::DnsViewForTest).await.unwrap();
                view.hidden_host_resolver.map(|server| server.to_string())
            };
            (log.lock().unwrap().dns_results).push_back(Err("read-only".into()));
            let off = DnsConfig::default();
            actor.ask(state_update(None, Some(off))).await.unwrap();
            assert!(
                log.lock()
                    .unwrap()
                    .dns_calls
                    .last()
                    .unwrap()
                    .is_withdrawal()
            );
            assert!(warning().unwrap().contains("read-only"));
            assert_eq!(base().await, ["192.0.2.54:53"]);
            assert_eq!(hidden().await.as_deref(), Some("192.0.2.54:53"));
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert_eq!(warning(), None);
            assert!(base().await.is_empty());
            assert_eq!(hidden().await, None);

            // The tailnet has a resolver for all names, but this node has no route to it.
            let mut dns = dns_cfg(&["tailnet.ts.net"]);
            dns.resolvers = vec![ts_control::DnsResolver {
                transport: ts_control::ResolverTransport::Udp("10.20.0.53:53".parse().unwrap()),
                use_with_exit_node: false,
            }];
            actor.ask(state_update(None, Some(dns))).await.unwrap();
            let view = actor.ask(super::super::DnsViewForTest).await.unwrap();
            let question = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01";
            let (_, asked) = crate::magic_dns::plan_question(&view, question);
            let asked: Vec<_> = asked.into_iter().map(|one| one.target).collect();
            let host = "192.0.2.54:53".parse().unwrap();
            use crate::dns_forward_encrypted::UpstreamTarget::Udp;
            assert!(matches!(asked[..], [Udp(server)] if server == host));

            // A resolver of the tailnet that it can reach takes the place of those of the host.
            let mut dns = dns_cfg(&["tailnet.ts.net"]);
            dns.resolvers = vec![ts_control::DnsResolver {
                transport: ts_control::ResolverTransport::Udp("8.8.8.8:53".parse().unwrap()),
                use_with_exit_node: false,
            }];
            actor.ask(state_update(None, Some(dns))).await.unwrap();
            assert!(base().await.is_empty());
            let applied = log.lock().unwrap().dns_calls.last().unwrap().clone();
            assert_eq!(applied.search_domains, ["tailnet.ts.net"]);

            // An exit node still asks the one of the host for its peers, and follows a change. One that it
            // cannot read takes no DNS away.
            assert_eq!(hidden().await.as_deref(), Some("192.0.2.54:53"));
            let change = |to| {
                let mut log = log.lock().unwrap();
                log.dns_overwritten = true;
                log.base_dns = Some(to);
            };
            change(Ok(ts_host_net::BaseDns {
                nameservers: vec!["192.0.2.55".parse().unwrap()],
                search_domains: Vec::new(),
            }));
            actor.ask(super::super::CheckDns).await.unwrap();
            assert_eq!(hidden().await.as_deref(), Some("192.0.2.55:53"));
            change(Err("no such file".into()));
            let before = calls();
            actor.ask(super::super::CheckDns).await.unwrap();
            assert_eq!(hidden().await, None);
            assert_eq!(calls(), before + 1);
            assert_eq!(warning(), None);

            // It stays when the settings fail, as the file can still name this node. One from before does
            // not stay when there is none for MagicDNS.
            let one = || {
                Ok(ts_host_net::BaseDns {
                    nameservers: vec!["192.0.2.56".parse().unwrap()],
                    search_domains: Vec::new(),
                })
            };
            change(one());
            actor.ask(super::super::CheckDns).await.unwrap();
            assert_eq!(hidden().await.as_deref(), Some("192.0.2.56:53"));
            (log.lock().unwrap().dns_results).push_back(Err("read-only".into()));
            change(one());
            actor.ask(super::super::CheckDns).await.unwrap();
            assert!(warning().unwrap().contains("read-only"));
            assert_eq!(hidden().await.as_deref(), Some("192.0.2.56:53"));
            for gone in [Err("no such file".into()), Ok(Default::default())] {
                let dns = dns_cfg(&["tailnet.ts.net"]);
                log.lock().unwrap().base_dns = Some(one());
                actor.ask(state_update(None, Some(dns))).await.unwrap();
                actor.ask(super::super::CheckDns).await.unwrap();
                assert_eq!(hidden().await.as_deref(), Some("192.0.2.56:53"));
                change(gone);
                actor.ask(super::super::CheckDns).await.unwrap();
                assert!(warning().is_some());
                assert_eq!(hidden().await, None);
            }
        }

        /// The retry after a refused address brings the IPv6 nameserver along.
        #[tokio::test(start_paused = true)]
        async fn a_retried_ipv6_address_brings_its_nameserver() {
            let (_actor, log, _keep) = start_with_dns(true).await;
            tokio::time::sleep(Duration::from_secs(90)).await;
            assert_eq!(log.lock().unwrap().route_calls.len(), 2, "one retry");
            assert_eq!(registered(&log), magic_dns());
        }

        /// So does a link change, which applies the routes before DNS and DNS once.
        #[tokio::test]
        async fn a_link_change_applies_the_ipv6_address_before_its_nameserver() {
            let (actor, log, _keep) = start_with_dns(true).await;
            actor.ask(MajorLinkChange).await.unwrap();
            assert_eq!(log.lock().unwrap().route_calls.len(), 2);
            assert_eq!(registered(&log), magic_dns());
            assert_eq!(log.lock().unwrap().dns_calls.len(), 2);
        }

        /// And it ends the DNS-over-HTTPS connections of the network that the host has left.
        #[tokio::test]
        async fn a_link_change_ends_the_kept_doh_connections() {
            let (actor, _log, _keep) = start_with_dns(false).await;
            let view = actor.ask(crate::tun_actor::DnsViewForTest).await.unwrap();
            let told = view.doh_connections.until_network_changed();
            let change = async { actor.ask(MajorLinkChange).await.unwrap() };
            let both = async { tokio::join!(told, change) };
            tokio::time::timeout(Duration::from_secs(5), both)
                .await
                .unwrap();
        }

        /// What the fixture node, which has an IPv6 address, registers with the OS.
        fn magic_dns() -> Vec<std::net::IpAddr> {
            vec![MAGIC_DNS_IP.into(), super::MAGIC_DNS_IP_V6.into()]
        }

        #[derive(Default)]
        struct FakeHostLog {
            dns_calls: Vec<HostDns>,
            route_calls: Vec<HostRoutes>,
            teardowns: usize,
            dns_results: VecDeque<Result<(), String>>,
            route_results: VecDeque<Result<(), String>>,
            /// IPv6 is off on the interface, as with `disable_ipv6` on Linux.
            v6_off: bool,
            /// The interface lacks the node's IPv6 address, as of the last route apply.
            v6_unaddressed: bool,
            /// The nameservers the host has, after [`HostNet::reachable_dns`].
            dns_registered: Vec<std::net::IpAddr>,
            /// What [`HostNet::firewall_mode`] answers.
            firewall_mode: &'static str,
            /// Calls of [`HostNet::restore_exit_routes`].
            restores: usize,
            /// Changes of the host after [`HostNet::teardown`].
            after_teardown: usize,
            /// What [`HostNet::dns_overwritten`] answers until the next apply.
            dns_overwritten: bool,
            dns_warning: Option<String>,
            /// Stands for a program that runs until somebody sends: [`HostNet::apply_dns`] waits.
            dns_waits: Option<std::sync::mpsc::Receiver<()>>,
            /// The own DNS settings of a host that cannot split DNS, or why they cannot be read.
            base_dns: Option<Result<ts_host_net::BaseDns, String>>,
        }

        struct FakeHostNet {
            log: Arc<Mutex<FakeHostLog>>,
        }

        impl FakeHostNet {
            fn pair() -> (Box<dyn HostNet>, Arc<Mutex<FakeHostLog>>) {
                let log = Arc::new(Mutex::new(FakeHostLog::default()));
                (Box::new(Self { log: log.clone() }), log)
            }
        }

        impl HostNet for FakeHostNet {
            fn restore_exit_routes(&mut self) {
                self.log.lock().unwrap().restores += 1;
            }

            fn apply_routes(&mut self, routes: &HostRoutes) -> Result<(), HostNetError> {
                let mut log = self.log.lock().unwrap();
                log.after_teardown += log.teardowns;
                log.route_calls.push(routes.clone());
                log.v6_unaddressed = log.v6_off;
                match log.route_results.pop_front() {
                    Some(Err(msg)) => match msg.split_once(": ") {
                        Some(("cleanup", e)) => Err(HostNetError::RouteCleanup(e.to_owned())),
                        Some(("firewall", e)) => Err(HostNetError::Firewall(e.to_owned())),
                        Some(("address", e)) => {
                            log.v6_unaddressed = true;
                            Err(HostNetError::Address(e.to_owned()))
                        }
                        Some(("partial", e)) => Err(HostNetError::PartialFamily {
                            reason: e.to_owned(),
                            retry: false,
                            ipv4: false,
                        }),
                        _ => Err(HostNetError::Route(msg)),
                    },
                    _ => Ok(()),
                }
            }

            fn apply_dns(&mut self, dns: &HostDns) -> Result<(), HostNetError> {
                let mut log = self.log.lock().unwrap();
                log.dns_calls.push(dns.clone());
                log.dns_overwritten = false;
                if let Some(end) = log.dns_waits.take() {
                    end.recv_timeout(Duration::from_secs(5))
                        .map_err(|e| HostNetError::Dns(e.to_string()))?;
                }
                let v6 = !log.v6_unaddressed;
                log.dns_registered = dns.nameservers.clone();
                log.dns_registered.retain(|ip| ip.is_ipv4() || v6);
                match log.dns_results.pop_front() {
                    Some(Err(msg)) => Err(HostNetError::Dns(msg)),
                    _ => Ok(()),
                }
            }

            fn dns_overwritten(&mut self) -> bool {
                self.log.lock().unwrap().dns_overwritten
            }

            fn dns_warning(&self) -> Option<String> {
                self.log.lock().unwrap().dns_warning.clone()
            }

            fn splits_dns(&mut self, if_name: &str) -> Result<bool, HostNetError> {
                assert!(!if_name.is_empty());
                Ok(self.log.lock().unwrap().base_dns.is_none())
            }

            fn base_dns(&mut self, if_name: &str) -> Result<ts_host_net::BaseDns, HostNetError> {
                assert!(!if_name.is_empty());
                let base = self.log.lock().unwrap().base_dns.clone().unwrap();
                base.map_err(HostNetError::Dns)
            }

            fn firewall_mode(&self) -> &'static str {
                self.log.lock().unwrap().firewall_mode
            }

            fn reachable_dns(&self, dns: &HostDns) -> HostDns {
                let v6 = !self.log.lock().unwrap().v6_unaddressed;
                let mut dns = dns.clone();
                dns.nameservers.retain(|ip| ip.is_ipv4() || v6);
                dns
            }

            fn teardown(&mut self) {
                self.log.lock().unwrap().teardowns += 1;
            }
        }

        fn dns_cfg(search: &[&str]) -> DnsConfig {
            DnsConfig {
                magic_dns: true,
                search_domains: search.iter().map(|s| (*s).to_owned()).collect(),
                ..DnsConfig::default()
            }
        }

        pub(crate) fn state_update(
            node: Option<ts_control::Node>,
            dns: Option<DnsConfig>,
        ) -> Arc<StateUpdate> {
            Arc::new(StateUpdate {
                session_handle: None,
                seq: 0,
                keep_alive: false,
                derp: None,
                node,
                peer_update: None,
                peer_patches: Vec::new(),
                user_profiles: Vec::new(),
                ping: None,
                packetfilter: None,
                cap_grants: None,
                pop_browser_url: None,
                dial_plan: None,
                dns_config: dns,
                ssh_policy: None,
                tka: None,
                online_change: Default::default(),
                peer_seen_change: Default::default(),
                control_time: None,
                netmap_cache: None,
            })
        }

        fn empty_peer_state() -> Arc<PeerState> {
            Arc::new(PeerState {
                peers: Arc::new(PeerDb::default()),
                upserts: Default::default(),
                deletions: Default::default(),
                silent_disco: false,
                withdrawn: false,
                self_key: None,
                map: None,
            })
        }

        async fn spawn_tun_actor(
            accept_dns: bool,
        ) -> (
            ActorRef<TunActor>,
            Env,
            RuntimePrefCells,
            crate::failure::FailureRx,
            watch::Sender<bool>,
        ) {
            let (actor, env, prefs, dns_health_rx, _router_health_rx, shutdown_tx) =
                spawn_tun_actor_with_health(accept_dns).await;
            (actor, env, prefs, dns_health_rx, shutdown_tx)
        }

        /// [`spawn_tun_actor`] that also returns the router health receiver.
        #[allow(clippy::type_complexity)]
        async fn spawn_tun_actor_with_health(
            accept_dns: bool,
        ) -> (
            ActorRef<TunActor>,
            Env,
            RuntimePrefCells,
            crate::failure::FailureRx,
            crate::failure::FailureRx,
            watch::Sender<bool>,
        ) {
            spawn_tun_actor_with_config(
                accept_dns,
                TunConfig {
                    name: None,
                    mtu: None,
                },
            )
            .await
        }

        /// [`spawn_tun_actor_with_health`] with the given TUN device config.
        #[allow(clippy::type_complexity)]
        pub(crate) async fn spawn_tun_actor_with_config(
            accept_dns: bool,
            tun_config: TunConfig,
        ) -> (
            ActorRef<TunActor>,
            Env,
            RuntimePrefCells,
            crate::failure::FailureRx,
            crate::failure::FailureRx,
            watch::Sender<bool>,
        ) {
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let (env, prefs) = Env::new_with_runtime_txs(
                ts_keys::NodeState::generate(),
                shutdown_rx,
                ForwarderConfig {
                    accept_routes: false,
                    accept_dns,
                    exit_node: None,
                    exit_node_allow_lan_access: false,
                    forward_routes: Vec::new(),
                    advertise_exit_node: false,
                    forward_tcp_ports: Vec::new(),
                    forward_udp_ports: Vec::new(),
                    forward_all_ports: false,
                    forward_exit_egress: false,
                    block_incoming: false,
                    exit_proxy: None,
                    exit_node_dns: None,
                    peerapi_port: None,
                    taildrop_dir: None,
                    enable_ipv6: false,
                    wireguard_listen_port: None,
                    network_monitor: false,
                    port_mapper: None,
                    persistent_keepalive_interval: None,
                    ingress_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                },
            );
            let (up, _up_rx) = OverlayToDataplane::for_test(env.datapath_activity.clone());
            let (_down_tx, down) = crate::dataplane::overlay_queue();
            let (dns_health_tx, dns_health_rx) = watch::channel(None);
            let (router_health_tx, router_health_rx) = watch::channel(None);
            let actor = TunActor::spawn((
                env.clone(),
                tun_config,
                up,
                down,
                dns_health_tx,
                router_health_tx,
                crate::tun_endpoints::ToNetstack {
                    endpoints: Default::default(),
                    queue: crate::dataplane::overlay_queue().0,
                },
                None,
            ));
            // Wait for on_start subscriptions to complete.
            actor.wait_for_startup().await;
            (
                actor,
                env,
                prefs,
                dns_health_rx,
                router_health_rx,
                shutdown_tx,
            )
        }

        // Go v1.106.0 ipn/ipnlocal/node_backend.go:1515-1517,1587-1589.
        #[test]
        fn desired_host_dns_clears_on_self_expiry_or_disabled_accept_dns() {
            let cfg = dns_cfg(&["tailnet.ts.net"]);
            let active = desired_host_dns(
                Some(&cfg),
                "tun0".into(),
                true,
                false,
                None,
                false,
                &|_| false,
                None,
                None,
            );
            assert_eq!(active.nameservers, vec![MAGIC_DNS_IP]);
            assert_eq!(active.search_domains, vec!["tailnet.ts.net"]);

            let expired = desired_host_dns(
                Some(&cfg),
                "tun0".into(),
                true,
                true,
                None,
                false,
                &|_| false,
                None,
                None,
            );
            assert!(expired.nameservers.is_empty());
            assert!(expired.match_domains.is_empty());

            let declined = desired_host_dns(
                Some(&cfg),
                "tun0".into(),
                false,
                false,
                None,
                false,
                &|_| false,
                None,
                None,
            );
            assert!(declined.nameservers.is_empty());
            assert!(declined.match_domains.is_empty());
        }

        /// The sockets have their packets from the moment a map brings an address: when the map
        /// builds the device, and when it changes the address. The netstack may still wait for it.
        /// The old address stays, because the interface keeps it too.
        #[tokio::test]
        async fn the_sockets_take_an_address_with_the_map_that_brings_it() {
            use netstack::netcore::{Endpoint, EndpointChange};

            let endpoints = TunEndpoints::default();
            let listener = Endpoint::TcpListener {
                addr: None,
                port: 80,
            };
            endpoints.change(listener, EndpointChange::Opened);
            let (queue, _sockets) = crate::dataplane::overlay_queue();
            let pump = ToNetstack {
                endpoints: endpoints.clone(),
                queue: queue.clone(),
            };
            let v6 = |last: u8| Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, last.into());
            let is_kernels = |last: u8| {
                let mut packets = [Vec::new(), Vec::new()];
                etherparse::PacketBuilder::ipv4([100, 64, 0, 200], [100, 64, 0, last], 64)
                    .tcp(4000, 80, 1, 1024)
                    .write(&mut packets[0], &[])
                    .unwrap();
                etherparse::PacketBuilder::ipv6(v6(200).octets(), v6(last).octets(), 64)
                    .tcp(4000, 80, 1, 1024)
                    .write(&mut packets[1], &[])
                    .unwrap();
                packets.map(|p| !pump.divert(vec![p.into()]).is_empty())
            };
            let node = |last: u8| {
                let mut node = fixture_node();
                node.tailnet_address.ipv4 = Ipv4Addr::new(100, 64, 0, last).into();
                node.tailnet_address.ipv6 = v6(last).into();
                node
            };
            let spawn = || {
                let to_netstack = ToNetstack {
                    endpoints: endpoints.clone(),
                    queue: queue.clone(),
                };
                crate::peerapi::tests::spawn_tun(&Default::default(), None, to_netstack)
            };

            assert_eq!(is_kernels(1), [true; 2]);
            // This device cannot be built, so the first map is the last one of this actor.
            let (_guard, actor, _env) = spawn();
            actor.ask(state_update(Some(node(1)), None)).await.unwrap();
            assert_eq!(is_kernels(1), [false; 2]);

            let (_guard, actor, _env) = spawn();
            actor
                .ask(AttachHostForTest {
                    host: FakeHostNet::pair().0,
                    if_name: "tun0".into(),
                    self_node: node(1),
                })
                .await
                .unwrap();
            assert_eq!(is_kernels(2), [true; 2]);
            actor.ask(state_update(Some(node(2)), None)).await.unwrap();
            assert_eq!(is_kernels(2), [false; 2]);
            assert_eq!(is_kernels(1), [false; 2]);
            assert_eq!(is_kernels(3), [true; 2]);
        }

        // Go v1.106.0 ipn/ipnlocal/local.go:6455,6539; wgengine/userspace.go:858,947.
        // accept_dns on -> off -> on with no new map: install(A), withdraw, install(A).
        #[tokio::test]
        async fn accept_dns_toggle_on_off_on_reconciles_host_dns() {
            let (actor, _env, prefs, dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();

            // Pre-build DNS config arrives before the first self node.
            actor
                .ask(state_update(None, Some(dns_cfg(&["alpha.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();

            // Off via preference cell + PeerState republish (same as Device::set_accept_dns).
            prefs.accept_dns.send_replace(false);
            actor.ask(empty_peer_state()).await.unwrap();
            // Repeated PeerState with unchanged prefs must not re-apply.
            actor.ask(empty_peer_state()).await.unwrap();

            // On again without a new StateUpdate.
            prefs.accept_dns.send_replace(true);
            actor.ask(empty_peer_state()).await.unwrap();

            let dns_calls = log.lock().unwrap().dns_calls.clone();
            assert_eq!(dns_calls.len(), 3);
            assert_eq!(dns_calls[0].nameservers, magic_dns());
            assert_eq!(dns_calls[0].search_domains, vec!["alpha.ts.net"]);
            assert!(dns_calls[1].nameservers.is_empty());
            assert!(dns_calls[1].match_domains.is_empty());
            assert_eq!(dns_calls[2], dns_calls[0]);
            assert!(dns_health_rx.borrow().is_none());
        }

        // What the host reports is a health warning beside the settings, until the host takes it back.
        #[tokio::test]
        async fn a_warning_of_the_host_reaches_health_and_goes_away() {
            let (actor, _env, _prefs, health, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            let shown = || health.borrow().as_ref().map(|f| f.error.clone());
            let warn = |text: Option<&str>| {
                log.lock().unwrap().dns_warning = text.map(str::to_owned);
            };
            warn(Some("wrong wiring"));
            let dns = Some(dns_cfg(&["../evil", "corp.example"]));
            actor.ask(state_update(None, dns)).await.unwrap();
            // Without settings there is nothing to report.
            actor.ask(super::super::CheckDns).await.unwrap();
            assert_eq!(shown(), None);
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            let both = shown().unwrap();
            assert!(both.contains("../evil") && both.ends_with("; wrong wiring"));

            // Each check of the file can change it, without new settings.
            warn(Some("a fight"));
            actor.ask(super::super::CheckDns).await.unwrap();
            assert!(shown().unwrap().ends_with("; a fight"));
            warn(None);
            actor.ask(super::super::CheckDns).await.unwrap();
            assert!(!shown().unwrap().contains("fight"));
            assert_eq!(log.lock().unwrap().dns_calls.len(), 1);
        }

        // An invalid domain from control is skipped and reported through DNS health. The others are
        // applied, once, and a config without it clears the report. When it is the only domain,
        // host DNS is withdrawn.
        #[tokio::test]
        async fn an_invalid_domain_is_skipped_and_reported_while_the_others_apply() {
            let (actor, _env, _prefs, dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(state_update(
                    None,
                    Some(dns_cfg(&["../evil", "_msdcs.corp.example"])),
                ))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            // The same config again is neither applied nor retried.
            actor.ask(empty_peer_state()).await.unwrap();
            {
                let l = log.lock().unwrap();
                assert_eq!(l.dns_calls.len(), 1);
                assert_eq!(l.dns_calls[0].search_domains, ["_msdcs.corp.example"]);
            }
            assert!(
                dns_health_rx
                    .borrow()
                    .as_deref()
                    .is_some_and(|w| w.contains("../evil"))
            );

            actor
                .ask(state_update(None, Some(dns_cfg(&["corp.example"]))))
                .await
                .unwrap();
            assert!(dns_health_rx.borrow().is_none());
            assert_eq!(log.lock().unwrap().dns_calls.len(), 2);
        }

        // Domain change A -> B by a DNS-only StateUpdate (no self node), then repeated identical
        // updates and PeerState events: exactly one apply of B, no redundant applies.
        #[tokio::test]
        async fn domain_change_without_self_update_applies_once() {
            let (actor, _env, _prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();

            actor
                .ask(state_update(None, Some(dns_cfg(&["a.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();

            // DNS-only StateUpdate (node: None) changes domain A -> B, and is applied by the
            // StateUpdate itself, not by a later PeerState.
            actor
                .ask(state_update(None, Some(dns_cfg(&["b.ts.net"]))))
                .await
                .unwrap();
            assert_eq!(log.lock().unwrap().dns_calls.len(), 2);
            // Repeated identical StateUpdate and PeerState must not re-apply.
            actor
                .ask(state_update(None, Some(dns_cfg(&["b.ts.net"]))))
                .await
                .unwrap();
            actor.ask(empty_peer_state()).await.unwrap();

            let dns_calls = log.lock().unwrap().dns_calls.clone();
            assert_eq!(dns_calls.len(), 2);
            assert_eq!(dns_calls[0].search_domains, vec!["a.ts.net"]);
            assert_eq!(dns_calls[1].search_domains, vec!["b.ts.net"]);
        }

        // Self key expiry clears host DNS; renewal installs it again
        // (Go v1.106.0 ipn/ipnlocal/node_backend.go:1515-1517).
        #[tokio::test]
        async fn self_key_expiry_withdraws_and_renewal_restores_host_dns() {
            let (actor, _env, _prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();

            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();

            // Key expires in a subsequent StateUpdate without resending DNS config.
            let mut expired_self = fixture_node();
            expired_self.expired = true;
            actor
                .ask(state_update(Some(expired_self), None))
                .await
                .unwrap();

            // Key renewed.
            let renewed_self = fixture_node();
            actor
                .ask(state_update(Some(renewed_self), None))
                .await
                .unwrap();

            let dns_calls = log.lock().unwrap().dns_calls.clone();
            assert_eq!(dns_calls.len(), 3);
            assert_eq!(dns_calls[0].nameservers, magic_dns());
            assert!(dns_calls[1].nameservers.is_empty());
            assert_eq!(dns_calls[2].nameservers, magic_dns());
            assert_eq!(dns_calls[2].search_domains, vec!["tailnet.ts.net"]);
        }

        // Major link change re-applies the last desired DNS config unconditionally
        // (Go v1.106.0 wgengine/userspace.go:1183-1215).
        #[tokio::test]
        async fn major_link_change_reapplies_last_desired_dns() {
            let (actor, _env, _prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();

            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();

            actor.ask(MajorLinkChange).await.unwrap();

            let dns_calls = log.lock().unwrap().dns_calls.clone();
            assert_eq!(dns_calls.len(), 2);
            assert_eq!(dns_calls[0], dns_calls[1]);
            assert_eq!(dns_calls[1].nameservers, magic_dns());
            assert_eq!(dns_calls[1].search_domains, vec!["tailnet.ts.net"]);
        }

        // Go v1.106.8 net/dns/resolved.go:125-270.
        #[tokio::test]
        async fn a_resolver_that_lost_the_settings_gets_them_again() {
            let (actor, _env, prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            actor.ask(super::super::CheckDns).await.unwrap();
            let dns = Some(dns_cfg(&["tailnet.ts.net"]));
            actor.ask(state_update(None, dns)).await.unwrap();
            let attach = AttachHostForTest {
                host,
                if_name: "tun0".into(),
                self_node: fixture_node(),
            };
            actor.ask(attach).await.unwrap();
            let calls = || log.lock().unwrap().dns_calls.clone();

            actor.ask(super::super::CheckDns).await.unwrap();
            assert_eq!(calls().len(), 1, "they are still there");
            log.lock().unwrap().dns_overwritten = true;
            for _ in 0..2 {
                actor.ask(super::super::CheckDns).await.unwrap();
                assert_eq!(calls().len(), 2);
            }
            assert_eq!(calls()[0], calls()[1]);

            // Not those that the user no longer wants.
            prefs.accept_dns.send_replace(false);
            log.lock().unwrap().dns_overwritten = true;
            actor.ask(super::super::CheckDns).await.unwrap();
            assert!(calls()[2].nameservers.is_empty());
        }

        /// Neither a watch that ends nor one that fails takes another one with it.
        #[tokio::test(start_paused = true)]
        async fn the_watches_of_the_host_do_not_stop_each_other() {
            for broken in 0..2 {
                for panics in [false, true] {
                    let mut joinset = tokio::task::JoinSet::new();
                    let checks = Arc::new(std::sync::Mutex::new([0, 0]));
                    let counted = checks.clone();
                    let check = move |which: usize| {
                        counted.lock().unwrap()[which] += 1;
                        assert!(!panics || which != broken, "a check that fails");
                        which != broken
                    };
                    let watches = crate::netmon::tests::watches(check);
                    super::super::spawn_watches(&mut joinset, watches);
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    let checks = *checks.lock().unwrap();
                    assert_eq!(checks[broken], 1);
                    assert!(checks[1 - broken] >= 5, "{checks:?}");
                }
            }
        }

        /// The programs that set DNS can take seconds. The only worker thread has other tasks too.
        #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
        async fn other_tasks_run_while_the_host_changes() {
            let (actor, _env, _prefs, dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            let dns = Some(dns_cfg(&["tailnet.ts.net"]));
            actor.ask(state_update(None, dns)).await.unwrap();
            let (end, wait) = std::sync::mpsc::channel();
            log.lock().unwrap().dns_waits = Some(wait);
            let attach = AttachHostForTest {
                host,
                if_name: "tun0".into(),
                self_node: fixture_node(),
            };
            actor.tell(attach).await.unwrap();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                end.send(()).unwrap();
            });
            actor.ask(super::super::CheckDns).await.unwrap();
            assert!(dns_health_rx.borrow().is_none());
        }

        // Apply failure records a health warning and is retried on the next identical event;
        // success clears the warning (Go v1.106.0 wgengine/userspace.go:947-948,
        // net/dns/manager.go:325-333).
        #[tokio::test]
        async fn dns_apply_failure_sets_health_warning_and_retries_on_next_event() {
            let (actor, _env, _prefs, dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            log.lock()
                .unwrap()
                .dns_results
                .push_back(Err("resolvectl failed".into()));

            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();

            let warning = dns_health_rx.borrow().clone();
            assert!(
                warning
                    .as_deref()
                    .is_some_and(|w| w.contains("resolvectl failed")),
                "expected DNS health warning, got {warning:?}"
            );

            // Identical PeerState retries the failed DNS apply and clears the warning.
            actor.ask(empty_peer_state()).await.unwrap();
            assert_eq!(log.lock().unwrap().dns_calls.len(), 2);
            assert!(dns_health_rx.borrow().is_none());
        }

        // The responder sends plain DNS only through the tailnet. Taking over the host's resolver
        // would then break every other name, so the host keeps it and the user is told.
        #[tokio::test]
        async fn an_unreachable_global_resolver_is_a_health_warning_and_not_the_host_resolver() {
            let (actor, _env, _prefs, dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            let with_resolver = |addr: &str| {
                let dns = DnsConfig {
                    resolvers: vec![super::udp_resolver(addr)],
                    ..dns_cfg(&["tailnet.ts.net"])
                };
                state_update(None, Some(dns))
            };
            let primary = || {
                let log = log.lock().unwrap();
                let domains = &log.dns_calls.last().unwrap().match_domains;
                domains == &[ts_host_net::PRIMARY_RESOLVER_DOMAIN]
            };
            actor.ask(with_resolver("192.0.2.53:53")).await.unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            assert!(!primary());
            assert!(
                dns_health_rx.borrow().is_none(),
                "no peer is known yet, so neither is a route"
            );

            // The host's settings stay the same, and only the warning is new.
            let calls = log.lock().unwrap().dns_calls.len();
            actor.ask(empty_peer_state()).await.unwrap();
            assert_eq!(log.lock().unwrap().dns_calls.len(), calls);
            let warning = dns_health_rx.borrow().clone().unwrap();
            assert!(warning.contains("192.0.2.53"), "{warning:?}");

            // Public resolvers are asked over HTTPS, from a socket that bypasses the TUN.
            actor.ask(with_resolver("1.1.1.1:53")).await.unwrap();
            assert!(primary());
            assert!(dns_health_rx.borrow().is_none());

            // So is a server on this host's own address, over the loopback.
            actor.ask(with_resolver("100.64.0.1:53")).await.unwrap();
            assert!(primary());
            assert!(dns_health_rx.borrow().is_none());

            actor.ask(with_resolver("192.0.2.53:53")).await.unwrap();
            assert!(!primary());
            assert!(dns_health_rx.borrow().is_some());
            let no_resolver = state_update(None, Some(dns_cfg(&["tailnet.ts.net"])));
            actor.ask(no_resolver).await.unwrap();
            assert!(!primary());
            assert!(dns_health_rx.borrow().is_none());
        }

        // Route failure in PeerState must not prevent a DNS withdrawal or suppress a DNS failure
        // health warning (Go v1.106.0 wgengine/userspace.go:913-951).
        #[tokio::test]
        async fn route_failure_does_not_suppress_dns_withdrawal_or_health_warning() {
            let (actor, _env, prefs, dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();

            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();

            // Inject both a route failure and a DNS withdrawal failure on the same PeerState.
            {
                let mut l = log.lock().unwrap();
                l.route_results.push_back(Err("route busy".into()));
                l.dns_results.push_back(Err("revert busy".into()));
            }
            prefs.accept_dns.send_replace(false);
            actor.ask(empty_peer_state()).await.unwrap();

            let l = log.lock().unwrap();
            assert_eq!(l.dns_calls.len(), 2);
            assert!(
                l.dns_calls[1].nameservers.is_empty(),
                "withdrawal must still run after a route failure"
            );
            assert_eq!(
                l.teardowns, 0,
                "a live route error keeps the previous routes"
            );
            assert!(
                dns_health_rx
                    .borrow()
                    .as_deref()
                    .is_some_and(|w| w.contains("revert busy")),
                "DNS error must still be recorded as a health warning"
            );
        }

        // Explicit empty desired config (future engine-block hook for Go local.go:7199-7204)
        // withdraws DNS and keeps empty as the last desired config across a major link change.
        #[tokio::test]
        async fn explicit_empty_desired_config_withdraws_and_stays_empty_on_link_change() {
            let (actor, _env, _prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();

            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();

            actor
                .ask(ReconcileExplicitDnsForTest(HostDns::default()))
                .await
                .unwrap();
            actor.ask(MajorLinkChange).await.unwrap();

            let dns_calls = log.lock().unwrap().dns_calls.clone();
            assert_eq!(dns_calls.len(), 3);
            assert!(dns_calls[1].nameservers.is_empty());
            assert!(
                dns_calls[2].nameservers.is_empty(),
                "major link change must not resurrect stale DNS after explicit withdrawal"
            );
        }

        // The self key expires with no event after it (a removed node is already blocked, so no
        // block edge follows, and no map or peer change arrives): the actor's own expiry timer
        // withdraws host DNS (Go v1.106.0 ipn/ipnlocal/local.go:1980-1988, node_backend.go:1515-1517).
        #[tokio::test]
        async fn self_key_expiry_with_no_later_event_withdraws_host_dns() {
            let (actor, _env, _prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();

            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            let mut expiring = fixture_node();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            expiring.node_key_expiry = chrono::DateTime::from_timestamp(now + 1, 0);
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: expiring,
                })
                .await
                .unwrap();
            assert_eq!(
                log.lock().unwrap().dns_calls.len(),
                1,
                "installed while live"
            );

            tokio::time::timeout(Duration::from_secs(10), async {
                while log.lock().unwrap().dns_calls.len() < 2 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("the expiry withdraws host DNS with no other event");
            let dns_calls = log.lock().unwrap().dns_calls.clone();
            assert_eq!(dns_calls.len(), 2);
            assert_eq!(dns_calls[0].nameservers, magic_dns());
            assert!(dns_calls[1].nameservers.is_empty());
            assert!(dns_calls[1].match_domains.is_empty());
        }

        // A major link change that lands after a live gate closed (accept_dns turned off) but
        // before the event that reconciles it reapplies the withdrawal, not the cached enabled
        // config; the withdrawal then stays the last desired config.
        #[tokio::test]
        async fn major_link_change_applies_the_live_gates_before_reapplying() {
            let (actor, _env, prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();

            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();

            // The preference changes; its PeerState republish has not arrived yet.
            prefs.accept_dns.send_replace(false);
            actor.ask(MajorLinkChange).await.unwrap();
            actor.ask(MajorLinkChange).await.unwrap();

            let dns_calls = log.lock().unwrap().dns_calls.clone();
            assert_eq!(dns_calls.len(), 3);
            assert_eq!(dns_calls[0].nameservers, magic_dns());
            for call in &dns_calls[1..] {
                assert!(call.nameservers.is_empty(), "no enabled config reinstalled");
                assert!(call.match_domains.is_empty());
                assert_eq!(call.if_name, "tun0");
            }
        }

        // Selecting an exit node with DoH DNS proxy promotes host DNS from split to primary;
        // clearing the exit node returns it to split DNS
        // (Go v1.106.0 ipn/ipnlocal/node_backend.go:1674-1690, net/dns/manager.go:394-400).
        #[tokio::test]
        async fn exit_node_toggle_switches_between_split_and_primary_host_dns() {
            let (actor, _env, prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            let exit = super::exit_peer("exit1", "100.64.0.2", 41234);
            let peer_state = Arc::new(PeerState {
                peers: super::peer_db_with(&exit),
                upserts: Default::default(),
                deletions: Default::default(),
                silent_disco: false,
                withdrawn: false,
                self_key: None,
                map: None,
            });

            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();

            // Select exit node + republish PeerState -> primary resolver (empty match_domains).
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit1".into()),
                )));
            actor.ask(peer_state.clone()).await.unwrap();

            // Clear exit node + republish PeerState -> back to split DNS.
            prefs.exit_node.send_replace(None);
            actor.ask(peer_state).await.unwrap();

            let dns_calls = log.lock().unwrap().dns_calls.clone();
            assert_eq!(dns_calls.len(), 3);
            assert_eq!(dns_calls[0].nameservers, magic_dns());
            assert_eq!(dns_calls[0].search_domains, vec!["tailnet.ts.net"]);
            assert_eq!(dns_calls[1].nameservers, magic_dns());
            assert_eq!(dns_calls[1].search_domains, vec!["tailnet.ts.net"]);
            assert_eq!(
                dns_calls[1].match_domains,
                vec![ts_host_net::PRIMARY_RESOLVER_DOMAIN]
            );
            assert_eq!(dns_calls[2], dns_calls[0]);
        }

        // The host's resolver settings follow the selected exit node through the peer updates, with
        // LAN access on, so a wrong answer would send names to the resolver of the local network.
        //
        // The host stays on quad-100 alone while the selection stands and Go has default resolvers
        // (v1.106.0 ipn/ipnlocal/node_backend.go:1674-1730, net/dns/manager.go:394-400):
        // the exit node's proxy (ipn/ipnlocal/local.go:8359-8416 looks neither at its routes nor at
        // its expiry), the tailnet's resolvers, also while none can be reached, or the resolvers of
        // a WireGuard-only exit node. Without any of these Go adds the fallback resolvers, and an
        // empty list leaves the host on its own resolver (node_backend.go:1711-1729). That is also
        // so when the exit node's proxy was the only default resolver and the peer disappears.
        #[tokio::test]
        async fn peer_updates_choose_the_host_resolver_for_the_selected_exit_node() {
            let resolver = |addr: &str| ts_control::DnsResolver {
                transport: ts_control::ResolverTransport::Udp(addr.parse().unwrap()),
                use_with_exit_node: false,
            };
            let proxy = super::exit_peer("exit1", "100.64.0.2", 41234);
            let plain = super::tailnet_peer("exit1", 2, "100.64.0.2", &["0.0.0.0/0"]);
            let lost_default = |exit: &ts_control::Node| ts_control::Node {
                accepted_routes: vec![],
                ..exit.clone()
            };
            let expired = |exit: &ts_control::Node| ts_control::Node {
                expired: true,
                ..exit.clone()
            };
            let wireguard = ts_control::Node {
                is_wireguard_only: true,
                exit_node_dns_resolvers: vec![resolver("10.0.0.53:53")],
                ..plain.clone()
            };
            // Without an exit node, 1.1.1.1 is asked over DoH from the host and 198.51.100.53
            // cannot be asked at all.
            let public = vec![resolver("1.1.1.1:53")];
            let unreachable = vec![resolver("198.51.100.53:53")];

            for (resolvers, peers, cleared) in [
                (
                    vec![],
                    vec![
                        (Some(proxy.clone()), true),
                        (Some(lost_default(&proxy)), true),
                        (Some(expired(&proxy)), true),
                        (Some(plain.clone()), false),
                        (Some(wireguard), true),
                        (None, false),
                    ],
                    false,
                ),
                (
                    unreachable,
                    vec![
                        (Some(plain.clone()), true),
                        (Some(lost_default(&plain)), true),
                        (Some(expired(&plain)), true),
                        (None, true),
                    ],
                    false,
                ),
                (
                    public,
                    vec![(Some(lost_default(&plain)), true), (None, true)],
                    true,
                ),
            ] {
                let (actor, _env, prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
                let (host, log) = FakeHostNet::pair();
                let mut dns = dns_cfg(&["tailnet.ts.net"]);
                dns.resolvers = resolvers;
                actor.ask(state_update(None, Some(dns))).await.unwrap();
                prefs.exit_node_allow_lan_access.send_replace(true);
                prefs
                    .exit_node
                    .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                        ts_control::StableNodeId("exit1".into()),
                    )));
                actor
                    .ask(AttachHostForTest {
                        host,
                        if_name: "tun0".into(),
                        self_node: fixture_node(),
                    })
                    .await
                    .unwrap();
                let host_has_only_quad_100 = || {
                    let dns = log.lock().unwrap().dns_calls.last().unwrap().clone();
                    assert!(!dns.nameservers.is_empty(), "{dns:?}");
                    dns.match_domains == [ts_host_net::PRIMARY_RESOLVER_DOMAIN]
                };

                for (exit, primary) in &peers {
                    let state = peer_state_with(&exit.iter().collect::<Vec<_>>());
                    actor.ask(state).await.unwrap();
                    assert_eq!(host_has_only_quad_100(), *primary, "{exit:?}");
                    let view = actor.ask(super::super::DnsViewForTest).await.unwrap();
                    let own = exit
                        .as_ref()
                        .map(|exit| exit.exit_node_dns_resolvers.clone());
                    assert_eq!(view.exit_node_dns_resolvers, own.unwrap_or_default());
                }
                prefs.exit_node.send_replace(None);
                actor.ask(peer_state_with(&[&plain])).await.unwrap();
                assert_eq!(host_has_only_quad_100(), cleared, "selection cleared");
            }
        }

        // The settings of a map and its peers reach the host in one step, as in Go, which builds both
        // under one lock (v1.106.0 ipn/ipnlocal/node_backend.go:1247-1250,1674-1689). Every map here
        // needs quad-100 as the primary resolver, for another reason than the one before it, and with
        // LAN access on an ordinary name goes to the local network whenever the host leaves it.
        #[tokio::test]
        async fn the_host_never_leaves_quad_100_between_maps_that_need_it() {
            use ts_control::{Epoch, FoldedMap, SessionOpen};

            use crate::peer_tracker::{Install, LegacyBits, PeerTracker, RepublishState};

            let (actor, env, prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let tracker = PeerTracker::spawn((
                env.clone(),
                watch::channel(None).1,
                watch::channel(None).1,
                watch::channel(Epoch::initial()).1,
            ));
            tracker.ask(RepublishState).await.unwrap();
            prefs.exit_node_allow_lan_access.send_replace(true);
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit1".into()),
                )));
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            let before = log.lock().unwrap().dns_calls.len();

            let proxy = super::exit_peer("exit1", "100.64.0.2", 41234);
            let plain = super::tailnet_peer("exit1", 2, "100.64.0.2", &["0.0.0.0/0"]);
            let global = vec![super::udp_resolver("1.1.1.1:53")];
            let no_global = Vec::new();
            for (step, (exit, resolvers)) in [
                (&proxy, &no_global), // the first map
                (&plain, &global),
                (&proxy, &no_global),
                (&proxy, &no_global), // changes no peer and restates only the DNS config
                (&plain, &global),
            ]
            .into_iter()
            .enumerate()
            {
                let suffix = format!("map{step}.ts.net");
                let restates_nodes = step != 3;
                let update = state_update(
                    restates_nodes.then(fixture_node),
                    Some(DnsConfig {
                        resolvers: resolvers.clone(),
                        ..dns_cfg(&[&suffix])
                    }),
                );
                let install = Install {
                    epoch: Epoch::initial(),
                    open: match step {
                        0 => SessionOpen::Fresh,
                        _ => SessionOpen::Continuing,
                    },
                    blocked: false,
                    map: Arc::new(FoldedMap {
                        self_node: Some(Arc::new(fixture_node())),
                        peers: Arc::new([(exit.id, Arc::new(exit.clone()))].into()),
                        ..FoldedMap::default()
                    }),
                    cache_ack: None,
                    legacy: LegacyBits {
                        peers: restates_nodes,
                        node: restates_nodes,
                        whole_netmap: true,
                        ..LegacyBits::default()
                    },
                    update: None,
                };
                assert!(
                    crate::control_runner::test_support::publish_map(&env, update, install).await
                );
                let arrived = || {
                    let log = log.lock().unwrap();
                    let last = log.dns_calls.last();
                    last.is_some_and(|dns| dns.search_domains == [suffix.as_str()])
                };
                tokio::time::timeout(Duration::from_secs(10), async {
                    while !arrived() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("the host gets the settings of the map");
            }
            let calls = log.lock().unwrap().dns_calls.split_off(before);
            assert_eq!(calls.len(), 5, "one call for each map: {calls:?}");
            for dns in calls {
                assert_eq!(dns.match_domains, [ts_host_net::PRIMARY_RESOLVER_DOMAIN]);
                assert_eq!(dns.nameservers, magic_dns());
            }
        }

        // Go leaves an empty DNS config behind a logout, until the next session has a netmap (v1.106.0
        // ipn/ipnlocal/local.go:7194-7204,7491-7509,8890): the host gets its resolver back, and no
        // query goes to a resolver of the old session, with and without a peer in it.
        #[tokio::test]
        async fn a_logout_takes_the_dns_settings_away() {
            use ts_control::{Epoch, FoldedMap, SessionOpen};

            use crate::{
                magic_dns::plan_question,
                peer_tracker::{Block, Install, LegacyBits, PeerTracker, RepublishState, Reset},
            };

            let exit = super::tailnet_peer("exit1", 2, "100.64.0.2", &["0.0.0.0/0"]);
            // The last node was already withdrawn, for an expired key.
            for (exit, blocked) in [(None, false), (Some(exit), false), (None, true)] {
                let (actor, env, prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
                let epoch = watch::Sender::new(Epoch::initial());
                let tracker = PeerTracker::spawn((
                    env.clone(),
                    watch::channel(None).1,
                    watch::channel(None).1,
                    epoch.subscribe(),
                ));
                tracker.ask(RepublishState).await.unwrap();
                prefs.exit_node_allow_lan_access.send_replace(true);
                prefs
                    .exit_node
                    .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                        ts_control::StableNodeId("exit1".into()),
                    )));
                let (host, log) = FakeHostNet::pair();
                actor
                    .ask(AttachHostForTest {
                        host,
                        if_name: "tun0".into(),
                        self_node: fixture_node(),
                    })
                    .await
                    .unwrap();

                let login = async |epoch| {
                    let update = state_update(
                        Some(fixture_node()),
                        Some(DnsConfig {
                            resolvers: vec![super::udp_resolver("127.0.0.53:53")],
                            ..dns_cfg(&["tailnet.ts.net"])
                        }),
                    );
                    let peers = exit.iter().map(|exit| (exit.id, Arc::new(exit.clone())));
                    let install = Install {
                        epoch,
                        open: SessionOpen::Fresh,
                        blocked: false,
                        map: Arc::new(FoldedMap {
                            self_node: Some(Arc::new(fixture_node())),
                            peers: Arc::new(peers.collect()),
                            ..FoldedMap::default()
                        }),
                        cache_ack: None,
                        legacy: LegacyBits {
                            peers: true,
                            node: true,
                            whole_netmap: true,
                            ..LegacyBits::default()
                        },
                        update: None,
                    };
                    let publish = crate::control_runner::test_support::publish_map;
                    assert!(publish(&env, update, install).await);
                };
                let host_uses_quad_100 = async |expected: bool| {
                    let arrived = || {
                        let log = log.lock().unwrap();
                        let dns = log.dns_calls.last();
                        dns.is_some_and(|dns| dns.nameservers.is_empty() != expected)
                    };
                    tokio::time::timeout(Duration::from_secs(10), async {
                        while !arrived() {
                            tokio::task::yield_now().await;
                        }
                    })
                    .await
                    .expect("the host follows");
                };
                let query = super::build_query(0x1234, &["example", "com"]);
                let resolvers = async || {
                    let view = actor.ask(super::super::DnsViewForTest).await.unwrap();
                    plan_question(&view, &query).1.len()
                };

                login(Epoch::initial()).await;
                host_uses_quad_100(true).await;
                assert_eq!(resolvers().await, 1);

                if blocked {
                    let epoch = Epoch::initial();
                    env.publish(Block { epoch }).await.unwrap();
                }
                let next = Epoch::initial().next();
                epoch.send_replace(next);
                env.publish(Reset { epoch: next }).await.unwrap();
                tokio::time::timeout(Duration::from_secs(10), async {
                    let view = async || actor.ask(super::super::DnsViewForTest).await.unwrap();
                    while view().await.cfg != DnsConfig::default() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("the settings go");
                host_uses_quad_100(false).await;
                assert_eq!(resolvers().await, 0);
                tracker.ask(RepublishState).await.unwrap();
                actor.ask(MajorLinkChange).await.unwrap();
                host_uses_quad_100(false).await;
                assert_eq!(resolvers().await, 0, "still logged out");

                login(next).await;
                host_uses_quad_100(true).await;
                assert_eq!(resolvers().await, 1);
            }
        }

        // Go v1.106.0 ipn/ipnlocal/local.go:7199-7204: on NeedsLogin (an expired key, a re-auth,
        // a removed node) Go blocks engine updates and reconfigures with an empty router and DNS
        // config. A withdrawn peer snapshot clears every host route into the TUN and host DNS; a
        // link change keeps DNS off; the next snapshot that is not withdrawn restores both.
        #[tokio::test]
        async fn a_withdrawn_tunnel_clears_host_routes_and_dns_until_recovery() {
            let (_guard, messages) = ts_test_util::log_messages();
            let (actor, env, prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    // Without the attribute, macOS folds the peer routes into `100.64.0.0/10`,
                    // unless another interface of the test host is in that range.
                    self_node: super::node_with_one_cgnat(Some(false)),
                })
                .await
                .unwrap();
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit".to_owned()),
                )));
            let exit = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            let peer = super::tailnet_peer("peer", 3, "100.64.0.3", &[]);
            let live = peer_state_with(&[&exit, &peer]);
            let withdrawn = Arc::new(PeerState {
                withdrawn: true,
                ..(*live).clone()
            });
            let default_v4: ipnet::Ipv4Net = "0.0.0.0/0".parse().unwrap();
            let peer_v4: ipnet::Ipv4Net = "100.64.0.3/32".parse().unwrap();

            actor.ask(live.clone()).await.unwrap();
            {
                let l = log.lock().unwrap();
                let routes = l.route_calls.last().unwrap();
                assert!(routes.routed.contains(&default_v4));
                assert!(routes.routed.contains(&peer_v4));
                assert_eq!(l.dns_calls.last().unwrap().nameservers, magic_dns());
            }

            assert!(!*env.exit_node_bypassed.borrow());

            actor.ask(withdrawn.clone()).await.unwrap();
            actor.ask(MajorLinkChange).await.unwrap();
            let before = log.lock().unwrap().route_calls.len();
            actor.ask(super::super::UnderlayMoved).await.unwrap();
            assert!(log.lock().unwrap().route_calls.len() > before);
            assert!(*env.exit_node_bypassed.borrow());
            {
                let l = log.lock().unwrap();
                let routes = l.route_calls.last().unwrap();
                assert_eq!(routes.if_name, "tun0");
                assert!(routes.routed.is_empty(), "{:?}", routes.routed);
                assert!(routes.routed_v6.is_empty(), "{:?}", routes.routed_v6);
                assert!(routes.lan_routes.is_empty() && routes.lan_routes_v6.is_empty());
                assert!(routes.local_routes.is_empty() && routes.local_routes_v6.is_empty());
                let dns = l.dns_calls.last().unwrap();
                assert!(dns.nameservers.is_empty() && dns.match_domains.is_empty());
                assert_eq!(l.teardowns, 0);
            }

            actor.ask(live).await.unwrap();
            let l = log.lock().unwrap();
            let routes = l.route_calls.last().unwrap();
            assert!(routes.routed.contains(&default_v4));
            assert!(routes.routed.contains(&peer_v4));
            assert_eq!(l.dns_calls.last().unwrap().nameservers, magic_dns());
            assert!(!*env.exit_node_bypassed.borrow());
            let mut messages = messages.lock().unwrap().clone();
            messages.retain(|message| message.contains("does not go through the exit node"));
            assert_eq!(messages.len(), 1, "{messages:?}");
        }

        /// While the tunnel is withdrawn, a new selection counts although the host refuses the routes.
        /// The warning about the bypassed exit node follows it at once, in both directions.
        #[tokio::test]
        async fn the_bypass_warning_follows_the_selection_when_the_host_refuses_the_routes() {
            let (actor, env, prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            let exit =
                ts_control::ExitNodeSelector::StableId(ts_control::StableNodeId("exit".to_owned()));
            let peer = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            actor
                .ask(Arc::new(PeerState {
                    withdrawn: true,
                    ..(*peer_state_with(&[&peer])).clone()
                }))
                .await
                .unwrap();
            for (selector, want) in [(Some(exit), true), (None, false)] {
                let busy = Err("route busy".to_owned());
                log.lock().unwrap().route_results.push_back(busy);
                prefs.exit_node.send_replace(selector);
                actor
                    .ask(super::super::ApplyHostRoutesNow::default())
                    .await
                    .unwrap();
                assert!(log.lock().unwrap().route_results.is_empty());
                assert_eq!(*env.exit_node_bypassed.borrow(), want);
            }
        }

        /// The routes come back after a failed try, because the firewall follows a new port or because
        /// rules are put back. DNS must come back with them, since nothing is left to retry then.
        #[tokio::test]
        async fn routes_that_come_back_for_another_reason_bring_dns_back() {
            for rules in [false, true] {
                if rules && !cfg!(target_os = "linux") {
                    continue;
                }
                let (actor, log, _keep) = start_with_dns(false).await;
                let peer = super::tailnet_peer("peer", 3, "100.64.0.3", &[]);
                let live = peer_state_with(&[&peer]);
                let withdrawn = Arc::new(PeerState {
                    withdrawn: true,
                    ..(*live).clone()
                });
                actor.ask(withdrawn).await.unwrap();
                assert_eq!(registered(&log), Vec::<std::net::IpAddr>::new());
                let busy = Err("route busy".to_owned());
                log.lock().unwrap().route_results.push_back(busy);
                actor.ask(live).await.unwrap();
                assert_eq!(registered(&log), Vec::<std::net::IpAddr>::new());
                match rules {
                    #[cfg(target_os = "linux")]
                    true => actor.ask(super::super::RulesDeleted).await.unwrap(),
                    _ => actor.ask(super::super::UnderlayMoved).await.unwrap(),
                }
                assert_eq!(registered(&log), magic_dns(), "rules: {rules}");
            }
        }

        /// Without its netlink socket, the node checks its rules every 10 s. If nothing is missing, that
        /// must not reach the resolver of the host or fill the log.
        #[tokio::test]
        async fn a_check_of_the_rules_leaves_the_dns_settings_alone() {
            let (actor, log, _keep) = start_with_dns(false).await;
            let peer = super::tailnet_peer("peer", 3, "100.64.0.3", &[]);
            actor.ask(peer_state_with(&[&peer])).await.unwrap();
            let before = log.lock().unwrap().dns_calls.len();
            assert!(before > 0);
            let (_guard, messages) = ts_test_util::log_messages();
            for _ in 0..3 {
                actor.ask(super::super::RulesDeleted).await.unwrap();
            }
            let log = log.lock().unwrap();
            assert_eq!((log.restores, log.dns_calls.len()), (3, before));
            // A debug line, and only on macOS.
            let mut messages = messages.lock().unwrap();
            messages.retain(|message| message != "should_use_one_cgnat_route");
            assert!(messages.is_empty(), "{messages:?}");
        }

        /// A stop takes the policy rules out. A check that waits then, or comes later, must not put them
        /// back.
        #[tokio::test]
        async fn a_check_of_the_rules_does_not_outlive_the_stop() {
            let (actor, log, _keep) = start_with_dns(false).await;
            actor.ask(super::super::RulesDeleted).await.unwrap();
            assert_eq!(log.lock().unwrap().restores, 1);
            let applies = log.lock().unwrap().route_calls.len();
            for _ in 0..3 {
                actor.tell(super::super::RulesDeleted).await.unwrap();
            }
            TunActor::stop(&actor).await;
            // The watch ends with this error.
            assert!(actor.ask(super::super::RulesDeleted).await.is_err());
            let log = log.lock().unwrap();
            assert_eq!((log.teardowns, log.after_teardown), (1, 0));
            assert_eq!(
                log.route_calls.len(),
                applies,
                "the ones that waited are gone"
            );
        }

        // Go v1.106.0 ipn/ipnlocal/local.go:7199-7204, wgengine/userspace.go:947: on withdrawal,
        // Go reconfigures DNS with an empty dns.Config{}, so no exit-node DoH is active even when
        // the withdrawn PeerState retains peer rows for status. Neither the withdrawn PeerState nor
        // a StateUpdate arriving while withdrawn may populate `exit_doh` or plan a DoH forward.
        #[tokio::test]
        async fn a_withdrawn_tunnel_clears_exit_doh_until_recovery() {
            let (actor, _env, prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let update = state_update(None, Some(dns_cfg(&["tailnet.ts.net"])));
            actor.ask(update.clone()).await.unwrap();
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit".to_owned()),
                )));
            let exit = super::exit_peer("exit", "100.64.0.9", 1080);
            let expected_doh = exit.peerapi_doh_addr().expect("exit peer has DoH");
            let live = peer_state_with(&[&exit]);
            let withdrawn = Arc::new(PeerState {
                withdrawn: true,
                ..(*live).clone()
            });
            let query = super::build_query(0x1234, &["example", "com"]);
            let pkt = super::quad100_query_packet("100.64.0.1:53000".parse().unwrap(), &query);

            // Live snapshot: exit_doh is populated and an external query plans a DoH forward.
            actor.ask(live.clone()).await.unwrap();
            let live_view = actor.ask(super::super::DnsViewForTest).await.unwrap();
            assert_eq!(live_view.exit_doh, Some(expected_doh));
            assert!(
                matches!(
                    super::super::plan_intercept(&live_view, &pkt),
                    super::super::Intercept::Forward {
                        plan: crate::magic_dns::RecursivePlan::Doh(addr),
                        ..
                    } if addr == expected_doh
                ),
                "live exit peer plans a DoH forward"
            );

            // Withdrawn snapshot retaining the exit peer row: exit_doh is cleared and no DoH
            // forward is planned.
            actor.ask(withdrawn).await.unwrap();
            let withdrawn_view = actor.ask(super::super::DnsViewForTest).await.unwrap();
            assert_eq!(
                withdrawn_view.exit_doh, None,
                "withdrawn PeerState must not populate exit_doh"
            );
            let host_dials = |view: &crate::magic_dns::DnsView| {
                let public = ts_control::DnsResolver {
                    transport: ts_control::ResolverTransport::Udp("1.1.1.1:53".parse().unwrap()),
                    use_with_exit_node: false,
                };
                let (scheduled, _) =
                    crate::dns_forward_encrypted::plan_scheduled_upstreams(Some(view), &[public]);
                scheduled.iter().any(|entry| {
                    matches!(&entry.target, crate::dns_forward_encrypted::UpstreamTarget::Encrypted(up)
                        if up.dial_addrs.iter().any(|to| to.transport.is_outside()))
                })
            };
            assert!(
                !host_dials(&withdrawn_view),
                "the exit node is still selected: nothing may be dialed from the host"
            );
            assert!(
                matches!(
                    super::super::plan_intercept(&withdrawn_view, &pkt),
                    super::super::Intercept::Reply { .. }
                ),
                "withdrawn tunnel must not plan an exit-node DoH forward"
            );

            // A StateUpdate arriving while still withdrawn must not re-populate exit_doh.
            actor.ask(update.clone()).await.unwrap();
            let after_update_view = actor.ask(super::super::DnsViewForTest).await.unwrap();
            assert_eq!(
                after_update_view.exit_doh, None,
                "StateUpdate while withdrawn must not re-populate exit_doh"
            );
            assert!(!host_dials(&after_update_view), "after a StateUpdate");
            prefs.exit_node.send_replace(None);
            assert!(
                host_dials(&after_update_view),
                "the user cleared the selection"
            );
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit".to_owned()),
                )));

            // Recovery: a live snapshot restores exit_doh.
            actor.ask(live).await.unwrap();
            let recovered_view = actor.ask(super::super::DnsViewForTest).await.unwrap();
            assert_eq!(recovered_view.exit_doh, Some(expected_doh));

            // A StateUpdate after recovery keeps exit_doh: the guard holds only while withdrawn.
            actor.ask(update).await.unwrap();
            let after_recovery_view = actor.ask(super::super::DnsViewForTest).await.unwrap();
            assert_eq!(
                after_recovery_view.exit_doh,
                Some(expected_doh),
                "StateUpdate after recovery must keep exit_doh"
            );
        }

        // The same for the resolvers of a WireGuard-only exit node, through a withdrawn snapshot and
        // through a map that arrives while withdrawn.
        #[tokio::test]
        async fn a_withdrawn_tunnel_clears_the_resolvers_of_the_exit_node_until_recovery() {
            let (actor, _env, prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit".to_owned()),
                )));
            let own = vec![super::udp_resolver("10.0.0.53:53")];
            let live = peer_state_with(&[&ts_control::Node {
                is_wireguard_only: true,
                exit_node_dns_resolvers: own.clone(),
                ..super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"])
            }]);
            let withdrawn = Arc::new(PeerState {
                withdrawn: true,
                ..(*live).clone()
            });
            let resolvers = async || {
                let view = actor.ask(super::super::DnsViewForTest).await.unwrap();
                view.exit_node_dns_resolvers.clone()
            };
            actor.ask(live.clone()).await.unwrap();
            assert_eq!(resolvers().await, own);
            actor.ask(withdrawn).await.unwrap();
            assert_eq!(resolvers().await, []);
            let map = state_update(None, Some(dns_cfg(&["tailnet.ts.net"])));
            actor.ask(map).await.unwrap();
            assert_eq!(resolvers().await, []);
            actor.ask(live).await.unwrap();
            assert_eq!(resolvers().await, own);
        }

        // A failed recovery keeps the withdrawn routes (the rollback of HostNet::apply_routes), so
        // nothing routes 100.100.100.100 into the TUN: host DNS stays withdrawn until the routes of
        // a live snapshot go in, by a peer update or a link change. A withdrawal whose only
        // failure is deleting an old route counts as in, and the failure is router health, as Go
        // returns delete failures from router.Set (v1.106.0
        // wgengine/router/osrouter/router_linux.go:1901-1918, wgengine/userspace.go:916-918).
        #[tokio::test]
        async fn failed_recovery_from_withdrawal_keeps_host_dns_withdrawn() {
            let (actor, _env, prefs, _dns_health_rx, router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit".to_owned()),
                )));
            let exit = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            let live = peer_state_with(&[&exit]);
            let withdrawn = Arc::new(PeerState {
                withdrawn: true,
                ..(*live).clone()
            });
            let dns_on = |log: &Arc<Mutex<FakeHostLog>>| {
                !log.lock()
                    .unwrap()
                    .dns_calls
                    .last()
                    .unwrap()
                    .nameservers
                    .is_empty()
            };

            actor.ask(live.clone()).await.unwrap();
            assert!(dns_on(&log));

            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("cleanup: 0.0.0.0/1: busy".into()));
            actor.ask(withdrawn).await.unwrap();
            assert_eq!(
                router_health_rx.borrow().as_deref(),
                Some("not all host routes are right yet: 0.0.0.0/1: busy")
            );
            assert!(!dns_on(&log));

            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("route busy".into()));
            actor.ask(live.clone()).await.unwrap();
            assert!(!dns_on(&log), "DNS came back without a route to it");
            assert_eq!(
                router_health_rx.borrow().as_deref(),
                Some("route program command failed: route busy")
            );
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("route busy".into()));
            actor.ask(MajorLinkChange).await.unwrap();
            assert!(
                !dns_on(&log),
                "a failing link-change retry brought DNS back"
            );

            // A link change whose route apply goes in brings DNS back even with LAN access off.
            actor.ask(MajorLinkChange).await.unwrap();
            assert!(dns_on(&log));
            assert!(router_health_rx.borrow().is_none());
            assert_eq!(log.lock().unwrap().teardowns, 0);
        }

        #[tokio::test]
        async fn link_change_retries_withdrawn_route_recovery_without_exit_node() {
            let (actor, _env, _prefs, _dns_health_rx, router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            let peer = super::tailnet_peer("peer-a", 2, "100.64.0.2", &["10.42.0.0/16"]);
            let live = peer_state_with(&[&peer]);
            let withdrawn = Arc::new(PeerState {
                withdrawn: true,
                ..(*live).clone()
            });
            let dns_on = |log: &Arc<Mutex<FakeHostLog>>| {
                !log.lock()
                    .unwrap()
                    .dns_calls
                    .last()
                    .unwrap()
                    .nameservers
                    .is_empty()
            };

            actor.ask(live.clone()).await.unwrap();
            assert!(dns_on(&log));
            actor.ask(withdrawn).await.unwrap();
            assert!(!dns_on(&log));

            // Live snapshot fails to restore routes: routes stay withdrawn and DNS stays off.
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("route busy".into()));
            actor.ask(live).await.unwrap();
            assert!(!dns_on(&log));

            // A failing link-change retry keeps DNS withdrawn.
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("still busy".into()));
            actor.ask(MajorLinkChange).await.unwrap();
            assert!(!dns_on(&log));
            assert_eq!(
                router_health_rx.borrow().as_deref(),
                Some("route program command failed: still busy")
            );

            // Next link change retries without an exit node or LAN access, passes exit_node=false,
            // installs the live routes, and restores DNS.
            actor.ask(MajorLinkChange).await.unwrap();
            assert!(dns_on(&log));
            assert!(router_health_rx.borrow().is_none());
            let l = log.lock().unwrap();
            let last_routes = l.route_calls.last().unwrap();
            assert!(!last_routes.routed.contains(&"0.0.0.0/0".parse().unwrap()));
            assert!(last_routes.local_routes.is_empty());
            assert!(last_routes.lan_routes.is_empty());
        }

        // If deleting an old route fails during withdrawal (`RouteCleanup`), `MajorLinkChange`
        // must retry the empty withdrawal apply even with LAN access off until it succeeds, then
        // stop issuing redundant applies on later link changes.
        #[tokio::test]
        async fn link_change_retries_incomplete_withdrawal_cleanup_until_it_succeeds() {
            let (actor, _env, prefs, _dns_health_rx, router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit".to_owned()),
                )));
            let exit = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            let live = peer_state_with(&[&exit]);
            let withdrawn = Arc::new(PeerState {
                withdrawn: true,
                ..(*live).clone()
            });
            let dns_on = |log: &Arc<Mutex<FakeHostLog>>| {
                !log.lock()
                    .unwrap()
                    .dns_calls
                    .last()
                    .unwrap()
                    .nameservers
                    .is_empty()
            };

            actor.ask(live.clone()).await.unwrap();
            assert!(dns_on(&log));

            // Withdrawal fails to delete 0.0.0.0/1 (`RouteCleanup`).
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("cleanup: 0.0.0.0/1: busy".into()));
            actor.ask(withdrawn.clone()).await.unwrap();
            assert_eq!(
                router_health_rx.borrow().as_deref(),
                Some("not all host routes are right yet: 0.0.0.0/1: busy")
            );
            assert!(!dns_on(&log));
            let after_withdraw = log.lock().unwrap().route_calls.len();

            // First MajorLinkChange retries the empty withdrawal apply and fails again.
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("cleanup: 0.0.0.0/1: still busy".into()));
            actor.ask(MajorLinkChange).await.unwrap();
            assert_eq!(
                log.lock().unwrap().route_calls.len(),
                after_withdraw + 1,
                "MajorLinkChange must retry incomplete withdrawal cleanup"
            );
            assert_eq!(
                router_health_rx.borrow().as_deref(),
                Some("not all host routes are right yet: 0.0.0.0/1: still busy")
            );
            assert!(!dns_on(&log));

            // Next MajorLinkChange retries again, succeeds, and clears router health while keeping
            // DNS withdrawn.
            actor.ask(MajorLinkChange).await.unwrap();
            {
                let l = log.lock().unwrap();
                assert_eq!(l.route_calls.len(), after_withdraw + 2);
                let last_routes = l.route_calls.last().unwrap();
                assert!(last_routes.routed.is_empty());
                assert!(last_routes.local_routes.is_empty());
                assert!(last_routes.lan_routes.is_empty());
            }
            assert!(router_health_rx.borrow().is_none());
            assert!(!dns_on(&log));

            // Once withdrawal cleanup has succeeded, another MajorLinkChange must not cause a
            // redundant route apply.
            actor.ask(MajorLinkChange).await.unwrap();
            assert_eq!(
                log.lock().unwrap().route_calls.len(),
                after_withdraw + 2,
                "clean withdrawal must not trigger redundant route applies on link change"
            );

            // A fresh clean withdrawal also does not trigger redundant applies on MajorLinkChange.
            actor.ask(live).await.unwrap();
            assert!(dns_on(&log));
            actor.ask(withdrawn).await.unwrap();
            assert!(!dns_on(&log));
            let after_clean_withdraw = log.lock().unwrap().route_calls.len();
            actor.ask(MajorLinkChange).await.unwrap();
            assert_eq!(log.lock().unwrap().route_calls.len(), after_clean_withdraw);
        }

        // If a live apply installs the new routes but fails to delete an obsolete route
        // (`RouteCleanup`), DNS follows the live routes while `MajorLinkChange` still retries the
        // incomplete apply until cleanup succeeds.
        #[tokio::test]
        async fn link_change_retries_incomplete_live_route_cleanup_after_recovery() {
            let (actor, _env, prefs, _dns_health_rx, router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit".to_owned()),
                )));
            let exit = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            let live = peer_state_with(&[&exit]);
            let withdrawn = Arc::new(PeerState {
                withdrawn: true,
                ..(*live).clone()
            });
            let dns_on = |log: &Arc<Mutex<FakeHostLog>>| {
                !log.lock()
                    .unwrap()
                    .dns_calls
                    .last()
                    .unwrap()
                    .nameservers
                    .is_empty()
            };

            actor.ask(live.clone()).await.unwrap();
            assert!(dns_on(&log));

            // Withdrawal fails to delete 0.0.0.0/1 (`RouteCleanup`).
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("cleanup: 0.0.0.0/1: busy".into()));
            actor.ask(withdrawn).await.unwrap();
            assert!(!dns_on(&log));

            // Stop using the exit node and recover live, but deleting the stale 0.0.0.0/1 fails
            // again (`RouteCleanup`). Live routes went in so DNS comes back up, yet cleanup is
            // still pending.
            prefs.exit_node.send_replace(None);
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("cleanup: 0.0.0.0/1: still busy".into()));
            actor.ask(live).await.unwrap();
            assert!(
                dns_on(&log),
                "DNS must follow live routes even when obsolete-route cleanup failed"
            );
            assert_eq!(
                router_health_rx.borrow().as_deref(),
                Some("not all host routes are right yet: 0.0.0.0/1: still busy")
            );
            let after_recovery = log.lock().unwrap().route_calls.len();

            // MajorLinkChange must retry the incomplete live apply even though the tunnel is live
            // and LAN access is off.
            actor.ask(MajorLinkChange).await.unwrap();
            assert_eq!(
                log.lock().unwrap().route_calls.len(),
                after_recovery + 1,
                "MajorLinkChange must retry pending live route cleanup"
            );
            assert!(router_health_rx.borrow().is_none());
            assert!(dns_on(&log));

            // Once cleanup succeeds, later MajorLinkChange events do not trigger redundant applies.
            actor.ask(MajorLinkChange).await.unwrap();
            assert_eq!(log.lock().unwrap().route_calls.len(), after_recovery + 1);
        }

        // A transient failure deleting a route during withdrawal must retry on a bounded backoff
        // even without any link or peer-state change, stop once cleanup succeeds, and cancel
        // without applying withdrawn routes if the tunnel becomes live first.
        #[tokio::test(start_paused = true)]
        async fn pending_withdrawal_cleanup_retries_with_bounded_backoff_until_success_or_live() {
            let (actor, _env, prefs, _dns_health_rx, router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit".to_owned()),
                )));
            let exit = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            let live = peer_state_with(&[&exit]);
            let withdrawn = Arc::new(PeerState {
                withdrawn: true,
                ..(*live).clone()
            });
            let dns_on = |log: &Arc<Mutex<FakeHostLog>>| {
                !log.lock()
                    .unwrap()
                    .dns_calls
                    .last()
                    .unwrap()
                    .nameservers
                    .is_empty()
            };

            actor.ask(live.clone()).await.unwrap();
            assert!(dns_on(&log));

            // Withdrawal fails to delete 0.0.0.0/1 (`RouteCleanup`), and the first scheduled retry
            // also fails; the second retry succeeds — with no MajorLinkChange or PeerState.
            {
                let mut l = log.lock().unwrap();
                l.route_results
                    .push_back(Err("cleanup: 0.0.0.0/1: busy".into()));
                l.route_results
                    .push_back(Err("cleanup: 0.0.0.0/1: still busy".into()));
            }
            actor.ask(withdrawn.clone()).await.unwrap();
            assert!(!dns_on(&log));
            let after_withdraw = log.lock().unwrap().route_calls.len();

            // Before the initial 1s backoff elapses, no retry has fired yet.
            tokio::time::advance(Duration::from_millis(500)).await;
            tokio::task::yield_now().await;
            assert_eq!(log.lock().unwrap().route_calls.len(), after_withdraw);

            // At 1s, the first retry runs and fails.
            tokio::time::advance(Duration::from_millis(500)).await;
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                log.lock().unwrap().route_calls.len(),
                after_withdraw + 1,
                "first withdrawal cleanup retry must fire after initial backoff"
            );
            assert_eq!(
                router_health_rx.borrow().as_deref(),
                Some("not all host routes are right yet: 0.0.0.0/1: still busy")
            );

            // Backoff doubles to 2s: 1s later is too early.
            tokio::time::advance(Duration::from_secs(1)).await;
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert_eq!(log.lock().unwrap().route_calls.len(), after_withdraw + 1);

            // At 2s after the first retry, the second retry runs and succeeds.
            tokio::time::advance(Duration::from_secs(1)).await;
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                log.lock().unwrap().route_calls.len(),
                after_withdraw + 2,
                "second withdrawal cleanup retry must fire after doubled backoff"
            );
            assert!(router_health_rx.borrow().is_none());
            assert!(!dns_on(&log));

            // Once cleanup succeeds, advancing time must not schedule further retries.
            tokio::time::advance(Duration::from_secs(120)).await;
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                log.lock().unwrap().route_calls.len(),
                after_withdraw + 2,
                "withdrawal cleanup retries must stop after success"
            );

            // Now arm a withdrawal cleanup retry and transition back to live before it fires:
            // the retry must be cancelled and never apply withdrawn routes over the live state.
            actor.ask(live.clone()).await.unwrap();
            assert!(dns_on(&log));
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("cleanup: 0.0.0.0/1: busy".into()));
            actor.ask(withdrawn).await.unwrap();
            assert!(!dns_on(&log));

            actor.ask(live).await.unwrap();
            assert!(dns_on(&log));
            let after_live = log.lock().unwrap().route_calls.len();

            tokio::time::advance(Duration::from_secs(120)).await;
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            {
                let l = log.lock().unwrap();
                assert_eq!(
                    l.route_calls.len(),
                    after_live,
                    "live transition must cancel pending withdrawal cleanup retry"
                );
                assert!(
                    !l.route_calls.last().unwrap().routed.is_empty(),
                    "live routes must remain intact"
                );
            }
            assert!(dns_on(&log));

            // Even a stale retry message already queued before going live must be ignored.
            actor
                .ask(crate::tun_actor::WithdrawalCleanupRetry { generation: 1 })
                .await
                .unwrap();
            assert_eq!(log.lock().unwrap().route_calls.len(), after_live);
        }

        // Going live while a withdrawal cleanup retry is armed must replace it with a fresh
        // live-mode retry when the live apply leaves cleanup pending (RouteCleanup), complete
        // that cleanup once, and still re-arm cleanly on a later failed withdrawal.
        #[tokio::test(start_paused = true)]
        async fn live_transition_cancels_withdrawal_retry_so_next_withdrawal_rearms() {
            let (actor, _env, prefs, _dns_health_rx, _router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit".to_owned()),
                )));
            let exit = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            let live = peer_state_with(&[&exit]);
            let withdrawn = Arc::new(PeerState {
                withdrawn: true,
                ..(*live).clone()
            });
            async fn settle(d: Duration) {
                tokio::time::advance(d).await;
                for _ in 0..8 {
                    tokio::task::yield_now().await;
                }
            }
            actor.ask(live.clone()).await.unwrap();

            // Withdrawal cleanup fails: retry armed.
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("cleanup: 0.0.0.0/1: busy".into()));
            actor.ask(withdrawn.clone()).await.unwrap();
            // Live recovery also leaves cleanup pending (RouteCleanup), before the retry fires:
            // switches to a fresh live-mode cleanup retry (1s initial backoff) that finishes once.
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("cleanup: 0.0.0.0/1: busy".into()));
            actor.ask(live.clone()).await.unwrap();
            let after_live = log.lock().unwrap().route_calls.len();
            settle(Duration::from_secs(1)).await;
            assert_eq!(log.lock().unwrap().route_calls.len(), after_live + 1);
            settle(Duration::from_secs(5)).await;
            assert_eq!(log.lock().unwrap().route_calls.len(), after_live + 1);

            // A new failed withdrawal must arm a fresh retry that fires after the initial backoff.
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("cleanup: 0.0.0.0/1: busy".into()));
            actor.ask(withdrawn).await.unwrap();
            let after_withdraw = log.lock().unwrap().route_calls.len();
            settle(Duration::from_secs(1)).await;
            assert_eq!(
                log.lock().unwrap().route_calls.len(),
                after_withdraw + 1,
                "a withdrawal after a live transition must re-arm the cleanup retry"
            );
        }

        // A failed DNS revert while withdrawn must retry with bounded backoff even after route
        // cleanup succeeds (or when only DNS revert failed), and stop once the revert succeeds or
        // the tunnel becomes live.
        #[tokio::test(start_paused = true)]
        async fn pending_dns_withdrawal_retries_with_bounded_backoff_until_success_or_live() {
            let (actor, _env, prefs, dns_health_rx, router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit".to_owned()),
                )));
            let exit = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            let live = peer_state_with(&[&exit]);
            let withdrawn = Arc::new(PeerState {
                withdrawn: true,
                ..(*live).clone()
            });
            async fn settle(d: Duration) {
                tokio::time::advance(d).await;
                for _ in 0..8 {
                    tokio::task::yield_now().await;
                }
            }

            actor.ask(live.clone()).await.unwrap();
            assert!(dns_health_rx.borrow().is_none());

            // Case 1: Both route cleanup and DNS revert fail on withdrawal. First retry clears
            // route cleanup while DNS revert still fails; second retry reverts DNS without
            // re-applying routes.
            {
                let mut l = log.lock().unwrap();
                l.route_results
                    .push_back(Err("cleanup: 0.0.0.0/1: busy".into()));
                l.dns_results.push_back(Err("resolvectl busy".into()));
                l.dns_results.push_back(Err("resolvectl still busy".into()));
            }
            actor.ask(withdrawn.clone()).await.unwrap();
            assert!(router_health_rx.borrow().is_some());
            assert!(dns_health_rx.borrow().is_some());
            let routes_after_withdraw = log.lock().unwrap().route_calls.len();
            let dns_after_withdraw = log.lock().unwrap().dns_calls.len();

            // First retry at 1s: route cleanup succeeds, DNS revert still fails.
            settle(Duration::from_secs(1)).await;
            assert!(router_health_rx.borrow().is_none());
            assert!(dns_health_rx.borrow().is_some());
            assert_eq!(
                log.lock().unwrap().route_calls.len(),
                routes_after_withdraw + 1
            );
            assert_eq!(log.lock().unwrap().dns_calls.len(), dns_after_withdraw + 1);

            // Second retry at +2s: DNS revert succeeds; routes are not redundantly re-applied.
            settle(Duration::from_secs(2)).await;
            assert!(dns_health_rx.borrow().is_none());
            assert_eq!(
                log.lock().unwrap().route_calls.len(),
                routes_after_withdraw + 1
            );
            assert_eq!(log.lock().unwrap().dns_calls.len(), dns_after_withdraw + 2);
            assert!(
                log.lock()
                    .unwrap()
                    .dns_calls
                    .last()
                    .unwrap()
                    .nameservers
                    .is_empty()
            );

            // No more retries once DNS revert succeeded.
            settle(Duration::from_secs(120)).await;
            assert_eq!(log.lock().unwrap().dns_calls.len(), dns_after_withdraw + 2);

            // Case 2: Route withdrawal succeeds immediately, but DNS revert alone fails.
            actor.ask(live.clone()).await.unwrap();
            log.lock()
                .unwrap()
                .dns_results
                .push_back(Err("resolvectl timeout".into()));
            actor.ask(withdrawn.clone()).await.unwrap();
            assert!(router_health_rx.borrow().is_none());
            assert!(dns_health_rx.borrow().is_some());
            let dns_before_solo_retry = log.lock().unwrap().dns_calls.len();

            settle(Duration::from_secs(1)).await;
            assert!(dns_health_rx.borrow().is_none());
            assert_eq!(
                log.lock().unwrap().dns_calls.len(),
                dns_before_solo_retry + 1
            );

            // Case 3: Going live cancels a pending DNS withdrawal retry.
            actor.ask(live.clone()).await.unwrap();
            log.lock()
                .unwrap()
                .dns_results
                .push_back(Err("resolvectl busy".into()));
            actor.ask(withdrawn).await.unwrap();
            assert!(dns_health_rx.borrow().is_some());

            actor.ask(live).await.unwrap();
            assert!(dns_health_rx.borrow().is_none());
            let dns_after_live = log.lock().unwrap().dns_calls.len();
            settle(Duration::from_secs(120)).await;
            assert_eq!(log.lock().unwrap().dns_calls.len(), dns_after_live);
            assert!(
                !log.lock()
                    .unwrap()
                    .dns_calls
                    .last()
                    .unwrap()
                    .nameservers
                    .is_empty(),
                "live DNS must remain intact after cancelling pending DNS withdrawal retry"
            );
        }

        // If the first live snapshot after a clean withdrawal fails to add a required route, the
        // tunnel stays live with withdrawn routes and DNS. Bounded-backoff retries must stay armed
        // and apply the current live routes until they go in, restoring host DNS only once routes
        // succeed, while still ignoring stale-generation retry messages.
        #[tokio::test(start_paused = true)]
        async fn failed_live_recovery_after_withdrawal_retries_with_bounded_backoff_and_restores_dns()
         {
            let (actor, _env, prefs, dns_health_rx, router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit".to_owned()),
                )));
            let exit = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            let live = peer_state_with(&[&exit]);
            let withdrawn = Arc::new(PeerState {
                withdrawn: true,
                ..(*live).clone()
            });
            let dns_on = |log: &Arc<Mutex<FakeHostLog>>| {
                !log.lock()
                    .unwrap()
                    .dns_calls
                    .last()
                    .unwrap()
                    .nameservers
                    .is_empty()
            };
            async fn settle(d: Duration) {
                tokio::time::advance(d).await;
                for _ in 0..8 {
                    tokio::task::yield_now().await;
                }
            }

            // Start live, then perform a clean withdrawal.
            actor.ask(live.clone()).await.unwrap();
            assert!(dns_on(&log));
            actor.ask(withdrawn).await.unwrap();
            assert!(!dns_on(&log));
            assert!(router_health_rx.borrow().is_none());

            // Live recovery fails required route add twice (initial + first retry), then succeeds
            // on the second retry — with no MajorLinkChange or PeerState.
            {
                let mut l = log.lock().unwrap();
                l.route_results.push_back(Err("netlink busy".into()));
                l.route_results.push_back(Err("netlink still busy".into()));
            }
            actor.ask(live).await.unwrap();
            assert!(!dns_on(&log), "DNS must stay withdrawn while routes fail");
            assert!(router_health_rx.borrow().is_some());
            let after_failed_live = log.lock().unwrap().route_calls.len();

            // Before 1s, no retry has fired yet.
            settle(Duration::from_millis(500)).await;
            assert_eq!(log.lock().unwrap().route_calls.len(), after_failed_live);

            // At 1s, first retry fires with CURRENT LIVE routes and fails; DNS stays withdrawn.
            settle(Duration::from_millis(500)).await;
            {
                let l = log.lock().unwrap();
                assert_eq!(
                    l.route_calls.len(),
                    after_failed_live + 1,
                    "first live-recovery retry must fire after initial backoff"
                );
                assert!(
                    !l.route_calls.last().unwrap().routed.is_empty(),
                    "live-recovery retry must apply current live routes, not withdrawn ones"
                );
            }
            assert!(
                !dns_on(&log),
                "DNS must remain withdrawn after a failed live-recovery retry"
            );

            // Backoff doubles to 2s: 1s later is too early.
            settle(Duration::from_secs(1)).await;
            assert_eq!(log.lock().unwrap().route_calls.len(), after_failed_live + 1);

            // At +2s, second retry fires with live routes and succeeds; host DNS is restored.
            settle(Duration::from_secs(1)).await;
            {
                let l = log.lock().unwrap();
                assert_eq!(
                    l.route_calls.len(),
                    after_failed_live + 2,
                    "second live-recovery retry must fire after doubled backoff"
                );
                assert!(!l.route_calls.last().unwrap().routed.is_empty());
            }
            assert!(router_health_rx.borrow().is_none());
            assert!(dns_health_rx.borrow().is_none());
            assert!(
                dns_on(&log),
                "host DNS must be restored once live routes go in"
            );

            // No further retries once live routes are installed.
            settle(Duration::from_secs(120)).await;
            assert_eq!(log.lock().unwrap().route_calls.len(), after_failed_live + 2);

            // Stale-generation retry message is ignored.
            actor
                .ask(crate::tun_actor::WithdrawalCleanupRetry { generation: 0 })
                .await
                .unwrap();
            assert_eq!(log.lock().unwrap().route_calls.len(), after_failed_live + 2);
        }

        // If withdrawal succeeded for routes but DNS revert failed, and the subsequent live
        // snapshot fails both route recovery and DNS revert, the live-recovery timer must still
        // reconcile DNS on each wake while `dns_withdraw_pending` is set (even when route recovery
        // keeps failing), keeping host DNS withdrawn until the live routes go in and then
        // applying live DNS.
        #[tokio::test(start_paused = true)]
        async fn live_recovery_timer_retries_pending_dns_withdrawal_while_routes_fail() {
            let (actor, _env, prefs, dns_health_rx, router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit".to_owned()),
                )));
            let exit = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            let live = peer_state_with(&[&exit]);
            let withdrawn = Arc::new(PeerState {
                withdrawn: true,
                ..(*live).clone()
            });
            let dns_on = |log: &Arc<Mutex<FakeHostLog>>| {
                !log.lock()
                    .unwrap()
                    .dns_calls
                    .last()
                    .unwrap()
                    .nameservers
                    .is_empty()
            };
            async fn settle(d: Duration) {
                tokio::time::advance(d).await;
                for _ in 0..8 {
                    tokio::task::yield_now().await;
                }
            }

            // Start live (routes + DNS installed).
            actor.ask(live.clone()).await.unwrap();
            assert!(dns_on(&log));

            // Withdraw: routes withdraw cleanly, but DNS revert fails.
            log.lock()
                .unwrap()
                .dns_results
                .push_back(Err("resolvectl busy".into()));
            actor.ask(withdrawn).await.unwrap();
            assert!(router_health_rx.borrow().is_none());
            assert!(dns_health_rx.borrow().is_some());

            // Live snapshot arrives: route recovery fails AND DNS revert fails again.
            {
                let mut l = log.lock().unwrap();
                l.route_results.push_back(Err("netlink busy".into()));
                l.dns_results.push_back(Err("resolvectl still busy".into()));
                // Next wake: route recovery still fails, while DNS revert can now succeed.
                l.route_results.push_back(Err("netlink still busy".into()));
            }
            actor.ask(live).await.unwrap();
            assert!(router_health_rx.borrow().is_some());
            assert!(dns_health_rx.borrow().is_some());
            let dns_calls_before_wake = log.lock().unwrap().dns_calls.len();

            // At 1s, live-recovery timer wakes: route retry still fails, but pending DNS
            // withdrawal must be reconciled now, clearing DNS health while keeping DNS withdrawn.
            settle(Duration::from_secs(1)).await;
            assert!(
                router_health_rx.borrow().is_some(),
                "route error still persists on first wake"
            );
            assert!(
                log.lock().unwrap().dns_calls.len() > dns_calls_before_wake,
                "live-recovery timer must retry pending DNS withdrawal even when routes fail"
            );
            assert!(
                !dns_on(&log),
                "host DNS must stay withdrawn until the live service route is installed"
            );
            assert!(
                dns_health_rx.borrow().is_none(),
                "DNS health warning must clear once the pending DNS revert succeeds"
            );

            // At +2s, live-recovery timer wakes again: route retry succeeds and live DNS applies.
            settle(Duration::from_secs(2)).await;
            assert!(router_health_rx.borrow().is_none());
            assert!(dns_health_rx.borrow().is_none());
            assert!(
                dns_on(&log),
                "live host DNS must apply once live routes succeed"
            );
        }

        // After a live-recovery wake restores routes, if host DNS withdrawal is still pending
        // (for example `accept_dns` is off and the DNS revert failed on that wake), the retry
        // timer must stay armed until the DNS revert succeeds — and that DNS-only wake must not
        // re-apply already-live routes.
        #[tokio::test(start_paused = true)]
        async fn live_recovery_keeps_retrying_pending_dns_withdrawal_without_reapplying_live_routes()
         {
            let (actor, _env, prefs, dns_health_rx, router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit".to_owned()),
                )));
            let exit = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            let live = peer_state_with(&[&exit]);
            let withdrawn = Arc::new(PeerState {
                withdrawn: true,
                ..(*live).clone()
            });
            let dns_on = |log: &Arc<Mutex<FakeHostLog>>| {
                !log.lock()
                    .unwrap()
                    .dns_calls
                    .last()
                    .unwrap()
                    .nameservers
                    .is_empty()
            };
            async fn settle(d: Duration) {
                tokio::time::advance(d).await;
                for _ in 0..8 {
                    tokio::task::yield_now().await;
                }
            }

            // Start live (routes + DNS installed).
            actor.ask(live.clone()).await.unwrap();
            assert!(dns_on(&log));

            // Withdraw: routes withdraw cleanly, DNS revert fails.
            log.lock()
                .unwrap()
                .dns_results
                .push_back(Err("resolvectl busy".into()));
            actor.ask(withdrawn).await.unwrap();
            assert!(router_health_rx.borrow().is_none());
            assert!(dns_health_rx.borrow().is_some());

            // Disable accept_dns so DNS must remain withdrawn even once live routes recover.
            prefs.accept_dns.send_replace(false);

            // Live snapshot: route recovery fails once and DNS revert fails twice (on the live
            // snapshot and again on the first wake when routes recover), then succeeds on the
            // second wake.
            {
                let mut l = log.lock().unwrap();
                l.route_results.push_back(Err("netlink busy".into()));
                l.dns_results.push_back(Err("resolvectl still busy".into()));
                l.dns_results
                    .push_back(Err("resolvectl busy after route recovery".into()));
            }
            actor.ask(live).await.unwrap();
            assert!(router_health_rx.borrow().is_some());
            assert!(dns_health_rx.borrow().is_some());

            // First wake (1s): live routes recover, while DNS revert still fails.
            settle(Duration::from_secs(1)).await;
            assert!(
                router_health_rx.borrow().is_none(),
                "live routes must recover on the first wake"
            );
            assert!(
                dns_health_rx.borrow().is_some(),
                "DNS health warning must stay set while DNS withdrawal is still pending"
            );
            let route_calls_after_recovery = log.lock().unwrap().route_calls.len();
            let dns_calls_after_recovery = log.lock().unwrap().dns_calls.len();

            // Second wake (+2s): retry must stay armed for pending DNS withdrawal and succeed
            // without re-applying already-live routes.
            settle(Duration::from_secs(2)).await;
            assert_eq!(
                log.lock().unwrap().dns_calls.len(),
                dns_calls_after_recovery + 1,
                "retry timer must stay armed while dns_withdraw_pending is set after routes recover"
            );
            assert_eq!(
                log.lock().unwrap().route_calls.len(),
                route_calls_after_recovery,
                "DNS-only retry wake must not re-apply already-live routes"
            );
            assert!(
                dns_health_rx.borrow().is_none(),
                "DNS health warning must clear once the pending DNS withdrawal succeeds"
            );
            assert!(!dns_on(&log));

            // No further retries once DNS withdrawal finishes.
            settle(Duration::from_secs(120)).await;
            assert_eq!(
                log.lock().unwrap().dns_calls.len(),
                dns_calls_after_recovery + 1
            );
            assert_eq!(
                log.lock().unwrap().route_calls.len(),
                route_calls_after_recovery
            );
        }

        #[tokio::test]
        async fn linux_netfilter_follows_live_prefs_withdrawal_and_recovery() {
            let (actor, _env, prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            let live = peer_state_with(&[]);
            let withdrawn = Arc::new(PeerState {
                withdrawn: true,
                ..(*live).clone()
            });
            let current = || log.lock().unwrap().route_calls.last().unwrap().netfilter;
            let mut settings = ts_control::LinuxNetfilter {
                mode: ts_control::NetfilterMode::On,
                ..Default::default()
            };
            prefs.linux_netfilter.send_replace(settings);
            actor.ask(live.clone()).await.unwrap();
            assert_eq!(current().mode, ts_host_net::NetfilterMode::On);
            assert!(current().snat_subnet_routes);
            settings.mode = ts_control::NetfilterMode::NoDivert;
            settings.snat_subnet_routes = false;
            settings.stateful_filtering = true;
            prefs.linux_netfilter.send_replace(settings);
            actor.ask(live.clone()).await.unwrap();
            let expected = current();
            assert_eq!(expected.mode, ts_host_net::NetfilterMode::NoDivert);
            assert!(expected.stateful_filtering);
            assert!(!expected.snat_subnet_routes);
            actor.ask(withdrawn).await.unwrap();
            assert_eq!(current(), ts_host_net::LinuxNetfilter::default());
            actor.ask(live).await.unwrap();
            assert_eq!(current(), expected);
        }

        // Withdrawal builds the empty route set directly without scanning LAN subnets or folding
        // peer routes, while still clearing the LAN cache if the exit node is disabled while
        // withdrawn.
        #[tokio::test]
        async fn withdrawn_route_apply_skips_lan_scan_and_still_clears_lan_cache_when_exit_disabled()
         {
            let lan_a: ipnet::Ipv4Net = "192.168.77.0/24".parse().unwrap();
            let lan_b: ipnet::Ipv4Net = "192.168.88.0/24".parse().unwrap();
            let (actor, _env, prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            let selector =
                ts_control::ExitNodeSelector::StableId(ts_control::StableNodeId("exit".to_owned()));
            prefs.exit_node.send_replace(Some(selector.clone()));
            prefs.exit_node_allow_lan_access.send_replace(true);
            let exit_peer = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            let live = peer_state_with(&[&exit_peer]);
            let withdrawn = Arc::new(PeerState {
                withdrawn: true,
                ..(*live).clone()
            });

            // Live apply caches lan_a.
            actor
                .ask(super::super::SetLanSubnetsForTest(vec![ipnet::IpNet::V4(
                    lan_a,
                )]))
                .await
                .unwrap();
            actor.ask(live.clone()).await.unwrap();
            assert_eq!(
                log.lock().unwrap().route_calls.last().unwrap().local_routes,
                vec![lan_a]
            );

            // Change the mock scan output to lan_b, then withdraw. Withdrawal must not run the
            // live LAN scan / peer fold, so last_lan_subnets remains lan_a.
            actor
                .ask(super::super::SetLanSubnetsForTest(vec![ipnet::IpNet::V4(
                    lan_b,
                )]))
                .await
                .unwrap();
            actor.ask(withdrawn.clone()).await.unwrap();
            assert!(
                log.lock()
                    .unwrap()
                    .route_calls
                    .last()
                    .unwrap()
                    .routed
                    .is_empty()
            );

            // Recover with a failing LAN scan: cached lan_a proves withdrawal skipped the scan.
            actor.ask(super::super::FailLanScanForTest).await.unwrap();
            actor.ask(live.clone()).await.unwrap();
            assert_eq!(
                log.lock().unwrap().route_calls.last().unwrap().local_routes,
                vec![lan_a],
                "withdrawal must skip live LAN scanning and preserve the cached LAN subnets"
            );

            // Disabling the exit node while withdrawn must still invalidate the LAN cache.
            prefs.exit_node.send_replace(None);
            actor.ask(withdrawn).await.unwrap();
            prefs.exit_node.send_replace(Some(selector));
            actor.ask(live).await.unwrap();
            assert!(
                log.lock()
                    .unwrap()
                    .route_calls
                    .last()
                    .unwrap()
                    .local_routes
                    .is_empty(),
                "disabling exit_node while withdrawn must still clear the LAN cache"
            );
        }

        // A self-key expiry wake that completes a pending DNS withdrawal must not
        // leave a dead retry handle behind, or a later withdrawn route-cleanup failure is never
        // retried by the timer.
        #[tokio::test(start_paused = true)]
        async fn expiry_wake_clearing_dns_pending_keeps_cleanup_retry_armable() {
            let (actor, _env, prefs, _dns_health_rx, router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit".to_owned()),
                )));
            let exit = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            let live = peer_state_with(&[&exit]);
            let withdrawn = Arc::new(PeerState {
                withdrawn: true,
                ..(*live).clone()
            });
            async fn settle(d: Duration) {
                tokio::time::advance(d).await;
                for _ in 0..8 {
                    tokio::task::yield_now().await;
                }
            }
            actor.ask(live).await.unwrap();

            // Withdrawal: routes go out, DNS revert fails -> DNS retry armed (1s).
            log.lock()
                .unwrap()
                .dns_results
                .push_back(Err("resolvectl busy".into()));
            actor.ask(withdrawn.clone()).await.unwrap();

            // The expiry wake reverts DNS before the timer fires.
            actor
                .ask(crate::tun_actor::SelfKeyExpiryWake)
                .await
                .unwrap();
            assert!(
                log.lock()
                    .unwrap()
                    .dns_calls
                    .last()
                    .unwrap()
                    .nameservers
                    .is_empty()
            );
            // The old timer fires with nothing left to do.
            settle(Duration::from_secs(1)).await;

            // Still withdrawn, a later route cleanup fails: the timer must retry it.
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("cleanup: 0.0.0.0/1: busy".into()));
            actor.ask(withdrawn).await.unwrap();
            assert!(router_health_rx.borrow().is_some());
            let after = log.lock().unwrap().route_calls.len();
            settle(Duration::from_secs(120)).await;
            assert!(
                log.lock().unwrap().route_calls.len() > after,
                "withdrawn route cleanup failure must be retried by the timer"
            );
            assert!(router_health_rx.borrow().is_none());
        }

        #[tokio::test(start_paused = true)]
        async fn self_key_expiry_wake_arms_dns_retry_when_withdrawal_fails() {
            let (actor, _env, _prefs, dns_health_rx, _router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            let (host, log) = FakeHostNet::pair();

            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            assert!(
                !log.lock()
                    .unwrap()
                    .dns_calls
                    .last()
                    .unwrap()
                    .nameservers
                    .is_empty()
            );

            // Simulate the wall clock crossing self-key expiry, then fail the first DNS withdrawal
            // on `SelfKeyExpiryWake`.
            let mut expired_self = fixture_node();
            expired_self.expired = true;
            actor
                .ask(crate::tun_actor::SetSelfNodeForTest(expired_self))
                .await
                .unwrap();
            log.lock()
                .unwrap()
                .dns_results
                .push_back(Err("resolvectl busy".into()));
            actor
                .ask(crate::tun_actor::SelfKeyExpiryWake)
                .await
                .unwrap();
            assert!(dns_health_rx.borrow().is_some());
            let attempts_after_wake = log.lock().unwrap().dns_calls.len();

            // Bounded-backoff retry must fire at 1 s and clear host DNS without another event.
            tokio::time::advance(Duration::from_secs(1)).await;
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert!(
                log.lock().unwrap().dns_calls.len() > attempts_after_wake,
                "failed DNS withdrawal on SelfKeyExpiryWake must arm the retry timer"
            );
            assert!(
                log.lock()
                    .unwrap()
                    .dns_calls
                    .last()
                    .unwrap()
                    .nameservers
                    .is_empty()
            );
            assert!(dns_health_rx.borrow().is_none());
        }

        // Finding 2: a live RouteCleanup failure allows DNS to recover immediately, while keeping
        // a bounded-backoff retry armed for the obsolete exit-route cleanup until it succeeds.
        #[tokio::test(start_paused = true)]
        async fn live_route_cleanup_retries_with_bounded_backoff_without_holding_dns_back() {
            let (actor, _env, prefs, dns_health_rx, router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit".to_owned()),
                )));
            let exit = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            let live = peer_state_with(&[&exit]);
            let withdrawn = Arc::new(PeerState {
                withdrawn: true,
                ..(*live).clone()
            });
            let dns_on = |log: &Arc<Mutex<FakeHostLog>>| {
                !log.lock()
                    .unwrap()
                    .dns_calls
                    .last()
                    .unwrap()
                    .nameservers
                    .is_empty()
            };
            async fn settle(d: Duration) {
                tokio::time::advance(d).await;
                for _ in 0..8 {
                    tokio::task::yield_now().await;
                }
            }

            actor.ask(live.clone()).await.unwrap();
            assert!(dns_on(&log));

            // Withdrawal fails to delete 0.0.0.0/1 (`RouteCleanup`).
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("cleanup: 0.0.0.0/1: busy".into()));
            actor.ask(withdrawn).await.unwrap();
            assert!(!dns_on(&log));

            // Disable exit node and recover live: required routes go in, stale 0.0.0.0/1 delete
            // fails again (`RouteCleanup`). DNS recovers at once, while route cleanup stays armed.
            prefs.exit_node.send_replace(None);
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("cleanup: 0.0.0.0/1: still busy".into()));
            actor.ask(live).await.unwrap();
            assert!(
                dns_on(&log),
                "live RouteCleanup must not hold DNS recovery back"
            );
            assert!(dns_health_rx.borrow().is_none());
            assert!(router_health_rx.borrow().is_some());

            let route_calls_before = log.lock().unwrap().route_calls.len();
            let dns_calls_before = log.lock().unwrap().dns_calls.len();

            // First live cleanup wake (1s): retries route cleanup and clears router health without
            // redundantly re-applying DNS.
            settle(Duration::from_secs(1)).await;
            assert_eq!(
                log.lock().unwrap().route_calls.len(),
                route_calls_before + 1,
                "live RouteCleanup must stay armed with bounded backoff until obsolete routes clear"
            );
            assert_eq!(
                log.lock().unwrap().dns_calls.len(),
                dns_calls_before,
                "route-cleanup wake must not re-apply healthy DNS"
            );
            assert!(router_health_rx.borrow().is_none());

            // No further retries once cleanup succeeds.
            settle(Duration::from_secs(120)).await;
            assert_eq!(
                log.lock().unwrap().route_calls.len(),
                route_calls_before + 1
            );
        }

        // Finding 4: when control disables MagicDNS while the tunnel stays live and accept_dns is
        // on, a failed link-change reapply of that empty cached config must keep DNS withdrawal
        // retries armed even though the link handler's `withdraw` gate is false.
        #[tokio::test(start_paused = true)]
        async fn link_change_keeps_dns_withdrawal_retry_armed_for_empty_cached_config() {
            let (actor, _env, _prefs, dns_health_rx, _router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            let dns_on = |log: &Arc<Mutex<FakeHostLog>>| {
                !log.lock()
                    .unwrap()
                    .dns_calls
                    .last()
                    .unwrap()
                    .nameservers
                    .is_empty()
            };
            async fn settle(d: Duration) {
                tokio::time::advance(d).await;
                for _ in 0..8 {
                    tokio::task::yield_now().await;
                }
            }
            assert!(dns_on(&log));

            // Control disables MagicDNS while the tunnel stays live and accept_dns remains on.
            // First revert fails, arming a DNS withdrawal retry.
            let mut dns_off = dns_cfg(&["tailnet.ts.net"]);
            dns_off.magic_dns = false;
            log.lock()
                .unwrap()
                .dns_results
                .push_back(Err("resolvectl busy".into()));
            actor.ask(state_update(None, Some(dns_off))).await.unwrap();
            assert!(dns_health_rx.borrow().is_some());

            // MajorLinkChange arrives before the timer fires and the second revert also fails.
            log.lock()
                .unwrap()
                .dns_results
                .push_back(Err("resolvectl still busy".into()));
            actor.ask(crate::MajorLinkChange).await.unwrap();
            assert!(dns_health_rx.borrow().is_some());

            let dns_calls_before = log.lock().unwrap().dns_calls.len();

            // Retry timer must still be armed and complete the empty DNS revert.
            settle(Duration::from_secs(1)).await;
            assert_eq!(
                log.lock().unwrap().dns_calls.len(),
                dns_calls_before + 1,
                "failed link reapply of an empty cached DNS config must keep withdrawal retry armed"
            );
            assert!(!dns_on(&log));
            assert!(dns_health_rx.borrow().is_none());

            // No further retries once the revert succeeds.
            settle(Duration::from_secs(120)).await;
            assert_eq!(log.lock().unwrap().dns_calls.len(), dns_calls_before + 1);
        }

        // Finding 5: after a clean withdrawal, if the recovery wake restores routes cleanly but
        // the nonempty DNS apply fails, bounded-backoff retries must retry DNS only (without
        // re-applying healthy routes) until MagicDNS is restored.
        #[tokio::test(start_paused = true)]
        async fn live_recovery_retries_failed_dns_restore_without_reapplying_healthy_routes() {
            let (actor, _env, prefs, dns_health_rx, router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit".to_owned()),
                )));
            let exit = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            let live = peer_state_with(&[&exit]);
            let withdrawn = Arc::new(PeerState {
                withdrawn: true,
                ..(*live).clone()
            });
            let dns_on = |log: &Arc<Mutex<FakeHostLog>>| {
                !log.lock()
                    .unwrap()
                    .dns_calls
                    .last()
                    .unwrap()
                    .nameservers
                    .is_empty()
            };
            async fn settle(d: Duration) {
                tokio::time::advance(d).await;
                for _ in 0..8 {
                    tokio::task::yield_now().await;
                }
            }

            // Start live, then withdraw cleanly.
            actor.ask(live.clone()).await.unwrap();
            assert!(dns_on(&log));
            actor.ask(withdrawn).await.unwrap();
            assert!(!dns_on(&log));
            assert!(router_health_rx.borrow().is_none());
            assert!(dns_health_rx.borrow().is_none());

            // Live snapshot arrives: route apply fails once, keeping routes withdrawn and DNS
            // gated off.
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("netlink busy".into()));
            actor.ask(live).await.unwrap();
            assert!(router_health_rx.borrow().is_some());
            assert!(!dns_on(&log));

            // First recovery wake (1s): routes succeed, then nonempty DNS apply fails.
            log.lock()
                .unwrap()
                .dns_results
                .push_back(Err("resolvectl busy on restore".into()));
            settle(Duration::from_secs(1)).await;
            assert!(router_health_rx.borrow().is_none());
            assert!(dns_health_rx.borrow().is_some());

            let route_calls_after_recovery = log.lock().unwrap().route_calls.len();
            let dns_calls_after_failed_restore = log.lock().unwrap().dns_calls.len();

            // Second wake (+2s): retries DNS only without re-applying healthy routes, and restores
            // MagicDNS cleanly.
            settle(Duration::from_secs(2)).await;
            assert_eq!(
                log.lock().unwrap().dns_calls.len(),
                dns_calls_after_failed_restore + 1,
                "failed DNS restore after route recovery must stay armed for retry"
            );
            assert_eq!(
                log.lock().unwrap().route_calls.len(),
                route_calls_after_recovery,
                "DNS restore retry must not re-apply healthy routes"
            );
            assert!(dns_on(&log));
            assert!(dns_health_rx.borrow().is_none());

            // No further retries once DNS restore succeeds.
            settle(Duration::from_secs(120)).await;
            assert_eq!(
                log.lock().unwrap().dns_calls.len(),
                dns_calls_after_failed_restore + 1
            );
            assert_eq!(
                log.lock().unwrap().route_calls.len(),
                route_calls_after_recovery
            );
        }

        // Killing the actor runs teardown exactly once and leaves no dangling host state.
        #[tokio::test]
        async fn shutdown_tears_down_host_net_once() {
            let (actor, _env, _prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();

            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();

            TunActor::stop(&actor).await;
            assert_eq!(log.lock().unwrap().teardowns, 1);
        }

        /// Says that its teardown started, and then waits until it may finish.
        struct SlowTeardown {
            started: Option<tokio::sync::oneshot::Sender<()>>,
            finish: Mutex<std::sync::mpsc::Receiver<()>>,
            finished: Arc<std::sync::atomic::AtomicBool>,
        }

        impl HostNet for SlowTeardown {
            fn apply_routes(&mut self, _routes: &HostRoutes) -> Result<(), HostNetError> {
                Ok(())
            }

            fn apply_dns(&mut self, _dns: &HostDns) -> Result<(), HostNetError> {
                Ok(())
            }

            fn teardown(&mut self) {
                self.started.take().unwrap().send(()).unwrap();
                let finish = self.finish.lock().unwrap();
                let told = finish.recv_timeout(Duration::from_secs(10)).is_ok();
                self.finished
                    .store(told, std::sync::atomic::Ordering::Release);
            }
        }

        // The teardown can wait for a lock. This test has one worker thread, so if the teardown ran
        // on it, nobody could tell it to finish. A process may exit after the shutdown, so that has
        // to wait for the teardown.
        #[tokio::test(flavor = "current_thread")]
        async fn a_shutdown_waits_for_the_teardown_and_does_not_block_a_worker() {
            let config = ts_control::Config {
                server_url: "http://127.0.0.1:0".parse().unwrap(),
                disable_port_mapper: true,
                transport_mode: ts_control::TransportMode::Tun(ts_control::TunConfig {
                    name: None,
                    mtu: None,
                }),
                ..Default::default()
            };
            let runtime = crate::Runtime::spawn(config, None, ts_keys::NodeState::generate())
                .await
                .unwrap();
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (finish_tx, finish) = std::sync::mpsc::channel();
            let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let tun = {
                let teardown = runtime.teardown.lock().unwrap();
                let tun = &teardown.as_ref().unwrap().tun;
                tun.as_ref().unwrap().upgrade().unwrap()
            };
            tun.ask(AttachHostForTest {
                host: Box::new(SlowTeardown {
                    started: Some(started_tx),
                    finish: Mutex::new(finish),
                    finished: finished.clone(),
                }),
                if_name: "tun0".into(),
                self_node: fixture_node(),
            })
            .await
            .unwrap();
            drop(tun);
            let finish = async {
                started_rx.await.unwrap();
                // Fails once the teardown gave up waiting.
                let _ignore = finish_tx.send(());
            };
            let shutdown = async {
                let in_time = runtime
                    .graceful_shutdown(Some(Duration::from_secs(30)))
                    .await;
                (in_time, finished.load(std::sync::atomic::Ordering::Acquire))
            };
            let (result, ()) = tokio::join!(shutdown, finish);
            assert_eq!(result, (true, true));
        }

        /// `iptables-restore` hangs in the middle of the first setup. The node stops waiting, says so in
        /// router health, keeps the rule that drops spoofed addresses, and completes the setup by itself.
        #[cfg(target_os = "linux")]
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "needs root"]
        async fn root_a_firewall_program_that_hangs_is_killed_and_tried_again() {
            use std::{
                os::unix::fs::PermissionsExt as _,
                time::{Duration, Instant},
            };

            use ts_test_util::{firewall_rules, sh};

            let path = module_path!().split_once("::").unwrap().1;
            let name = "root_a_firewall_program_that_hangs_is_killed_and_tried_again";
            if !ts_test_util::in_new_netns(&format!("{path}::{name}")) {
                return;
            }
            for command in [
                "ip link set lo up",
                "ip link add ts0 type dummy",
                "ip addr add 100.64.0.1/32 dev ts0",
                "ip link set ts0 up",
                // What a crashed node left.
                "iptables -N ts-input",
                "iptables -A ts-input ! -i ts0 -s 100.64.0.0/10 -j DROP",
                "iptables -I INPUT -m comment --comment ts-host-net -j ts-input",
            ] {
                sh(command);
            }
            // Before the real one in `PATH`, in the mount namespace of this test. It hangs once, in the
            // `nat` table, which comes after `filter`.
            let real = sh("which iptables-restore");
            sh("mount -t tmpfs tmpfs /usr/local/sbin");
            let program = "/usr/local/sbin/iptables-restore";
            let script = format!(
                "#!/bin/sh\nrules=$(cat)\ncase \"$rules\" in *'*nat'*)\n\
                 if rm /usr/local/sbin/hang 2>/dev/null; then\n\
                 echo $$ > /usr/local/sbin/pid\nexec sleep 98765\nfi ;;\nesac\n\
                 printf '%s\\n' \"$rules\" | {} \"$@\"\n",
                real.trim()
            );
            std::fs::write(program, script).unwrap();
            std::fs::set_permissions(program, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::write("/usr/local/sbin/hang", "").unwrap();
            assert_eq!(sh("which iptables-restore").trim(), program);
            let guarded = || {
                let rules = sh("iptables -S");
                rules.contains("-j ts-input") && rules.contains("-s 100.64.0.0/10 ! -i ts0")
            };
            assert!(guarded(), "{}", sh("iptables -S"));

            let (actor, _env, prefs, _dns_health_rx, mut router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(false).await;
            prefs
                .linux_netfilter
                .send_replace(ts_control::LinuxNetfilter {
                    mode: ts_control::NetfilterMode::On,
                    snat_subnet_routes: true,
                    ..Default::default()
                });
            actor
                .ask(AttachHostForTest {
                    host: ts_host_net::host_net().unwrap(),
                    if_name: "ts0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            let start = Instant::now();
            actor.ask(peer_state_with(&[])).await.unwrap();
            let took = start.elapsed();
            assert!(took > Duration::from_secs(9), "{took:?}: nothing hung");
            assert!(took < Duration::from_secs(20), "{took:?}");
            let health = router_health_rx
                .borrow_and_update()
                .as_deref()
                .map(str::to_owned);
            let health = health.expect("the error");
            assert!(
                health.contains("iptables-restore did not end in time"),
                "{health}"
            );
            assert!(guarded(), "{}", sh("iptables -S"));

            // Without anything from outside.
            let clears = router_health_rx.wait_for(Option::is_none);
            tokio::time::timeout(Duration::from_secs(20), clears)
                .await
                .expect("a later try works")
                .unwrap();
            assert!(guarded(), "{}", sh("iptables -S"));
            let nat = sh("iptables -t nat -S");
            assert!(nat.contains("MASQUERADE"), "{nat}");
            // Killed and reaped.
            let pid = std::fs::read_to_string("/usr/local/sbin/pid").unwrap();
            let process = std::path::Path::new("/proc").join(pid.trim());
            assert!(!process.exists(), "{pid} is still there");

            TunActor::stop(&actor).await;
            assert!(!firewall_rules().contains("ts-"), "{}", firewall_rules());
        }

        fn peer_state_with(peers: &[&ts_control::Node]) -> Arc<PeerState> {
            Arc::new(PeerState {
                peers: Arc::new(super::peer_db_from(peers)),
                upserts: Default::default(),
                deletions: Default::default(),
                silent_disco: false,
                withdrawn: false,
                self_key: None,
                map: None,
            })
        }

        fn internet_udp_packet() -> ts_packet::PacketMut {
            let builder =
                etherparse::PacketBuilder::ipv4([100, 64, 0, 1], [1, 1, 1, 1], 64).udp(40000, 443);
            let mut buf = Vec::with_capacity(builder.size(4));
            builder.write(&mut buf, b"ping").unwrap();
            ts_packet::PacketMut::from(buf)
        }

        // Go v1.106.0 ipn/ipnlocal/local.go:6953-6977, ipn/prefs.go:1194-1201,
        // wireguard-go device/send.go:432-457:
        // A configured-but-unmatched exit node (including the `auto:any` unresolved placeholder)
        // installs the host default route into TUN so OS traffic does not leak to the LAN, while
        // the overlay router drops internet packets (even if another peer advertises 0.0.0.0/0).
        // Clearing the exit node removes the host default route.
        #[tokio::test]
        async fn unmatched_exit_node_installs_default_route_and_drops_outbound_until_cleared() {
            let default: ipnet::Ipv4Net = "0.0.0.0/0".parse().unwrap();
            let default_v6: ipnet::Ipv6Net = "::/0".parse().unwrap();
            let (actor, _env, prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();

            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();

            let other_exit = super::tailnet_peer("other-exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            let peers_with_other = super::peer_db_from(&[&other_exit]);

            for selector in [
                ts_control::ExitNodeSelector::StableId(ts_control::StableNodeId(
                    "auto:any".to_owned(),
                )),
                ts_control::ExitNodeSelector::Name("missing-exit".to_owned()),
            ] {
                prefs.exit_node.send_replace(Some(selector.clone()));

                // Unmatched with empty peer set.
                actor.ask(empty_peer_state()).await.unwrap();
                {
                    let calls = &log.lock().unwrap().route_calls;
                    let last = calls.last().expect("apply_routes called");
                    assert_eq!(
                        last.routed.iter().filter(|n| **n == default).count(),
                        1,
                        "unmatched selector {selector:?} with no peers must install 0.0.0.0/0"
                    );
                    assert_eq!(
                        last.routed_v6.iter().filter(|n| **n == default_v6).count(),
                        1,
                        "unmatched selector {selector:?} with no peers must install ::/0"
                    );
                }

                // Unmatched with another peer advertising 0.0.0.0/0: host still installs 0.0.0.0/0
                // and ::/0, and overlay router drops outbound internet traffic rather than
                // forwarding it.
                actor.ask(peer_state_with(&[&other_exit])).await.unwrap();
                {
                    let calls = &log.lock().unwrap().route_calls;
                    let last = calls.last().expect("apply_routes called");
                    assert_eq!(
                        last.routed.iter().filter(|n| **n == default).count(),
                        1,
                        "unmatched selector {selector:?} must keep 0.0.0.0/0 in host FIB"
                    );
                    assert_eq!(
                        last.routed_v6.iter().filter(|n| **n == default_v6).count(),
                        1,
                        "unmatched selector {selector:?} must keep ::/0 in host FIB"
                    );
                }

                let resolved = selector.resolve(peers_with_other.peers().values());
                assert_eq!(
                    resolved, None,
                    "selector {selector:?} must not match other-exit"
                );
                let (out_table, has_default) = crate::route_updater::overlay_routes(
                    &peers_with_other,
                    false,
                    resolved.as_ref(),
                );
                assert!(
                    !has_default,
                    "overlay table must carry no /0 for unmatched exit"
                );
                let mut router = ts_overlay_router::outbound::Router::default();
                router.swap(out_table);
                let routed = router.route([internet_udp_packet()]);
                assert!(
                    routed.to_wireguard.is_empty() && routed.loopback.is_empty(),
                    "unmatched exit must drop internet traffic instead of forwarding"
                );
            }

            // Clearing the exit node removes both 0.0.0.0/0 and ::/0 from the host FIB.
            prefs.exit_node.send_replace(None);
            actor.ask(peer_state_with(&[&other_exit])).await.unwrap();
            let calls = &log.lock().unwrap().route_calls;
            let cleared = calls.last().expect("apply_routes called on clear");
            assert!(
                !cleared.routed.contains(&default),
                "clearing the exit node must remove 0.0.0.0/0 from the host FIB"
            );
            assert!(
                !cleared.routed_v6.contains(&default_v6),
                "clearing the exit node must remove ::/0 from the host FIB"
            );
        }

        // Go v1.106.0 ipn/ipnlocal/local.go:6953-6977: an offline, expired, or removed exit peer
        // keeps 0.0.0.0/0 installed in TUN; an expired, removed or withdrawn-default exit drops
        // internet packets in the overlay router; clearing the exit node removes 0.0.0.0/0.
        #[tokio::test]
        async fn offline_exit_node_keeps_default_route_until_cleared() {
            let default: ipnet::Ipv4Net = "0.0.0.0/0".parse().unwrap();
            let (actor, _env, prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();

            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();

            let selector =
                ts_control::ExitNodeSelector::StableId(ts_control::StableNodeId("exit".to_owned()));
            prefs.exit_node.send_replace(Some(selector.clone()));

            // 1. Exit peer online and advertising 0.0.0.0/0.
            let mut exit_peer = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            exit_peer.online = Some(true);
            actor.ask(peer_state_with(&[&exit_peer])).await.unwrap();
            assert!(
                log.lock()
                    .unwrap()
                    .route_calls
                    .last()
                    .unwrap()
                    .routed
                    .contains(&default),
                "online exit peer installs 0.0.0.0/0"
            );

            // 2. Exit peer goes offline (`online = Some(false)`): host keeps 0.0.0.0/0. Whether
            // packets still reach the offline peer is the dataplane's business, not the host
            // routes'; the overlay rejection cases are in step 3.
            exit_peer.online = Some(false);
            actor.ask(peer_state_with(&[&exit_peer])).await.unwrap();
            assert!(
                log.lock()
                    .unwrap()
                    .route_calls
                    .last()
                    .unwrap()
                    .routed
                    .contains(&default),
                "offline exit peer keeps 0.0.0.0/0 in host FIB"
            );

            // 3. Offline exit peer's /0 is withdrawn, or its key expires, or it leaves the netmap:
            // host still keeps 0.0.0.0/0 and the overlay router drops internet packets.
            let mut no_default = exit_peer.clone();
            no_default.accepted_routes = vec![no_default.tailnet_address.ipv4.into()];
            let mut expired = exit_peer.clone();
            expired.expired = true;

            for (label, peers) in [
                ("withdrawn /0", vec![no_default]),
                ("expired", vec![expired]),
                ("removed from netmap", vec![]),
            ] {
                let refs: Vec<&ts_control::Node> = peers.iter().collect();
                actor.ask(peer_state_with(&refs)).await.unwrap();
                assert_eq!(
                    log.lock()
                        .unwrap()
                        .route_calls
                        .last()
                        .unwrap()
                        .routed
                        .iter()
                        .filter(|n| **n == default)
                        .count(),
                    1,
                    "exit peer ({label}) must keep 0.0.0.0/0 in host FIB"
                );

                let db = super::peer_db_from(&refs);
                let resolved = selector.resolve(db.peers().values());
                let (out_table, has_default) =
                    crate::route_updater::overlay_routes(&db, false, resolved.as_ref());
                assert!(
                    !has_default,
                    "overlay table must drop /0 when exit peer is {label}"
                );
                let mut router = ts_overlay_router::outbound::Router::default();
                router.swap(out_table);
                let routed = router.route([internet_udp_packet()]);
                assert!(
                    routed.to_wireguard.is_empty() && routed.loopback.is_empty(),
                    "internet traffic must be dropped when exit peer is {label}"
                );
            }

            // 4. Clearing the exit node removes 0.0.0.0/0 and ::/0.
            let default_v6: ipnet::Ipv6Net = "::/0".parse().unwrap();
            assert!(
                log.lock()
                    .unwrap()
                    .route_calls
                    .last()
                    .unwrap()
                    .routed_v6
                    .contains(&default_v6),
                "offline/removed exit must keep ::/0 installed until cleared"
            );
            prefs.exit_node.send_replace(None);
            actor.ask(empty_peer_state()).await.unwrap();
            {
                let calls = &log.lock().unwrap().route_calls;
                let last = calls.last().unwrap();
                assert!(
                    !last.routed.contains(&default),
                    "clearing the exit node must remove 0.0.0.0/0"
                );
                assert!(
                    !last.routed_v6.contains(&default_v6),
                    "clearing the exit node must remove ::/0"
                );
            }
        }

        // A failed LAN scan keeps the last subnets found instead of dropping the LAN exception;
        // a successful empty scan still removes it.
        #[tokio::test]
        async fn failed_lan_scan_keeps_the_last_lan_subnets() {
            let lan: ipnet::Ipv4Net = "192.168.77.0/24".parse().unwrap();
            let (actor, _env, prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            let selector =
                ts_control::ExitNodeSelector::StableId(ts_control::StableNodeId("exit".to_owned()));
            prefs.exit_node.send_replace(Some(selector));
            prefs.exit_node_allow_lan_access.send_replace(true);
            let exit_peer = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);

            actor
                .ask(super::super::SetLanSubnetsForTest(vec![ipnet::IpNet::V4(
                    lan,
                )]))
                .await
                .unwrap();
            actor.ask(peer_state_with(&[&exit_peer])).await.unwrap();
            actor.ask(super::super::FailLanScanForTest).await.unwrap();
            actor.ask(peer_state_with(&[&exit_peer])).await.unwrap();
            {
                let calls = &log.lock().unwrap().route_calls;
                assert_eq!(calls[calls.len() - 2].local_routes, vec![lan]);
                assert_eq!(
                    calls.last().unwrap().local_routes,
                    vec![lan],
                    "a failed scan must not drop the LAN exception"
                );
            }

            actor
                .ask(super::super::SetLanSubnetsForTest(vec![]))
                .await
                .unwrap();
            actor.ask(peer_state_with(&[&exit_peer])).await.unwrap();
            assert!(
                log.lock()
                    .unwrap()
                    .route_calls
                    .last()
                    .unwrap()
                    .local_routes
                    .is_empty(),
                "a successful empty scan removes the exception"
            );

            // Re-seed the cache, clear the exit node, then re-enable with a failing scan:
            // the cache must have been cleared when the exit node turned off, so the old LAN
            // is not resurrected on a potentially different network.
            actor
                .ask(super::super::SetLanSubnetsForTest(vec![ipnet::IpNet::V4(
                    lan,
                )]))
                .await
                .unwrap();
            actor.ask(peer_state_with(&[&exit_peer])).await.unwrap();
            prefs.exit_node.send_replace(None);
            actor.ask(peer_state_with(&[&exit_peer])).await.unwrap();
            actor.ask(super::super::FailLanScanForTest).await.unwrap();
            prefs
                .exit_node
                .send_replace(Some(ts_control::ExitNodeSelector::StableId(
                    ts_control::StableNodeId("exit".to_owned()),
                )));
            actor.ask(peer_state_with(&[&exit_peer])).await.unwrap();
            assert!(
                log.lock()
                    .unwrap()
                    .route_calls
                    .last()
                    .unwrap()
                    .local_routes
                    .is_empty(),
                "clearing the exit node must clear cached LAN subnets"
            );
        }

        // Go v1.106.0 ipn/ipnlocal/local.go:1258-1279: with an exit node and LAN access, a link
        // change re-scans the LAN and moves the exception to the new network without waiting
        // for a peer update. Without LAN access the routes are left alone, as in Go.
        #[tokio::test]
        async fn link_change_moves_the_lan_exception_to_the_new_network() {
            let lan_a: ipnet::Ipv4Net = "192.168.77.0/24".parse().unwrap();
            let lan_b: ipnet::Ipv4Net = "10.20.30.0/24".parse().unwrap();
            let (actor, _env, prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            let selector =
                ts_control::ExitNodeSelector::StableId(ts_control::StableNodeId("exit".to_owned()));
            prefs.exit_node.send_replace(Some(selector));
            prefs.exit_node_allow_lan_access.send_replace(true);
            let exit_peer = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            actor
                .ask(super::super::SetLanSubnetsForTest(vec![ipnet::IpNet::V4(
                    lan_a,
                )]))
                .await
                .unwrap();
            actor.ask(peer_state_with(&[&exit_peer])).await.unwrap();

            actor
                .ask(super::super::SetLanSubnetsForTest(vec![ipnet::IpNet::V4(
                    lan_b,
                )]))
                .await
                .unwrap();
            actor.ask(MajorLinkChange).await.unwrap();
            {
                let calls = &log.lock().unwrap().route_calls;
                assert_eq!(calls.len(), 2);
                assert_eq!(calls[1].local_routes, vec![lan_b]);
                assert!(calls[1].routed.contains(&"0.0.0.0/0".parse().unwrap()));
            }

            // A failed scan after a link change must not carry the old network's LAN over.
            actor.ask(super::super::FailLanScanForTest).await.unwrap();
            actor.ask(MajorLinkChange).await.unwrap();
            {
                let calls = &log.lock().unwrap().route_calls;
                assert_eq!(calls.len(), 3);
                assert!(
                    calls[2].local_routes.is_empty(),
                    "a failed scan on a new network must give no LAN exception"
                );
                assert!(calls[2].routed.contains(&"0.0.0.0/0".parse().unwrap()));
            }

            // With LAN access off, a major link change still rescans so a new network's LAN
            // subnet is routed into the TUN immediately instead of going direct.
            prefs.exit_node_allow_lan_access.send_replace(false);
            actor
                .ask(super::super::SetLanSubnetsForTest(vec![ipnet::IpNet::V4(
                    lan_b,
                )]))
                .await
                .unwrap();
            actor.ask(MajorLinkChange).await.unwrap();
            {
                let calls = &log.lock().unwrap().route_calls;
                assert_eq!(calls.len(), 4);
                assert_eq!(calls[3].lan_routes, vec![lan_b]);
                assert!(calls[3].local_routes.is_empty());
            }

            // Without an exit node configured, a major link change does not re-apply routes.
            prefs.exit_node.send_replace(None);
            actor.ask(MajorLinkChange).await.unwrap();
            assert_eq!(log.lock().unwrap().route_calls.len(), 4);
        }

        // A major link change while LAN access is off must still invalidate the cached LAN
        // subnets so enabling LAN access later on the new network with a failing scan does not
        // install throw routes for the previous network's LAN.
        #[tokio::test]
        async fn major_link_change_with_lan_access_off_clears_cached_lan_subnets() {
            let lan_a: ipnet::Ipv4Net = "192.168.77.0/24".parse().unwrap();
            let lan_b: ipnet::Ipv4Net = "10.20.30.0/24".parse().unwrap();
            let (actor, _env, prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            let selector =
                ts_control::ExitNodeSelector::StableId(ts_control::StableNodeId("exit".to_owned()));
            prefs.exit_node.send_replace(Some(selector));
            prefs.exit_node_allow_lan_access.send_replace(false);
            let exit_peer = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            actor
                .ask(super::super::SetLanSubnetsForTest(vec![ipnet::IpNet::V4(
                    lan_a,
                )]))
                .await
                .unwrap();
            actor.ask(peer_state_with(&[&exit_peer])).await.unwrap();
            assert_eq!(
                log.lock().unwrap().route_calls.last().unwrap().lan_routes,
                vec![lan_a]
            );

            // Move to a new network while LAN access is off and the scan fails: the rescan must
            // clear the cached subnets from the old network so lan_a is neither routed nor reused
            // when LAN access is enabled later.
            actor.ask(super::super::FailLanScanForTest).await.unwrap();
            actor.ask(MajorLinkChange).await.unwrap();
            assert!(
                log.lock()
                    .unwrap()
                    .route_calls
                    .last()
                    .unwrap()
                    .lan_routes
                    .is_empty(),
                "a failed scan after MajorLinkChange must not carry lan_a over"
            );

            // Enable LAN access on the new network with a failing scan: must not reuse lan_a.
            prefs.exit_node_allow_lan_access.send_replace(true);
            actor.ask(peer_state_with(&[&exit_peer])).await.unwrap();
            assert!(
                log.lock()
                    .unwrap()
                    .route_calls
                    .last()
                    .unwrap()
                    .local_routes
                    .is_empty(),
                "stale LAN subnets from before MajorLinkChange must not become local_routes"
            );

            // Without a link change, a failed scan still reuses the current network's cache.
            actor
                .ask(super::super::SetLanSubnetsForTest(vec![ipnet::IpNet::V4(
                    lan_b,
                )]))
                .await
                .unwrap();
            actor.ask(peer_state_with(&[&exit_peer])).await.unwrap();
            actor.ask(super::super::FailLanScanForTest).await.unwrap();
            actor.ask(peer_state_with(&[&exit_peer])).await.unwrap();
            assert_eq!(
                log.lock().unwrap().route_calls.last().unwrap().local_routes,
                vec![lan_b]
            );
        }

        // Go v1.106.0 cmd/tailscaled/tailscaled.go:900-905: tailscaled fails when the TUN cannot
        // be created. The actor must stop (the runtime's security guard then shuts the runtime
        // down), not stay up idle while the node reports Running. A name no platform accepts makes
        // the creation fail with or without root.
        #[tokio::test]
        async fn tun_creation_failure_stops_the_actor() {
            let (actor, _env, _prefs, _dns_health_rx, _router_health_rx, _shutdown) =
                spawn_tun_actor_with_config(
                    true,
                    TunConfig {
                        name: Some("not/a-valid-tun-interface-name-anywhere".to_owned()),
                        mtu: None,
                    },
                )
                .await;
            actor
                .tell(state_update(Some(fixture_node()), Some(dns_cfg(&[]))))
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(10), actor.wait_for_shutdown())
                .await
                .expect("a TUN that cannot be created stops the actor");
            assert!(!actor.is_alive());
        }

        // Go v1.106.0 wgengine/userspace.go:580-584 fails the engine when the router cannot start.
        // A first route apply that leaves the routes out is a start failure here too: the host
        // state is torn down, no DNS points at the dead TUN (a documented divergence from Go's
        // later `router.Set` failures, see PORTING.md), and the actor stops. A failed cleanup of
        // old routes alone leaves the new routes in, so the start goes on.
        #[tokio::test]
        async fn failed_first_route_apply_tears_down_and_stops_the_actor() {
            let (actor, _env, prefs, _dns_health_rx, router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            let selector = "100.64.0.2".parse().unwrap();
            prefs.exit_node.send_replace(Some(selector));
            let (host, log) = FakeHostNet::pair();
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("route busy".into()));
            actor
                .tell(super::super::StartHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            let stopped = actor.wait_for_shutdown_with_result(|_| ());
            tokio::time::timeout(Duration::from_secs(10), stopped)
                .await
                .expect("a host that cannot take the routes stops the actor");
            assert_eq!(
                router_health_rx.borrow().as_deref(),
                Some("route program command failed: route busy")
            );
            let l = log.lock().unwrap();
            assert_eq!(l.route_calls.len(), 1);
            assert!(l.route_calls[0].new_exit_node, "no exit node was in use");
            assert_eq!(l.teardowns, 1, "the host state is torn down");
            assert!(l.dns_calls.is_empty(), "no host DNS points at the dead TUN");
        }

        #[tokio::test]
        async fn failed_first_route_cleanup_keeps_the_device() {
            check_degraded_start("cleanup: stale route", "stale route").await;
        }

        #[tokio::test]
        async fn failed_first_firewall_apply_keeps_the_device() {
            check_degraded_start("firewall: nft: missing", "nft: missing").await;
        }

        async fn check_degraded_start(failure: &str, warning: &str) {
            let (actor, _env, _prefs, _dns_health_rx, router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            actor
                .ask(state_update(None, Some(dns_cfg(&["tailnet.ts.net"]))))
                .await
                .unwrap();
            let (host, log) = FakeHostNet::pair();
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err(failure.into()));
            actor
                .ask(super::super::StartHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            assert!(actor.is_alive());
            assert!(
                router_health_rx
                    .borrow()
                    .as_ref()
                    .unwrap()
                    .contains(warning)
            );
            {
                let l = log.lock().unwrap();
                assert_eq!(l.teardowns, 0);
                assert_eq!(
                    l.dns_calls.last().map(|d| d.nameservers.clone()),
                    Some(magic_dns())
                );
            }
            // The failed step is retried on the next link change.
            actor.ask(MajorLinkChange).await.unwrap();
            assert!(router_health_rx.borrow().is_none());
            assert_eq!(log.lock().unwrap().route_calls.len(), 2);
        }

        // Go v1.106.0 wgengine/userspace.go:913-921: a failed router.Set is logged and the engine
        // keeps its router. A failed live re-steer (peer state or link change) must not tear down
        // the exit node's routes, or host traffic follows the uplink around the exit node; the
        // next update applies the routes again.
        #[tokio::test]
        async fn failed_resteer_keeps_the_exit_routes_and_retries() {
            let lan: ipnet::Ipv4Net = "192.168.77.0/24".parse().unwrap();
            let (actor, _env, prefs, _dns_health_rx, router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            let selector =
                ts_control::ExitNodeSelector::StableId(ts_control::StableNodeId("exit".to_owned()));
            prefs.exit_node.send_replace(Some(selector));
            prefs.exit_node_allow_lan_access.send_replace(true);
            actor
                .ask(super::super::SetLanSubnetsForTest(vec![ipnet::IpNet::V4(
                    lan,
                )]))
                .await
                .unwrap();
            let exit_peer = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            actor.ask(peer_state_with(&[&exit_peer])).await.unwrap();
            assert!(router_health_rx.borrow().is_none());

            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("route busy".into()));
            actor.ask(peer_state_with(&[&exit_peer])).await.unwrap();
            // Go v1.106.0 wgengine/userspace.go:916-918: the router error is router health, the
            // bare error as Go's legacy `router` warnable shows it.
            assert_eq!(
                router_health_rx.borrow().as_deref(),
                Some("route program command failed: route busy")
            );
            actor.ask(peer_state_with(&[&exit_peer])).await.unwrap();
            assert!(
                router_health_rx.borrow().is_none(),
                "a successful apply clears the router warning"
            );
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("route busy".into()));
            actor.ask(MajorLinkChange).await.unwrap();
            assert_eq!(
                router_health_rx.borrow().as_deref(),
                Some("route program command failed: route busy")
            );
            assert_eq!(
                log.lock().unwrap().teardowns,
                0,
                "a failed live re-steer must keep the exit routes"
            );

            actor.ask(peer_state_with(&[&exit_peer])).await.unwrap();
            actor.ask(MajorLinkChange).await.unwrap();
            assert!(router_health_rx.borrow().is_none());
            let l = log.lock().unwrap();
            assert_eq!(
                l.route_calls.len(),
                6,
                "every later update applies the routes again"
            );
            assert!(
                l.route_calls[5]
                    .routed
                    .contains(&"0.0.0.0/0".parse().unwrap())
            );
            assert!(
                l.route_calls[5]
                    .routed_v6
                    .contains(&"::/0".parse().unwrap())
            );
            assert_eq!(l.teardowns, 0);
        }

        // Go v1.106.0 ipn/ipnlocal/local.go:6972-6997:
        // LAN subnets are routed into the TUN iff exit_node_allow_lan_access is false; flipping
        // it to true moves them out of routed/routed_v6 into local_routes/local_routes_v6.
        // Flapping the exit peer online <-> offline produces identical HostRoutes (zero churn).
        #[tokio::test]
        async fn exit_node_lan_access_and_flapping_without_churn() {
            let default_v4: ipnet::Ipv4Net = "0.0.0.0/0".parse().unwrap();
            let default_v6: ipnet::Ipv6Net = "::/0".parse().unwrap();
            let lan_v4: ipnet::Ipv4Net = "192.168.77.0/24".parse().unwrap();
            let lan_v6: ipnet::Ipv6Net = "2001:db8:77::/64".parse().unwrap();

            let (actor, _env, prefs, _dns_health_rx, _shutdown) = spawn_tun_actor(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            actor
                .ask(super::super::SetLanSubnetsForTest(vec![
                    ipnet::IpNet::V4(lan_v4),
                    ipnet::IpNet::V6(lan_v6),
                ]))
                .await
                .unwrap();

            let selector =
                ts_control::ExitNodeSelector::StableId(ts_control::StableNodeId("exit".to_owned()));
            prefs.exit_node.send_replace(Some(selector));
            prefs.exit_node_allow_lan_access.send_replace(false);

            // Flap online -> offline -> online: HostRoutes must remain identical (no churn).
            let mut online_peer = super::tailnet_peer("exit", 2, "100.64.0.2", &["0.0.0.0/0"]);
            online_peer.online = Some(true);
            let mut offline_peer = online_peer.clone();
            offline_peer.online = Some(false);

            actor.ask(peer_state_with(&[&online_peer])).await.unwrap();
            actor.ask(peer_state_with(&[&offline_peer])).await.unwrap();
            actor.ask(peer_state_with(&[&online_peer])).await.unwrap();
            {
                let calls = &log.lock().unwrap().route_calls;
                assert_eq!(calls.len(), 3);
                assert!(calls[0].new_exit_node && !calls[1].new_exit_node);
                let first = ts_host_net::HostRoutes {
                    new_exit_node: false,
                    ..calls[0].clone()
                };
                assert_eq!(
                    first, calls[1],
                    "online->offline flap must not churn routes"
                );
                assert_eq!(
                    calls[1], calls[2],
                    "offline->online flap must not churn routes"
                );
                assert!(calls[0].routed.contains(&default_v4));
                assert!(calls[0].routed_v6.contains(&default_v6));
                assert_eq!(calls[0].lan_routes, vec![lan_v4]);
                assert_eq!(calls[0].lan_routes_v6, vec![lan_v6]);
                assert!(calls[0].local_routes.is_empty());
                assert!(calls[0].local_routes_v6.is_empty());
            }

            // Allow LAN access: LAN subnets move out of routed/routed_v6 into local_routes.
            prefs.exit_node_allow_lan_access.send_replace(true);
            actor.ask(peer_state_with(&[&online_peer])).await.unwrap();
            {
                let calls = &log.lock().unwrap().route_calls;
                let allowed = calls.last().unwrap();
                assert!(allowed.routed.contains(&default_v4));
                assert!(allowed.routed_v6.contains(&default_v6));
                assert!(!allowed.routed.contains(&lan_v4));
                assert!(!allowed.routed_v6.contains(&lan_v6));
                assert!(allowed.lan_routes.is_empty() && allowed.lan_routes_v6.is_empty());
                assert_eq!(allowed.local_routes, vec![lan_v4]);
                assert_eq!(allowed.local_routes_v6, vec![lan_v6]);
            }

            // Clear exit node: defaults and LAN subnets are all removed.
            prefs.exit_node.send_replace(None);
            actor.ask(peer_state_with(&[&online_peer])).await.unwrap();
            {
                let calls = &log.lock().unwrap().route_calls;
                let cleared = calls.last().unwrap();
                assert!(!cleared.routed.contains(&default_v4));
                assert!(!cleared.routed_v6.contains(&default_v6));
                assert!(cleared.lan_routes.is_empty() && cleared.lan_routes_v6.is_empty());
                assert!(cleared.local_routes.is_empty());
                assert!(cleared.local_routes_v6.is_empty());
            }
        }

        /// While the tunnel is withdrawn, a selection is only stored: no route goes back, and an old
        /// one that stays is no reason to refuse it.
        #[tokio::test]
        async fn an_exit_node_can_be_selected_while_the_tunnel_is_withdrawn() {
            let (actor, _env, prefs, _dns_health_rx, router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            let (host, log) = FakeHostNet::pair();
            let attach = AttachHostForTest {
                host,
                if_name: "tun0".into(),
                self_node: fixture_node(),
            };
            actor.ask(attach).await.unwrap();
            let selector = "100.64.0.2".parse().unwrap();
            prefs.exit_node.send_replace(Some(selector));
            for withdrawn in [true, false] {
                let state = Arc::unwrap_or_clone(peer_state_with(&[]));
                let state = Arc::new(PeerState { withdrawn, ..state });
                let refused = || Err("no permission".into());
                let results = [if withdrawn { Ok(()) } else { refused() }, refused()];
                log.lock().unwrap().route_results.extend(results);
                actor.ask(state).await.unwrap();
                let applied = actor
                    .ask(crate::tun_actor::ApplyHostRoutesNow::default())
                    .await;
                assert_eq!(applied.is_ok(), withdrawn);
                assert_eq!(log.lock().unwrap().restores, usize::from(!withdrawn));
                assert!(router_health_rx.borrow().is_some());
            }
            // It has not been in use yet, so the host must not take less than all of it. That holds
            // until its routes are in once, and a later withdrawal does not change it back.
            let new = async |state: Arc<PeerState>| {
                actor.ask(state).await.unwrap();
                let l = log.lock().unwrap();
                l.route_calls.last().unwrap().new_exit_node
            };
            let live = || peer_state_with(&[]);
            assert!(
                log.lock()
                    .unwrap()
                    .route_calls
                    .last()
                    .unwrap()
                    .new_exit_node
            );
            assert!(new(live()).await);
            assert!(!new(live()).await);
            let state = Arc::unwrap_or_clone(live());
            let withdrawn = true;
            new(Arc::new(PeerState { withdrawn, ..state })).await;
            assert!(!new(live()).await);
        }

        #[tokio::test]
        async fn apply_host_routes_now_errors_when_routes_fail_and_succeeds_when_in_place() {
            let (actor, _env, prefs, _dns_health_rx, router_health_rx, _shutdown) =
                spawn_tun_actor_with_health(true).await;
            let (host, log) = FakeHostNet::pair();
            actor
                .ask(state_update(None, Some(dns_cfg(&["alpha.ts.net"]))))
                .await
                .unwrap();
            actor
                .ask(AttachHostForTest {
                    host,
                    if_name: "tun0".into(),
                    self_node: fixture_node(),
                })
                .await
                .unwrap();
            let dns_before = log.lock().unwrap().dns_calls.len();

            // A hard Route error when no exit routes are installed -> caller gets HostRoutesFailed.
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("IPv4 is disabled on the TUN adapter".into()));
            let err = actor
                .ask(crate::tun_actor::ApplyHostRoutesNow::default())
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    kameo::error::SendError::HandlerError(ref inner)
                        if inner.kind == crate::ErrorKind::HostRoutesFailed
                ),
                "expected HostRoutesFailed, got {err:?}"
            );
            assert!(router_health_rx.borrow().is_some());
            // The actor tries again by itself.
            let calls = || log.lock().unwrap().route_calls.len();
            let before = calls();
            let retry =
                tokio::time::timeout(2 * super::super::WITHDRAWAL_CLEANUP_RETRY_INITIAL, async {
                    while calls() == before {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                });
            retry.await.expect("no retry after a refused selection");

            // A PartialFamily warning means routes ARE in place and must NOT schedule retries;
            // health records the plain message directly without "setting the interface address".
            // Flip accept_dns so desired DNS changes and verify ApplyHostRoutesNow reconciles
            // host DNS synchronously rather than waiting for the next PeerState.
            prefs
                .exit_node
                .send_replace(Some("100.64.0.2".parse().unwrap()));
            prefs.accept_dns.send_replace(false);
            log.lock()
                .unwrap()
                .route_results
                .push_back(Err("partial: IPv6 disabled while exit node active".into()));
            actor
                .ask(crate::tun_actor::ApplyHostRoutesNow::default())
                .await
                .unwrap();
            assert_eq!(
                router_health_rx.borrow().as_deref(),
                Some("IPv6 disabled while exit node active")
            );
            // Synchronous apply must reconcile host DNS immediately when routes go in.
            assert!(
                log.lock().unwrap().dns_calls.len() > dns_before,
                "ApplyHostRoutesNow must reconcile host DNS synchronously"
            );
            // PartialFamily must not arm retries on MajorLinkChange.
            let routes_after_partial = log.lock().unwrap().route_calls.len();
            prefs.exit_node.send_replace(None);
            actor.ask(MajorLinkChange).await.unwrap();
            assert_eq!(
                log.lock().unwrap().route_calls.len(),
                routes_after_partial,
                "PartialFamily must not leave route_apply_pending set"
            );

            // Clean apply clears router health and succeeds.
            actor
                .ask(crate::tun_actor::ApplyHostRoutesNow::default())
                .await
                .unwrap();
            assert!(router_health_rx.borrow().is_none());

            // The same failure again is logged once. A different one is logged, and so is the first
            // one after a success.
            let (guard, messages) = ts_test_util::log_messages();
            let apply = async |result: Result<(), &str>| {
                let result = result.map_err(str::to_owned);
                log.lock().unwrap().route_results.push_back(result);
                actor
                    .ask(crate::tun_actor::ApplyHostRoutesNow::default())
                    .await
                    .ok();
                let messages = messages.lock().unwrap();
                let failed = |m: &&String| m.starts_with("host route re-steer failed");
                messages.iter().filter(failed).count()
            };
            assert_eq!(apply(Err("one")).await, 1);
            assert_eq!(apply(Err("one")).await, 1);
            assert_eq!(apply(Err("two")).await, 2);
            assert_eq!(apply(Ok(())).await, 2);
            assert_eq!(apply(Err("two")).await, 3);
            drop(guard);
        }
    }

    #[test]
    fn self_disco_packets_from_tun_are_identified_and_others_pass() {
        use super::{DISCO_MAGIC, is_self_disco};
        use etherparse::PacketBuilder;

        let self_disco_bytes = [0x42u8; 32];
        let self_disco = ts_keys::DiscoPublicKey::from(self_disco_bytes);
        let peer_disco = [0x99u8; 32];

        let disco_payload = |sender: &[u8; 32]| {
            let mut buf = Vec::with_capacity(64);
            buf.extend_from_slice(DISCO_MAGIC);
            buf.extend_from_slice(sender);
            buf.extend_from_slice(&[0u8; 24]); // nonce
            buf
        };

        // IPv4 + UDP carrying our own disco public key -> dropped.
        let mut v4_self = Vec::new();
        PacketBuilder::ipv4([100, 64, 0, 1], [198, 51, 100, 2], 64)
            .udp(41641, 41641)
            .write(&mut v4_self, &disco_payload(&self_disco_bytes))
            .unwrap();
        assert!(is_self_disco(&v4_self, self_disco));

        // IPv6 + UDP carrying our own disco public key -> dropped.
        let mut v6_self = Vec::new();
        PacketBuilder::ipv6(
            [
                0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ],
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            64,
        )
        .udp(41641, 41641)
        .write(&mut v6_self, &disco_payload(&self_disco_bytes))
        .unwrap();
        assert!(is_self_disco(&v6_self, self_disco));

        // Another peer's disco packet -> not dropped.
        let mut v6_peer = Vec::new();
        PacketBuilder::ipv6(
            [
                0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
            ],
            [
                0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ],
            64,
        )
        .udp(41641, 41641)
        .write(&mut v6_peer, &disco_payload(&peer_disco))
        .unwrap();
        assert!(!is_self_disco(&v6_peer, self_disco));

        // Ordinary UDP packet -> not dropped.
        let mut v4_udp = Vec::new();
        PacketBuilder::ipv4([100, 64, 0, 1], [100, 64, 0, 2], 64)
            .udp(12345, 53)
            .write(&mut v4_udp, b"hello world")
            .unwrap();
        assert!(!is_self_disco(&v4_udp, self_disco));

        // TCP packet carrying the same bytes -> not dropped (disco is UDP only).
        let mut v4_tcp = Vec::new();
        PacketBuilder::ipv4([100, 64, 0, 1], [100, 64, 0, 2], 64)
            .tcp(12345, 443, 1, 1024)
            .write(&mut v4_tcp, &disco_payload(&self_disco_bytes))
            .unwrap();
        assert!(!is_self_disco(&v4_tcp, self_disco));

        // Truncated disco header (< 38 bytes) -> not dropped.
        let mut v4_short = Vec::new();
        PacketBuilder::ipv4([100, 64, 0, 1], [198, 51, 100, 2], 64)
            .udp(41641, 41641)
            .write(&mut v4_short, &disco_payload(&self_disco_bytes)[..37])
            .unwrap();
        assert!(!is_self_disco(&v4_short, self_disco));
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "failed_start_tests.rs"]
mod failed_start_tests;

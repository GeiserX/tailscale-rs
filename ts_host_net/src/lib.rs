//! Host route + DNS programming for TUN transport mode.
//!
//! In TUN mode the kernel TUN interface exists but the OS has no FIB entries
//! steering tailnet/subnet/exit prefixes into it, and the stub resolver has no
//! MagicDNS pointer. This crate is the single host-integration chokepoint
//! (the host-side analogue of `ts_forwarder`'s `RealDialer`): it programs the
//! routing table and system resolver, and reverses them on teardown.
//!
//! Host routes support both IPv4 and IPv6 (matching Go `ipn/ipnlocal/local.go:6953-6997`
//! so an exit node routes both `0.0.0.0/0` and `::/0` into the TUN and never leaks
//! IPv6 traffic out the local network). Host DNS remains IPv4-only. Programming is
//! fail-closed — a partial apply must roll back before returning `Err`, and an
//! unsupported platform returns a typed `Unsupported` error (never a silent
//! no-op success that would leave a TUN pumping on an unrouted interface).

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

// Compile all backends in unit tests. DNS tests inject command runners or a registry.
#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod macos;
// Linux also provides the route state shared by both platforms.
mod linux;
#[cfg(any(target_os = "linux", all(test, unix)))]
mod linux_dns;
#[cfg(any(target_os = "linux", test))]
mod linux_netfilter;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod process;
#[cfg(any(windows, test))]
#[cfg_attr(not(windows), allow(dead_code))]
mod windows;

/// Linux firewall management for a TUN router (Go v1.106.0
/// `wgengine/router/osrouter/router_linux.go:748-888`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NetfilterMode {
    /// Do not manage the firewall. Withdraw any rules we previously installed.
    #[default]
    Off,
    /// Populate the ts-* chains, leaving jumps to the administrator.
    NoDivert,
    /// Populate the chains and install jumps and connection mark rules.
    On,
}

/// Linux-specific settings for a host route apply. Other platforms ignore them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinuxNetfilter {
    /// Opt in to host firewall programming.
    pub mode: NetfilterMode,
    /// Masquerade packets forwarded from the TUN.
    pub snat_subnet_routes: bool,
    /// Restrict forwarded traffic towards the TUN using connection tracking.
    pub stateful_filtering: bool,
    /// Control's disable-linux-cgnat-drop-rule node attribute.
    pub remove_cgnat_drop_rule: bool,
    /// The UDP port on which WireGuard traffic comes in over IPv4, if any. The firewall accepts it.
    pub udp_port_v4: Option<u16>,
    /// The same for IPv6.
    pub udp_port_v6: Option<u16>,
}

/// Host-FIB routes to steer into the TUN interface (IPv4 and IPv6).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct HostRoutes {
    /// Name of the TUN interface routes are steered into (e.g. `utun9`).
    pub if_name: String,
    /// This node's own tailnet IPv4 address, as a host prefix. The device comes with it. On Linux
    /// [`HostNet::teardown`] takes it off the interface, which can outlive the node. After a start that
    /// failed it can stay, see there.
    pub self_v4: Ipv4Net,
    /// Tailnet/subnet/exit IPv4 prefixes to route into the interface. A failed install fails the
    /// apply and rolls it back.
    pub routed: Vec<Ipv4Net>,
    /// This node's own tailnet IPv6 address, if any, as a host prefix. Put on the interface with
    /// the routes, unless IPv6 is off there.
    pub self_v6: Option<Ipv6Net>,
    /// Tailnet/subnet/exit IPv6 prefixes to route into the interface. Same rules as `routed`.
    pub routed_v6: Vec<Ipv6Net>,
    /// Host LAN IPv4 subnets to route into the interface while an exit node is in use and LAN
    /// access is not allowed (Go v1.106.0 `ipn/ipnlocal/local.go:6987-6991` appends them to
    /// `router.Config.Routes`).
    ///
    /// Installed best effort: a route the OS refuses is logged and left out, and the apply goes
    /// on. macOS refuses an interface route over a subnet that is already on link (`EEXIST`). Go
    /// logs that failure and carries on (`wgengine/router/osrouter/router_userspace_bsd.go:177-191`,
    /// and `router_linux.go:1254-1263` ignores the same `File exists` on Linux, Go issue 3060).
    pub lan_routes: Vec<Ipv4Net>,
    /// Host LAN IPv6 subnets routed into the interface. Same rules as `lan_routes`.
    pub lan_routes_v6: Vec<Ipv6Net>,
    /// IPv4 prefixes that must stay on the host network (Go `router.Config.LocalRoutes`), such
    /// as LAN subnets when `exit_node_allow_lan_access` is `true`.
    ///
    /// Only Linux with policy routing needs to act on these: table 52 is looked up before
    /// `main`, so each one becomes a `throw` route there (Go
    /// `wgengine/router/osrouter/router_linux.go:470-474,1219-1238`). Elsewhere the on-link
    /// route is more specific than the split default and wins by itself.
    ///
    /// A prefix that is also in `routed` or `lan_routes` is routed into the interface and gets
    /// no throw route, which is where Go's `RouteReplace` leaves the kernel when both lists
    /// hold it (`router_linux.go:470-480,1208-1212,1229-1233`).
    pub local_routes: Vec<Ipv4Net>,
    /// IPv6 prefixes that must stay on the host network. Same rules as `local_routes`.
    pub local_routes_v6: Vec<Ipv6Net>,
    /// The addresses of the Tailscale Services that this node hosts. Only Linux needs them.
    ///
    /// The first apply with a list that puts the routes in takes the Tailscale addresses off the
    /// interface that are neither here nor the node's own: an earlier process can have left them on an
    /// interface that outlives it. It can do so and still return an error for another reason. If the
    /// addresses cannot be listed or one stays, the next apply looks again. The operator may have put
    /// the ones in this list there, so they stay. `None` means that they are not known, and then
    /// nothing is taken off.
    pub service_addrs: Option<Vec<IpAddr>>,
    /// Linux firewall rules for this route set. Defaults to off.
    pub netfilter: LinuxNetfilter,
    /// Whether these routes are for an exit node where none was in use before. The apply then
    /// refuses them if one IP family would go around the exit node. For an exit node that is in use
    /// it keeps what works and returns [`HostNetError::PartialFamily`]: without its routes, all
    /// traffic would go around it.
    pub new_exit_node: bool,
}

/// System-resolver programming for the TUN interface.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct HostDns {
    /// Name of the TUN interface the resolver is programmed for (e.g. `utun9`).
    pub if_name: String,
    /// Nameservers (typically the MagicDNS addresses `100.100.100.100` and `fd7a:115c:a1e0::53`).
    /// An IPv6 one is left out while the interface does not have the node's IPv6 address.
    pub nameservers: Vec<IpAddr>,
    /// Search domains: bare names expand to them (Go `OSConfig.SearchDomains`).
    ///
    /// With systemd-resolved on Linux their queries also go to `nameservers`. On macOS split DNS
    /// only covers `match_domains`, as in Go (v1.106.0 `net/dns/manager_darwin.go:89-121`), so list
    /// a search domain there too if `nameservers` must answer it.
    pub search_domains: Vec<String>,
    /// Routing-only suffixes whose queries go to `nameservers` without becoming search domains
    /// (Go `OSConfig.MatchDomains`): split-DNS routes, the MagicDNS suffix and the tailnet reverse
    /// zones.
    ///
    /// A [`PRIMARY_RESOLVER_DOMAIN`] entry makes `nameservers` the host's primary resolver for
    /// every name; it is then the only entry.
    pub match_domains: Vec<String>,
}

impl HostDns {
    /// This config without its IPv6 nameservers unless `v6`: a resolver that the host cannot reach
    /// would delay every lookup that tries it.
    #[cfg(any(target_os = "macos", target_os = "linux", windows, test))]
    pub(crate) fn reachable(&self, v6: bool) -> Self {
        let mut dns = self.clone();
        dns.nameservers.retain(|ip| ip.is_ipv4() || v6);
        dns
    }

    /// Whether this config installs nothing: no nameserver, or no domain to scope it to. Only an
    /// explicit [`PRIMARY_RESOLVER_DOMAIN`] asks for a primary resolver.
    pub fn is_withdrawal(&self) -> bool {
        self.nameservers.is_empty()
            || (self.search_domains.is_empty() && self.match_domains.is_empty())
    }

    /// Remove the search and match domains that cannot be given to the host resolver safely, and
    /// return them, each once. [`HostNet::apply_dns`] refuses a config that holds one, so without
    /// this one bad domain from control takes DNS away from all the others.
    ///
    /// The scope only gets smaller. A [`PRIMARY_RESOLVER_DOMAIN`] entry stays and is never added,
    /// and a config that has no domain left [withdraws](Self::is_withdrawal).
    pub fn drop_invalid_domains(&mut self) -> Vec<String> {
        let mut dropped = Vec::new();
        let mut keep = |domain: &String| {
            let valid = valid_dns_name(domain);
            if !valid && !dropped.contains(domain) {
                dropped.push(domain.clone());
            }
            valid
        };
        self.search_domains.retain(&mut keep);
        self.match_domains
            .retain(|d| d == PRIMARY_RESOLVER_DOMAIN || keep(d));
        dropped
    }
}

/// The DNS settings that the host has without the ones of this crate, see [`HostNet::base_dns`].
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct BaseDns {
    /// The servers, in the order in which the host asks them. Never the ones of MagicDNS.
    pub nameservers: Vec<IpAddr>,
    /// The search domains.
    pub search_domains: Vec<String>,
}

/// The reverse-lookup zones of the tailnet address ranges, `100.64.0.0/10` (one
/// `N.100.in-addr.arpa` zone for each `N` in 64..=127) and `fd7a:115c:a1e0::/48`, which Go routes
/// to MagicDNS whenever MagicDNS is on (v1.106.0 `ipn/ipnlocal/local.go:6892-6914`).
pub fn tailnet_reverse_zones() -> Vec<String> {
    let mut zones = vec![TAILNET_IPV6_REVERSE_ZONE.to_owned()];
    zones.extend((64..=127).map(|n| format!("{n}.100.in-addr.arpa")));
    zones
}

/// The reverse zone of the tailnet IPv6 range `fd7a:115c:a1e0::/48`.
const TAILNET_IPV6_REVERSE_ZONE: &str = "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa";

/// Whether `domain` is one of [`tailnet_reverse_zones`].
#[cfg(any(target_os = "linux", test))]
pub(crate) fn is_tailnet_reverse_zone(domain: &str) -> bool {
    domain == TAILNET_IPV6_REVERSE_ZONE
        || domain
            .strip_suffix(".100.in-addr.arpa")
            .and_then(|n| n.parse::<u8>().ok().filter(|v| v.to_string() == n))
            .is_some_and(|n| (64..=127).contains(&n))
}

/// The `match_domains` entry that asks for a primary resolver instead of
/// split DNS: the DNS root, which Go installs as a routing-only `.` domain on
/// systemd-resolved and as an empty `SupplementalMatchDomains` entry on macOS
/// (Go v1.106.0 `net/dns/resolved.go:322-329`,
/// `net/dns/manager_darwin.go:61-67,135-158`). It must be explicit: an empty
/// scope still withdraws, so a caller can never request a global resolver by
/// accident.
pub const PRIMARY_RESOLVER_DOMAIN: &str = ".";

/// Split `match_domains` into whether the root asks for a primary resolver,
/// and the remaining domains.
#[cfg(any(target_os = "macos", target_os = "linux", windows, test))]
pub(crate) fn primary_and_domains(match_domains: &[String]) -> (bool, Vec<String>) {
    let primary = match_domains.iter().any(|d| d == PRIMARY_RESOLVER_DOMAIN);
    let domains = match_domains
        .iter()
        .filter(|d| *d != PRIMARY_RESOLVER_DOMAIN)
        .cloned()
        .collect();
    (primary, domains)
}

/// Errors that may be encountered during host networking operations.
#[derive(Debug, thiserror::Error)]
pub enum HostNetError {
    /// No host-networking implementation exists for this platform yet.
    #[error("host networking not supported on this platform yet")]
    Unsupported,
    /// A route programming command failed.
    #[error("route program command failed: {0}")]
    Route(String),
    /// The new routes are in place, but routes that are no longer wanted could not be deleted, or the
    /// program for a best-effort LAN route did not end in time, so that route can be missing.
    /// They stay tracked, and the next apply tries again, or the teardown deletes them. Go returns these
    /// delete failures from `router.Set` too (v1.106.0
    /// `wgengine/router/osrouter/router_linux.go:1901-1918`,
    /// `wgengine/router/osrouter/router_userspace_bsd.go:170-174`).
    #[error("not all host routes are right yet: {0}")]
    RouteCleanup(String),
    /// The routes are in place, but the addresses on the interface are not right: one of the node is
    /// missing, or one of an earlier node is still there. The next apply tries again.
    #[error("setting the interface address failed: {0}")]
    Address(String),
    /// Linux installed the routes but could not configure netfilter. The next apply retries it.
    #[error("netfilter configuration failed: {0}")]
    Firewall(String),
    /// The routes of an exit node are in place for one IP family only, and the other goes around
    /// it. For example, IPv6 was disabled on the adapter while the exit node was in use.
    #[error("{reason}")]
    PartialFamily {
        /// What is missing and how to fix it.
        reason: String,
        /// Whether the next apply can succeed without a change of the host's configuration.
        retry: bool,
        /// Whether it is IPv4 that goes around the exit node. The runtime then refuses to select
        /// another exit node.
        ipv4: bool,
    },
    /// A DNS programming command failed.
    #[error("dns program command failed: {0}")]
    Dns(String),
    /// Enumerating the host's network interfaces failed.
    #[error("interface enumeration failed: {0}")]
    Interfaces(String),
    /// An IO error was encountered.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl HostNetError {
    /// The error of an apply that left an IP family to go around the exit node, for `reason`. It says
    /// so also when the apply had another error with the routes in place, which is worth a retry. A
    /// refused route stays a [`Route`](Self::Route) error that names both, because the exit routes from
    /// before can still be in use. So `reason` must not say which routes are in place.
    #[cfg(any(target_os = "linux", windows, test))]
    pub(crate) fn partial_family(
        result: Result<(), HostNetError>,
        reason: String,
        retry: bool,
        ipv4: bool,
    ) -> Self {
        match result {
            Ok(()) => Self::PartialFamily {
                reason,
                retry,
                ipv4,
            },
            Err(e) if e.routes_in_place() => Self::PartialFamily {
                reason: format!("{reason}; also, {e}"),
                retry: true,
                ipv4,
            },
            Err(Self::Route(e)) => Self::Route(format!("{e}; also, {reason}")),
            Err(e) => Self::Route(format!("{e}; also, {reason}")),
        }
    }

    /// Whether [`HostNet::apply_routes`] left the new routes in place in spite of this error.
    pub fn routes_in_place(&self) -> bool {
        matches!(
            self,
            Self::RouteCleanup(_)
                | Self::Address(_)
                | Self::Firewall(_)
                | Self::PartialFamily { .. }
        )
    }

    /// Whether a program was stopped because it did not end in time. It can still have done its work.
    #[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
    pub(crate) fn is_timeout(&self) -> bool {
        matches!(self, Self::Io(e) if e.kind() == std::io::ErrorKind::TimedOut)
    }

    /// Whether this error reads differently from the `last` one, which it then replaces. A caller that
    /// tries again logs only a new one.
    pub fn is_new(&self, last: &mut Option<String>) -> bool {
        let this = Some(self.to_string());
        let new = *last != this;
        *last = this;
        new
    }

    /// Whether the runtime should schedule retries for this error.
    ///
    /// [`PartialFamily`](Self::PartialFamily) mostly lasts until somebody changes the host's
    /// configuration, so retrying on a timer would only re-program the same routes.
    pub fn should_retry(&self) -> bool {
        !matches!(self, Self::PartialFamily { retry: false, .. })
    }
}

/// The single host-integration chokepoint. Implementations MUST be reversible
/// and fail-closed: `apply_*` rolls back its own partial state on error, and
/// `teardown` reverses everything installed.
pub trait HostNet: Send + Sync {
    /// Program host-FIB routes steering `routes` into the TUN interface, and the node's own IPv6
    /// address on it. The device comes with its IPv4 address.
    ///
    /// On error the implementation MUST roll back any partial state it
    /// installed before returning. The exceptions are the errors for which
    /// [`HostNetError::routes_in_place`] is true: the new routes stay despite an error
    /// removing old routes, setting the IPv6 address or configuring the firewall. On macOS
    /// a [`HostNetError::Route`] can also mean that the host dropped a route with an old address
    /// and refused it afterwards. The other new routes then stay too, and the next apply adds
    /// the missing one.
    fn apply_routes(&mut self, routes: &HostRoutes) -> Result<(), HostNetError>;

    /// Replace the TUN interface's resolver settings. Empty nameservers or
    /// match domains withdraw this instance's DNS settings without changing
    /// routes. An empty scope never requests a global resolver; only a
    /// [`PRIMARY_RESOLVER_DOMAIN`] entry does. A domain that is not safe to hand to the host
    /// refuses the whole config: call [`HostDns::drop_invalid_domains`] first to keep the others.
    ///
    /// On error the implementation MUST roll back any partial state it
    /// installed before returning.
    fn apply_dns(&mut self, dns: &HostDns) -> Result<(), HostNetError>;

    /// The part of `dns` that [`Self::apply_dns`] gives to the host now, without the nameservers
    /// that the host cannot reach. It changes when an apply of the routes puts the node's IPv6
    /// address on the interface or takes it off, so compare this to see whether the DNS settings
    /// must be applied again.
    fn reachable_dns(&self, dns: &HostDns) -> HostDns {
        dns.clone()
    }

    /// Whether the host can send only the names in `match_domains` to `nameservers` (Go
    /// `OSConfigurator.SupportsSplitDNS`). Without that, [`Self::apply_dns`] takes only a config with
    /// [`PRIMARY_RESOLVER_DOMAIN`]. The nameservers then get the queries for all names, so they must
    /// pass those of other names on to the servers of [`Self::base_dns`]. `if_name` is the interface of
    /// this node, as in [`HostDns::if_name`].
    ///
    /// # Errors
    ///
    /// If it is not clear which program sets the DNS of the host.
    fn splits_dns(&mut self, _if_name: &str) -> Result<bool, HostNetError> {
        Ok(true)
    }

    /// The DNS settings that the host has without the ones of this crate (Go
    /// `OSConfigurator.GetBaseConfig`), for a host that cannot [split DNS](Self::splits_dns).
    ///
    /// # Errors
    ///
    /// If they cannot be read, and [`HostNetError::Unsupported`] on a host that splits DNS.
    fn base_dns(&mut self, _if_name: &str) -> Result<BaseDns, HostNetError> {
        Err(HostNetError::Unsupported)
    }

    /// Whether the settings that [`Self::apply_dns`] made can be gone, because another program replaced
    /// them or the resolver of the host started again. The next `apply_dns` puts them back. It is also
    /// `true` once when [`Self::base_dns`] would give other servers than the last time.
    /// It is `false` for a program that does so again and again: see [`Self::dns_warning`].
    fn dns_overwritten(&mut self) -> bool {
        false
    }

    /// Why DNS can fail although [`Self::apply_dns`] worked, in words for the user.
    fn dns_warning(&self) -> Option<String> {
        None
    }

    /// Which firewall the routes use and why, as `nft-inuse` or `ipt-default` (Go
    /// `NetInfo.FirewallMode`). Empty before an apply chose one, and on a host where this crate
    /// manages no firewall.
    fn firewall_mode(&self) -> &'static str {
        ""
    }

    /// The TUN had [`HostRoutes::self_v4`] before this node started. Call it before the first
    /// [`apply_routes`](Self::apply_routes). If that start then fails, [`teardown`](Self::teardown) leaves
    /// the address. On Linux, an interface that loses its last IPv4 address also loses its IPv4 routes, and
    /// those of an exit node from a run that crashed can still be there. Nothing to do on other systems.
    fn address_was_there(&mut self) {}

    /// Reverse everything previously installed via `apply_*`, as far as the host lets it. On Linux
    /// this includes [`HostRoutes::self_v4`].
    ///
    /// If no apply has put the routes in ([`HostNetError::routes_in_place`]), the start has failed. Then on
    /// Linux the routes and policy rules that were there before stay, as those of a run that crashed on the
    /// same interface. The address stays after [`address_was_there`](Self::address_was_there), or if it is the
    /// last IPv4 address there and the old IPv4 routes can need it. If the crashed run used an exit node, the
    /// host stays off the network. The log says so, and how to end it.
    ///
    /// The firewall rules of the crashed run do not always stay: a start takes them out or replaces them
    /// before the routes go in. Those that it added stay with the routes, and with them the UDP port can
    /// stay open.
    ///
    /// On macOS this can wait up to 30 seconds for another process that changes the DNS settings, so
    /// do not call it on an async worker thread.
    fn teardown(&mut self);

    /// Whether the host has exit-node default routes on the TUN interface that another exit node can
    /// use.
    ///
    /// Queried after a failed [`apply_routes`](Self::apply_routes) during an exit-node switch: an
    /// unrelated refused subnet route leaves existing exit routes in place, whereas a lost address
    /// family (such as IPv4 disabled on the Windows TUN adapter) removes them.
    fn has_exit_routes(&self) -> bool {
        false
    }

    /// Another program can have deleted routes of an exit node or, on Linux, policy rules. Make sure
    /// that the next [`apply_routes`](Self::apply_routes) does not take them for installed, but puts
    /// them back or fails. Nothing to do where it always compares with the real route table (Windows).
    fn restore_exit_routes(&mut self) {}
}

/// Whether `net` is one half of an exit node's default route, as [`expand_routes`] makes them.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", test)),
    allow(dead_code)
)]
pub(crate) fn is_exit_route(net: &IpNet) -> bool {
    net.prefix_len() <= 1
}

/// After a failed apply of `routes`: why traffic goes around the exit node in use, and whether that
/// includes IPv4. The host then keeps the routes from before, `installed`. These can lack the exit
/// routes of a family that the interface did not have, or that another program deleted. `v6` tells
/// whether the host can send IPv6. Without an exit node in use, such routes belong to accepted subnets.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn family_without_exit_routes(
    installed: &[IpNet],
    routes: &HostRoutes,
    v6: bool,
) -> Option<(&'static str, bool)> {
    let (v4_around, v6_around) = families_without_exit_routes(installed, routes, v6);
    let reason = match (v4_around, v6_around) {
        (true, true) => "traffic goes around the exit node until the host has its routes",
        (true, false) => {
            "IPv4 traffic goes around the exit node until the host has its IPv4 routes"
        }
        (false, true) => {
            "IPv6 traffic goes around the exit node until the host has its IPv6 routes"
        }
        (false, false) => return None,
    };
    Some((reason, v4_around))
}

/// Whether the exit node in use lacks its IPv4 and its IPv6 routes in `installed`.
#[cfg(any(target_os = "linux", windows, test))]
fn families_without_exit_routes(
    installed: &[IpNet],
    routes: &HostRoutes,
    v6: bool,
) -> (bool, bool) {
    let in_use = !routes.new_exit_node;
    let wants_v4 = routes.routed.iter().any(|net| net.prefix_len() == 0);
    let wants_v6 = routes.routed_v6.iter().any(|net| net.prefix_len() == 0);
    (
        in_use && wants_v4 && !has_v4_exit_routes(installed),
        in_use && v6 && wants_v6 && !has_v6_exit_routes(installed),
    )
}

/// Like [`family_without_exit_routes`], for a host that cannot tell whether all `installed` routes are
/// still there. The ones in `verified` are. An unknown route is not a missing one, so the text for it
/// does not say that traffic goes around the exit node.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn exit_routes_in_doubt(
    installed: &[IpNet],
    verified: &[IpNet],
    routes: &HostRoutes,
    v6: bool,
) -> Option<String> {
    let missing = family_without_exit_routes(installed, routes, v6).map(|(reason, _)| reason);
    let (no_v4, no_v6) = families_without_exit_routes(installed, routes, v6);
    let (not_v4, not_v6) = families_without_exit_routes(verified, routes, v6);
    let family = match (not_v4 && !no_v4, not_v6 && !no_v6) {
        (true, true) => "",
        (true, false) => "IPv4 ",
        (false, true) => "IPv6 ",
        (false, false) => return missing.map(str::to_owned),
    };
    let doubt = format!(
        "the {family}routes of the exit node could not be checked, so {family}traffic may go around it"
    );
    Some(match missing {
        Some(missing) => format!("{missing}; also, {doubt}"),
        None => doubt,
    })
}

/// Whether `nets` contains both halves of an IPv4 exit route, `0.0.0.0/1` and `128.0.0.0/1`. A
/// `0.0.0.0/0` does not count: this crate never installs one, and that of another program can lose
/// against the default route of a physical adapter.
#[cfg_attr(not(any(unix, windows, test)), allow(dead_code))]
pub(crate) fn has_v4_exit_routes(nets: &[IpNet]) -> bool {
    let lo_v4: IpNet = IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::UNSPECIFIED, 1));
    let hi_v4: IpNet = IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(128, 0, 0, 0), 1));
    nets.contains(&lo_v4) && nets.contains(&hi_v4)
}

/// Whether `nets` contains both halves of an IPv6 exit route, `::/1` and `8000::/1`. See
/// [`has_v4_exit_routes`].
#[cfg_attr(not(any(unix, windows, test)), allow(dead_code))]
pub(crate) fn has_v6_exit_routes(nets: &[IpNet]) -> bool {
    let lo_v6: IpNet = IpNet::V6(Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 1));
    let hi_v6: IpNet = IpNet::V6(Ipv6Net::new_assert(
        Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0),
        1,
    ));
    nets.contains(&lo_v6) && nets.contains(&hi_v6)
}

/// The tailnet's CGNAT range `100.64.0.0/10` (Go `tsaddr.CGNATRange`).
///
/// Every node address control hands out comes from it, so this is both the range
/// [`has_cgnat_interface`] looks for on interfaces that are not ours and the prefix a caller folds
/// its per-peer `/32`s into. It lives HERE, in the host-integration crate, and is `pub` so the
/// route-building caller uses this one definition rather than spelling the literal again — the
/// same reason this crate's `expand_routes` is shared: the two cannot then drift apart.
pub const CGNAT_RANGE: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10);

/// Subset of CGNAT reserved for ChromeOS VMs (Go v1.106.0 `net/tsaddr/tsaddr.go:23-26`).
pub const CHROMEOS_VM_RANGE: Ipv4Net = Ipv4Net::new_assert(Ipv4Addr::new(100, 115, 92, 0), 23);

/// The tailnet's IPv6 Unique Local Address range `fd7a:115c:a1e0::/48` (Go v1.106.0
/// `net/tsaddr/tsaddr.go:89-92`).
pub const TAILSCALE_ULA_RANGE: Ipv6Net =
    Ipv6Net::new_assert(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0), 48);

/// Whether `ip` lies in a range Tailscale assigns from (Go v1.106.0 `net/tsaddr/tsaddr.go:72-85`).
pub fn is_tailscale_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => CGNAT_RANGE.contains(&v4) && !CHROMEOS_VM_RANGE.contains(&v4),
        IpAddr::V6(v6) => TAILSCALE_ULA_RANGE.contains(&v6),
    }
}

/// Microsoft Hyper-V / WSL2 virtual adapter MAC OUI (`00:15:5d`, Go `ipn/ipnlocal/local.go`).
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) const HYPERV_MAC_PREFIX: [u8; 3] = [0x00, 0x15, 0x5d];

/// Whether a hardware address belongs to a Hyper-V or WSL2 virtual switch adapter.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn is_hyperv_mac(mac: &[u8]) -> bool {
    mac.len() >= 3 && mac[..3] == HYPERV_MAC_PREFIX
}

/// Enumerate the host's external (non-loopback, non-Tailscale) interface subnets so an exit-node
/// host can either route them into the tunnel (`exit_node_allow_lan_access == false`) or keep them
/// local (`exit_node_allow_lan_access == true`).
///
/// Ports Go v1.106.0 `ipn/ipnlocal/local.go:3814-3866` (`internalAndExternalInterfaces` /
/// `internalAndExternalInterfacesFrom`). On Windows, also skips Hyper-V / WSL2 virtual adapters
/// (MAC prefix `00:15:5d`) so host-to-WSL2 traffic and WSL2 DNS stay local even when exit-node LAN
/// access is disabled.
pub fn external_lan_subnets(exclude_if_name: &str) -> Result<Vec<IpNet>, HostNetError> {
    let ifaces = if_addrs::get_if_addrs()
        .map_err(|e| HostNetError::Interfaces(format!("get_if_addrs failed: {e}")))?;
    #[cfg(windows)]
    let extra_excluded = windows::hyperv_interface_names();
    #[cfg(not(windows))]
    let extra_excluded: Vec<String> = Vec::new();
    Ok(collect_external_lan_subnets_excluding(
        &ifaces,
        exclude_if_name,
        &extra_excluded,
    ))
}

/// Pure core of [`external_lan_subnets`] over an already-enumerated interface list.
///
/// Ports Go v1.106.0 `ipn/ipnlocal/local.go:3822-3866`:
/// * Skips our own TUN (`exclude_if_name`), down interfaces, and loopback interfaces.
/// * Skips any additional excluded interfaces (such as Hyper-V / WSL2 virtual adapters on Windows).
/// * Skips Tailscale-assigned IPs (`100.64.0.0/10` minus `100.115.92.0/23`, and
///   `fd7a:115c:a1e0::/48`).
/// * Skips single-IP host routes (`/32` v4, `/128` v6) and invalid `/0` prefixes.
/// * Skips IPv6 link-local unicast (`fe80::/10`), which is zone-scoped per interface and must not
///   be hijacked into the TUN (would break NDP/RA).
/// * Truncates host bits, sorts, and deduplicates so repeated applies are deterministic.
#[cfg(test)]
pub(crate) fn collect_external_lan_subnets(
    ifaces: &[if_addrs::Interface],
    exclude_if_name: &str,
) -> Vec<IpNet> {
    collect_external_lan_subnets_excluding(ifaces, exclude_if_name, &[])
}

pub(crate) fn collect_external_lan_subnets_excluding(
    ifaces: &[if_addrs::Interface],
    exclude_if_name: &str,
    extra_excluded: &[String],
) -> Vec<IpNet> {
    let is_extra_excluded = |iface: &if_addrs::Interface| {
        extra_excluded.iter().any(|name| {
            iface.name.eq_ignore_ascii_case(name) || {
                #[cfg(windows)]
                {
                    iface.adapter_name.eq_ignore_ascii_case(name)
                }
                #[cfg(not(windows))]
                {
                    false
                }
            }
        })
    };
    let mut out = Vec::new();
    for iface in ifaces {
        if iface.name == exclude_if_name
            || !iface.is_oper_up()
            || iface.is_loopback()
            || is_extra_excluded(iface)
        {
            continue;
        }
        match &iface.addr {
            if_addrs::IfAddr::V4(v4) => {
                if v4.ip.is_loopback()
                    || v4.ip.is_unspecified()
                    || is_tailscale_ip(IpAddr::V4(v4.ip))
                    || v4.prefixlen == 0
                    || v4.prefixlen >= 32
                {
                    continue;
                }
                if let Ok(net) = Ipv4Net::new(v4.ip, v4.prefixlen) {
                    out.push(IpNet::V4(net.trunc()));
                }
            }
            if_addrs::IfAddr::V6(v6) => {
                if v6.ip.is_loopback()
                    || v6.ip.is_unspecified()
                    || v6.ip.is_unicast_link_local()
                    || is_tailscale_ip(IpAddr::V6(v6.ip))
                    || v6.prefixlen == 0
                    || v6.prefixlen >= 128
                {
                    continue;
                }
                if let Ok(net) = Ipv6Net::new(v6.ip, v6.prefixlen) {
                    out.push(IpNet::V6(net.trunc()));
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Whether any interface OTHER than `exclude_if_name` is operationally up and carries an IPv4
/// prefix overlapping `100.64.0.0/10`.
///
/// Ports Go `net/netmon`'s `HasCGNATInterface`, which walks the interface list and reports whether
/// a non-Tailscale, up interface uses the CGNAT range. The caller uses it to decide whether the
/// single `/10` host route may replace the per-peer `/32`s: if something else on this host already
/// routes part of CGNAT space, the coarse route would hijack it.
///
/// Enumeration is `if_addrs::get_if_addrs` — the same `getifaddrs(3)` wrapper `ts_magicsock` uses
/// to enumerate local disco candidates, so this adds no crate to the workspace and no process
/// spawn to the apply path. An enumeration failure is an `Err`, never a silent `false`: the caller
/// must be able to tell "nothing else uses CGNAT" from "could not look", and it treats the two
/// differently.
pub fn has_cgnat_interface(exclude_if_name: &str) -> Result<bool, HostNetError> {
    let ifaces = if_addrs::get_if_addrs()
        .map_err(|e| HostNetError::Interfaces(format!("get_if_addrs failed: {e}")))?;
    Ok(any_cgnat_interface(&ifaces, exclude_if_name))
}

/// The predicate half of [`has_cgnat_interface`], over an already-enumerated interface list.
///
/// Split out so the rule is unit-tested against fixed interface sets on every platform rather than
/// against whatever the build host happens to have plugged in (the same pure-core/thin-syscall
/// split the `route`/`scutil` argv builders use).
///
/// Three filters, each Go's:
///
/// * **not us** — our own TUN always holds a CGNAT `/32` (this node's tailnet address), so counting
///   it would make the answer unconditionally "yes" and the check a no-op. The exclusion is the
///   interface name the caller just created, which is exact for OUR interface — the only one it
///   claims to identify. Go excludes a wider set: its `isTailscaleInterface` name/address heuristic
///   matches ANY Tailscale-family interface, so a second `tailscaled` on the same host is skipped
///   there and counted here. The divergence is deliberate and one-directional — it can only make
///   this node DECLINE the coarse route, never install a `/10` that hijacks another interface — and
///   a node sharing a host with a second Tailscale implementation keeping its per-peer `/32`s is
///   the conservative end of that trade.
/// * **up** — Go skips `!i.IsUp()`. A down interface is not carrying anything for the `/10` to
///   steal. `is_oper_up` is POSIX `IFF_RUNNING` rather than Go's `IFF_UP`, so an administratively
///   up interface with no carrier is skipped here and counted there. That difference can only
///   *permit* the coarse route, and only for an interface that is not currently passing traffic.
/// * **overlapping** — Go compares with `Prefix.Overlaps`, not `Contains`, so an interface whose
///   prefix is shorter than `/10` and COVERS the CGNAT range counts as much as one sitting inside
///   it. IPv6 interface addresses cannot overlap a v4 prefix and are skipped.
pub(crate) fn any_cgnat_interface(ifaces: &[if_addrs::Interface], exclude_if_name: &str) -> bool {
    ifaces.iter().any(|iface| {
        if iface.name == exclude_if_name || !iface.is_oper_up() {
            return false;
        }
        let if_addrs::IfAddr::V4(v4) = &iface.addr else {
            return false;
        };
        // A prefix length the kernel reports as out of range is not a reason to answer "nothing
        // else uses CGNAT"; fall back to the address as a host route, which still catches the
        // common case of an address sitting inside the range.
        let net = Ipv4Net::new(v4.ip, v4.prefixlen)
            .unwrap_or_else(|_| Ipv4Net::new_assert(v4.ip, 32))
            .trunc();
        CGNAT_RANGE.contains(&net.network()) || net.contains(&CGNAT_RANGE.network())
    })
}

/// Expand a desired routed set for installation into the host FIB.
///
/// A literal default route `0.0.0.0/0` is NOT installed verbatim. On Linux that
/// would clobber the host's real default and be awkward to reverse; on macOS
/// `route add -inet 0.0.0.0/0` returns `EEXIST` when a default already exists,
/// which (under our fail-closed posture) would prevent the exit-node TUN from
/// coming up at all. Instead `/0` is expanded to the classic VPN split-default
/// pair `0.0.0.0/1` + `128.0.0.0/1`, which together cover the whole address
/// space and win by longest-prefix-match over the real `/0` without deleting it
/// — trivially reversible by removing the two halves.
///
/// Go reconciles sets and masks host bits for route commands (v1.106.0
/// `wgengine/router/osrouter/router_linux.go:1863-1867,1923-1927` and
/// `wgengine/router/osrouter/router_userspace_bsd.go:147-185`). Use each
/// expanded network prefix once, in first-seen order. An explicit `/1` can
/// otherwise duplicate half of a default, causing a second macOS add or
/// tracking a Linux route twice for teardown.
// Dead code on a target without an implementation. The unit tests below run on every target.
#[cfg(any(target_os = "macos", target_os = "linux", windows, test))]
pub(crate) fn expand_routes(routed: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let mut out = Vec::with_capacity(routed.len() + 1);
    let mut seen = std::collections::HashSet::with_capacity(routed.len() + 1);
    let mut push = |net: Ipv4Net| {
        if seen.insert(net) {
            out.push(net);
        }
    };
    for net in routed {
        if net.prefix_len() == 0 {
            push(Ipv4Net::new(Ipv4Addr::new(0, 0, 0, 0), 1).expect("0.0.0.0/1 is valid"));
            push(Ipv4Net::new(Ipv4Addr::new(128, 0, 0, 0), 1).expect("128.0.0.0/1 is valid"));
        } else {
            push(net.trunc());
        }
    }
    out
}

/// Expand a desired IPv6 routed set for installation into the host FIB.
///
/// Mirrors [`expand_routes`]: a literal IPv6 default route `::/0` is split into
/// `::/1` + `8000::/1` so macOS `route add -inet6` does not fail with `EEXIST`
/// against an existing host default and Linux does not clobber the host's main
/// default route. Host bits are masked and duplicates are removed in first-seen
/// order.
#[cfg(any(target_os = "macos", target_os = "linux", windows, test))]
pub(crate) fn expand_routes_v6(routed: &[Ipv6Net]) -> Vec<Ipv6Net> {
    let mut out = Vec::with_capacity(routed.len() + 1);
    let mut seen = std::collections::HashSet::with_capacity(routed.len() + 1);
    let mut push = |net: Ipv6Net| {
        if seen.insert(net) {
            out.push(net);
        }
    };
    for net in routed {
        if net.prefix_len() == 0 {
            push(Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 1).expect("::/1 is valid"));
            push(
                Ipv6Net::new(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1)
                    .expect("8000::/1 is valid"),
            );
        } else {
            push(net.trunc());
        }
    }
    out
}

/// Expand both IPv4 and (when `include_v6`) IPv6 routed prefixes from `routes` into
/// one deduplicated, ordered list of [`IpNet`] prefixes for [`linux::InstalledRoutes`].
#[cfg(any(target_os = "macos", target_os = "linux", windows, test))]
pub(crate) fn expand_all_routes(routes: &HostRoutes, include_v6: bool) -> Vec<IpNet> {
    let mut out: Vec<IpNet> = expand_routes(&routes.routed)
        .into_iter()
        .map(IpNet::V4)
        .collect();
    if include_v6 {
        out.extend(
            expand_routes_v6(&routes.routed_v6)
                .into_iter()
                .map(IpNet::V6),
        );
    }
    out
}

/// Expand the best-effort LAN prefixes of `routes` (`lan_routes`, and `lan_routes_v6` when
/// `include_v6`): host bits masked, duplicates and `/0` dropped, and any prefix already in
/// `required` left out, so a prefix is never both required and best effort.
#[cfg(any(target_os = "macos", target_os = "linux", windows, test))]
pub(crate) fn expand_best_effort(
    v4: &[Ipv4Net],
    v6: &[Ipv6Net],
    include_v6: bool,
    required: &[IpNet],
) -> Vec<IpNet> {
    let v6 = if include_v6 { v6 } else { &[] };
    let mut out: Vec<IpNet> = Vec::new();
    let nets = v4
        .iter()
        .map(|n| IpNet::V4(n.trunc()))
        .chain(v6.iter().map(|n| IpNet::V6(n.trunc())));
    for net in nets {
        if net.prefix_len() != 0 && !required.contains(&net) && !out.contains(&net) {
            out.push(net);
        }
    }
    out
}

/// Whether a DNS match/search domain can go into a `resolvectl` argv, a `scutil` script and an
/// `/etc/resolver` file and file name. All of them run with privileges, and the domains come from
/// the untrusted control server, so this is the one guard for all of them.
///
/// These rules protect the path and the formats:
/// - No empty label. That refuses `..`, a leading dot, a trailing dot and the empty name, so a
///   name cannot leave the resolver directory or be a hidden file.
/// - Only ASCII letters, digits, `-` and `_`. That refuses `/`, `\` and NUL in a path, a space or
///   line break that would add a second domain or a `scutil` verb, and `~`, which
///   systemd-resolved reads as "route here" (`~.` is every name).
/// - No leading `-`, which `resolvectl` could read as an option.
///
/// The lengths, 63 bytes for a label and 253 for the name, are only DNS limits. A longer name can
/// never match a query. (They also stay below the 255 bytes of a file name.)
///
/// `_` is not a host name character but is common in DNS: Active Directory needs split DNS for
/// `_msdcs.corp.example`. Go accepts it too (v1.106.0 `util/dnsname/dnsname.go`, `ToFQDN`).
fn valid_dns_name(s: &str) -> bool {
    !s.starts_with('-')
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

/// Validate a TUN interface name before it is placed into a route-programming
/// argv. The name is normally kernel-assigned (`utunN`/`tailscaleN`) but is
/// embedder-influenced via `TunConfig.name`, so guard it: `1..=15` bytes
/// (`IFNAMSIZ - 1`) of ASCII letters, digits, `-`, `_` and `.`, with a letter or digit first (`ip`
/// and `route` could parse a leading `-` as an option). None of these means anything in the
/// firewall rules the name goes into. Rejecting keeps `apply_*` fail-closed.
// Dead code on a target without an implementation. The unit tests below run on every target.
#[cfg(any(target_os = "macos", target_os = "linux", windows, test))]
pub(crate) fn valid_if_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// Whether routes can be put on the interface `s`. Windows addresses the adapter by its LUID, so its
/// name reaches no command line and can be any alias, such as `My Tailscale`. Elsewhere it is
/// [`valid_if_name`].
#[cfg(any(target_os = "macos", target_os = "linux", windows, test))]
pub(crate) fn valid_route_if_name(s: &str, windows: bool) -> bool {
    if windows {
        !s.is_empty()
    } else {
        valid_if_name(s)
    }
}

/// Remove the host DNS settings that an earlier process of this crate left behind, for example
/// after a crash. Call it before the new process uses DNS, as Go's tailscaled does (v1.106.0
/// `cmd/tailscaled/tailscaled.go:561-564`, `net/dns/manager.go:834-855`).
///
/// The files in `/etc/resolver` and the primary resolver on macOS, the Name Resolution Policy Table
/// rules on Windows, and `/etc/resolv.conf` on a Linux host without systemd-resolved stay when the
/// process and its interface are gone. On Linux this puts back the `resolv.conf` from before, also one
/// that Go's tailscaled replaced. It does nothing there while a node runs in the same network
/// namespace. On macOS the settings of a node that still runs stay: it holds a file lock that the system
/// releases when its process ends. On Windows this removes the rules of every node of this crate, so run
/// only one per machine.
///
/// On macOS and Linux it can wait a few seconds for other processes, so do not call it on an async
/// worker thread.
pub fn clean_up_dns() -> Result<(), HostNetError> {
    #[cfg(target_os = "macos")]
    macos::MacOsHostNet::new().clean_up_dns()?;
    #[cfg(windows)]
    windows::clean_up_dns()?;
    #[cfg(target_os = "linux")]
    linux_dns::clean_up()?;
    Ok(())
}

/// Log an error if the routes of an exit node from a crashed run are in the main route table of Linux,
/// with a command for each one where that is safe. They can keep the next node from its control server. `if_name` is
/// the TUN of that node. Nothing changes on the host. This does nothing on other systems, and nothing
/// while a node runs in the same network namespace.
///
/// It runs `ip` once for IPv4 and once for IPv6, and waits up to 10 seconds for each. So do not call it on
/// an async worker thread.
///
/// # Errors
///
/// If the table cannot be read.
pub fn check_old_exit_routes(if_name: &str) -> Result<(), HostNetError> {
    #[cfg(target_os = "linux")]
    linux::old_exit_routes(if_name)?;
    #[cfg(not(target_os = "linux"))]
    let _: &str = if_name;
    Ok(())
}

/// Construct the platform implementation. Returns a typed `Unsupported` error
/// (NOT a silent success) on platforms without an implementation yet.
pub fn host_net() -> Result<Box<dyn HostNet>, HostNetError> {
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(macos::MacOsHostNet::new()))
    }
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(linux::LinuxHostNet::new()))
    }
    #[cfg(windows)]
    {
        Ok(Box::new(windows::WindowsHostNet::new()))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        Err(HostNetError::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Go v1.106.0 ipn/ipnlocal/local.go:6899-6910: the IPv6 zone and the 64 IPv4 zones of
    // 100.64.0.0/10, all valid DNS names.
    #[test]
    fn tailnet_reverse_zones_cover_the_tailnet_ranges() {
        let zones = tailnet_reverse_zones();
        assert_eq!(zones.len(), 65);
        assert_eq!(zones[0], "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa");
        assert_eq!(zones[1], "64.100.in-addr.arpa");
        assert_eq!(zones[64], "127.100.in-addr.arpa");
        assert!(
            zones
                .iter()
                .all(|z| valid_dns_name(z) && is_tailnet_reverse_zone(z))
        );
        for other in [
            "63.100.in-addr.arpa",
            "128.100.in-addr.arpa",
            "064.100.in-addr.arpa",
            "100.in-addr.arpa",
            "corp.example",
        ] {
            assert!(!is_tailnet_reverse_zone(other), "{other}");
        }
    }

    /// Routes that are missing and routes that nobody could check are two different reports.
    #[test]
    fn a_route_in_doubt_is_not_called_missing() {
        let nets =
            |nets: &[&str]| -> Vec<IpNet> { nets.iter().map(|n| n.parse().unwrap()).collect() };
        let (v4, v6) = (["0.0.0.0/1", "128.0.0.0/1"], ["::/1", "8000::/1"]);
        let (v4, all) = (nets(&v4), [nets(&v4), nets(&v6)].concat());
        let routes = HostRoutes {
            routed: vec!["0.0.0.0/0".parse().unwrap()],
            routed_v6: vec!["::/0".parse().unwrap()],
            ..Default::default()
        };
        let text = |installed: &[IpNet], verified: &[IpNet]| {
            exit_routes_in_doubt(installed, verified, &routes, true).unwrap_or_default()
        };
        assert_eq!(text(&all, &all), "");
        assert_eq!(
            text(&all, &v4),
            "the IPv6 routes of the exit node could not be checked, so IPv6 traffic may go around it"
        );
        assert_eq!(
            text(&all, &[]),
            "the routes of the exit node could not be checked, so traffic may go around it"
        );
        assert_eq!(
            text(&v4, &[]),
            "IPv6 traffic goes around the exit node until the host has its IPv6 routes; also, the \
             IPv4 routes of the exit node could not be checked, so IPv4 traffic may go around it"
        );
        assert_eq!(
            text(&[], &[]),
            "traffic goes around the exit node until the host has its routes"
        );
    }

    #[test]
    fn types_construct() {
        let routes = HostRoutes {
            netfilter: LinuxNetfilter::default(),
            new_exit_node: false,
            if_name: "utun9".to_owned(),
            self_v4: "100.64.0.1/32".parse().unwrap(),
            routed: vec!["100.64.0.0/10".parse().unwrap()],
            self_v6: Some("fd7a:115c:a1e0::1/128".parse().unwrap()),
            routed_v6: vec!["::/0".parse().unwrap()],
            lan_routes: vec!["10.0.0.0/24".parse().unwrap()],
            lan_routes_v6: vec!["2001:db8:2::/64".parse().unwrap()],
            local_routes: vec!["192.168.1.0/24".parse().unwrap()],
            local_routes_v6: vec!["2001:db8:1::/64".parse().unwrap()],
            service_addrs: Some(vec!["100.64.0.9".parse().unwrap()]),
        };
        assert_eq!(routes.if_name, "utun9");
        assert_eq!(routes.routed.len(), 1);
        assert_eq!(routes.routed_v6.len(), 1);

        let dns = HostDns {
            if_name: "utun9".to_owned(),
            nameservers: vec![Ipv4Addr::new(100, 100, 100, 100).into()],
            search_domains: vec![],
            match_domains: vec!["ts.net".to_owned()],
        };
        assert_eq!(dns.nameservers.len(), 1);
        assert_eq!(dns.match_domains, vec!["ts.net".to_owned()]);

        // Defaults are available for both types.
        let default_routes = HostRoutes::default();
        let default_dns = HostDns::default();
        assert!(default_routes.routed.is_empty());
        assert!(default_routes.routed_v6.is_empty());
        assert!(default_routes.lan_routes.is_empty());
        assert!(default_routes.local_routes.is_empty());
        assert!(default_routes.local_routes_v6.is_empty());
        assert!(default_dns.nameservers.is_empty());
    }

    /// On macOS the platform implementation is wired (stream S2), so
    /// `host_net()` returns an `Ok` implementation rather than `Unsupported`.
    #[cfg(target_os = "macos")]
    #[test]
    fn host_net_is_supported_on_macos() {
        assert!(host_net().is_ok());
    }

    /// On Linux the platform implementation is wired (stream S3), so
    /// `host_net()` returns an `Ok` implementation rather than `Unsupported`.
    #[cfg(target_os = "linux")]
    #[test]
    fn host_net_is_supported_on_linux() {
        assert!(host_net().is_ok());
    }

    /// On platforms still without an implementation, `host_net()` returns a typed `Unsupported`
    /// error, never a silent success.
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    #[test]
    fn host_net_is_unsupported_for_now() {
        assert!(matches!(host_net().err(), Some(HostNetError::Unsupported)));
    }

    /// Build an up IPv4 interface fixture. `prefixlen` is what the kernel reports; the netmask is
    /// derived from it so the two cannot disagree.
    fn iface(name: &str, ip: &str, prefixlen: u8) -> if_addrs::Interface {
        iface_with_status(name, ip, prefixlen, if_addrs::IfOperStatus::Up)
    }

    /// As [`iface`], with the operational status spelled out.
    fn iface_with_status(
        name: &str,
        ip: &str,
        prefixlen: u8,
        oper_status: if_addrs::IfOperStatus,
    ) -> if_addrs::Interface {
        let ip: Ipv4Addr = ip.parse().unwrap();
        if_addrs::Interface {
            name: name.to_owned(),
            addr: if_addrs::IfAddr::V4(if_addrs::Ifv4Addr {
                ip,
                netmask: Ipv4Net::new(ip, prefixlen).unwrap().netmask(),
                prefixlen,
                broadcast: None,
            }),
            index: None,
            oper_status,
            is_p2p: false,
            #[cfg(windows)]
            adapter_name: String::new(),
        }
    }

    /// A host running this fork: loopback, a LAN interface, and our own TUN holding this node's
    /// tailnet `/32`. Addresses outside CGNAT space come from the RFC 5737 documentation ranges.
    fn host_with_our_tun() -> Vec<if_addrs::Interface> {
        vec![
            iface("lo0", "127.0.0.1", 8),
            iface("en0", "192.0.2.17", 24),
            iface("utun9", "100.64.0.1", 32),
        ]
    }

    /// The base case, and the reason the exclusion exists: our own TUN always holds a CGNAT `/32`,
    /// so without excluding it by name the answer would be "yes" on every node and the coarse
    /// route would never be selected.
    #[test]
    fn cgnat_scan_ignores_our_own_tun() {
        assert!(
            !any_cgnat_interface(&host_with_our_tun(), "utun9"),
            "only our own TUN uses CGNAT space: nothing else can be hijacked by the /10"
        );
        assert!(
            any_cgnat_interface(&host_with_our_tun(), "utun7"),
            "with our TUN not excluded, its own CGNAT /32 reads as someone else's"
        );
    }

    /// Another VPN already routing part of CGNAT space is exactly what the probe is for:
    /// installing `100.64.0.0/10` would steal its traffic.
    ///
    /// The headline fixture is `ppp0`, an interface Go's `isTailscaleInterface` does NOT match
    /// either, so this pins the rule on a case where this code and upstream agree. The `utun3`
    /// fixture below is the deliberate divergence documented on [`any_cgnat_interface`]: a
    /// `utun*` holding a Tailscale address is exactly what `isTailscaleInterface` exists to skip,
    /// so upstream would ignore it and we count it. Pinned so the difference is a decision on
    /// record rather than something a later reader discovers.
    #[test]
    fn cgnat_scan_finds_another_interfaces_cgnat_address() {
        let mut foreign = host_with_our_tun();
        foreign.push(iface("ppp0", "100.72.0.9", 32));
        assert!(
            any_cgnat_interface(&foreign, "utun9"),
            "a non-Tailscale interface inside CGNAT space makes the coarse /10 unsafe"
        );

        let mut second_tailscale = host_with_our_tun();
        second_tailscale.push(iface("utun3", "100.72.0.9", 32));
        assert!(
            any_cgnat_interface(&second_tailscale, "utun9"),
            "a SECOND Tailscale-family interface counts here though `isTailscaleInterface` \
             would skip it upstream: the narrower exclusion can only decline the /10"
        );
    }

    /// A down interface is not using the range (Go skips `!i.IsUp()`), and a SUPERNET of CGNAT
    /// space counts even though none of its own addresses is inside the range (Go compares with
    /// `Prefix.Overlaps`, not `Contains`).
    #[test]
    fn cgnat_scan_honours_oper_status_and_overlapping_supernets() {
        let mut down = host_with_our_tun();
        down.push(iface_with_status(
            "utun3",
            "100.72.0.9",
            32,
            if_addrs::IfOperStatus::Down,
        ));
        assert!(
            !any_cgnat_interface(&down, "utun9"),
            "a down interface is not using the range"
        );

        // A /8 around a CGNAT address: its NETWORK address is outside the /10, so only the
        // second half of the overlap test (the interface prefix covering the range) can catch it.
        let mut supernet = host_with_our_tun();
        supernet.push(iface("en6", "100.64.0.9", 8));
        assert!(
            any_cgnat_interface(&supernet, "utun9"),
            "an interface whose prefix covers CGNAT space overlaps it"
        );
    }

    /// An IPv6 interface address cannot overlap a v4 prefix, and an empty list is simply "no".
    #[test]
    fn cgnat_scan_skips_v6_and_handles_an_empty_list() {
        assert!(!any_cgnat_interface(&[], "utun9"));
        let v6 = vec![if_addrs::Interface {
            name: "en0".to_owned(),
            addr: if_addrs::IfAddr::V6(if_addrs::Ifv6Addr {
                ip: "2001:db8::1".parse().unwrap(),
                netmask: "ffff:ffff:ffff:ffff::".parse().unwrap(),
                prefixlen: 64,
                broadcast: None,
            }),
            index: None,
            oper_status: if_addrs::IfOperStatus::Up,
            is_p2p: false,
            #[cfg(windows)]
            adapter_name: String::new(),
        }];
        assert!(!any_cgnat_interface(&v6, "utun9"));
    }

    /// The syscall half really runs on this host: enumeration succeeds and the answer is a plain
    /// bool, not an error. Asserting only that it is `Ok` keeps the test host-independent (what
    /// the box has plugged in is not ours to pin) while still exercising the real `getifaddrs`
    /// path the caller depends on.
    #[test]
    fn has_cgnat_interface_enumerates_this_host() {
        assert!(
            has_cgnat_interface("ts-rs-no-such-interface").is_ok(),
            "enumerating the host's interfaces must succeed on a supported platform"
        );
    }

    #[test]
    fn expand_routes_splits_default() {
        let routed: Vec<Ipv4Net> = vec!["0.0.0.0/0".parse().unwrap()];
        let split = expand_routes(&routed);
        assert_eq!(
            split,
            vec![
                "0.0.0.0/1".parse::<Ipv4Net>().unwrap(),
                "128.0.0.0/1".parse::<Ipv4Net>().unwrap(),
            ]
        );
        // Never a literal /0 reaches the FIB (would clobber the host default / EEXIST on macOS).
        assert!(!split.iter().any(|n| n.prefix_len() == 0));
    }

    #[test]
    fn expand_routes_deduplicates_after_splitting_default() {
        let low: Ipv4Net = "0.0.0.0/1".parse().unwrap();
        let high: Ipv4Net = "128.0.0.0/1".parse().unwrap();
        let default: Ipv4Net = "0.0.0.0/0".parse().unwrap();

        // A subnet route can coincide with either half of an exit route.
        assert_eq!(expand_routes(&[default, low]), [low, high]);
        assert_eq!(expand_routes(&[high, default]), [high, low]);
        assert_eq!(expand_routes(&[default, default]), [low, high]);
    }

    #[test]
    fn expand_routes_keys_routes_by_network_and_prefix_length() {
        let subnet: Ipv4Net = "192.0.2.0/24".parse().unwrap();
        let alias: Ipv4Net = "192.0.2.7/24".parse().unwrap();
        let narrower: Ipv4Net = "192.0.2.0/25".parse().unwrap();
        let host: Ipv4Net = "192.0.2.7/32".parse().unwrap();

        assert_eq!(expand_routes(&[alias]), [subnet]);
        assert_eq!(
            expand_routes(&[alias, narrower, subnet, host, host]),
            [subnet, narrower, host]
        );
    }

    #[test]
    fn expand_routes_passes_through_non_default() {
        let routed: Vec<Ipv4Net> = vec![
            "100.64.0.0/10".parse().unwrap(),
            "192.168.1.0/24".parse().unwrap(),
        ];
        assert_eq!(expand_routes(&routed), routed);
    }

    #[test]
    fn expand_routes_mixed() {
        let routed: Vec<Ipv4Net> =
            vec!["10.0.0.0/24".parse().unwrap(), "0.0.0.0/0".parse().unwrap()];
        assert_eq!(
            expand_routes(&routed),
            vec![
                "10.0.0.0/24".parse::<Ipv4Net>().unwrap(),
                "0.0.0.0/1".parse::<Ipv4Net>().unwrap(),
                "128.0.0.0/1".parse::<Ipv4Net>().unwrap(),
            ]
        );
    }

    #[test]
    fn valid_dns_name_accepts_real_domains() {
        assert!(valid_dns_name("ts.net"));
        assert!(valid_dns_name("user.example.com"));
        assert!(valid_dns_name("a-b.c-d.example"));
        // Active Directory.
        assert!(valid_dns_name("_msdcs.corp.example"));
        assert!(valid_dns_name("_ldap._tcp.dc._msdcs.corp.example"));
        let label = "a".repeat(63);
        assert!(valid_dns_name(&label));
        assert!(!valid_dns_name(&"a".repeat(64)), "label too long");
        let longest = [&*label, &label, &label, &"a".repeat(61)].join(".");
        assert_eq!(longest.len(), 253);
        assert!(valid_dns_name(&longest));
        assert!(!valid_dns_name(&format!("{longest}a")), "name too long");
    }

    #[test]
    fn valid_dns_name_rejects_injection_and_wildcards() {
        // Newline (scutil verb injection), space, the `~.` resolved wildcard, leading `-`,
        // empty labels, and overlong input must all be rejected.
        assert!(!valid_dns_name("x\nd.add ServerAddresses * 6.6.6.6"));
        assert!(!valid_dns_name("a b"));
        assert!(!valid_dns_name("~."));
        assert!(!valid_dns_name("-evil.com"));
        assert!(!valid_dns_name(""));
        assert!(!valid_dns_name("a..b"));
        assert!(!valid_dns_name(&"a".repeat(254)));
    }

    #[test]
    fn dropping_invalid_domains_never_widens_the_scope() {
        let strings =
            |names: &[&str]| -> Vec<String> { names.iter().map(|n| (*n).to_owned()).collect() };
        for (search, matches, kept_search, kept_matches, withdraws) in [
            (
                &["a", "x y"][..],
                &["b", "x/y"][..],
                &["a"][..],
                &["b"][..],
                false,
            ),
            // The only match domain goes: nothing is left to scope a resolver to.
            (&[], &["x/y"], &[], &[], true),
            (&[], &["~."], &[], &[], true),
            (&["a"], &["x/y"], &["a"], &[], false),
            // An asked-for primary resolver stays one.
            (&["x y"], &["."], &[], &["."], false),
        ] {
            let mut dns = HostDns {
                if_name: "utun9".into(),
                nameservers: vec![Ipv4Addr::new(100, 100, 100, 100).into()],
                search_domains: strings(search),
                match_domains: strings(matches),
            };
            let dropped = dns.drop_invalid_domains();
            assert_eq!(dns.search_domains, strings(kept_search));
            assert_eq!(dns.match_domains, strings(kept_matches));
            assert_eq!(dns.is_withdrawal(), withdraws, "{matches:?}");
            assert!(!dropped.is_empty() && !dropped.iter().any(|d| valid_dns_name(d)));
        }
    }

    #[test]
    fn valid_if_name_accepts_kernel_names_rejects_garbage() {
        assert!(valid_if_name("utun9"));
        assert!(valid_if_name("tailscale0"));
        assert!(valid_if_name("my-tun_0.1"));
        assert!(!valid_if_name("")); // empty
        assert!(!valid_if_name("-i")); // option injection
        assert!(!valid_if_name("eth 0")); // space splits argv
        assert!(!valid_if_name("0123456789abcdef")); // 16 > IFNAMSIZ-1

        for alias in ["My Tailscale", "0123456789abcdef"] {
            assert!(valid_route_if_name(alias, true), "{alias}");
            assert!(!valid_route_if_name(alias, false), "{alias}");
        }
        assert!(!valid_route_if_name("", true));
        assert!(valid_route_if_name("utun9", false));
    }

    #[test]
    fn expand_routes_v6_splits_default_and_deduplicates() {
        let default: Ipv6Net = "::/0".parse().unwrap();
        let low: Ipv6Net = "::/1".parse().unwrap();
        let high: Ipv6Net = "8000::/1".parse().unwrap();
        let ula: Ipv6Net = "fd7a:115c:a1e0::1/48".parse().unwrap();
        let ula_trunc: Ipv6Net = "fd7a:115c:a1e0::/48".parse().unwrap();

        assert_eq!(expand_routes_v6(&[default]), [low, high]);
        assert_eq!(expand_routes_v6(&[default, low, default]), [low, high]);
        assert_eq!(expand_routes_v6(&[ula, default]), [ula_trunc, low, high]);
        assert!(
            !expand_routes_v6(&[default])
                .iter()
                .any(|n| n.prefix_len() == 0)
        );
    }

    #[test]
    fn expand_best_effort_masks_dedups_and_defers_to_required() {
        let v4: Vec<Ipv4Net> = vec![
            "192.168.1.7/24".parse().unwrap(),
            "192.168.1.0/24".parse().unwrap(),
            "10.0.0.0/8".parse().unwrap(),
            "0.0.0.0/0".parse().unwrap(),
        ];
        let v6: Vec<Ipv6Net> = vec!["2001:db8:1::5/64".parse().unwrap()];
        let required: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        assert_eq!(
            expand_best_effort(&v4, &v6, true, &required),
            [
                "192.168.1.0/24".parse::<IpNet>().unwrap(),
                "2001:db8:1::/64".parse::<IpNet>().unwrap(),
            ]
        );
        assert_eq!(
            expand_best_effort(&v4, &v6, false, &required),
            ["192.168.1.0/24".parse::<IpNet>().unwrap()]
        );
    }

    #[test]
    fn is_tailscale_ip_matches_go_tsaddr() {
        assert!(is_tailscale_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_tailscale_ip("100.115.92.5".parse().unwrap())); // ChromeOS VM range
        assert!(!is_tailscale_ip("192.168.1.1".parse().unwrap()));
        assert!(is_tailscale_ip("fd7a:115c:a1e0::1".parse().unwrap()));
        assert!(!is_tailscale_ip("2001:db8::1".parse().unwrap()));
    }

    fn iface_v6(name: &str, ip: &str, prefixlen: u8) -> if_addrs::Interface {
        let ip: Ipv6Addr = ip.parse().unwrap();
        if_addrs::Interface {
            name: name.to_owned(),
            addr: if_addrs::IfAddr::V6(if_addrs::Ifv6Addr {
                ip,
                netmask: Ipv6Net::new(ip, prefixlen).unwrap().netmask(),
                prefixlen,
                broadcast: None,
            }),
            index: None,
            oper_status: if_addrs::IfOperStatus::Up,
            is_p2p: false,
            #[cfg(windows)]
            adapter_name: String::new(),
        }
    }

    #[test]
    fn collect_external_lan_subnets_matches_go_rules() {
        let ifaces = vec![
            iface("lo0", "127.0.0.1", 8),
            iface_v6("lo0", "::1", 128),
            iface("utun9", "100.64.0.1", 32),
            iface("utun3", "100.64.0.2", 10), // Tailscale IP skipped even on another iface
            iface_v6("utun3", "fd7a:115c:a1e0::2", 48), // Tailscale ULA skipped
            iface("en0", "192.168.1.42", 24),
            iface("en0", "192.168.1.99", 24), // duplicate subnet deduped
            iface("en0", "10.0.0.5", 32),     // single-IP /32 skipped
            iface_v6("en0", "fe80::1", 64),   // link-local skipped
            iface_v6("en0", "2001:db8:1::42", 64),
            iface_v6("en0", "2001:db8:2::1", 128), // single-IP /128 skipped
            iface_with_status("en2", "172.16.0.5", 16, if_addrs::IfOperStatus::Down),
        ];

        let subnets = collect_external_lan_subnets(&ifaces, "utun9");
        assert_eq!(
            subnets,
            vec![
                "192.168.1.0/24".parse::<IpNet>().unwrap(),
                "2001:db8:1::/64".parse::<IpNet>().unwrap(),
            ]
        );
    }

    #[test]
    fn hyperv_mac_and_extra_excluded_interfaces_stay_out_of_lan_subnets() {
        assert!(is_hyperv_mac(&[0x00, 0x15, 0x5d, 0x01, 0x02, 0x03]));
        assert!(!is_hyperv_mac(&[0x00, 0x15, 0x5e, 0x01, 0x02, 0x03]));
        assert!(!is_hyperv_mac(&[0x00, 0x15]));

        let ifaces = vec![
            iface("Ethernet", "192.168.1.10", 24),
            iface("vEthernet (WSL (Hyper-V firewall))", "172.24.0.1", 20),
        ];
        let subnets = collect_external_lan_subnets_excluding(
            &ifaces,
            "Tailscale",
            &["vEthernet (WSL (Hyper-V firewall))".to_owned()],
        );
        assert_eq!(subnets, vec!["192.168.1.0/24".parse::<IpNet>().unwrap()]);
    }
}

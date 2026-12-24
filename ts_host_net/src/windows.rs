//! Windows implementation of [`HostNet`].
//!
//! Ports the common case of Go v1.106.0 `wgengine/router/osrouter/ifconfig_windows.go` (addresses
//! and routes), `net/dns/manager_windows.go` and `net/dns/nrpt_windows.go` (DNS). What to change is
//! decided here, on every platform, so the tests need no Windows. The [`sys`] module only passes it
//! to the IP Helper API and the registry.
//!
//! Underlay sockets bind to the non-Tailscale default interface via `ts_netns` (`IP_UNICAST_IF` /
//! `IPV6_UNICAST_IF`), so subnet routes and exit-node default routes can be installed in the TUN
//! without capturing the node's own encrypted traffic.
//!
//! A route is deleted only while its row is still the one Windows made of ours ([`RouteRow`]). If
//! someone replaces it with an equal one, nothing tells the two apart, and that one is deleted.
//!
//! One node per machine: [`clean_up_dns`] removes the DNS rules of any other.
//!
//! [`HostNet`]: crate::HostNet

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    io,
};

use ipnet::IpNet;

use crate::{
    HostDns, HostNetError, HostRoutes, is_tailscale_ip, linux::InstalledRoutes,
    primary_and_domains, valid_dns_name,
};

#[cfg(windows)]
mod sys;
#[cfg(windows)]
pub(crate) use sys::{WindowsHostNet, clean_up_dns, hyperv_interface_names};

/// The next hop of routes that are not on link (Go `tsaddr.TailscaleServiceIP`). Windows only needs
/// one that is not the interface's own address; nothing is ever sent to it.
const GATEWAY_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
/// As [`GATEWAY_V4`] (Go `tsaddr.TailscaleServiceIPv6`).
const GATEWAY_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);
/// Placeholder IPv6 source address installed when Windows needs IPv6 routes (such as an exit
/// node's `::/0`) on an IPv4-only tailnet (Go v1.106.0 `net/tsaddr/tsaddr.go:108,130`
/// `Tailscale4To6Placeholder` and `wgengine/router/osrouter/ifconfig_windows.go:366-376`).
const PLACEHOLDER_V6: Ipv6Addr =
    Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0xab12, 0x4843, 0xcd96, 0x6200, 0);

/// The next hop of the route for `net` (Go `ifconfig_windows.go:290-307,370-388`).
///
/// An unspecified next hop makes a route on link. Windows reserves the last address of an on-link
/// subnet for broadcast and refuses connections to it, so only single tailnet addresses are on link.
fn next_hop(net: &IpNet) -> IpAddr {
    let on_link = net.prefix_len() == net.max_prefix_len() && is_tailscale_ip(net.addr());
    match net {
        IpNet::V4(_) if on_link => Ipv4Addr::UNSPECIFIED.into(),
        IpNet::V6(_) if on_link => Ipv6Addr::UNSPECIFIED.into(),
        IpNet::V4(_) => GATEWAY_V4.into(),
        IpNet::V6(_) => GATEWAY_V6.into(),
    }
}

/// The IP versions the adapter has. The user or a policy can turn each one off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Families {
    v4: bool,
    v6: bool,
}

/// Whether `net` is a public (routable global unicast or default) IPv6 destination that could
/// carry host traffic outside the exit node when IPv6 is disabled on the TUN adapter.
fn is_public_ipv6_route(net: IpNet) -> bool {
    let IpNet::V6(v6) = net else {
        return false;
    };
    // The whole destination must be private: `::/1` starts at `::` and still covers `2000::/3`.
    const PRIVATE: [(Ipv6Addr, u8); 5] = [
        (Ipv6Addr::UNSPECIFIED, 128),
        (Ipv6Addr::LOCALHOST, 128),
        (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
        (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
    ];
    !PRIVATE
        .iter()
        .any(|&(addr, len)| ipnet::Ipv6Net::new_assert(addr, len).contains(&v6))
}

/// The addresses the interface must have, and the routes to install, for `routes` (Go
/// `ifconfig_windows.go:308-411`). Leaves out what belongs to an IP version the adapter does not
/// have, and the interface's own addresses: Windows routes those itself, and a route of ours would
/// make them unreachable.
///
/// When IPv6 routes (such as an exit node's `::/0`) are requested on an IPv4-only tailnet
/// (`self_v6` is `None`), adds [`PLACEHOLDER_V6`] as a `/128` interface address so Windows still
/// installs `::/0` instead of leaking IPv6 outside the exit node (Go `ifconfig_windows.go:366-376`).
///
/// When IPv6 is disabled on the TUN adapter while `::/0` is requested and IPv4 is usable:
/// - If no other adapter routes public IPv6 (`!other_has_public_v6`), installs IPv4 exit routes
///   cleanly with no warning.
/// - If another adapter routes public IPv6, refuses a new exit node
///   ([`HostRoutes::new_exit_node`]) with instructions to enable IPv6 on the adapter.
/// - For an exit node that is in use, installs the IPv4 exit routes and returns a permanent warning,
///   so host IPv4 stays captured while router health reports that IPv6 leaves outside the exit node.
///
/// The same goes for IPv4 when only IPv6 is usable: a new exit node is refused, and one that is in
/// use keeps its IPv6 routes with a warning.
fn plan_routes(
    routes: &HostRoutes,
    have: Families,
    other_has_public_v6: bool,
) -> Result<(Vec<IpNet>, HostRoutes, Option<String>), HostNetError> {
    let mut addresses = Vec::new();
    let mut plan = routes.clone();
    let wants_v4_default = routes.routed.iter().any(|net| net.prefix_len() == 0);
    let self_v6 = routes.self_v6.filter(|net| !net.addr().is_unspecified());
    let wants_v6_default = routes.routed_v6.iter().any(|net| net.prefix_len() == 0);
    let mut partial_warning = None;
    // An IPv6-only node has the unspecified address here.
    if have.v4 && !routes.self_v4.addr().is_unspecified() {
        addresses.push(IpNet::V4(routes.self_v4));
        plan.routed.retain(|net| *net != routes.self_v4);
    } else if wants_v4_default
        && !routes.new_exit_node
        && wants_v6_default
        && !have.v4
        && have.v6
        && self_v6.is_some()
    {
        partial_warning = Some(
            "IPv4 is disabled on the TUN adapter, so host IPv4 traffic goes around the exit node; \
             enable Internet Protocol Version 4 (TCP/IPv4) on the Tailscale adapter (takes effect \
             on the next network change or map update)"
                .to_owned(),
        );
        plan.routed.clear();
        plan.lan_routes.clear();
    } else if wants_v4_default {
        return Err(HostNetError::Route(
            "cannot install IPv4 exit-node default route (0.0.0.0/0): the adapter has no usable IPv4 address"
                .to_owned(),
        ));
    } else {
        plan.routed.clear();
        plan.lan_routes.clear();
    }
    if let Some(self_v6) = self_v6.filter(|_| have.v6) {
        addresses.push(IpNet::V6(self_v6));
        plan.routed_v6.retain(|net| *net != self_v6);
    } else if addresses.is_empty() {
        // The node has no real address that the adapter can take; never invent a placeholder as its
        // sole address.
        plan.routed_v6.clear();
        plan.lan_routes_v6.clear();
    } else if have.v6 && wants_v6_default {
        // Go ifconfig_windows.go:366-376: Windows requires an IPv6 interface address to install
        // an exit node's ::/0 route on an IPv4-only tailnet so IPv6 does not leak outside the
        // tunnel.
        let placeholder = ipnet::Ipv6Net::new(PLACEHOLDER_V6, 128)
            .expect("Tailscale4To6Placeholder/128 is a valid prefix");
        addresses.push(IpNet::V6(placeholder));
    } else {
        if !have.v6 && wants_v6_default && other_has_public_v6 {
            if routes.new_exit_node {
                return Err(HostNetError::Route(
                    "cannot install IPv6 exit-node default route (::/0): IPv6 is disabled on the \
                     TUN adapter while another adapter routes public IPv6; enable Internet \
                     Protocol Version 6 (TCP/IPv6) on the Tailscale adapter"
                        .to_owned(),
                ));
            }
            partial_warning = Some(
                "IPv6 is disabled on the TUN adapter, so host IPv6 traffic goes around the exit \
                 node; enable Internet Protocol Version 6 (TCP/IPv6) on the Tailscale adapter \
                 (takes effect on the next network change or map update)"
                    .to_owned(),
            );
        }
        plan.routed_v6.clear();
        plan.lan_routes_v6.clear();
    }
    if addresses.is_empty() {
        return Err(HostNetError::Route(format!(
            "the node has no address that the adapter can take (IPv4: {}, IPv6: {})",
            have.v4, have.v6
        )));
    }
    Ok((addresses, plan, partial_warning))
}

/// A route into the interface, with everything Windows keeps about it except its age and lifetimes,
/// which change by themselves.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RouteRow {
    net: IpNet,
    next_hop: IpAddr,
    metric: u32,
    protocol: i32,
    origin: i32,
    site_prefix_length: u8,
    publish: bool,
    immortal: bool,
    loopback: bool,
    autoconfigured: bool,
}

/// The addresses and routes of the TUN interface.
trait Interface {
    /// Set the options of `have`, for an interface that routes all of IPv4 or of IPv6 or not.
    fn set_options(&self, have: Families, all_v4: bool, all_v6: bool) -> io::Result<()>;
    fn addresses(&self) -> io::Result<Vec<IpNet>>;
    /// Add an address, or delete it.
    fn set_address(&self, net: &IpNet, present: bool) -> io::Result<()>;
    /// Never pick this address as a source address, nor register it in DNS.
    fn skip_as_source(&self, net: &IpNet) -> io::Result<()>;
    /// Every route into the interface.
    fn routes(&self) -> io::Result<Vec<RouteRow>>;
    /// The route for `net` with its [`next_hop`], if there is one.
    fn route(&self, net: &IpNet) -> io::Result<Option<RouteRow>>;
    /// Add the route for `net` with its [`next_hop`], or delete it.
    fn set_route(&self, net: &IpNet, present: bool) -> io::Result<()>;
}

/// How to turn the unicast addresses an interface has into the wanted ones.
#[derive(Debug, Default, PartialEq, Eq)]
struct AddressChanges {
    /// In order: whether to add the address or to delete it. New addresses come before old ones go,
    /// so the interface always has one. Only a changed prefix length goes the other way round,
    /// because Windows does not take the same address twice.
    steps: Vec<(IpNet, bool)>,
    /// Link-local IPv6 addresses. Windows adds them again when they are deleted, so they stay.
    skip_as_source: Vec<IpNet>,
}

/// Go `ifconfig_windows.go:603-657` (`syncAddresses`).
fn address_changes(have: &[IpNet], want: &[IpNet]) -> AddressChanges {
    let link_local =
        |net: &IpNet| matches!(net, IpNet::V6(v6) if v6.addr().is_unicast_link_local());
    let (skip_as_source, unwanted): (Vec<IpNet>, Vec<IpNet>) = have
        .iter()
        .filter(|net| !want.contains(net))
        .partition(|net| link_local(net));
    let (replaced, old): (Vec<IpNet>, Vec<IpNet>) = unwanted
        .iter()
        .partition(|net| want.iter().any(|new| new.addr() == net.addr()));
    let new = want.iter().filter(|net| !have.contains(net));
    AddressChanges {
        steps: replaced
            .into_iter()
            .map(|net| (net, false))
            .chain(new.map(|net| (*net, true)))
            .chain(old.into_iter().map(|net| (net, false)))
            .collect(),
        skip_as_source,
    }
}

/// Reverse the address changes in `done`.
fn undo_addresses(interface: &impl Interface, done: &[(IpNet, bool)]) {
    for (net, added) in done.iter().rev() {
        if let Err(e) = interface.set_address(net, !added) {
            tracing::warn!(%net, error = %e, "could not put an interface address back");
        }
    }
}

/// Give the interface exactly the addresses in `want`. Returns what it changed, for
/// [`undo_addresses`]. An error leaves the addresses as they were.
fn sync_addresses(interface: &impl Interface, want: &[IpNet]) -> io::Result<Vec<(IpNet, bool)>> {
    let AddressChanges {
        steps,
        skip_as_source,
    } = address_changes(&interface.addresses()?, want);
    for (done, (net, add)) in steps.iter().enumerate() {
        if let Err(e) = interface.set_address(net, *add) {
            undo_addresses(interface, &steps[..done]);
            return Err(e);
        }
    }
    for net in &skip_as_source {
        if let Err(e) = interface.skip_as_source(net) {
            tracing::warn!(%net, error = %e, "could not demote a link-local address");
        }
    }
    Ok(steps)
}

/// The routes this node installed.
#[derive(Default)]
struct OwnRoutes {
    installed: InstalledRoutes,
    /// What Windows made of each. Another program can delete one and add its own for the same
    /// destination and next hop.
    rows: BTreeMap<IpNet, RouteRow>,
    /// Routes this node added that it could then neither read back nor delete. They become
    /// `installed` when the route table shows them again, so that they are deleted when no longer
    /// needed.
    unread: BTreeSet<IpNet>,
    /// Whether the TUN adapter currently has a tailnet IPv6 address installed by this node.
    has_v6_address: bool,
    /// The tailnet IPv4 address of the last apply, also if that failed. Without it on the adapter no
    /// exit node gets IPv4, although the routes from before can stay.
    self_v4: Option<ipnet::Ipv4Net>,
}

/// Whether `row` can be a route that this node added: its metric and its protocol
/// (`MIB_IPPROTO_NETMGMT`) are the ones that [`Interface::set_route`] gives. For a route whose real
/// row was never read.
fn can_be_ours(row: &RouteRow) -> bool {
    (row.metric, row.protocol) == (0, 3)
}

impl OwnRoutes {
    /// Whether the adapter has a tailnet IPv6 address and can reach IPv6 MagicDNS.
    fn has_v6_address(&self) -> bool {
        self.has_v6_address
    }

    /// Whether an exit node can use what the live route table of `interface` has: complete exit
    /// routes for IPv4, and for IPv6 if the adapter has it.
    fn has_exit_routes(&self, interface: &impl Interface, have: Families) -> bool {
        let has_self_v4 = self.self_v4.is_some_and(|net| {
            let addresses = interface.addresses();
            addresses.is_ok_and(|have| have.contains(&IpNet::V4(net)))
        });
        if !have.v4 || !has_self_v4 {
            return false;
        }
        let Ok(rows) = interface.routes() else {
            return false;
        };
        let nets: Vec<IpNet> = rows.into_iter().map(|row| row.net).collect();
        crate::has_v4_exit_routes(&nets) && (!have.v6 || crate::has_v6_exit_routes(&nets))
    }

    /// Bring this and `plan` in line with the routes the interface really has, as Go compares with
    /// the real ones on each change (`ifconfig_windows.go:798-837`, `syncRoutes`). A route of ours
    /// that someone removed is forgotten, so it is added again. A route that someone else added or
    /// changed leaves the plan, so it is never recorded as ours and never deleted. Go deletes those.
    ///
    /// A default route in the plan is split into its halves first. A default route of another
    /// program does not stand in for them: its metric can lose against that of a physical adapter.
    fn reconcile(&mut self, have: &[RouteRow], plan: &mut HostRoutes) {
        plan.routed = crate::expand_routes(&plan.routed);
        plan.routed_v6 = crate::expand_routes_v6(&plan.routed_v6);
        let have: BTreeMap<IpNet, &RouteRow> = have
            .iter()
            .filter(|row| row.next_hop == next_hop(&row.net))
            .map(|row| (row.net, row))
            .collect();
        for net in std::mem::take(&mut self.unread) {
            if let Some(row) = have.get(&net).filter(|row| can_be_ours(row)) {
                self.rows.insert(net, (*row).clone());
                self.installed.record(&plan.if_name, net);
            }
        }
        let lost: Vec<IpNet> = self
            .installed
            .installed()
            .iter()
            .filter(|net| have.get(net).copied() != self.rows.get(net))
            .copied()
            .collect();
        self.installed.forget(&lost);
        self.rows.retain(|net, _| !lost.contains(net));
        let foreign = |net: IpNet| have.contains_key(&net) && !self.rows.contains_key(&net);
        plan.routed.retain(|net| !foreign(IpNet::V4(*net)));
        plan.routed_v6.retain(|net| !foreign(IpNet::V6(*net)));
    }

    fn apply(
        &mut self,
        interface: &impl Interface,
        mut plan: HostRoutes,
    ) -> Result<(), HostNetError> {
        let have = interface
            .routes()
            .map_err(|e| route_error("route table", e))?;
        self.reconcile(&have, &mut plan);
        let rows = RefCell::new(&mut self.rows);
        let unread = &mut self.unread;
        self.installed.apply(
            &plan,
            true,
            |_, net| {
                add_route(interface, &mut rows.borrow_mut(), unread, net)
                    .map_err(|e| route_error(&format!("add {net}"), e))
            },
            |_, net| {
                delete_route(interface, &mut rows.borrow_mut(), net)
                    .map_err(|e| route_error(&format!("delete {net}"), e))
            },
        )
    }

    fn teardown(&mut self, interface: &impl Interface) {
        let rows = &mut self.rows;
        self.installed
            .teardown(|_, net| Ok(delete_route(interface, rows, net)?));
        self.unread.retain(|net| {
            let deleted = match interface.route(net) {
                Ok(Some(row)) if can_be_ours(&row) => interface.set_route(net, false),
                Ok(_) => Ok(()),
                // It may be the route of another program by now. Ours goes with the adapter.
                Err(e) => Err(e),
            };
            if let Err(e) = &deleted {
                tracing::warn!(%net, error = %e, "could not remove a route");
            }
            deleted.is_err()
        });
        self.has_v6_address = false;
    }
}

fn route_error(what: &str, e: io::Error) -> HostNetError {
    HostNetError::Route(format!("{what}: {e}"))
}

/// Add the route for `net` and record its row in `rows`. An error leaves none, or records it in
/// `unread`.
fn add_route(
    interface: &impl Interface,
    rows: &mut BTreeMap<IpNet, RouteRow>,
    unread: &mut BTreeSet<IpNet>,
    net: &IpNet,
) -> io::Result<()> {
    interface.set_route(net, true)?;
    match interface.route(net) {
        Ok(Some(row)) => {
            rows.insert(*net, row);
            Ok(())
        }
        Ok(None) => Err(io::Error::other("the route is gone already")),
        Err(e) => {
            if let Err(e) = interface.set_route(net, false) {
                tracing::warn!(%net, error = %e, "could not remove a route that cannot be read");
                unread.insert(*net);
            }
            Err(e)
        }
    }
}

/// Delete the route for `net` if it is still the one in `rows`. Any other is not ours and stays.
fn delete_route(
    interface: &impl Interface,
    rows: &mut BTreeMap<IpNet, RouteRow>,
    net: &IpNet,
) -> io::Result<()> {
    match interface.route(net)? {
        Some(row) if rows.get(net) == Some(&row) => interface.set_route(net, false)?,
        Some(_) => tracing::warn!(%net, "another program changed this route; it stays"),
        None => {}
    }
    rows.remove(net);
    Ok(())
}

/// The error `e` of an apply that could not read the state of the host. It also says that this leaves
/// an exit node in use unchecked.
fn not_sure(routes: &HostRoutes, e: HostNetError) -> HostNetError {
    let v4 = routes.routed.iter().any(|net| net.prefix_len() == 0);
    let v6 = routes.routed_v6.iter().any(|net| net.prefix_len() == 0);
    if routes.new_exit_node || !(v4 || v6) {
        return e;
    }
    let reason = "the state of the routes cannot be read, so traffic may go around the exit node";
    HostNetError::partial_family(Err(e), reason.to_owned(), true, false)
}

/// Program the addresses and routes of the interface. An error leaves both as they were, except
/// [`HostNetError::RouteCleanup`] and [`HostNetError::PartialFamily`], after which the new ones are
/// in place.
fn apply_routes(
    interface: &impl Interface,
    have: Families,
    other_has_public_v6: bool,
    routes: &HostRoutes,
    own: &mut OwnRoutes,
) -> Result<(), HostNetError> {
    own.self_v4 = Some(routes.self_v4);
    let options = interface.set_options(
        have,
        routes.routed.iter().any(|net| net.prefix_len() == 0),
        routes.routed_v6.iter().any(|net| net.prefix_len() == 0),
    );
    let (addresses, plan, partial_warning) = match plan_routes(routes, have, other_has_public_v6) {
        Ok(planned) => planned,
        Err(err) => {
            // A plan that is clearing an exit node or withdrawing the tunnel (no default route
            // requested) must still delete previously installed routes even when no usable address
            // remains on the adapter.
            let wants_default = routes.routed.iter().any(|net| net.prefix_len() == 0)
                || routes.routed_v6.iter().any(|net| net.prefix_len() == 0);
            let nothing_installed = own.installed.is_empty() && own.unread.is_empty();
            if !wants_default && !nothing_installed {
                let empty = HostRoutes {
                    if_name: routes.if_name.clone(),
                    ..Default::default()
                };
                let cleanup = own.apply(interface, empty);
                own.has_v6_address = false;
                cleanup?;
                if routes.routed.is_empty() && routes.routed_v6.is_empty() {
                    return Ok(());
                }
            }
            return Err(name_family_around(
                interface,
                routes,
                have.v6 || other_has_public_v6,
                err,
            ));
        }
    };
    let has_v4_default =
        |routes: &HostRoutes| routes.routed.iter().any(|net| net.prefix_len() == 0);
    let v4_around = has_v4_default(routes) && !has_v4_default(&plan);
    // What the host must have for the exit node. An IP version that the adapter lacks is not in it:
    // `partial_warning` names that one.
    let wanted = plan.clone();
    let ready = options
        .map_err(|e| route_error("interface options", e))
        .and_then(|()| {
            sync_addresses(interface, &addresses).map_err(|e| route_error("interface address", e))
        });
    let result = match ready {
        Err(e) => Err(e),
        Ok(done) => {
            let result = own.apply(interface, plan);
            if matches!(result, Ok(()) | Err(HostNetError::RouteCleanup(_))) {
                // Keep the 4-to-6 placeholder out of `has_v6_address`, so IPv6 MagicDNS is only
                // offered when the node actually has a tailnet IPv6 address.
                own.has_v6_address = addresses
                    .iter()
                    .any(|net| matches!(net, IpNet::V6(v6) if v6.addr() != PLACEHOLDER_V6));
            } else {
                undo_addresses(interface, &done);
            }
            result
        }
    };
    let result = result.map_err(|e| {
        if e.routes_in_place() {
            return e;
        }
        name_family_around(interface, &wanted, have.v6, e)
    });
    match partial_warning {
        Some(reason) => Err(HostNetError::partial_family(
            result, reason, false, v4_around,
        )),
        None => result,
    }
}

/// The error `e` of an apply that left the routes from before in place. It also says which traffic
/// goes around the exit node in use. `v6` tells whether the host can send IPv6.
fn name_family_around(
    interface: &impl Interface,
    routes: &HostRoutes,
    v6: bool,
    e: HostNetError,
) -> HostNetError {
    // Another program can have changed one of our routes, which then is no longer ours but still in
    // use. So only the route table can tell.
    let Ok(rows) = interface.routes() else {
        return not_sure(routes, e);
    };
    let installed: Vec<IpNet> = rows.iter().map(|row| row.net).collect();
    match crate::family_without_exit_routes(&installed, routes, v6) {
        Some((reason, ipv4)) => HostNetError::partial_family(Err(e), reason.to_owned(), true, ipv4),
        None => e,
    }
}

/// Program the DNS settings of `adapter`. Drops IPv6 nameservers unless the adapter has a tailnet
/// IPv6 address (`has_v6`) and a route to them, so an unreachable IPv6 nameserver never tears down
/// working IPv4 DNS. Refuses the config if an IPv4 nameserver has no route or no reachable
/// nameserver remains: with an unreachable primary resolver, no name would resolve. That removes
/// the settings of an earlier call and writes nothing.
fn apply_dns<R: Registry>(
    settings: &mut DnsSettings<R>,
    interface: &impl Interface,
    adapter: &Adapter,
    dns: &HostDns,
    has_v6: bool,
    new_guid: impl FnMut() -> io::Result<String>,
) -> Result<(), HostNetError> {
    let mut dns = dns.reachable(has_v6);
    if !dns.is_withdrawal() {
        match filter_reachable_nameservers(interface, adapter.have, &dns.nameservers) {
            Ok(reachable) => dns.nameservers = reachable,
            Err(e) => {
                settings.remove(adapter)?;
                return Err(e);
            }
        }
    }
    settings.apply(adapter, &dns, new_guid)
}

/// The part of `dns` that [`apply_dns`] would give to the host now. A config that it would refuse
/// has no nameserver here, so it differs from the config in place and the caller applies again: that
/// removes the settings and reports the reason.
fn reachable_dns(
    interface: &impl Interface,
    have: Families,
    dns: &HostDns,
    has_v6: bool,
) -> HostDns {
    let mut dns = dns.reachable(has_v6);
    if !dns.is_withdrawal() {
        match filter_reachable_nameservers(interface, have, &dns.nameservers) {
            Ok(kept) => dns.nameservers = kept,
            Err(HostNetError::Dns(_)) => dns.nameservers.clear(),
            // The routes cannot be read now, which says nothing about them.
            Err(_) => {}
        }
    }
    dns
}

fn filter_reachable_nameservers(
    interface: &impl Interface,
    have: Families,
    nameservers: &[IpAddr],
) -> Result<Vec<IpAddr>, HostNetError> {
    let routes = interface.routes()?;
    let reachable = |ip: &IpAddr| {
        let has_family = match ip {
            IpAddr::V4(_) => have.v4,
            IpAddr::V6(_) => have.v6,
        };
        has_family && routes.iter().any(|row| row.net.contains(ip))
    };
    let mut kept = Vec::with_capacity(nameservers.len());
    let mut first_unreachable_v6 = None;
    for ip in nameservers {
        if reachable(ip) {
            kept.push(*ip);
        } else if ip.is_ipv4() {
            return Err(HostNetError::Dns(format!(
                "the adapter has no route to the nameserver {ip}"
            )));
        } else if first_unreachable_v6.is_none() {
            first_unreachable_v6 = Some(*ip);
        }
    }
    if kept.is_empty()
        && let Some(ip) = first_unreachable_v6
    {
        return Err(HostNetError::Dns(format!(
            "the adapter has no route to the nameserver {ip}"
        )));
    }
    Ok(kept)
}

/// Settings of the DNS client, by interface GUID (Go `util/winutil/winutil_windows.go:505-507`).
const TCPIP4_INTERFACES: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\";
const TCPIP6_INTERFACES: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\";
const NETBT_INTERFACES: &str =
    r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_";

/// The Name Resolution Policy Table (NRPT): one subkey per rule. Windows ignores the local table
/// while the group policy one has a rule (Go `nrpt_windows.go:21-22`).
const NRPT_LOCAL: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
const NRPT_GROUP_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
/// Undocumented Windows limit (Go `nrpt_windows.go:26-27`).
const NRPT_MAX_DOMAINS_PER_RULE: usize = 50;
/// `ConfigOptions`: send the queries to `GenericDNSServers` (Go `nrpt_windows.go:24`).
const NRPT_OVERRIDE_DNS: u32 = 0x8;

/// Our own key: which NRPT rules are ours. One value per adapter, named by its GUID, with the GUIDs
/// of its rules. Rules outlive the process and the adapter, so the next start removes them.
const NRPT_RULES_KEY: &str = r"SOFTWARE\tailscale-rs\NrptRules";

/// A registry value.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Dword(u32),
    String(String),
    Strings(Vec<String>),
}

/// The registry operations DNS needs, all below `HKEY_LOCAL_MACHINE`.
trait Registry {
    /// Set a value of `key`. A missing key is created if `create`, and is an error otherwise.
    fn set(&mut self, key: &str, create: bool, name: &str, value: &Value) -> io::Result<()>;
    /// Delete a value of `key`. A missing value or key is fine.
    fn delete_value(&mut self, key: &str, name: &str) -> io::Result<()>;
    /// Delete `key`, which must have no subkeys. Returns whether it was there.
    fn delete_key(&mut self, key: &str) -> io::Result<bool>;
    /// The names of the subkeys of `key`; none if it is missing.
    fn subkeys(&self, key: &str) -> io::Result<Vec<String>>;
    /// Whether `key` exists with no value and no subkey.
    fn is_empty(&self, key: &str) -> io::Result<bool>;
    /// Every [`Value::Strings`] of `key` with its name; none if it is missing.
    fn string_lists(&self, key: &str) -> io::Result<Vec<(String, Vec<String>)>>;
}

/// The TUN adapter, as the registry knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Adapter {
    /// `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`.
    guid: String,
    have: Families,
}

impl Adapter {
    /// The registry keys with the settings of this adapter, one per IP version it has.
    fn tcpip_keys(&self) -> impl Iterator<Item = String> {
        [
            (self.have.v4, TCPIP4_INTERFACES),
            (self.have.v6, TCPIP6_INTERFACES),
        ]
        .into_iter()
        .filter(|(have, _)| *have)
        .map(|(_, interfaces)| format!("{interfaces}{}", self.guid))
    }
}

/// Whether `s` is a GUID in braces. The names of our rules come back from the registry and end up in
/// the path of a key to delete.
fn valid_guid(s: &str) -> bool {
    s.len() == 38
        && s.bytes().enumerate().all(|(i, b)| match i {
            0 => b == b'{',
            37 => b == b'}',
            9 | 14 | 19 | 24 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// The DNS settings of one node.
struct DnsSettings<R> {
    registry: R,
    /// The group policy rules changed and Windows was not told yet.
    group_policy_changed: bool,
}

impl<R: Registry> DnsSettings<R> {
    fn new(registry: R) -> Self {
        Self {
            registry,
            group_policy_changed: false,
        }
    }

    /// Go `manager_windows.go:462-576` (`SetDNS`). A primary resolver is a rule for the root plus
    /// the nameservers of the interface. The rule keeps Windows from also asking the resolvers of
    /// the other adapters. Split DNS is rules for the match domains only. The search domains go on
    /// the interface in both cases.
    ///
    /// The domains come from the untrusted control server and are all checked
    /// ([`valid_dns_name`]) before anything is changed. A later failure removes our settings.
    fn apply(
        &mut self,
        adapter: &Adapter,
        dns: &HostDns,
        new_guid: impl FnMut() -> io::Result<String>,
    ) -> Result<(), HostNetError> {
        if dns.is_withdrawal() {
            self.remove(adapter)?;
            self.quiet_interface(adapter);
            return Ok(());
        }
        let (primary, match_domains) = primary_and_domains(&dns.match_domains);
        for d in match_domains.iter().chain(&dns.search_domains) {
            if !valid_dns_name(d) {
                return Err(HostNetError::Dns(format!("invalid DNS domain: {d:?}")));
            }
        }
        // Rules have a leading dot; the root is only the dot.
        let domains: Vec<String> = if primary {
            vec![".".to_owned()]
        } else {
            match_domains.iter().map(|d| format!(".{d}")).collect()
        };
        let servers: Vec<String> = dns.nameservers.iter().map(IpAddr::to_string).collect();

        let result = self
            .write_rules(adapter, &servers, &domains, new_guid)
            .and_then(|()| {
                let resolvers = if primary { &dns.nameservers[..] } else { &[] };
                self.write_interface(adapter, resolvers, &dns.search_domains)
            });
        if let Err(e) = result {
            if let Err(e) = self.remove(adapter) {
                tracing::warn!(error = %e, "could not remove the DNS settings of a failed apply");
            }
            return Err(HostNetError::Dns(e.to_string()));
        }
        self.quiet_interface(adapter);
        Ok(())
    }

    /// Remove our DNS settings from `adapter`, which may be gone.
    fn remove(&mut self, adapter: &Adapter) -> io::Result<()> {
        let rules = self.remove_rules(&adapter.guid);
        let interface = adapter
            .tcpip_keys()
            .flat_map(|key| [(key.clone(), "NameServer"), (key, "SearchList")])
            .map(|(key, name)| self.registry.delete_value(&key, name))
            .fold(Ok(()), io::Result::and);
        rules.and(interface)
    }

    /// Remove every rule of ours, whichever adapter it was for (Go `nrpt_windows.go:62-74`). A
    /// crashed process can leave its adapter behind too, so that one is there proves nothing.
    /// Returns whether there were any.
    fn clean_up(&mut self) -> io::Result<bool> {
        let lists = self.registry.string_lists(NRPT_RULES_KEY)?;
        let result = lists
            .iter()
            .map(|(adapter, _)| self.remove_rules(adapter))
            .fold(Ok(()), io::Result::and);
        result.map(|()| !lists.is_empty())
    }

    /// The rules of `adapter`.
    fn rules_of(&self, adapter: &str) -> io::Result<Vec<String>> {
        let lists = self.registry.string_lists(NRPT_RULES_KEY)?;
        Ok(lists
            .into_iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(adapter))
            .flat_map(|(_, rules)| rules)
            .filter(|rule| valid_guid(rule))
            .collect())
    }

    fn remove_rules(&mut self, adapter: &str) -> io::Result<()> {
        let rules = self.rules_of(adapter)?;
        self.delete_rules(NRPT_LOCAL, &rules)?;
        self.delete_rules(NRPT_GROUP_POLICY, &rules)?;
        self.registry.delete_value(NRPT_RULES_KEY, adapter)
    }

    /// Delete `rules` from `table`. An empty group policy table would still switch the local one
    /// off, so it goes with our last rule (Go `nrpt_windows.go:191-234`, `delRuleKeys`).
    fn delete_rules(&mut self, table: &str, rules: &[String]) -> io::Result<()> {
        let mut deleted = false;
        for rule in rules {
            deleted |= self.registry.delete_key(&format!(r"{table}\{rule}"))?;
        }
        if deleted && table == NRPT_GROUP_POLICY {
            self.group_policy_changed = true;
            if self.registry.is_empty(table)? {
                self.registry.delete_key(table)?;
            }
        }
        Ok(())
    }

    /// Replace the rules of `adapter` (Go `nrpt_windows.go:254-321`, `WriteSplitDNSConfig`). Our
    /// list of rules is written before the rules, so a crash leaves none that we do not know.
    fn write_rules(
        &mut self,
        adapter: &Adapter,
        servers: &[String],
        domains: &[String],
        mut new_guid: impl FnMut() -> io::Result<String>,
    ) -> io::Result<()> {
        let chunks: Vec<&[String]> = domains.chunks(NRPT_MAX_DOMAINS_PER_RULE).collect();
        let mut rules = self.rules_of(&adapter.guid)?;
        let surplus = rules.split_off(chunks.len().min(rules.len()));
        self.delete_rules(NRPT_LOCAL, &surplus)?;
        self.delete_rules(NRPT_GROUP_POLICY, &surplus)?;
        if chunks.is_empty() {
            return self.registry.delete_value(NRPT_RULES_KEY, &adapter.guid);
        }
        while rules.len() < chunks.len() {
            rules.push(new_guid()?);
        }
        let list = Value::Strings(rules.clone());
        self.registry
            .set(NRPT_RULES_KEY, true, &adapter.guid, &list)?;

        let tables: &[&str] = if self.group_policy_has_other_rules()? {
            self.group_policy_changed = true;
            &[NRPT_LOCAL, NRPT_GROUP_POLICY]
        } else {
            self.delete_rules(NRPT_GROUP_POLICY, &rules)?;
            &[NRPT_LOCAL]
        };
        for (rule, domains) in rules.iter().zip(chunks) {
            for table in tables {
                let key = format!(r"{table}\{rule}");
                for (name, value) in [
                    ("Version", Value::Dword(1)),
                    ("Name", Value::Strings(domains.to_vec())),
                    ("GenericDNSServers", Value::String(servers.join(";"))),
                    ("ConfigOptions", Value::Dword(NRPT_OVERRIDE_DNS)),
                ] {
                    self.registry.set(&key, true, name, &value)?;
                }
            }
        }
        Ok(())
    }

    /// Whether someone else has rules in the group policy table. Then the local table does not
    /// count and ours must go there too (Go `nrpt_windows.go:81-150`, `detectWriteAsGP`).
    fn group_policy_has_other_rules(&self) -> io::Result<bool> {
        let ours = self.registry.string_lists(NRPT_RULES_KEY)?;
        let is_ours = |rule: &String| {
            ours.iter()
                .flat_map(|(_, rules)| rules)
                .any(|r| r.eq_ignore_ascii_case(rule))
        };
        let rules = self.registry.subkeys(NRPT_GROUP_POLICY)?;
        Ok(!rules.iter().all(is_ours))
    }

    /// Go `manager_windows.go:371-455` (`setPrimaryDNS`).
    fn write_interface(
        &mut self,
        adapter: &Adapter,
        resolvers: &[IpAddr],
        search_domains: &[String],
    ) -> io::Result<()> {
        let v4: Vec<String> = resolvers
            .iter()
            .filter(|ip| ip.is_ipv4())
            .map(IpAddr::to_string)
            .collect();
        let v6: Vec<String> = resolvers
            .iter()
            .filter(|ip| ip.is_ipv6())
            .map(IpAddr::to_string)
            .collect();
        for key in adapter.tcpip_keys() {
            let resolvers = if key.starts_with(TCPIP4_INTERFACES) {
                &v4[..]
            } else {
                &v6[..]
            };
            for (name, list) in [("NameServer", resolvers), ("SearchList", search_domains)] {
                if list.is_empty() {
                    self.registry.delete_value(&key, name)?;
                } else {
                    let value = Value::String(list.join(","));
                    self.registry.set(&key, false, name, &value)?;
                }
            }
            // No LLMNR: the tailnet has no multicast.
            self.registry
                .set(&key, false, "EnableMulticast", &Value::Dword(0))?;
        }
        Ok(())
    }

    /// Keep Windows from registering the tailnet addresses in DNS and from asking the tailnet for
    /// NetBIOS names, which delays the lookup of short names (Go `manager_windows.go:620-706`).
    /// Go does it for an empty config too, and only logs a failure (`:486-493,664-670`).
    fn quiet_interface(&mut self, adapter: &Adapter) {
        let dns = adapter.tcpip_keys().flat_map(|key| {
            [
                ("RegistrationEnabled", 0),
                ("DisableDynamicUpdate", 1),
                ("MaxNumberOfAddressesToRegister", 0),
            ]
            .map(|(name, value)| (key.clone(), name, value))
        });
        let netbios = format!("{NETBT_INTERFACES}{}", adapter.guid);
        for (key, name, value) in dns.chain([(netbios, "NetbiosOptions", 2)]) {
            if let Err(e) = self.registry.set(&key, false, name, &Value::Dword(value)) {
                tracing::warn!(name, error = %e, "could not quiet the interface");
            }
        }
    }
}

#[cfg(test)]
mod tests;

* **host_net, runtime:** In TUN mode, an exit node now captures IPv6 as well as IPv4. `::/0`
  goes into the TUN, split as `::/1` and `8000::/1`, whenever an exit node is configured, and
  `exit_node_allow_lan_access` now takes effect. When it is `false`, the host's LAN subnets are
  routed into the TUN. When it is `true`, they stay on the local network; on Linux they become
  `throw` routes in table 52. On Linux with policy routing, IPv6 routes are installed only with
  matching `ip -6` bypass rules. If IPv6 comes up on the TUN later, those rules are added then.
  On Linux without policy routing, a LAN route no longer replaces the uplink's own route for
  that subnet. With LAN access allowed, a network change moves the LAN exception to the new
  network without waiting for a peer update.
  Breaking: `HostRoutes` has new public fields (`self_v6`, `routed_v6`, `lan_routes`,
  `lan_routes_v6`, `local_routes`, `local_routes_v6`), and `ForwarderConfig` has
  `exit_node_allow_lan_access`. A `HostRoutes` literal must set them or end with
  `..Default::default()`. A `ForwarderConfig` literal must set the new field.
  `Device::set_exit_node_allow_lan_access` and `Runtime::set_exit_node_allow_lan_access` change
  the setting at runtime.

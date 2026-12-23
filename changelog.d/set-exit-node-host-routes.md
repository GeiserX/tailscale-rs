* **runtime:** In TUN mode, `Device::set_exit_node` now waits until the routes are in the host, and puts
  back those that another program deleted. When the host refuses them and has no exit routes, the call
  returns `InternalErrorKind::HostRoutesFailed` and the node keeps the selection it had before. Before
  the first network map and after the node key expired, the call only stores the selection.
* **Breaking:** `ts_runtime::ErrorKind` has the new variant `HostRoutesFailed`, and
  `ts_host_net::HostNetError` has `PartialFamily`, for an exit node that is in use although one IP
  family goes around it. A `match` without a wildcard arm needs both. `ts_host_net::HostRoutes` has the
  new field `new_exit_node`. The new methods `HostNet::has_exit_routes` and
  `HostNet::restore_exit_routes` have defaults, so an own `HostNet` still builds.
* **linux:** A node in TUN mode refuses a new exit node when the TUN interface has IPv6 and the kernel
  has policy routing for IPv4 but not for IPv6, because IPv6 traffic would go around the exit node. Disable IPv6 on the
  interface to use the exit node for IPv4 only.

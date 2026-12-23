* **runtime:** In TUN mode, `Device::set_exit_node` now waits until the routes are in the host, and puts
  back those that another program deleted. When the host refuses them and has no exit routes, the call
  returns `InternalErrorKind::HostRoutesFailed` and the node keeps the selection it had before. Before
  the first network map and after the node key expired, the call only stores the selection. New:
  `HostNetError::PartialFamily`, for routes that are in although one IP family is off on the adapter,
  `HostNetError::should_retry`, `HostNet::has_exit_routes` and `HostNet::restore_exit_routes`.

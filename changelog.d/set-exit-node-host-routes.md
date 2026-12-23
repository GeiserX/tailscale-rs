* **runtime:** In TUN mode, `Device::set_exit_node` now waits until the routes are in the host. When the
  host refuses them and has no exit routes, the call returns `InternalErrorKind::HostRoutesFailed` and
  the node keeps the selection it had before. New: `HostNetError::PartialFamily`, for routes that are
  in although one IP family is off on the adapter, `HostNetError::should_retry` and
  `HostNet::has_exit_routes`.

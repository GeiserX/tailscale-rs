* **funnel:** `Device::listen_funnel` can listen on several Funnel ports at the same time, as Go's `ListenFunnel` can.
  Each public connection goes to the listener of the exact `host:port` the client hit, so `cfg.name` must be the node's own name.
  **Breaking:** a second call for a port whose listener is open, or still being set up, fails with `FunnelError::Listen`; it used to replace the first listener, whatever its port. Drop the receiver first.
  **Breaking** in `geiserx_ts_runtime`: `FunnelIngressSlot` maps `host:port` targets to sinks, `FunnelManager::advertise` and `FunnelManager::advertise_with_control` take the target, and `FunnelSlot::reserve` with `FunnelReservation::listen` replaces `FunnelSlot::listen`.

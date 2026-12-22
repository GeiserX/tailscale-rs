* **control / runtime:** Push `HostInfo.IngressEnabled` updates immediately when Funnel starts or stops.
  Added `ControlHandle::set_ingress_enabled`, `Runtime::control_handle`, and `FunnelManager::advertise_with_control`, and wired `Device::listen_funnel` to notify control on start and withdrawal so control stops routing public Funnel traffic without waiting for the next full update.

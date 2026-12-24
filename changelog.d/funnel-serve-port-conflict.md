* **funnel:** `Device::listen_funnel` (without `funnel_only`) and `Device::set_serve_config` refuse a port that the other one has. Before, one of the two got no connections. With `funnel_only`, Funnel can still share a port with Serve.
* **funnel:** `Device::listen_funnel` with `funnel_only` returns an error if `peerapi_port` is not set, because no connection could arrive.

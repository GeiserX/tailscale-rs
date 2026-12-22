* **device:** `Device::route_check` and `Device::route_check_probe` report which routers of a
  prefix that more than one peer routes this node can reach (Go `tailscale routecheck`). A
  background refresh keeps the report current while control sets both
  `client-side-reachability` node attributes, or `TS_DEBUG_FORCE_CLIENT_SIDE_REACHABILITY_ROUTECHECK`
  is true.

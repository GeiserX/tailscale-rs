* **relay:** This node can now be a peer relay (Go `tailscale set --relay-server-port`). Set
  `Config::relay_server_port`, and `Config::relay_server_static_endpoints` for fixed addresses, or
  change them live with `Device::set_relay_server_port` and
  `Device::set_relay_server_static_endpoints`. The relay is off by default, and only peers that
  hold `tailscale.com/cap/relay` can use it. `Device::peer_relay_server_status` lists its sessions.
  Add `relay_server_port: None` and `relay_server_static_endpoints: Vec::new()` to exhaustive
  config literals to keep it off.

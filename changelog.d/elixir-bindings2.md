* `ts_elixir`: expose WireGuard peer states and the IPN bus (`Tailscale.IpnBus`,
  `Tailscale.PeerState`, `Tailscale.watch_ipn_bus/3`), traffic and handshake counters (in the nodes
  of `Tailscale.status/1`, and `Tailscale.engine_status/1`), `last_seen` in every
  `Tailscale.StatusNode`, control-offered client versions (`Tailscale.client_version/1`,
  `Tailscale.ClientVersionWatcher`), and typed pings (`Tailscale.ping_typed/4`,
  `Tailscale.PingResult`). `Tailscale.connect(auto_update_check: true)` puts the offered version in
  `Tailscale.Status.client_version`. A process that waits for an event holds no thread of the VM.

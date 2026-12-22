* `ts_python`: expose WireGuard peer states and the IPN bus (`watch_ipn_bus`, `IpnBusWatcher`,
  `NOTIFY_*`), traffic and handshake counters (in the nodes of `status()`, and `engine_status`),
  `last_seen` in every node, control-offered client versions (`client_version`,
  `watch_client_version`, `ClientVersionWatcher`), and typed pings (`ping_typed`).
  `connect(auto_update_check=True)` puts the offered version in `status()["client_version"]`.

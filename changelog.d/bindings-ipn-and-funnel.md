* **ffi:** C programs can change the exit node (`ts_set_exit_node`, `ts_set_exit_node_id`), ask for
  a suggested one (`ts_suggest_exit_node`), log out (`ts_logout`), set the whole Serve
  configuration (`ts_set_serve_config`) and follow the device's state (`ts_watch_ipn_bus`,
  `ts_ipn_bus_next`, `ts_ipn_bus_close`).
* **python:** `Device.listen_funnel` returns a `FunnelListener` with `accept` and `close`. It
  returned `None` and stopped listening at once, so no connection ever reached the program. Keep
  the returned object for as long as the program should listen.

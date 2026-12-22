* `ts_ffi`: expose WireGuard peer states (`TS_NOTIFY_PEER_WIREGUARD_STATE` and `peer_state`), the
  status with traffic and handshake counters (`ts_status_json`, `ts_engine_status`),
  control-offered client versions (`ts_client_version`, `ts_watch_client_version`,
  `ts_client_version_next`, `ts_client_version_close`), and typed pings (`ts_ping_typed`).
  `ts_config` has a new last field, `auto_update_check`, and `ts_set_auto_update_check` changes it
  later. The struct keeps its size, and the field takes a byte that was padding: rebuild C programs
  with the new header, so that the byte is set.

* **tunnel:** Idle peers no longer send WireGuard persistent keepalives every 25 seconds
  by default. This reduces idle traffic and lets unused NAT mappings expire. To keep
  the previous interval, set `Config::persistent_keepalive_interval` to
  `Some(std::time::Duration::from_secs(25))`. An enabled keepalive now starts a
  handshake if the session has expired. Reactive keepalives remain enabled.

* **derp:** Run DERP writes on a dedicated per-connection writer task with a 120-second write
  timeout, keeping unsent data packets and outbound disco frames in the existing drop-oldest queues
  across stalls and reconnects, and surface server `Ping` frames as `ts_derp::RecvEvent::Ping` so a
  stalled write can no longer block the 120-second read deadline, rebind handling, or shutdown.
  Callers using `ts_derp::Client::recv_event` directly must now handle `RecvEvent::Ping(payload)`
  and reply via `ts_derp::Client::send_pong(payload)`.
* **derp:** Re-measure DERP latency after `Device::rebind`, when the network comes back up, on DERP
  receive/dial errors (coalesced), and during periodic active-peer STUN sweeps (merging concurrent
  measurement requests, skipping measurements while the network is down, and probing the active home
  region up to four times before early-stop); ignore DERP latency jitter when deciding whether
  `NetInfo` changed; and pick a non-sticky fallback home region when all latency probes fail.
* **health:** Surface Tailnet Lock lockout (`tailnet-lock`, including unsigned self keys) and
  in-memory Tailnet Lock storage (`no-tailnet-lock-state-dir`) in `HealthTracker`.
* **control:** Clear the on-disk netmap cache after control confirms a logout, returning the new
  `ts_control::LogoutError::CacheClearFailed` variant if the cached file cannot be removed so a
  second logout can finish cleanup (the C function `ts_logout` returns -2 for it) and a logged-out account's netmap cannot be replayed into the
  next login on the same profile directory.
* **control:** Validate every browser URL from control (display-message actions, `PopBrowserURL`,
  and login URLs) against the control server's rules, failing or rejecting login on a refused login
  URL; refuse userinfo on all of them and also refuse odd scheme slashes and percent-encoding in
  the host on display-message action URLs.

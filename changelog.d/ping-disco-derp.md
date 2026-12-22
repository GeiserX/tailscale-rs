* **magicsock, runtime, device:** Disco pings now fall back to DERP when a peer has no trusted
  direct path, matching Go's `endpoint.discoPing` and `Conn.Ping`, and report
  `derp_region_id` and `derp_region_code` when DERP answers. Added `Runtime::ping`,
  `Device::ping_typed`, and re-exported `PingResult` and `PingType` so embedders can invoke any
  ping type (`Disco`, `Tsmp`, `Icmp`, `PeerApi`).

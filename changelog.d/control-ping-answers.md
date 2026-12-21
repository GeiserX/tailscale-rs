* **control:** The client now answers every ping control sends, as Go does. A liveness ping
  with no types gets a `HEAD` to its URL. A disco, TSMP, ICMP or PeerAPI ping runs through the
  new `Config::pinger` hook (`ts_control::Pinger`), and its `PingResponse` is posted back. A
  ping whose URL repeats the last one is dropped.
  `ts_control::Config` has a new `pinger` field; a struct literal needs `pinger: None` or
  `..Default::default()`. `ts_control_serde::PingResponse` is now a struct with Go's
  `tailcfg.PingResponse` fields instead of a unit struct.

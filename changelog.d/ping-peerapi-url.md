* **runtime, control:** `PingResult` has a new field, `peer_api_url`: the URL a PeerAPI ping
  reached, as Go's `PeerAPIURL`. It is empty for other pings and for a ping that failed. A struct
  literal of `PingResult` needs the field or `..Default::default()`.

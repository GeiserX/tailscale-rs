* **runtime:** Fail startup with `ErrorKind::UnsupportedInTunMode` when a TUN configuration sets `peerapi_port`.
  Remove `peerapi_port` from TUN configs, or switch to netstack mode to run PeerAPI.

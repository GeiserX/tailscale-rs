* **ipn,tunnel:** An IPN bus watcher can follow the WireGuard session state of each peer: `none`,
  `handshake`, `established` or `expired`, with the time it began. Ask for it with
  `NotifyWatchOpt::PEER_WIREGUARD_STATE` (Go `NotifyPeerWireGuardState`) and read it in
  `Notify::peer_state`.

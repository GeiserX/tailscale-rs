* **runtime,dataplane:** With tailnet lock on, a peer that control marks `UnsignedPeerAPIOnly` is no
  longer dropped for its missing signature, as in Go. It gets no network access: only its replies to
  what this node sent it get in, whatever the packet filter says. New:
  `DataPlane::peerapi_only_peers`.

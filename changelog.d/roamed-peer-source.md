* **magicsock:** A peer whose NAT mapping changed no longer falls back to DERP for its data.
  WireGuard data from an unknown source is decrypted, and the source is learned for the peer
  it authenticates as, as Go's lazy endpoint does. `MagicSock::subscribe_unattributed`,
  `MagicSock::learn_authenticated_source` and `DataPlane::process_unattributed` are new.

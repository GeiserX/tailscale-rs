* **magicsock:** Data from a peer whose NAT mapping changed is no longer dropped. WireGuard
  data from an unknown source is decrypted, and the source is attributed to the peer it
  authenticates as, as Go's lazy endpoint does. `MagicSock::subscribe_unattributed`,
  `MagicSock::learn_authenticated_source` and `DataPlane::process_unattributed` are new.

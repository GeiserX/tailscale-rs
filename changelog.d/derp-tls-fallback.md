* **derp:** When dialing a DERP region over TLS, start the next non-STUN-only server immediately on
  failure or after `TLS_FALLBACK_DELAY` (3 s) while keeping earlier handshakes running. The first
  server to complete TLS wins and all other in-flight sockets are dropped, so slow handshakes are
  not cut off and a broken or hanging first server does not block the region.

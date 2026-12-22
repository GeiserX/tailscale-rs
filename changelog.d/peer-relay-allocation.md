* **magicsock, runtime:** Two nodes behind hard NAT now use a peer relay. When a peer has no
  trusted direct path and a tailnet peer holds the `tailscale.com/cap/relay-target` capability on
  this node, the node asks that relay server for an endpoint over DERP, tells the peer with a
  `CallMeMaybeVia` and runs the bind handshake itself, as Go's relay manager does. The
  `disable-relay-client` and `only-tcp-443` node attributes turn this off.
  New API: `MagicSock::set_relay_servers`, `relay_discovery`, `take_relay_outbox`,
  `relay_outbox_ready`, `ts_magicsock::RelayServer`, `seal_allocate_request` and
  `seal_allocate_response`.

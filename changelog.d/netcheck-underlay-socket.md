* **netcheck:** A running node now sends its STUN probes from the socket that carries
  WireGuard, so the reported NAT mapping is the one peers see. A report with a bind
  address or port still uses its own socket. Add `NetcheckClient::with_probe_socket`,
  `ProbeSocket`, `ProbeReply` and `ProbeBindConfig::is_explicit`.
* **magicsock:** Add `MagicSock::send_netcheck_probe`, `MagicSock::socket_replaced` and
  `NetcheckReply`. `MagicSock::socket_generation` is 0 while no socket is bound.

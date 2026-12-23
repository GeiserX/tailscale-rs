* **runtime:** A program can now open listeners and dial while its node runs in TUN mode, as with
  Go's `tsnet`: `tcp_listen`, `udp_bind`, `listen_tls`, `tcp_connect`, `dial`, the loopback proxy,
  SSH and Serve. Before, all of them returned `UnsupportedInTunMode`. A listener takes the
  connections of peers to its port, also when a program of the host listens on that port. All other
  ports stay with the host. `listen_funnel` with `funnel_only` now returns an error in TUN mode
  without `peerapi_port`, because public connections cannot arrive then.
* **runtime:** `query_dns`, and `dial` with a name that is not a node's, now work in TUN mode. They
  ask the node's own MagicDNS, as in netstack mode. Before, they returned `UnsupportedInTunMode`.

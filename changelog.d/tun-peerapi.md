* **runtime:** A node in TUN mode can now serve its PeerAPI. With `peerapi_port` set, peers can send
  it files, use its DNS when it is their exit node, and pass on public Funnel connections. Before,
  the start failed with `UnsupportedInTunMode`. Only peers reach the port, through the tunnel. The
  packet filter and `block_incoming` apply to it.

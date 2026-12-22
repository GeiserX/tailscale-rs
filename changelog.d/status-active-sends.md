* **status:** `StatusNode::active` now tells whether this node sent the peer a WireGuard packet
  in the last 45 seconds, as in Go. Before, packets that only claimed to come from the peer kept
  it active, because received data counted before WireGuard had accepted it.

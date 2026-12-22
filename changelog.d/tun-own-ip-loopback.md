* **runtime:** On macOS, a TUN node now hands traffic from the host to the node's own tailnet IPv4
  address back to the host, as `tailscaled` does. Before, the ping or connection was lost.

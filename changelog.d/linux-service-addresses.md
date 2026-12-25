* **linux:** On a TUN interface that outlives the node, the IPv4 addresses that the operator put there
  stay when the node starts, also the ones for a Tailscale Service. Before, the node removed them all. It
  now removes only the Tailscale addresses that an earlier node left there, and its own when it stops.

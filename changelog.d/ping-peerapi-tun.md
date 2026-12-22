* **runtime:** PeerAPI pings now work in TUN mode by binding the TCP socket strictly to the
  active TUN interface (`IP_BOUND_IF` on macOS, `SO_BINDTODEVICE` on Linux) and failing closed
  when no TUN interface is active or binding is unavailable, so requests can never leave the
  tailnet over a host route. PeerAPI pings to an IPv6 target of a peer with an IPv4 PeerAPI
  endpoint now dial that IPv4 endpoint, matching Go's `peerAPIBase`.

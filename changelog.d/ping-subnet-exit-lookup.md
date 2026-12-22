* **runtime:** Pings to addresses behind a subnet router or active exit node now resolve to
  the routing peer through the live outbound route table, matching Go's `LocalBackend.PeerForIP`,
  instead of answering "no matching peer". Tailscale service addresses (`100.100.100.100`,
  `fd7a:115c:a1e0::53`) stay unrouted, and PeerAPI pings continue to require a direct tailnet
  peer IP.

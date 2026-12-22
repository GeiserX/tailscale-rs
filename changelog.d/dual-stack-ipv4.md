* **magicsock:** A node with `enable_ipv6` now reaches IPv4 peers over UDP on macOS and Windows.
  Its IPv6 socket refused plain IPv4 addresses, so discovery, WireGuard, peer relays and STUN all
  failed for IPv4 and the traffic stayed on DERP. On every platform, such a node now also accepts
  data that arrives through a peer relay over IPv4.

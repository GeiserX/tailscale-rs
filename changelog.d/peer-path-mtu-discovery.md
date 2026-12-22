* **magicsock:** The `peer-mtu-enable` node attribute is now honoured, and so is
  `TS_DEBUG_ENABLE_PMTUD`, which overrides it. While on (Linux and macOS), the UDP socket sets the
  don't-fragment bit and discovery pings go out in six sizes from 1280 to 9000 bytes, as in Go. The
  result is reported in the `magicsock_*_peer_mtu_*` metrics; packet sizes in the tunnel do not
  change. While on, larger receive buffers let this node answer every size, and a packet that is too
  large for a direct or peer relay path goes over DERP. It is off by default. New:
  `MagicSock::set_peer_mtu`, `MagicSock::peer_mtu_enabled` and `Node::peer_mtu_enable`.

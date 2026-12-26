* **tunnel:** A WireGuard handshake stops if one of its X25519 key exchanges gives zero. A public key of
  small order does that, and then the shared secret is not secret. wireguard-go makes the same check.
* **tunnel:** Up to 128 packets for each peer now wait while its handshake runs. Before, only the last 32
  did, so the start of a burst was lost. The packets that wait for all peers together use at most about
  16 MiB, plus the newest packet of each peer.
* **tunnel:** The padding of a packet no longer goes past the MTU of the overlay interface. With an MTU
  that is not a multiple of 16, for example 1420, a full packet became up to 15 bytes too large for the
  path. If you use `ts_tunnel::Endpoint` directly, set the MTU with the new `Endpoint::set_mtu`.

* **tunnel:** A WireGuard handshake stops if one of its X25519 key exchanges gives zero. A public key of
  small order does that, and then the shared secret is not secret. wireguard-go makes the same check.
* **tunnel:** Up to 128 packets for each peer now wait while its handshake runs. Before, only the last 32
  did, so the start of a burst was lost. The packets that wait for all peers together use at most about
  16 MiB, plus the newest packet of each peer.

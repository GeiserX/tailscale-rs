* **tunnel:** A WireGuard handshake stops if one of its X25519 key exchanges gives zero. A public key of
  small order does that, and then the shared secret is not secret. wireguard-go makes the same check.

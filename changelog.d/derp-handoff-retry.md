* **runtime:** A handshake retry whose direct path has just lapsed goes over DERP also when the peer
  got its DERP route only after the retry was routed. It was dropped, so the handshake waited for the
  next retry.

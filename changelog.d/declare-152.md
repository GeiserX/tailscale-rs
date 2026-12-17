* **runtime:** Raise the advertised capability version from 125 to 152. Peers at 152
  or later now use hybrid WireGuard handshakes (X25519 and ML-KEM-768) by default.
  Older peers, peers with unknown capabilities and peers with the
  `disable-hybrid-handshakes` attribute keep using classic WireGuard.
  Control can also send the stable tailnet ID (148) and enable netmap caching (149).

* **runtime:** The runtime now checks each peer's capability version and the
  `disable-hybrid-handshakes` attribute when selecting the WireGuard handshake.
  Both peers must declare version 152 or later to use a hybrid handshake.
  This release still declares 125, so all runtime handshakes remain classic.

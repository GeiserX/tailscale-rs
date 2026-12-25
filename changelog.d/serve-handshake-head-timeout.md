* **runtime:** Serve now applies a 30-second timeout to both the TLS handshake and the HTTP
  request-head read, matching Funnel so idle connections are closed and their slots freed.

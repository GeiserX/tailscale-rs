* **runtime:** Serve now closes a connection that does not finish its TLS handshake in 30 seconds, as
  Funnel does. A `Proxy` or `Path` target also closes one that does not send its HTTP request head in
  30 seconds.

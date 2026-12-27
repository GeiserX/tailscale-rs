* **control:** Add an end-to-end time limit to control-server connection establishment (10 s
  without a dial plan, or 5 s past the longest dial-plan candidate clamped to 5-60 s, using Go's
  `ts2021.Client.dial` formula) and bound standalone `/key` fetches to 30 s. The connect limit
  covers DNS, TCP, TLS, the HTTP/1.1 upgrade, the Noise handshake, the optional early payload, and
  HTTP/2 setup, never the live connection afterward. A timeout returns the existing transient
  network error so reconnect backoff continues.

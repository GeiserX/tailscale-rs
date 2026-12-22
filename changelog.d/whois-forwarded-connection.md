* **serve:** `Device::whois` now names the tailnet peer behind a connection that a `TCPForward`
  port of `set_serve_config` forwards. Pass the source `ip:port` the local backend sees, while the
  connection is open. `Device::whois_proto` asks for TCP or UDP alone. An address that matches
  nothing can now take 360 ms to answer, or 180 ms with a protocol; pass port 0 to skip that lookup.

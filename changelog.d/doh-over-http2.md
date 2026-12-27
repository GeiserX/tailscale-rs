* **dns:** DNS over HTTPS uses HTTP/2 with servers that offer it. Quad9 (`9.9.9.9`) and CIRA Canadian
  Shield refuse HTTP/1.1. A tailnet with one of them as its global nameserver, and no exit node in use,
  got SERVFAIL for every public name. Servers without HTTP/2 still get HTTP/1.1.
* **dns:** Queries to the same HTTP/2 server share a connection. It closes after 10 seconds without a
  query. If it turns out to be dead, the query goes out once more on a new one. With the
  `network-monitor` feature and `Config::network_monitor`, which are both off by default, it also
  closes when the node moves to another network.
* **dns:** DNS over HTTPS needs TLS 1.3, as in Go. A custom `https://` nameserver that has only TLS 1.2
  is no longer asked.
* **dns:** A warning in the log says when the plain DNS of a public provider answered because its DNS
  over HTTPS did not answer in time. It comes at most once in 10 minutes for each provider.
* **http-util:** `ts_http_util::http2` has the new function `connect_with`, which takes the new struct
  `Settings`: keep-alive, windows and the longest header block. `Http2` has the new method `is_closed`.

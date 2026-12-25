* **ffi:** **BREAKING:** `ts_in6_addr_t` now stores `uint8_t[16]` in network byte order instead of
  `uint16_t[8]` in host byte order, matching `ts_in_addr_t` and POSIX `struct in6_addr` so
  `inet_ntop` and `inet_pton` work directly without byte-swapping. Update C callers that accessed
  `ts_in6_addr_t` as host-order `uint16_t` segments.

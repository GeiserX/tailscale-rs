* **derp:** If a DERP server of a region is slow or fails while the node connects, the node tries the next
  one. It starts the next one at once after a failure, or after 3 seconds
  (`ts_derp::dial::TLS_FALLBACK_DELAY`), and the earlier attempts keep running. The first server that
  completes the connection up to its server key is used, and the others are closed. So a region works as
  long as one of its servers does, within the 10 seconds that a connection attempt has.
  `ts_derp::dial::dial_region_tls` does the same for TLS only.

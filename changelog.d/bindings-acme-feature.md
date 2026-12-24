* **bindings:** The C and Python bindings have an optional `acme` Cargo feature. With it they get certificates and accept TLS and Funnel connections.
  In C: `ts_get_cert_pair`, `ts_cert_pair_free` (which wipes the private key), `ts_listen_tls_listener`, `ts_listen_funnel`, `ts_funnel_accept`, `ts_funnel_stream_read`, `ts_funnel_stream_write`, `ts_funnel_stream_close` and `ts_funnel_close_listener`.
  In Python: `CertPair`, `Device.cert_pair`, and `Device.get_certificate`, `Device.listen_tls` and `Device.listen_funnel` with real certificates.
* **bindings:** `ts_config` in C and `connect` in Python have the new setting `peerapi_port`. Public Funnel connections need it.
  **Breaking:** C code must be compiled again with the new header, because `ts_config` is larger. `ts_listen_tls` always returns `-1`, because it cannot return a listener. In Python, `listen_tls` and `listen_funnel` raise `ValueError` for a target other than `"accept"`. See `UPGRADING.md`.

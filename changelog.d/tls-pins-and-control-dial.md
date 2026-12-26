* **derp:** `TlsValidationConfig` has a new `InvalidPin` variant for unreadable `sha256-raw:` pins
  so they fail closed instead of falling back to public-PKI hostname validation. Add an arm for
  `TlsValidationConfig::InvalidPin` where you match all variants.
* **tls:** Pinned certificates (`ts_tls_util::connect_pinned`) now enforce `notBefore`/`notAfter`
  validity dates, verify a matching DNS SAN when dialed by hostname, and reject unexpected extra
  certificates (ignoring DERP metadata certificates). Ensure self-signed DERP certificates carry a
  matching SAN and valid dates.
* **tls:** Control and DERP TLS dials now check the operating system certificate store first (loaded
  once off the async worker pool), then `TS_RS_EXTRA_CA_PEM`, then the bundled root certificates.
* **derp:** TLS handshakes now send `HostName` as the ClientHello SNI while validating the presented
  certificate against `CertName`.
* **netns:** Resolved TCP addresses are now raced with IPv6-first interleaving and a 300 ms Happy
  Eyeballs stagger (with immediate launch on fast failure), so an unresponsive address does not
  block control or DERP dials.
* **control:** Early Noise payloads up to 10 MiB are now accepted and stream-discarded.
* **control-noise:** `ts_control_noise::Error` has a new `ServerError(String)` variant carrying the
  server's cleartext handshake refusal message (up to 4096 bytes). Add an arm for
  `Error::ServerError` where you match all variants. In `ts_control`, the refusal text is logged
  escaped and truncated and mapped to `InternalErrorKind::NoiseHandshake`.

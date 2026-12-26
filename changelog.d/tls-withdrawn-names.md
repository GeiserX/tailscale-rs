* **tls:** **Breaking:** A TLS listener refuses handshakes for a name that control has withdrawn from the
  node, as in Go, and a certificate that arrives after that is not stored. `CertCache::resolver_for`
  takes the issuer that knows the names of the node. A logout withdraws every name.

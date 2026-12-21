* **control:** With the `identity-federation` feature, a non-empty `WifConfig::client_secret` that
  does not start with `tskey-client-` is now used as the auth key, as in Go. Before, it was ignored.
  It applies only when `auth_key` is empty, and it skips the WIF exchange.

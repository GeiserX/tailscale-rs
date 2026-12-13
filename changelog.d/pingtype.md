* **control:** A ping request with a ping type this client does not know no longer ends the map
  poll. Control-to-node (c2n) pings are answered only when `c2n` is the sole type, as in Go.
  Breaking: `PingType` adds `Unknown` and is now `#[non_exhaustive]`. Add a wildcard arm to
  exhaustive matches.

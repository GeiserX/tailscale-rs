* **runtime:** A map that does not restate the self node now judges the retained self key, as Go
  judges it on every netmap. After the wall clock steps past the key's expiry, the next map
  withdraws the tunnel instead of waiting for the expiry timer.

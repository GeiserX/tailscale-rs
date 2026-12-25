* **axum:** `axum::Listener::accept` no longer spins at full CPU when the netstack shuts down; it
  parks cleanly on `InternalChannelClosed` and backs off for 1 s on transient accept errors.

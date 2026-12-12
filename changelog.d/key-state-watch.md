* **runtime, tsnet:** persist the node key control accepts after an expiry re-auth, so a restart
  registers with it instead of the key on disk, and replay a cached netmap's peers only when its self
  node carries the key the node boots with (a cache with no self node already has its peers withheld). New, additive: `Device::watch_key_state()` (a
  `tokio::sync::watch::Receiver<ts_keys::PersistState>`, the first value the start-up keys) and
  `ts_runtime::Runtime::watch_key_state()`. `tsnet::Server` writes each value to its `store` (as
  `STATE_KEY`) or atomically to `dir/STATE_FILE`. Unix files use mode `0600`. On Windows, use
  a private directory because the file inherits permissions from its parent.
  If a `Server::configure` hook replaces the machine, network-lock, node or ACME account key, persist that
  identity explicitly with `Device::watch_key_state()`. Automatic writes to the original store stop.
  `Server::close` waits, within its timeout, for the writer to handle the latest identity published
  (intermediate rotations may be coalesced, and a failed write is only logged). A second server
  in the same process using the same absolute path or shared store returns `WouldBlock` on
  startup while the first writer drains. Retry after the pending writes finish. Plain `Device` users
  of `Config::default_with_key_file` must write the values themselves. A cache whose self node has
  another node key now supplies no peers until control's first netmap (its self node, DERP map and
  home region still replay). The write is asynchronous, unlike Go's `SetPrefs`; see `PORTING.md`.

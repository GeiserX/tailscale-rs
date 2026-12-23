* **device:** `Device::ping` and `Device::ping_typed` now say why a ping failed. Before, `ping`
  reported almost every failure as a timeout; only a missing IPv6 address had its own reason. `PingError` has the new reasons `NoMatchingPeer`, `NoPath`,
  `NotRunning`, `Cancelled` and `Other`.
  **Breaking:** `ping_typed` returns `PingError` instead of a `String`. Call `to_string()` on it to
  get the text. `PingError` is now `#[non_exhaustive]`, and its `Net` variant is gone.
  The same holds for `Runtime::ping` in `ts_runtime`. A `netcore::Error` no longer converts into a
  `PingError`: wrap its text in `PingError::Other`.

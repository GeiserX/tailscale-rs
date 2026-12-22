* **runtime:** A node that starts with no network, or while control is down, now keeps
  registering with Go's backoff (`n²·10ms`, capped at 30 seconds) and comes up once control
  answers. Before, the first registration error that was not a login URL, an approval wait or a
  rate limit stopped the control runner for good. `DeviceState::Failed` now reports the last
  failed attempt while the runner retries; only an invalid local configuration still stops it.
  A login URL from the session bring-up is now followed like the first one, a new login URL
  replaces the old one while a repeated one backs off, and `Runtime::logout` during the retries
  stops them instead of waiting behind them.

* **runtime:** A node that starts with no network, or while control is down, now keeps
  registering with Go's backoff (`n²·10ms`, capped at 30 seconds) and comes up once control
  answers. Before, the first registration error that was not a login URL, an approval wait or a
  rate limit stopped the control runner for good. `DeviceState::Failed` now reports the last
  failed attempt while the runner retries; only an invalid local configuration still stops it.
  A login URL is now followed whether or not control also marks the machine authorized, a
  login URL from the session bring-up is followed like the first one, and a new login URL
  replaces the old one while a repeated one backs off, at either stage. `Runtime::logout` before
  the node comes up stops the start-up and still expires the node key at control, instead of
  waiting behind the retries.

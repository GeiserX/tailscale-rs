* **device:** Call `Device::start_login_interactive()` to start or resume a login
  without tearing down the tunnel. `Device::login(flags)` always starts a new
  goal. Both return a watch for that login's progress. Continue persisting
  accepted keys through `Device::watch_key_state()`.

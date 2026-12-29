* **runtime:** `Device::wait_until_running` right after `Device::login` no longer returns the expiry or the
  removal from before that login. The device shows `DeviceState::Reauthenticating` while the login is under
  way and until the next network map.

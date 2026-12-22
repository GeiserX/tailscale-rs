* **device:** `Device::set_auto_update_check` changes the update-check preference on a running device, as Go's `EditPrefs` with `AutoUpdate.Check` does, and `Device::auto_update_check` reads it.
  `Status::client_version` and the update warnings follow it at once. It could only be set in `Config` before.

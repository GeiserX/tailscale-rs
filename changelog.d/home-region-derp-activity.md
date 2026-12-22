* **netcheck:** A lost probe answer no longer moves the home DERP region while its connection still delivers frames, and the netcheck report names the region that is kept.
  `ts_netcheck::NetcheckClient::set_last_derp_activity` takes the time of the last frame, as Go's `GetLastDERPActivity` does.

* **device:** `Device::new_with_login` starts a device whose first login makes a new node key, as Go's
  `tailscale up --force-reauth` does. It registers once, so an auth key that works only once is enough, and
  the old key stays in use until control has accepted the new one.

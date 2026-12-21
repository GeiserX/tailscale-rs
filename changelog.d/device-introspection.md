* **device:** New read-only accessors for the LocalAPI verbs a daemon serves:
  `Device::watch_health` (a watch channel that changes on every health change, including a
  warning that turns visible when its delay ends, Go `Notify.Health`),
  `Device::user_profile` (Go `user-profile`), `Device::derp_map` (Go `derpmap`, every region and
  node field) and, with the `acme` feature, `Device::cert_status` (Go `cert-status`).
  The facade now re-exports `UserId`, `FoldedDerpMap` and its field types, and `TlsCertInfo`.

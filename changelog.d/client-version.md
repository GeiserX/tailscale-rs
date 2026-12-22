* **device,health,tsnet:** `Device::watch_client_version` gives the version control offers this node
  (`ClientVersion`, Go `Notify.ClientVersion`). The engine decoded it and dropped it. With
  `Config::auto_update_check` on, `Status::client_version` and the LocalAPI `/status` body have it
  too, and the health state raises Go's `update-available` or `security-update-available` warning.
  The warning shows at most 64 characters of the version, and only visible ASCII ones.
  **Breaking:** a `Status` literal that lists every field must add `client_version`, and a
  `ts_control::Sideband` literal must add its receiver.
* **control:** A `ClientVersion` with an escape in `LatestVersion`, or with a `NotifyURL` that is no
  URL, no longer makes the node refuse the whole map response. **Breaking:** in
  `ts_control_serde::ClientVersion`, `latest_version` is now a `Cow<str>` and `notify_url` an
  `Option<Cow<str>>`.

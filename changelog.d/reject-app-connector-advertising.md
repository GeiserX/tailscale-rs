* **control, runtime, facade:** Setting `advertise_app_connector = true` is now rejected before any
  request is sent to control with `ConfigError::AppConnectorUnsupported` (`Error::InvalidConfig` on
  `ts_control` and `tailscale`, `ErrorKind::InvalidConfig` on `ts_runtime`). Register and map
  requests never advertise `HostInfo.AppConnector = true` and always send explicit `false`.
  Clients built on this engine cannot reach conn25 (`magicip`) apps either, matching Go `tsnet`.
  Breaking: `ts_control::Error`, `ts_runtime::ErrorKind`, and `tailscale::Error` have a new
  `InvalidConfig` variant, and configurations with `advertise_app_connector = true` now fail
  validation instead of advertising an unimplemented app connector.

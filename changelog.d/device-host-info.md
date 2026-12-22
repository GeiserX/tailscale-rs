* **device:** `Device::host_info` returns the host facts the node advertises to control in every
  register and map request (Go `hostinfo.New()`, what `tailscale debug hostinfo` prints). The
  facade re-exports `HostInfoData` and `EnvType`; `ts_control` also exports `PACKAGE_TSNET`.

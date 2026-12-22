* **netcheck:** Added a full netcheck `Report` in Go's shape (`ts_netcheck::Report`,
  re-exported as `FullNetcheckReport`) with IPv4 and IPv6 STUN probing,
  `MappingVariesByDestIP`, `OSHasIPv6`, port-mapping flags (`UPnP`/`PMP`/`PCP`),
  per-family region latencies, global reflexive endpoints, captive portal
  detection, and optional probe socket `--bind-address` / `--bind-port`
  (`ProbeBindConfig`). Added `Device::last_netcheck_report()`,
  `Device::run_netcheck(config)`, and `Device::prefer_ipv6()` (plus live
  `Env::prefer_ipv6()`). ICMP is not probed yet, so `icmpv4` is always `false`.

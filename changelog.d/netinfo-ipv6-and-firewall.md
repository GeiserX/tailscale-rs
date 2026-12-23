* **control,runtime,host_net:** The node now tells control whether its host has IPv6 (`OSHasIPv6`),
  whether IPv6 reaches the internet (`WorkingIPv6`), and which Linux firewall it uses and why
  (`FirewallMode`, for example `nft-inuse`). `WorkingIPv6` is left out while `enable_ipv6` is off,
  because the node sends no IPv6 probe then. New: `ts_control::Ipv6Facts`,
  `ControlHandle::set_ipv6`, `ControlHandle::set_firewall_mode` and `HostNet::firewall_mode`.

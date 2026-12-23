* **runtime,portmapper,magicsock:** Two node attributes from control now take effect, also when they
  change while the node runs. `debug-disable-upnp` turns UPnP off in the port mapper.
  `randomize-client-port` moves the node from the port in `Config::wireguard_listen_port` to a random
  one, and back when control takes the attribute away. A port that is busy then is tried again at the
  next link change. New: `MagicSock::rebind_to_port` and
  `PortMapper::set_upnp_enabled`. `Client::set_upnp_enabled(true)` no longer overrides
  `TS_DISABLE_UPNP`.
* **magicsock:** With `enable_ipv6` on a host without IPv6, a rebind now keeps the UDP port. It took a
  random one.

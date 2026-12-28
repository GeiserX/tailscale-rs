* **forwarder:** A forwarded UDP flow leaves this host from the source port that the client uses, if that
  port is free, as in Go. Before, it was always a random port. `RealDialer::dial_udp` gets that port as a
  third argument: pass it on, or ignore it if your dialer picks its own.
* **forwarder:** The environment variable `TS_4VIA6_ALLOW_LOCAL` works as in Go. It lists IPv4 ranges,
  prefixes or addresses that a 4via6 route may reach although they are loopback, link-local or otherwise
  refused. It does not apply to traffic that goes through `exit_proxy`.
* **forwarder:** One peer can no longer use up the forwarder for the others. The caps of 512 TCP
  connections and 512 UDP flows per port are gone. All forwarded flows now share a budget of memory and OS
  sockets, and a single peer gets at most two thirds of it, less while others are busy. All addresses
  of a peer count together, also those of the subnets it routes. If you use `ts_forwarder` directly, call
  `Forwarder::set_peer_lookup` for that, otherwise each address counts as a peer. The same share
  holds for the 1024 ports that can be open on demand. The budget has room for 3072 TCP connections, 1.5
  GiB with the default buffers, and grows with the size of the buffers. The new `Config::forward_memory`
  of `tailscale` and `ts_control` changes it. Exhaustive literals of either struct need
  `forward_memory: None`.

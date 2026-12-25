* **forwarder:** A forwarded UDP flow leaves this host from the source port that the client uses, if that
  port is free, as in Go. Before, it was always a random port. `RealDialer::dial_udp` gets that port as a
  third argument: pass it on, or ignore it if your dialer picks its own.
* **forwarder:** The environment variable `TS_4VIA6_ALLOW_LOCAL` works as in Go. It lists IPv4 ranges,
  prefixes or addresses that a 4via6 route may reach although they are loopback, link-local or otherwise
  refused. It does not apply to traffic that goes through `exit_proxy`.
* **forwarder:** One peer can no longer use up the forwarder for the others. The caps of 512 TCP
  connections and 512 UDP flows per port and of 1024 open ports are gone. All forwarded flows now share a
  budget of memory and OS sockets, and a single peer gets at most two thirds of it, less while others are
  busy. The budget has room for 3072 TCP connections, 1.5 GiB with the default buffers. The new
  `Config::forward_memory` changes it. Exhaustive `Config` literals need `forward_memory: None`.

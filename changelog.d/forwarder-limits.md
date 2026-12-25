* **forwarder:** A forwarded UDP flow leaves this host from the source port that the client uses, if that
  port is free, as in Go. Before, it was always a random port. `RealDialer::dial_udp` gets that port as a
  third argument: pass it on, or ignore it if your dialer picks its own.
* **forwarder:** The environment variable `TS_4VIA6_ALLOW_LOCAL` works as in Go. It lists IPv4 ranges,
  prefixes or addresses that a 4via6 route may reach although they are loopback, link-local or otherwise
  refused. It does not apply to traffic that goes through `exit_proxy`.

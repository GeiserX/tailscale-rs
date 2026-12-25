* **forwarder:** A forwarded UDP flow leaves this host from the source port that the client uses, if that
  port is free, as in Go. Before, it was always a random port. `RealDialer::dial_udp` gets that port as a
  third argument: pass it on, or ignore it if your dialer picks its own.

* **netcheck:** If UDP is blocked, a netcheck now also measures the DERP regions with ICMP pings, as Go does,
  next to the measurement over HTTPS. The lower latency counts, so the node can choose another home region.
  * The node sends one IPv4 ping to the first server of each region that has no latency yet. It sends none if
    UDP works, with `only_tcp_443` or with `only_stun`.
  * This needs the right to open a raw socket, which most systems give only to a privileged process. Without
    it, nothing changes.
  * The node now tells the control server whether a ping was answered (`WorkingICMPv4`), as Go does. See
    [UPGRADING.md](UPGRADING.md).
  * `Report::icmpv4` is true if a ping was answered. Before, it was always false.

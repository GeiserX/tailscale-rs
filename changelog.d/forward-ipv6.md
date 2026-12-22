* **forwarder, runtime, control:** A node can be a subnet router and an exit node for IPv6.
  `advertise_routes` and `set_advertise_routes` keep IPv6 and 4via6 prefixes, which they dropped
  before. TCP, UDP and pings to hosts on the subnet work. If the host has no IPv6, a connection is
  refused at once, so clients fall back to IPv4.
  * **Changed:** an exit node with `forward_exit_egress` now carries IPv6 traffic from the host's own
    IPv6 address. Before, it refused that traffic. With an upstream proxy it still refuses it.
  * `ts_control` has the new functions `filter_advertise_routes` and `is_4via6`.
  * A program with its own `ts_forwarder::RealDialer` now gets IPv6 destinations too.

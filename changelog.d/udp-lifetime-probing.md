* **magicsock:** The `probe-udp-lifetime` node attribute is now honoured. When control sets it, this
  node measures how long an idle direct path survives NATs and firewalls and reports it in the
  `magicsock_udp_lifetime_*` metrics, as Go does. It is off by default. New:
  `MagicSock::set_probe_udp_lifetime`, `MagicSock::send_lifetime_pings` and
  `Node::probe_udp_lifetime`.

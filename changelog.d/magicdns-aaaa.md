* **runtime:** MagicDNS now decides on AAAA records for tailnet nodes as Go does. A node that also has
  an IPv4 address has an AAAA record only when control sets the `magicdns-aaaa` attribute on this
  node; a node with only IPv6 always has one. In TUN mode this no longer needs `enable_ipv6`.
  * **Breaking:** In netstack mode with `enable_ipv6`, lookups that got both addresses before now get
    the IPv4 address only, until the attribute is set.

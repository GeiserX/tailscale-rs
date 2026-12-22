* **runtime:** Security: with `block_incoming` on, the node now refuses inbound connections to every
  current address, also after control changes one.
  * An address that control assigned later, or that a new VIP service brought, stayed open to the
    peers that the tailnet's rules allow, until control sent the next packet filter. This affects
    IPv4 and IPv6 in every release since v0.17.0.
  * In TUN mode without `enable_ipv6`, the node's IPv6 address was not covered at all.

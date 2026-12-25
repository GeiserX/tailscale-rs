* **dns:** In TUN mode, with an exit node in use and LAN access on, a DNS server with an IPv6 address on
  the local network is asked, as one with an IPv4 address already was. Before, that needed
  `enable_ipv6`, and names that only this server knows got SERVFAIL.

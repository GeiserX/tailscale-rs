* **dns:** In TUN mode, with an exit node in use and LAN access on, a DNS server with an IPv6 address on
  the local network is asked, as one with an IPv4 address already was. Before, that needed
  `enable_ipv6`, and names that only this server knows got SERVFAIL.
* **dns:** A retry over TCP to a DNS server on the local network, past an exit node, now checks first
  that the server is still in a subnet of one of the host's interfaces. Before, a host that had just
  changed to another network could send the question there.

* **runtime:** In TUN mode, MagicDNS now gets answers from DNS servers that it reaches over the
  tailnet. Before, the client saw `SERVFAIL`, over UDP and over TCP. This affected split-DNS servers
  on a tailnet address, DNS servers behind a subnet router or an exit node, and the DNS proxy of an
  exit node. The queries went out from a userspace network stack that has no address in TUN mode.
  They now use sockets of the host that are bound to the TUN interface. If that bind fails, the query
  fails too. It never goes out over another network. On Windows such queries still fail, with an
  error in the log.
* **runtime:** In TUN mode, MagicDNS uses DNS servers with an IPv6 address in the tailnet or behind
  a subnet router without `enable_ipv6`. A public IPv6 DNS server behind an exit node still needs
  it.

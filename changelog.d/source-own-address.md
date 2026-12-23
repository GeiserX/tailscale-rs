* **dataplane:** Security: the exit node that this node uses can no longer send packets under this
  node's own tailnet address. Neither can a peer whose accepted subnet route covers that address.
  Until now it could open a connection that `whois` then attributed to this node itself.
  * With IPv6 on, such a peer could also use the IPv4 address of any node, written as an IPv6
    address (`::ffff:100.64.0.1`). Packets with such a source are now refused.
  * The tailnet's rules still had to allow the connection. No other peer could do this.
  * This covers IPv4 and IPv6, in netstack and TUN mode.

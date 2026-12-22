* **runtime:** Security: a peer that control marks as jailed can no longer open connections to this
  node or through it. Until now the node ignored the mark, and only the tailnet's rules decided.
  * The peer can still answer what this node opens to it, also as an exit node.
  * This covers IPv4 and IPv6, in netstack and TUN mode, for listeners, Serve, SSH, the PeerAPI,
    subnet routes, exit-node traffic and pings.

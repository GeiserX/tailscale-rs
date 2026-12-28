* **linux:** When `ip6tables` hangs, or another program keeps its lock while the node starts, the node
  now reports it and tries again. Before, it took the host for one without an IPv6 firewall, and its
  IPv6 rules stayed out until a restart.

* **linux:** If one of `iptables` and `ip6tables` is missing and the other one does not answer in time,
  the node now chooses iptables, as Go does. Before, it chose nftables, as on a host without iptables.

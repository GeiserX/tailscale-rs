* **linux:** With the host firewall rules of the node, its UDP port is now reachable from `100.64.0.0/10`
  outside the tunnel, as in a normal start of Go. Before, these rules refused a peer that has such an
  address from its provider. A ChromeOS VM was refused too, on a host that drops incoming traffic by
  default. The rules for all other ports are the same as before.

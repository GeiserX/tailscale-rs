* **host networking:** Linux TUN routes can install netfilter chains, subnet
  masquerading and stateful forwarding rules. Add `netfilter: Default::default()`
  to exhaustive `HostRoutes` literals to keep firewall management off.

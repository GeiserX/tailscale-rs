* **forwarder:** A route that you stop to advertise now ends the open connections that it carried, and those
  that are still being made, also while control cannot be reached. This is so for
  `Device::set_advertise_routes` and `Device::set_advertise_exit_node`. Before, they went on. Connections that
  another advertised route covers go on.
* **exit node:** A node lets the traffic of peers out to the internet, and answers their DNS questions, only
  while it advertises itself as an exit node (`advertise_exit_node`). `forward_exit_egress` alone is not
  enough any more.
  * A default route in `advertise_routes` is dropped with a warning. Use `advertise_exit_node`.
  * Any other node answers the DNS questions of peers with the HTTP status 403, also for names of the tailnet. An
    App Connector answers as before.
* **exit node:** A node with `accept_dns` off now answers the DNS questions of its peers, as a Go node does.
  Before, it refused them.
* **exit node:** The DNS questions of peers now go to the DNS server of the host, as on a Go exit node. Before,
  they went to the DNS servers of the tailnet unless `exit_node_dns` was set. So a name can now have another
  answer, and names with split DNS in the tailnet resolve only if the server of the host knows them. If the
  host has no server, those of the tailnet answer as before. `exit_node_dns` still comes first, and an
  `exit_proxy` still keeps the questions away from the host.
* **logging:** The log of an exit node no longer names the peers and the addresses that they visit, except at the
  debug level. A warning without them, at most once a minute, tells that connections to the internet fail.
  Failed connections of a subnet route are logged as a warning with both addresses. The line for a destination that is not advertised
  is at the debug level too.

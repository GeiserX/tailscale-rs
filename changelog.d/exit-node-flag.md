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

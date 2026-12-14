* **runtime:** In TUN mode, a failed host route update on a running device no longer removes
  the host routes. The previous routes stay, so an exit node's default routes keep internet
  traffic in the tunnel instead of letting it follow the uplink, and the next peer update or
  link change applies the routes again. Before, the first failure removed every route and no
  later update installed them again. Route programming at device start still tears down on
  failure.

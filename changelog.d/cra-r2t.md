* **runtime (TUN):** While the node key is expired, re-authenticating or the node is removed, the TUN
  mode now also removes its host routes and host DNS, as Go does, and restores them when the node
  recovers. Traffic, exit-node traffic included, follows the host's own routes until then. If the
  routes fail to come back, host DNS stays withdrawn until they do, so the host never points at a
  resolver it cannot reach.

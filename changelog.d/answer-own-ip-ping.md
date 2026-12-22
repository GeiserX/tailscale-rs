* **netstack:** A node in netstack mode now answers a ping to its own tailnet addresses, as Go's
  netstack does. Before, such pings got no answer, so the node looked offline to `ping`.

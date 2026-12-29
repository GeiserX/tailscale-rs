* **linux:** A node on a TUN interface that outlives it starts again after a crash. Before, it found its own
  old routes in route table 52, took them for those of another program and refused to start. Its routes in
  that table now have the protocol number 82. A start takes over the routes that have it and go to the node's
  own interface, and then removes those that it does not need.
  * If table 52 holds any other route, the node still refuses to start. The error now names the route, says
    why it does not count as one of the node, and gives a command that removes only that route. If another
    route has the same destination and metric, no command is sure to do that, so there is none.
  * A crash of 0.71 or older on such an interface leaves routes without the number. Remove them once by hand.
    See [UPGRADING.md](UPGRADING.md).
  * A policy rule of another program at a priority that the node uses now gives a warning.
    A start or stop no longer deletes such a rule if it has another firewall mark than the node's own.

* **linux:** A program that hangs while the node sets routes, addresses, firewall rules or DNS is
  stopped after a time limit, and the node tries again later. Before, such a program stopped the node's
  handling of routes and DNS for good. While these programs run, other work of the node goes on.
* **linux:** Programs are now taken only from absolute directories in `PATH`, as in Go.

* **linux:** A program that hangs while the node sets routes, addresses, firewall rules or DNS is
  stopped after a time limit, and the node tries again later. If the first routes of a node cannot go in,
  its start fails. Before, such a program stopped the node's handling of routes and DNS for good. While
  these programs run, other work of the node goes on, except on a runtime with a single thread.
* **linux:** Programs are now taken only from absolute directories in `PATH`, as in Go.
* **linux:** After one of these programs hung, it has 5 seconds for all that is left of the same change.
  So a change of many routes ends soon. The other programs go on. If the node cannot clean up when it
  stops, it says in the log what stays on the host.
* **linux:** A program that was stopped can have made its change all the same. The node now checks or
  repeats such a change instead of taking it for undone.

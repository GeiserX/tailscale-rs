* **linux:** On a kernel without policy routing, a node in TUN mode now takes over the routes that a crash
  left in the table `main` on a persistent TUN interface. Before, they stayed until somebody removed them.
  * The node marks its routes in `main` with the protocol number 82, as it does in table 52. A stop deletes
    only routes with this number. A route of somebody else on the same interface stays, also with the same
    destination and another metric. A route with the same destination and metric as one that the node needs
    is replaced, as before.
  * **Before you upgrade:** version 0.74 and older set no number in `main`. If such a version crashed, the
    first start of this one can log a warning for each route that is left. If one command removes only that
    route, the warning has it. Use it only before the node starts, or while it is stopped. The node starts
    all the same.
  * The `ip` program of BusyBox does not show the number. With it, old routes in `main` stay as before.
  * If a crashed node used an exit node on such a kernel, the host stays off the network, and the next node
    cannot reach its control server. The start now logs an error that says so. It names the routes, with
    a command for each one where that is safe.
  * `ts_host_net::check_old_exit_routes` is new. It does this check.
* **linux:** If IPv6 comes up late on the TUN interface after a crash, and the IPv6 policy rules cannot be
  set, the node now tries again also when it has no IPv6 route itself. It does so if IPv6 routes of the crashed
  node are left on the interface, or if the node cannot tell. The error says why the rules are missing. It no
  longer says which way the IPv6 traffic goes, because that is not known then.

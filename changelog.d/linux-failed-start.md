* **linux:** A node on a persistent TUN interface crashed while it used an exit node, and the next start failed.
  The stop of that start then let the traffic of the host out directly, without the exit node. This no longer
  happens: after a start that fails, the routes and policy rules of the crashed node stay.
  * **Before you upgrade:** the host now stays off the network after such a failed start, until a start works.
    This is on purpose, and the log says so. If the node is sure whose routes these are, the log also says how
    to go online without the exit node. If not, see "A start that fails after a crash" in `docs/caveats.md`.
  * On a kernel without policy routing, a node with an exit node no longer starts if it cannot read the main
    route table. It could not tell which routes were there before.
  * New: `HostNet::address_was_there` and `AsyncTunTransport::had_address`, for a program that uses the host
    networking directly.
  * An error of a start no longer says that traffic goes around the exit node if the node has not looked.

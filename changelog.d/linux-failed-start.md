* **linux:** A node on a persistent TUN interface crashed while it used an exit node, and the next start failed.
  The stop of that start then let the traffic of the host out directly, without the exit node. This no longer
  happens: a start that fails takes out only what it added itself.
  * **Before you upgrade:** the host now stays off the network after such a failed start, until a start works.
    This is on purpose. The log says so, and gives a command that puts the host online without the exit node.
  * An error of a start no longer says that traffic goes around the exit node if the node has not looked.

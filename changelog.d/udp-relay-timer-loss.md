* **forwarder:** The relay for subnet routes and exit traffic no longer loses a UDP datagram that
  arrives when its idle timer fires. The timer fires for the first time when a port opens, so the
  first datagram of a flow was the most likely one to be lost. `Forwarder::all_ports` could lose the
  packet that opens a port in the same way.
* **forwarder:** A UDP flow goes on after a datagram that the destination refused. Before, the client got
  no more replies on that flow, also when the destination answered later.

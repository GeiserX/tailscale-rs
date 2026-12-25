* **dataplane (breaking):** The memory for packets that a node has received and not yet handled now has a
  limit. While it is reached, the node does not read on from the socket or the relay. If one application
  does not take its packets, the node drops only the packets for that one, and the other traffic goes on.
  The queue to an overlay transport has a new type. UPGRADING.md has what to change.

* **magicsock:** A STUN request sent while the socket is being replaced no longer ignores its
  reply. Before, the node could miss its public address until the next STUN round.

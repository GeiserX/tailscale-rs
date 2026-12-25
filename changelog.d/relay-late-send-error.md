* **magicsock:** When a send through a peer relay fails late and the relay has answered in the
  meantime, the path stays in use. Before, the old error moved the peer to DERP until the relay
  answered again.

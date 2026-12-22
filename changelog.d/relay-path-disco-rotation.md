* **magicsock:** A peer that changes its disco key keeps its peer relay path, as in Go. Packets go to
  the relay and over DERP until a relayed pong confirms the path again, instead of over DERP alone
  until a new relay endpoint is allocated. A direct path that carried the packets before the change
  still does so after it.

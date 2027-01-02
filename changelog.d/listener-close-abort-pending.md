* **netstack:** Closing a TCP listener now resets (`RST`) queued and half-open connections that were
  never accepted instead of gracefully closing them. Before, a peer whose handshake was still in
  flight when the listener closed could hang with neither data nor EOF. Connections that were
  already accepted before the listener closed stay open.

* **dns:** With an exit node in use and LAN access on, a DNS server on the local network is asked outside the
  tunnel. Such a question no longer follows the host to another network. It is held to the address and the
  interface that the host uses for the server. This is so for UDP, TCP and HTTPS. If the routes lead out of
  another interface, the node does not ask the server. Go follows the routes of the host there.
  If you select an exit node while a question to such a server is under way, that question now ends. A kept
  HTTPS connection from before is not used again.

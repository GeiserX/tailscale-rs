* **direct:** The first connection to a peer now comes up over a direct path when the relay does not work.
  Before, a node looked for a direct path only after it had sent data, and the handshake before that went
  only through the relay. A node whose relay is blocked, broken or not connected yet could not reach a new
  peer at all, although both had an address that works.
  * A packet that waits for a handshake now starts the search, and so does the answer to a handshake.
  * A connection that stays idle while its direct path goes away comes back in the same way. Before, a node
    without any relay did not find a new path for it.
  * Keepalives alone still start no search for a peer that is away.

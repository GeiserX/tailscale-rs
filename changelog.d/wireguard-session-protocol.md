* **device:** `PeerState` on the IPN bus has the new field `protocol`: `SessionProtocol::WireGuardV1`, or
  `WireGuardV1PqHybridV1` if the handshake of the session was a hybrid post-quantum one. It is what the
  two nodes negotiated, and `None` without a session. The C, Python and Elixir bindings have it as
  `"wg-v1"` or `"wg-v1-ts-pqh-v1"`, the names Go uses.
* **tunnel:** The hook of `Endpoint::set_session_state_hook` gets a `PeerSessionInfo`, with the state, the
  node key and whether the session is hybrid, instead of a `PeerWireGuardState`.
* **device:** `StatusNode` has the new fields `protocol` and `last_protocol`: the protocol of the current
  WireGuard session with a peer, and of the last one, which stays after the session ends. `last_protocol`
  belongs to the node key: it is forgotten when no peer in the network map has that key any more. The
  bindings and the LocalAPI status (`Protocol`, `LastProtocol`) have them too.

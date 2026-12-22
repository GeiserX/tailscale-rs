* **device,tunnel:** `Device::engine_status` gives what Go sends as `ipn.EngineStatus`: bytes
  received and sent, the peers a WireGuard handshake completed with, and the number of live DERP
  connections. `StatusNode` and the LocalAPI `/status` body have the same counts per peer
  (`rx_bytes`, `tx_bytes`, `last_handshake`) and `in_engine`. The numbers follow wireguard-go: they
  start again when a peer is removed, changes its node key, or gets no new keys for 540 s. After that
  time the tunnel also drops the peer's expired keys and queued packets. When two peers have one node
  key, only the one that has the tunnel gets the counts, and the `/status` body lists that one.
  **Breaking:** a `StatusNode` literal must add the four fields, and a `match` on `ts_tunnel::Event`
  needs a wildcard arm.

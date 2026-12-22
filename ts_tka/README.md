# ts_tka

Tailnet Lock (TKA — Tailnet Key Authority) signature-chain verification, mirroring Go Tailscale's
`tka` package. The verification path has: BLAKE2s-256 AUM hashing, a CTAP2
canonical CBOR encoder for byte-exact signing digests, the AUM/Key/NodeKeySignature wire types, and
`Authority::node_key_authorized` (the check that a peer's node key is trusted under the current
tailnet-lock state).

It also builds and signs updates: a genesis for a new lock, adding and removing keys (`UpdateBuilder`),
node-key signatures, and pre-signed auth keys. This crate does no network I/O; `ts_control` and
`ts_runtime` exchange the updates with control.

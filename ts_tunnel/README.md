A secure packet tunnel over UDP.

This crate implements _part_ of [WireGuard](https://www.wireguard.com/), specifically the handshake cryptography and
general session lifecycle of an endpoint communicating to multiple peers.

DO NOT USE THIS CRATE if you are looking for a complete WireGuard implementation. This is a building block that lacks
several of WireGuard's security properties and features, which _you_ must provide. If you're looking for a
complete implementation, please consult [the WireGuard website](https://www.wireguard.com) for up-to-date documentation
on available implementations and how to use them.

## Sans I/O

This crate is implemented in the [Sans I/O](https://sans-io.readthedocs.io/) style: an `Endpoint` can process packets
that are provided to it, but it does not juggle network sockets or perform any I/O itself. The caller feeds packet bytes
into an `Endpoint`, and gets back a set of actions that it should perform (e.g. deliver decrypted packets to the local
system, transmit encrypted packets to a peer, schedule a timeout callback).

This separation decouples the protocol's state machine from the minutia of performing I/O, and allows the caller to
select the appropriate I/O strategy for their needs (e.g. std::thread, tokio, embassy, pcap replay, in-memory unit
tests).

## Security limitations

This crate has not yet been subjected to a code audit by expert cryptography engineers. Conservatively, assume that
there could be a critical security hole that exposes your traffic to attackers.

As stated above, this crate by itself is NOT a complete implementation of WireGuard, and should not be used as one.

In particular, this crate operates on packets with no awareness of IP protocols. Packets are opaque byte sequences to
be encrypted/decrypted/queued/dropped as specified by the session and handshake state machines. This means that this
crate does not implement aspects of WireGuard that requires awareness of IP addressing. These aspects must be provided
by the caller to be a complete implementation of the protocol:

### Cryptokey routing

A complete WireGuard implementation enforces a 1:1 association between an IP address and a peer's cryptographic
identity: received packets must be sourced from an allowed IP of the sending peer, and transmitted packets are
automatically routed to the correct peer based on destination IP.

This crate does _not_ enforce this unique association. The caller tags packets to be sent with the destination peer ID,
and received packets are similarly tagged with the originating peer ID. It is up to the caller to select the correct
peer when sending, and to validate the source IP when receiving.

### Underlay addressing & roaming

A complete WireGuard implementation tracks the underlay IP address for each peer, so that it knows where on the internet
to send handshakes and encapsulated packets. Additionally, it allows the peer to roam to a new address mid-session, by
remembering the last endpoint address from which a valid message was received, and transmitting future packets to that
address.

This crate does not deal with underlay networking in any way. Wire messages to be sent are tagged by destination peer
ID, and it is up to the caller to track endpoint location and deliver the packet appropriately. This is a useful
separation of concerns for Tailscale, since we provide more complex underlay network routing with additional features
(e.g. path discovery with NAT traversal, fallback relaying through DERP) that should be kept separate from the core
cryptographic state machines.

## Hybrid post-quantum handshake

`PeerConfig::hybrid` selects Tailscale's hybrid handshake (`Noise_IKhfs+psk2_25519+MLKEM768`,
Tailscale v1.106) for a peer: an ephemeral ML-KEM-768 exchange on top of the X25519 handshake,
byte-compatible with wireguard-go. Both peers must agree, since a handshake of the other kind is
dropped without fallback. It is off by default. Go tailscaled uses it with a peer that advertises
capability version 152 or later, unless control gives that peer the `disable-hybrid-handshakes`
node capability. `geiserx_ts_runtime` applies the same rule, but only once it declares 152 or later
itself, because the peer reads that declaration too. See `docs/CRYPTOGRAPHY.md` §2.1.1.

## Transport AEAD backend

The optional `ring-aead` Cargo feature selects ring 0.17's accelerated
`CHACHA20_POLY1305` for transport-data sessions. Handshake and cookie AEAD stay
RustCrypto. Nonces, empty associated data, ciphertext/tag placement, padding,
and replay/counter rules are identical. Packet bodies are sealed/opened in
place; ring uses the existing contiguous ciphertext plus tag on receive. Each
ring key is boxed once at session setup (one allocation per direction) to avoid
inflating inline peer state; no key allocation happens on the packet path.
Failed opens never commit replay state or return a packet, and the ring path
explicitly wipes its failed-open buffer.

This feature is **opt-in** because ring's opaque `LessSafeKey` has no public
zeroization API or zeroize-on-drop guarantee. Unlike the RustCrypto backend,
its internal session key can remain in freed memory after expiry or peer
removal. Raw key derivation buffers, the derived session-key pair, and cipher
constructor inputs are still zeroized with either backend; that does not wipe
ring's private copy. No unsafe access to ring internals is attempted.
Use `--no-default-features` for the RustCrypto path, or `--features ring-aead`
when building this crate. The workspace exit-node example can enable it with
`--features ring-aead` (forwarded through `ts_runtime`).

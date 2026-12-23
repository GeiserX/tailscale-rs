# Security Policy

This is a pure-Rust, work-in-progress reimplementation of the Tailscale `tsnet` node. It is shared
in the open out of a belief in open source, but it is **experimental software**. This document is an
honest account of its current security posture so that anyone considering routing real traffic
through it can make an informed decision.

> [!CAUTION]
> All code linked against this library must set `TS_RS_EXPERIMENT=this_is_unstable_software` before
> the process starts. That gate exists *because* of the limitations below — most importantly the
> unaudited cryptography. **Do not remove the gate to make a build look production-ready.** It is
> meant to stay until an independent audit lands and any resulting fixes ship.

## Trust boundary

```mermaid
flowchart LR
    subgraph Embedder["Embedding application (your responsibility)"]
        State["State dir<br/>auth keys · WG private keys · ACME account keys<br/>(plaintext on disk)"]
    end

    subgraph Lib["tailscale-rs (this fork)"]
        CtrlNoise["Control plane (TS2021 Noise)<br/>hand-implemented"]
        DataNoise["Data plane (WireGuard Noise_IKpsk2)<br/>hand-implemented"]
        Acme["ACME / JWS (RFC 8555)<br/>hand-implemented"]
        TKA["Tailnet Lock verify<br/>wired, ENFORCING on a verified chain"]
        Dialer["RealDialer chokepoint<br/>fail-closed"]
    end

    Control["Control plane<br/>(Tailscale or self-hosted)"]
    Peers["Tailnet peers"]
    Upstream["Upstream proxy / Internet"]

    State --> Lib
    CtrlNoise <--> Control
    DataNoise <--> Peers
    Acme <--> Control
    TKA -. "drops forge-injected<br/>peer keys" .-> Control
    Dialer --> Upstream
```

The control plane is trusted today to *enable* Tailnet Lock. Once a verified lock has been synced, the
client rejects peer node-keys that lack a signature from a key in the cryptographically verified chain —
so a malicious or compromised control plane **cannot** forge a trusted key to admit an unauthorized
peer, and it cannot turn a verified lock off either: as in Go, the lock goes off only for a
disablement secret the chain verifies (see below).

## Unaudited cryptography

This fork hand-implements its cryptographic protocols and **has not undergone an independent
cryptographic or security audit**. The hand-rolled surfaces include:

- **WireGuard data-plane handshake** — `Noise_IKpsk2` (`ts_tunnel/src/handshake.rs`).
- **Control-plane handshake** — the TS2021 control Noise.
- **ACME / JWS** — RFC 8555 certificate issuance and JWS signing (`ts_control/src/acme.rs`).
- **Exit dialer** — a hand-rolled SOCKS5 (RFC 1928/1929) and HTTP `CONNECT` client (zero extra
  dependencies, to keep the egress path `ring`-only and musl-clean).
- **Tailnet Lock (TKA) CBOR** — the CTAP2-canonical CBOR encoding in `ts_tka` is checked against
  Go-produced test vectors: `tka_cbor_matches_go_golden`, `aum_serialize_matches_go_test_serialization_vectors`
  and `disablement_value_matches_go_golden` (`ts_tka/src/lib.rs:3605`, `:3778`, `:4672`) read the
  golden files under `tests/vectors/`. Like the rest of this list, it has not been independently
  audited.

Conservatively, assume there could be a critical flaw in any of these paths. Do not rely on this
library for data privacy until the audit is complete.

## Tailnet Lock (TKA) status

Per-peer key-signature verification is **wired, unit-tested, and actively enforcing** at the
peer-trust chokepoint (`ts_runtime`'s `peer_tracker`), matching Go's `tkaFilterNetmapLocked`. Once a
verified lock `Authority` has been synced from control, the chokepoint fails **closed**: a peer
presenting a missing or unauthorized `key_signature` is **dropped** at the peer-db upsert path —
neither is admitted into the peer database. With no lock synced, every peer is admitted (identical to
Go's `b.tka == nil` early return / pre-TKA behavior). A verified chain is the profile's own store. With
a configured profile directory (`netmap_cache_dir`), a stored chain that verifies is re-opened and
enforced at start-up, before any cached or live netmap. Without one, the chain lives in memory only,
and a new runtime holds no chain until a sync verifies one again. A configured directory that
the runtime cannot create, vet as private to this user (not a link, no group or other permission
bits) or lock is treated the same way: the runtime starts with a warning, an empty in-memory chain
and no netmap cache, and does not read the chain stored there. In each of these cases, a live map
that reports the lock on waits for its sync (see below). The chain changes only when a
sync verifies a newer chain and the store commits it. An absent genesis or a failed sync leaves it in
force. Control reporting the lock off clears it only for a disablement the chain verifies: the runtime
fetches control's disablement secret and checks it against the chain's disablement values (Go
`tailnet-lock.go:384-414`, `ValidDisablement`), and then removes the stored chain. A secret that does
not verify leaves the chain in force, and the check is asked again at most once a minute.

A stored chain that does not read or verify at start-up is not enforced, and it is not removed.
Cached peers are withheld until a sync verifies a chain. A live map that reports the lock on waits
for that sync (see below).

**A map that turns the lock on waits for its sync.** Go runs `tkaSyncIfNeeded` before
`tkaFilterNetmapLocked` on the same netmap (`ipn/ipnlocal/local.go:2107`, `:2131`), so the map that
turns the lock on is filtered by the chain its sync bootstraps. Here the sync runs off the map
stream, so the stream keeps reading frames and keep-alives while it runs. Instead, while control
reports the lock on and no chain is in force, the control runner holds the maps it would hand to the
peer tracker until that sync ends. A chain the sync commits is in force before the held maps are installed, so no peer
it does not sign is installed. This covers a start with no stored chain, an unusable profile
directory, a stored chain that does not verify, and a restart in the middle of a lock change: a
verified disablement removed chain H from disk while control already reported a new lock H2, and
the process restarted before H2 committed.

If the bootstrap of that sync fails (control's bootstrap endpoint does not answer, or the genesis
does not verify) or control returns no genesis, the held maps are installed with no check. This
matches Go: `b.tka` stays nil and
`tkaFilterNetmapLocked` admits every peer (`ipn/ipnlocal/tailnet-lock.go:189-197`). Every map held
for such a failed sync goes out then, even one whose lock status starts the sync again: the retry
checks only the maps that arrive while it runs, which wait for it. If the bootstrap verifies and a
later step of the same sync fails (the offer round trip, or AUMs that do not verify), the genesis
chain is committed and filters the held maps. Go does the same: it sets `b.tka` to the genesis
chain (`tailnet-lock.go:578`) before `tkaSyncLocked` runs (`:423-426`), logs that step's error and
filters the map with the genesis chain. A later map whose head differs from the genesis starts the
sync again and is filtered by the genesis chain meanwhile; one at the genesis head starts none, as
Go syncs only when the heads differ (`:423`). With
no chain held, control is trusted to turn the lock on, so keeping the peers out after a failed sync
would cost connectivity and stop no attack: a control plane that wants a peer admitted can report the
lock off instead. Each round trip of the sync times out after 30 seconds, and a map waits for one
sync at most. The timeouts bound the round trips, not the whole wait: a sync that commits a chain then writes it to the profile directory and
removes the netmap cache before the held maps go out, so slow disk I/O there makes the maps wait
longer. Until the first netmap is installed, the peer lookups that wait for it wait for that sync
too, its disk writes included. All of a held map waits, its packet filter and a withdrawn cache
grant included, as Go applies both after the sync (`setNetMapLocked` and `updateFilterLocked`,
`ipn/ipnlocal/local.go:2138-2139`). While it holds maps, the runner merges each into the one held
before it, as Go's status queue keeps only the newer of two netmaps (`canSkipStatus`), so a long
sync holds one peer set, not one per frame. A held map keeps its own map's node key for the
engine's key switch, and a merge keeps the later one. The switch runs only after the bus has taken
both halves of a map. A logout drops the maps held for its session.

Installing a freshly-synced authority also **re-filters the peers already in the peer database**,
not just the ones a later netmap brings. With a chain already in force, a map whose lock head is
newer is filtered by that chain while the newer chain syncs; Go holds that map until its sync ends.
The second pass then applies the newer chain to the peers installed meanwhile.

A map that only changes the endpoints, home DERP region, online state or last-seen time of peers
the tracker already judged is installed without running the filter again, as Go's incremental path
applies node mutations without `tkaFilterNetmapLocked` (`ipn/ipnlocal/local.go:2565`). None of
those fields enters a verdict, and a peer the lock kept out stays out. Any other map, a new
authority, a change of control's clock, a key that expired since the last whole pass, and a timer
or clock pass that changed the installed peers send the next map through the whole filter.

With the same authority, a timer or clock pass judges only installed rows, as Go's
`handleNetmapExpiry` does (`ipn/ipnlocal/local.go:2255-2270`). A pass that sees a new
authority before its notification arrives applies the change to the whole retained map
(`ipn/ipnlocal/local.go:2106-2131`), replacing peers in one snapshot. A whole admission
made while control's clock reads before the expiry pass's hardcoded epoch (2023-01-10; such a
pass flags nothing), or whose next expiry is the clock-skew floor and not a real expiry, grants
no in-place eligibility: the next map is admitted whole.

The authority only ever reaches the enforcement path **after** `VerifiedAumChain::verify` — a
cryptographically verified AUM chain. Enforcement never engages on an unverified chain; the verified
authority is delivered from the control runner to the peer tracker over an internal watch channel.
**Self is structurally never filtered** — the self node never enters the peer database, so a node
cannot lock itself out of its own netmap via this path.

**Threat model.** Control is trusted to *enable* the lock. A malicious or compromised control plane
**cannot** forge a trusted key, and it cannot downgrade a verified lock to admit-all. A peer that it
adds needs a signature from a key in the cryptographically verified chain, with the one exception
below. Three things to know:

- **A disablement needs control's secret.** A node whose tailnet turned the lock off keeps enforcing
  its last verified chain until control sends a disablement secret that chain verifies. That is the
  fail-closed direction: a connectivity cost, not a trust gap.
- **A rotated key is dropped.** As in Go (`rotationTracker`), a peer whose key was rotated away is
  dropped even if the old signature still validates (`ts_runtime/src/peer_tracker/mod.rs`,
  `RotationTracker`). This stops a clone or a replay.
- **A peer that control marks `UnsignedPeerAPIOnly` needs no signature.** This is how Tailscale's
  Funnel ingress nodes get in, and Go has the same exception.

With that mark, a malicious control plane **can** do this to a node with the lock on:

- Add a peer of its own to the tailnet of this node, with a name and tailnet addresses that it
  chooses. That can be the name or the address of a peer that was there before.
- Let that peer open the peerAPI on this node's IPv4 address, unless shields are up. The peerAPI
  greets it. If control also grants it `https://tailscale.com/cap/ingress`, it can send connections
  to the ports on which this node listens for Funnel. They look like connections from the internet.
- Get what this node itself sends to such a name or address, and answer it. If the address belonged to
  another peer, the new peer can also go on with TCP connections that are open. The lock does not
  protect these. Use TLS or SSH, or another protocol that checks who answers.

It **cannot** let the peer open anything else to this node, or through it, whatever the packet filter
says. As from every other peer, the dataplane still lets in TCP packets that open no connection, and
answers Tailscale's own ping. The mark is installed in the same step as the peer. The peerAPI refuses
the peer files and DNS. It does so for each address that the peer used, until up to 15 minutes after
the last packet from it, so it does not help control to move the address to another peer in the middle
of a connection.

The peer gets no routes but the addresses that control gives it. This node does not check that these
are single addresses. If this node accepts subnet routes, control can give the peer a whole
range, and what this node sends to that range goes to the peer. A default route counts only if the peer
is the exit node that this node selected.

## peerAPI capability checks

Being a member of the tailnet is not enough to use the peerAPI. As in Go:

- **Taildrop** accepts a file from an untagged node of the same user as this untagged node, or from a
  peer that the packet filter grants `https://tailscale.com/cap/file-send`.
- **Funnel ingress** accepts a connection only from a peer that the packet filter grants
  `https://tailscale.com/cap/ingress`.

For these two services, any other peer gets `403`. When no packet filter or grant is available, no peer has a capability:
Funnel ingress is refused then, and Taildrop accepts files only from the same user's untagged nodes
(`ts_runtime/src/peerapi.rs`).

## At-rest key handling is the embedder's responsibility

Auth keys, WireGuard private keys, and ACME account keys are persisted **without at-rest
encryption**. The library does not protect this material on disk. In memory, the private-key types of
`ts_keys` wipe their bytes when they are dropped. Do not count on that for auth keys, ACME account keys
or other copies.
Securing the state directory (filesystem permissions, full-disk or directory encryption, restricting
access to the running user) is the **embedding application's** responsibility.

## Anti-leak posture (the strong part)

The design invariant this fork is built around — **the origin IP never leaks and egress is
fail-closed** — is enforced both structurally and in CI:

- The `RealDialer` trait in `ts_forwarder` is the single anti-leak chokepoint. The default
  `DirectDialer` structurally refuses exit egress, so the real origin IP cannot leak by accident; the
  proxy dialer is selected only when exit egress is explicitly enabled and a proxy is configured.
- Any proxy connect/handshake failure **drops the flow** — there is never a fallback to a direct
  host-IP dial. UDP and IPv6 over the proxy fail closed. An SSRF guard rejects forbidden exit
  destinations (loopback / link-local / unspecified), and proxy credentials are redacted from `Debug`
  output.
- A node with `forward_exit_egress` and no proxy sends exit traffic from the host's own addresses,
  IPv4 and IPv6. IPv6 exit traffic goes to `2000::/3` and to NAT64 addresses (`64:ff9b::/96`) only,
  and never to a network that the host is attached to, except to the host's own public address there.
- IPv6 addresses that hold an IPv4 address: for exit traffic, NAT64 and 6to4 (`2002::/16`) addresses
  are judged by the IPv4 address inside, and Teredo (`2001::/32`) is refused. `::ffff:0:0/96` and
  `::/96` (apart from `::1`) are refused for every route. A NAT64 gateway with a prefix of its own
  looks like any other network, so its addresses are not judged by the IPv4 address inside.
- A 4via6 address is reached through an advertised 4via6 route only. A wider IPv6 route that covers it,
  such as `fd00::/8`, does not open it.
- The `checks` crate runs in CI and statically guards these invariants: `forwarder_egress`,
  `funnel_fail_closed`, `portmapper_lan_only`, `ssh_isolation`, and lint enablement.
  `forwarder_egress` reads the source text of the forwarder and finds a socket that is opened outside
  the few functions meant for it. It stops a mistake, not somebody who hides a call. The node's own
  DNS forwarding can use an IPv6 server in the tailnet in TUN mode, and any IPv6 server with
  `enable_ipv6`.

## Reporting a Vulnerability

If you believe you have found a security vulnerability, please report it privately rather than
opening a public issue:

- Open a **private GitHub Security Advisory** at
  <https://github.com/GeiserX/tailscale-rs/security/advisories/new>
  (or via the repository's `Security` tab → `Report a vulnerability`).

Please include a description of the issue, the affected component(s), and steps to reproduce if
possible. We will acknowledge the report and work with you on a coordinated disclosure timeline.

## Not affiliated with Tailscale Inc.

This is an independent fork. "Tailscale" is a trademark of Tailscale Inc. This project is not
endorsed by, sponsored by, or affiliated with Tailscale Inc. WireGuard is a registered trademark of
Jason A. Donenfeld.

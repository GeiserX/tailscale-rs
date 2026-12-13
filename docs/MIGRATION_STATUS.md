# tsnet → Rust migration: what's left

A complete status of the pure-Rust Tailscale engine (`tailscale` facade + 45 `ts_*` crates) versus
Go `tsnet`/`tailscaled` v1.100.0, re-measured against v1.102.4 (where `CurrentCapabilityVersion` is
142, `tailcfg/tailcfg.go:192`) on 2026-10-14. This is the orienting map for "what remains"; the live backlog is
the beads (`bd list --status open`, prefix `tsr-`) — every open bead is cross-referenced below.

> **Bottom line.** The core path is **production-complete**: a node registers over TS2021-Noise,
> long-polls the netmap (zstd-framed), brings up MagicSock/disco/DERP + the WireGuard tunnel and the
> userspace netstack, runs MagicDNS, enforces the packet filter and Tailnet Lock, serves Taildrop /
> Serve / SSH / Funnel, and recovers from key expiry on its own. It does not yet recover from link
> changes on its own: the link monitor is off by default (`src/config.rs:719`) and, when on, runs a
> backend that never emits an event (`ts_runtime/src/lib.rs:426-433`), so a network change needs a
> manual `Device::rebind`. What remains is
> **edge-clustered**: the app-connector data path is genuinely absent, UPnP-IGD port mapping is missing,
> and the rest is a set of partial subsystems with named hardening/parity gaps plus a tail of small surface polish. None
> of it blocks the engine's mission (embed a Tailscale node + the residential-proxy exit path).

*Last updated: 2026-06-16. Engine at v0.41.0 (crates.io). Beads: 35 open + 2 in-progress under the P0
epic `tsr-am9`.* *Stale claims corrected in place on 2026-10-14. The current gap list and the open
backlog are in [PARITY_ROADMAP.md](PARITY_ROADMAP.md#gap-audit-and-open-backlog-at-wind-down-2026-10-14).*

---

## 1. Subsystem completeness

Verdict legend: **PRESENT** = works, no material gap · **PARTIAL** = works with named gaps · **ABSENT**
= not implemented.

| Subsystem | Verdict | Notes | Open beads |
|---|---|---|---|
| Control protocol (register/auth, map-poll, Noise/TS2021, zstd, capver) | **PARTIAL** | + auto-reauth on key expiry, NeedsMachineAuth-transient, zstd map responses, Container/Env hostinfo — all shipped this cycle. Complete on an unlocked tailnet. On a locked tailnet the node never sends its own `NodeKeySignature` (2026-10-14 rows C1 to C3), and several MapResponse and PingRequest fields are parsed but not acted on (rows C9 to C14) | parity polish: `tsr-84mh`, `tsr-cbw4`, `tsr-ajyc`. Rows C1 to C3 and C9 to C14 have no bead |
| MagicSock / disco / direct paths | **PARTIAL** | STUN/DERP/CallMeMaybe/ping-pong/best-addr work; peer-relay receiving side present (disco 0x04–0x09 codecs, bind handshake, Geneve data path for a relay a peer allocated); the relay **client** side that discovers relay servers and allocates one is absent (2026-10-14 row M18); **portmapper: NAT-PMP and PCP present** (`ts_portmapper` + `ts_runtime::portmap`; UPnP-IGD absent), relay **serving** absent | `tsr-x4yg` (portmapper; UPnP is phase 2), `tsr-a9x4` (peer relays), `tsr-dsjq` (full netcheck), `tsr-7s3` (ping cadence), `tsr-qc3o` (NoPath demand-ping), `tsr-51o6` (flaky test) |
| WireGuard tunnel | **PARTIAL** | initiator path complete (handshake/session/rekey/replay/cookie-consume); responder cookie issuance missing | `tsr-rl3n` (responder cookie + IsUnderLoad), `tsr-qn2` (MTU-aware padding) |
| Netstack (userspace TCP/IP + TUN) | **PARTIAL** | TCP/UDP both modes; needs egress backpressure + icmp-echo | `tsr-fqus` (ingress bounded since #587 at 4096 packets and 4096×MTU bytes, `ts_runtime/src/netstack_actor.rs:49-64`; egress still unbounded, `ts_runtime/src/dataplane.rs:115`, `:141`), `tsr-rsu` (auto-icmp-echo), `tsr-4pp` (per-session sharding) |
| MagicDNS | **PARTIAL** | responder + plain-UDP upstream + recursive (TUN) work; encrypted upstream dropped | `tsr-3l78` (DoH/DoT upstream), `tsr-i2w` (exit-node DoH authoritative-vs-forward) |
| Packet filter | **PARTIAL** | Go's 512-entry flow cache is ported (`ts_dataplane/src/flowtrack.rs:31-35`) and IPv6 fragments are handled (`ts_dataplane/src/lib.rs:122-215`). Open: `cap:` rules never match, jailed peers get the ordinary ACL, TSMP ping gets no pong | `tsr-ohp` and `tsr-4obf` are closed in the tree (commits `bebe07f`, `3da1d5c`, `e7e4759`) and still open as beads |
| Tailnet Lock (TKA) | **PARTIAL** | **actively enforcing, fail-closed**; init/sign/disable/status + `tka_log` shipped; add/remove/local-disable designed-not-built | add/remove/log/local-disable = ENGINE_ASKS #25/#27 (see §4); hardening (disablement-secret verify) tracked under `tsr-am9`; rotation-obsolete dropping shipped (`ts_runtime/src/peer_tracker/mod.rs:421-453`, commit `c145ddf`) |
| Taildrop / PeerAPI | **PARTIAL** | full send/receive data path works | `tsr-dlzn` (cap enforcement membership-only), `tsr-cvh` (resume hash-exchange + header gaps) |
| Serve / Funnel | **PARTIAL** | all handlers (Path/Redirect/Proxy/Text/TcpForward) + funnel client leg ship | `tsr-0xn` closed by `50611ab` (ServeConfig stored in Go's `ipn.ServeConfig` shape; deliberate refusals listed at `ts_control/src/serve/ipn.rs:386-394`), `tsr-am9.11` (Funnel public relay leg — externally blocked) |
| SSH server | **PARTIAL** | login-shell PTY and policy-driven session recording work | `tsr-v5gw` (no exec/SFTP/port-forward; userLogin principals), `tsr-0h2` (check-mode HoldAndDelegate) |
| Exit nodes / subnet routes (using and being) | **PARTIAL** | accept-routes + exit-node + `suggest_exit_node` shipped. Being one ships too: `advertise_routes`, `advertise_exit_node`, `forward_exit_egress`, `exit_proxy` (`src/config.rs:109`, `:118`, `:155`, `:174`) and runtime setters (`src/lib.rs:1574`, `:1592`), served by `ts_forwarder`. The forwarder answers a dead backend with FIN instead of RST and relays no ICMP echo (2026-10-14 rows N1, N4) | rows N1 and N4 have no bead |
| netmon / link-change | **PARTIAL** | supervisor + debouncer + rebind/re-probe (slice a) shipped; OS event sources pending | `tsr-7wrn` (Linux netlink), `tsr-cnlh` (macOS PF_ROUTE) |
| App-connector / 4via6 | **ABSENT** | `advertise_app_connector = true` rejected before connecting; no classic or conn25 data path (clients cannot reach conn25 apps, as in Go `tsnet`) | `tsr-o7m8` |
| ACME / cert | **PARTIAL** | full issuance works, but nothing renews: each TLS listener holds the one certificate it got at start (2026-10-14 row R1) | `tsr-pyc9` (no cert cache → re-issues, rate-limit risk); renewal has no bead |

```mermaid
graph TD
    EPIC[tsr-am9 P0: full tsnet parity]
    EPIC --> P1[P1 on 2026-10-14: tsr-0hd2]
    EPIC --> ABS[ABSENT subsystems]
    EPIC --> PART[PARTIAL — hardening + parity gaps]
    ABS --> X4[tsr-x4yg portmapper]
    ABS --> O7[tsr-o7m8 app-connector / 4via6]
    PART --> A9[tsr-a9x4 peer relays: client side absent]
    PART --> NETMON[tsr-7wrn / tsr-cnlh netmon OS backends]
    PART --> DOS[tsr-fqus netstack egress backpressure]
    PART --> TKA[ENGINE_ASKS 25/27 TKA verbs]
    PART --> TAIL[~20 P3 polish beads]
```

---

## 2. Intentional supersets — NOT migration gaps

These are deliberate, CI-enforced (the `checks` crate) fork choices. Do **not** file them as missing
parity — several are *stricter* or *additive* versus Go.

- **IPv4-only tailnet/egress** — enforced by `checks` (`ipv4_only_forwarder`, `ipv4_only_host_net`),
  `SECURITY.md`. (This is why `tsr-4obf` IPv6-frag handling is "moot while IPv4-only".)
- **Fail-closed egress** — the `RealDialer` chokepoint never falls back to a host-IP dial; any
  proxy/exit failure drops the flow. `DirectDialer` structurally refuses exit egress.
- **Ring-clean / pure-Rust crypto** (stricter than "ring-only" — no aws-lc/openssl on the default
  graph; `ssh` feature is the only aws-lc path) — keeps the egress/proxy daemon musl-static.
- **Exit-node residential-proxy egress** — a capability Go `tsnet` does **not** have: an exit node can
  egress forwarded traffic through an upstream residential proxy (SOCKS5 / HTTP CONNECT, zero new
  deps). Documented in `AGENTS.md` as "beyond strict tsnet parity".

---

## 3. Public API surface (Device / facade vs tsnet)

The `Device` facade is a **near-complete tsnet superset**. It covers all of `tsnet.Server`'s
lifecycle/dial/listen surface and most of `LocalClient` (Status/WhoIs/cert/serve/funnel/prefs-edit/
ping/netcheck/DNS/TKA), plus extras Go has no equivalent for (typed accessors instead of a LocalAPI
socket; exit-node proxy egress; `new_with_secret`; `re_stun`; `suggest_exit_node`).

**Missing or partial surface** (each maps to a bead):

| Go tsnet / LocalClient | Fork status | Bead |
|---|---|---|
| Serve stored-state runtime + accept-loop; `ServeConfig` wire-compat | PARTIAL (handlers ship; stored in Go's wire shape since `50611ab`, with deliberate refusals at `ts_control/src/serve/ipn.rs:386-394`) | `tsr-0xn` (closed) |
| `Server.Loopback` HTTP-proxy half + SOCKS5 UDP ASSOCIATE + LocalAPI-over-HTTP | PARTIAL (the `tsnet::Server` facade serves a second credential and a status-only LocalAPI, `src/tsnet.rs:469`, `:1577-1590`; no HTTP-proxy half, no UDP ASSOCIATE or BIND) | `tsr-ask7` |
| `Status`/`WhoIs` per-peer `online`/`last_seen` | PRESENT (kept and reported, `ts_runtime/src/status.rs:20-23`, `:93`, `:96`) | `tsr-x72n` (closed in the tree, bead still open) |
| `LocalClient.Netcheck` full `netcheck.Report` | PARTIAL (DERP-latency + HTTPS only) | `tsr-dsjq` |
| `Server.Logf`/`UserLogf`, `Port`-pin equivalence, `RunWebClient`, `Sys()` | MISSING / by-design substitute | `tsr-reh3` |
| `ListenFunnel` public ingress relay leg | PARTIAL — externally blocked (Tailscale infra) | `tsr-am9.11` |
| README ↔ SECURITY.md ↔ rustdoc reconciliation (README understates TKA/ACME/Taildrop as "Unsupported" when they ship) | doc debt | `tsr-j5z4` |

---

## 4. Downstream daemon (`tailscaled-rs`) engine-asks

The sibling daemon tracks what it needs from this engine in its `docs/ENGINE_ASKS.md` (#1–#27). Status
after this cycle:

**Shipped (consumable on a pin bump to ≥ v0.40.0 / v0.41.0):**
- #1 `TransportMode`/`TunConfig` re-export · #2 `new_with_secret` · #3 zeroize keys · #4 `rebind` ·
  #5/#6 macOS TUN name/route · #9–#12 live setters / `dns_config` / `netcheck` / shields-up ·
  #13 funnel re-exports · #14 `accept_dns` · #15 `query_dns` · #16 `cert_pair` · #17 TKA mutation
  (init/sign/disable) · #19 TUN peer-AllowedIPs. (#20 Taildrop arrival was listed here, but no arrival
  signal exists: `Notify` carries only `state`, `net_map` and `browse_to_url`,
  `ts_runtime/src/ipn_bus.rs:113-128`, and the daemon's own ask marks it deferred.)
- **This cycle (v0.40.0 / v0.41.0):** #22 `wireguard_listen_port` (`--port`) · #23 `StatusNode.ssh_host_keys`
  (`tnet ssh` known_hosts) · #26 `Device::re_stun` (`tnet debug restun`) · #24 `suggest_exit_node`
  (`tnet exit-node suggest`) · #21 the up/set pref Config fields (operator/nickname/posture/webclient/
  auto-update/app-connector/exit-node-allow-lan) · #21-subask `identity-federation` compiles (the 4 WIF
  flags need only the feature flag, zero engine code).

**Remaining engine-asks (the immediate "what's left" for the daemon):**
- **#25** `Device::tka_add`/`tka_remove`/`tka_log` — `tka_log` shipped (this cycle); add/remove
  designed (`docs/research/loop-asks25-27-tka-verbs.md`), consensus-critical, not yet built.
- **#27** `Device::tka_local_disable` — designed, not yet built.
- **#7 / #18 / #28** SSH check mode, Windows host-net router and the SSH recorder remain
  deferred/lower-priority. The CastV2 session-recording transport now ships (`src/ssh/recording.rs`).
- **auto-update / webclient behavioral subsystems** — per direction, these are to mirror Go's
  *behavior* (a real updater + web client), not just carry the pref → genuinely large separate efforts.

---

## 5. The remaining backlog, by priority

**P0** — `tsr-am9` (the umbrella epic; "done" when the children below close).

**P1** — none open at the time of writing (the two P1 bugs this cycle — auto-reauth `tsr-ajvm`,
NeedsMachineAuth `tsr-dvu` — are merged + closed). Open on 2026-10-14: `tsr-0hd2` (blocked). The
factory lane is closed and its three P1 review beads are retired: the pull requests they tracked are
merged or closed.

**P2 (next-highest leverage):**
- `tsr-doz6` netmon (in-progress: slice a shipped; `tsr-7wrn` Linux + `tsr-cnlh` macOS backends remain)
- `tsr-x4yg` portmapper — EPIC. NAT-PMP and PCP landed (phases 0–1: lifecycle client, runtime driver, `PortMapped` endpoint, NetInfo `PMP`/`PCP`/`HavePortMap`); UPnP-IGD (phase 2) is still open, so a router with UPnP only stays on DERP
- `tsr-0xn` Serve Go-wire-compatibility (closed by `50611ab`)
- `tsr-fqus` netstack backpressure (ingress half closed by #587; egress still unbounded)
- `tsr-7s3` magicsock ping cadence / path-selection parity (in-progress)
- `tsr-4pp` netstack per-session sharding (k8s scale)

**P3 (the long tail — ~22 beads):** `tsr-a9x4` peer relays, `tsr-o7m8` app-connector/4via6, `tsr-3l78`
encrypted-upstream DNS, `tsr-v5gw` SSH exec/SFTP, `tsr-ask7` loopback HTTP/UDP, `tsr-dlzn`/`tsr-cvh`
peerapi gaps, `tsr-dsjq` full netcheck, `tsr-x72n` peer online/last_seen, `tsr-pyc9` cert cache,
`tsr-reh3` tsnet API knobs, `tsr-am9.11` Funnel relay leg, `tsr-i2w` exit-node DNS, `tsr-rl3n` responder
cookie, `tsr-rsu` icmp-echo, `tsr-ohp` conntrack, `tsr-4obf` IPv6 frag, `tsr-qc3o` demand-ping,
`tsr-qn2` MTU padding, `tsr-u5x` host-FIB re-steer, `tsr-iyv` UDP-flows config, `tsr-84mh`/`tsr-cbw4`/
`tsr-ajyc` control parity polish, `tsr-3l78`, `tsr-0h2` SSH check-mode, `tsr-1rs`/`tsr-51o6` flaky-test
hardening, `tsr-j5z4` docs reconciliation. On 2026-10-14 `tsr-x72n`, `tsr-ohp`, `tsr-4obf` and
`tsr-re6d8674` were closed in the tree but still open as beads.

> For the authoritative, always-current list: `bd list --status open` (and `bd show <id>` for the full
> write-up of any item). This doc is the orienting map; the beads are the source of truth.

---

## 6. Externally-blocked (cannot build against self-hosted control — not engine work)

Listed so they aren't mistaken for engine debt: ACME-over-control RPC (a self-hosted control plane may
501 on `set-dns`), OIDC/SSO login, network flow logs, relayed Taildrop, cross-tailnet node sharing, and
the Funnel public ingress relay leg (Tailscale infra). These depend on Tailscale-operated services, not
on this engine.

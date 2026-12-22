# Status

`tailscale-rs` is a work-in-progress. This page was last checked against the code on 2026-10-14, when
automated work on this repository stopped. The full list of what is still missing against Go
v1.102.4, the parity claims corrected that day, and the open backlog are in the
[parity roadmap](https://github.com/GeiserX/tailscale-rs/blob/main/docs/PARITY_ROADMAP.md#gap-audit-and-open-backlog-at-wind-down-2026-10-14). The
[issue tracker](https://github.com/GeiserX/tailscale-rs/issues) is the best way to see later updates.

## Implemented

These are features that are currently implemented:

- Basics
    - Create TCP and UDP sockets on the tailnet
    - Direct connections via NAT traversal (STUN-discovered endpoints and Disco, with `CallMeMaybe`
      hole-punching over DERP); traffic falls back to public DERP relays only when no direct path is
      available
    - Peer lookups (addressing peers by MagicDNS name, in-process)
    - MagicDNS (an in-netstack resolver on `100.100.100.100:53` answering A/AAAA/PTR for tailnet
      peers and control-pushed static records (`ExtraRecords`); by default fail-closed — with no
      default resolver, non-tailnet names get SERVFAIL and are never forwarded upstream. The default
      resolvers are the exit node's DNS proxy, else the global resolvers of the tailnet
      (`resolvers`), else, only with an exit node selected, its `fallback_resolvers`.)
    - Split DNS (per-domain `routes` from control: a query matching a route's suffix is forwarded to
      that route's resolvers by longest-suffix match; a route with an empty resolver list is a
      negative route answering NXDOMAIN. Recursive forwarding to the default
      resolvers applies only when no route matches.)
    - Using a subnet router (accepting peer-advertised subnet routes via `accept_routes`; opt-in,
      fail-closed off by default)
    - Using an exit node (routing internet-bound traffic through a chosen peer via `exit_node`,
      selectable by Tailscale stable ID, tailnet IP, or MagicDNS name; opt-in, fail-closed off by
      default). The exit node can also be changed at runtime with `Device::set_exit_node` — the
      equivalent of Go `tsnet`'s `LocalClient.EditPrefs(ExitNodeID/ExitNodeIP)` — without recreating
      the device. Recursive DNS goes through the selected exit node's DoH endpoint; resolvers marked
      `use_with_exit_node` stay local. When the exit node has no peerAPI DNS endpoint, recursive DNS
      uses the configured UDP upstreams instead.
    - Automatic node-key rotation and reauthentication on key expiry on unlocked tailnets when a
      usable auth key is retained (`reauth_on_expiry`, on by default).
    - Recursive MagicDNS forwarding in TUN mode (the `100.100.100.100:53` resolver now forwards
      non-tailnet names recursively in TUN mode, matching the netstack-mode behavior; the same
      fail-closed default applies — without a default resolver, non-tailnet names get SERVFAIL).
      On Linux and macOS this includes DNS servers in the tailnet, behind a subnet router or an exit
      node, and the DNS proxy of an exit node. Up to version 0.68.0, TUN mode got no answer from any
      of these. On Windows it still gets none
    - Tailscale Serve: `Proxy`, `Text`, `TcpForward`, plus HTTP `Path` (path-prefix mux) and
      `Redirect` (HTTP 3xx) handlers; all TLS-terminating targets are validated and dispatched
      fail-closed (unmatched path → 404, backend dial failure → drop)
    - Tailnet Lock (TKA), **partial**: per-peer node-key signature verification is wired, unit-tested,
      and **actively enforcing** at the peer-trust chokepoint. The AUM-chain sync RPC that supplies the
      trusted-key `Authority` is implemented, so once a lock is synced the chokepoint fails **closed** —
      a peer with a missing or unauthorized `key_signature` is **dropped** (the `Authority` only ever
      reaches enforcement after `VerifiedAumChain::verify`, so control cannot forge a trusted key to
      admit a peer; it can only toggle the lock). Go's rotation-obsolete (clone/replay) peer dropping
      ships too. Remaining deferred gaps: multi-node `tka/init` enrollment, disablement-secret
      verification, and the node's own signature: it never sends `NodeKeySignature`, so it cannot join
      a locked tailnet with a pre-signed auth key and loses its signature at each key rotation. See [SECURITY.md](https://github.com/GeiserX/tailscale-rs/blob/main/SECURITY.md) before relying on it.
    - Link-change recovery on Linux and macOS, opt-in (`network_monitor`, off by default; requires
      the `network-monitor` Cargo feature, otherwise startup fails): minor changes refresh
      endpoints, and major changes with a usable route rebind the socket. With it off, call
      `Device::rebind` after a network change
    - Communicate with the Tailscale Go client, `tsnet`, and `libtailscale`
- Node services
    - Being a subnet router or exit node (`advertise_routes`, `advertise_exit_node`, also settable at
      runtime); inbound flows are dialed out by the forwarder, and exit egress can go through an
      upstream proxy (`exit_proxy`)
    - Taildrop send and receive over a direct path, including waiting for received files
    - HTTPS certificates through ACME DNS-01 (`listen_tls`, `get_certificate`, feature `acme`)
    - Tailscale Serve: the stored config in Go's `ipn.ServeConfig` shape (`set_serve_config`)
    - Tailscale Funnel, the client leg (`listen_funnel`)
    - Tailscale SSH server, login shell, check mode and policy-driven session recording
      (`listen_ssh`, feature `ssh`)
    - Tailscale Services, the consuming side (`listen_service` binds a service the netmap granted)
    - Peer relays, the receiving side (answering a relay a peer allocated)
    - Client metrics as unlabelled counters (`Device::metrics`) and application capabilities in WhoIs
- Language support
    - Rust API
    - C, Elixir, and Python bindings

## Coming Soon

These are features or efforts I have in the pipeline and am actively working towards, but with
no guarantees on timeline or completion:

- Third-party code and cryptography audit

## Unsupported

This is an incomplete list of features in the Tailscale Go client, `tsnet`, and/or `libtailscale`
that are *not* currently supported. I'd like to add all of these eventually! If there's something
on this list you'd like to see supported, or something _not_ on this list you're not sure about,
please open an issue!

<details markdown>
<summary>
Unsupported features
</summary>

- Networking
    - Peer relays, the client side (finding a relay server and allocating one)
    - Private DERP relays
    - Subnet Routers, one gap when being one: pings to hosts on the subnet get no answer
- Platforms
    - AIX
    - Android
    - BSDs
    - iOS
    - Plan9
    - QNAP
    - Synology DSM
- Observability
    - Client Metrics in Go's labelled `tailscaled_*` form
    - Endpoint Collection
    - Device Posture Collection
    - Log Streaming
    - Network Flow Logs
- Other Features
    - Application Capabilities in packet-filter rules (`cap:` rules never match)
    - HTTPS certificate renewal (a running TLS listener keeps the certificate it started with)
    - Kubernetes
    - Mullvad VPN
    - Node Sharing
    - Taildrive
    - Taildrop through a relay
    - Tailnet Lock — *enforcement is supported* (per-peer key-signature verification is wired and
      actively fails closed once a lock is synced — an unsigned or unauthorized peer is dropped; see
      [SECURITY.md](https://github.com/GeiserX/tailscale-rs/blob/main/SECURITY.md)). What is **not** yet supported: multi-node `tka/init` enrollment,
      disablement-secret verification, adding or removing lock keys, and the node's own
      `NodeKeySignature` on register (pre-signed auth keys, re-signing after rotation).
    - Tailscale Funnel, the public relay leg (Tailscale-operated)
    - Tailscale Serve identity headers (`Tailscale-User-*`), and the Serve options this repository
      refuses on purpose (the stored config and its handlers are implemented)
    - Tailscale SSH beyond a login shell and check mode: exec, SFTP, port forwarding and nonzero
      `SessionDuration` limits
    - Tailscale Services: advertising at runtime, and Go's TLS and app-capability service modes
    - Webhooks
- Any other features not listed in "Implemented" or "Coming Soon"

</details>


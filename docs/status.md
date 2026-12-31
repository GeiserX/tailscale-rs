---
title: "Tailscale features supported in Rust, and what is missing"
description: "What tailscale-rs implements today, such as MagicDNS, subnet routers, exit nodes and Serve, and which features of the Go client it does not support."
---

# Status

`tailscale-rs` is a work-in-progress. This page was last corrected against the code on 2026-12-22.
The current list of what is still missing against Go v1.106.0 is
[issue #859](https://github.com/GeiserX/tailscale-rs/issues/859). The
[parity roadmap](https://github.com/GeiserX/tailscale-rs/blob/main/docs/PARITY_ROADMAP.md#gap-audit-and-open-backlog-at-wind-down-2026-10-14)
is the older audit of 2026-10-14, against Go v1.102.4. The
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
      uses the configured upstreams instead: plain DNS and DNS over HTTPS. `tls://` upstreams are not
      used, as in Go.
    - Automatic login with a new node key when the key expires, on unlocked tailnets with a usable
      auth key (`reauth_on_expiry`, off by default).
    - Login with a new node key when a node starts with an expired one, with the auth key or at a login
      URL. Under Tailnet Lock this needs an auth key that is signed for the lock.
    - Recursive MagicDNS forwarding in TUN mode (the `100.100.100.100:53` resolver now forwards
      non-tailnet names recursively in TUN mode, matching the netstack-mode behavior; the same
      fail-closed default applies — without a default resolver, non-tailnet names get SERVFAIL).
      On Linux and macOS this includes DNS servers in the tailnet, behind a subnet router or an exit
      node, and the DNS proxy of an exit node. Up to version 0.68.0, TUN mode got no answer from any
      of these. On Windows it still gets none
    - Listeners and dials of the program itself in TUN mode: `tcp_listen`, `udp_bind`, `listen_tls`,
      `tcp_connect`, `dial`, `query_dns`, the loopback proxy, SSH and Serve. They share the tailnet
      addresses with the kernel, see [caveats](caveats.md)
    - The PeerAPI in TUN mode, with `peerapi_port` set: Taildrop, DNS for peers that use the node as
      their exit node, public Funnel connections and the app connector
    - Tailscale Serve: `Proxy`, `Text`, `TcpForward`, plus HTTP `Path` (path-prefix mux) and
      `Redirect` (HTTP 3xx) handlers; all TLS-terminating targets are validated and dispatched
      fail-closed (unmatched path → 404, backend dial failure → drop)
    - Tailnet Lock (TKA), **partial**: per-peer node-key signature verification is wired, unit-tested,
      and **actively enforcing** at the peer-trust chokepoint. The AUM-chain sync RPC that supplies the
      trusted-key `Authority` is implemented, so once a lock is synced the chokepoint fails **closed** —
      a peer with a missing or unauthorized `key_signature` is **dropped** (the `Authority` only ever
      reaches enforcement after `VerifiedAumChain::verify`, so control cannot forge a trusted key to
      admit a peer, and it can turn a verified lock off only with a disablement secret the chain
      verifies). Go's rotation-obsolete (clone/replay) peer dropping ships too. Creating a lock that
      signs the other nodes, adding and removing keys, signing nodes, disabling the lock and joining
      with a pre-signed auth key work. A registration reply that asks for a new signature is refused
      today. See [SECURITY.md](https://github.com/GeiserX/tailscale-rs/blob/main/SECURITY.md) before relying on it.
    - Link-change recovery on Linux, macOS and Windows, opt-in (`network_monitor`, off by default;
      requires the `network-monitor` Cargo feature, otherwise startup fails): minor changes refresh
      endpoints, and major changes with a usable route rebind the socket. With it off, call
      `Device::rebind` after a network change. In TUN mode on Windows it is always on. The Windows
      part has not run on a Windows host yet
    - Communicate with the Tailscale Go client, `tsnet`, and `libtailscale`
- Node services
    - Being a subnet router or exit node for IPv4 and IPv6 (`advertise_routes`,
      `advertise_exit_node`, also settable at runtime), including 4via6 routes; inbound flows are
      dialed out by the forwarder, and IPv4 exit egress can go through an upstream proxy
      (`exit_proxy`). A ping to a host behind an advertised subnet route is relayed to that host. See
      [caveats](caveats.md#carrying-ipv6-for-other-nodes)
    - Taildrop send and receive over a direct path, including waiting for received files
    - HTTPS certificates through ACME DNS-01 (`listen_tls`, `get_certificate`, feature `acme`). A
      certificate is renewed when the CA says so (ACME Renewal Information), or else at two thirds of
      its lifetime, and a running TLS listener serves the new one without a restart. After a restart
      with a certificate that is past two thirds, the node renews at once, while Go asks the CA first
    - Tailscale Serve: the stored config in Go's `ipn.ServeConfig` shape (`set_serve_config`), and the
      `Tailscale-User-*` identity headers on proxied requests
    - Tailscale Funnel, the client leg (`listen_funnel`)
    - Tailscale SSH server, login shell, check mode, session time limits (`SessionDuration`) and
      policy-driven session recording (`listen_ssh`, feature `ssh`)
    - Tailscale Services: `listen_service` advertises the service, waits for control to assign its
      address, listens on it, and withdraws the service when the listener is dropped
    - Peer relays: using one (this node asks a relay server the tailnet grants it for a path, and uses
      it when no direct path works) and being one (`relay_server_port`, off by default)
    - Packet-filter rules whose source is a node capability (`cap:`)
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
    - Private DERP relays
    - Pings through this node as an exit node: they get no answer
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
    - Kubernetes
    - Mullvad VPN
    - Node Sharing
    - Taildrive
    - Taildrop through a relay
    - Tailnet Lock — *enforcement is supported* (per-peer key-signature verification is wired and
      actively fails closed once a lock is synced — an unsigned or unauthorized peer is dropped; see
      [SECURITY.md](https://github.com/GeiserX/tailscale-rs/blob/main/SECURITY.md)). A registration reply that asks for a new signature is refused today.
    - Tailscale Funnel, the public relay leg (Tailscale-operated)
    - Tailscale Serve options this repository refuses on purpose (the stored config, its handlers and
      the identity headers are implemented)
    - Tailscale SSH beyond a login shell and check mode: exec, SFTP and port forwarding
    - Tailscale Services: Go's TLS, PROXY-protocol and app-capability service modes, and the L3 mode
    - Webhooks
- Any other features not listed in "Implemented" or "Coming Soon"

</details>


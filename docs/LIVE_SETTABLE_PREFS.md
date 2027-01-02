# Live-settable prefs vs. rebuild-required

> Which `Device` knobs can be changed on a **running** device, and which require tearing the device
> down and constructing a new one with an updated `Config`. This is the contract a daemon's
> `set`-style command (e.g. `tailscaled-rs`'s `tnet set`) uses to decide its **live fast-path** vs. a
> full rebuild. (Answers daemon ask `tsr-89s`.)

The pure-Rust engine (`tailscale`) exposes a small, deliberate set of **runtime mutators** on a live
`Device`. Anything not in that set is configured at construction (`Device::new(&Config, …)`); changing
it means building a new `Device`.

## Live-settable on a running `Device` (no rebuild)

| Pref / action | Method | How it applies live |
|---------------|--------|---------------------|
| **Exit node** (select / clear) | `Device::set_exit_node(Option<ExitNodeSelector>)` | Updates a `watch` cell every reader borrows, then asks the peer tracker to `RepublishState` — the route updater (outbound routes + DoH delegation) and the source filter (inbound validation) recompute against the current peer set immediately, without waiting for the next netmap poll. Control is told too (`Hostinfo.ExitNodeID`). (`src/lib.rs` → `ts_runtime::Env::set_exit_node` → `peer_tracker::RepublishState`.) |
| **Advertised subnet routes** | `Device::set_advertise_routes(Vec<ipnet::IpNet>)` | Applies both halves together: re-advertises `Hostinfo.RoutableIPs` to control on the live map-poll connection (so control grants the subnet-router role), AND swaps the forwarder's accept/dial route table (so the node forwards what it advertises). New flows see the new set. Open flows that no route covers any more end at once, also while control cannot be reached; a TCP connection is reset. IPv4 and IPv6, deduped; prefixes that the forwarder never serves are dropped with a warning. Explicit subnet prefixes only; the exit-node pair `0.0.0.0/0` and `::/0` is a separate live pref (next row), composed with these. (`src/lib.rs` → `ts_runtime::Runtime::set_advertise_routes` → `control_runner::SetAdvertiseRoutes` + `forwarder_actor::UpdateRoutes`.) |
| **Advertise exit node** | `Device::set_advertise_exit_node(bool)` | Adds/removes the default routes `0.0.0.0/0` and `::/0` from what this node advertises + forwards, via the same wire + forwarder machinery as the subnet routes. Composes with `set_advertise_routes` (independent prefs, both fold into `Hostinfo.RoutableIPs`). Turning it off ends the open flows that it carried at once, as in the row above. Only advertises eligibility — control/peer still decide whether to route through it. (`src/lib.rs` → `ts_runtime::Runtime::set_advertise_exit_node`.) |
| **Serve config** (ports / TLS / Funnel targets) | `Device::set_serve_config(ServeState)` | Validates, then builds each TLS-terminating port's acceptor up-front (ACME-aware, fail-closed — no plaintext downgrade if a cert can't be issued) and (re)binds the serve listeners live. `get_serve_config()` reads the current state. |
| **Hostname** | `Device::set_hostname(String)` | Re-reports `Hostinfo.Hostname` to control on the live connection, with no rebuild and no reconnect. Control reflects the new name in the netmap. No data-path effect, and the value persists across a later re-registration. (`src/lib.rs:1604`.) |
| **Accept routes** | `Device::set_accept_routes(bool)` | Installs or drops the subnet routes that peers advertise, against the current peer set. In TUN mode on Windows `true` returns an error. |
| **Accept DNS** | `Device::set_accept_dns(bool)` | Turns the tailnet's DNS configuration on or off for the MagicDNS responder and, in TUN mode, the DNS settings of the host. Peers that use this node as their exit node get answers either way. |
| **LAN access with an exit node** | `Device::set_exit_node_allow_lan_access(bool)` | In TUN mode, keeps the local LAN reachable directly while this node uses an exit node. |
| **Resolver of an exit node** | `Device::set_exit_node_dns(Option<SocketAddr>)` | Changes the resolver this node uses for the DNS of its exit-node clients. Existing sockets keep the old one. |
| **Linux firewall** | `Device::set_linux_netfilter(LinuxNetfilter)` | Applies the netfilter mode, SNAT and stateful filtering in TUN mode on Linux. Host errors appear in the router health. |
| **Update check** | `Device::set_auto_update_check(bool)` | Turns the update warnings on or off. No updater runs here. |
| **Peer-relay server** | `Device::set_relay_server_port(Option<u16>)`, `Device::set_relay_server_static_endpoints(Vec<SocketAddr>)` | Starts, restarts or stops the relay server and tells control about it. |
| **Logout / deregister** | `Device::logout()` | Re-registers with a past expiry; the device stays up but transitions state. Not a pref mutation per se, but a live state change (no rebuild). |

State and identity that update live **from control** (not via a setter — they track the netmap
stream): the self address, peer set, DNS config, packet filter, SSH policy, DERP map, and TKA status
all refresh as `MapResponse`s arrive. Read them via `status()`, `self_node()`, `whois()`,
`peer_by_*()`, `ssh_policy()`, `tka_status()`, `watch_netmap()`, `watch_state()`.

## Rebuild-required (set at `Device::new`, not mutable on a live device)

These are fixed for the lifetime of a `Device`; to change one, construct a new `Device` with an
updated `Config`:

- **Transport mode** — `TransportMode::Netstack` vs `Tun(TunConfig{ name, mtu })` (`Config::use_tun`).
  The data path (netstack vs kernel TUN) is wired at startup.
- **Auth key** / control server URL / advertised tags (`Config` fields consumed during
  registration). Hostname used to be listed here; it is live-settable (see the table above).
- **Tailnet to join** (`Config::tailnet`), which registrations name, and **what the program is**
  (`Config::program`).
- **Exit-egress proxy** — `Config::exit_proxy` (`ExitProxyConfig`) and `forward_exit_egress`. The
  forwarder's dialer choice is fixed at construction (fail-closed anti-leak chokepoint).
- **`enable_ipv6`**, **`tcp_buffer_size`**, and the other `Config`/`ForwarderConfig` transport knobs.
- **Persistent-keepalive interval** (`Config::persistent_keepalive_interval`) — one value for all
  peers, off by default.

## Guidance for a `set` command

1. **Fast-path** the live mutators: send each pref in the table above to its setter, for example an
   `exit_node` change to `set_exit_node` — no `up`/`down` cycle.
2. For everything else, **preflight the rebuilt `Config` before tearing down the live device** (build
   the new config, validate it, only then drop-and-recreate) so a bad value doesn't leave the node
   down. (`tailscaled-rs` already does this.)
3. This list grows as the engine adds runtime mutators. If your `set` needs another pref live, file an
   engine ask — adding a setter is cheaper than you'd think when the underlying state is already a
   `watch` cell or actor-held (as `exit_node` was).

*Mirrors Go `tsnet`/`LocalClient`'s split: `EditPrefs` mutates a running backend for the live-settable
prefs; structural transport/identity changes restart the backend.*

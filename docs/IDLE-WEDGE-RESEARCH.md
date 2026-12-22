# Dialing over DERP after an idle period

The default is to send no persistent WireGuard keepalives, including on DERP
routes. This matches Go v1.106.0 (`wgengine/wgcfg/config.go:28-39`). A caller
that needs periodic outbound traffic, for example to refresh a direct UDP
mapping, can set `Config::persistent_keepalive_interval` to
`Some(std::time::Duration::from_secs(25))`. Reactive WireGuard replies are
independent of this setting.

## What happened in v0.6.10

In two fresh sessions, a userspace node on a relayed path stopped completing
new dials after about 180 seconds of idle time. Handshake retries continued
roughly every 5.5 seconds until restart. All ten warm dials succeeded.

The original diagnosis was that once reactive replies stopped, the driver had
no timer to wake it, keys aged out and the relay path went cold. There were
two gaps in that explanation. The old driver still selected on incoming and
outgoing I/O when its timer was pending. The retries themselves show that the
driver woke up. Also, a DERP connection uses TCP/TLS and can stay open after a
direct UDP mapping expires. The original traces did not establish why the
handshakes failed.

Commit `44f26dd1` (#19) added both a five-second fallback wakeup and a
25-second persistent keepalive. That change could not establish whether idle
dials required the keepalive. The client already handled DERP keepalive frames
at the time.

## How a fresh dial works today

- **Relay connection.** A Go DERP server sends a keepalive every 60 seconds
  plus up to five seconds of jitter (`derp/derp.go:44`,
  `derp/derpserver/derpserver.go:2722-2726,2775-2779`). In
  [the Rust client](../ts_derp/src/client.rs), each complete frame, including
  a keepalive, renews the 120-second read deadline, as in Go
  `derp/derp_client.go:587-590,664-668`. If frames stop, the watchdog added
  in #815 fails the read so the [region worker](../ts_runtime/src/multiderp.rs)
  can reconnect. The runtime keeps the home connection open and can retire
  idle non-home connections after 60 seconds.
- **Driver.** [The Tokio driver](../ts_dataplane/src/async_tokio.rs) waits
  for I/O alongside the next WireGuard deadline. When there is no deadline,
  it checks again in five seconds. This wakeup alone sends no packet and
  does not extend any key's lifetime.
- **WireGuard session.** [Send keys](../ts_tunnel/src/session.rs) expire
  after 180 seconds. On the next dial, [`Peer::send`](../ts_tunnel/src/endpoint.rs)
  stages the packet and starts a handshake. Completing the handshake releases
  the staged traffic over the relay. See wireguard-go `a8c4fbf2`,
  `device/constants.go:17-22`, `device/send.go:549-578` and
  `device/receive.go:427`.

## Live regression test

[The test](../ts_runtime/src/netstack_actor/idle_derp.rs) connects two engine
nodes with independent keys to one live HTTPS DERP relay. Each runs the Tokio
dataplane and smoltcp with one static peer route, no UDP transport and the
default keepalive setting. It uses the original two relay connections throughout.
A failed connection ends the test. The setup isolates the open relay path
from control updates, discovery, non-home redial and route changes.

After a warm TCP exchange and 20 seconds for teardown and reactive replies,
the test counts every outbound WireGuard packet at both nodes for ten minutes.
It then opens fresh TCP connections in opposite directions concurrently.
Both must exchange and verify payloads within five seconds, before a handshake
retry. The test also checks for a new WireGuard initiation.

**2026-12-22, live relay, revision `b6c44f44` with the test added.** The
warm exchange took 1.175 seconds. During 600.002 seconds of idle time, both
nodes sent zero WireGuard packets. There were two new handshake initiations
on wake. The two concurrent exchanges completed in 1.235 and 1.268 seconds
on the original connections. This run demonstrates recovery after key expiry
without periodic WireGuard traffic on the tested relay path. It does not
identify the cause of the historical failure or test a network change.

To reproduce, set `TS_RS_TEST_DERP_URL` to a trusted HTTPS DERP relay URL and
run this opt-in test with a real clock.

```sh
cargo test -p geiserx_ts_runtime --lib fresh_dials_after_ten_minutes_of_derp_idle -- --ignored --nocapture
```

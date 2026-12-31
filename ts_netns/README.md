# `ts_netns`

Underlay socket bypass helpers for TUN mode (Rust port of Go `net/netns`).

In TUN mode with an exit node selected, the host routing table steers traffic
into the tunnel. Underlay sockets (magicsock UDP and DERP TCP) must bypass the
tunnel's routes so the node does not route its own encrypted traffic back into
the tunnel:

- **Linux**: sets `SO_MARK` to `0x80000` (`LINUX_BYPASS_MARK`, Go
  `tsconst/linuxfw.go:42`, `net/netns/netns_linux.go:115-120`), paired with
  policy routing rules in `ts_host_net` (`wgengine/router/osrouter/router_linux.go:1601-1635`).
- **macOS**: binds the socket to the host's default-route interface index with
  `IP_BOUND_IF` / `IPV6_BOUND_IF` (Go `net/netns/netns_darwin.go:295-315`).
- **Windows**: binds the socket to the non-Tailscale default-route interface
  index with `IP_UNICAST_IF` (big-endian) and/or `IPV6_UNICAST_IF` (host order),
  binding both on dual-stack IPv6 sockets (Go `net/netns/netns_windows.go:33-208`).

`interface_of_route` is for the other sockets of the node, those without a mark. It asks the kernel which
interface the routes lead to for one address, on Linux and macOS.

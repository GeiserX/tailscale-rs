---
title: "Tailscale in Rust: security caveats, MSRV and platforms"
description: "The cryptography is unaudited and the API can change. Minimum Rust version, supported Linux, macOS and Windows targets, and the limits of TUN mode."
---

# Caveats, versioning and platform support

## Caveats

This software is still a work-in-progress! I'm providing it in the open at this stage out of a
belief in open-source and to see where the community runs with it, but please be aware of a few
important considerations:

- This implementation contains unaudited cryptography and hasn't undergone a comprehensive security
  analysis. Conservatively, assume there could be a critical security hole meaning anything you send
  or receive could be in the clear on the public Internet.
- There are no compatibility guarantees at the moment. This is early-days software &mdash; I may
  break dependent code in order to get things right.
- Direct peer-to-peer connections via NAT traversal are implemented (STUN-discovered endpoints and
  Disco, with `CallMeMaybe` hole-punching over DERP), and traffic falls back to DERP relays when no
  direct path is available. Symmetric-NAT birthday-paradox hole-punching is not yet implemented,
  so behind some NATs a flow stays relayed through DERP, which caps its throughput.
- TLS certificates from Let's Encrypt stay on disk only with `Config::cert_dir`, which `tsnet::Server` sets.
  Without it, and always in C, Python and Elixir, each new start that needs a certificate orders a new
  one. Let's Encrypt gives [5 certificates per 7 days](https://letsencrypt.org/docs/rate-limits/) for the
  same names.
- The `TS_RS_EXPERIMENT` environment variable is required to be set to `this_is_unstable_software`
  for all code linked against `tailscale-rs`; this includes Rust, C, Elixir, and Python code. I'll
  remove this requirement after a third-party code/cryptography audit and any necessary fixes.

For the full security posture — unaudited cryptography, what Tailnet Lock enforces, the peerAPI
capability checks, at-rest key handling, and how to report a vulnerability — see
[SECURITY.md](https://github.com/GeiserX/tailscale-rs/blob/main/SECURITY.md).

## Versioning, Releases, and Compatability

I follow semver and aim to make a point release roughly monthly. Since this is pre-1.0, there are no
backwards-compatability guarantees. I'm aiming for a stable 1.0 release as soon as I can, but there's
currently no timeline.

## MSRV and Edition

The current MSRV is 1.94.1. The current edition is Rust 2024.

`tailscale-rs` has a rolling MSRV (Minimum Supported Rust Version) policy to support the current
and previous Rust compiler versions, and the latest
[edition of Rust](https://doc.rust-lang.org/edition-guide/editions/index.html).

I may lag the latest version/edition in rare cases to let dependencies catch up and to
perform any necessary fixes.

## Platform Support

The following platforms and architectures are supported:

- Linux (`x86_64`/`ARM64`)
- macOS (`ARM64`)
- Windows (`x86_64`)

### An exit node does not hold traffic back

This is about TUN mode on every system. The node sends the traffic of the host through the selected exit node
only while it has a valid login. The host gets its own routes and DNS servers back, and its traffic leaves
directly:

- while the key of the node is expired,
- after an admin or control removed the node from the tailnet,
- after a logout, and
- after the node stops.

Go's client does the same. The node has no option yet to hold the traffic back. In the first three cases,
`Status::health` has the warning `exit-node-bypassed`, and the log has one warning. In netstack mode, the
connections of your program fail then. They never use the network of the host.

### A removed node that comes back by itself

A node that was removed from the tailnet waits for a new login. There are two exceptions.

**An ephemeral node with an auth key.** This is a node with `Config::ephemeral` on, which is the default, or one
that was started with `tnet up --ephemeral`. Control removes such a node when it is offline for some time. When the
node finds out, it logs in again with its auth key, one time for each removal. Go's client waits for a login here
too. The node gets a new node key, and its address can change. While it logs in, its state is `Reauthenticating`,
and its routes and DNS settings stay in place. If control refuses the login, the state is `NodeRemoved`, and the
node waits. If control wants a person to open a URL, the state is `NeedsLogin`, and the node waits too. If a
network map shows the node again during the login, the node goes on with its old key, also when control refuses the
login or wants a person to open a URL. It does not show that URL while the old key works.
While Tailnet Lock is on, the node logs in again only with an auth key that is signed for the lock.

To keep such a node out of the tailnet, revoke its auth key and then remove the node. If you only remove the node,
it comes back while the key is valid. An auth key that works only once does not bring the node back.

**A node with `reauth_on_expiry`.** Newer versions of Headscale tell a removed node that its key
expired. With this setting, the node then logs in again with its auth key. Until that login is done, the host has
its own routes and DNS servers back, as for each node with an expired key. To keep such a node out, also revoke its
auth key and then remove the node. The setting is off by default. Without it, each removed node of such a Headscale
waits for a login, also an ephemeral one.

### Windows: TUN mode

TUN mode on Windows needs administrator rights and `wintun.dll` next to the program. It sets the
interface addresses, the routes and the DNS rules. CI tests these parts with a real adapter on a
hosted Windows Server runner. A whole node with an exit node has not run on a Windows machine yet.

- **Exit node is routing only (no kill switch).** Do not rely on this exit node to hide your
  address; it routes traffic but does not block what goes around it. Windows TUN mode installs
  split-default routes (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`) and binds underlay sockets
  to the physical default interface, but it does not install a Windows Filtering Platform firewall.
  Traffic leaves outside the exit node in all of the following cases:
  - Programs that bind directly to a physical adapter or its IP address, connections that were
    already open before the exit node was selected, and incoming connections on a physical adapter.
  - Broadcast, multicast and link-local traffic (`224.0.0.0/4`, `ff00::/8`, `fe80::/64`), whose
    routes stay on the physical adapter. Windows can send hostnames and name lookups to the local
    network this way (LLMNR, mDNS, NetBIOS).
  - Any route on a physical adapter that is more specific than `/1` (static routes, a company VPN,
    DHCP option 121 routes), another VPN that installs equal `/1` routes, or another program that
    deletes our `/1` routes (until the next apply).
  - Before the first network map arrives, while the node key is expired, and after the node was
    removed from the tailnet, stops, logs out, or crashes.
    After a crash with an exit node active, the root NRPT rule stays in the
    registry until the node starts again (or `clean_up_dns` runs); to remove it manually in an
    elevated PowerShell, list the rules for all names with
    `Get-DnsClientNrptRule | Where-Object { $_.Namespace -eq '.' }`. The rule of the node has
    `100.100.100.100` as its name server. Remove only that one, with
    `Remove-DnsClientNrptRule -Name '<its Name>' -Force`.
  - For a short window after a network change, traffic to the new local network goes direct until
    the routes are re-applied.
  - Any LAN subnet whose route Windows refuses when LAN access is off. Hyper-V and WSL2 virtual
    adapters (MAC prefix `00:15:5d`) are kept local intentionally so host-to-WSL2 traffic keeps
    working; inside a Windows guest running on Hyper-V, the guest's primary NIC can also carry
    `00:15:5d`, leaving its local network direct (the same as Go).
  - On a network with no default gateway, selecting a LAN peer as an exit node with LAN access off
    can briefly loop WireGuard packets for that peer into the TUN (for about 12 seconds, until
    direct-path trust lapses), after which no underlay path exists until LAN access is enabled; Go
    has the same limit for this loop.
- **Peer relay server.** On Windows and macOS, the sockets of a
  peer relay server follow the host's routes. With an exit
  node, or with an accepted subnet that covers its clients, its packets go into the tunnel and the
  relay does not work. `Status::health` warns when the relay server runs and an exit node is selected.
  It does not warn about such a subnet.
- **Disabled IP families on the TUN adapter.** If IPv4 is disabled on the TUN adapter, selecting or
  switching an exit node is refused; an exit node that was already in use keeps its IPv6 routes if the
  node has a tailnet IPv6 address, and
  router health warns that host IPv4 leaves outside the exit node. If IPv6 is disabled on the TUN adapter while another adapter
  routes public IPv6, starting with an exit node or selecting the first one is refused; if no other adapter routes
  public IPv6, IPv4 exit routes install cleanly without a warning; if IPv6 is turned off while an
  exit node is already active (including across a key expiry and renewal), IPv4 exit routes stay
  installed and router health warns that host IPv6 leaves outside the exit node. The node does not
  watch the adapter for this. The first exit node, selected while the node key was expired, counts as
  new at the renewal. If it is refused then, no route goes in, router health says why, and the node
  tries again until you enable IPv6 or clear the exit node. If someone turns off an IP family while an exit node is active, that
  traffic leaves outside the exit node, without a warning, until the next network change, map update
  or `set_exit_node`.
- **DNS address families.** The node gives Windows `100.100.100.100` for IPv4, and also
  `fd7a:115c:a1e0::53` for IPv6 when the adapter has a tailnet IPv6 address and route. If no
  nameserver is reachable, or `100.100.100.100` is not, the node removes the DNS settings it made
  before and reports a health warning.
- **Routes of other programs.** The node deletes only routes it added. When another program replaces
  one of them, the node sees that by the metric and the other fields, and leaves the new route alone.
  It cannot see a replacement that is equal in every field, and deletes that one. If Windows did not
  let the node read a route back after it was added, the node knows it by the metric and the protocol
  only.
- **One node per machine.** At start a node removes the DNS rules of every other node of this
  library.

### TUN mode: DNS servers outside the tailnet

A tailnet can set global DNS servers. In TUN mode the node asks a plain DNS server only through the
tailnet. If no subnet router or exit node leads to it, the host keeps its own DNS server for names
outside the tailnet, and a health warning names the server that the node cannot reach. Public DNS
servers that offer DNS over HTTPS, such as `1.1.1.1`, and `https://` servers work without a route.

The node binds the sockets for DNS servers in the tailnet to the TUN interface. If the interface is
gone, the query fails. It never goes out over another network.

### TUN mode: IPv6

On Linux and macOS the interface gets the node's tailnet IPv6 address, and the host reaches peers,
IPv6 subnet routes and an exit node over IPv6. This does not need `enable_ipv6`, which is about IPv6
outside the tunnel. On Windows the backend also sets the address, but see the section above.

- **IPv6 must be on in the kernel.** Linux can turn it off for the whole host or for one interface.
  The node then installs no IPv6 address, route or DNS server on the interface. IPv6 of the host
  then does not go through an exit node, as with Go.
- **IPv6 policy routing for an exit node.** If the interface has IPv6 and the kernel has policy routing
  for IPv4 but not for IPv6, the node refuses to start with an exit node or to select the first one. Turn IPv6 off on
  the interface to use the exit node for IPv4 only.
- **Policy rules of other programs.** The node uses the rules 5210 to 5270. It does not look at rules
  with a lower number. Such a rule can send traffic around the exit node, for example one that looks up
  `main` when `main` has a default route. A rule of another program at 5210, 5230 or 5250 stays, unless it
  also has the firewall mark of the node. A rule of another program at 5270 that looks up table 52 can be
  deleted at a start or stop of the node.
- **An MTU of at least 1280.** Linux turns IPv6 off on an interface with a smaller MTU. The default
  is 1280.
- **DNS.** MagicDNS gives an IPv6 address for a node that also has an IPv4 address only when the
  tailnet sets the `magicdns-aaaa` attribute. DNS servers with an IPv6 address in the tailnet
  or behind a subnet router are used without `enable_ipv6`. Only a public IPv6 DNS server behind an exit node needs it. In netstack mode every
  IPv6 DNS server needs it, except public ones that are asked over HTTPS. In TUN mode an IPv6 DNS
  server on the local network is asked directly while an exit node is in use and LAN access is on. In
  netstack mode that is so only if the exit node does not carry IPv6.
- **DNS servers on the local network.** With an exit node in use and LAN access on, the host asks a DNS server
  outside the tunnel only on the network that it is on now. The question has the address that the host uses
  for the server, and leaves by the interface that the routes of the host lead to. That interface must have
  the address and be in the subnet of the server. Otherwise the node does not ask the server. This can stop
  the answers on a host with a routed bridge, a point-to-point link or two cards in one network, if the route
  to the server leads through an interface with no address, with the address of another one, or outside the
  subnet. The log names the server, the interface and the reason. On Windows the node knows only the address.
  It does not ask if two interfaces that are up have it. A route into the tunnel, for example to a subnet
  router for the same range, still works. Go follows the routes of the host. The node looks right before it
  sends whether the host is still on that network. If the host changes to another one after that, one question
  can still go out there. If the new network has the same subnet and gives the host the same address on the
  same interface, the node cannot tell the two apart.
  If the host reaches a server in this subnet through a gateway on the same interface, over a more exact
  route, the question over IPv4 goes directly to the server, except on Windows. The server may not answer
  then.
  A node without root rights on Linux before 5.7 cannot hold a socket to an interface. Its question still
  has the address of the host and uses no gateway over IPv4, and the node still looks before it sends.

### Answering DNS for nodes that use this one as an exit node

An exit node with `forward_exit_egress` and `peerapi_port` also answers the DNS questions of the nodes that
use it, also with `accept_dns` off: that is about its own names. With `block_incoming` it answers none.

`exit_node_dns` sets the DNS server for these questions. The node then sends every name that it does not
know itself to that server, as a Go exit node does with the DNS server of its host. This includes the names
for which the tailnet sets another DNS server (split DNS). So the server sees these private names, and they
resolve only if it knows them.

Without `exit_node_dns`, an exit node and an App Connector use the DNS server of their host in the same way.
It is the first one in `/etc/resolv.conf`. The node checks that file for a change at each question. In TUN
mode on a Linux host that cannot split DNS, the node puts its own address into that file. It then uses the
server that was there before, and never asks itself. If it finds no server of the host, it uses the DNS
servers of the tailnet. Without these the question fails. Windows has no such file, so set `exit_node_dns`
there.

- **A DNS program that takes its own servers from `/etc/resolv.conf` can make a loop.** This needs a host
  that cannot split DNS and a program on `127.0.0.1` that was the server of the host. When the node puts its
  own address into the file, that program asks the node, and the node asks the program. Names outside the
  tailnet then fail, for the host and for peers. A Go node does the same. Name the servers in the settings of
  that program instead.
- **In netstack mode, the tailnet address of the node itself is no DNS server.** The host cannot reach a
  server at that address. In TUN mode it can.

With `exit_proxy`, the node does not use `exit_node_dns` or the DNS servers of its host for these
questions, because they would show the address that the proxy hides.

### Carrying IPv6 for other nodes

A subnet router can advertise IPv6 routes and 4via6 routes, and an exit node carries IPv6 traffic.
This works in netstack mode and in TUN mode, and does not need `enable_ipv6`.

- **The host's own IPv6 address is the source.** An exit node with `forward_exit_egress` sends IPv6
  traffic from the host's own IPv6 address, as it does for IPv4. There is no switch for IPv6 alone,
  as in Go.
- **A host without IPv6 refuses at once.** The connection gets a reset and the datagram gets an ICMPv6
  error, so clients fall back to IPv4. If the host has an IPv6 route that leads nowhere, a connection is
  refused only after 10 seconds. A datagram is then not refused at all, so the client waits for its own
  timeout.
- **An upstream proxy carries TCP to IPv4 addresses only.** With `forward_exit_egress` and `exit_proxy`,
  IPv6 and UDP are refused, and a ping gets no answer. TCP over a 4via6 route works if the proxy can
  reach the IPv4 address that it leads to.
- **Exit traffic over IPv6 goes to public addresses only.** That is `2000::/3` without Teredo
  (`2001::/32`), and the NAT64 prefix `64:ff9b::/96`. A NAT64 or 6to4 address must hold a public IPv4
  address. The networks that the host is attached to are left out, except for
  the public address of the host itself. Private addresses need a subnet
  route.
- **4via6 needs a 4via6 route.** A wide route such as `fd00::/8` does not open 4via6 addresses.
- **Routes that are left out.** The node drops these prefixes with a warning: link-local, multicast,
  the tailnet's own range, and the forms that hold an IPv4 address. A 4via6 route must be at least a
  `/96` and have a site ID of at most 65535. The node drops it too if it leads only to loopback,
  link-local, multicast, broadcast or tailnet IPv4 addresses, or to `0.0.0.0`.
- **No large UDP datagrams.** A UDP datagram over IPv6 with more than 1232 bytes of data is dropped, in
  both directions. Neither side gets an error, because the node does not handle IPv6 fragments.
- **Short UDP receive queue.** A UDP socket of the program holds at most 32 datagrams, and at most 4 KiB
  of data, that the program did not read yet. It drops those that arrive while the queue is full.
- **App connector.** It learns and advertises IPv4 and IPv6 addresses, and it can advertise the IPv4, IPv6 and
  4via6 routes of the tailnet policy. It never advertises unspecified, loopback, link-local, multicast or
  reserved addresses, nor a default route. For IPv6 routes of the policy, the rules under "Routes that are
  left out" hold too. From DNS answers, it does not learn addresses of the tailnet.

### TUN mode: listeners of the program

A program that runs the node in TUN mode can open its own listeners with `tcp_listen`, `udp_bind`,
`listen_tls`, `serve_ssh` and `set_serve_config`, and can dial with `tcp_connect` and `dial`. The
node and the kernel then share the tailnet addresses. The program gets the packets for its own
sockets, and the kernel gets all others. The packet filter and `block_incoming` apply to both.

- **The program wins.** While its listener is open, peers do not reach a program of the host that
  listens on the same port. After the listener closes, they do. Go does the same. A port that the
  node picks itself can also be in use on the host. A UDP socket from `dial_udp` hides its local
  port in the same way.
- **Only for peers.** Programs on this machine do not reach these listeners at the node's own
  address, because the kernel keeps local connections. This includes Serve, which Go also offers to
  local programs. The other way round, the program reaches its own listeners at that address, but
  not a program of the host.
- **No fragments.** A packet that a peer sends in fragments, such as a UDP datagram that is larger
  than the MTU, does not arrive at a socket of the program. The node drops its first fragment, so a
  program of the host on the same port does not get the packet either. The exception is a packet
  whose first fragment arrived before the program opened its socket: the host can still complete it.
- **The PeerAPI, for peers only.** With `peerapi_port` set, peers reach the node's PeerAPI for
  Taildrop, exit-node DNS and Funnel. It has no socket on the host, so nothing on the physical network
  reaches it. The node advertises it at its tailnet IPv4 address, and it also answers at the IPv6
  one. The packet filter must allow the port, as in netstack mode. A program of the host that
  listens on the same port is hidden from peers for as long as the node runs.
- **Public Funnel connections need the PeerAPI.** Without `peerapi_port`, `listen_funnel` serves only
  the connections of peers, and `funnel_only` returns an error.
- **Names as in netstack mode.** `dial` and `query_dns` ask the node's own MagicDNS, with
  the tailnet's records, routes and DNS servers. With `accept_dns` off, `dial` finds only the names
  of nodes. A Linux host that cannot split DNS is an exception. If the node can reach no default DNS
  server of the tailnet there, it asks the DNS servers of the host for names outside the tailnet. That
  depends on the routes: if a server that it can reach does not answer, the name fails. While
  an exit node is selected, it asks such a server only through the tunnel, or directly on the local
  network if LAN access is on.
- **Not available:** `listen_service` and `register_fallback_tcp_handler`.

### Packets that wait in the node

The node limits the memory for received packets that it has not handled yet. The numbers are our own. Go
counts batches of packets instead of bytes.

| Where packets wait | Limit | At the limit | Counter |
| --- | --- | --- | --- |
| Read from a UDP socket | 1024 datagrams | The node stops reading. The kernel holds what comes, and drops what does not fit | None in the node |
| Before decryption, all peers and relays together | 4 MiB | The node stops reading from the sockets and the relays. It drops nothing for lack of room | None needed |
| For the TUN device | 8 MiB | The newest packets for the device are dropped | `tun_device_queue_full_dropped_packets` |
| For the sockets of the program, beside a TUN device | 8 MiB | The newest packets for these sockets are dropped | `tun_netstack_queue_full_dropped_packets` |
| After decryption, for each network stack and for the TUN mode | 8 MiB each | The newest packets for that one are dropped | `dataplane_overlay_queue_full_dropped_packets` |

A packet counts as at least 512 bytes. A single packet over the limit still passes if the queue is empty.

- **A slow TUN device loses packets.** Go does not drop a packet for the device. When the queue of one
  peer is full, the routine that reads that receive path waits, and every other peer whose packets
  arrive on the same path waits with it. Here the other packets go on.
- **A relay connection can close after a network change.** If the data plane takes nothing for 3 s after
  the change, the connection closes, as in Go. Packets that were not read yet are lost. The home
  connection is opened again at once, the others when they are needed.
- **A waiting relay reader sees everything later, as in Go.** The node can go on sending to a peer that
  has left that relay. It can also choose another home relay if it reads nothing from its own for 8 s
  and a network check gets no answer from it either.

### Linux: after a node stops

A node in TUN mode removes its routes, policy rules, firewall rules and DNS settings when it stops.
This is short unless a host program such as `ip` or `iptables` hangs. Each program has a time limit,
so the removal ends after about 41 seconds if every program hangs. Programs that are slow but do not
hang can take longer together.

`Device::shutdown` waits for this, but not longer than its timeout. After that the removal goes on in
the background, and the end of the process cuts it off. If you end the process after it, call it
without a timeout. The Python, Elixir and C bindings wait 5 seconds at most, and the Python binding 6
seconds if its runtime is stuck.

If the removal fails or is cut off, policy rules, firewall rules and `throw` routes can stay on the
host, as after a crash. A stop that ends logs an error with what is left. The next start of a node in TUN
mode replaces them. A new node cannot start in TUN mode while the old removal still runs. It ends with an
error, so start it again later.

One of these firewall rules lets in the UDP port of the node. While it stays, another program that
listens on this port can get traffic that the firewall would drop without the rule. That includes traffic
from `100.64.0.0/10` outside the tunnel. The next start takes the rule out, also if the node then uses
another port, or `NetfilterMode::Off`. There are four exceptions:

- The node ran with `NetfilterMode::NoDivert`, and the next one runs with `NetfilterMode::Off`. The old
  rules have no mark of the node then, so they stay.
- The next start is refused, for example because of the routes below.
- The next node does not run in TUN mode.
- A firewall program hangs or fails while the next node starts. The node can start all the same, and then
  the old rule can stay. After a program that did not end in time, the node tries again by itself. After
  another failure it may not, so look for the rule with the commands below. The log has a warning.

To take the rule out by hand, look for it with `iptables -S ts-input` and `ip6tables -S ts-input`. Delete
it with `iptables` or `ip6tables` and the line that you see, with `-D` in place of `-A`. If the rules come
from `nft`, `nft -a list ruleset` shows the rule with its handle. Delete it with
`nft delete rule ip filter ts-input handle <number>`, or with `ip6` in place of `ip`.

On a persistent TUN interface, other routes of the node can stay too, because the interface does not go
away with the node. The routes in table 52 have the protocol number 82. The next start on the same interface
takes them over, and then removes those that it does not need.

If table 52 holds any other route, the node refuses to start and removes no route or rule. That can be a
route of another VPN program, or one that a crash of version 0.71 or older left, because those versions did
not set the number. The error names the route, says why it does not count as one of the node, and gives the
command that removes only that route. If the words of the command also fit another route in the table, there is
no such command. Look at the routes then, and remove the foreign one by hand. Then look at the routes again,
because Linux can remove the other route instead. If another program uses the table, stop that program instead.

On a kernel without policy routing, the routes are in the table `main`, next to those of the host. The next
start on the same interface takes over the ones with the protocol number 82 there too. It deletes no other
route in `main`, and such a route does not stop the start. If one of them goes to the TUN interface, the log
names it once, unless the node replaces it. If several of them have the destination and the metric of a route
that the node adds, it replaces only one, and the log does not name the others. The log also gives the command
that removes only that route, if there is one, as for table 52. There is also none if the command would fit a
route that the node can add later, unless the file `rt_protos` of the host gives the number 82 a name. An
old route in `main` can come from an administrator, or from a crash of version 0.74 or older, because those
versions did not set the number in `main`. The `ip` program of BusyBox does not show the number. With it, the
node takes no route in `main` over and names none, so remove old ones by hand.

A route in `main` with the same destination and metric as one that the node needs is replaced, as before, also
if it goes to another interface. Over IPv4 that can be the route of the local network. The metric is 0 for
IPv4 and 1024 for IPv6. Nothing in the log says so, and a stop does not bring the old route back.

If the node that crashed used an exit node on such a kernel, its routes in `main` still send all traffic of the
host into the interface that nobody reads. The next node cannot reach its control server then, so it does not
get as far as taking the routes over. The host stays off the network, and no traffic goes around the exit
node. The start logs an error that names these routes, with a command for each one where that is safe. With
BusyBox it gives no command. After you remove the routes, the traffic of the host leaves directly until the
node uses the exit node again.

Use a command from such an error or warning only before the node starts, or while it is stopped. Later it can
remove a route of the node, and then the traffic for that destination leaves the host directly.

#### A start that fails after a crash

If a start fails on such an interface, for example because of a route in table 52, its stop leaves the routes
and the policy rules of the crashed node there. The address also stays if the interface had it before, or if it
is the last IPv4 address there and the old IPv4 routes need it. This is the same after each further start that
fails.

The firewall rules of the crashed node do not always stay. A start takes them out or replaces them before its
routes go in, and a start that then fails does not bring them back. The rules that it added stay with the old
routes, so the UDP port of the node can stay open. The next start that works replaces them, and its stop takes
them out.

There are two exceptions on a kernel without policy routing. A node that uses no exit node starts also if it
cannot read the main table, and logs a warning. If such a start fails later, its stop takes out the routes that
it put in, also where they replaced old ones. And a start that fails can leave a route of its own in the place
of an old one on the interface with the same destination and metric. The new route has no gateway or other
options.

If the crashed node used an exit node, **the host then stays off the network, and this is on purpose**. Its
routes still send the traffic into the interface, where no node reads it. Without them the traffic would leave
the host directly. This is also so if the new node uses no exit node, because its start did not get far enough
to take the routes out. `throw` routes stay too, so the local network is in reach if it was before.

This holds only for the traffic that the old routes and policy rules send into the interface. What went around
the exit node before the crash still leaves the host directly. That is so for IPv6 if it is off on the
interface, and for traffic that a policy rule of another program sends elsewhere. See
[TUN mode: IPv6](#tun-mode-ipv6).

The log says so when the failed start stops. There are two ways to end it:

- Remove the reason, which the error names, and start the node again. None of this traffic leaves the host
  directly in between.
- To go online without the exit node, run `ip link set dev <interface> down`, with the name of the TUN
  interface from the log. Linux then takes out all routes to this interface, for IPv4 and IPv6, and the traffic
  leaves the host directly. The next start can use the interface again.

The log gives this command only if it is sure that the routes are from this library and that the interface is
persistent. The `ip` program of BusyBox does not show either. Then, and also if the node cannot read the routes,
the log only says that it does not know whether routes of an earlier run are there.

On a kernel without policy routing, a node with an exit node does not start if it cannot read the main table.
It could not tell which routes were there before, and a start that fails could take them out.

A program that uses `ts_host_net` directly has to call `HostNet::address_was_there` before the first apply, if
the interface had the address. Otherwise the stop takes the address off, and Linux can delete the IPv4 routes
with it.

### macOS: one node in TUN mode

Only one node on a Mac can run in TUN mode. Every node routes the MagicDNS address,
`100.100.100.100`, into its own interface, and macOS holds one such route. A second node, this
library's or Go's `tailscaled`, cannot add it. A node of this library then does not start and names
the route in its error. Run further nodes in netstack mode.

### macOS: two versions in TUN mode

Nodes on the same Mac keep their DNS settings apart with file locks and with the interface name in
each setting. Versions before this one do neither. When a node of such a version starts or stops, it
removes the DNS settings of every other node, and a newer node that starts or stops removes the
settings of the older one. Update all nodes on a Mac together.

### macOS: DNS settings that stay after a node stops

The last node that stops on a Mac also removes the DNS settings of nodes that were killed. It waits up
to 30 seconds for another process that is changing these settings. A process that dies stops blocking at
once, so only a live process that hangs can make the wait run out. The node then removes only its own
settings and logs a warning. The next start of a node in TUN mode removes the rest, and so does a call
to `tailscale::clean_up_dns()`.

`Device::shutdown` waits for all of this, but not longer than its timeout. Give it more than 30
seconds, or no timeout, before you end the process.

The lock files are in `/var/run/tailscale-rs`. If that directory exists but is a symlink, belongs to
another user, or lets others write to it, a node does not install any DNS settings and reports the
reason as a health warning.

### macOS: Local Network Privacy

On macOS 15 and later, a process needs the Local Network permission before it can send to other
devices on its own LAN. When a UDP send is blocked, it fails with `EHOSTUNREACH`. Apple's
[TN3179](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy)
says macOS allows local network access automatically for any daemon started by `launchd`, any
program running as root, and command-line tools run from Terminal or over SSH (with their child
processes). The exception for `launchd` daemons does not apply to `launchd` agents.

A `launchd` daemon that sets `UserName` to a non-root user has still been reported blocked, and it
cannot show the permission prompt. This was reported against macOS 26.6.2 (issue #646). It
contradicts the technote, and we have not found an Apple statement that explains it. Sends to the
default gateway and to hosts outside the LAN still work. The reporter also observed that replies on
a UDP flow the LAN peer started get through; Apple's technote does not document that.

What this means for a node built on this library:

- Peers on the same LAN may not get a direct path, so they stay on DERP. Peers elsewhere are not
  affected.
- Go's `tailscaled install-system-daemon` installs a root LaunchDaemon, so it never runs into this.
  The Tailscale Mac app asks the user for the permission. Neither Go nor this library works around
  it in code.

To avoid it, do one of these:

1. Run the daemon as root: leave `UserName` out of the plist. This is what Go's `tailscaled` and
   [tailscaled-rs](https://github.com/GeiserX/tailscaled-rs) ship.
2. On macOS 15.5 or later, mark your LAN as allowed for every program on the Mac, then restart:

   ```bash
   sudo defaults write com.apple.network.local-network AllowedEthernetLocalNetworkAddresses -array "192.168.1.0/24"
   sudo defaults write com.apple.network.local-network AllowedWiFiLocalNetworkAddresses -array "192.168.1.0/24"
   ```

   Replace `192.168.1.0/24` with your LAN. This setting applies to the whole Mac, so only use it
   on a machine you manage.
3. If your router supports hairpin NAT, LAN peers can reach each other directly through the router's
   public address. The node learns the private and hairpin addresses that a peer's pings come from
   (#639).

# Upgrading

What to change in your code when you move to a new version. The newest version comes first. All
changes are in [CHANGELOG.md](CHANGELOG.md).

## Next version

Your code does not have to change for this version, unless one of these is true for your program:

- **It builds `Config` or `RelayServerStatus` with every field by hand.** Both have new public fields. End the
  value of `Config` with `..Default::default()`. For `RelayServerStatus`, add `last_error` and
  `disabled_by_control`.
- **It runs an app connector for apps with link-local or reserved addresses.** The node no longer advertises
  these, also if the policy of the tailnet names them. It also refuses a wider route from the policy that
  contains such a range, for example `168.0.0.0/6`. A 4via6 route must be at least a `/96` and have a site ID of
  at most 65535, as for `advertise_routes`. Write the parts that you need as smaller routes. From DNS
  answers, the node no longer learns addresses of the tailnet.

An app connector now also advertises IPv6 addresses. If peers should reach the apps over IPv6, the rules of the
tailnet must allow it.

## 0.77.2

Your code does not have to change for this version. A node now does some things differently:

- **A node that was removed from the tailnet does not come back by itself.** Its state is now `NodeRemoved`, or
  `Expired` with a newer Headscale. To bring it back, call `Device::login`, or start your program again with
  an auth key that is still valid. Before, the node registered again each time it lost its connection to
  control. With a valid auth key, it then came back as a new node. Without one, it stayed in its old state.
- **An ephemeral node with an auth key is different: it logs in again by itself, one time for each removal.**
  `Config::ephemeral` is on by default. Control removes such a node when it is offline for some time, so this
  keeps it running. Go's client waits for a login here too. To keep such a node out, also revoke its auth key.
  While Tailnet Lock is on, the auth key must be signed for the lock. With a newer Headscale, the state is
  `Expired`, and an ephemeral node waits for a login like all others, unless `Config::reauth_on_expiry` is on.
- **A removed node does not hold back the traffic of the host.** In TUN mode, the host gets its own routes and
  DNS servers back, also if an exit node is selected. Its traffic then leaves directly. This was already so for
  a node with an expired key. `Status::health` has the warning `exit-node-bypassed` while this is so. An
  ephemeral node keeps its routes and DNS settings while it logs in again by itself.
- **The state is `NeedsMachineAuth` when an admin takes back the approval of a node that runs.** Before, it
  stayed `Running`.
- **`AsyncControlClient::connect` in `geiserx_ts_control` does not log a removed node in again.** Its stream then
  gets no more maps and does not say why. Use `start_registered` to see the removal. With a newer Headscale, both
  streams get a map whose own node has an expired key.

## 0.77.1

Your code does not have to change for this version, unless your node has `block_incoming` on and peers use it as
a subnet router, an exit node or an app connector, or for its DNS. It now refuses their new connections there too,
as a Go node does. To go on serving them, do this in this order:

1. Change the rules of your tailnet first. Allow peers the subnets, the apps or the internet behind the node, and
   nothing on the address of the node itself. There is one exception: an exit node or app connector that answers
   DNS for peers needs TCP to its `peerapi_port`.
2. Then turn `block_incoming` off. From then on, only these rules keep peers away from the node itself.

## 0.77.0

Your code does not have to change for this version, unless one of these is true for your node:

- **It has `0.0.0.0/0` or `::/0` in `advertise_routes`.** Set `advertise_exit_node` instead. Go accepts
  the two routes there, and this engine no longer does: it drops them with a warning in the log. The same holds
  for `Device::set_advertise_routes`, which still succeeds then.
- **It has `peerapi_port`, but not both `forward_exit_egress` and `advertise_exit_node`.** It no longer answers
  the DNS questions of peers at all, also not for names of the tailnet: they get the HTTP status 403. This is so
  too for a node with neither of the two. Set both for an exit node. An App Connector answers as before.
- **It has `accept_dns` off.** It now answers the DNS questions of peers, as a Go node does. Before, it refused
  them. To answer none, leave `peerapi_port` unset.
- **It answers the DNS questions of peers, and neither `exit_node_dns` nor `exit_proxy` is set.** They now go to
  the DNS server of the host, not to those of the tailnet. Names with split DNS in the tailnet resolve only if that server knows them.
  To keep another server, set `exit_node_dns`.
- **You read its log for the addresses that peers visit.** They are now only at the level `debug`.

Open connections now end when the route that carries them is no longer advertised.

## 0.75.1

Your code does not have to change for this version, unless it uses `ts_host_net` directly.

This is about an exit node with LAN access, and a DNS server on the local network. The node now asks the
system which interface its route to the server uses. Some hosts can get no answer from that server where they
got one before: those with a routed bridge, a point-to-point link or two cards in one network. That is so if
the route to the server leads through an interface with no address, with the address of another one, or
outside the subnet of the server. On Windows it is so if two interfaces that are up have the address that the
host uses for the server.

The log names the server, the interface and the reason. For a server over HTTPS, it does so only at the level
`debug`. To get answers again on Linux and macOS, let the route lead through the interface that has an address
in the subnet of the server, and let it use an address of that interface. On Windows, let only that interface
have the address that the host uses for the server.

### Linux: a start that fails after a crash

This is about a node in TUN mode on a persistent TUN interface. If a node with an exit node crashes there and
the next start fails, the host now stays off the network. This is on purpose. Before, the stop of the failed
start opened the host, and its traffic left directly, without the exit node.

To end it, remove the reason that the error names, and start the node again. To go online without the exit
node, run `ip link set dev <interface> down` with the name of the TUN interface. The log gives this command if
the node is sure whose routes these are. See
[docs/caveats.md](docs/caveats.md#a-start-that-fails-after-a-crash).

If your program uses `ts_host_net` directly, call the new `HostNet::address_was_there` before the first
`apply_routes` when the interface had the address of the node before.

On a kernel without policy routing, a node with an exit node now refuses to start if `ip route show table main`
fails. Before, it started and wrote a warning to the log.

## 0.75.0

Your code does not have to change for this version.

### What a node does differently

- With the `acme` feature, a node asks the certificate authority (CA) when to renew a certificate. It renews
  at a random time in the window that the CA names. Without an answer, it renews after two thirds of the
  lifetime, as before. If you have your own `CertIssuer`, it works as before. To use the times of the CA
  there, implement the new methods `renew` and `renewal_info`.
- This is about an exit node with LAN access. The node asks a DNS server on the local network only through the
  interface and from the address that the host uses for it. If the routes lead there through another
  interface, the node does not ask the server. It also does not ask if two interfaces in the subnet of the
  server have that address. [docs/caveats.md](docs/caveats.md) names the exceptions.

### Linux without policy routing

This is about a node in TUN mode on a persistent TUN interface.

- The node now marks its routes in the table `main` with the protocol number 82. After a crash, the next
  start takes over the routes with this number.
- Version 0.74 and older set no number there. If such a version crashed, its routes stay. The first start
  can log a warning for each one, with a command that removes only that route, if there is one.
- If the crashed node used an exit node, the host has no network until you remove its routes. The start now
  logs an error that names them.
- Use a command from such a warning or error only before the node starts, or while it is stopped. Later it
  can remove a route of the node.
- The `ip` program of BusyBox does not show the number. With it, remove old routes by hand.

## 0.74.0

### What you change in your code

- `Config` has the new fields `tailnet`, `program` and `cert_dir`, in `tailscale` and in `ts_control`. Add
  `..Default::default()` where you build one with all its fields.
- A program that sets `auto_update_apply` must also set `ProgramInfo::can_update` in `Config::program`, or
  control no longer hears that the node allows updates. Set it only if your program can update itself.
- A daemon that is not an embedding program sets `ProgramInfo::package` to an empty string, or to the kind
  of its package. It says in `ProgramInfo::state_encrypted` whether it keeps the state encrypted.
- `HostInfoData` has the new fields `desktop`, `device_model` and `go_arch_var`. Its `machine` is empty on
  Windows, and `distro` can name a system such as `synology` or, on Windows, `Server`.
- `tsnet::Server` has the new field `tailnet`, and `tsnet::Error` the new variants `WrongTailnet` and
  `UnknownTailnet`. If your own `StateStore` encrypts what it writes, implement `is_encrypted`.
- With the `acme` feature, set `Config::cert_dir` to a folder that stays. Otherwise each new start that needs a
  TLS certificate still orders a new one, and Let's Encrypt gives 5 per 7 days for the same names.
  `tsnet::Server` sets it to `certs` in its state directory, also in the default one. The first start with
  the folder orders one more certificate. Private keys of old names stay in the folder. The C library, the
  Python `Device` and Elixir have no option for the folder yet.

### Data that the node sends to the control server

The node now tells the control server more about itself. Go's client v1.106.8 sends each of these too.

These are new:

| Field | What it says | When the node sends it |
| --- | --- | --- |
| `Hostinfo.ShieldsUp` | The node refuses incoming connections. | With `Config::block_incoming` |
| `Hostinfo.ExitNodeID` | The ID of the exit node that this node uses | While an exit node is selected and known. Each change is sent. |
| `Hostinfo.UserspaceRouter` | The subnet router runs in user space. | Always, as `true` |
| `Hostinfo.StateEncrypted` | Whether the state of the node is stored encrypted | Always from `tsnet::Server`. Otherwise when `ProgramInfo::state_encrypted` is set. |
| `Hostinfo.GoArchVar` | The variant of the processor that the program was built for, such as `v8.0` | On x86 and 64-bit ARM |
| `Hostinfo.Desktop` | Whether the host runs a desktop | On Linux |
| `Hostinfo.DeviceModel` | The model of the device, such as `Raspberry Pi 4 Model B Rev 1.2` | On Linux, when the host names one |
| `RegisterRequest.Tailnet` | The tailnet to join | When `Config::tailnet` or `tsnet::Server::tailnet` is set |
| `MapRequest.DebugFlags` | `netstack`: the subnet router runs in user space. | Always |
| | `warn-router-unhealthy`: the host refused the routes or addresses of the node. | While that is so |
| | `warn-etc-apt-source-disabled`: an upgrade of the distribution turned off the apt source of Tailscale. | On Linux, when that is so |

These fields of `Hostinfo` existed before and can now have another value:

- `Userspace` is `false` for a node with a TUN device. It was always `true`.
- `Package` has the value of `ProgramInfo::package`. The default is `tsnet`, as before.
- `Container` is `true` on Linux if that package is `container`.
- `AllowsUpdate` also needs `ProgramInfo::can_update`.
- `OSVersion` has the version of Windows. It was empty there.
- `Machine` is empty on Windows. It was the architecture of the program.
- `Distro` and `DistroVersion` know Synology, QNAP, TrueNAS, Unraid, OpenWrt and other systems. `Distro` is
  `Server` on Windows Server.
- `Cloud` can also be `azure`, and it is `gcp` on old machines of Google too.

A logout now sends the same `Hostinfo` as a registration. Before, it left out the routes, the tags, the
services and the network facts of the node.

To find these facts, a registration or logout does two new things on Linux:

- It runs `loginctl` to look for a desktop, for at most 100 ms. The first answer after one minute is final.
- If the firmware looks like a virtual machine of Azure or an old one of Google, it asks the metadata server
  of the cloud at `169.254.169.254`. It does so once, with one or two requests and for at most 2 seconds in
  all. It asks again only if a logout timed out during the first request, or if several nodes of one process
  register for the first time at the same moment. A Hyper-V machine outside Azure asks too, because its
  firmware looks the same.

### Firewall on Linux

- With the firewall rules of the node, its UDP port is now reachable from `100.64.0.0/10` outside the
  tunnel, as in a normal start of Go.

## 0.73.0

### DNS on Linux

- In TUN mode on a host without systemd-resolved, a node now replaces `/etc/resolv.conf` while it runs.
  Where Debian's `resolvconf` or openresolv manages that file, the node gives its settings to that program
  instead. Before, it left DNS alone and gave a health warning. If you do not want that, set
  `Config::accept_dns` to `false`, or call `Device::set_accept_dns(false)` on a running node.
- If the node crashes on a host where it sets DNS in one of these three ways, names do not resolve on
  that host until the node starts again in TUN mode. The start puts the old settings back before it
  contacts the control server. To repair the host without a start, call `tailscale::clean_up_dns`.
- In TUN mode with NetworkManager 1.26.0 to 1.26.5 and systemd-resolved, setting DNS now needs `nmcli`,
  which comes with NetworkManager.

## 0.72.1

### Data that the node sends to the control server

- `WorkingICMPv4` is new. It says whether a DERP server answered an ICMP ping in the last netcheck, as in Go.
  `false` can also mean that the node sent no ping, because UDP works or because the program may not open a
  raw socket.

### DNS for exit-node clients behind `exit_proxy`

- A node with `Config::exit_proxy` now sends the DNS-over-HTTPS questions of its exit-node clients through the
  proxy, like their other traffic. The proxy must allow connections to these DNS servers, usually on port
  443. It carries only IPv4. If it does not reach a server, there is no other way for these questions.

## 0.72.0

### A node whose key expires stays offline

`Config::reauth_on_expiry` is now `false` by default, as in Go. It was `true`. A node with an auth key no
longer logs in by itself when its node key expires, at its date or because an admin expired it. It shows
`DeviceState::Expired` and has no connection to the tailnet until your program logs in.

- For a node that runs unattended, set `reauth_on_expiry: true` to get the old behavior back. The node then
  also comes back after an admin expired its key. Or turn off key expiry for the node in the admin console.
- To log in from a running program, call `Device::login(LoginFlags::default())`. It uses the auth key of the
  device. Without one it gives a login URL.
- A start with an expired key logs in again, with either value. See the next section.
- A stored `ts_control::Config` without the field `reauth_on_expiry` changes too. Add the field to keep `true`.
- C, Python and Elixir have the new option `reauth_on_expiry`: the last field of `ts_config`, and an option of
  `connect`. These packages have no call to log in yet. After an expiry without the option, start the program
  again with an auth key that is still valid. The node stays the same machine.
- For C, compile your code again with the new header. The size of `ts_config` stays the same, but the new
  field is in bytes that an older program does not set. Zero the struct, and set the field to `true` or `false`.
- `tsnet::Server` has the new default too, as in Go. In Rust, set the option with `Server::configure`. The
  `Server` type of the C, Python and Elixir packages has no such option. A program that needs it there uses the
  device type instead: `ts_init` with `ts_config` in C, and `connect` in Python and Elixir.

### A start with an expired key logs in again

A device that started with an expired node key got `RegistrationError::KeyExpired` and stayed offline. Now it
makes a new node key and logs in, as Go does. With an auth key it does that at once. Without one it shows
`DeviceState::NeedsLogin` with a login URL. The node keeps its machine key, its node ID and its address.

- A restart with an auth key that is still valid brings an expired node back, also after an admin expired
  its key. To keep a node out, revoke its auth key and delete the node on the server. Do both: a deleted
  node joins again with an auth key that is still valid.
- Save the new keys, as you do after any login: `Device::watch_key_state` shows them once control has accepted
  the new key. The old ones are good enough for another login if the program ends before it saved them.
- `Config::rotate_node_key()` is no longer needed for this.
- To replace a node key that is still good, start the device once with the new
  `Device::new_with_login(&config, auth_key, LoginFlags::INTERACTIVE)`. It registers once, so an auth key that
  works only once is enough. The old key stays valid until control has accepted the new one.
- `Device::login` works on a device whose first registration was refused. It returned `LoginError::Starting`.
- With Tailnet Lock the new node key needs a signature, and this library cannot sign it with the old one yet.
  The device then reports the new `RegistrationError::TailnetLocked` and sends no new key. It does the same if
  it cannot read its stored lock. Use an auth key that is signed for Tailnet Lock.
- If the tailnet no longer uses the lock, call `Device::tka_force_local_disable()` on that device. It removes
  the stored lock from this node, and the login of the start goes on by itself. If a
  `Device::login` was refused before, call it again. `LoginError::Starting` then means that the login of the
  start is still going on, and that you need no other.
- After `Device::tka_force_local_disable()`, save the state from `Device::watch_key_state`. The node keeps its
  identity, and with the saved state it never accepts that same lock again. Without it, the node can accept
  the lock again after a restart. The call now also removes a stored lock that cannot be read. The node can
  then accept the same lock again in any case.

### Files on Windows

- Only the user of the program and Administrators can open the key file now, in any folder. Before, the
  file took its rights from its folder. So another account without administrator rights can no longer read
  a key file that it shared before. A key file of an older version is changed at the next start. If the
  file belongs to another account, the node leaves it alone and gives a warning.
- A key folder that exists keeps its rights, unless its name is `tailscale`. Others who can write to the
  folder can still delete or replace the key file. The log warns about that. A key folder that the node
  makes is private.
- The folder of the netmap cache (`Config::netmap_cache_dir`) is now private too. For a folder of an older
  version that others can reach:
  - If it has only files of the cache, the node makes it private. If others could write to it, the node
    also deletes the cached netmap and does not use the stored Tailnet Lock chain. The next connection to
    the control server brings both back.
  - If it has other files too, the node does not use it and does not change it. It starts without the
    cache, and the log has a warning. Give the cache a folder of its own.
- A drive without access lists, for example with FAT, cannot protect these files. The node then starts
  without the cache. It still writes the key file, and the log has a warning.

### Linux: a persistent TUN interface after a crash

If version 0.71 or older crashed on a TUN interface that outlives the node, its routes in route table 52 have
no mark. The new version refuses to start until they are gone, as the old one did. The error names the route
and gives the command that removes it. This is needed only once. After a crash of 0.72.0 or later, the next
start takes over the routes by itself.

## 0.71.0

### Types of the control protocol

These changes are in `ts_control_serde`, `ts_packetfilter_serde`, `ts_nodecapability`,
`ts_peercapability` and `ts_control`. A program that uses only `Device` does not need them.

- Text is `Cow<str>`. It was `&str`, which cannot hold text that control sent with a JSON escape. This
  includes the keys of maps, for example in `DisplayMessage` maps, `DnsConfig::routes` and
  `ts_packetfilter_serde::Map`. Write `"name".into()` where you build a value, and `&*text` or
  `as_deref()` where you need a `&str`.
- `NodeCap`, `StableNodeId`, `ServiceName` and `ServiceActionType` hold such text and are no longer
  `Copy`. Read them by reference, or clone them.
- `ServiceProto` and `DnsResolverAddr` have the new variant `Other`, with the text of a value that this
  version does not know. Add an arm for it. `ServiceProto` is now `ServiceProto<'a>`.
- `LinkType::Other` holds a `Cow<str>`. It was a `&str`.
- `FilterRule` has the new variant `Refused`, for a rule that makes the whole packet filter invalid. If you
  apply rules yourself, allow nothing while any chunk has such a rule.
- `PacketFilterRules::named` in `ts_control` is private. Use `PacketFilterRules::chunks()`, which gives the
  name and the chunk. It gives nothing while the filter is refused.
- `RegisterResponse::node_key_signature` holds the bytes of the signature. It was their base64 text.
  Remove your own base64 decoding.
- `ts_control_serde::util` no longer has these functions:
  - `deserialize_base64_string`: decode the text in your own code.
  - `deserialize_string_option`: use `text`, take empty text as `None`, and parse the rest.
  - `null_values_dropped`: use `ts_packetfilter_serde::deserialize_map`. It takes a function that returns
    `None` for an entry to leave out.
- `ts_control_serde::util::deserialize_string_list` now needs `T: DeserializeOwned`. It was
  `T: Deserialize<'de>`. Use a type for `T` that owns its text, for example `String` in place of `&str`.

### Packet filters

- A packet filter with a rule that this node cannot apply now allows nothing, as in Go.

### Taildrop

- Taildrop permission is checked when the upload starts, as in Go. There is no limit for the total time
  of an upload any more. So an upload already in progress completes even if the peer's permission is
  withdrawn meanwhile. It still ends if the address moves to another peer, or if no data arrives for 5
  minutes.
- An upload now fails if the receive folder is replaced while the upload runs, so the sender does not
  take the file as delivered. This is stricter than Go on purpose. Go uses only the path of the partial
  file, so it can publish another partial file that is at the same path.

### Certificates

- `CertError` has the new variant `RateLimited`. Add an arm for it where you match all variants.
  `Device::cert_pair`, `Device::get_certificate` and `Device::listen_tls` return it when the CA limits
  how much it issues. Before, this was `CertError::Acme` with the answer of the CA as text.
- `retry_after` says how long to wait. Before that time, a call that needs a new certificate asks the
  CA nothing and returns the same error, with the time that is left. A cached certificate that is
  still good enough for the call is returned as before. If you answer HTTP requests, send status 429
  with `Retry-After`, as Go's LocalAPI does.
- A new certificate takes about 30 seconds longer. The node now gives the DNS records for the CA time to
  spread, as Go does. Check your own time limits around the calls that can order one.
- A TLS listener now refuses handshakes for a name that control has withdrawn from the node, as in Go.
  It serves the name again when control gives it back. A logout withdraws every name, until the first
  network map of the next login.
- `CertCache::resolver_for` now also takes the `CertIssuer` that says whether the node may hold the
  certificate. Pass the issuer that you order with. `CertIssuer::owns` is called on every handshake, so
  it must not block.

### MagicDNS

- Names under a custom search domain from control now go to the configured split-DNS or default
  resolvers instead of returning `NXDOMAIN`. Only this node's own tailnet suffix is a local
  MagicDNS zone.
- Unknown names under this node's own MagicDNS suffix now return `NXDOMAIN` (with the zone's SOA)
  for `TXT`, `MX`, `ANY`, and `SOA` queries instead of `NODATA` or `NOTIMP`, matching Go
  tailscaled.

### Encrypted nameservers

- DNS over HTTPS needs TLS 1.3, as in Go. A custom `https://` nameserver that has only TLS 1.2 is no
  longer asked, so names that only this server answers do not resolve. If your tailnet has such a
  nameserver, turn on TLS 1.3 there before you upgrade the nodes. Or set another nameserver in the DNS
  settings of the tailnet. The public providers that the node knows by address need no change.

### Forwarder

- `ts_forwarder::RealDialer::dial_udp` has a third argument, `src_port: u16`: the source port that the
  client uses. Add it where you implement the trait. Bind that port if it is free, as `DirectDialer`
  does, or ignore it. Add it where you call the method too, and pass 0 if any port will do.
- `tailscale::Config` and `ts_control::Config` have the new field `forward_memory: Option<usize>`. Set it
  to `None` where you list all fields of the struct.
- With `None`, the flows that a subnet router or exit node forwards can take 1.5 GiB together, or more if
  you set larger TCP buffers. Set `forward_memory` to a number of bytes if the host has less to spare.
- The default memory has room for 3072 TCP connections, of which one peer can have 2048 if it is alone.
  Before, all peers together had 2048 in all-port mode, and each port had 512. More open connections
  slow down all flows, because the netstack looks at every one for each packet.
- The limit for open files can lower these numbers. Forwarded flows use at most three quarters of the
  files that the process may open, and each flow takes one. With 1024 files, which is common on Linux,
  that is 768 flows, 512 of them for one peer. With 256 files, which is common on macOS, it is 192 and
  128. All 3072 connections need a limit of 4096 files.
- On a busy router, raise the soft limit before you start the process, for example with
  `ulimit -Sn 4096`. The hard limit (`ulimit -Hn`) must allow the value. Go raises the soft limit by
  itself.
- Code that uses `ts_forwarder` directly gets 3072 sockets for all flows, TCP and UDP together. This
  default does not look at the limit for open files. To change it, set `FlowLimits::sockets` and pass
  the limits to `Forwarder::set_flow_limits`.

### Browser URLs from control

- A login URL from control that fails the server's URL rules is now refused instead of shown:
  startup registration reports `RegistrationError::Control` and an interactive login reports
  `AuthKind::Rejected`, without including the refused URL. Go refuses only to open the browser and
  still shows the URL in status; this crate stays stricter on purpose.

### Logout

- `ts_control::LogoutError` has the new variant `CacheClearFailed`. It is returned when control
  confirmed the logout, but removing the local cached network map failed; a second logout retries
  the removal. Add an arm for it where you match all variants.
- For this case the C function `ts_logout` returns -2. Call it again before `ts_deinit`. It returns -1
  for every other error, and then it is not confirmed that the device is logged out.

### DERP client

- `ts_derp::RecvEvent` has the new variant `Ping([u8; 8])`. Outside callers that drive
  `ts_derp::Client::recv_event` directly must handle `RecvEvent::Ping(payload)` and answer it with
  `ts_derp::Client::send_pong(payload)` off the read path so a stalled write cannot block reads.
  Callers using `ts_derp::Client::recv_one` continue to have pings answered automatically.

### Network stack handles

- `ts_netstack_smoltcp_core` has the new type `SocketId`. It replaces smoltcp's `SocketHandle` in
  `Request::handle`, in the responses `Connected`, `Accepted`, `Bound` and `Opened`, and in the `handle`
  argument of `request`, `request_blocking`, `request_nonblocking` and the methods of `HasChannel`. Take
  it from the response that opened the socket and send it back with each command. Change the type where
  you store it. You cannot make one from a `SocketHandle`.
- A command for a socket that the stack has freed now always gets `Error::missing_socket()`, or `Ok` for
  the `Close` of a UDP or raw socket. Before, it could reach a later socket.
- If you use `TcpStream`, `UdpSocket`, `RawSocket` or `TcpListener`, you have nothing to change.

### TLS pins and DERP dialing

- `ts_derp::TlsValidationConfig` has the new variant `InvalidPin`. Add an arm for it where you match
  all variants. An unreadable `sha256-raw:` pin now produces `InvalidPin` and fails closed instead of
  falling back to public-PKI hostname validation.
- Pinned DERP certificates (`ts_tls_util::connect_pinned`) now check `notBefore`/`notAfter` validity
  dates, verify a matching DNS SAN when dialed by hostname (IP literals and empty DERP hostnames skip
  the SAN check), and reject extra certificates unless they are DERP metadata certificates. Single-label
  wildcards such as `*.lan` are not accepted in pinned SANs. Regenerate any self-signed DERP or test
  certificate that lacks a matching SAN or has expired. The `sha256-raw:` pin covers the whole certificate,
  so compute it again from the new certificate and update it wherever you set it.
- `ts_netns::connect_tcp_host` and `connect_tcp_host_where` now need the time driver of Tokio when a name
  has more than one address, and panic without it. If you build the runtime yourself, call `enable_time` or
  `enable_all`.

### Control Noise handshake

- `ts_control_noise::Error` has the new variant `ServerError(String)`. Add an arm for it where you
  match all variants. `ts_control` logs the refusal text escaped and shortened, and maps it to
  `InternalErrorKind::NoiseHandshake`.

### C API (`ts_ffi`) configuration validation

- `ts_init` and `ts_init_from_key_file` now return `NULL` when given malformed or non-UTF-8
  configuration text instead of falling back to defaults or dropping entries:
  - `control_server_url` must be `NULL`, `""` (both select the default server), or a valid UTF-8
    URL.
  - `hostname`, `client_name`, `exit_node`, and `auth_token` must be `NULL` or valid UTF-8.
  - Every non-`NULL` entry in `tags` must be valid UTF-8.
  - Every non-`NULL` entry in `advertise_routes` must be valid UTF-8 and a valid CIDR prefix.

### C API (`ts_ffi`) IPv6 address layout

- `ts_in6_addr_t` is now `uint8_t[16]` in network byte order (matching `ts_in_addr_t` and POSIX
  `struct in6_addr`), instead of `uint16_t[8]` in host byte order. On little-endian platforms,
  bytes passed to or read from `inet_ntop` and `inet_pton` are no longer byte-swapped. If your C
  caller indexed `ts_in6_addr_t` as host-order `uint16_t` segments or swapped bytes manually,
  update it to treat the 16 bytes as network-order octets.

### SSH server

- A policy rule for every user but root (`autogroup:nonroot`) no longer lets a client log in as root, or
  as a user that the host does not have. The next rule is tried instead, as in Go. If people log in as
  root on purpose, add `root` to the `users` of a rule for them before you upgrade the node. If nobody
  should, there is nothing to do.
- `SshPolicy::evaluate`, `evaluate_at_unix` and `evaluate_with_end_at_unix` of `ts_control` take an
  `SshRequestedUser` in place of the username. Put the username in `name`. Set `may_run_as_itself` to
  `true` only if the name is a local account that exists and is not the superuser's. If you are not sure,
  set it to `false`. `Device::authorize_ssh` and the SSH servers look this up themselves.
- In `SshAccept`, `message` replaces `recording_refusal_message`. It is always the message of the action
  itself. Read the refusal text of a recording from `reject_session_with_message` in
  `on_recording_failure`.
- `ssh::ChannelContext` is `#[non_exhaustive]`, and code that builds one no longer compiles. Only the
  server makes them. End a pattern that lists its fields with `..`.
- An `inactivity_timeout` of 10 minutes in the `russh` server config counts as not set, because it is the
  default of `russh`. For a limit of 10 minutes, set the environment variable `TS_SSH_IDLE_TIMEOUT=10m`.
- A login shell can now outlive its client. Before, the server killed the shell when the client left or
  its connection was lost. Now the shell gets a hangup, as in Go, and a shell that ignores the hangup
  runs on.
  - Once the whole connection has ended, removing the user's access in the policy no longer stops such a
    shell. While the connection is open, it still does.
  - To limit how long such a shell can run, set a session duration (`sessionDuration`) in the policy. It
    also counts after the client has left.
  - To stop such a shell at once, end its processes on the host.
- If you have your own `TailnetServer`, keep the sender that `set_login_deadline` gets until the client
  has logged in, then drop it. If you do not keep it, all open connections of a peer count against the
  limit for connections that have not logged in.

### Where a datagram came from

These changes matter only if you use the packet engine without `Device`.

- `ts_tunnel::Endpoint::recv_from` takes a `Source` instead of a `PeerId`. `source.peer` is the peer as
  before. `source.path` is the way the datagram came: `Path::Direct` with the UDP source address,
  `Path::PeerRelay` with the address of the relay and its virtual network identifier, or
  `Path::Authenticated` for a transport that authenticates the peer, as DERP does.
- `ts_tunnel::RecvResult` has the new field `cookie_replies`. Cookie replies are no longer in `to_peers`.
  Send each one back to its `Source`, and nowhere else. If that way is gone, drop it.
- `ts_dataplane::DataPlane::process_inbound_from` takes the peer and the `Path` together.
  `InboundResult` has the new field `cookie_replies`, with the peer, the `Path` and the packet.
- `new_underlay_transport` and `new_drop_oldest_underlay_transport` of the async `DataPlane` return an
  `UnderlaySender`. Only a transport that authenticates the peer may use `send` or pass `None` as the
  path. Otherwise pass `Some(path)` to `send_with_path`, `send_what_fits` and `send_when_room`. When
  passing the remainder from `send_what_fits` to `send_when_room`, keep the same peer and path.
- The async `DataPlane` sends a cookie reply for `Path::Authenticated` to that transport. It gives the
  others to the queue that you set with the new `install_cookie_reply_sink`, and drops them if there is
  none. Take them from there and send them with the new `ts_magicsock::MagicSock::send_on_path`.
- `ts_transport::UnderlayTransport` has the new method `recv_with_path`. Implement it if your transport
  finds the peer by the source address. The default says that the transport authenticates the peer.
- `ts_magicsock::ReceivedData` has the new field `relay_vni`. Set it to `None` where you build the struct
  for data that did not come through a peer relay.

### Receive queue limits

The `Device` API is unchanged. For direct users of the async packet engine:

- Both `new_overlay_transport` and `new_bounded_overlay_transport` return a
  `ts_dataplane::async_tokio::DataplaneFromOverlay` receiver. Use this alias for the
  `ts_dataplane::packet_queue::Receiver`. It supports `recv`, `poll_recv`, `try_recv`, `close`,
  `is_closed`, `len` and `is_empty`. Replace calls to Tokio's `recv_many` or `blocking_recv` with
  a loop over `recv`. The test helper `UnderlaySender::for_test` also returns a `packet_queue::Receiver`.
- Read the overlay queue promptly. The data plane drops packets that do not fit within
  `OVERLAY_OUTPUT_BYTES` and counts them in `dataplane_overlay_queue_full_dropped_packets`.
- `UnderlaySender::send` and `send_with_path` return immediately and count packets dropped at capacity
  in `dataplane_underlay_queue_full_dropped_packets`. For a network transport, await `send_when_room`
  before reading again. To queue a prefix immediately, use `send_what_fits` and pass any remaining
  packets to `send_when_room` with the same peer and path.
- `install_disco_key_sink` uses an unbounded channel. Drain it promptly or use
  `install_disco_key_hook` with a nonblocking callback. If you combine pending advertisements, retain
  the last two distinct keys per peer so the tracker can distinguish a rotation from a duplicate.

### MTU of a WireGuard endpoint

- If you use `ts_tunnel::Endpoint` without `Device`, call the new `Endpoint::set_mtu` with the MTU of the
  interface that your packets come from. Call it again when that MTU changes. Then the padding of a
  packet does not go past it. A new endpoint has no limit, which 0 also stands for, and pads as before.
  With an MTU that is not a multiple of 16, for example 1420, a full packet can then be up to 15 bytes
  too large for the path.

### Protocol of a WireGuard session

- `ts_tunnel::Endpoint::set_session_state_hook` calls the hook with a `PeerSessionInfo` instead of a
  `PeerWireGuardState`. Read `info.state` for the state. `info.key` is the node key of the peer, and
  `info.hybrid` says if the handshake was a hybrid post-quantum one. The hook also runs when a rekey
  changes only that.
- A watcher of `NotifyWatchOpt::PEER_WIREGUARD_STATE` can get a second `Established` for a peer, with
  the same time, if the protocol changed. `PeerState::protocol` has the new one.
- `StatusNode` has the new fields `protocol` and `last_protocol`, both `Option<SessionProtocol>`. Add them
  where you build the struct, and add `..` where you match all its fields.

### DERP regions to avoid

- `ts_derp::RegionInfo` has the new field `avoid`, the old `Avoid` flag of the DERP map. Set it to
  `false` where you build the struct.

### Netcheck probes from your own socket

- `ts_netcheck::ProbeReply` has the new field `sent`. If you implement `ts_netcheck::ProbeSocket`, set
  it to the time at which you hand the probe to the socket, after any wait for the socket.
  `ts_magicsock::NetcheckReply` has the same field, so you can copy it from there.

### Host networking on Linux

- With `NetfilterMode::On`, the node now adds a rule that lets in the UDP port of WireGuard. As in Go, it
  comes before the other rules of the `INPUT` chain, so a rule of your own there can no longer drop these
  packets. If you want that port open, there is nothing to do. If your own rules must decide, use
  `NetfilterMode::NoDivert`. The node then fills its chains but adds no jumps and no connection mark
  rules. Add the jumps to `ts-input`, `ts-forward` and `ts-postrouting` that you need, in the order that
  you want.
- If a program that the node runs hangs, for example `ip`, and the first routes are not in place because
  of that, the start of the node now fails after a time limit of about 10 seconds. Before, the start waited
  for the program without end. A start also fails if these routes cannot go in for another reason, which is
  not new. So let your service manager start the node again after a failure. The log has the reason.
- The node takes the programs it runs, such as `ip` and `iptables`, only from absolute directories in
  `PATH`. Check the `PATH` of the service that starts the node. Replace a relative directory, `.` or an
  empty entry with the full path of the directory that has these programs.
- `ts_host_net::LinuxNetfilter` has the new fields `udp_port_v4` and `udp_port_v6`. Set them to the port
  of your WireGuard socket if the firewall must let it in, or to `None`. `Device` does this for you.
- `ts_host_net::HostRoutes` has the new field `service_addrs`. Set it to the addresses of the Tailscale
  Services that the node hosts. The first apply that has a list and puts the routes in also cleans up. It
  takes every other address in the Tailscale ranges off the interface, whoever put it there, because an
  earlier process can have left it. This can happen in an apply that returns an error for another reason,
  so have the list complete before the first apply. If the addresses cannot be listed or one cannot be
  taken off, the next apply looks again. After that, no apply does, also if the list changes. With `None`,
  nothing that an earlier process left is taken off.
- `ts_host_net::HostNet::teardown` also takes `HostRoutes::self_v4` off the interface, if there was an
  apply before, also one that failed. If you go on using an interface that outlives the node, put that
  address on it again if it is gone. It stays if it could not be taken off.

## 0.70.0

### Setting an exit node

- `ts_runtime::ErrorKind` has the new variant `HostRoutesFailed`, and `ts_host_net::HostNetError` has
  `PartialFamily`. Add an arm for them where you match all variants.
- `ts_host_net::HostRoutes` has the new field `new_exit_node`. Set it to `true` where you build the
  struct for an exit node while none is in use, also after an earlier one was cleared. Set it to
  `false` for all others.
- In TUN mode, `Device::set_exit_node` waits until the host has the routes. If the host refuses them,
  it can return `InternalErrorKind::HostRoutesFailed`, and the earlier selection stays. The
  documentation of the method lists when it returns `Ok` without new routes, for example before the
  first network map.

### WhoIs

- `Device::whois` names a peer only if no other peer could send from the address, whichever routes and
  exit node this node uses. So it returns `None` for an expired peer when the tailnet has an exit node,
  or a subnet router whose routes cover the address. Before, it did so only while this node used them.
- There is one exception. `Device::whois` also knows the connections that Serve forwards to a local
  backend, by their `ip:port` on this host. If the backend is not on a loopback address, but for example
  at a LAN address of this host, the exit node in use or a subnet router can send from that `ip:port`,
  and gets the name of the peer behind the forward. For a connection that your own tailnet listener
  accepted, pass port 0: then the forwards are not looked at.

### Loopback addresses of peers

- A node now drops packets that a peer sends from a loopback address. If you advertise a route for such an
  address, for example `127.0.0.1/32` or `::1/128`, to reach a service on the loopback address of that
  host, this stops working as soon as the connecting node has this version. Let the service listen on
  another address of its host, and advertise a route for that address.
- A connection to `127.0.0.1` or `::1` through an exit node now ends with a timeout. Before, the exit node
  refused it at once.

### Network stack commands

- `stack_control::Command` of `ts_netstack_smoltcp_core` has the new variant `AbortTcp`. Add an arm for
  it where you match all variants.
- `tcp::listen::Command` has the new variant `AcceptPending`, for internal use. An `Accept` that you send
  with `request` arrives at the stack as this one. Add a `_` arm where you match all variants.

### Exit-node suggestions

- `ExitNodeSuggestion` has a new field, `location: Option<Location>`. Add it where you build the
  struct, and add `..` where you match all its fields.
- `Location::priority` is an `i64`, in `ts_control` and in `ts_control_serde`. It was a `usize`. A
  negative priority is valid and ranks below 0. Change the type where you store or compare it.
- `ts_runtime::exit_node_suggest::ExitNodeCandidate` has the new fields `node_id` and `location`. Add
  them where you build the struct, and add `..` where you match all its fields.
  `Device::suggest_exit_node` does not need this.
- `Device::suggest_exit_node`, and `ts_suggest_exit_node` in C, suggest a node only if it offers both
  `0.0.0.0/0` and `::/0` and its key has not expired. You can still select a node that offers only
  `0.0.0.0/0` with `Device::set_exit_node`.
- Without traffic steering, `Device::suggest_exit_node` returns `NoPreferredDerp` if the network map or
  its DERP map is missing. It also does so if there are several candidates and the DERP map does not
  have the preferred region. With traffic steering it needs the network map only.
- The suggestion can be another node than before. It can also be a node that control reports offline.
  The [changelog](CHANGELOG.md) says when. Do not depend on a certain node.

### Subnet routes

- `advertise_routes` keeps IPv6 prefixes, in Rust, C, Python and Elixir. They were dropped before.
  Remove the ones that you do not want to advertise.

### Serve and Funnel

- `Device::set_serve_config` returns an error for a port on which `Device::listen_funnel` listens in
  the tailnet, and the other way round. Use another port, or set `funnel_only` for the Funnel
  listener. A listener with `funnel_only` can share the port with Serve.
  `Device::listen_funnel_with_tls` and `tsnet::Server::listen_funnel` have the same limits.
- In TUN mode, `Device::listen_funnel` without `funnel_only` also takes the connections of peers to its
  port. A program of the host that listens on that port no longer gets them. For public connections
  only, set `funnel_only` and `Config::peerapi_port`.
- `Device::listen_funnel` with `funnel_only` returns an error if `Config::peerapi_port` is not set. Set
  a port, for example `41641`. In Python and Elixir, set the new option `peerapi_port` of `connect`.

### Certificates

- The certificate client refuses an ACME server with an `http://` URL. Use `https://`.

### Web client

- `WebClientError` is `#[non_exhaustive]` and has the new variants `Timeout` and `BadHttpResponse`. Add
  a wildcard arm where you match it.

### C

- `ts_config` has the new last field `peerapi_port`. Compile your code again with the new header, and
  set the field to 0 if you do not need the PeerAPI.
- `ts_listen_tls` always returns `-1`. Build with the `acme` feature, define `TAILSCALE_ACME` before
  you include the header, and use `ts_listen_tls_listener`. It takes only the target `Accept`: accept
  the connections and forward them yourself, or use `ts_set_serve_config`.

### Python

- `Device.listen_tls` and `Device.listen_funnel` raise `ValueError` if the target is not `"accept"`.
  Accept the connections and forward them yourself.
- `Device.get_certificate` and `Device.listen_tls` raise `ValueError` if the binding is built without
  its `acme` feature. With it, they return a `CertPair` and a `FunnelListener`.

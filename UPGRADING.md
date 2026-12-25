# Upgrading

What to change in your code when you move to a new version. The newest version comes first. All
changes are in [CHANGELOG.md](CHANGELOG.md).

## Unreleased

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

### Packet filters

- A packet filter with a rule that this node cannot apply now allows nothing, as in Go.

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
- If you have your own `TailnetServer`, keep the sender that `set_login_deadline` gets until the client
  has logged in, then drop it. If you do not keep it, all open connections of a peer count against the
  limit for connections that have not logged in.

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

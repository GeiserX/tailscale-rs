defmodule Tailscale do
  @moduledoc """
  Elixir bindings for the Tailscale Rust client.

  ## Nomenclature (devices, peers, nodes, etc.)

  In our parlance, anything that shows up on console.tailscale.com
  and gets a tailnet IP is known canonically as a "device", though these are also variously been
  referred to as "nodes" or "peers". Conventionally, each of these would be a device running
  `tailscaled`, but with the advent of `tsnet` and now `tailscale-rs` and its derivative
  cross-language clients, a single computer can have many Tailscale connections simultaneously,
  possibly to many different tailnets. As an attempt to capture the whole ontology of "things that
  have a persistent identity and tailnet IP", we try to refer to them uniformly by the umbrella term
  "device".
  """

  @typedoc """
  An IPv4 address.
    
  `tailscale` is capable of interpreting either the `m::inet` format or a `String`.
  """
  @type ip4_addr() :: :inet.ip4_address() | String.t()

  @typedoc """
  An IPv6 address.
    
  `tailscale` is capable of interpreting either the `m::inet` format or a `String`.
  """
  @type ip6_addr() :: :inet.ip6_address() | String.t()

  @typedoc """
  An IP address (v4 or v6).
    
  `tailscale` is capable of interpreting either the `m::inet` format or a `String`.
  """
  @type ip_addr() :: ip4_addr() | ip6_addr()

  @typedoc """
  Handle to a tailscale "device", i.e. a unique tailnet-connected identity with a network address.
  See the note in `connect/2` about nomenclature for more details.
  """
  @opaque t() :: Tailscale.Native.device()

  @typedoc """
  Options for connecting to Tailscale:

  - `auth_key`: the auth key to use to authorize this device. You only need to supply this if the
    device's keys aren't authorized.
  - `keys`: the `m:Tailscale.Keystate` to use to connect. This defines the device identity.
  - `key_file_path`: path to a key file to load (or create if missing) and keep updated whenever
    control rotates the node key. When given, the file's identity is used and `keys` is ignored,
    as `connect/2` has always done.
  - `hostname`: the hostname this device will request. If omitted, uses the hostname the OS reports.
  - `tags`: tags the device will request.
  - `control_url`: the url of the control server to use.

  ## Forwarding / routing options (Lane 3)

  All default to a fail-closed value (nothing forwarded, no exit egress) when omitted.

  - `accept_routes`: whether to accept (and route traffic to) subnet routes advertised by peers.
  - `exit_node`: the peer to route internet-bound traffic through, as a tailnet IP or MagicDNS
    name string (auto-detected like the Go CLI's `--exit-node`).
  - `advertise_routes`: subnet routes to advertise as a subnet router, a list of CIDR strings.
  - `advertise_exit_node`: whether to advertise this node as an exit node.
  - `forward_tcp_ports`: TCP ports the inbound forwarder splices to real OS sockets.
  - `forward_udp_ports`: UDP ports the inbound forwarder splices to real OS sockets.
  - `forward_all_ports`: forward all TCP/UDP ports on every advertised route.
  - `forward_exit_egress`: whether exit-node flows actually egress via this host's real IP
    (anti-leak opt-in, separate from `advertise_exit_node`).

  ## Client version

  - `auto_update_check`: whether to look for a newer client version. `status/1` then has the one
    control offers in `client_version`. Nothing is installed. Off when omitted.

  ## PeerAPI

  - `peerapi_port`: the TCP port of the PeerAPI, for example `41641`. Public connections to
    `listen_funnel/3` need it. Off when omitted or `0`.

  ## Key expiry

  - `reauth_on_expiry`: whether to log in again with a new node key and the `auth_key` when the node
    key expires while the node runs. Off when omitted: an expired node stays offline. With `true`,
    the node also comes back after an admin expired its key, because it cannot tell the two apart.
    The auth key must still be valid. The option has no effect at a start: a node that starts with an
    expired key always logs in again with a new one.
  """
  @type options :: [
          auth_key: String.t(),
          keys: Tailscale.Keystate.t(),
          key_file_path: String.t(),
          control_url: String.t(),
          hostname: String.t(),
          tags: [String.t()],
          accept_routes: boolean(),
          exit_node: String.t(),
          advertise_routes: [String.t()],
          advertise_exit_node: boolean(),
          forward_tcp_ports: [:inet.port_number()],
          forward_udp_ports: [:inet.port_number()],
          forward_all_ports: boolean(),
          forward_exit_egress: boolean(),
          auto_update_check: boolean(),
          peerapi_port: :inet.port_number(),
          reauth_on_expiry: boolean()
        ]

  @spec connect(String.t(), options()) :: {:ok, t()} | {:error, any()}
  @doc """
  Open a connection to tailscale, creating a device connected to a tailnet. Loads key state from
  the given path, creating it if it doesn't exist, and persists any subsequent node key rotation
  accepted by control back to that file. The file's identity wins over a `keys` option.

  See `t:options/0` for details on available options.
  """
  def connect(key_file_path, options) when is_binary(key_file_path) do
    Keyword.put(options, :key_file_path, key_file_path) |> connect()
  end

  @spec connect(options() | String.t()) :: {:ok, t()} | {:error, any()}
  @doc """
  Open a connection to Tailscale, creating a device connected to a tailnet. If the argument is a
  `m:String`, this is equivalent to `connect/2` with an empty option list.

  See `t:options/0` for details on available options. You may want to call `connect/2` for an easier
  way to load key state from a file.
  """
  def connect(options \\ [])

  def connect(options) when is_list(options),
    do: :proplists.to_map(options) |> Tailscale.Native.connect()

  def connect(key_file_path) when is_binary(key_file_path), do: connect(key_file_path, [])

  @spec ipv4_addr(t()) :: {:ok, :inet.ip4_address()} | {:error, any()}
  @doc """
  Get the current IPv4 address of this Tailscale node.
    
  Blocks until the address is available.
  """
  def ipv4_addr(dev), do: Tailscale.Native.ipv4_addr(dev)

  @spec ipv6_addr(t()) :: {:ok, :inet.ip6_address()} | {:error, any()}
  @doc """
  Get the current IPv6 address of this Tailscale node.
    
  Blocks until the address is available.

  Note that this address is in `t::inet.ip6_address/0` format (16-bit segments), which may be
  difficult to read. See `:inet.ntoa/1` to format to a string.
  """
  def ipv6_addr(dev), do: Tailscale.Native.ipv6_addr(dev)

  @spec self_node(t()) :: {:ok, Tailscale.NodeInfo.t()} | {:error, any()}
  @doc """
  Get this node's `m:Tailscale.NodeInfo`.
  """
  defdelegate self_node(dev), to: Tailscale.Native

  @spec peer_by_name(t(), String.t()) :: {:ok, Tailscale.NodeInfo.t() | nil} | {:error, any()}
  @doc """
  Look up a peer by name.

  Returns `{:ok, nil}` if there was no such peer, and `{:error, reason}` if the lookup encountered
  an error.
  """
  def peer_by_name(dev, name), do: Tailscale.Native.peer_by_name(dev, name)

  @spec peer_by_tailnet_ip(t(), Tailscale.ip_addr()) ::
          {:ok, Tailscale.NodeInfo.t() | nil} | {:error, any()}
  @doc """
  Look up the peer with the given tailnet IP address.

  Returns `{:ok, nil}` if there was no such peer. `:error` if the lookup encountered an error.
  """
  defdelegate peer_by_tailnet_ip(dev, ip), to: Tailscale.Native

  @spec peers_with_route(t(), Tailscale.ip_addr()) ::
          {:ok, [Tailscale.NodeInfo.t()]} | {:error, any()}
  @doc """
  Retrieve the most narrow set of peers that accept packets for the specified IP.
  """
  defdelegate peers_with_route(dev, ip), to: Tailscale.Native

  @spec status(t()) :: {:ok, Tailscale.Status.t()} | {:error, any()}
  @doc """
  Snapshot this device and its tailnet peers (like `tailscale status`).
  """
  defdelegate status(dev), to: Tailscale.Native

  @spec engine_status(t()) :: {:ok, Tailscale.EngineStatus.t()} | {:error, any()}
  @doc """
  Snapshot the WireGuard engine's traffic and handshake counters (Go `ipn.EngineStatus`).
  """
  defdelegate engine_status(dev), to: Tailscale.Native

  @spec client_version(t()) :: {:ok, Tailscale.ClientVersion.t() | nil} | {:error, any()}
  @doc """
  Return the latest Tailscale client version offered by control, or `{:ok, nil}` if none has
  arrived yet. Non-blocking. It does not depend on `auto_update_check`.
  """
  defdelegate client_version(dev), to: Tailscale.Native

  @spec watch_client_version(t()) :: {:ok, Tailscale.ClientVersionWatcher.t()} | {:error, any()}
  @doc """
  Subscribe to updates of the Tailscale client version offered by control.

  The subscription keeps `dev` running until closed or garbage-collected. See
  `m:Tailscale.ClientVersionWatcher`.
  """
  defdelegate watch_client_version(dev), to: Tailscale.ClientVersionWatcher, as: :watch

  @spec watch_ipn_bus(t(), non_neg_integer() | [Tailscale.IpnBus.opt()], integer()) ::
          {:ok, Tailscale.IpnBus.t()} | :timeout | {:error, any()}
  @doc """
  Subscribe to IPN bus notifications (state, login URL, peers, and WireGuard peer states).

  `opts` may be a list of option atoms (including `:peer_wireguard_state`) or an integer bitmask
  with Go's `NotifyWatchOpt` values. The subscription keeps `dev` running until closed or
  garbage-collected. `m:Tailscale.IpnBus` describes the notifications.

  This also works while the device registers for the first time: a device that nobody has logged in yet
  reports its login URL here. Returns `:timeout` when the device does not answer within `timeout_ms`
  milliseconds. A negative `timeout_ms`, the default, waits without limit.
  """
  def watch_ipn_bus(dev, opts \\ 0, timeout_ms \\ -1),
    do: Tailscale.IpnBus.watch(dev, opts, timeout_ms)

  @spec whois(t(), {Tailscale.ip_addr(), :inet.port_number()}) ::
          {:ok, Tailscale.WhoIs.t() | nil} | {:error, any()}
  @doc """
  Map a tailnet source `{ip, port}` to the node that owns its IP (like `tsnet`'s `WhoIs`).

  Returns `{:ok, nil}` if nobody is found.

  For a connection that your own tailnet listener accepted, pass port 0. With another port, an address
  that no node owns is also looked up among the connections that Serve forwards to a local backend. The
  answer is then the peer behind the forward.

  If that backend is not on a loopback address, the exit node in use or a subnet router can send from
  the same address and port, and gets the name of the peer behind the forward. Give no rights by this
  lookup there, or use a loopback address.
  """
  defdelegate whois(dev, sockaddr), to: Tailscale.Native

  @spec netmap(t()) :: {:ok, [Tailscale.StatusNode.t()]} | {:error, any()}
  @doc """
  Snapshot the current netmap: the current set of peer `t:Tailscale.StatusNode.t/0`s. Their traffic
  counters are `nil`: `status/1` has them.
  """
  defdelegate netmap(dev), to: Tailscale.Native

  @spec resolve(t(), String.t()) :: {:ok, :inet.ip4_address() | nil} | {:error, any()}
  @doc """
  Resolve a tailnet peer (or this node) by MagicDNS name to its tailnet IPv4 address.

  Returns `{:ok, ip}` on a match, `{:ok, nil}` if no tailnet node has that name.
  """
  defdelegate resolve(dev, name), to: Tailscale.Native

  @spec ping(t(), Tailscale.ip_addr(), non_neg_integer()) :: {:ok, float()} | {:error, any()}
  @doc """
  Ping a tailnet peer over the overlay with an ICMPv4 or ICMPv6 echo (like `tailscale ping`),
  returning the round-trip time in milliseconds.
  """
  defdelegate ping(dev, addr, timeout_ms), to: Tailscale.Native

  @spec ping_typed(
          t(),
          Tailscale.ip_addr(),
          :disco | :tsmp | :icmp | :peerapi | String.t(),
          non_neg_integer()
        ) :: {:ok, Tailscale.PingResult.t()} | {:error, any()}
  @doc """
  Ping `addr` using any Tailscale ping type (`:disco`, `:tsmp`, `:icmp`, or `:peerapi`), returning
  Go's `t:Tailscale.PingResult.t/0`.

  Look at its `err` first: a ping that could not be done says why there, for example when no peer has
  the address. `{:error, reason}` means that no answer came or that an argument is wrong.

  `addr` may be a direct tailnet peer IP or (for `:disco`, `:tsmp`, and `:icmp`) an address behind
  a subnet router or active exit node.
  """
  defdelegate ping_typed(dev, addr, ping_type, timeout_ms), to: Tailscale.Native

  @spec get_certificate(t(), String.t()) :: {:ok, :ok} | {:error, any()}
  @doc """
  Obtain a TLS certificate for a node's MagicDNS `name` (like `tsnet`'s `GetCertificate`).

  The certificate comes from Let's Encrypt, with the DNS record control publishes for the node, and
  is cached for `listen_tls/2` and `listen_funnel/3`. The tailnet must have HTTPS enabled. Returns
  `{:ok, :ok}`, not the certificate itself, and `{:error, reason}` when none can be obtained. It
  never self-signs.
  """
  defdelegate get_certificate(dev, name), to: Tailscale.Native

  @spec listen_tls(t(), {String.t(), :inet.port_number(), :accept | {:proxy, String.t()}}) ::
          {:ok, :ok} | {:error, any()}
  @doc """
  Build a TLS acceptor terminating TLS for a serve config (like `tsnet`'s `ListenTLS`).

  The serve config is a `{name, port, target}` tuple where `target` is `:accept` or
  `{:proxy, "host:port"}`.

  This only obtains the certificate, as `get_certificate/2` does, and does not listen yet. A failure
  is `{:error, reason}`, never a self-signed certificate or plaintext.
  """
  defdelegate listen_tls(dev, config), to: Tailscale.Native

  @spec listen_funnel(
          t(),
          {String.t(), :inet.port_number(), :accept | {:proxy, String.t()}},
          boolean()
        ) :: {:ok, Tailscale.Funnel.Listener.t()} | {:error, any()}
  @doc """
  Listen for connections from the public internet through Tailscale Funnel (like `tsnet`'s
  `ListenFunnel`).

  The serve config is the `{name, port, target}` tuple of `listen_tls/2`. Tailnet peers can connect
  too unless `funnel_only` is `true`. Accept the connections with
  `Tailscale.Funnel.Listener.accept/1`. Listeners on different ports serve side by side. A second
  one on a port is refused until the first is closed.

  Public connections need the option `peerapi_port` of `connect/1`. Without it only tailnet peers can
  connect, and with `funnel_only` this returns an error.

  `name` must be this node's own name. Its certificate is obtained as in `get_certificate/2`, so the
  first call can take a while. The listener keeps the device running.
  """
  def listen_funnel(dev, config, funnel_only \\ false),
    do: Tailscale.Native.listen_funnel(dev, config, funnel_only)

  @spec listen_service(t(), String.t(), {:tcp | :http, :inet.port_number()}) ::
          {:ok, Tailscale.Tcp.Listener.t()} | {:error, any()}
  @doc """
  Host a Tailscale Service (`svc:<label>`) on its virtual IP (like `tsnet`'s `ListenService`).

  `mode` is `{:tcp, port}` or `{:http, port}`. This device must be tagged. The service is advertised
  until the listener is garbage-collected, so keep it for as long as the program should serve. The
  listener keeps the device running.
  """
  defdelegate listen_service(dev, name, mode), to: Tailscale.Native
end

defmodule Tailscale.Native do
  use Rustler,
    otp_app: :tailscale,
    crate: :geiserx_ts_elixir,
    path: "native/ts_elixir"

  @moduledoc false

  # The Elixir side of the Rustler bindings to `tailscale-rs`.
  #
  # The rest of this package adapts these bindings to a more Elixir-friendly module layout -- this is
  # where Rustler actually connects the Rust nifs to their Elixir names, so it's a flat module.
  #
  # Consider this module an internal implementation detail: we may break its API at our convenience
  # without a semver bump.

  @typedoc """
  A handle to a unique tailscale "identity" on a given tailnet.
  """
  @opaque device :: reference()

  @typedoc """
  A handle to a UDP socket.
  """
  @opaque udp_socket :: reference()

  @typedoc """
  A handle to a TCP listener.
  """
  @opaque tcp_listener :: reference()
  @typedoc """
  A handle to a TCP stream (connected socket).
  """
  @opaque tcp_stream :: reference()

  @typedoc """
  A handle to a Funnel listener.
  """
  @opaque funnel_listener :: reference()

  @typedoc """
  A handle to a connection a Funnel listener accepted.
  """
  @opaque funnel_stream :: reference()

  @typedoc """
  A handle to a running SOCKS5 loopback proxy. Dropping it (via `loopback_stop/1` or GC) stops the
  proxy listener.
  """
  @opaque loopback_handle :: reference()

  @typedoc """
  A handle to an IPN bus subscription. Keeps its device running until closed or GC'd.
  """
  @opaque ipn_bus_watcher :: reference()

  @typedoc """
  A handle to a client-version subscription. Keeps its device running until closed or GC'd.
  """
  @opaque client_version_watcher :: reference()

  @typedoc """
  A native wait that sends a message to the process that started it. It ends when it is GC'd.
  """
  @opaque wait :: reference()

  @typedoc """
  A native call that runs without a thread of the VM. It is dropped when it is GC'd.
  """
  @opaque call :: reference()

  defp err, do: :erlang.nif_error(:nif_not_loaded)

  # The calls that can wait for long are two NIFs. `*_start` begins the call, takes a reference as its
  # last argument and returns a `t:call/0`. `call_finish/1` gives the result. `Tailscale.Wait.call/2`
  # waits in between.
  defp wait_for(start), do: Tailscale.Wait.call(start)

  @doc """
  Take the result of a call, or give up on it with `:timeout` when there is none yet. No message comes
  after this.
  """
  @spec call_finish(call()) :: result | :timeout when result: any()
  def call_finish(_call), do: err()

  @doc """
  Open a new tailnet connection.

  See `t:Tailscale.options/0` for details on what options are supported.
  """
  @spec connect(%{}) :: {:ok, device()} | {:error, any()}
  def connect(_opts), do: err()

  @doc """
  Bind a new udp socket.

  ## Parameters

  - `dev`: the `m:Tailscale` device on which to create the socket.
  - `port`: the port to which the socket should bind.
  """
  @spec udp_bind(device(), Tailscale.ip_addr() | :ip4 | :ip6, :inet.port_number()) ::
          {:ok, udp_socket()} | {:error, any()}
  def udp_bind(dev, addr, port), do: wait_for(&udp_bind_start(dev, addr, port, &1))

  @doc false
  def udp_bind_start(_dev, _addr, _port, _ref), do: err()

  @doc """
  Send a packet to an address from a udp socket.

  ## Parameters

  - `sock`: the socket to send the packet from.
  - `ip`: the IP address to send the packet to.
  - `port`: the port to send the packet to.
  - `msg`: the packet to send.
  """
  @spec udp_send(udp_socket(), Tailscale.ip_addr(), :inet.port_number(), binary()) ::
          :ok | {:error, any()}
  def udp_send(_sock, _ip, _port, _msg), do: err()

  @doc """
  Take the next UDP packet of the socket, or `:wait` when there is none yet. Non-blocking.
  """
  @spec udp_recv_take(udp_socket()) ::
          {:ok, :inet.ip_address(), :inet.port_number(), binary()} | :wait | {:error, any()}
  def udp_recv_take(_sock), do: err()

  @doc """
  Send `{ref, :ready}` to the caller when `udp_recv_take/1` should be called again.
  """
  @spec udp_recv_wait(udp_socket(), reference()) :: wait()
  def udp_recv_wait(_sock, _ref), do: err()

  @doc """
  Get the local address to which the given UDP socket is bound.
  """
  @spec udp_local_addr(udp_socket()) :: {:inet.ip_address(), :inet.port_number()}
  def udp_local_addr(_sock), do: err()

  @doc """
  Start the Rust-side tracing machinery. This prints to stdout, so may conflict with erlang's
  logging setup.
  """
  @spec start_tracing() :: :ok
  def start_tracing(), do: err()

  @doc """
  Start a TCP listener on the given device, address, and port.
  """
  @spec tcp_listen(device(), Tailscale.ip_addr() | :ip4 | :ip6, :inet.port_number()) ::
          {:ok, tcp_listener()} | {:error, any()}
  def tcp_listen(dev, addr, port), do: wait_for(&tcp_listen_start(dev, addr, port, &1))

  @doc false
  def tcp_listen_start(_dev, _addr, _port, _ref), do: err()

  @doc """
  Get the local address to which the given TCP listener is bound.
  """
  @spec tcp_listen_local_addr(tcp_listener()) :: {:inet.ip_address(), :inet.port_number()}
  def tcp_listen_local_addr(_listener), do: err()

  @doc """
  Connect to the given TCP endpoint using the given device.
  """
  @spec tcp_connect(device(), Tailscale.ip_addr(), :inet.port_number()) ::
          {:ok, tcp_stream()} | {:error, any()}
  def tcp_connect(dev, addr, port), do: wait_for(&tcp_connect_start(dev, addr, port, &1))

  @doc false
  def tcp_connect_start(_dev, _addr, _port, _ref), do: err()

  @doc """
  Take the next connection of the listener, or `:wait` when there is none yet. Non-blocking.
  """
  @spec tcp_accept_take(tcp_listener()) ::
          {:ok, tcp_stream()} | :wait | {:error, any()}
  def tcp_accept_take(_listener), do: err()

  @doc """
  Send `{ref, :ready}` to the caller when `tcp_accept_take/1` should be called again.
  """
  @spec tcp_accept_wait(tcp_listener(), reference()) :: wait()
  def tcp_accept_wait(_listener, _ref), do: err()

  @doc """
  Send a message to the remote peer on the given tcp socket, waiting until at least one byte can be
  sent.

  Returns the number of bytes actually written to the remote.
  """
  @spec tcp_send(tcp_stream(), iodata()) :: {:ok, integer()} | {:error, any()}
  def tcp_send(stream, msg), do: wait_for(&tcp_send_start(stream, msg, &1))

  @doc false
  def tcp_send_start(_stream, _msg, _ref), do: err()

  @doc """
  Take the next data of the stream, or `:wait` when there is none yet. Non-blocking.
  """
  @spec tcp_recv_take(tcp_stream()) ::
          {:ok, binary()} | :wait | {:error, any()}
  def tcp_recv_take(_stream), do: err()

  @doc """
  Send `{ref, :ready}` to the caller when `tcp_recv_take/1` should be called again.
  """
  @spec tcp_recv_wait(tcp_stream(), reference()) :: wait()
  def tcp_recv_wait(_stream, _ref), do: err()

  @doc """
  Get the local address to which the given TCP stream is bound.
  """
  @spec tcp_local_addr(tcp_stream()) :: {:inet.ip_address(), :inet.port_number()}
  def tcp_local_addr(_stream), do: err()

  @doc """
  Get the remote address to which the given TCP stream is connected.
  """
  @spec tcp_remote_addr(tcp_stream()) :: {:inet.ip_address(), :inet.port_number()}
  def tcp_remote_addr(_stream), do: err()

  @doc """
  Retrieve the IPv4 address for the given tailscale device.

  Blocks until the device is connected and gets its address from control.
  """
  @spec ipv4_addr(device()) :: {:ok, :inet.ip4_address()} | {:error, any()}
  def ipv4_addr(dev), do: wait_for(&ipv4_addr_start(dev, &1))

  @doc false
  def ipv4_addr_start(_dev, _ref), do: err()

  @doc """
  Retrieve the IPv6 address for the given tailscale device.

  Blocks until the device is connected and gets its address from control.
  """
  @spec ipv6_addr(device()) :: {:ok, :inet.ip6_address()} | {:error, any()}
  def ipv6_addr(dev), do: wait_for(&ipv6_addr_start(dev, &1))

  @doc false
  def ipv6_addr_start(_dev, _ref), do: err()

  @doc """
  Retrieve a peer by name.
  """
  @spec peer_by_name(device(), String.t()) :: {:ok, %{} | nil} | {:error, any()}
  def peer_by_name(dev, name), do: wait_for(&peer_by_name_start(dev, name, &1))

  @doc false
  def peer_by_name_start(_dev, _name, _ref), do: err()

  @doc """
  Retrieve this node's info
  """
  @spec self_node(device()) :: {:ok, %{}} | {:error, any()}
  def self_node(dev), do: wait_for(&self_node_start(dev, &1))

  @doc false
  def self_node_start(_dev, _ref), do: err()

  @doc """
  Retrieve a peer by its tailnet IP.
  """
  @spec peer_by_tailnet_ip(device(), Tailscale.ip_addr()) :: {:ok, %{} | nil} | {:error, any()}
  def peer_by_tailnet_ip(dev, ip), do: wait_for(&peer_by_tailnet_ip_start(dev, ip, &1))

  @doc false
  def peer_by_tailnet_ip_start(_dev, _ip, _ref), do: err()

  @doc """
  Retrieve the most narrow set of peers that accept packets for the specified IP.
  """
  @spec peers_with_route(device(), Tailscale.ip_addr()) :: {:ok, [%{}]} | {:error, any()}
  def peers_with_route(dev, ip), do: wait_for(&peers_with_route_start(dev, ip, &1))

  @doc false
  def peers_with_route_start(_dev, _ip, _ref), do: err()

  @doc """
  Load key state from the specified path, generating a new state if the file doesn't exist.
  """
  @spec load_key_file(String.t()) :: {:ok, Tailscale.Keystate.t()} | {:error, any()}
  def load_key_file(_path), do: err()

  @doc """
  Snapshot this device and its tailnet peers (like `tailscale status`).
  """
  @spec status(device()) :: {:ok, Tailscale.Status.t()} | {:error, any()}
  def status(_dev), do: err()

  @doc """
  Snapshot the WireGuard engine's traffic and handshake counters (Go `ipn.EngineStatus`).
  """
  @spec engine_status(device()) :: {:ok, Tailscale.EngineStatus.t()} | {:error, any()}
  def engine_status(_dev), do: err()

  @doc """
  Return the latest Tailscale client version offered by control, or `{:ok, nil}` if none has
  arrived yet. Non-blocking.
  """
  @spec client_version(device()) :: {:ok, Tailscale.ClientVersion.t() | nil} | {:error, any()}
  def client_version(_dev), do: err()

  @doc """
  Subscribe to client-version updates from control. Keeps `dev` running until closed or GC'd.
  """
  @spec watch_client_version(device()) :: {:ok, client_version_watcher()} | {:error, any()}
  def watch_client_version(_dev), do: err()

  @doc """
  Return the latest client version observed by `watcher`, or `{:ok, nil}`. Non-blocking.
  """
  @spec client_version_current(client_version_watcher()) ::
          {:ok, Tailscale.ClientVersion.t() | nil}
  def client_version_current(_watcher), do: err()

  @doc """
  Take the next client version, or `:wait` when there is none yet. Non-blocking.
  """
  @spec client_version_take(client_version_watcher()) ::
          {:ok, Tailscale.ClientVersion.t()} | :wait | :closed | {:error, any()}
  def client_version_take(_watcher), do: err()

  @doc """
  Send `{ref, :ready}` to the caller when `client_version_take/1` should be called again.
  """
  @spec client_version_wait(client_version_watcher(), reference()) :: wait()
  def client_version_wait(_watcher, _ref), do: err()

  @doc """
  Close a client-version watcher. Idempotent.
  """
  @spec client_version_close(client_version_watcher()) :: :ok
  def client_version_close(_watcher), do: err()

  @doc """
  Subscribe to IPN bus notifications using Go's `NotifyWatchOpt` bitmask, and send `{ref, :ready}` to
  the caller when that is done. Non-blocking.
  """
  @spec watch_ipn_bus_start(device(), non_neg_integer(), reference()) :: call()
  def watch_ipn_bus_start(_dev, _mask, _ref), do: err()

  @doc """
  Take the next IPN bus notification, or `:wait` when there is none yet. Non-blocking.
  """
  @spec ipn_bus_take(ipn_bus_watcher()) :: {:ok, map()} | :wait | :closed | {:error, any()}
  def ipn_bus_take(_watcher), do: err()

  @doc """
  Send `{ref, :ready}` to the caller when `ipn_bus_take/1` should be called again.
  """
  @spec ipn_bus_wait(ipn_bus_watcher(), reference()) :: wait()
  def ipn_bus_wait(_watcher, _ref), do: err()

  @doc """
  End a wait. No message comes after this. Idempotent.
  """
  @spec wait_cancel(wait()) :: :ok
  def wait_cancel(_wait), do: err()

  @doc """
  Close an IPN bus watcher. Idempotent.
  """
  @spec ipn_bus_close(ipn_bus_watcher()) :: :ok
  def ipn_bus_close(_watcher), do: err()

  @doc """
  Map a tailnet source `{ip, port}` to the node that owns its IP (like `tsnet`'s `WhoIs`).

  For a connection that your own tailnet listener accepted, pass port 0. With another port, an address
  that no node owns is also looked up among the connections that Serve forwards to a local backend. The
  answer is then the peer behind the forward.

  If that backend is not on a loopback address, the exit node in use or a subnet router can send from
  the same address and port, and gets the name of the peer behind the forward. Give no rights by this
  lookup there, or use a loopback address.
  """
  @spec whois(device(), {Tailscale.ip_addr(), :inet.port_number()}) ::
          {:ok, Tailscale.WhoIs.t() | nil} | {:error, any()}
  def whois(dev, sockaddr), do: wait_for(&whois_start(dev, sockaddr, &1))

  @doc false
  def whois_start(_dev, _sockaddr, _ref), do: err()

  @doc """
  Snapshot the current netmap: the current set of peer `t:Tailscale.StatusNode.t/0`s.
  """
  @spec netmap(device()) :: {:ok, [Tailscale.StatusNode.t()]} | {:error, any()}
  def netmap(_dev), do: err()

  @doc """
  Resolve a tailnet peer (or this node) by MagicDNS name to its tailnet IPv4 address.

  Returns `{:ok, ip}` on a match, `{:ok, nil}` if no tailnet node has that name.
  """
  @spec resolve(device(), String.t()) ::
          {:ok, :inet.ip4_address() | nil} | {:error, any()}
  def resolve(dev, name), do: wait_for(&resolve_start(dev, name, &1))

  @doc false
  def resolve_start(_dev, _name, _ref), do: err()

  @doc """
  Connect to a tailnet peer by MagicDNS name and port over TCP.
  """
  @spec tcp_connect_by_name(device(), String.t(), :inet.port_number()) ::
          {:ok, tcp_stream()} | {:error, any()}
  def tcp_connect_by_name(dev, name, port),
    do: wait_for(&tcp_connect_by_name_start(dev, name, port, &1))

  @doc false
  def tcp_connect_by_name_start(_dev, _name, _port, _ref), do: err()

  @doc """
  Ping a tailnet peer over the overlay, returning the round-trip time in milliseconds.
  """
  @spec ping(device(), Tailscale.ip_addr(), non_neg_integer()) ::
          {:ok, float()} | {:error, any()}
  def ping(_dev, _addr, _timeout_ms), do: err()

  @doc """
  Ping `addr` using any Tailscale ping type (`:disco`, `:tsmp`, `:icmp`, or `:peerapi`), returning
  Go's `t:Tailscale.PingResult.t/0`.
  """
  @spec ping_typed(
          device(),
          Tailscale.ip_addr(),
          :disco | :tsmp | :icmp | :peerapi | String.t(),
          non_neg_integer()
        ) :: {:ok, Tailscale.PingResult.t()} | {:error, any()}
  def ping_typed(_dev, _addr, _ping_type, _timeout_ms), do: err()

  @doc """
  Obtain a TLS certificate for a node's MagicDNS `name`.
  """
  @spec get_certificate(device(), String.t()) :: {:ok, :ok} | {:error, any()}
  def get_certificate(dev, name), do: wait_for(&get_certificate_start(dev, name, &1))

  @doc false
  def get_certificate_start(_dev, _name, _ref), do: err()

  @doc """
  Obtain the TLS certificate for a serve config.

  The config is a `{name, port, target}` tuple where `target` is `:accept` or `{:proxy, "host:port"}`.
  """
  @spec listen_tls(device(), {String.t(), :inet.port_number(), :accept | {:proxy, String.t()}}) ::
          {:ok, :ok} | {:error, any()}
  def listen_tls(dev, config), do: wait_for(&listen_tls_start(dev, config, &1))

  @doc false
  def listen_tls_start(_dev, _config, _ref), do: err()

  @doc """
  Expose a tailnet TLS service to the public internet via Tailscale Funnel.

  The config is the same `{name, port, target}` tuple as `listen_tls/2`. `funnel_only` rejects
  tailnet-internal connections when `true`. The listener stops when it is closed or collected.
  """
  @spec listen_funnel(
          device(),
          {String.t(), :inet.port_number(), :accept | {:proxy, String.t()}},
          boolean()
        ) :: {:ok, funnel_listener()} | {:error, any()}
  def listen_funnel(dev, config, funnel_only),
    do: wait_for(&listen_funnel_start(dev, config, funnel_only, &1))

  @doc false
  def listen_funnel_start(_dev, _config, _funnel_only, _ref), do: err()

  @doc """
  Take the next connection of the Funnel listener, or `:wait` when there is none yet. Non-blocking.
  """
  @spec funnel_accept_take(funnel_listener()) ::
          {:ok, funnel_stream()} | :wait | {:error, any()}
  def funnel_accept_take(_listener), do: err()

  @doc """
  Send `{ref, :ready}` to the caller when `funnel_accept_take/1` should be called again.
  """
  @spec funnel_accept_wait(funnel_listener(), reference()) :: wait()
  def funnel_accept_wait(_listener, _ref), do: err()

  @doc """
  Stop a Funnel listener. A waiting `accept` returns an error.
  """
  @spec funnel_close_listener(funnel_listener()) :: :ok
  def funnel_close_listener(_listener), do: err()

  @doc """
  Send bytes over a Funnel stream, returning how many were sent.
  """
  @spec funnel_send(funnel_stream(), iodata()) :: {:ok, non_neg_integer()} | {:error, any()}
  def funnel_send(stream, msg), do: wait_for(&funnel_send_start(stream, msg, &1))

  @doc false
  def funnel_send_start(_stream, _msg, _ref), do: err()

  @doc """
  Take the next data of the Funnel stream, or `:wait` when there is none yet. Non-blocking. An
  empty binary means that the client finished sending.
  """
  @spec funnel_recv_take(funnel_stream()) ::
          {:ok, binary()} | :wait | {:error, any()}
  def funnel_recv_take(_stream), do: err()

  @doc """
  Send `{ref, :ready}` to the caller when `funnel_recv_take/1` should be called again.
  """
  @spec funnel_recv_wait(funnel_stream(), reference()) :: wait()
  def funnel_recv_wait(_stream, _ref), do: err()

  @doc """
  Finish sending on a Funnel stream.
  """
  @spec funnel_close(funnel_stream()) :: :ok | {:error, any()}
  def funnel_close(stream) do
    with {:ok, :ok} <- wait_for(&funnel_close_start(stream, &1)), do: :ok
  end

  @doc false
  def funnel_close_start(_stream, _ref), do: err()

  @doc """
  The `host:port` the client of a Funnel stream connected to.
  """
  @spec funnel_target(funnel_stream()) :: String.t()
  def funnel_target(_stream), do: err()

  @doc """
  The `ip:port` of the client of a Funnel stream.
  """
  @spec funnel_src(funnel_stream()) :: String.t()
  def funnel_src(_stream), do: err()

  @doc """
  Host a Tailscale VIP service (`svc:<label>`) on its control-assigned VIP.

  `mode` is a `{:tcp, port}` or `{:http, port}` tuple. Fail-closed: an untagged host or a missing
  control-assigned VIP returns `{:error, reason}` before any listener is bound.
  """
  @spec listen_service(device(), String.t(), {:tcp | :http, :inet.port_number()}) ::
          {:ok, tcp_listener()} | {:error, any()}
  def listen_service(dev, name, mode), do: wait_for(&listen_service_start(dev, name, mode, &1))

  @doc false
  def listen_service_start(_dev, _name, _mode, _ref), do: err()

  @doc """
  Request an OIDC ID token (a signed JWT) for this node, scoped to `audience`.
  """
  @spec fetch_id_token(device(), String.t()) :: {:ok, String.t()} | {:error, any()}
  def fetch_id_token(_dev, _audience), do: err()

  @doc """
  Snapshot this process's client metrics in Prometheus text exposition format.
  """
  @spec metrics(device()) :: String.t()
  def metrics(_dev), do: err()

  @doc """
  This node's key-expiry instant as Unix seconds, or `{:ok, nil}` if the key never expires.
  """
  @spec self_key_expiry_unix(device()) :: {:ok, integer() | nil} | {:error, any()}
  def self_key_expiry_unix(dev), do: wait_for(&self_key_expiry_unix_start(dev, &1))

  @doc false
  def self_key_expiry_unix_start(_dev, _ref), do: err()

  @doc """
  Whether this node's key has expired as of now.
  """
  @spec self_key_expired(device()) :: {:ok, boolean()} | {:error, any()}
  def self_key_expired(dev), do: wait_for(&self_key_expired_start(dev, &1))

  @doc false
  def self_key_expired_start(_dev, _ref), do: err()

  @doc """
  List the Taildrop files this device has fully received and not yet consumed.
  """
  @spec taildrop_waiting_files(device()) ::
          {:ok, [Tailscale.WaitingFile.t()]} | {:error, any()}
  def taildrop_waiting_files(_dev), do: err()

  @doc """
  Delete a received Taildrop file by name.
  """
  @spec taildrop_delete_file(device(), String.t()) :: {:ok, :ok} | {:error, any()}
  def taildrop_delete_file(_dev, _name), do: err()

  @doc """
  Save a received Taildrop file to `dst_path` by copying it there. Returns the bytes copied.
  """
  @spec taildrop_save_file(device(), String.t(), String.t()) ::
          {:ok, non_neg_integer()} | {:error, any()}
  def taildrop_save_file(_dev, _name, _dst_path), do: err()

  @doc """
  Send a local file at `src_path` to `peer_name` via Taildrop, naming it `file_name` on the peer.
  """
  @spec taildrop_send_file(device(), String.t(), String.t(), String.t()) ::
          {:ok, :ok} | {:error, any()}
  def taildrop_send_file(dev, peer_name, file_name, src_path),
    do: wait_for(&taildrop_send_file_start(dev, peer_name, file_name, src_path, &1))

  @doc false
  def taildrop_send_file_start(_dev, _peer_name, _file_name, _src_path, _ref), do: err()

  @doc """
  Begin a debug packet capture, writing a pcap of every dataplane packet to `dst_path`.
  """
  @spec capture_pcap(device(), String.t()) :: {:ok, :ok} | {:error, any()}
  def capture_pcap(_dev, _dst_path), do: err()

  @doc """
  Stop a debug packet capture started by `capture_pcap/2`. Idempotent.
  """
  @spec stop_capture(device()) :: {:ok, :ok} | {:error, any()}
  def stop_capture(_dev), do: err()

  @doc """
  Start the SOCKS5 loopback proxy, returning `{:ok, {addr, cred, handle}}`.
  """
  @spec loopback(device()) ::
          {:ok, {{:inet.ip_address(), :inet.port_number()}, String.t(), loopback_handle()}}
          | {:error, any()}
  def loopback(_dev), do: err()

  @doc """
  Stop a loopback proxy by dropping its handle. Idempotent.
  """
  @spec loopback_stop(loopback_handle()) :: :ok
  def loopback_stop(_handle), do: err()

  @doc """
  Fetch the current Tailnet Lock (TKA) status, or `{:ok, nil}` if control has sent none.
  """
  @spec tka_status(device()) :: {:ok, Tailscale.TkaStatus.t() | nil} | {:error, any()}
  def tka_status(_dev), do: err()

  @doc """
  Rotate the node key in a keystate for embedder-driven re-registration.
  """
  @spec rotate_node_key(Tailscale.Keystate.t()) ::
          {:ok, Tailscale.Keystate.t()} | {:error, any()}
  def rotate_node_key(_keys), do: err()

  @typedoc """
  A handle to a `tsnet.Server`-shaped embedded node. Built lazily; GC tears down its loopback
  listeners and shuts the node down.
  """
  @opaque server :: reference()

  @typedoc """
  A handle to a node's in-process LocalAPI HTTP client (Go `tsnet.Server.LocalClient()`).
  """
  @opaque local_client :: reference()

  @doc """
  Build a new `tsnet.Server`-shaped node from a Go-parity option map (all keys optional):
  `hostname`, `auth_key`, `control_url`, `ephemeral`, `dir`, `tags`. No network I/O — the node is
  built on first use.
  """
  @spec server_new(%{}) :: {:ok, server()} | {:error, any()}
  def server_new(_opts), do: err()

  @doc """
  Start the loopback surface, returning `{:ok, {socks_addr, proxy_cred, localapi_addr,
  localapi_cred}}` (Go `Loopback() (addr, proxyCred, localAPICred, err)`).
  """
  @spec server_loopback(server()) ::
          {:ok,
           {{:inet.ip_address(), :inet.port_number()}, String.t(),
            {:inet.ip_address(), :inet.port_number()}, String.t()}}
          | {:error, any()}
  def server_loopback(_server), do: err()

  @doc """
  Obtain a LocalClient for this node's in-process LocalAPI HTTP server (Go
  `tsnet.Server.LocalClient()`), starting the loopback surface if needed.
  """
  @spec server_local_client(server()) :: {:ok, local_client()} | {:error, any()}
  def server_local_client(_server), do: err()

  @doc """
  `GET /localapi/v0/status` over the loopback: the node + peer status as a JSON string.
  """
  @spec local_client_status(local_client()) :: {:ok, String.t()} | {:error, any()}
  def local_client_status(_client), do: err()

  @doc """
  Authenticated `GET` against an arbitrary LocalAPI `path`, returning `{:ok, {code, body}}`.
  """
  @spec local_client_get(local_client(), String.t()) ::
          {:ok, {non_neg_integer(), String.t()}} | {:error, any()}
  def local_client_get(_client, _path), do: err()

  @doc """
  The LocalAPI HTTP server address (`{ip, port}`) this client talks to.
  """
  @spec local_client_address(local_client()) :: {:inet.ip_address(), :inet.port_number()}
  def local_client_address(_client), do: err()

  @doc """
  The LocalAPI credential (HTTP Basic-auth password) this client sends.
  """
  @spec local_client_credential(local_client()) :: String.t()
  def local_client_credential(_client), do: err()
end

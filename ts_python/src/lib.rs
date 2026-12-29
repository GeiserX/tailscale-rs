#![doc = include_str!("../README.md")]

use std::{
    mem::ManuallyDrop,
    net::{IpAddr, SocketAddr},
    ops::Deref,
    path::PathBuf,
    sync::{Arc, Mutex, Once},
    time::Duration,
};

use pyo3::{exceptions::PyValueError, prelude::*};
use pyo3_async_runtimes::tokio::future_into_py;
use tracing_subscriber::filter::LevelFilter;

use crate::ip_or_str::IpRepr;

extern crate tailscale as ts;

type PyFut<'p> = PyResult<Bound<'p, PyAny>>;

mod awaitable;
mod funnel;
mod ip_or_str;
mod ipn;
mod key_state;
mod node_info;
mod recv;
mod serve;
mod status;
mod tcp;
mod udp;

use funnel::FunnelListener;
use ipn::{ClientVersionWatcher, IpnBusWatcher};
use key_state::Keystate;
use node_info::NodeInfo;
use serve::{ServeConfigArg, ServiceModeArg};
use status::{ClientVersion, EngineStatus, PingResult, Status, WhoIs};

/// Tailscale API.
#[pymodule]
pub mod _internal {
    use super::*;
    #[cfg(feature = "acme")]
    #[pymodule_export]
    use crate::CertPair;
    #[pymodule_export]
    use crate::{
        ClientVersionWatcher, Device, IpnBusWatcher, Keystate, LocalClient, LoopbackHandle, Server,
        funnel::{FunnelListener, FunnelStream},
        tcp::{TcpListener, TcpStream},
        udp::UdpSocket,
    };

    #[pymodule_init]
    fn init(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add("NOTIFY_INITIAL_STATE", ipn::NOTIFY_INITIAL_STATE)?;
        m.add("NOTIFY_INITIAL_NETMAP", ipn::NOTIFY_INITIAL_NETMAP)?;
        m.add("NOTIFY_PEER_CHANGES", ipn::NOTIFY_PEER_CHANGES)?;
        m.add("NOTIFY_PEER_PATCHES", ipn::NOTIFY_PEER_PATCHES)?;
        m.add(
            "NOTIFY_PEER_WIREGUARD_STATE",
            ipn::NOTIFY_PEER_WIREGUARD_STATE,
        )?;
        Ok(())
    }

    /// Connect to tailscale using the specified parameters.
    ///
    /// The forwarding/routing keyword arguments mirror `tailscale.Config`:
    ///
    /// - `accept_routes` (bool): accept and route to subnet routes peers advertise.
    /// - `exit_node` (str): route internet-bound traffic through this peer (IP or MagicDNS name).
    /// - `advertise_routes` (list[str]): CIDRs to advertise as a subnet router.
    /// - `advertise_exit_node` (bool): advertise this node as an exit node.
    /// - `forward_tcp_ports` / `forward_udp_ports` (list[int]): ports the inbound forwarder splices.
    /// - `forward_all_ports` (bool): forward every TCP/UDP port on advertised routes.
    /// - `forward_exit_egress` (bool): actually egress exit-node flows via this host's real IP.
    /// - `peerapi_port` (int, off by default): the TCP port of the PeerAPI, for example `41641`. Public
    ///   Funnel connections come over it.
    ///
    /// `auto_update_check` (bool, off by default) looks for a newer client version: `status()` then
    /// has the one control offers in `client_version`. Nothing is installed.
    ///
    /// `reauth_on_expiry` (bool, off by default): log in again with a new node key and the auth key when
    /// the node key expires while the node runs. Without it, an expired node stays offline. With it,
    /// the node also comes back after an admin expired its key, because it cannot tell the two apart.
    /// The auth key must still be valid. The option has no effect at a start: a node that starts with an
    /// expired key always logs in again with a new one.
    #[pyfunction]
    #[pyo3(signature = (
        key_file_path=None, /, auth_key=None, *, control_server_url=None, hostname=None, tags=None, keys=None,
        accept_routes=None, exit_node=None, advertise_routes=None, advertise_exit_node=None,
        forward_tcp_ports=None, forward_udp_ports=None, forward_all_ports=None, forward_exit_egress=None,
        auto_update_check=None, peerapi_port=None, reauth_on_expiry=None
    ))]
    #[allow(clippy::too_many_arguments)]
    pub fn connect(
        py: Python<'_>,
        key_file_path: Option<String>,
        auth_key: Option<String>,
        control_server_url: Option<String>,
        hostname: Option<String>,
        tags: Option<Vec<String>>,
        keys: Option<Keystate>,
        accept_routes: Option<bool>,
        exit_node: Option<String>,
        advertise_routes: Option<Vec<String>>,
        advertise_exit_node: Option<bool>,
        forward_tcp_ports: Option<Vec<u16>>,
        forward_udp_ports: Option<Vec<u16>>,
        forward_all_ports: Option<bool>,
        forward_exit_egress: Option<bool>,
        auto_update_check: Option<bool>,
        peerapi_port: Option<u16>,
        reauth_on_expiry: Option<bool>,
    ) -> PyFut<'_> {
        static TRACING_ONCE: Once = Once::new();
        TRACING_ONCE.call_once(|| {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::builder()
                        .with_default_directive(LevelFilter::INFO.into())
                        .from_env_lossy(),
                )
                .init();
        });

        future_into_py(py, async move {
            let (mut config, key_lease) = prepare_key_file_config(
                key_file_path.as_deref().map(std::path::Path::new),
                keys.is_some(),
            )
            .await
            .map_err(py_value_err)?;

            config.client_name = Some("ts_python".to_owned());
            if let Some(control_server_url) = control_server_url {
                config.control_server_url = control_server_url.parse().map_err(py_value_err)?;
            }

            if let Some(hostname) = hostname {
                config.requested_hostname = Some(hostname);
            }

            if let Some(tags) = tags {
                config.requested_tags = tags;
            }

            if let Some(keys) = &keys {
                config.key_state = keys.try_into().map_err(|_| py_value_err("invalid keys"))?;
            }

            if let Some(exit_node) = exit_node {
                // `ExitNodeSelector::from_str` is infallible (non-IP strings become MagicDNS
                // names), matching the Go CLI's `--exit-node`.
                config.exit_node = Some(exit_node.parse().map_err(py_value_err)?);
            }

            if let Some(advertise_routes) = advertise_routes {
                config.advertise_routes = advertise_routes
                    .iter()
                    .map(|cidr| cidr.parse())
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(py_value_err)?;
            }

            if let Some(forward_tcp_ports) = forward_tcp_ports {
                config.forward_tcp_ports = forward_tcp_ports;
            }

            if let Some(forward_udp_ports) = forward_udp_ports {
                config.forward_udp_ports = forward_udp_ports;
            }

            Switches {
                accept_routes,
                advertise_exit_node,
                forward_all_ports,
                forward_exit_egress,
                auto_update_check,
                reauth_on_expiry,
            }
            .apply(&mut config);

            // Port 0 turns it off, as in the C API.
            config.peerapi_port = peerapi_port.filter(|&port| port != 0);

            let dev = ts::Device::new(&config, auth_key)
                .await
                .map_err(py_value_err)?;
            let key_writer = key_lease.map(|lease| lease.spawn_writer(dev.watch_key_state()));

            Ok(Device {
                dev: DeviceArc(ManuallyDrop::new(Arc::new(dev))),
                key_writer: Mutex::new(key_writer),
            })
        })
    }
}

/// The options of `connect` that are on or off. One that is not given keeps the engine's default.
#[derive(Default)]
struct Switches {
    accept_routes: Option<bool>,
    advertise_exit_node: Option<bool>,
    forward_all_ports: Option<bool>,
    forward_exit_egress: Option<bool>,
    auto_update_check: Option<bool>,
    reauth_on_expiry: Option<bool>,
}

impl Switches {
    fn apply(self, config: &mut ts::Config) {
        for (given, field) in [
            (self.accept_routes, &mut config.accept_routes),
            (self.advertise_exit_node, &mut config.advertise_exit_node),
            (self.forward_all_ports, &mut config.forward_all_ports),
            (self.forward_exit_egress, &mut config.forward_exit_egress),
            (self.auto_update_check, &mut config.auto_update_check),
            (self.reauth_on_expiry, &mut config.reauth_on_expiry),
        ] {
            *field = given.unwrap_or(*field);
        }
    }
}

/// The listeners hand their streams to the caller and never act on another target.
fn accept_only(cfg: &ts_control::ServeConfig, call: &str) -> PyResult<()> {
    if matches!(cfg.target, ts_control::ServeTarget::Accept) {
        return Ok(());
    }
    Err(PyValueError::new_err(format!(
        "{call} only supports target \"accept\""
    )))
}

/// Non-`Clone` wrapper around `ManuallyDrop<Arc<ts::Device>>` so `self.dev.clone()` resolves
/// through `Deref` to `Arc::clone` while `Device::drop` can still reclaim the `Arc` by value and
/// gracefully shut down the device before draining the key-file writer.
struct DeviceArc(ManuallyDrop<Arc<ts::Device>>);

impl Deref for DeviceArc {
    type Target = Arc<ts::Device>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Resolve, reserve, and load `key_file_path` when key-file persistence is active.
///
/// Explicit `keys=` overrides the file's identity, so persistence and its destination lease are
/// skipped (same rule as `tsnet`'s `configure` hook).
async fn prepare_key_file_config(
    key_file_path: Option<&std::path::Path>,
    has_explicit_keys: bool,
) -> Result<(ts::Config, Option<ts::config::KeyFileLease>), ts::Error> {
    match (key_file_path, has_explicit_keys) {
        (Some(path), false) => {
            let lease = ts::config::KeyFileLease::acquire(path)?;
            let key_state = lease.load(Default::default()).await?;
            Ok((
                ts::Config {
                    key_state,
                    ..Default::default()
                },
                Some(lease),
            ))
        }
        (Some(path), true) => Ok((ts::Config::default_with_key_file(path).await?, None)),
        (None, _) => Ok((ts::Config::default(), None)),
    }
}

/// Tailscale client.
#[pyclass(frozen, module = "tailscale")]
pub struct Device {
    dev: DeviceArc,
    key_writer: Mutex<Option<ts::config::KeyFileWriter>>,
}

impl Drop for Device {
    fn drop(&mut self) {
        let writer = self.key_writer.get_mut().ok().and_then(Option::take);
        // SAFETY: `self.dev.0` is taken once here and never accessed again.
        let inner = unsafe { ManuallyDrop::take(&mut self.dev.0) };
        let Some(dev) = Arc::into_inner(inner) else {
            return;
        };
        let drain = ts::config::shutdown_and_drain(
            dev.shutdown(Some(SHUTDOWN_TIMEOUT)),
            writer,
            Some(SHUTDOWN_TIMEOUT),
        );
        // In a `Mutex` so the wait below can borrow it while detached from Python.
        let done = Mutex::new(spawn_drain(
            pyo3_async_runtimes::tokio::get_runtime(),
            drain,
        ));
        // A drop on a runtime thread (a future released the last handle) must not block it.
        if tokio::runtime::Handle::try_current().is_err() {
            // Python drops objects with the GIL held. Release it while waiting, so runtime tasks
            // that complete Python futures can still take it. While the interpreter shuts down it
            // cannot be attached to (and `attach` would panic here); the wait is bounded anyway.
            let wait = || wait_drained(&done.lock().unwrap_or_else(|e| e.into_inner()));
            if Python::try_attach(|py| py.detach(wait)).is_none() {
                wait();
            }
        }
    }
}

/// Run `drain` on `runtime` and report its result on the returned channel.
fn spawn_drain(
    runtime: &tokio::runtime::Runtime,
    drain: impl std::future::Future<Output = bool> + Send + 'static,
) -> std::sync::mpsc::Receiver<bool> {
    let (tx, rx) = std::sync::mpsc::channel();
    runtime.spawn(async move {
        let _ = tx.send(drain.await);
    });
    rx
}

/// Wait for a [`spawn_drain`] result, at most a little past [`SHUTDOWN_TIMEOUT`] of wall-clock
/// time, so a runtime that cannot run its timers cannot hang the caller.
fn wait_drained(done: &std::sync::mpsc::Receiver<bool>) -> bool {
    done.recv_timeout(SHUTDOWN_TIMEOUT + Duration::from_secs(1))
        .unwrap_or(false)
}

#[pymethods]
impl Device {
    /// Bind a new UDP socket on the given `addr`.
    ///
    /// `addr` must be given as (host, port). Presently, `host` must be an IP.
    pub fn udp_bind<'p>(&self, py: Python<'p>, addr: (IpRepr, u16)) -> PyFut<'p> {
        let dev = self.dev.clone();
        let ip: Result<IpAddr, _> = addr.0.try_into();

        future_into_py(py, async move {
            let ip = ip?;

            let sock = dev
                .udp_bind((ip, addr.1).into())
                .await
                .map_err(py_value_err)?;

            Ok(udp::UdpSocket::new(sock))
        })
    }

    /// Bind a new TCP listen socket on the given `addr` and `port`.
    ///
    /// `addr` must be given as (host, port). Presently, `host` must be an IP.
    pub fn tcp_listen<'p>(&self, py: Python<'p>, addr: (IpRepr, u16)) -> PyFut<'p> {
        let dev = self.dev.clone();
        let ip: Result<IpAddr, _> = addr.0.try_into();

        future_into_py(py, async move {
            let ip = ip?;

            let listener = dev
                .tcp_listen((ip, addr.1).into())
                .await
                .map_err(py_value_err)?;

            Ok(tcp::TcpListener::new(listener))
        })
    }

    /// Create a new TCP connection to the given `addr`.
    ///
    /// `addr` must be given as (host, port). Presently, `host` must be an IP.
    pub fn tcp_connect<'p>(&self, py: Python<'p>, addr: (IpRepr, u16)) -> PyFut<'p> {
        let dev = self.dev.clone();
        let ip: Result<IpAddr, _> = addr.0.try_into();

        future_into_py(py, async move {
            let ip = ip?;

            let sock = dev
                .tcp_connect((ip, addr.1).into())
                .await
                .map_err(|e| PyValueError::new_err(e.to_string()))?;

            Ok(tcp::TcpStream::new(sock))
        })
    }

    /// Get the device's IPv4 tailnet address.
    pub fn ipv4_addr<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let ip = dev.ipv4_addr().await.map_err(py_value_err)?;
            Ok(ip)
        })
    }

    /// Get the device's IPv6 tailnet address.
    pub fn ipv6_addr<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let ip = dev.ipv6_addr().await.map_err(py_value_err)?;
            Ok(ip)
        })
    }

    /// Look up info about a peer by its name.
    ///
    /// `name` may be an unqualified hostname or a fully-qualified name.
    pub fn peer_by_name<'p>(&self, py: Python<'p>, name: String) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let node = dev.peer_by_name(&name).await.map_err(py_value_err)?;

            Ok(node.map(|node| NodeInfo::from(&node)))
        })
    }

    /// Get this device's node info.
    pub fn self_node<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let node = dev.self_node().await.map_err(py_value_err)?;
            Ok(NodeInfo::from(&node))
        })
    }

    /// Look up a peer by its tailnet IP address.
    pub fn peer_by_tailnet_ip<'p>(&self, py: Python<'p>, ip: IpRepr) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let ip = ip.try_into().map_err(py_value_err)?;
            let node = dev.peer_by_tailnet_ip(ip).await.map_err(py_value_err)?;

            Ok(node.map(|node| NodeInfo::from(&node)))
        })
    }

    /// Look up peer(s) with the most specific route match for the given address.
    ///
    /// If more than one peer has the same route covering the same address, more than one
    /// result may be returned.
    pub fn peers_with_route<'p>(&self, py: Python<'p>, ip: IpRepr) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let ip = ip.try_into().map_err(py_value_err)?;
            let nodes = dev.peers_with_route(ip).await.map_err(py_value_err)?;

            Ok(nodes
                .into_iter()
                .map(|node| NodeInfo::from(&node))
                .collect::<Vec<_>>())
        })
    }

    // --- Lane 1: Status / WhoIs / netmap snapshot ---

    /// Snapshot of this device and its tailnet peers (like `tailscale status`).
    ///
    /// Returns a dict `{"self_node": <node>|None, "peers": [<node>, ...], "magic_dns_suffix": ...,
    /// "current_tailnet": ..., "client_version": ...}` where each node carries `stable_id`,
    /// `display_name`, `ipv4`, `ipv6`, `online`, `last_seen` (Unix seconds or `None`),
    /// `allowed_routes`, `is_exit_node`, `rx_bytes`, `tx_bytes`, `last_handshake` (Unix seconds or
    /// `None`), `in_engine`, `protocol` and `last_protocol`. `protocol` is the protocol of the current
    /// WireGuard session with a peer, and `last_protocol` stays after the session ends. Both are
    /// `"wg-v1"`, `"wg-v1-ts-pqh-v1"` (a hybrid post-quantum handshake) or `None`. `client_version` is `None` unless the device was connected with
    /// `auto_update_check=True`.
    pub fn status<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let status = dev.status().await.map_err(py_value_err)?;
            Ok(Status::from(&status))
        })
    }

    /// Snapshot the WireGuard engine's traffic and handshake counters (Go `ipn.EngineStatus`).
    ///
    /// Returns a dict `{"rx_bytes": int, "tx_bytes": int, "live_derps": int, "live_peers":
    /// {node_key: {"rx_bytes": int, "tx_bytes": int, "last_handshake": int | None}}}`.
    pub fn engine_status<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let status = dev.engine_status().await.map_err(py_value_err)?;
            Ok(EngineStatus::from(&status))
        })
    }

    /// The latest Tailscale client version offered by control, or `None` if none has arrived yet
    /// (Go `tailcfg.ClientVersion`). Synchronous and non-blocking. It does not depend on
    /// `auto_update_check`.
    pub fn client_version(&self) -> Option<ClientVersion> {
        self.dev
            .watch_client_version()
            .borrow()
            .as_ref()
            .map(ClientVersion::from)
    }

    /// Subscribe to updates of the Tailscale client version offered by control.
    ///
    /// Returns a [`ClientVersionWatcher`] whose `current()` reads the latest version immediately
    /// and whose `next()` awaits each update without losing data on cancellation.
    pub fn watch_client_version(&self) -> ClientVersionWatcher {
        ClientVersionWatcher::new(self.dev.watch_client_version())
    }

    /// Subscribe to IPN bus notifications (state, login URL, peers, and WireGuard peer states),
    /// matching Go's `LocalClient.WatchIPNBus`.
    ///
    /// `mask` is a bitwise OR of `NOTIFY_*` constants (`NOTIFY_INITIAL_STATE`,
    /// `NOTIFY_INITIAL_NETMAP`, `NOTIFY_PEER_CHANGES`, `NOTIFY_PEER_PATCHES`,
    /// `NOTIFY_PEER_WIREGUARD_STATE`). Returns an [`IpnBusWatcher`] whose `next()` can be
    /// cancelled without losing notifications, and says what a notification has.
    ///
    /// This also works while the device registers for the first time: a device that nobody has
    /// logged in yet reports its login URL here.
    #[pyo3(signature = (mask=0))]
    pub fn watch_ipn_bus<'p>(&self, py: Python<'p>, mask: u64) -> PyFut<'p> {
        let dev = self.dev.clone();
        let opts = ipn::watch_opts(mask);

        future_into_py(py, async move {
            let watcher = dev.watch_ipn_bus(opts).await.map_err(py_value_err)?;
            Ok(IpnBusWatcher::new(watcher))
        })
    }

    /// Map a tailnet source `addr` to the node that owns its IP (like `tsnet`'s `WhoIs`).
    ///
    /// `addr` may be an `ip` or `ip:port` string. Returns `None` if nobody is found.
    ///
    /// For a connection that your own tailnet listener accepted, pass port 0, or the IP alone, which
    /// means the same. With another port, an address that no node owns is also looked up among the
    /// connections that Serve forwards to a local backend. The answer is then the peer behind the
    /// forward.
    ///
    /// If that backend is not on a loopback address, the exit node in use or a subnet router can send
    /// from the same address and port, and gets the name of the peer behind the forward. Give no rights
    /// by this lookup there, or use a loopback address.
    pub fn whois<'p>(&self, py: Python<'p>, addr: String) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let socket_addr = parse_whois_addr(&addr)?;
            let whois = dev.whois(socket_addr).await.map_err(py_value_err)?;
            Ok(whois.as_ref().map(WhoIs::from))
        })
    }

    /// One-shot snapshot of the current netmap peers (the current value of the netmap watch).
    ///
    /// Returns the list of peer nodes as of now. A node has the keys it has in `status()["peers"]`,
    /// without the traffic counters (`rx_bytes`, `tx_bytes`, `last_handshake`, `in_engine`) and the
    /// session protocols (`protocol`, `last_protocol`). Mirrors
    /// reading the current value off `tsnet`'s `WatchIPNBus` subscription.
    pub fn netmap<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let rx = dev.watch_netmap().await.map_err(py_value_err)?;
            let nodes = rx.borrow();
            Ok(nodes
                .iter()
                .map(status::StatusNode::from)
                .collect::<Vec<_>>())
        })
    }

    // --- Lane 2: MagicDNS ---

    /// Resolve a tailnet peer (or this node) by MagicDNS `name` to its tailnet IPv4 address.
    ///
    /// Returns the IPv4 address as a string, or `None` if no tailnet node has that name. This is an
    /// in-process netmap lookup — it does not query any DNS server. IPv6 addresses are not
    /// returned.
    pub fn resolve<'p>(&self, py: Python<'p>, name: String) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let ip = dev.resolve(&name).await.map_err(py_value_err)?;
            Ok(ip.map(|ip| ip.to_string()))
        })
    }

    /// Connect to a tailnet peer by MagicDNS `name` and `port` over TCP.
    ///
    /// Resolves `name` via [`Device::resolve`] (an in-process netmap lookup, no DNS server), then
    /// dials the resulting tailnet IPv4 address. Raises if the name does not resolve to a tailnet
    /// node. Returns the same `TcpStream` as `tcp_connect`.
    pub fn connect_by_name<'p>(&self, py: Python<'p>, name: String, port: u16) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let sock = dev
                .connect_by_name(&name, port)
                .await
                .map_err(py_value_err)?;

            Ok(tcp::TcpStream::new(sock))
        })
    }

    // --- Lane 4: Ping ---

    /// Ping a tailnet peer over the overlay with an ICMPv4 or ICMPv6 echo (like `tailscale ping`).
    ///
    /// `addr` is the destination IP (tailnet peer, subnet-routed, or exit-node address);
    /// `timeout_ms` is the timeout in milliseconds. Returns the round-trip time in milliseconds
    /// (a float), or raises on timeout / disabled IPv6.
    pub fn ping<'p>(&self, py: Python<'p>, addr: IpRepr, timeout_ms: u64) -> PyFut<'p> {
        let dev = self.dev.clone();
        let ip: Result<IpAddr, _> = addr.try_into();

        future_into_py(py, async move {
            let ip = ip?;
            let rtt = dev
                .ping(ip, Duration::from_millis(timeout_ms))
                .await
                .map_err(py_value_err)?;
            Ok(rtt.as_secs_f64() * 1000.0)
        })
    }

    /// Ping `addr` using any Tailscale ping type (`"disco"`, `"TSMP"`, `"ICMP"`, or `"peerapi"`),
    /// returning Go's `PingResult` as a dict.
    ///
    /// `addr` may be a direct tailnet peer IP or (for `disco`, `TSMP`, and `ICMP`) an address
    /// behind a subnet router or active exit node. `timeout_ms` is the timeout in milliseconds.
    ///
    /// Look at `err` first: a ping that could not be done returns and says why there, for example
    /// when no peer has the address. Raises `ValueError` with the reason when no answer came.
    pub fn ping_typed<'p>(
        &self,
        py: Python<'p>,
        addr: IpRepr,
        ping_type: String,
        timeout_ms: u64,
    ) -> PyFut<'p> {
        let dev = self.dev.clone();
        let ip: Result<IpAddr, _> = addr.try_into();
        let ping_type = ipn::parse_ping_type(&ping_type);

        future_into_py(py, async move {
            let ip = ip?;
            let ping_type = ping_type?;
            let result = dev
                .ping_typed(ip, ping_type, Duration::from_millis(timeout_ms))
                .await
                .map_err(py_value_err)?;
            Ok(PingResult::from(&result))
        })
    }

    // --- Lane 5: TLS / Serve ---

    /// Obtain a TLS certificate for a node's MagicDNS `name` (like `tsnet`'s `GetCertificate`).
    ///
    /// Without the `acme` feature this fails closed with `ValueError`. With `acme`, returns a
    /// [`CertPair`] carrying `cert_pem` and `key_pem` (whose `repr()` / `str()` redact `key_pem`).
    pub fn get_certificate<'p>(&self, py: Python<'p>, name: String) -> PyFut<'p> {
        #[cfg(feature = "acme")]
        let dev = self.dev.clone();

        future_into_py(py, async move {
            #[cfg(feature = "acme")]
            {
                let (cert_pem, key_pem) = dev.cert_pair(&name, None).await.map_err(py_value_err)?;
                Ok(CertPair { cert_pem, key_pem })
            }
            #[cfg(not(feature = "acme"))]
            {
                // Before anything is ordered: another crate of the build can turn the feature on.
                drop(name);
                Err::<(), _>(PyValueError::new_err(
                    "get_certificate requires the acme feature",
                ))
            }
        })
    }

    /// Obtain a TLS certificate chain and private key PEM pair for `name` (Go
    /// `LocalClient.CertPairWithValidity`).
    ///
    /// `min_validity_secs`, when given and positive, renews synchronously if the cached cert has
    /// less remaining lifetime. Returns a [`CertPair`] whose `repr()` / `str()` redact `key_pem`.
    #[cfg(feature = "acme")]
    #[pyo3(signature = (name, min_validity_secs=None))]
    pub fn cert_pair<'p>(
        &self,
        py: Python<'p>,
        name: String,
        min_validity_secs: Option<f64>,
    ) -> PyFut<'p> {
        let min_validity = parse_min_validity(min_validity_secs)?;
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let (cert_pem, key_pem) = dev
                .cert_pair(&name, min_validity)
                .await
                .map_err(py_value_err)?;
            Ok(CertPair { cert_pem, key_pem })
        })
    }

    /// Listen for TLS connections on the overlay for `serve_config` (like `tsnet`'s `ListenTLS`).
    ///
    /// `serve_config` is a mapping `{"name": str, "port": int, "target": "accept"}`. Only
    /// `"accept"` is supported. Any other target raises `ValueError`: forward the streams yourself.
    ///
    /// Without the `acme` feature, this fails closed with `ValueError`. With `acme`, it obtains a
    /// renewing certificate, binds `0.0.0.0:port` on the overlay netstack with bounded handshake
    /// concurrency and timeout, and returns a [`FunnelListener`] yielding TLS-terminated streams.
    pub fn listen_tls<'p>(&self, py: Python<'p>, serve_config: ServeConfigArg) -> PyFut<'p> {
        #[cfg(feature = "acme")]
        let dev = self.dev.clone();
        let cfg = serve_config.0;

        future_into_py(py, async move {
            accept_only(&cfg, "listen_tls")?;
            #[cfg(feature = "acme")]
            {
                let rx = dev.listen_tls_streams(&cfg).await.map_err(py_value_err)?;
                Ok(FunnelListener::new(rx))
            }
            #[cfg(not(feature = "acme"))]
            {
                Err::<(), _>(PyValueError::new_err(
                    "listen_tls requires the acme feature",
                ))
            }
        })
    }

    // --- Lane: identity / metrics / key-expiry ---

    /// Fetch an OIDC **ID token** from control scoped to `audience` (like `tailscale id-token`).
    ///
    /// Returns the signed JWT as a string. The `sub` claim is this node's MagicDNS name and the
    /// `aud` claim is `audience`, suitable for workload-identity federation (AWS/GCP). Raises if
    /// control does not support id-token issuance.
    pub fn fetch_id_token<'p>(&self, py: Python<'p>, audience: String) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let token = dev.fetch_id_token(&audience).await.map_err(py_value_err)?;
            Ok(token)
        })
    }

    /// Snapshot this process's client metrics in Prometheus text exposition format.
    ///
    /// The metric registry is process-global, so the returned text covers every `Device` in the
    /// process. Synchronous — no overlay round-trip is involved.
    pub fn metrics(&self) -> String {
        self.dev.metrics()
    }

    /// This node's key-expiry instant as Unix seconds, or `None` if the key never expires.
    ///
    /// This fork is reactive about key expiry (it reports rather than rotating in the background);
    /// schedule re-authentication around this time.
    pub fn self_key_expiry_unix<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let expiry = dev.self_key_expiry_unix().await.map_err(py_value_err)?;
            Ok(expiry)
        })
    }

    /// Whether this node's key has expired as of now. A key with no expiry is never expired.
    pub fn self_key_expired<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let expired = dev.self_key_expired().await.map_err(py_value_err)?;
            Ok(expired)
        })
    }

    // --- Lane: Taildrop ---

    /// List the Taildrop files this device has fully received and not yet consumed.
    ///
    /// Returns a list of dicts `{"name": str, "size": int}`, sorted by name. Returns an empty list
    /// when Taildrop is disabled (fail-closed, never an error). Synchronous (a local filesystem
    /// listing).
    pub fn taildrop_waiting_files(&self) -> PyResult<Vec<(String, u64)>> {
        let files = self.dev.taildrop_waiting_files().map_err(py_value_err)?;
        Ok(files.into_iter().map(|f| (f.name, f.size)).collect())
    }

    /// Delete a received Taildrop file by `name` (path-traversal-safe; validated in the store).
    ///
    /// Raises when Taildrop is disabled, the name is invalid, or the file does not exist.
    /// Synchronous (a local filesystem delete).
    pub fn taildrop_delete_file(&self, name: String) -> PyResult<()> {
        self.dev.taildrop_delete_file(&name).map_err(py_value_err)
    }

    /// Save a received Taildrop file by `name` to `dst_path` on the local filesystem.
    ///
    /// Opens the received file via the store (path-traversal-safe) and copies its bytes to
    /// `dst_path`, returning the number of bytes written. Pyo3 cannot hand back a raw file handle,
    /// so this save-to-path shape is the Pythonic equivalent of Go's `OpenFile`. Synchronous (local
    /// filesystem I/O). Raises when Taildrop is disabled, the name is invalid, the source file does
    /// not exist, or `dst_path` cannot be written.
    pub fn taildrop_save_file(&self, name: String, dst_path: String) -> PyResult<u64> {
        let (mut src, _size) = self.dev.taildrop_open_file(&name).map_err(py_value_err)?;
        let mut dst = std::fs::File::create(&dst_path).map_err(py_value_err)?;
        let copied = std::io::copy(&mut src, &mut dst).map_err(py_value_err)?;
        Ok(copied)
    }

    /// Send a local file at `src_path` to tailnet peer `peer_name` via Taildrop (Go `PushFile`).
    ///
    /// Resolves `peer_name` via [`peer_by_name`][Self::peer_by_name], opens `src_path` as a tokio
    /// file, and streams it to the peer's peerAPI over the encrypted overlay (never a host socket).
    /// `file_name` is the base name the receiver sees. Raises when the peer is unknown, the peer
    /// advertises no IPv4 peerAPI, or the transfer fails.
    pub fn send_file<'p>(
        &self,
        py: Python<'p>,
        peer_name: String,
        file_name: String,
        src_path: String,
    ) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let peer = dev
                .peer_by_name(&peer_name)
                .await
                .map_err(py_value_err)?
                .ok_or_else(|| py_value_err(format!("no tailnet peer named {peer_name:?}")))?;

            let file = tokio::fs::File::open(&src_path)
                .await
                .map_err(py_value_err)?;
            let len = file.metadata().await.map_err(py_value_err)?.len();

            dev.send_file(&peer, &file_name, len, file)
                .await
                .map_err(py_value_err)?;
            Ok(())
        })
    }

    // --- Lane: packet capture ---

    /// Begin a debug packet capture, writing a pcap of every dataplane packet to `dst_path`.
    ///
    /// Opens `dst_path` and streams a classic pcap (Tailscale `LINKTYPE_USER0`) of every plaintext
    /// IP packet — outbound (pre-encrypt) and inbound (post-decrypt) — until
    /// [`stop_capture`][Self::stop_capture] is called. Records are buffered and flushed on stop.
    /// Opens in Wireshark with Tailscale's `ts-dissector.lua`.
    pub fn capture_pcap<'p>(&self, py: Python<'p>, dst_path: String) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let file = std::fs::File::create(&dst_path).map_err(py_value_err)?;
            dev.capture_pcap(std::io::BufWriter::new(file))
                .await
                .map_err(py_value_err)?;
            Ok(())
        })
    }

    /// Stop a packet capture started by [`capture_pcap`][Self::capture_pcap].
    ///
    /// Clears the dataplane capture hook; the writer is dropped and its buffered bytes flushed.
    /// Idempotent — stopping when no capture is installed is a no-op.
    pub fn stop_capture<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            dev.stop_capture().await.map_err(py_value_err)?;
            Ok(())
        })
    }

    // --- Lane: loopback SOCKS5 proxy ---

    /// Start a host-loopback SOCKS5 proxy that dials into the tailnet (Go `tsnet.Loopback`).
    ///
    /// Returns a tuple `(addr, proxy_cred, handle)` where `addr` is the bound `127.0.0.1:port`
    /// string, `proxy_cred` is the SOCKS5 password (username is `tsnet`), and `handle` is a
    /// [`LoopbackHandle`] whose `.stop()` (or garbage collection) stops the proxy. Hold the handle
    /// for exactly as long as you want the proxy alive.
    pub fn loopback<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let (addr, cred, handle) = dev.loopback().await.map_err(py_value_err)?;
            Ok((
                addr.to_string(),
                cred,
                LoopbackHandle {
                    inner: Mutex::new(Some(handle)),
                },
            ))
        })
    }

    // --- Lane: Tailnet Lock (TKA) ---

    /// Fetch the current Tailnet Lock (TKA) status pushed by control, if any.
    ///
    /// Returns `None` when control has sent no `TKAInfo`, else a dict `{"head": str,
    /// "disabled": bool}` where `head` is the base32 (no-pad) `AUMHash` of the latest applied
    /// Authority Update Message.
    pub fn tka_status<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let dev = self.dev.clone();

        future_into_py(py, async move {
            let status = dev.tka_status().await.map_err(py_value_err)?;
            Ok(status.map(|s| (s.head, s.disabled)))
        })
    }

    // --- Lane: Serve / Funnel / Services ---

    /// Listen for Funnel TLS connections (like `tsnet`'s `ListenFunnel`). Returns a
    /// [`FunnelListener`], which listens until it is closed or collected.
    ///
    /// `serve_config` has the same shape as [`listen_tls`][Self::listen_tls]. Connections come from
    /// the public internet, through a relay. Whether tailnet peers can connect directly as well is
    /// up to the engine, see `Device::listen_funnel` of the Rust crate; where they can,
    /// `funnel_only=True` refuses them. It changes nothing otherwise.
    ///
    /// **Fail-closed.** Enforces the node-attribute / port gates first, then obtains the node's
    /// `*.ts.net` cert via the ACME-aware path (raising `ValueError` on failure — never
    /// plaintext or a self-signed cert). The relay that brings in public connections is Tailscale
    /// infrastructure, present only against real Tailscale SaaS.
    ///
    /// **Public connections need the PeerAPI.** Pass `peerapi_port` to `connect`. Without it only
    /// tailnet connections arrive, and `funnel_only=True` raises `ValueError`.
    ///
    /// Listeners on different ports serve side by side. A second call for a port whose listener is
    /// open, or still being set up, raises `ValueError`, and the first listener stays active: close
    /// it before you listen on that port again. Keep this `Device` for as long as the listener is in
    /// use, because the listener does not keep it running.
    #[pyo3(signature = (serve_config, funnel_only=false))]
    pub fn listen_funnel<'p>(
        &self,
        py: Python<'p>,
        serve_config: ServeConfigArg,
        funnel_only: bool,
    ) -> PyFut<'p> {
        let dev = self.dev.clone();
        let cfg = serve_config.0;
        let opts = ts_control::FunnelOptions { funnel_only };

        future_into_py(py, async move {
            accept_only(&cfg, "listen_funnel")?;
            let incoming = dev.listen_funnel(&cfg, opts).await.map_err(py_value_err)?;
            Ok(FunnelListener::new(incoming))
        })
    }

    /// Host a Tailscale **VIP service** (`svc:<label>`) by `service_name` (like `ListenService`).
    ///
    /// `mode` is a dict `{"mode": "tcp"|"http", "port": int}`. Returns a [`TcpListener`] bound on the
    /// service's control-assigned VIP over the overlay netstack.
    ///
    /// **Fail-closed.** The `service_name` must be a valid `svc:<dns-label>`, this node must be
    /// tagged, and control must have assigned the service a VIP on this node; any unmet precondition
    /// raises before binding.
    pub fn listen_service<'p>(
        &self,
        py: Python<'p>,
        service_name: String,
        mode: ServiceModeArg,
    ) -> PyFut<'p> {
        let dev = self.dev.clone();
        let mode = mode.0;

        future_into_py(py, async move {
            let listener = dev
                .listen_service(&service_name, mode)
                .await
                .map_err(py_value_err)?;

            Ok(tcp::TcpListener::new(listener))
        })
    }
}

/// Handle that keeps a loopback SOCKS5 proxy alive (returned by [`Device::loopback`]).
///
/// Dropping this handle — or calling [`stop`][Self::stop] / letting Python garbage-collect it —
/// stops the accept loop and frees the bound `127.0.0.1` port. Hold it for exactly as long as you
/// want the proxy.
#[pyclass(module = "tailscale")]
pub struct LoopbackHandle {
    inner: Mutex<Option<ts::LoopbackHandle>>,
}

#[pymethods]
impl LoopbackHandle {
    /// Stop the loopback SOCKS5 proxy now. Idempotent — a second call is a no-op.
    pub fn stop(&self) {
        // Take + drop the inner handle; its Drop aborts the accept loop.
        drop(self.inner.lock().ok().and_then(|mut g| g.take()));
    }

    /// Stop the proxy when the Python object is garbage-collected. Equivalent to [`stop`][Self::stop].
    pub fn __del__(&self) {
        self.stop();
    }
}

/// A `tsnet.Server`-shaped embedded Tailscale node, exposing the two surfaces the plain
/// [`connect`]-built [`Device`] does not: the **dual-credential loopback** and the **LocalClient**.
///
/// Construct it with the Go-`tsnet.Server` fields (all optional keyword arguments); the wrapped node
/// is built lazily on the first [`loopback`][Self::loopback] / [`local_client`][Self::local_client]
/// call. Fork config supersets beyond Go `tsnet` parity (exit nodes, forwarding) remain on
/// [`connect`]/[`Device`]; this is the Go-parity `Server` surface. Cleanup happens on garbage
/// collection (the loopback listeners and node shut down when the last reference drops).
#[pyclass(frozen, module = "tailscale")]
pub struct Server {
    inner: Arc<ts::tsnet::Server>,
}

#[pymethods]
impl Server {
    /// Create a new server (Go `&tsnet.Server{Hostname, AuthKey, ControlURL, Ephemeral, Dir}`).
    ///
    /// All arguments are optional keyword arguments: `hostname`, `auth_key`, `control_url`,
    /// `ephemeral` (default `False`, matching Go), `dir` (a state directory persisting this node's
    /// identity keys across runs; `None` gives Go's default, `tsnet-<program>` in the user's
    /// configuration directory, or with `ephemeral` a fresh in-memory identity), and `tags`
    /// (ACL tags to advertise). No network I/O happens here — the node is built on first use.
    #[new]
    #[pyo3(signature = (
        *, hostname=None, auth_key=None, control_url=None, ephemeral=false, dir=None, tags=None
    ))]
    pub fn new(
        hostname: Option<String>,
        auth_key: Option<String>,
        control_url: Option<String>,
        ephemeral: bool,
        dir: Option<String>,
        tags: Option<Vec<String>>,
    ) -> Self {
        let mut s = ts::tsnet::Server::new();
        s.hostname = hostname;
        s.auth_key = auth_key;
        s.control_url = control_url;
        s.ephemeral = ephemeral;
        s.dir = dir.map(PathBuf::from);
        if let Some(tags) = tags {
            s.advertise_tags = tags;
        }
        Server { inner: Arc::new(s) }
    }

    /// Start (once) the loopback surface and return `(socks_addr, proxy_cred, localapi_addr,
    /// localapi_cred)` (Go `Loopback() (addr, proxyCred, localAPICred, err)`).
    ///
    /// `socks_addr` is the SOCKS5 proxy's bound `127.0.0.1:port` (password `proxy_cred`, username
    /// `tsnet`); `localapi_addr` is the in-process LocalAPI HTTP server's bound `127.0.0.1:port`
    /// (HTTP Basic-auth password `localapi_cred`). Both listeners live for the server's lifetime, so
    /// repeated calls return the same addresses and credentials.
    pub fn loopback<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let srv = self.inner.clone();

        future_into_py(py, async move {
            let lb = srv.loopback().await.map_err(py_value_err)?;
            Ok((
                lb.address.to_string(),
                lb.proxy_cred,
                lb.local_api_address.to_string(),
                lb.local_api_cred,
            ))
        })
    }

    /// A [`LocalClient`] for this node's in-process LocalAPI HTTP server (Go
    /// `tsnet.Server.LocalClient()`), starting the loopback surface if needed.
    pub fn local_client<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let srv = self.inner.clone();

        future_into_py(py, async move {
            let lc = srv.local_client().await.map_err(py_value_err)?;
            Ok(LocalClient { inner: lc })
        })
    }
}

/// A minimal client for this node's in-process LocalAPI HTTP server (Go
/// `tsnet.Server.LocalClient()` → `*local.Client`), obtained from [`Server::local_client`].
///
/// It authenticates every request with the loopback's LocalAPI credential and speaks plain HTTP to
/// `127.0.0.1`. LocalAPI responses are JSON/text, decoded here as UTF-8 `str`.
#[pyclass(frozen, module = "tailscale")]
pub struct LocalClient {
    inner: ts::tsnet::LocalClient,
}

#[pymethods]
impl LocalClient {
    /// `GET /localapi/v0/status` — the node + peer status as a `str` with the JSON of
    /// Go's `ipnstate.Status` (Go `LocalClient().Status`, over the loopback). Raises if the server answers non-`200`.
    pub fn status<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let lc = self.inner.clone();

        future_into_py(py, async move {
            let body = lc.status().await.map_err(py_value_err)?;
            Ok(String::from_utf8_lossy(&body).into_owned())
        })
    }

    /// Perform an authenticated `GET` against an arbitrary LocalAPI `path` (e.g.
    /// `"/localapi/v0/status"`), returning `(http_status_code, body)` where `body` is the response
    /// decoded as a UTF-8 `str`.
    pub fn get<'p>(&self, py: Python<'p>, path: String) -> PyFut<'p> {
        let lc = self.inner.clone();

        future_into_py(py, async move {
            let (code, body) = lc.get(&path).await.map_err(py_value_err)?;
            Ok((code, String::from_utf8_lossy(&body).into_owned()))
        })
    }

    /// The `127.0.0.1:port` address of the LocalAPI HTTP server this client talks to.
    #[getter]
    pub fn address(&self) -> String {
        self.inner.address().to_string()
    }

    /// The LocalAPI credential (HTTP Basic-auth password) this client sends.
    #[getter]
    pub fn credential(&self) -> String {
        self.inner.credential().to_owned()
    }
}

/// Parse a WhoIs `addr` argument: a bare IP or an `ip:port`/`[ip6]:port` string. A bare IP is given
/// port 0, with which `whois` does not look at the connections that Serve forwards.
fn parse_whois_addr(addr: &str) -> PyResult<SocketAddr> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return Ok(sock);
    }
    let ip: IpAddr = addr.parse().map_err(py_value_err)?;
    Ok(SocketAddr::new(ip, 0))
}

fn sockaddr_as_tuple(s: SocketAddr) -> (IpAddr, u16) {
    (s.ip(), s.port())
}

fn py_value_err(e: impl ToString) -> PyErr {
    PyValueError::new_err(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every switch reaches its own field, and none is on without the caller.
    #[test]
    fn switches_reach_the_config() {
        fn fields(config: &ts::Config) -> [bool; 6] {
            [
                config.accept_routes,
                config.advertise_exit_node,
                config.forward_all_ports,
                config.forward_exit_egress,
                config.auto_update_check,
                config.reauth_on_expiry,
            ]
        }
        let mut config = ts::Config::default();
        Switches::default().apply(&mut config);
        assert_eq!(fields(&config), [false; 6]);

        for on in 0..6 {
            let given = |i| Some(i == on);
            let mut config = ts::Config::default();
            Switches {
                accept_routes: given(0),
                advertise_exit_node: given(1),
                forward_all_ports: given(2),
                forward_exit_egress: given(3),
                auto_update_check: given(4),
                reauth_on_expiry: given(5),
            }
            .apply(&mut config);
            assert_eq!(fields(&config), core::array::from_fn(|i| i == on));
        }
    }

    #[test]
    fn whois_addr_accepts_bare_ip() {
        let sock = parse_whois_addr("100.64.0.7").unwrap();
        assert_eq!(sock.ip(), "100.64.0.7".parse::<IpAddr>().unwrap());
        assert_eq!(sock.port(), 0);
    }

    #[test]
    fn whois_addr_accepts_ip_port() {
        let sock = parse_whois_addr("100.64.0.7:443").unwrap();
        assert_eq!(sock.ip(), "100.64.0.7".parse::<IpAddr>().unwrap());
        assert_eq!(sock.port(), 443);
    }

    #[test]
    fn whois_addr_rejects_garbage() {
        assert!(parse_whois_addr("not-an-ip").is_err());
    }

    #[test]
    fn drop_wait_is_bounded_when_the_drain_never_finishes() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let started = std::time::Instant::now();
        let done = spawn_drain(&rt, std::future::pending());
        assert!(!wait_drained(&done));
        let waited = started.elapsed();
        assert!(
            waited >= SHUTDOWN_TIMEOUT,
            "returned early after {waited:?}"
        );
        assert!(
            waited < SHUTDOWN_TIMEOUT + Duration::from_secs(5),
            "waited {waited:?}"
        );
        rt.shutdown_background();
    }

    #[test]
    fn drop_wait_returns_the_drain_result() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        assert!(wait_drained(&spawn_drain(&rt, async { true })));
        assert!(!wait_drained(&spawn_drain(&rt, async { false })));
    }

    #[test]
    fn explicit_keys_override_disables_key_file_persistence() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = unique_temp_dir("explicit-keys");
            drop(std::fs::remove_dir_all(&dir));
            let path = dir.join("keys.json");

            let (_cfg, lease) = prepare_key_file_config(Some(&path), false)
                .await
                .expect("prepare with key file");
            let lease = lease.expect("persistence acquires a lease");
            assert!(lease.path().is_absolute());
            assert_eq!(
                prepare_key_file_config(Some(&path), false).await.err(),
                Some(ts::Error::ProfileBusy)
            );
            drop(lease);

            let (_cfg, lease) = prepare_key_file_config(Some(&path), true)
                .await
                .expect("prepare with explicit keys");
            assert!(lease.is_none());

            let (_cfg, lease) = prepare_key_file_config(None, false)
                .await
                .expect("prepare without key file");
            assert!(lease.is_none());

            drop(std::fs::remove_dir_all(&dir));
        });
    }

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "ts-python-keysave-{label}-{}-{id}",
            std::process::id()
        ))
    }

    #[test]
    fn key_file_writer_commits_latest_rotation_and_drains() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = unique_temp_dir("commits");
            drop(std::fs::remove_dir_all(&dir));
            let path = dir.join("keys.json");

            let lease = ts::config::KeyFileLease::acquire(&path).expect("acquire lease");
            let boot = lease
                .load(Default::default())
                .await
                .expect("create fresh key file");
            let (tx, rx) = tokio::sync::watch::channel(boot.clone());
            let writer = lease.spawn_writer(rx);

            let mut rotated = boot.clone();
            rotated.rotate_node_key();
            assert!(rotated.old_node_key.is_some());
            tx.send_replace(rotated.clone());

            let mut cleared = rotated.clone();
            cleared.old_node_key = None;
            tx.send_replace(cleared.clone());
            drop(tx);

            assert!(
                ts::config::shutdown_and_drain(
                    async { true },
                    Some(writer),
                    Some(Duration::from_secs(5))
                )
                .await
            );

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }

            let on_disk = ts::config::load_key_file(&path, ts::config::BadFormatBehavior::Error)
                .await
                .expect("reload rotated key file");
            assert_eq!(on_disk.node_key.public_key(), cleared.node_key.public_key());
            assert_eq!(on_disk.old_node_key, None);
            assert_eq!(
                on_disk.machine_key.public_key(),
                boot.machine_key.public_key()
            );

            drop(std::fs::remove_dir_all(&dir));
        });
    }

    #[test]
    fn key_file_writer_retries_after_transient_write_failure() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = unique_temp_dir("retry");
            drop(std::fs::remove_dir_all(&dir));
            let path = dir.join("keys.json");

            let lease = ts::config::KeyFileLease::acquire(&path).expect("acquire lease");
            let boot = lease
                .load(Default::default())
                .await
                .expect("create fresh key file");
            let (tx, rx) = tokio::sync::watch::channel(boot.clone());
            let writer = lease.spawn_writer(rx);

            std::fs::remove_dir_all(&dir).unwrap();

            let mut k2 = boot.clone();
            k2.rotate_node_key();
            tx.send_replace(k2);
            writer.wait_for_failure().await;

            std::fs::create_dir_all(&dir).unwrap();
            let mut k3 = boot.clone();
            k3.rotate_node_key();
            k3.old_node_key = None;
            tx.send_replace(k3.clone());
            drop(tx);

            assert!(
                ts::config::shutdown_and_drain(
                    async { true },
                    Some(writer),
                    Some(Duration::from_secs(5))
                )
                .await
            );

            let on_disk = ts::config::load_key_file(&path, ts::config::BadFormatBehavior::Error)
                .await
                .expect("reload key file after retry");
            assert_eq!(on_disk.node_key.public_key(), k3.node_key.public_key());
            assert_eq!(on_disk.old_node_key, None);

            drop(std::fs::remove_dir_all(&dir));
        });
    }

    #[test]
    fn key_file_writer_retries_last_failed_rotation_without_another_update() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = unique_temp_dir("retry-last");
            drop(std::fs::remove_dir_all(&dir));
            let path = dir.join("keys.json");

            let lease = ts::config::KeyFileLease::acquire(&path).expect("acquire lease");
            let boot = lease
                .load(Default::default())
                .await
                .expect("create fresh key file");
            let (tx, rx) = tokio::sync::watch::channel(boot.clone());
            let writer = lease.spawn_writer(rx);

            std::fs::remove_dir_all(&dir).unwrap();
            let mut k2 = boot.clone();
            k2.rotate_node_key();
            tx.send_replace(k2.clone());
            writer.wait_for_failure().await;

            std::fs::create_dir_all(&dir).unwrap();
            drop(tx);

            assert!(
                ts::config::shutdown_and_drain(
                    async { true },
                    Some(writer),
                    Some(Duration::from_secs(5))
                )
                .await
            );

            let on_disk = ts::config::load_key_file(&path, ts::config::BadFormatBehavior::Error)
                .await
                .expect("reload key file after retry");
            assert_eq!(on_disk.node_key.public_key(), k2.node_key.public_key());

            drop(std::fs::remove_dir_all(&dir));
        });
    }
}

/// PEM certificate chain and private key returned by [`Device::cert_pair`] /
/// [`Device::get_certificate`] when built with the `acme` feature.
///
/// `repr()`, `str()`, and Rust `Debug` redact `key_pem` so private keys never appear in logs or
/// exception tracebacks.
#[cfg(feature = "acme")]
#[pyclass(frozen, module = "_internal")]
pub struct CertPair {
    #[pyo3(get)]
    cert_pem: String,
    #[pyo3(get)]
    key_pem: String,
}

#[cfg(feature = "acme")]
impl std::fmt::Debug for CertPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertPair")
            .field("cert_pem_len", &self.cert_pem.len())
            .field("key_pem", &"<redacted>")
            .finish()
    }
}

#[cfg(feature = "acme")]
#[pymethods]
impl CertPair {
    fn __repr__(&self) -> String {
        format!(
            "CertPair(cert_pem=<{} bytes>, key_pem=<redacted>)",
            self.cert_pem.len()
        )
    }

    fn __str__(&self) -> String {
        self.__repr__()
    }
}

/// Convert Python's optional `min_validity_secs` float into a `Duration` without panicking on
/// overflow, negative values, NaN, or infinity.
#[cfg(feature = "acme")]
fn parse_min_validity(secs: Option<f64>) -> PyResult<Option<Duration>> {
    match secs {
        None => Ok(None),
        Some(0.0) => Ok(None),
        Some(s) if s > 0.0 => Duration::try_from_secs_f64(s).map(Some).map_err(|_| {
            PyValueError::new_err("min_validity_secs must be a non-negative finite duration")
        }),
        Some(_) => Err(PyValueError::new_err(
            "min_validity_secs must be a non-negative finite duration",
        )),
    }
}

#[cfg(all(test, feature = "acme"))]
mod acme_tests {
    use super::*;

    #[test]
    fn cert_pair_redacts_key_in_repr_str_and_debug() {
        let secret = "PRIVATE-KEY-DO-NOT-LEAK-SENTINEL";
        let pair = CertPair {
            cert_pem: "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n".into(),
            key_pem: format!("-----BEGIN PRIVATE KEY-----\n{secret}\n-----END PRIVATE KEY-----\n"),
        };
        let repr = pair.__repr__();
        let str_val = pair.__str__();
        let dbg = format!("{pair:?}");
        for text in [&repr, &str_val, &dbg] {
            assert!(
                !text.contains(secret),
                "private key must never appear in formatted output: {text}"
            );
            assert!(
                text.contains("redacted"),
                "expected redaction marker: {text}"
            );
        }
    }

    #[test]
    fn parse_min_validity_rejects_overflow_negative_nan_and_inf() {
        assert_eq!(parse_min_validity(None).unwrap(), None);
        assert_eq!(parse_min_validity(Some(0.0)).unwrap(), None);
        assert_eq!(
            parse_min_validity(Some(60.5)).unwrap(),
            Some(Duration::from_millis(60_500))
        );
        for bad in [1e300, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(
                parse_min_validity(Some(bad)).is_err(),
                "expected Err for {bad}"
            );
        }
    }
}

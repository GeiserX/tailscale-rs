#![doc = include_str!("../README.md")]

use std::{
    collections::HashMap,
    mem::ManuallyDrop,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::Deref,
    str::FromStr,
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};

use rustler::{Encoder, NifResult, ResourceArc, Term};

mod config;
mod device;
mod funnel;
mod ipn;
mod serve;
mod server;
mod status;
mod tcp;
mod udp;
mod wait;

use device::LoopbackHandleResource;
use funnel::{FunnelListener, FunnelStream};
use ipn::{ClientVersionWatcherResource, IpnBusWatcherResource};
use server::{LocalClientResource, ServerResource};
use tcp::{TcpListener, TcpStream};
use udp::UdpSocket;
use wait::{Call, Wait};

use crate::config::Keystate;

mod atoms {
    rustler::atoms! {
        ok,
        error,
        timeout,
        closed,
        ready,
        wait,

        ip4,
        ip6,

        disco,
        tsmp,
        icmp,
        peerapi,
    }
}

/// Non-`Clone` wrapper around `ManuallyDrop<Arc<tailscale::Device>>` so `dev.inner.clone()`
/// resolves through `Deref` to `Arc::clone` while `Device::drop` can still reclaim the `Arc` by
/// value and gracefully shut down the device before draining the key-file writer.
struct DeviceArc(ManuallyDrop<Arc<tailscale::Device>>);

impl Deref for DeviceArc {
    type Target = Arc<tailscale::Device>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

struct Device {
    inner: DeviceArc,
    key_writer: Mutex<Option<tailscale::config::KeyFileWriter>>,
}

const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

impl Drop for Device {
    fn drop(&mut self) {
        let writer = self.key_writer.get_mut().ok().and_then(Option::take);
        // SAFETY: `self.inner.0` is taken once here and never accessed again.
        let inner = unsafe { ManuallyDrop::take(&mut self.inner.0) };
        let Some(dev) = Arc::into_inner(inner) else {
            return;
        };
        let drain = tailscale::config::shutdown_and_drain(
            dev.shutdown(Some(SHUTDOWN_TIMEOUT)),
            writer,
            Some(SHUTDOWN_TIMEOUT),
        );
        // The BEAM runs resource destructors on a normal scheduler, which must never block, so
        // the shutdown and the last key-file write finish on the runtime instead of here.
        TOKIO_RUNTIME.spawn(drain);
    }
}

/// Reserve and resolve `path`, then boot from its identity when one is given (creating the file if
/// it is missing and refusing one that does not parse). The file wins over `keys:`, as `connect/2`
/// always did, so the writer only ever saves rotations of the identity that came from that file.
async fn apply_key_file(
    config: &mut tailscale::Config,
    path: Option<&std::path::Path>,
) -> core::result::Result<Option<tailscale::config::KeyFileLease>, tailscale::Error> {
    let Some(path) = path else {
        return Ok(None);
    };
    let lease = tailscale::config::KeyFileLease::acquire(path)?;
    config.key_state = lease.load(Default::default()).await?;
    Ok(Some(lease))
}

#[derive(rustler::NifStruct)]
#[module = "Tailscale.NodeInfo"]
struct NodeInfo<'a> {
    id: i64,
    stable_id: String,
    hostname: String,
    tailnet: Option<String>,
    tags: Vec<String>,
    tailnet_addresses: Vec<Term<'a>>,
    derp_region: Option<u32>,
    node_key: String,
    disco_key: Option<String>,
    machine_key: Option<String>,
    underlay_addresses: Vec<Term<'a>>,
}

impl<'a> NodeInfo<'a> {
    fn from_node(env: rustler::Env<'a>, value: tailscale::NodeInfo) -> Self {
        Self {
            id: value.id,
            stable_id: value.stable_id.0,
            hostname: value.hostname,
            tailnet: value.tailnet,
            tags: value.tags,
            tailnet_addresses: vec![
                ip_to_erl(env, value.tailnet_address.ipv4.addr()),
                ip_to_erl(env, value.tailnet_address.ipv6.addr()),
            ],
            derp_region: value.derp_region.map(|x| x.0.get()),
            node_key: value.node_key.to_string(),
            disco_key: value.disco_key.as_ref().map(ToString::to_string),
            machine_key: value.machine_key.as_ref().map(ToString::to_string),
            underlay_addresses: value
                .underlay_addresses
                .into_iter()
                .map(|x| (ip_to_erl(env, x.ip()), x.port()).encode(env))
                .collect(),
        }
    }
}

/// Bytes as an Erlang binary. A plain `Vec<u8>` is a list of integers on the Erlang side, both as
/// an argument and as a result. Iodata is taken too, so a list of bytes still works as an argument.
#[derive(Clone, Debug, PartialEq)]
struct Bytes(Vec<u8>);

impl Encoder for Bytes {
    fn encode<'a>(&self, env: rustler::Env<'a>) -> Term<'a> {
        let mut out = rustler::NewBinary::new(env, self.0.len());
        out.copy_from_slice(&self.0);
        out.into()
    }
}

impl<'a> rustler::Decoder<'a> for Bytes {
    fn decode(term: Term<'a>) -> NifResult<Self> {
        rustler::Binary::from_iolist(term).map(|bytes| Self(bytes.to_vec()))
    }
}

/// A number from Erlang that has to fit in `T`. rustler's own decoders of `u8` and `u16` cut a larger
/// number instead: port 65979 would be 443.
struct Fits<T>(T);

impl<'a, T: TryFrom<u32> + 'a> rustler::Decoder<'a> for Fits<T> {
    fn decode(term: Term<'a>) -> NifResult<Self> {
        let number = T::try_from(term.decode()?);
        number.map(Self).map_err(|_| rustler::Error::BadArg)
    }
}

/// The most bytes that one send takes: the send buffer of a stream has no room for more.
const SEND_CHUNK: usize = 256 * 1024;

/// The start of `msg`, as much as one send can take. The caller sends the rest with the next one.
///
/// Iodata is made into one binary first, all of it, so a NIF that calls this needs a dirty scheduler.
fn outgoing(msg: Term<'_>) -> NifResult<Bytes> {
    let msg = rustler::Binary::from_iolist(msg)?;
    Ok(Bytes(msg[..msg.len().min(SEND_CHUNK)].to_vec()))
}

type Result<T> = core::result::Result<T, Box<dyn core::error::Error + Send + Sync + 'static>>;

#[rustler::resource_impl]
impl rustler::Resource for Device {}

static TOKIO_RUNTIME: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    tracing::debug!("started tokio runtime");

    rt
});

fn erl_result(env: rustler::Env, r: Result<impl Encoder>) -> Term {
    match r {
        Ok(t) => (atoms::ok(), t).encode(env),
        Err(e) => (atoms::error(), e.to_string()).encode(env),
    }
}

fn ok_arc<T>(t: T) -> Result<ResourceArc<T>>
where
    T: rustler::Resource,
{
    Ok(ResourceArc::new(t))
}

#[rustler::nif(schedule = "DirtyIo")]
fn connect<'env>(
    env: rustler::Env<'env>,
    opts: HashMap<rustler::Atom, Term<'_>>,
) -> NifResult<(rustler::Atom, Term<'env>)> {
    let config::ConnectConfig {
        mut config,
        auth_key,
        persist_path,
    } = config::config_from_erl(&opts)?;

    let key_lease =
        match TOKIO_RUNTIME.block_on(apply_key_file(&mut config, persist_path.as_deref())) {
            Ok(lease) => lease,
            Err(e) => return Ok((atoms::error(), e.to_string().encode(env))),
        };

    let dev = TOKIO_RUNTIME.block_on(async move {
        let dev = tailscale::Device::new(&config, auth_key).await?;
        let key_writer = key_lease.map(|lease| lease.spawn_writer(dev.watch_key_state()));

        ok_arc(Device {
            inner: DeviceArc(ManuallyDrop::new(Arc::new(dev))),
            key_writer: Mutex::new(key_writer),
        })
    });

    match dev {
        Ok(dev) => Ok((atoms::ok(), dev.encode(env))),
        Err(e) => Err(rustler::Error::Term(Box::new(e.to_string()))),
    }
}

#[rustler::nif(schedule = "DirtyIo")]
fn load_key_file(env: rustler::Env, path: &str) -> impl Encoder {
    let result = TOKIO_RUNTIME
        .block_on(tailscale::config::load_key_file(path, Default::default()))
        .map(Keystate::from)
        .map_err(Into::into);

    erl_result(env, result)
}

#[rustler::nif]
fn ipv4_addr_start(
    env: rustler::Env<'_>,
    dev: ResourceArc<Device>,
    reference: Term<'_>,
) -> ResourceArc<Call> {
    let addr = async move { Ok(dev.inner.ipv4_addr().await?) };
    Call::start(env, reference, addr, ip_to_erl)
}

#[rustler::nif]
fn ipv6_addr_start(
    env: rustler::Env<'_>,
    dev: ResourceArc<Device>,
    reference: Term<'_>,
) -> ResourceArc<Call> {
    let addr = async move { Ok(dev.inner.ipv6_addr().await?) };
    Call::start(env, reference, addr, ip_to_erl)
}

#[rustler::nif]
fn peer_by_name_start(
    env: rustler::Env<'_>,
    dev: ResourceArc<Device>,
    name: String,
    reference: Term<'_>,
) -> ResourceArc<Call> {
    let peer = async move { Ok(dev.inner.peer_by_name(&name).await?) };
    Call::start(env, reference, peer, |env, peer| {
        peer.map(|peer| NodeInfo::from_node(env, peer)).encode(env)
    })
}

#[rustler::nif]
fn self_node_start(
    env: rustler::Env<'_>,
    dev: ResourceArc<Device>,
    reference: Term<'_>,
) -> ResourceArc<Call> {
    let node = async move { Ok(dev.inner.self_node().await?) };
    Call::start(env, reference, node, |env, node| {
        NodeInfo::from_node(env, node).encode(env)
    })
}

#[rustler::nif]
fn peer_by_tailnet_ip_start(
    env: rustler::Env<'_>,
    dev: ResourceArc<Device>,
    ip: Term<'_>,
    reference: Term<'_>,
) -> ResourceArc<Call> {
    let ip = ip_from_erl(ip);
    let peer = async move {
        let ip = ip.ok_or("invalid ip")?;
        Ok(dev.inner.peer_by_tailnet_ip(ip).await?)
    };
    Call::start(env, reference, peer, |env, peer| {
        peer.map(|peer| NodeInfo::from_node(env, peer)).encode(env)
    })
}

#[rustler::nif]
fn peers_with_route_start(
    env: rustler::Env<'_>,
    dev: ResourceArc<Device>,
    ip: Term<'_>,
    reference: Term<'_>,
) -> ResourceArc<Call> {
    let ip = ip_from_erl(ip);
    let peers = async move {
        let ip = ip.ok_or("invalid ip")?;
        Ok(dev.inner.peers_with_route(ip).await?)
    };
    Call::start(env, reference, peers, |env, peers| {
        let peers = peers.into_iter().map(|x| NodeInfo::from_node(env, x));
        peers.collect::<Vec<_>>().encode(env)
    })
}

#[rustler::nif]
fn resolve_start(
    env: rustler::Env<'_>,
    dev: ResourceArc<Device>,
    name: String,
    reference: Term<'_>,
) -> ResourceArc<Call> {
    let addr = async move { Ok(dev.inner.resolve(&name).await?) };
    Call::start(env, reference, addr, |env, ip| {
        ip.map(|ip| ip_to_erl(env, ip)).encode(env)
    })
}

fn ip_to_erl(env: rustler::Env, ip: impl Into<IpAddr>) -> Term {
    match ip.into() {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            (octets[0], octets[1], octets[2], octets[3]).encode(env)
        }
        IpAddr::V6(ip) => {
            // rustler doesn't provide `impl Encoder` for 8-length tuples
            let segments = ip.segments().map(|segment| segment.encode(env));

            let tuple = rustler::types::tuple::make_tuple(env, &segments);
            tuple.encode(env)
        }
    }
}

enum IpOrSelf {
    Ip(IpAddr),
    SelfV4,
    SelfV6,
}

impl IpOrSelf {
    pub fn new(ip: Term<'_>) -> Option<Self> {
        if let Some(ip) = ip_from_erl(ip) {
            return Some(Self::Ip(ip));
        }

        let atom = ip.decode::<rustler::Atom>().ok()?;
        if atom == atoms::ip4() {
            return Some(Self::SelfV4);
        }

        if atom == atoms::ip6() {
            return Some(Self::SelfV6);
        }

        None
    }

    pub async fn resolve(&self, dev: &tailscale::Device) -> Result<IpAddr> {
        match self {
            IpOrSelf::Ip(ip) => Ok(*ip),
            IpOrSelf::SelfV4 => dev.ipv4_addr().await.map(Into::into).map_err(Into::into),
            IpOrSelf::SelfV6 => dev.ipv6_addr().await.map(Into::into).map_err(Into::into),
        }
    }
}

fn ip_from_erl(ip: Term) -> Option<IpAddr> {
    if let Ok(tuple) = rustler::types::tuple::get_tuple(ip) {
        if tuple.len() == 4 {
            let mut octets = [0u8; 4];

            for (i, elem) in tuple.into_iter().take(4).enumerate() {
                octets[i] = elem.decode::<Fits<_>>().ok()?.0;
            }

            return Some(Ipv4Addr::from_octets(octets).into());
        }

        if tuple.len() == 8 {
            let mut segments = [0u16; 8];

            for (i, elem) in tuple.into_iter().take(8).enumerate() {
                segments[i] = elem.decode::<Fits<_>>().ok()?.0;
            }

            return Some(Ipv6Addr::from_segments(segments).into());
        }
    }

    if let Ok(s) = ip.decode::<&str>() {
        return IpAddr::from_str(s).ok();
    }

    None
}

fn sockaddr_to_erl(env: rustler::Env, addr: SocketAddr) -> impl Encoder {
    (ip_to_erl(env, addr.ip()), addr.port())
}

/// Decode a `{ip, port}` tuple (the same shape [`sockaddr_to_erl`] produces) into a [`SocketAddr`].
fn sockaddr_from_erl(term: Term) -> Option<SocketAddr> {
    let tuple = rustler::types::tuple::get_tuple(term).ok()?;
    if tuple.len() != 2 {
        return None;
    }
    let ip = ip_from_erl(tuple[0])?;
    let Fits(port) = tuple[1].decode().ok()?;
    Some(SocketAddr::new(ip, port))
}

#[rustler::nif(schedule = "DirtyIo")]
fn ping(env: rustler::Env, dev: ResourceArc<Device>, addr: Term, timeout_ms: u64) -> impl Encoder {
    let dev = dev.inner.clone();
    let Some(ip) = ip_from_erl(addr) else {
        return env.error_tuple("invalid ip");
    };
    let timeout = Duration::from_millis(timeout_ms);

    match TOKIO_RUNTIME.block_on(async move { dev.ping(ip, timeout).await }) {
        Ok(rtt) => (atoms::ok(), rtt.as_secs_f64() * 1000.0).encode(env),
        Err(e) => (atoms::error(), e.to_string()).encode(env),
    }
}

#[rustler::nif(schedule = "DirtyIo")]
fn ping_typed(
    env: rustler::Env<'_>,
    dev: ResourceArc<Device>,
    addr: Term,
    ping_type: Term,
    timeout_ms: u64,
) -> impl Encoder {
    let dev = dev.inner.clone();
    let Some(ip) = ip_from_erl(addr) else {
        return env.error_tuple("invalid ip");
    };
    let Some(ping_type) = ipn::parse_ping_type(ping_type) else {
        return env.error_tuple("unknown ping type");
    };
    let timeout = Duration::from_millis(timeout_ms);

    match TOKIO_RUNTIME.block_on(async move { dev.ping_typed(ip, ping_type, timeout).await }) {
        Ok(res) => (atoms::ok(), status::PingResult::from(res)).encode(env),
        Err(e) => (atoms::error(), e.to_string()).encode(env),
    }
}

fn load(env: rustler::Env, _term: Term) -> bool {
    let ret = env.register::<UdpSocket>().is_ok()
        && env.register::<Device>().is_ok()
        && env.register::<TcpStream>().is_ok()
        && env.register::<TcpListener>().is_ok()
        && env.register::<FunnelListener>().is_ok()
        && env.register::<FunnelStream>().is_ok()
        && env.register::<LoopbackHandleResource>().is_ok()
        && env.register::<ServerResource>().is_ok()
        && env.register::<LocalClientResource>().is_ok()
        && env.register::<IpnBusWatcherResource>().is_ok()
        && env.register::<ClientVersionWatcherResource>().is_ok()
        && env.register::<Call>().is_ok()
        && env.register::<Wait>().is_ok();
    if ret {
        tracing::debug!("loaded tailscale nifs");
    }

    ret
}

rustler::init!("Elixir.Tailscale.Native", load = load);

#[cfg(test)]
mod key_writer_tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "ts-elixir-keysave-{label}-{}-{id}",
            std::process::id()
        ))
    }

    #[tokio::test]
    async fn key_file_wins_over_explicit_keys() {
        let dir = unique_temp_dir("precedence");
        drop(std::fs::remove_dir_all(&dir));
        let path = dir.join("keys.json");

        let on_disk = tailscale::config::load_key_file(&path, Default::default())
            .await
            .expect("create fresh key file");
        let mut config = tailscale::Config::default();
        let explicit = config.key_state.clone();
        assert_ne!(
            explicit.node_key.public_key(),
            on_disk.node_key.public_key()
        );

        let lease = apply_key_file(&mut config, Some(&path))
            .await
            .unwrap()
            .expect("key file path acquires a lease");
        assert!(lease.path().is_absolute());
        assert_eq!(
            config.key_state.node_key.public_key(),
            on_disk.node_key.public_key()
        );
        assert_eq!(
            config.key_state.machine_key.public_key(),
            on_disk.machine_key.public_key()
        );

        // A second connection cannot reserve the same key file while the first holds it.
        let mut second = tailscale::Config::default();
        assert_eq!(
            apply_key_file(&mut second, Some(&path)).await.err(),
            Some(tailscale::Error::ProfileBusy)
        );
        drop(lease);

        // Empty path returns an error instead of panicking.
        let mut empty_cfg = tailscale::Config::default();
        assert!(
            apply_key_file(&mut empty_cfg, Some(std::path::Path::new("")))
                .await
                .is_err()
        );

        // Without a path the explicit identity stays and no lease is taken.
        let mut config = tailscale::Config::default();
        let explicit = config.key_state.node_key.public_key();
        assert!(apply_key_file(&mut config, None).await.unwrap().is_none());
        assert_eq!(config.key_state.node_key.public_key(), explicit);

        // A file that does not parse is refused, never replaced with fresh keys.
        std::fs::write(&path, b"not json").unwrap();
        let mut config = tailscale::Config::default();
        assert!(apply_key_file(&mut config, Some(&path)).await.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"not json");

        drop(std::fs::remove_dir_all(&dir));
    }

    #[tokio::test]
    async fn key_file_writer_commits_latest_rotation_and_drains() {
        let dir = unique_temp_dir("commits");
        drop(std::fs::remove_dir_all(&dir));
        let path = dir.join("keys.json");

        let lease = tailscale::config::KeyFileLease::acquire(&path).expect("acquire lease");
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
            tailscale::config::shutdown_and_drain(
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

        let on_disk =
            tailscale::config::load_key_file(&path, tailscale::config::BadFormatBehavior::Error)
                .await
                .expect("reload rotated key file");
        assert_eq!(on_disk.node_key.public_key(), cleared.node_key.public_key());
        assert_eq!(on_disk.old_node_key, None);
        assert_eq!(
            on_disk.machine_key.public_key(),
            boot.machine_key.public_key()
        );

        drop(std::fs::remove_dir_all(&dir));
    }

    #[tokio::test]
    async fn key_file_writer_retries_after_transient_write_failure() {
        let dir = unique_temp_dir("retry");
        drop(std::fs::remove_dir_all(&dir));
        let path = dir.join("keys.json");

        let lease = tailscale::config::KeyFileLease::acquire(&path).expect("acquire lease");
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
            tailscale::config::shutdown_and_drain(
                async { true },
                Some(writer),
                Some(Duration::from_secs(5))
            )
            .await
        );

        let on_disk =
            tailscale::config::load_key_file(&path, tailscale::config::BadFormatBehavior::Error)
                .await
                .expect("reload key file after retry");
        assert_eq!(on_disk.node_key.public_key(), k3.node_key.public_key());
        assert_eq!(on_disk.old_node_key, None);

        drop(std::fs::remove_dir_all(&dir));
    }

    #[tokio::test]
    async fn key_file_writer_retries_last_failed_rotation_without_another_update() {
        let dir = unique_temp_dir("retry-last");
        drop(std::fs::remove_dir_all(&dir));
        let path = dir.join("keys.json");

        let lease = tailscale::config::KeyFileLease::acquire(&path).expect("acquire lease");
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
            tailscale::config::shutdown_and_drain(
                async { true },
                Some(writer),
                Some(Duration::from_secs(5))
            )
            .await
        );

        let on_disk =
            tailscale::config::load_key_file(&path, tailscale::config::BadFormatBehavior::Error)
                .await
                .expect("reload key file after retry");
        assert_eq!(on_disk.node_key.public_key(), k2.node_key.public_key());

        drop(std::fs::remove_dir_all(&dir));
    }
}

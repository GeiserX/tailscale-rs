//! The tunnel's withdrawal, through the real control runner, peer tracker and dataplane: the runner
//! takes statuses as the control client would send them, and the tests read what the dataplane
//! holds (a tunnel peer and the outbound tables, per peer). No control server is involved; the
//! tailnet-lock sync of the held-map tests talks to a loopback listener that never answers.

use std::{sync::Arc, time::Duration};

use chrono::{DateTime, TimeDelta, Utc};
use kameo::{
    actor::{ActorRef, Spawn as _},
    message::{Context, Message},
};
use tokio::sync::watch;
use ts_control::{
    AuthKind, AuthOutcome, ControlTimeSample, Epoch, FoldedMap, LoginGen, MapChange, MapUpdate,
    Node, SessionOpen, Status, StatusError, StatusSource, TkaStatus,
};
use ts_keys::{NodeKeyPair, NodePublicKey};
use ts_transport::PeerId;

use super::{
    ControlRunner, Params, ReloginTimer, SelfExpiryWake, SetAdvertiseRoutes, SetHostname,
    TkaChainStore,
};
use crate::{
    DeviceState,
    control_runner::Logout,
    dataplane::{
        DataplaneActor,
        test_support::{Park, Probe, Probed, TunnelKey},
    },
    direct::DirectManager,
    key_handoff::tests::persist,
    multiderp::Multiderp,
    peer_tracker::{
        AllPeers, Block, PeerState, PeerTracker, local_now, test_clock,
        tka_tests::{peer_node, test_env_with_shutdown},
    },
    route_updater::{PeerRouteUpdate, PeerRoutesInner},
};

/// A clock well above the expiry manager's floor.
const BASE: i64 = 1_800_000_000;

fn at(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(BASE + secs, 0).unwrap()
}

/// What the tests read off the bus: the tracker's snapshots, its [`Block`]s, and marks that order
/// them against everything published before.
#[derive(Clone)]
struct Mark(u32);

struct Gate {
    states: Arc<std::sync::Mutex<Vec<Arc<PeerState>>>>,
    blocks: Arc<std::sync::atomic::AtomicUsize>,
    marks: watch::Sender<u32>,
}

type GateArgs = (
    Arc<std::sync::Mutex<Vec<Arc<PeerState>>>>,
    Arc<std::sync::atomic::AtomicUsize>,
    watch::Sender<u32>,
);

impl kameo::Actor for Gate {
    type Args = GateArgs;
    type Error = crate::Error;
    async fn on_start(
        (states, blocks, marks): Self::Args,
        _: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            states,
            blocks,
            marks,
        })
    }
}

impl Message<Arc<PeerState>> for Gate {
    type Reply = ();
    async fn handle(&mut self, state: Arc<PeerState>, _: &mut Context<Self, ()>) {
        self.states.lock().unwrap().push(state);
    }
}

impl Message<Block> for Gate {
    type Reply = ();
    async fn handle(&mut self, _: Block, _: &mut Context<Self, ()>) {
        self.blocks
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Message<Mark> for Gate {
    type Reply = ();
    async fn handle(&mut self, mark: Mark, _: &mut Context<Self, ()>) {
        self.marks.send_replace(mark.0);
    }
}

/// Keeps the DERP actor busy, so the tunnel step of a key handoff waits behind it.
struct ParkDerp(tokio::sync::oneshot::Receiver<()>);

impl Message<ParkDerp> for Multiderp {
    type Reply = ();
    async fn handle(&mut self, park: ParkDerp, _: &mut Context<Self, ()>) {
        park.0.await.ok();
    }
}

/// Reads the self-expiry timer's `(epoch, generation, armed instant)`.
struct TimerState;

impl Message<TimerState> for ControlRunner {
    type Reply = (Epoch, u64, Option<DateTime<Utc>>);
    async fn handle(&mut self, _: TimerState, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        (
            self.backend.epoch(),
            self.self_expiry.generation,
            self.self_expiry.armed.as_ref().map(|(_, at)| *at),
        )
    }
}

/// Reads the login goal the runner accepts results for.
struct CurrentLogin;

#[derive(kameo::Reply)]
struct Goal(LoginGen);

impl Message<CurrentLogin> for ControlRunner {
    type Reply = Goal;
    async fn handle(&mut self, _: CurrentLogin, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Goal(self.backend.current_login().expect("registered"))
    }
}

/// Reads the `NetInfo` this node sends.
struct SentNetInfo;

#[derive(kameo::Reply)]
struct NetInfo(serde_json::Value);

impl Message<SentNetInfo> for ControlRunner {
    type Reply = NetInfo;
    async fn handle(&mut self, _: SentNetInfo, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        NetInfo(self.client.net_info_for_test())
    }
}

/// Reads whether the control client tells of an unhealthy router.
struct SentRouterUnhealthy;

impl Message<SentRouterUnhealthy> for ControlRunner {
    type Reply = bool;
    async fn handle(
        &mut self,
        _: SentRouterUnhealthy,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.client.router_unhealthy_for_test()
    }
}

/// Reads the exit node ID the control client sends.
struct SentExitNode;

impl Message<SentExitNode> for ControlRunner {
    type Reply = Option<String>;
    async fn handle(&mut self, _: SentExitNode, _: &mut Context<Self, Self::Reply>) -> Self::Reply {
        self.client.exit_node_id_for_test()
    }
}

/// Replaces the runner's enforced Tailnet Lock authority for tests.
struct SetTkaAuthority(Option<Arc<ts_tka::Authority>>);

impl Message<SetTkaAuthority> for ControlRunner {
    type Reply = ();
    async fn handle(&mut self, msg: SetTkaAuthority, _: &mut Context<Self, Self::Reply>) {
        self.tka_authority.send_replace(msg.0);
    }
}

struct Rig {
    runner: ActorRef<ControlRunner>,
    dataplane: ActorRef<DataplaneActor>,
    multiderp: ActorRef<Multiderp>,
    tracker: ActorRef<PeerTracker>,
    _gate: ActorRef<Gate>,
    env: crate::Env,
    exit_node: watch::Sender<Option<ts_control::ExitNodeSelector>>,
    health: crate::health::HealthTracker,
    router_health: crate::failure::FailureTx,
    state: watch::Receiver<DeviceState>,
    states: Arc<std::sync::Mutex<Vec<Arc<PeerState>>>>,
    blocks: Arc<std::sync::atomic::AtomicUsize>,
    marks: watch::Sender<u32>,
    control_time: watch::Sender<Option<ControlTimeSample>>,
    /// The key the node started with: the tunnel's, and the self key of the maps below.
    own: NodePublicKey,
    login: LoginGen,
    _shutdown: watch::Sender<bool>,
    _tka_server: Option<tokio::net::TcpListener>,
    /// The cache directory the runner replayed, removed with the rig.
    cache_dir: Option<std::path::PathBuf>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        if let Some(dir) = &self.cache_dir {
            std::fs::remove_dir_all(dir).ok();
        }
    }
}

#[derive(Default)]
struct Setup {
    /// Writes a cached netmap to replay at start-up, given the node key the runtime boots with (a
    /// cache under another key is not replayed), and returns its directory.
    cache: Option<Box<dyn FnOnce(NodePublicKey) -> std::path::PathBuf>>,
    /// Report a tailnet lock whose sync waits on a loopback listener.
    hanging_lock: bool,
    /// Retain an auth key, so an expired self key re-authenticates once control confirms it.
    auth_key: bool,
    /// Keep the test control client's command channel open so login submissions succeed.
    open_commands: bool,
    /// `reauth_on_expiry`, where the test does not want the default.
    reauth: Option<bool>,
    /// The node is not ephemeral.
    persistent: bool,
    /// The node-key expiry of a logout may fetch control's key over HTTP, so it dials the hanging
    /// listener and waits.
    expiry_dials: bool,
    /// The flags of the first login.
    login: ts_control::LoginFlags,
    /// Start with a stored Tailnet Lock chain that cannot be read, in a directory of this name.
    #[cfg(unix)]
    damaged_lock: Option<&'static str>,
    /// Hold the registration until the test sends: `true` lets it finish, `false` stops the
    /// runner.
    hold: Option<(
        tokio::sync::oneshot::Receiver<bool>,
        tokio::sync::oneshot::Sender<()>,
    )>,
    /// Run a real control client over these streams.
    connect: Option<Connect>,
    /// The certificate cache of the node, where the test looks at it.
    #[cfg(feature = "acme")]
    cert_cache: Option<Arc<ts_control::CertCache>>,
}

type Connect =
    Box<dyn Fn() -> futures::future::BoxFuture<'static, tokio::io::DuplexStream> + Send + Sync>;

impl Rig {
    async fn start() -> Self {
        Self::with(Setup::default()).await
    }

    /// Wait for a released registration to finish.
    #[cfg(unix)]
    async fn registered(&self) {
        let mut state = self.state.clone();
        state
            .wait_for(|state| *state != DeviceState::Connecting)
            .await
            .unwrap();
    }

    async fn with(setup: Setup) -> Self {
        let (mut env, shutdown) = test_env_with_shutdown();
        let exit_node = watch::Sender::new(None);
        env.exit_node_rx = exit_node.subscribe();
        let dataplane = DataplaneActor::spawn(env.clone());
        let (home, home_rx) = watch::channel(None);
        let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
        let direct = DirectManager::spawn((env.clone(), dataplane.clone(), multiderp.clone()));
        direct
            .ask(crate::direct::SockHandle)
            .await
            .unwrap()
            .expect("the underlay bound");

        let epoch = watch::Sender::new(Epoch::initial());
        let control_time = watch::Sender::new(None);
        let tka_authority = watch::Sender::new(None);
        let tracker = PeerTracker::spawn((
            env.clone(),
            tka_authority.subscribe(),
            control_time.subscribe(),
            epoch.subscribe(),
        ));
        // The tracker subscribes to `Install` as it starts, as the runtime's startup barrier
        // ensures before any publisher runs; the runner's replay is such a publisher.
        tracker.wait_for_startup().await;
        let states: Arc<std::sync::Mutex<Vec<Arc<PeerState>>>> = Default::default();
        let blocks: Arc<std::sync::atomic::AtomicUsize> = Default::default();
        let marks = watch::Sender::new(0u32);
        let gate = Gate::spawn((states.clone(), blocks.clone(), marks.clone()));
        env.subscribe::<Arc<PeerState>>(&gate).await.unwrap();
        env.subscribe::<Block>(&gate).await.unwrap();
        env.subscribe::<Mark>(&gate).await.unwrap();

        // Nothing here may reach a real control server: a lock sync dials this listener, which
        // takes the connection and never answers, and anything else dials a closed loopback port.
        let listener = if setup.hanging_lock {
            Some(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap())
        } else {
            None
        };
        let server = match &listener {
            Some(listener) => format!("http://{}/", listener.local_addr().unwrap()),
            None => "http://127.0.0.1:1/".to_owned(),
        };
        let cache_dir = setup.cache.map(|write| write(env.keys.node_keys.public));
        let tka_store = TkaChainStore::memory();
        #[cfg(unix)]
        let (cache_dir, tka_store) = match setup.damaged_lock {
            None => (cache_dir, tka_store),
            Some(name) => {
                let dir = replay::cache_with(name, "", "");
                std::fs::write(dir.join(ts_control::TKA_CHAIN_CACHE_FILE), b"damaged").unwrap();
                let store = TkaChainStore::open(Some(&dir)).await.unwrap();
                (Some(dir), store)
            }
        };
        let config = ts_control::Config {
            server_url: server.parse().unwrap(),
            netmap_cache_dir: cache_dir.clone(),
            reauth_on_expiry: setup
                .reauth
                .unwrap_or(ts_control::Config::default().reauth_on_expiry),
            ephemeral: !setup.persistent,
            allow_http_key_fetch: setup.expiry_dials,
            #[cfg(feature = "acme")]
            cert_cache: setup.cert_cache,
            ..ts_control::Config::default()
        };
        let unused = LoginGen::next();
        let registered = if let Some(connect) = setup.connect {
            ts_control::AsyncControlClient::start_over_for_test(&config, &env.keys, connect)
        } else if setup.open_commands {
            ts_control::AsyncControlClient::unstarted_with_open_commands_for_test(
                &config,
                &env.keys,
                Epoch::initial(),
                unused,
            )
        } else {
            ts_control::AsyncControlClient::unstarted_for_test(
                &config,
                &env.keys,
                Epoch::initial(),
                unused,
            )
        };
        let (state_tx, state) = watch::channel(DeviceState::Connecting);
        let health = crate::health::HealthTracker::new();
        let router_health = watch::Sender::new(None);
        health.attach_router_health(router_health.subscribe());
        let runner = ControlRunner::spawn_with_mailbox(
            Params {
                config,
                auth_key: setup.auth_key.then(|| "tskey-auth-test".to_owned()),
                login: setup.login,
                env: env.clone(),
                state_tx,
                tka_authority,
                home_region: home,
                control_time: control_time.clone(),
                client_version: watch::Sender::new(None),
                epoch,
                tka_store,
                direct,
                multiderp: multiderp.clone(),
                dataplane: dataplane.clone(),
                registered: Some((registered.0, registered.1, registered.2, setup.hold)),
                key_tx: watch::Sender::new(ts_keys::PersistState::from(&*env.keys)),
                key_held: watch::Sender::new(None),
                health: health.clone(),
            },
            kameo::mailbox::unbounded(),
        );
        let own = env.keys.node_keys.public;
        runner.wait_for_startup().await;
        assert!(runner.is_alive(), "the runner starts");
        let login = runner.ask(CurrentLogin).await.unwrap().0;
        let rig = Self {
            runner,
            dataplane,
            multiderp,
            tracker,
            _gate: gate,
            env,
            exit_node,
            router_health,
            health,
            state,
            states,
            blocks,
            marks,
            control_time,
            own,
            login,
            _shutdown: shutdown,
            _tka_server: listener,
            cache_dir,
        };
        rig.settle().await;
        rig
    }

    /// Everything published so far has been delivered, through the tracker, to the dataplane.
    async fn settle(&self) {
        self.settle_bus().await;
        self.dataplane.ask(TunnelKey).await.unwrap();
    }

    /// Everything published so far has reached every subscriber's mailbox, the dataplane's too.
    async fn settle_bus(&self) {
        let mark = async |rig: &Self| {
            let n = *rig.marks.borrow() + 1;
            rig.env.publish(Mark(n)).await.unwrap();
            rig.marks
                .subscribe()
                .wait_for(|seen| *seen >= n)
                .await
                .unwrap();
        };
        mark(self).await;
        self.tracker.ask(AllPeers).await.unwrap();
        mark(self).await;
    }

    /// The blocks the runner has published, once everything published so far has been delivered.
    async fn blocks(&self) -> usize {
        self.settle_bus().await;
        self.blocks.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Control's clock reads `offset` seconds ahead of ours from now on: the sample the client
    /// would write, taken up by the tracker.
    async fn correct_clock(&self, offset: i64) {
        let now = local_now();
        self.control_time.send_replace(Some(ControlTimeSample {
            epoch: E0,
            control: now + TimeDelta::seconds(offset),
            local_at_receive: now,
        }));
        let want = TimeDelta::seconds(offset);
        self.env
            .clock_offset
            .subscribe()
            .wait_for(|held| *held == want)
            .await
            .unwrap();
    }

    /// The peer tracker's own id for the row `stable`, from the latest snapshot.
    fn peer(&self, stable: &str) -> PeerId {
        let states = self.states.lock().unwrap();
        let state = states.last().expect("a snapshot");
        *state
            .peers
            .peers()
            .iter()
            .find(|(_, node)| node.stable_id.0 == stable)
            .unwrap_or_else(|| panic!("no row {stable}"))
            .0
    }

    fn last(&self) -> Arc<PeerState> {
        self.states
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("a snapshot")
    }

    /// What the dataplane holds for peer `stable`, whose address is `100.64.0.<octet>`.
    async fn held(&self, stable: &str, octet: u8) -> Probed {
        self.settle().await;
        self.held_id(self.peer(stable), octet).await
    }

    async fn held_id(&self, peer: PeerId, octet: u8) -> Probed {
        self.settle().await;
        let dst = std::net::Ipv4Addr::from([100, 64, 0, octet]);
        let probed = self.dataplane.ask(Probe { peer, dst }).await.unwrap();
        // The dataplane reports the routes that it has.
        let routes = self.env.installed_routes.borrow().clone();
        let reported = match ts_bart::RoutingTable::lookup(&routes.overlay_out_routes, dst.into()) {
            Some(ts_overlay_router::outbound::RouteAction::Wireguard(peer)) => Some(*peer),
            _ => None,
        };
        assert_eq!(reported, probed.overlay, "{dst}");
        probed
    }

    /// Whether the tunnel has `stable` with its key and its outbound routes.
    async fn up(&self, stable: &str, octet: u8, key: u8) -> bool {
        let held = self.held(stable, octet).await;
        held.key == Some([key; 32].into())
            && held.overlay == Some(self.peer(stable))
            && held.underlay
            && held.derp
    }

    /// Whether the tunnel has neither the peer nor any route to it.
    async fn down(&self, stable: &str, octet: u8) -> bool {
        let held = self.held(stable, octet).await;
        held.key.is_none() && held.overlay.is_none() && !held.underlay && !held.derp
    }

    /// The route updater's output for these peers (`(stable, octet)`), as it would publish it.
    async fn routes(&self, peers: &[(&str, u8)]) {
        self.settle().await;
        let mut overlay = ts_bart::Table::default();
        let mut underlay_routes = std::collections::HashMap::new();
        let mut derp_routes = std::collections::HashMap::new();
        for &(stable, octet) in peers {
            let peer = self.peer(stable);
            ts_bart::RoutingTable::insert(
                &mut overlay,
                format!("100.64.0.{octet}/32").parse().unwrap(),
                ts_overlay_router::outbound::RouteAction::Wireguard(peer),
            );
            underlay_routes.insert(peer, ts_transport::UnderlayTransportId(1));
            derp_routes.insert(peer, ts_transport::UnderlayTransportId(2));
        }
        let inner = PeerRoutesInner {
            underlay_routes,
            derp_routes,
            udp_mirror_routes: Default::default(),
            overlay_out_routes: overlay,
        };
        self.env
            .publish(PeerRouteUpdate {
                inner: Arc::new(inner),
            })
            .await
            .unwrap();
    }

    async fn status(&self, status: Status) {
        self.runner.ask(status).await.unwrap();
    }

    /// A map of epoch `epoch` whose self node expires at `expiry` and whose peers are `peers`.
    async fn map(&self, epoch: Epoch, expiry: Option<DateTime<Utc>>, peers: &[Node]) {
        self.status(map_status(
            epoch,
            self.self_node(self.own, expiry),
            peers,
            None,
        ))
        .await;
    }

    /// A map of epoch `epoch` with `names` as control's `CertDomains`.
    #[cfg(feature = "acme")]
    async fn names(&self, epoch: Epoch, names: &[&str]) {
        self.names_and_lock(epoch, names, None).await;
    }

    /// [`names`](Self::names) with control's lock status.
    #[cfg(feature = "acme")]
    async fn names_and_lock(&self, epoch: Epoch, names: &[&str], lock: Option<TkaStatus>) {
        let mut status = map_status(epoch, self.self_node(self.own, None), &[], lock);
        let MapChange::Rebuild { map, .. } = &mut status.map.as_mut().unwrap().change else {
            unreachable!("map_status builds a whole map")
        };
        Arc::get_mut(map).unwrap().dns = Some(Arc::new(ts_control::DnsConfig {
            cert_domains: names.iter().map(|name| (*name).to_owned()).collect(),
            ..Default::default()
        }));
        self.status(status).await;
    }

    fn self_node(&self, key: NodePublicKey, expiry: Option<DateTime<Utc>>) -> Node {
        Node {
            node_key_expiry: expiry,
            ..peer_node("self", key.to_bytes(), Vec::new())
        }
    }

    async fn state(&self, want: DeviceState) {
        let mut state = self.state.clone();
        tokio::time::timeout(Duration::from_secs(5), state.wait_for(|s| *s == want))
            .await
            .unwrap_or_else(|_| panic!("never {want:?}: {:?}", self.state.borrow()))
            .unwrap();
    }

    /// A map poll that failed.
    fn poll_failure(&self, epoch: Epoch, err: StatusError) -> Status {
        Status {
            err: Some(err),
            in_map_poll: false,
            map: None,
            ..map_status(epoch, self.self_node(self.own, None), &[], None)
        }
    }

    fn removed(&self) -> Status {
        self.poll_failure(E0, StatusError::NodeRemoved)
    }

    fn server_error(&self) -> Status {
        self.poll_failure(
            E0,
            StatusError::Poll(Arc::new(ts_control::Error::NetworkError(
                ts_control::Operation::MapRequest,
            ))),
        )
    }

    fn login_result(&self, kind: AuthKind) -> Status {
        Status {
            auth: Some(AuthOutcome {
                login_gen: self.login,
                kind,
            }),
            map: None,
            ..map_status(Epoch::initial(), self.self_node(self.own, None), &[], None)
        }
    }
}

fn row(stable: &str, id: i64, key: u8) -> Node {
    Node {
        id,
        addresses: vec![format!("100.64.0.{id}/32").parse().unwrap()],
        ..peer_node(stable, [key; 32], Vec::new())
    }
}

/// A status carrying a session-opening map, as the control client sends it.
fn map_status(
    epoch: Epoch,
    self_node: impl Into<Arc<Node>>,
    peers: &[Node],
    lock: Option<TkaStatus>,
) -> Status {
    Status {
        source: StatusSource::Client,
        epoch,
        auth: None,
        err: None,
        logged_in: true,
        auth_cant_continue: false,
        in_map_poll: true,
        map: Some(MapUpdate {
            cursor: Default::default(),
            change: MapChange::Rebuild {
                open: SessionOpen::Fresh,
                map: Arc::new(FoldedMap {
                    self_node: Some(self_node.into()),
                    peers: Arc::new(
                        peers
                            .iter()
                            .map(|node| (node.id, Arc::new(node.clone())))
                            .collect(),
                    ),
                    tka: lock,
                    ..FoldedMap::default()
                }),
            },
            cache_ack: None,
        }),
        persist: None,
    }
}

const E0: Epoch = Epoch::initial();

/// Hands out what a TLS listener of this node asks on every handshake.
#[cfg(feature = "acme")]
struct ListenerIssuer;

#[cfg(feature = "acme")]
#[derive(kameo::Reply)]
struct Issuer(super::AcmeSetDnsIssuer);

#[cfg(feature = "acme")]
impl Message<ListenerIssuer> for ControlRunner {
    type Reply = Issuer;
    async fn handle(&mut self, _: ListenerIssuer, _: &mut Context<Self, Issuer>) -> Issuer {
        listener_issuer(self)
    }
}

#[cfg(feature = "acme")]
fn listener_issuer(runner: &ControlRunner) -> Issuer {
    Issuer(super::AcmeSetDnsIssuer {
        config: runner.params.config.clone(),
        keys: Arc::clone(&runner.cert_keys),
        scope: runner.cert_scope.subscribe(),
    })
}

/// A listener reads the names from the last network map, as Go's `resolveCertDomain` does
/// (`NetMapNoPeers`, `feature/acme/cert.go:741-744`). Without a map there are none. While control
/// cannot be reached the last map counts, so a name stays until a later map withdraws it.
#[cfg(feature = "acme")]
#[tokio::test]
async fn a_certificate_name_outlives_a_lost_control_connection_but_not_its_withdrawal() {
    use ts_control::{CertError, CertIssuer as _};

    const NAME: &str = "self.example.ts.net";
    let rig = Rig::start().await;
    let Issuer(listener) = rig.runner.ask(ListenerIssuer).await.unwrap();

    assert!(matches!(listener.check_netmap(), Err(CertError::NoNetmap)));
    assert!(!listener.owns(NAME), "no map yet");

    rig.names(E0, &[NAME]).await;
    assert!(listener.owns(NAME));

    for _ in 0..3 {
        rig.status(rig.server_error()).await;
        assert!(listener.owns(NAME), "control cannot be reached");
    }
    rig.names(E0, &[NAME]).await;
    assert!(listener.owns(NAME), "control is back");

    rig.names(E0, &[]).await;
    assert!(!listener.owns(NAME), "withdrawn");
    rig.status(rig.server_error()).await;
    assert!(!listener.owns(NAME), "still withdrawn");

    rig.names(E0, &[NAME]).await;
    assert!(listener.owns(NAME), "given back");
}

/// The first registration of a start with a new node key may have changed the key at control. So a
/// logout after the client ended reports an error at once, and does not expire the start-up key.
#[tokio::test]
async fn a_logout_after_a_start_with_a_new_key_does_not_expire_the_old_one() {
    for (login, expires) in [
        (ts_control::LoginFlags::default(), true),
        (ts_control::LoginFlags::INTERACTIVE, false),
    ] {
        // The client has ended. Control takes a connection and never answers, so an expiry waits.
        let rig = Rig::with(Setup {
            hanging_lock: true,
            expiry_dials: true,
            login,
            ..Setup::default()
        })
        .await;
        let mut logout = std::pin::pin!(async { rig.runner.ask(Logout).await });
        let control = rig._tka_server.as_ref().unwrap();
        tokio::select! {
            _ = control.accept() => assert!(expires, "expired the start-up key"),
            result = &mut logout => {
                assert!(!expires, "{:?}", result.is_ok());
                assert!(matches!(
                    result,
                    Err(kameo::error::SendError::HandlerError(ts_control::LogoutError::NetworkError))
                ));
            }
        }
    }
}

/// A logout ends the permission for every name, as in Go, which drops the network map
/// (`resetForProfileChangeLocked`, `ipn/ipnlocal/local.go:8975`), until the map of the next login.
#[cfg(feature = "acme")]
#[tokio::test]
async fn a_logout_withdraws_the_certificate_names() {
    use ts_control::{CertError, CertIssuer as _};

    const NAME: &str = "self.example.ts.net";
    let rig = Rig::start().await;
    let Issuer(listener) = rig.runner.ask(ListenerIssuer).await.unwrap();
    rig.names(E0, &[NAME]).await;
    assert!(listener.owns(NAME));

    let _ = rig.runner.ask(Logout).await;
    assert!(!listener.owns(NAME), "logged out");
    assert!(matches!(listener.check_netmap(), Err(CertError::NoNetmap)));

    rig.names(E0.next(), &[NAME]).await;
    assert!(listener.owns(NAME), "the names of the new login");
}

/// Runs a logout's [`ControlRunner::enter_epoch`] and answers whether it had ended at its first
/// wait, and whether a listener still held the name then.
#[cfg(feature = "acme")]
struct EnterEpoch(&'static str);

#[cfg(feature = "acme")]
impl Message<EnterEpoch> for ControlRunner {
    type Reply = (bool, bool);
    async fn handle(
        &mut self,
        EnterEpoch(name): EnterEpoch,
        _: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        use ts_control::CertIssuer as _;

        let Issuer(listener) = listener_issuer(self);
        let mut enter = std::pin::pin!(self.enter_epoch());
        let ended = futures::poll!(&mut enter).is_ready();
        let owned = listener.owns(name);
        if !ended {
            enter.await;
        }
        (ended, owned)
    }
}

/// A logout withdraws the certificate names before it waits for the authority task, which may have
/// to finish a chain write, so no handshake uses them during that wait.
#[cfg(feature = "acme")]
#[tokio::test]
async fn a_logout_withdraws_the_certificate_names_before_its_first_wait() {
    use ts_control::CertIssuer as _;

    const NAME: &str = "self.example.ts.net";
    let rig = Rig::with(Setup {
        hanging_lock: true,
        ..Setup::default()
    })
    .await;
    let Issuer(listener) = rig.runner.ask(ListenerIssuer).await.unwrap();
    // The sync this map starts is the task that the logout stops and waits for.
    let lock = Some(TkaStatus {
        head: "ahead".into(),
        disabled: false,
    });
    rig.names_and_lock(E0, &[NAME], lock).await;
    assert!(listener.owns(NAME));

    let (ended, owned) = rig.runner.ask(EnterEpoch(NAME)).await.unwrap();
    assert!(!ended, "the logout waits for the task");
    assert!(!owned, "the names are gone by then");
}

/// Go's `ExpireKey` then `ExtendKey` (`ipn/ipnlocal/state_test.go:1041-1080`) and
/// `TestEngineReconfigOnStateChange` `Expire` (`:1456`, `:1533`), on the tunnel; and the runtime
/// half of `TestOneNodeExpiredKey` (`tstest/integration/integration_test.go:123-155`): a map with an
/// expired self node and no auth key is `Expired` and the tunnel holds no peer and no route; an
/// extension of the key brings the peers back, and their routes, with no further peer or route
/// update.
#[tokio::test]
async fn an_expired_self_withdraws_the_tunnel_and_an_extension_restores_it() {
    let rig = Rig::start().await;
    let peers = [row("a", 2, 2), row("b", 3, 3)];
    rig.map(E0, Some(local_now() + TimeDelta::hours(1)), &peers)
        .await;
    rig.state(DeviceState::Running).await;
    rig.routes(&[("a", 2), ("b", 3)]).await;
    assert!(rig.up("a", 2, 2).await && rig.up("b", 3, 3).await);
    assert_eq!(rig.blocks().await, 0);

    // `ExpireKey`: the self key's expiry is a minute past.
    rig.map(E0, Some(local_now() - TimeDelta::minutes(1)), &peers)
        .await;
    rig.state(DeviceState::Expired).await;
    assert!(rig.down("a", 2).await && rig.down("b", 3).await);
    assert_eq!(rig.blocks().await, 1, "one block, at once");
    assert!(rig.last().withdrawn);

    // `ExtendKey`.
    rig.map(E0, Some(local_now() + TimeDelta::minutes(1)), &peers)
        .await;
    rig.state(DeviceState::Running).await;
    assert!(rig.up("a", 2, 2).await && rig.up("b", 3, 3).await);
    assert!(!rig.last().withdrawn);
    assert_eq!(rig.blocks().await, 1);
}

/// Peers and routes that change while blocked are installed in the tracker and not in the tunnel;
/// recovery shows only the later set, the peers and the latest route update.
#[tokio::test]
async fn changes_while_blocked_reach_the_tunnel_only_as_the_later_set() {
    let rig = Rig::start().await;
    let live = Some(local_now() + TimeDelta::hours(1));
    let past = Some(local_now() - TimeDelta::hours(1));
    rig.map(E0, live, &[row("a", 2, 2), row("b", 3, 3)]).await;
    rig.routes(&[("a", 2), ("b", 3)]).await;
    assert!(rig.up("a", 2, 2).await);
    let a = rig.peer("a");

    rig.map(E0, past, &[row("a", 2, 2), row("b", 3, 3)]).await;
    // While blocked: a leaves, c joins, and the routes follow.
    rig.map(E0, past, &[row("b", 3, 3), row("c", 4, 4)]).await;
    rig.routes(&[("b", 3), ("c", 4)]).await;
    assert!(rig.down("b", 3).await && rig.down("c", 4).await);

    rig.map(E0, live, &[row("b", 3, 3), row("c", 4, 4)]).await;
    assert!(rig.up("b", 3, 3).await && rig.up("c", 4, 4).await);
    assert!(rig.held_id(a, 2).await.overlay.is_none(), "a never returns");
}

/// Control's clock is two minutes ahead of ours and the self key expires in a minute
/// by ours. No map arrives. The runner's own timer judges the self node on the local clock, ten
/// seconds after the expiry (the slack the peer timer adds), and withdraws.
#[tokio::test(start_paused = true)]
async fn the_self_timer_withdraws_the_tunnel_with_no_map() {
    let _clock = test_clock::install(at(0));
    let rig = Rig::start().await;
    rig.control_time.send_replace(Some(ControlTimeSample {
        epoch: E0,
        control: at(120),
        local_at_receive: at(0),
    }));
    rig.map(E0, Some(at(60)), &[row("a", 2, 2)]).await;
    rig.routes(&[("a", 2)]).await;
    rig.state(DeviceState::Running).await;
    assert!(rig.up("a", 2, 2).await);

    tokio::time::advance(Duration::from_secs(69)).await;
    assert!(
        rig.up("a", 2, 2).await,
        "ten seconds of slack after the expiry"
    );
    assert_eq!(*rig.state.borrow(), DeviceState::Running);

    tokio::time::advance(Duration::from_secs(2)).await;
    rig.state(DeviceState::Expired).await;
    assert!(rig.down("a", 2).await);
    assert_eq!(rig.blocks().await, 1);
}

/// The predicate is strict and in whole seconds, as the map path's: a self key that expires this
/// second is live, so it is armed rather than judged expired.
#[tokio::test(start_paused = true)]
async fn a_self_key_expiring_this_second_is_armed() {
    let _clock = test_clock::install(at(0));
    let rig = Rig::start().await;
    rig.map(E0, Some(at(0)), &[row("a", 2, 2)]).await;
    assert_eq!(*rig.state.borrow(), DeviceState::Running);
    assert_eq!(rig.runner.ask(TimerState).await.unwrap().2, Some(at(10)));
    tokio::time::advance(Duration::from_secs(11)).await;
    rig.state(DeviceState::Expired).await;
}

/// The wake's three fences. An early wake of the current timer re-arms and changes nothing, a login
/// URL's `NeedsLogin` included; a wake of another epoch or another generation does nothing even when
/// the armed instant has passed; the current wake then judges, and the URL stays shown.
#[tokio::test(start_paused = true)]
async fn a_wake_judges_only_when_current_and_due() {
    let _clock = test_clock::install(at(0));
    let rig = Rig::start().await;
    rig.map(E0, Some(at(60)), &[row("a", 2, 2)]).await;
    let url: url::Url = "https://login.example/a".parse().unwrap();
    rig.status(rig.login_result(AuthKind::Url(url.clone())))
        .await;
    rig.state(DeviceState::NeedsLogin(url.clone())).await;
    let (epoch, generation, armed) = rig.runner.ask(TimerState).await.unwrap();
    assert_eq!(armed, Some(at(70)));

    // The clock is at 30 s when the early wake arrives, so the replacement sleep is 40 s long and
    // fires well before the original one (70 s): only the replacement can be what fires below.
    let _clock = test_clock::install(at(30));
    let wake = |epoch, generation| SelfExpiryWake { epoch, generation };
    rig.runner.ask(wake(epoch, generation)).await.unwrap();
    assert_eq!(
        *rig.state.borrow(),
        DeviceState::NeedsLogin(url.clone()),
        "early"
    );
    assert_eq!(
        rig.runner.ask(TimerState).await.unwrap().2,
        armed,
        "re-armed"
    );
    assert!(rig.up("a", 2, 2).await || rig.held("a", 2).await.key.is_some());

    // The local clock passes the instant, and wakes of another epoch and generation arrive.
    let _clock = test_clock::install(at(71));
    rig.runner
        .ask(wake(epoch.next(), generation))
        .await
        .unwrap();
    rig.runner.ask(wake(epoch, generation - 1)).await.unwrap();
    assert!(
        rig.held("a", 2).await.key.is_some(),
        "another epoch or generation"
    );
    assert_eq!(rig.blocks().await, 0);

    // The sleep the early wake started fires on its own, and the current wake judges.
    tokio::time::advance(Duration::from_secs(41)).await;
    rig.settle().await;
    assert_eq!(rig.blocks().await, 1);
    assert!(rig.down("a", 2).await);
    assert_eq!(
        *rig.state.borrow(),
        DeviceState::NeedsLogin(url),
        "the URL is still what the device shows"
    );
}

/// A wake queued behind a logout does nothing: the logout cancels the timer and moves the epoch.
#[tokio::test(start_paused = true)]
async fn a_wake_queued_behind_a_logout_does_nothing() {
    let _clock = test_clock::install(at(0));
    let rig = Rig::start().await;
    rig.map(E0, Some(at(60)), &[row("a", 2, 2)]).await;
    let (epoch, generation, _) = rig.runner.ask(TimerState).await.unwrap();
    let _ = rig.runner.ask(Logout).await;
    let (now_epoch, now_generation, armed) = rig.runner.ask(TimerState).await.unwrap();
    assert_eq!((now_epoch, armed), (epoch.next(), None));
    assert_ne!(now_generation, generation);

    let _clock = test_clock::install(at(80));
    rig.runner
        .ask(SelfExpiryWake { epoch, generation })
        .await
        .unwrap();
    rig.runner
        .ask(SelfExpiryWake {
            epoch: now_epoch,
            generation,
        })
        .await
        .unwrap();
    assert_eq!(rig.blocks().await, 0);
    assert_eq!(*rig.state.borrow(), DeviceState::Running);
}

/// A map that restates the self node re-arms the timer, a later key replaces an earlier one, and a
/// key that never expires arms nothing.
#[tokio::test(start_paused = true)]
async fn each_self_node_a_map_restates_replaces_the_armed_timer() {
    let _clock = test_clock::install(at(0));
    let rig = Rig::start().await;
    let armed = async || rig.runner.ask(TimerState).await.unwrap().2;
    rig.map(E0, Some(at(60)), &[]).await;
    assert_eq!(armed().await, Some(at(70)));
    rig.map(E0, Some(at(600)), &[]).await;
    assert_eq!(armed().await, Some(at(610)), "an extension");
    rig.map(E0, None, &[]).await;
    assert_eq!(armed().await, None, "a tagged node never expires");
    rig.map(E0, Some(at(-5)), &[]).await;
    assert_eq!(armed().await, None, "an expired key is judged, not armed");
    assert_eq!(*rig.state.borrow(), DeviceState::Expired);
}

/// A map that was held for a tailnet-lock sync: its expired self blocks at once, and a live
/// extension merged into it lifts neither the block nor the state until the held map is published.
#[tokio::test]
async fn a_block_is_not_held_with_the_map_that_causes_it() {
    let rig = Rig::with(Setup {
        hanging_lock: true,
        ..Setup::default()
    })
    .await;
    let lock = Some(TkaStatus {
        head: "ahead".into(),
        disabled: false,
    });
    let peers = [row("a", 2, 2)];
    let (live, past) = (
        local_now() + TimeDelta::hours(1),
        local_now() - TimeDelta::hours(1),
    );
    // The unlocked map first, so the tunnel is up.
    rig.status(map_status(
        E0,
        rig.self_node(rig.own, Some(live)),
        &peers,
        None,
    ))
    .await;
    rig.routes(&[("a", 2)]).await;
    assert!(rig.up("a", 2, 2).await);

    // The lock turns on and the self key is expired: the map waits for the sync, the block does not.
    rig.status(map_status(
        E0,
        rig.self_node(rig.own, Some(past)),
        &peers,
        lock.clone(),
    ))
    .await;
    rig.state(DeviceState::Expired).await;
    assert!(rig.down("a", 2).await, "withdrawn during the hold");
    assert_eq!(rig.blocks().await, 1);

    // The extension merges into the held map; the tracker has not seen either yet.
    rig.status(map_status(
        E0,
        rig.self_node(rig.own, Some(live)),
        &peers,
        lock,
    ))
    .await;
    rig.settle().await;
    assert_eq!(*rig.state.borrow(), DeviceState::Expired, "during the hold");
    assert!(rig.down("a", 2).await, "still withdrawn during the hold");
    assert!(rig.last().withdrawn);

    // The sync ends; the held map, extension merged in, is released with the verdict then.
    rig.runner.ask(tka_synced_without_a_chain()).await.unwrap();
    rig.state(DeviceState::Running).await;
    rig.settle().await;
    assert!(!rig.last().withdrawn);
    assert!(rig.up("a", 2, 2).await, "recovered at the release");
}

/// While blocked, a live recovery map removes a peer and waits for its tailnet-lock sync. The
/// tunnel holds neither peer during the wait, and the first tunnel after the release has only the
/// peer that stayed: the removed one never comes back, from the tunnel or from any snapshot.
#[tokio::test]
async fn a_recovery_map_that_removes_a_peer_while_held_never_brings_it_back() {
    let rig = Rig::with(Setup {
        hanging_lock: true,
        ..Setup::default()
    })
    .await;
    let lock = Some(TkaStatus {
        head: "ahead".into(),
        disabled: false,
    });
    let (live, past) = (
        local_now() + TimeDelta::hours(1),
        local_now() - TimeDelta::hours(1),
    );
    let both = [row("a", 2, 2), row("p", 3, 3)];
    rig.map(E0, Some(live), &both).await;
    rig.routes(&[("a", 2), ("p", 3)]).await;
    assert!(rig.up("a", 2, 2).await && rig.up("p", 3, 3).await);
    let p = rig.peer("p");
    async fn gone(rig: &Rig, p: PeerId) -> bool {
        let held = rig.held_id(p, 3).await;
        held.key.is_none() && held.overlay.is_none() && !held.underlay && !held.derp
    }

    // The key expires: withdrawn, with both peers still in the tracker's map.
    rig.map(E0, Some(past), &both).await;
    rig.state(DeviceState::Expired).await;
    assert!(rig.down("a", 2).await && gone(&rig, p).await);
    let blocked_at = rig.states.lock().unwrap().len();

    // The recovery map has a live key and no P, and waits for the sync.
    rig.status(map_status(
        E0,
        rig.self_node(rig.own, Some(live)),
        &[row("a", 2, 2)],
        lock,
    ))
    .await;
    rig.settle().await;
    assert_eq!(*rig.state.borrow(), DeviceState::Expired, "during the hold");
    assert!(
        rig.down("a", 2).await && gone(&rig, p).await,
        "withdrawn during the hold"
    );
    assert!(rig.last().withdrawn);

    rig.runner.ask(tka_synced_without_a_chain()).await.unwrap();
    rig.state(DeviceState::Running).await;
    rig.settle().await;
    assert!(!rig.last().withdrawn);
    assert!(
        rig.held_id(p, 3).await.key.is_none(),
        "the removed peer has no tunnel peer at the first restored tunnel"
    );
    // The route updater then publishes the routes of the peers that remain.
    rig.routes(&[("a", 2)]).await;
    assert!(rig.up("a", 2, 2).await, "the peer that stayed is restored");
    assert!(gone(&rig, p).await, "the removed peer is not");
    let states = rig.states.lock().unwrap();
    assert!(
        states[blocked_at..]
            .iter()
            .all(|state| state.peers.get(&p).is_none() || state.withdrawn),
        "no restored snapshot names the removed peer"
    );
}

/// Go's `TestEngineReconfigOnStateChange` `InitReauth` and `InitReauth/Login`
/// (`ipn/ipnlocal/state_test.go:1473`, `:1502`): a login URL on a live key leaves everything up.
#[tokio::test]
async fn a_url_on_a_live_key_leaves_the_tunnel_up() {
    let rig = Rig::start().await;
    rig.map(
        E0,
        Some(local_now() + TimeDelta::hours(1)),
        &[row("a", 2, 2)],
    )
    .await;
    rig.routes(&[("a", 2)]).await;
    let url: url::Url = "https://login.example/b".parse().unwrap();
    rig.status(rig.login_result(AuthKind::Url(url.clone())))
        .await;
    rig.state(DeviceState::NeedsLogin(url)).await;
    assert!(rig.up("a", 2, 2).await);
    rig.status(rig.login_result(AuthKind::Succeeded)).await;
    assert!(rig.up("a", 2, 2).await);
    assert_eq!(rig.blocks().await, 0);
}

fn interactive() -> super::Login {
    super::Login {
        flags: ts_control::LoginFlags::INTERACTIVE,
        resume: true,
    }
}

impl Rig {
    async fn auth(&self, login_gen: LoginGen, kind: AuthKind) {
        self.status(Status {
            auth: Some(AuthOutcome {
                login_gen,
                kind: kind.clone(),
            }),
            ..self.login_result(kind)
        })
        .await;
    }
}

/// Go ipn/ipnlocal/local.go:4664-4670,5021-5042. While the user visits a
/// URL the committed key still serves traffic. The same prompt is usable
/// for 167 hours from first receipt, regardless of repeated follow-ups.
#[tokio::test(start_paused = true)]
async fn interactive_login_resumes_a_recent_prompt_and_preserves_the_tunnel() {
    let _clock = test_clock::install(at(0));
    let rig = Rig::with(Setup {
        open_commands: true,
        ..Setup::default()
    })
    .await;
    let peers = [row("a", 2, 2)];
    rig.map(E0, None, &peers).await;
    rig.routes(&[("a", 2)]).await;
    let mut first = rig.runner.ask(interactive()).await.unwrap();
    assert!(first.borrow().is_none());
    let goal = rig.runner.ask(CurrentLogin).await.unwrap().0;
    assert_ne!(goal, rig.login);
    let url = url::Url::parse("https://login.example/visit").unwrap();
    rig.auth(goal, AuthKind::Url(url.clone())).await;
    rig.map(E0, None, &peers).await;
    rig.state(DeviceState::NeedsLogin(url.clone())).await;
    assert!(rig.up("a", 2, 2).await);
    assert_eq!(rig.blocks().await, 0);
    tokio::time::advance(Duration::from_secs(167 * 3600 - 1)).await;
    rig.auth(goal, AuthKind::Url(url.clone())).await;
    let mut resumed = rig.runner.ask(interactive()).await.unwrap();
    assert_eq!(rig.runner.ask(CurrentLogin).await.unwrap().0, goal);
    assert_eq!(
        *resumed.borrow_and_update(),
        Some(AuthKind::Url(url.clone()))
    );
    assert_eq!(*first.borrow_and_update(), Some(AuthKind::Url(url)));
    tokio::time::advance(Duration::from_secs(1)).await;
    let mut replacement = rig.runner.ask(interactive()).await.unwrap();
    let next = rig.runner.ask(CurrentLogin).await.unwrap().0;
    assert_ne!(goal, next);
    assert!(resumed.changed().await.is_err());
    assert!(first.changed().await.is_err());
    rig.auth(goal, AuthKind::Succeeded).await;
    assert!(replacement.borrow().is_none(), "old success ignored");
    rig.auth(next, AuthKind::Succeeded).await;
    assert_eq!(*replacement.borrow_and_update(), Some(AuthKind::Succeeded));
    assert!(replacement.changed().await.is_err());
    assert!(rig.up("a", 2, 2).await);
}

/// Go control/controlclient/auto.go:835-852. Login(flags) always replaces
/// the current goal. Neither expiry nor the old poll can replace a manual goal.
#[tokio::test(start_paused = true)]
async fn explicit_login_owns_its_results_even_if_the_committed_key_expires() {
    let _clock = test_clock::install(at(0));
    let rig = Rig::with(Setup {
        auth_key: true,
        reauth: Some(true),
        open_commands: true,
        ..Setup::default()
    })
    .await;
    rig.map(E0, Some(at(60)), &[]).await;
    let mut first = rig.runner.ask(interactive()).await.unwrap();
    let goal = rig.runner.ask(CurrentLogin).await.unwrap().0;
    rig.auth(
        goal,
        AuthKind::Url("https://login.example/one".parse().unwrap()),
    )
    .await;
    first.borrow_and_update();
    let mut second = rig
        .runner
        .ask(super::Login {
            flags: ts_control::LoginFlags::default(),
            resume: false,
        })
        .await
        .unwrap();
    assert!(first.changed().await.is_err());
    let next = rig.runner.ask(CurrentLogin).await.unwrap().0;
    assert_ne!(goal, next);
    tokio::time::advance(Duration::from_secs(71)).await;
    // The login goes on, so the expiry is no settled state yet.
    rig.state(DeviceState::Reauthenticating).await;
    assert_eq!(rig.runner.ask(CurrentLogin).await.unwrap().0, next);
    rig.auth(next, AuthKind::NeedsMachineApproval).await;
    assert_eq!(
        *second.borrow_and_update(),
        Some(AuthKind::NeedsMachineApproval)
    );
    let rejection = AuthKind::Rejected("denied".into());
    rig.auth(next, rejection.clone()).await;
    assert_eq!(*second.borrow_and_update(), Some(rejection));
    rig.state(DeviceState::Expired).await;
    assert!(second.changed().await.is_err());
    rig.map(E0, Some(at(60)), &[]).await;
    assert_eq!(rig.runner.ask(CurrentLogin).await.unwrap().0, next);
    assert_eq!(rig.blocks().await, 1);
}

#[tokio::test(start_paused = true)]
async fn a_refused_interactive_login_leaves_the_current_goal() {
    let rig = Rig::start().await;
    assert!(matches!(
        rig.runner.ask(interactive()).await,
        Err(kameo::error::SendError::HandlerError(
            super::LoginError::Closed
        ))
    ));
    assert_eq!(rig.runner.ask(CurrentLogin).await.unwrap().0, rig.login);
}

/// A login result with no map does not lift a block (the old map is still the map; Go unblocks at
/// `LoggedIn`, which would expose the old peers under the key): the tunnel stays empty.
#[tokio::test]
async fn a_login_result_alone_keeps_the_tunnel_withdrawn() {
    let rig = Rig::start().await;
    let past = Some(local_now() - TimeDelta::hours(1));
    rig.map(E0, past, &[row("a", 2, 2)]).await;
    rig.routes(&[("a", 2)]).await;
    rig.status(rig.login_result(AuthKind::Succeeded)).await;
    assert!(rig.down("a", 2).await);
    let url: url::Url = "https://login.example/c".parse().unwrap();
    rig.status(rig.login_result(AuthKind::Url(url.clone())))
        .await;
    rig.state(DeviceState::NeedsLogin(url)).await;
    assert!(rig.down("a", 2).await);
    assert!(rig.last().withdrawn);
}

/// A logout never lifts a block: the tunnel stays withdrawn until a map decides. Then a map under a
/// fresh key unblocks, and the peers come back once the tunnel runs that key.
#[tokio::test]
async fn a_logout_while_blocked_keeps_the_tunnel_withdrawn_until_a_map_decides() {
    let rig = Rig::start().await;
    rig.map(
        E0,
        Some(local_now() - TimeDelta::hours(1)),
        &[row("a", 2, 2)],
    )
    .await;
    rig.routes(&[("a", 2)]).await;
    let _ = rig.runner.ask(Logout).await;
    rig.settle().await;
    assert!(rig.last().withdrawn && rig.last().self_key.is_none());

    // A fresh login: its map names the fresh key, which the handoff gives the tunnel; the row and the
    // route updater's output (delivered before the key) wait for it.
    let next = E0.next();
    let fresh = Arc::new(NodeKeyPair::new());
    rig.status(Status {
        persist: Some(persist(&fresh)),
        ..map_status(
            next,
            rig.self_node(fresh.public, Some(local_now() + TimeDelta::hours(1))),
            &[row("a", 2, 2)],
            None,
        )
    })
    .await;
    rig.state(DeviceState::Running).await;
    rig.routes(&[("a", 2)]).await;
    assert_eq!(
        rig.dataplane.ask(TunnelKey).await.unwrap(),
        Some(fresh.public)
    );
    assert!(
        rig.up("a", 2, 2).await,
        "the tunnel runs the fresh key, and the peer is back"
    );
}

/// A logout ends the login of an expired node, so a wait for that login ends too. A late answer to the
/// login changes nothing.
#[tokio::test]
async fn a_logout_ends_the_wait_for_a_login() {
    let rig = Rig::with(Setup {
        open_commands: true,
        ..Setup::default()
    })
    .await;
    let past = Some(local_now() - TimeDelta::hours(1));
    rig.map(E0, past, &[row("a", 2, 2)]).await;
    rig.state(DeviceState::Expired).await;
    let mut login = rig.runner.ask(interactive()).await.unwrap();
    let goal = rig.runner.ask(CurrentLogin).await.unwrap().0;
    assert_eq!(*rig.state.borrow(), DeviceState::Reauthenticating);
    let wait = crate::device_state::wait_for_running(rig.state.clone(), None);
    let mut wait = std::pin::pin!(wait);
    assert!(futures::poll!(&mut wait).is_pending());

    // Nothing answers the logout here, so do not wait for its reply.
    let runner = rig.runner.clone();
    let logout = tokio::spawn(async move { runner.ask(Logout).await });
    let end = tokio::time::timeout(Duration::from_secs(5), wait).await;
    let expired = Err(crate::RegistrationError::KeyExpired);
    assert_eq!(end.expect("the wait goes on after the logout"), expired);
    assert!(login.changed().await.is_err(), "the login is over");
    logout.abort();

    rig.auth(goal, AuthKind::Succeeded).await;
    rig.settle().await;
    assert_eq!(*rig.state.borrow(), DeviceState::Expired);
    assert!(rig.last().withdrawn);
}

/// A rotation after an expiry: the DERP step of the handoff stalls and the route update
/// arrives before the key. The tunnel has no peer until the tunnel step, then the peer is reachable
/// with no further map or route update.
#[tokio::test]
async fn a_rotation_with_a_stalled_derp_step_recovers_at_the_tunnel_step() {
    let rig = Rig::start().await;
    let past = Some(local_now() - TimeDelta::hours(1));
    rig.map(E0, past, &[row("a", 2, 2)]).await;
    rig.routes(&[("a", 2)]).await;
    assert!(rig.down("a", 2).await);

    let fresh = Arc::new(NodeKeyPair::new());
    let (unpark, parked) = tokio::sync::oneshot::channel();
    rig.multiderp.tell(ParkDerp(parked)).await.unwrap();
    let live = Some(local_now() + TimeDelta::hours(1));
    let status = Status {
        persist: Some(persist(&fresh)),
        ..map_status(
            E0,
            rig.self_node(fresh.public, live),
            &[row("a", 2, 2)],
            None,
        )
    };
    let runner = rig.runner.clone();
    let delivered = tokio::spawn(async move { runner.ask(status).await });
    // The map is published (the tracker unblocks, under the new self key) before the engine steps.
    tokio::time::timeout(Duration::from_secs(5), async {
        while rig.last().withdrawn {
            rig.settle_bus().await;
        }
    })
    .await
    .expect("the map is published");
    rig.routes(&[("a", 2)]).await;
    rig.settle().await;
    assert!(!rig.last().withdrawn);
    assert_eq!(rig.last().self_key, Some(fresh.public));
    assert!(rig.down("a", 2).await, "no peer under the old key");
    assert_eq!(rig.dataplane.ask(TunnelKey).await.unwrap(), Some(rig.own));
    assert_eq!(*rig.state.borrow(), DeviceState::Expired);

    unpark.send(()).unwrap();
    delivered.await.unwrap().unwrap();
    rig.state(DeviceState::Running).await;
    assert_eq!(
        rig.dataplane.ask(TunnelKey).await.unwrap(),
        Some(fresh.public)
    );
    assert!(rig.up("a", 2, 2).await, "recovered at the tunnel step");
}

/// Go's `TestEngineReconfigOnStateChange` `NodeRemoved` (`ipn/ipnlocal/state_test.go`, the 404 on
/// the map poll): the node is `NodeRemoved`, the tunnel is withdrawn at once and with one block; a
/// repeated 404 and a server error change nothing; a registration success does not lift it.
#[tokio::test]
async fn a_removed_node_is_withdrawn_once_and_only_a_map_lifts_it() {
    let rig = Rig::start().await;
    let live = Some(local_now() + TimeDelta::hours(1));
    rig.map(E0, live, &[row("a", 2, 2)]).await;
    rig.routes(&[("a", 2)]).await;
    assert!(rig.up("a", 2, 2).await);

    rig.status(rig.removed()).await;
    rig.state(DeviceState::NodeRemoved).await;
    assert!(rig.down("a", 2).await);
    assert_eq!(rig.blocks().await, 1);
    assert!(rig.last().withdrawn);

    rig.status(rig.removed()).await;
    rig.status(rig.server_error()).await;
    rig.status(rig.login_result(AuthKind::Succeeded)).await;
    rig.settle().await;
    assert_eq!(rig.blocks().await, 1, "one block per entry");
    assert_eq!(*rig.state.borrow(), DeviceState::NodeRemoved);
    assert!(rig.down("a", 2).await);

    // `NodeRemoved/Login` (`:1581-1593`): control sends the node's map again, its self node as it
    // was; that is the recovery, and the peers come back with it.
    rig.map(E0, live, &[row("a", 2, 2)]).await;
    rig.state(DeviceState::Running).await;
    assert!(rig.up("a", 2, 2).await);
    assert_eq!(rig.blocks().await, 1);
}

/// An admin can take back the approval of a node that runs: its self node says so, and no
/// registration is needed. The order of the states is Go's (`nextStateLocked`, v1.106.8
/// `ipn/ipnlocal/local.go:7392-7433`): a removal and an expired key come before the approval. So do
/// Headscale's maps for an expired node, which also say that it is not authorized.
#[tokio::test]
async fn the_self_node_tells_of_a_withdrawn_approval_after_a_removal_and_an_expired_key() {
    let rig = Rig::start().await;
    let live = Some(local_now() + TimeDelta::hours(1));
    let map = async |expiry, authorized| {
        let mut node = rig.self_node(rig.own, expiry);
        node.extra.machine_authorized = authorized;
        rig.status(map_status(E0, node, &[row("a", 2, 2)], None))
            .await;
    };
    map(live, true).await;
    rig.state(DeviceState::Running).await;
    map(live, false).await;
    rig.state(DeviceState::NeedsMachineAuth).await;
    assert_eq!(rig.blocks().await, 0, "Go keeps the tunnel then");

    rig.status(rig.removed()).await;
    rig.state(DeviceState::NodeRemoved).await;
    map(Some(DateTime::UNIX_EPOCH), false).await;
    rig.state(DeviceState::Expired).await;
    rig.status(rig.removed()).await;
    rig.state(DeviceState::NodeRemoved).await;

    map(live, false).await;
    rig.state(DeviceState::NeedsMachineAuth).await;
    map(live, true).await;
    rig.state(DeviceState::Running).await;
}

/// A rig of a node with an auth key that runs, with the peer `a`.
async fn running(persistent: bool) -> Rig {
    let rig = Rig::with(Setup {
        auth_key: true,
        open_commands: true,
        persistent,
        ..Setup::default()
    })
    .await;
    rig.map(E0, None, &[row("a", 2, 2)]).await;
    rig.routes(&[("a", 2)]).await;
    assert!(rig.up("a", 2, 2).await);
    rig
}

impl Rig {
    /// The login submitted last.
    async fn goal(&self) -> LoginGen {
        self.runner.ask(CurrentLogin).await.unwrap().0
    }

    /// Control's answer to the login submitted last.
    async fn answer(&self, kind: AuthKind) {
        let login_gen = self.goal().await;
        let auth = Some(AuthOutcome { login_gen, kind });
        self.status(Status {
            auth,
            ..self.login_result(AuthKind::Succeeded)
        })
        .await;
        self.settle().await;
    }

    /// The health text about the removal.
    fn removal(&self) -> Option<String> {
        let state = self.health.current_state();
        let warning = state.warnings.get(crate::health::codes::NODE_REMOVED);
        warning.map(|warning| warning.text.clone())
    }

    /// Whether any snapshot since the start has withdrawn the tunnel, its routes and its DNS.
    fn was_withdrawn(&self) -> bool {
        self.states.lock().unwrap().iter().any(|s| s.withdrawn)
    }
}

fn lost_network() -> AuthKind {
    AuthKind::Failed(ts_control::AuthFailure {
        error: Arc::new(ts_control::Error::NetworkError(
            ts_control::Operation::Registration,
        )),
    })
}

/// An ephemeral node with an auth key that control removed logs in once. Nothing is withdrawn
/// meanwhile, so the host's traffic does not go around an exit node. A network that is lost in the
/// middle does not use the login up.
#[tokio::test(start_paused = true)]
async fn a_removed_ephemeral_node_logs_in_with_the_tunnel_in_place() {
    let rig = running(false).await;
    for _ in 0..2 {
        let first = rig.goal().await;
        rig.status(rig.removed()).await;
        rig.state(DeviceState::Reauthenticating).await;
        let goal = rig.goal().await;
        assert_ne!(goal, first, "a login");
        assert_eq!(rig.removal(), None, "it can be over at once");

        // Of the poll with the old key, and a login that control never saw.
        rig.status(rig.removed()).await;
        rig.answer(lost_network()).await;
        rig.answer(lost_network()).await;
        assert_eq!(rig.goal().await, goal, "the client repeats the one login");
        assert_eq!(*rig.state.borrow(), DeviceState::Reauthenticating);
        let text = rig.removal().unwrap();
        assert!(text.contains("is logging in again"), "{text}");
        assert!(rig.up("a", 2, 2).await);

        rig.answer(AuthKind::Succeeded).await;
        assert_eq!(*rig.state.borrow(), DeviceState::Reauthenticating);
        rig.map(E0, None, &[row("a", 2, 2)]).await;
        rig.state(DeviceState::Running).await;
        assert_eq!(rig.removal(), None);
        assert_eq!(rig.blocks().await, 0);
        assert!(!rig.was_withdrawn());
        // So that the second login starts at once too.
        tokio::time::sleep(Duration::from_secs(1200)).await;
    }
}

/// What ends the automatic login without a map withdraws the tunnel, as a removal does without one.
/// There is no other login until a map came.
#[tokio::test]
async fn a_login_after_a_removal_that_does_not_help_is_the_only_one() {
    let login: url::Url = "https://login.example/a".parse().unwrap();
    let over = [
        (AuthKind::Succeeded, "removed again"),
        (
            AuthKind::Rejected("key already used".into()),
            "key already used",
        ),
        (AuthKind::Url(login.clone()), "needs a person"),
        (AuthKind::NeedsMachineApproval, "an admin has to approve"),
    ];
    for (kind, why) in over {
        let rig = running(false).await;
        rig.status(rig.removed()).await;
        rig.state(DeviceState::Reauthenticating).await;
        let goal = rig.goal().await;
        let (again, url) = (
            matches!(kind, AuthKind::Succeeded),
            matches!(kind, AuthKind::Url(_)),
        );
        rig.answer(kind).await;
        if again {
            assert_eq!(rig.blocks().await, 0);
            rig.status(rig.removed()).await;
        }
        rig.state(if url {
            DeviceState::NeedsLogin(login.clone())
        } else {
            DeviceState::NodeRemoved
        })
        .await;
        assert_eq!(rig.blocks().await, 1, "{why}");
        assert!(rig.down("a", 2).await, "{why}");
        rig.status(rig.removed()).await;
        rig.status(rig.removed()).await;
        assert_eq!(rig.goal().await, goal, "{why}: no other login");
        assert_eq!(rig.blocks().await, 1, "{why}");
        let text = rig.removal().unwrap();
        assert!(
            text.contains("has been removed") && text.contains(why),
            "{text}"
        );

        rig.map(E0, None, &[row("a", 2, 2)]).await;
        rig.state(DeviceState::Running).await;
        assert!(rig.up("a", 2, 2).await, "{why}");
    }
}

/// Every other node waits for its program: one that is not ephemeral, one without an auth key, one
/// under Tailnet Lock, and one whose key had expired before.
#[tokio::test]
async fn only_an_ephemeral_node_with_a_key_logs_in_after_a_removal() {
    for (ephemeral, auth_key, locked, expired) in [
        (false, true, false, false),
        (true, false, false, false),
        (true, true, true, false),
        (true, true, false, true),
    ] {
        let rig = Rig::with(Setup {
            auth_key,
            open_commands: true,
            persistent: !ephemeral,
            ..Setup::default()
        })
        .await;
        let goal = rig.goal().await;
        if locked {
            let lock = Some(lock_authority());
            rig.runner.ask(SetTkaAuthority(lock)).await.unwrap();
        }
        let expiry = expired.then(|| local_now() - TimeDelta::hours(1));
        rig.map(E0, expiry, &[]).await;
        rig.status(rig.removed()).await;
        rig.state(DeviceState::NodeRemoved).await;
        assert_eq!(rig.blocks().await, 1);
        assert_eq!(rig.goal().await, goal, "no login");
    }
}

/// If control takes each login and removes the node again after its map, the logins get further and
/// further apart.
#[tokio::test(start_paused = true)]
async fn removals_in_a_row_slow_the_logins_down() {
    let rig = running(false).await;
    let mut waits = Vec::new();
    // Nothing takes the logins from the queue of this client, which has room for 8 commands.
    for _ in 0..6 {
        let (before, start) = (rig.goal().await, tokio::time::Instant::now());
        rig.status(rig.removed()).await;
        while rig.goal().await == before {
            assert_eq!(*rig.state.borrow(), DeviceState::Reauthenticating);
            assert!(start.elapsed() < Duration::from_secs(600), "{waits:?}");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        waits.push(start.elapsed().as_secs());
        rig.answer(AuthKind::Succeeded).await;
        rig.map(E0, None, &[row("a", 2, 2)]).await;
    }
    assert_eq!(waits, [0, 5, 10, 20, 40, 80]);
    assert_eq!(rig.blocks().await, 0);

    // After a calm time the next one starts at once.
    tokio::time::sleep(Duration::from_secs(1200)).await;
    let before = rig.goal().await;
    rig.status(rig.removed()).await;
    assert_ne!(rig.goal().await, before);
}

/// The wait before a login after a removal never gets longer than five minutes, and ten minutes
/// without one start the count again.
#[tokio::test(start_paused = true)]
async fn the_wait_between_logins_after_removals_has_a_limit() {
    let mut timer = ReloginTimer::default();
    let mut waits = Vec::new();
    for _ in 0..100 {
        let wait = timer.next_delay();
        tokio::time::advance(wait).await;
        waits.push(wait.as_secs());
    }
    assert_eq!(waits[..9], [0, 5, 10, 20, 40, 80, 160, 300, 300]);
    assert!(waits[9..].iter().all(|&wait| wait == 300));
    tokio::time::advance(Duration::from_secs(599)).await;
    assert_eq!(timer.next_delay(), ReloginTimer::MAX);
    tokio::time::advance(ReloginTimer::MAX + ReloginTimer::CALM).await;
    assert_eq!(timer.next_delay(), Duration::ZERO);
}

/// Control knows the node again while the login waits: a map ends the wait.
#[tokio::test(start_paused = true)]
async fn a_map_ends_the_wait_for_a_login_after_a_removal() {
    let rig = running(false).await;
    rig.status(rig.removed()).await;
    rig.answer(AuthKind::Succeeded).await;
    rig.map(E0, None, &[row("a", 2, 2)]).await;
    let goal = rig.goal().await;
    rig.status(rig.removed()).await;
    rig.state(DeviceState::Reauthenticating).await;
    rig.map(E0, None, &[row("a", 2, 2)]).await;
    rig.state(DeviceState::Running).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(rig.goal().await, goal);
}

/// `text` is in the health text about the removal.
#[track_caller]
fn assert_removal(rig: &Rig, text: &str) {
    let removal = rig.removal().expect("a health text");
    assert!(removal.contains(text), "{removal}");
}

fn expired_new_key() -> AuthKind {
    AuthKind::Failed(ts_control::AuthFailure {
        error: Arc::new(ts_control::Error::Internal(
            ts_control::InternalErrorKind::NodeKeyExpired,
            ts_control::Operation::Registration,
        )),
    })
}

/// The poll with the old key goes on while control answers the login. A map of it says that the old
/// key is live again. It does not end the login, and a second removal starts no other one.
#[tokio::test(start_paused = true)]
async fn a_map_of_the_old_key_does_not_end_the_login_after_a_removal() {
    let rig = running(false).await;
    rig.status(rig.removed()).await;
    let goal = rig.goal().await;
    for _ in 0..2 {
        rig.map(E0, None, &[row("a", 2, 2)]).await;
        rig.state(DeviceState::Running).await;
        assert_eq!(rig.removal(), None);
        rig.answer(lost_network()).await;
        rig.status(rig.server_error()).await;
        assert_eq!(rig.removal(), None, "control knows the node");

        rig.status(rig.removed()).await;
        rig.state(DeviceState::Reauthenticating).await;
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert_eq!(rig.goal().await, goal, "one login");
    }
    rig.answer(AuthKind::Rejected("key already used".into()))
        .await;
    rig.state(DeviceState::NodeRemoved).await;
    assert_removal(&rig, "key already used");
    assert_eq!(rig.blocks().await, 1);
}

/// What the answer of control does after such a map. A refused login leaves the node as it is, with
/// the old key. If control took the new key, or calls it expired, the old one does not help.
#[tokio::test(start_paused = true)]
async fn a_live_old_key_outlives_a_refused_login_and_no_other() {
    let login: url::Url = "https://login.example/a".parse().unwrap();
    for (kind, over) in [
        (AuthKind::Rejected("key already used".into()), None),
        (AuthKind::Url(login.clone()), None),
        (
            AuthKind::NeedsMachineApproval,
            Some("an admin has to approve it"),
        ),
        (expired_new_key(), Some("its new key expired")),
    ] {
        let rig = running(false).await;
        rig.status(rig.removed()).await;
        rig.map(E0, None, &[row("a", 2, 2)]).await;
        let goal = rig.goal().await;
        rig.answer(kind.clone()).await;
        if let Some(why) = over {
            rig.state(DeviceState::NodeRemoved).await;
            assert_removal(&rig, why);
            assert!(rig.down("a", 2).await, "{why}");
            continue;
        }
        assert_eq!(*rig.state.borrow(), DeviceState::Running, "{kind:?}");
        assert_eq!(rig.removal(), None, "{kind:?}");
        assert_eq!(rig.blocks().await, 0, "{kind:?}");
        rig.map(E0, None, &[row("a", 2, 2)]).await;
        assert_eq!(*rig.state.borrow(), DeviceState::Running, "{kind:?}");

        // The next removal is a new one.
        rig.status(rig.removed()).await;
        if matches!(kind, AuthKind::Url(_)) {
            // The login still waits for that person, so now the node does too.
            rig.state(DeviceState::NeedsLogin(login.clone())).await;
            assert_removal(&rig, "needs a person");
            assert_eq!(rig.blocks().await, 1);
        } else {
            rig.state(DeviceState::Reauthenticating).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            rig.settle().await;
            assert_ne!(rig.goal().await, goal);
        }
    }
}

/// A map can also say that the old key has expired. `reauth_on_expiry` starts no second login then,
/// and if the first one is refused, the node is an expired one.
#[tokio::test(start_paused = true)]
async fn an_expired_old_key_starts_no_second_login() {
    for by_timer in [false, true] {
        let _clock = test_clock::install(at(0));
        let rig = Rig::with(Setup {
            auth_key: true,
            reauth: Some(true),
            open_commands: true,
            ..Setup::default()
        })
        .await;
        let peers = [row("a", 2, 2)];
        rig.map(E0, Some(at(60)), &peers).await;
        rig.status(rig.removed()).await;
        rig.state(DeviceState::Reauthenticating).await;
        let goal = rig.goal().await;
        assert_ne!(goal, rig.login);
        if by_timer {
            rig.map(E0, Some(at(60)), &peers).await;
            rig.state(DeviceState::Running).await;
            tokio::time::advance(Duration::from_secs(71)).await;
            rig.state(DeviceState::Reauthenticating).await;
        } else {
            rig.map(E0, Some(at(-60)), &peers).await;
        }
        rig.settle().await;
        assert_eq!(*rig.state.borrow(), DeviceState::Reauthenticating);
        assert_eq!(rig.goal().await, goal, "one login");
        assert_eq!(rig.blocks().await, 0);

        rig.answer(AuthKind::Rejected("key already used".into()))
            .await;
        rig.map(E0, Some(at(-60)), &peers).await;
        rig.state(DeviceState::Expired).await;
        assert_eq!(rig.blocks().await, 1);
        assert_eq!(rig.removal(), None);
        assert_eq!(rig.goal().await, goal, "no login after it");
    }
}

/// The old key can expire while the login is on its way. The tunnel, its routes and its DNS stay, as
/// they do for a key without an expiry.
#[tokio::test(start_paused = true)]
async fn the_expiry_of_the_old_key_does_not_stop_the_login_after_a_removal() {
    let _clock = test_clock::install(at(0));
    let rig = Rig::with(Setup {
        auth_key: true,
        open_commands: true,
        ..Setup::default()
    })
    .await;
    let peers = [row("a", 2, 2)];
    rig.map(E0, Some(at(60)), &peers).await;
    rig.status(rig.removed()).await;
    let armed = async |rig: &Rig| rig.runner.ask(TimerState).await.unwrap().2;
    assert_eq!(armed(&rig).await, None);
    tokio::time::advance(Duration::from_secs(71)).await;
    rig.settle().await;
    rig.answer(lost_network()).await;
    assert_eq!(*rig.state.borrow(), DeviceState::Reauthenticating);
    assert_eq!(rig.blocks().await, 0);
    assert!(!rig.was_withdrawn());

    rig.answer(AuthKind::Succeeded).await;
    rig.map(E0, Some(at(600)), &peers).await;
    rig.state(DeviceState::Running).await;
    assert_eq!(armed(&rig).await, Some(at(610)));
}

/// The same if a map showed the old key again for a while, with its expiry, and control then removed
/// the node once more.
#[tokio::test(start_paused = true)]
async fn the_expiry_of_an_old_key_that_came_back_does_not_stop_the_login() {
    let _clock = test_clock::install(at(0));
    let rig = running(false).await;
    rig.status(rig.removed()).await;
    rig.map(E0, Some(at(60)), &[row("a", 2, 2)]).await;
    rig.state(DeviceState::Running).await;
    rig.status(rig.removed()).await;
    tokio::time::advance(Duration::from_secs(71)).await;
    rig.settle().await;
    assert_eq!(*rig.state.borrow(), DeviceState::Reauthenticating);
    assert_eq!(rig.blocks().await, 0);
    assert!(!rig.was_withdrawn());

    rig.answer(AuthKind::Rejected("key already used".into()))
        .await;
    rig.state(DeviceState::NodeRemoved).await;
    assert_eq!(rig.blocks().await, 1);
}

/// Any login can bring a new key. The timer of the old one ends with it.
#[tokio::test(start_paused = true)]
async fn a_new_key_ends_the_expiry_timer_of_the_old_one() {
    let _clock = test_clock::install(at(0));
    let rig = Rig::with(Setup {
        auth_key: true,
        open_commands: true,
        ..Setup::default()
    })
    .await;
    rig.map(E0, Some(at(60)), &[]).await;
    rig.runner.ask(interactive()).await.unwrap();
    let armed = async |rig: &Rig| rig.runner.ask(TimerState).await.unwrap().2;
    assert_eq!(armed(&rig).await, Some(at(70)));
    let login_gen = rig.goal().await;
    let fresh = Arc::new(NodeKeyPair::new());
    rig.status(Status {
        auth: Some(AuthOutcome {
            login_gen,
            kind: AuthKind::Succeeded,
        }),
        persist: Some(persist(&fresh)),
        ..rig.login_result(AuthKind::Succeeded)
    })
    .await;
    assert_eq!(armed(&rig).await, None);
    tokio::time::advance(Duration::from_secs(71)).await;
    rig.settle().await;
    assert_eq!(*rig.state.borrow(), DeviceState::Running);
    assert_eq!(rig.blocks().await, 0);
}

/// A rig of a node that control removed again right after a login, so that the next login waits.
async fn waiting() -> Rig {
    let rig = running(false).await;
    rig.status(rig.removed()).await;
    rig.answer(AuthKind::Succeeded).await;
    rig.map(E0, None, &[row("a", 2, 2)]).await;
    rig.status(rig.removed()).await;
    rig.state(DeviceState::Reauthenticating).await;
    rig
}

/// Tailnet Lock can come on while the login waits for its turn. The new key would not be signed, so
/// the login does not go out.
#[tokio::test(start_paused = true)]
async fn a_lock_that_comes_on_stops_a_waiting_login() {
    let rig = waiting().await;
    let goal = rig.goal().await;
    let lock = Some(lock_authority());
    rig.runner.ask(SetTkaAuthority(lock)).await.unwrap();
    tokio::time::sleep(Duration::from_secs(6)).await;
    rig.state(DeviceState::NodeRemoved).await;
    assert_removal(&rig, "Tailnet Lock is on");
    assert_eq!(rig.goal().await, goal, "no login");
    assert_eq!(rig.blocks().await, 1);
}

/// A login of the program takes the place of one that waits.
#[tokio::test(start_paused = true)]
async fn a_login_of_the_program_replaces_a_waiting_one() {
    let rig = waiting().await;
    rig.runner.ask(interactive()).await.unwrap();
    let goal = rig.goal().await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(rig.goal().await, goal);
    assert_eq!(*rig.state.borrow(), DeviceState::Reauthenticating);
}

/// Control takes the login of the program and removes the node again before any map. The login is
/// over then, so the state is the removal, and a wait for the node ends.
#[tokio::test(start_paused = true)]
async fn a_removal_right_after_a_login_of_the_program_ends_it() {
    let rig = waiting().await;
    rig.runner.ask(interactive()).await.unwrap();
    rig.answer(AuthKind::Succeeded).await;
    rig.state(DeviceState::Reauthenticating).await;
    rig.status(rig.removed()).await;
    rig.state(DeviceState::NodeRemoved).await;
    assert_removal(&rig, "was removed again");
    assert_eq!(rig.blocks().await, 1);
}

/// Control answers the login with a URL. Who waits for the node hears of the URL first, and not that
/// the node was removed or that its key expired.
#[tokio::test(start_paused = true)]
async fn a_login_url_is_the_first_state_after_the_login() {
    let login: url::Url = "https://login.example/a".parse().unwrap();
    for expired in [false, true] {
        let rig = running(false).await;
        rig.status(rig.removed()).await;
        if expired {
            let past = local_now() - TimeDelta::hours(1);
            rig.map(E0, Some(past), &[row("a", 2, 2)]).await;
        }
        rig.state(DeviceState::Reauthenticating).await;
        crate::backend::PUBLISHED.with_borrow_mut(Vec::clear);
        rig.answer(AuthKind::Url(login.clone())).await;
        rig.state(DeviceState::NeedsLogin(login.clone())).await;
        let published = crate::backend::PUBLISHED.with_borrow(Clone::clone);
        let want = [DeviceState::NeedsLogin(login.clone())];
        assert_eq!(published, want, "expired: {expired}");
        assert_eq!(rig.blocks().await, 1);
    }
}

/// While the client has no room for the login, the health text says what the node is doing.
#[tokio::test(start_paused = true)]
async fn a_login_that_finds_no_room_says_so() {
    let rig = running(false).await;
    while rig.runner.ask(interactive()).await.is_ok() {}
    rig.answer(AuthKind::Succeeded).await;
    rig.map(E0, None, &[row("a", 2, 2)]).await;
    let goal = rig.goal().await;
    rig.status(rig.removed()).await;
    rig.state(DeviceState::Reauthenticating).await;
    assert_eq!(rig.goal().await, goal, "no room");
    assert_removal(&rig, "is logging in again");
}

/// Control's reason is its own text. A terminal shows it, so it must not act on it.
#[tokio::test]
async fn a_refusal_shows_control_s_reason_as_plain_text() {
    let rig = running(false).await;
    rig.status(rig.removed()).await;
    rig.answer(AuthKind::Rejected("bad\u{1b}[2J key".into()))
        .await;
    rig.state(DeviceState::NodeRemoved).await;
    assert_removal(&rig, "(bad [2J key)");
}

/// A 404 before any map blocks too: there is nothing to withdraw yet, and the first map's peers
/// are installed once it arrives.
#[tokio::test]
async fn a_removal_before_any_map_blocks_the_first_map_s_decision() {
    let rig = Rig::start().await;
    rig.status(rig.removed()).await;
    rig.state(DeviceState::NodeRemoved).await;
    assert_eq!(rig.blocks().await, 1);
    rig.map(
        E0,
        Some(local_now() + TimeDelta::hours(1)),
        &[row("a", 2, 2)],
    )
    .await;
    rig.state(DeviceState::Running).await;
    rig.routes(&[("a", 2)]).await;
    assert!(rig.up("a", 2, 2).await);
}

/// A 404 on a key that is already expired adds no block of its own, and a login URL shows
/// `NeedsLogin` without lifting the withdrawal.
#[tokio::test]
async fn a_removal_of_an_expired_node_adds_no_block_and_a_url_does_not_lift_it() {
    let rig = Rig::start().await;
    rig.map(
        E0,
        Some(local_now() - TimeDelta::hours(1)),
        &[row("a", 2, 2)],
    )
    .await;
    rig.state(DeviceState::Expired).await;
    assert_eq!(rig.blocks().await, 1);
    rig.status(rig.removed()).await;
    rig.settle().await;
    assert_eq!(rig.blocks().await, 1);

    let url: url::Url = "https://login.example/d".parse().unwrap();
    rig.status(rig.login_result(AuthKind::Url(url.clone())))
        .await;
    rig.state(DeviceState::NeedsLogin(url)).await;
    assert!(rig.last().withdrawn);
}

/// A 404 from an earlier epoch is dropped, as every status of one.
#[tokio::test]
async fn a_removal_of_an_earlier_epoch_does_nothing() {
    let rig = Rig::start().await;
    rig.map(
        E0,
        Some(local_now() + TimeDelta::hours(1)),
        &[row("a", 2, 2)],
    )
    .await;
    rig.routes(&[("a", 2)]).await;
    let _ = rig.runner.ask(Logout).await;
    let (epoch, ..) = rig.runner.ask(TimerState).await.unwrap();
    assert_ne!(epoch, E0);
    let before = rig.blocks().await;
    rig.status(rig.removed()).await;
    rig.settle().await;
    assert_eq!(rig.blocks().await, before);
    assert_ne!(*rig.state.borrow(), DeviceState::NodeRemoved);
}

/// The block of a 404 is not held with a map waiting for a tailnet-lock sync: the tunnel is
/// withdrawn at once, and the held map's release changes nothing about it.
#[tokio::test]
async fn a_removal_during_a_held_map_withdraws_at_once() {
    let rig = Rig::with(Setup {
        hanging_lock: true,
        ..Setup::default()
    })
    .await;
    let live = Some(local_now() + TimeDelta::hours(1));
    let peers = [row("a", 2, 2)];
    rig.map(E0, live, &peers).await;
    rig.routes(&[("a", 2)]).await;
    assert!(rig.up("a", 2, 2).await);

    let lock = Some(TkaStatus {
        head: "ahead".into(),
        disabled: false,
    });
    rig.status(map_status(E0, rig.self_node(rig.own, live), &peers, lock))
        .await;
    rig.status(rig.removed()).await;
    rig.state(DeviceState::NodeRemoved).await;
    assert!(rig.down("a", 2).await);
    assert_eq!(rig.blocks().await, 1);
}

/// Control gets what the last netcheck report said about IPv6, also when no region answered, and
/// which firewall this node uses, also when it was chosen after that report (Go `updateNetInfo`,
/// `wgengine/magicsock/magicsock.go:1092-1097`).
#[tokio::test]
async fn control_gets_the_ipv6_facts_and_the_firewall_mode() {
    let rig = Rig::start().await;
    let measured = |ipv6| crate::derp_latency::DerpLatencyMeasurement {
        measurement: Arc::default(),
        ipv6,
        icmpv4: None,
    };
    let sent = async || rig.runner.ask(SentNetInfo).await.unwrap().0;
    let facts = |working, os_has| Some(ts_control::Ipv6Facts { working, os_has });

    rig.runner
        .ask(measured(facts(Some(true), true)))
        .await
        .unwrap();
    let info = sent().await;
    assert_eq!(info["WorkingIPv6"], true);
    assert_eq!(info["OSHasIPv6"], true);
    assert_eq!(info["FirewallMode"].as_str().unwrap_or_default(), "");

    // A measurement without a report says nothing new.
    rig.runner.ask(measured(None)).await.unwrap();
    assert_eq!(sent().await["WorkingIPv6"], true);
    rig.runner.ask(measured(facts(None, false))).await.unwrap();
    let info = sent().await;
    assert!(info["WorkingIPv6"].is_null());
    assert_eq!(info["OSHasIPv6"], false);

    for mode in ["ipt-default", "nft-inuse"] {
        rig.env.firewall_mode.send_replace(mode);
        let told = async {
            while sent().await["FirewallMode"] != mode {
                tokio::task::yield_now().await;
            }
        };
        let told = tokio::time::timeout(Duration::from_secs(5), told).await;
        told.unwrap_or_else(|_| panic!("{mode} never reached control"));
    }
    assert_eq!(sent().await["OSHasIPv6"], false);
}

/// Go sends `WorkingICMPv4` after every report (`wgengine/magicsock/magicsock.go:1095`). Control gets
/// nothing before the first one, and a measurement without a report changes nothing.
#[tokio::test]
async fn control_hears_about_icmp_after_every_report() {
    let rig = Rig::start().await;
    for (icmpv4, want) in [
        (None, None),
        (Some(false), Some(false)),
        (Some(true), Some(true)),
        (None, Some(true)),
        (Some(false), Some(false)),
    ] {
        let measured = crate::derp_latency::DerpLatencyMeasurement {
            measurement: Arc::default(),
            ipv6: None,
            icmpv4,
        };
        rig.runner.ask(measured).await.unwrap();
        let info = rig.runner.ask(SentNetInfo).await.unwrap().0;
        assert_eq!(info["WorkingICMPv4"].as_bool(), want, "{icmpv4:?}");
    }
}

/// Control learns that the host refused the node's network settings, and when it takes them again.
#[tokio::test]
async fn control_gets_the_health_of_the_router() {
    let rig = Rig::start().await;
    for error in [Some("no route"), None] {
        let error = error.map(str::to_owned);
        let want = error.is_some();
        crate::failure::publish_failure(&rig.router_health, error);
        let told = async {
            while rig.runner.ask(SentRouterUnhealthy).await.unwrap() != want {
                tokio::task::yield_now().await;
            }
        };
        let told = tokio::time::timeout(Duration::from_secs(5), told).await;
        told.unwrap_or_else(|_| panic!("{want} never reached the client"));
    }
}

/// Control learns which exit node is selected. One selected by name or address has an ID only once it
/// is resolved, and the ID of the one before it is never sent for it.
#[tokio::test]
async fn control_gets_the_id_of_the_selected_exit_node() {
    use ts_control::{ExitNodeSelector, StableNodeId};

    let rig = Rig::start().await;
    let id = |id: &str| StableNodeId(id.to_owned());
    let name = |name: &str| ExitNodeSelector::Name(name.to_owned());
    let told = async |want: &str| {
        let sent = async || rig.runner.ask(SentExitNode).await.unwrap();
        let told = async {
            while sent().await.as_deref() != Some(want) {
                tokio::task::yield_now().await;
            }
        };
        let told = tokio::time::timeout(Duration::from_secs(5), told).await;
        told.unwrap_or_else(|_| panic!("{want:?} never reached control"));
    };

    told("").await;
    let selected = ExitNodeSelector::StableId(id("exit-1"));
    rig.exit_node.send_replace(Some(selected));
    told("exit-1").await;

    rig.exit_node.send_replace(Some(name("a")));
    told("").await;
    let resolved = &rig.env.resolved_exit_node;
    resolved.send_replace(Some((name("a"), id("exit-2"))));
    told("exit-2").await;

    rig.exit_node.send_replace(Some(name("b")));
    told("").await;
    rig.exit_node.send_replace(None);
    resolved.send_replace(Some((name("b"), id("exit-3"))));
    rig.exit_node.send_replace(Some(name("b")));
    told("exit-3").await;
    rig.exit_node.send_replace(None);
    told("").await;
}

/// Go `setNetMapLocked` gives health the messages of every netmap, and none when a logout drops the
/// netmap (`ipn/ipnlocal/local.go:7805-7816,8864`).
#[tokio::test]
async fn health_shows_the_messages_of_the_latest_map_until_a_logout() {
    let rig = Rig::start().await;
    let live = Some(local_now() + TimeDelta::hours(1));
    let with_problems = |problems: &[&str]| {
        let mut status = map_status(E0, rig.self_node(rig.own, live), &[], None);
        let Some(MapUpdate {
            change: MapChange::Rebuild { map, .. },
            ..
        }) = &mut status.map
        else {
            unreachable!("map_status sends a map")
        };
        let problems = problems.iter().map(|p| p.to_string()).collect();
        Arc::make_mut(map).health = Some(problems);
        status
    };
    let line = |problem| {
        format!(
            "Coordination server reports an issue: The coordination server is reporting a health \
             issue: {problem}"
        )
    };

    rig.status(with_problems(&["one", "two"])).await;
    assert_eq!(rig.health.strings(), [line("one"), line("two")]);
    rig.status(with_problems(&[])).await;
    assert!(rig.health.strings().is_empty());

    rig.status(with_problems(&["one"])).await;
    assert_eq!(rig.health.strings(), [line("one")]);
    let _ = rig.runner.ask(Logout).await;
    assert!(rig.health.strings().is_empty());
}

/// A logout after a removal keeps the tunnel withdrawn until a map with a self node says
/// otherwise.
#[tokio::test]
async fn a_logout_after_a_removal_stays_blocked_until_a_map_decides() {
    let rig = Rig::start().await;
    let live = Some(local_now() + TimeDelta::hours(1));
    rig.map(E0, live, &[row("a", 2, 2)]).await;
    rig.routes(&[("a", 2)]).await;
    let a = rig.peer("a");
    rig.status(rig.removed()).await;
    let _ = rig.runner.ask(Logout).await;
    rig.settle().await;
    assert!(rig.last().withdrawn);
    assert!(rig.held_id(a, 2).await.overlay.is_none());

    let (epoch, ..) = rig.runner.ask(TimerState).await.unwrap();
    rig.status(map_status(
        epoch,
        rig.self_node(rig.own, live),
        &[row("a", 2, 2)],
        None,
    ))
    .await;
    rig.state(DeviceState::Running).await;
    rig.routes(&[("a", 2)]).await;
    assert!(rig.up("a", 2, 2).await);
}

/// Only a control map clears a removal: the self-expiry timer's verdict, though it judges the
/// self node again, does not (Go's expiry timer can rerun the netmap and clear it,
/// `ipn/ipnlocal/local.go:2264-2270`).
#[tokio::test(start_paused = true)]
async fn the_self_timer_does_not_clear_a_removal() {
    let _clock = test_clock::install(at(0));
    let rig = Rig::with(Setup {
        auth_key: true,
        reauth: Some(true),
        persistent: true,
        open_commands: true,
        ..Setup::default()
    })
    .await;
    rig.map(E0, Some(at(60)), &[row("a", 2, 2)]).await;
    rig.status(rig.removed()).await;
    rig.state(DeviceState::NodeRemoved).await;
    assert_eq!(rig.blocks().await, 1);
    assert_eq!(
        rig.runner.ask(TimerState).await.unwrap().2,
        Some(at(70)),
        "the removal left the timer armed"
    );

    tokio::time::advance(Duration::from_secs(71)).await;
    rig.settle().await;
    let (_, _, armed) = rig.runner.ask(TimerState).await.unwrap();
    assert!(
        armed.is_none(),
        "self-expiry timer should be disarmed after firing"
    );
    assert_eq!(
        rig.runner.ask(TimerState).await.unwrap().2,
        None,
        "the due wake was handled"
    );
    assert_eq!(
        *rig.state.borrow(),
        DeviceState::NodeRemoved,
        "the timer fired and left it"
    );
    assert_eq!(rig.blocks().await, 1, "no block of its own");
    assert_eq!(rig.runner.ask(CurrentLogin).await.unwrap().0, rig.login);
}

/// By default an expired node stays expired, though it has an auth key, whether control moved the
/// expiry to the past or its time came. No registration goes out.
#[tokio::test(start_paused = true)]
async fn an_expired_node_stays_expired_by_default() {
    for moved in [true, false] {
        let _clock = test_clock::install(at(0));
        let rig = Rig::with(Setup {
            auth_key: true,
            open_commands: true,
            ..Setup::default()
        })
        .await;
        rig.map(E0, Some(at(60)), &[row("a", 2, 2)]).await;
        rig.state(DeviceState::Running).await;
        if moved {
            rig.map(E0, Some(at(-60)), &[row("a", 2, 2)]).await;
        } else {
            tokio::time::advance(Duration::from_secs(71)).await;
        }
        rig.settle().await;
        assert_eq!(rig.blocks().await, 1, "moved: {moved}");
        for _ in 0..3 {
            rig.map(E0, Some(at(-60)), &[row("a", 2, 2)]).await;
            assert_eq!(*rig.state.borrow(), DeviceState::Expired, "moved: {moved}");
            assert_eq!(
                rig.runner.ask(CurrentLogin).await.unwrap().0,
                rig.login,
                "a login was submitted, moved: {moved}"
            );
        }
        assert!(rig.last().withdrawn);
    }
}

#[tokio::test(start_paused = true)]
async fn one_login_per_expiry_after_withdrawal() {
    let _clock = test_clock::install(at(0));
    for (auth_key, reauth) in [(true, true), (true, false), (false, true)] {
        let rig = Rig::with(Setup {
            auth_key,
            reauth: Some(reauth),
            open_commands: true,
            ..Setup::default()
        })
        .await;
        rig.map(E0, Some(at(-60)), &[]).await;
        let goal = rig.runner.ask(CurrentLogin).await.unwrap().0;
        if !auth_key || !reauth {
            assert_eq!(goal, rig.login);
            rig.state(DeviceState::Expired).await;
            continue;
        }
        assert_ne!(goal, rig.login);
        crate::backend::PUBLISHED.with_borrow(|states| {
            assert!(states.ends_with(&[DeviceState::Expired, DeviceState::Reauthenticating]));
        });
        rig.status(Status {
            auth: Some(AuthOutcome {
                login_gen: goal,
                kind: AuthKind::Rejected("consumed".into()),
            }),
            ..rig.login_result(AuthKind::Succeeded)
        })
        .await;
        rig.state(DeviceState::Expired).await;
        for _ in 0..5 {
            rig.map(E0, Some(at(-60)), &[]).await;
            assert_eq!(rig.runner.ask(CurrentLogin).await.unwrap().0, goal);
        }
        rig.map(E0, Some(at(600)), &[]).await;
        rig.state(DeviceState::Running).await;
        rig.map(E0, Some(at(-60)), &[]).await;
        assert_ne!(rig.runner.ask(CurrentLogin).await.unwrap().0, goal);
    }
}

/// Go judges the self key on every netmap, not only on one that restates the self node
/// (`ipn/ipnlocal/local.go:1995-2000`). After the wall clock steps past the expiry, a map that
/// changes only the peers withdraws the tunnel, though the timer's monotonic sleep has not ended.
#[tokio::test(start_paused = true)]
async fn a_map_without_the_self_node_judges_it_after_a_forward_wall_step() {
    let _clock = test_clock::install(at(0));
    let rig = Rig::start().await;
    let me = Arc::new(rig.self_node(rig.own, Some(at(3600))));
    rig.status(map_status(E0, me.clone(), &[row("a", 2, 2)], None))
        .await;
    rig.state(DeviceState::Running).await;
    rig.routes(&[("a", 2)]).await;
    assert!(rig.up("a", 2, 2).await);
    assert_eq!(rig.blocks().await, 0);

    // The wall clock is past the expiry; tokio's clock, which the timer sleeps on, is not.
    let _stepped = test_clock::install(at(7200));
    let mut next = map_status(E0, me, &[row("a", 2, 2), row("b", 3, 3)], None);
    if let Some(MapUpdate {
        change: MapChange::Rebuild { open, .. },
        ..
    }) = next.map.as_mut()
    {
        // The same session, so the projection leaves the unchanged self node out.
        *open = SessionOpen::Continuing;
    }
    rig.status(next).await;
    rig.state(DeviceState::Expired).await;
    assert_eq!(rig.blocks().await, 1);
    assert_eq!(rig.runner.ask(TimerState).await.unwrap().2, None);
    assert!(rig.down("a", 2).await && rig.down("b", 3).await);
}

/// A cached netmap is replayed under the local clock: a self key that is already expired
/// withdraws what the cache holds, with registration still to come; and a self key that expires
/// after start-up arms the timer, so with nothing but keep-alives after it the tunnel is withdrawn.
#[cfg(unix)]
mod replay {
    #[cfg(feature = "acme")]
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    pub(super) fn cache_with(label: &str, node: &str, peers: &str) -> std::path::PathBuf {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

        let dir = std::env::temp_dir().join(format!(
            "ts-rs-withdrawal-replay-{}-{label}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).expect("scratch dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let body = format!(r#"{{ {node} "Peers": [{peers}], "DERPMap": {{ "Regions": {{}} }} }}"#);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(ts_control::NETMAP_CACHE_FILE))
            .expect("cache file");
        std::io::Write::write_all(&mut file, body.as_bytes()).expect("write");
        dir
    }

    pub(super) fn self_json(expiry: &str, key: NodePublicKey) -> String {
        format!(
            r#""Node": {{ "ID": 1, "StableID": "self-1", "Name": "self.example.ts.net.",
                "Addresses": ["100.64.0.1/32"], "Key": "nodekey:{}",
                "KeyExpiry": "{expiry}", "CapMap": {{"cache-network-maps": null}} }},"#,
            key.to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    }

    pub(super) const PEER: &str = r#"{ "ID": 2, "StableID": "p", "Name": "p.example.ts.net.",
        "Addresses": ["100.64.0.2/32"], "Key": "nodekey:0909090909090909090909090909090909090909090909090909090909090909",
        "Endpoints": ["192.0.2.7:41641"] }"#;

    pub(super) fn rfc3339(secs: i64) -> String {
        serde_json::to_value(at(secs))
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// An expired cached self withdraws the cache's peers before any map: the snapshot the tracker
    /// publishes is stamped, and the tunnel holds no peer.
    #[tokio::test(start_paused = true)]
    async fn an_expired_cached_self_withdraws_the_replayed_peers() {
        let _clock = test_clock::install(at(0));
        let rig = Rig::with(Setup {
            cache: Some(Box::new(|key| {
                cache_with("expired", &self_json(&rfc3339(-60), key), PEER)
            })),
            ..Setup::default()
        })
        .await;
        assert!(rig.last().withdrawn);
        assert!(rig.down("p", 2).await);
    }

    /// The names of the cached map count while control cannot be reached after a restart, as in Go
    /// (`ipn/ipnlocal/local.go:3424-3440`), until a live map or a logout replaces them. A cached map
    /// of an expired self node, or of another node key, gives none.
    #[cfg(feature = "acme")]
    #[tokio::test]
    async fn the_cached_map_gives_the_certificate_names_until_control_answers() {
        use ts_control::{CertError, CertIssuer as _};

        const NAME: &str = "self.example.ts.net";
        const DNS: &str = r#""DNSConfig": { "CertDomains": ["self.example.ts.net"] },"#;
        let _clock = test_clock::install(at(0));
        let start = async |label: &'static str, expiry: i64, own_key: bool| {
            let rig = Rig::with(Setup {
                cache: Some(Box::new(move |key| {
                    let key = if own_key { key } else { [7; 32].into() };
                    let node = self_json(&rfc3339(expiry), key);
                    cache_with(label, &format!("{node} {DNS}"), PEER)
                })),
                ..Setup::default()
            })
            .await;
            let Issuer(listener) = rig.runner.ask(ListenerIssuer).await.unwrap();
            (rig, listener)
        };

        for (label, expiry, own_key) in [
            ("names-expired", -60, true),
            ("names-other-key", 3600, false),
        ] {
            let (_rig, listener) = start(label, expiry, own_key).await;
            let answer = listener.check_netmap();
            assert!(matches!(answer, Err(CertError::NoNetmap)), "{label}");
            assert!(!listener.owns(NAME), "{label}");
        }

        let (rig, listener) = start("names", 3600, true).await;
        assert!(listener.check_netmap().is_ok(), "the cached map counts");
        assert!(listener.owns(NAME));
        assert!(!listener.owns("other.example.ts.net"));
        assert!(!listener.owns("*.self.example.ts.net"), "no wildcard");
        rig.status(rig.server_error()).await;
        assert!(listener.owns(NAME), "control cannot be reached");
        rig.names(E0, &[]).await;
        assert!(!listener.owns(NAME), "control withdrew the name");

        let (rig, listener) = start("names-logout", 3600, true).await;
        assert!(listener.owns(NAME));
        // The client of this rig has ended, so the logout reports an error. The names go all the same.
        assert!(rig.runner.ask(Logout).await.is_err());
        assert!(matches!(listener.check_netmap(), Err(CertError::NoNetmap)));
    }

    /// While only the cached map is known, a stored certificate is handed out and nothing goes to the CA. Go
    /// would start an order that cannot succeed. The map of control ends that.
    #[cfg(feature = "acme")]
    #[tokio::test]
    async fn no_order_starts_before_control_answers() {
        use ts_control::{CertCache, CertError};

        const NAME: &str = "self.example.ts.net";
        const DNS: &str = r#""DNSConfig": { "CertDomains": ["self.example.ts.net"] },"#;
        let _clock = test_clock::install(at(0));
        let rig = Rig::with(Setup {
            cache: Some(Box::new(|key| {
                let node = self_json(&rfc3339(3600), key);
                cache_with("no-order", &format!("{node} {DNS}"), PEER)
            })),
            ..Setup::default()
        })
        .await;
        let Issuer(mut listener) = rig.runner.ask(ListenerIssuer).await.unwrap();
        // An order reads this key before its first request and stops there, so the test never reaches a CA.
        let mut keys = ts_keys::NodeState::generate();
        keys.acme_account_key = Some(vec![0].into());
        listener.keys = Arc::new(std::sync::RwLock::new(Arc::new(keys)));

        let dir = std::env::temp_dir().join(format!("ts-no-order-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        let call = async || {
            let cache = CertCache::new().with_dir(&dir);
            cache.get_or_issue(NAME, None, &listener).await
        };
        for _ in 0..2 {
            assert!(matches!(call().await, Err(CertError::NoNetmap)));
        }

        let cert = rcgen::generate_simple_self_signed([NAME.to_owned()]).unwrap();
        let pem = format!("{}{}", cert.key_pair.serialize_pem(), cert.cert.pem());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{NAME}.pem")), pem).unwrap();
        assert_eq!(call().await.unwrap().cert_chain_pem, cert.cert.pem());

        std::fs::remove_dir_all(&dir).unwrap();
        rig.names(E0, &[NAME]).await;
        let Err(CertError::Acme(why)) = call().await else {
            panic!("control has answered, so the order starts")
        };
        assert!(why.contains("account key"), "{why}");
    }

    /// A runtime that gets only `cert_dir` keeps its certificates and its account key there. The test sets no
    /// cache of its own, as that would hide a runtime that forgets the folder.
    #[cfg(feature = "acme")]
    #[tokio::test]
    async fn a_runtime_uses_its_certificate_folder() {
        const NAME: &str = "self.example.ts.net";
        const DNS: &str = r#""DNSConfig": { "CertDomains": ["self.example.ts.net"] },"#;
        let certs = std::env::temp_dir().join(format!("ts-runtime-certs-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&certs));
        std::fs::create_dir_all(&certs).unwrap();
        let cert = rcgen::generate_simple_self_signed([NAME.to_owned()]).unwrap();
        let (chain, key) = (cert.cert.pem(), cert.key_pair.serialize_pem());
        std::fs::write(certs.join(format!("{NAME}.pem")), format!("{key}{chain}")).unwrap();

        // Control takes the connection and never answers.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let keys = ts_keys::NodeState::generate();
        let expiry = (Utc::now() + TimeDelta::hours(1)).to_rfc3339();
        let node = self_json(&expiry, keys.node_keys.public);
        let maps = cache_with("runtime-certs", &format!("{node} {DNS}"), PEER);
        let config = ts_control::Config {
            server_url: format!("http://{}", silent.local_addr().unwrap())
                .parse()
                .unwrap(),
            netmap_cache_dir: Some(maps.clone()),
            cert_dir: Some(certs.clone()),
            disable_port_mapper: true,
            ..Default::default()
        };
        let runtime = crate::Runtime::spawn(config, None, keys).await.unwrap();
        let pair = runtime.cert_pair(NAME.to_owned(), None).await;
        let account = runtime.cert_cache.account_key().await.map(drop);
        let stopped = runtime
            .graceful_shutdown(Some(Duration::from_secs(10)))
            .await;
        let stored = certs.join("acme-account.key.pem").is_file();
        std::fs::remove_dir_all(&certs).unwrap();
        std::fs::remove_dir_all(&maps).ok();

        assert_eq!(pair.expect("the stored certificate").0, chain);
        account.unwrap();
        assert!(stored, "the account key is in the folder");
        assert!(stopped);
    }

    /// A name that the stored map does not have can be new. So the answer is final only once control has
    /// sent a map, for each of the three requests.
    #[cfg(feature = "acme")]
    #[tokio::test]
    async fn a_name_that_the_stored_map_lacks_is_refused_only_by_control() {
        use ts_control::CertError;

        use crate::control_runner::{GetCertPair, GetCertificate, ListenTlsResolver};

        const DNS: &str = r#""DNSConfig": { "CertDomains": ["self.example.ts.net"] },"#;
        let _clock = test_clock::install(at(0));
        let rig = Rig::with(Setup {
            cache: Some(Box::new(|key| {
                let node = self_json(&rfc3339(3600), key);
                cache_with("new-name", &format!("{node} {DNS}"), PEER)
            })),
            ..Setup::default()
        })
        .await;
        for live in [false, true] {
            if live {
                rig.names(E0, &["self.example.ts.net"]).await;
            }
            for name in ["new.example.ts.net", "*.self.example.ts.net"] {
                let (n, min_validity) = (|| name.to_owned(), None);
                let asked = [
                    rig.runner
                        .ask(GetCertificate { name: n() })
                        .await
                        .map(drop)
                        .map_err(crate::flatten_cert_send_err),
                    rig.runner
                        .ask(ListenTlsResolver { name: n() })
                        .await
                        .map(drop)
                        .map_err(crate::flatten_cert_send_err),
                    rig.runner
                        .ask(GetCertPair {
                            name: n(),
                            min_validity,
                        })
                        .await
                        .map(drop)
                        .map_err(crate::flatten_cert_send_err),
                ];
                for (i, answer) in asked.into_iter().enumerate() {
                    let right = match &answer {
                        Err(CertError::NoNetmap) => !live,
                        Err(CertError::NotCertDomain(_)) => live,
                        _ => false,
                    };
                    assert!(right, "{name}, request {i}, live {live}: {answer:?}");
                }
            }
        }
    }

    /// A wall clock the test sets. It counts how often it is read, which the renewal loop does on each
    /// pass.
    #[cfg(feature = "acme")]
    #[derive(Debug)]
    struct CountingClock {
        now: std::sync::Mutex<DateTime<Utc>>,
        reads: AtomicUsize,
    }

    #[cfg(feature = "acme")]
    impl ts_control::CertClock for CountingClock {
        fn now(&self) -> DateTime<Utc> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            *self.now.lock().unwrap()
        }
    }

    /// Collects the warnings of the certificate cache on this thread.
    #[cfg(feature = "acme")]
    #[derive(Clone, Default)]
    struct CertWarnings(Arc<std::sync::Mutex<Vec<String>>>);

    #[cfg(feature = "acme")]
    impl CertWarnings {
        fn all(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
    }

    #[cfg(feature = "acme")]
    impl tracing::Subscriber for CertWarnings {
        fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
            *meta.level() <= tracing::Level::WARN && meta.target().ends_with("::cert_cache")
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut text = String::new();
            event.record(
                &mut |field: &tracing::field::Field, value: &dyn core::fmt::Debug| {
                    text.push_str(&format!("{field}={value:?} "));
                },
            );
            self.0.lock().unwrap().push(text);
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// The renewal loop waits while only the cached map is known, and the first map of control wakes it. A
    /// renewal that fails before that would put off the next attempt by up to an hour.
    #[cfg(feature = "acme")]
    #[tokio::test]
    async fn the_first_live_map_starts_a_due_renewal_and_nothing_does_before() {
        use tokio_rustls::{TlsConnector, rustls};
        use ts_control::CertCache;

        const NAME: &str = "self.example.ts.net";
        const DNS: &str = r#""DNSConfig": { "CertDomains": ["self.example.ts.net"] },"#;
        const DAY: i64 = 24 * 60 * 60;

        let warnings = CertWarnings::default();
        let _subscriber = tracing::subscriber::set_default(warnings.clone());

        // A certificate for 90 days that is 61 days old: valid, and due since a day. The handshake below
        // checks it against the real time.
        let now = Utc::now();
        let day = |offset: i64| {
            rcgen::date_time_ymd(1970, 1, 1)
                + Duration::from_secs((now.timestamp() + offset * DAY) as u64)
        };
        let mut params = rcgen::CertificateParams::new([NAME.to_owned()]).unwrap();
        (params.not_before, params.not_after) = (day(-61), day(29));
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let dir = std::env::temp_dir().join(format!("ts-live-map-renewal-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        std::fs::create_dir_all(&dir).unwrap();
        let pem = format!("{}{}", key.serialize_pem(), cert.pem());
        std::fs::write(dir.join(format!("{NAME}.pem")), pem).unwrap();

        let clock = Arc::new(CountingClock {
            now: std::sync::Mutex::new(now),
            reads: AtomicUsize::new(0),
        });
        let cache = Arc::new(CertCache::with_clock(clock.clone()).with_dir(&dir));
        let _clock = test_clock::install(at(0));
        let rig = Rig::with(Setup {
            cache: Some(Box::new(|key| {
                let node = self_json(&rfc3339(3600), key);
                cache_with("live-map-renewal", &format!("{node} {DNS}"), PEER)
            })),
            cert_cache: Some(cache.clone()),
            ..Setup::default()
        })
        .await;
        let Issuer(listener) = rig.runner.ask(ListenerIssuer).await.unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = TlsConnector::from(Arc::new(client));

        let got = cache.get_or_issue(NAME, None, &listener).await.unwrap();
        assert_eq!(got.cert_chain_pem, cert.pem(), "the stored one");
        let resolver = cache.resolver_for(NAME, Arc::new(listener)).unwrap();
        let acceptor = ts_control::tls_acceptor_with_resolver(resolver).unwrap();
        for _ in 0..5 {
            *clock.now.lock().unwrap() += TimeDelta::hours(1);
            let (near, far) = tokio::io::duplex(16 * 1024);
            let (server, client) = tokio::join!(
                acceptor.accept(near),
                client.connect(NAME.try_into().unwrap(), far)
            );
            server.unwrap();
            client.unwrap();
            // The handshake wakes the loop. It must go back to sleep.
            clock.reads.store(0, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(50)).await;
            let reads = clock.reads.load(Ordering::SeqCst);
            assert!(reads < 10, "the loop spins: {reads} reads of the clock");
            assert_eq!(cache.consecutive_failures(NAME), 0, "nothing was tried");
            assert_eq!(warnings.all(), [""; 0], "nothing to warn about");
        }

        // An order reads the account key before its first request. It cannot use this one, so it stops there.
        let kind = "RSA PRIVATE KEY";
        let key = format!("-----BEGIN {kind}-----\nMAMCAQA=\n-----END {kind}-----\n");
        std::fs::write(dir.join("acme-account.key.pem"), key).unwrap();

        // From here on there is no lookup and no handshake.
        rig.names(E0, &[NAME]).await;
        let tried = async {
            while cache.consecutive_failures(NAME) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), tried)
            .await
            .expect("the first live map starts the renewal");
        rig.names(E0, &[NAME]).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(cache.consecutive_failures(NAME), 1, "one attempt");
        let warnings = warnings.all();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("not a usable P-256 key"),
            "it stopped before the CA: {warnings:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A logout during start-up withdraws the replayed peers before it waits for the node-key
    /// expiry, which control here never answers: the tunnel is down while the expiry is pending.
    #[tokio::test]
    async fn a_start_up_logout_withdraws_the_replayed_peers_before_the_expiry() {
        let _clock = test_clock::install(at(0));
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let rig = Rig::with(Setup {
            cache: Some(Box::new(|key| {
                cache_with("start-up-logout", &self_json(&rfc3339(3600), key), PEER)
            })),
            hanging_lock: true,
            expiry_dials: true,
            hold: Some((hold_rx, entered_tx)),
            ..Setup::default()
        })
        .await;
        entered_rx.await.unwrap();
        rig.settle().await;
        assert!(!rig.last().withdrawn, "the cache's peers are installed");
        assert!(
            rig.env.derp_map.borrow().is_some(),
            "the cached DERP map is there while registration waits"
        );
        let peer = rig.peer("p");

        let logout = tokio::spawn({
            let runner = rig.runner.clone();
            async move { runner.ask(Logout).await.is_ok() }
        });
        let mut withdrawn = false;
        for _ in 0..100 {
            rig.settle().await;
            if rig.last().peers.peers().is_empty() {
                withdrawn = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(withdrawn, "the peers are withdrawn");
        assert_eq!(*rig.env.derp_map.borrow(), None, "a logout forgets the map");
        assert!(rig.held_id(peer, 2).await.key.is_none());
        assert!(!logout.is_finished(), "the expiry is still pending");
        logout.abort();
        drop(hold_tx);
    }

    /// An expired cached self takes its verdict before the node shows as registered: with no auth
    /// key the device is `Expired`, never `Running` over a withdrawn tunnel. Go judges a self key
    /// the same way whichever netmap carries it (`keyExpired`, `ipn/ipnlocal/local.go:1995-2002`).
    #[tokio::test(start_paused = true)]
    async fn an_expired_cached_self_is_expired_not_running() {
        let _clock = test_clock::install(at(0));
        let rig = Rig::with(Setup {
            cache: Some(Box::new(|key| {
                cache_with("expired-state", &self_json(&rfc3339(-60), key), PEER)
            })),
            ..Setup::default()
        })
        .await;
        assert_eq!(*rig.state.borrow(), DeviceState::Expired);
        assert!(rig.last().withdrawn);
        assert_eq!(rig.runner.ask(TimerState).await.unwrap().2, None);
    }

    /// A cached self under another key keeps its metadata and judges nothing: with its key expired
    /// or about to expire, no block, no timer and no `Expired` for this identity.
    #[tokio::test(start_paused = true)]
    async fn a_cached_self_under_another_key_arms_nothing() {
        for expiry in [-60, 60] {
            let _clock = test_clock::install(at(0));
            let rig = Rig::with(Setup {
                cache: Some(Box::new(move |_| {
                    let other = NodeKeyPair::new().public;
                    cache_with("other", &self_json(&rfc3339(expiry), other), PEER)
                })),
                ..Setup::default()
            })
            .await;
            assert_eq!(rig.runner.ask(TimerState).await.unwrap().2, None);
            tokio::time::advance(Duration::from_secs(200)).await;
            rig.settle().await;
            assert_eq!(rig.blocks().await, 0);
            assert!(
                rig.states.lock().unwrap().iter().all(|s| !s.withdrawn),
                "expiry {expiry}: nothing withdrawn"
            );
            assert_ne!(*rig.state.borrow(), DeviceState::Expired);
        }
    }

    /// An expired cached self with an auth key is `Expired` at start-up and rotates nothing until
    /// a live map from control confirms the expiry. Go regenerates the node key only from the
    /// expiry of a map control sent this run (`control/controlclient/direct.go:653`, set at
    /// `:1260`); a cached netmap sets `keyExpired` (`ipn/ipnlocal/local.go:3414-3428`) but not
    /// that expiry.
    #[tokio::test(start_paused = true)]
    async fn an_expired_cached_self_waits_for_control_before_it_rotates() {
        let _clock = test_clock::install(at(0));
        let rig = Rig::with(Setup {
            cache: Some(Box::new(|key| {
                cache_with("expired-authkey", &self_json(&rfc3339(-60), key), PEER)
            })),
            auth_key: true,
            reauth: Some(true),
            open_commands: true,
            ..Setup::default()
        })
        .await;
        assert_eq!(*rig.state.borrow(), DeviceState::Expired, "no rotation yet");
        assert!(rig.last().withdrawn);

        rig.map(E0, Some(at(-60)), &[]).await;
        rig.state(DeviceState::Reauthenticating).await;
    }

    /// The mirror: a cached self that expires on the timer before any map is `Expired`, and the
    /// first live map that confirms the expiry starts the re-authentication.
    #[tokio::test(start_paused = true)]
    async fn a_cached_self_expiring_before_any_map_waits_for_control_before_it_rotates() {
        let _clock = test_clock::install(at(0));
        let rig = Rig::with(Setup {
            cache: Some(Box::new(|key| {
                cache_with("later-authkey", &self_json(&rfc3339(60), key), PEER)
            })),
            auth_key: true,
            reauth: Some(true),
            open_commands: true,
            ..Setup::default()
        })
        .await;
        tokio::time::advance(Duration::from_secs(71)).await;
        rig.settle().await;
        assert_eq!(rig.blocks().await, 1);
        assert_eq!(*rig.state.borrow(), DeviceState::Expired, "no rotation yet");

        rig.map(E0, Some(at(60)), &[]).await;
        rig.state(DeviceState::Reauthenticating).await;
    }

    /// Repeated expired maps for the old key A while an automatic rotation to trial key B is still
    /// pending must keep the tunnel blocked without replacing B; once B commits, B's own maps are judged normally.
    #[tokio::test(start_paused = true)]
    async fn old_key_expired_maps_do_not_exhaust_pending_rotation() {
        let _clock = test_clock::install(at(0));
        let rig = Rig::with(Setup {
            auth_key: true,
            reauth: Some(true),
            open_commands: true,
            ..Setup::default()
        })
        .await;
        let peers = [row("a", 2, 2)];
        rig.map(E0, Some(at(600)), &peers).await;
        rig.state(DeviceState::Running).await;
        let login_before = rig.runner.ask(CurrentLogin).await.unwrap().0;

        // First expired map for A starts automatic reauth and blocks the tunnel.
        rig.map(E0, Some(at(-60)), &peers).await;
        rig.state(DeviceState::Reauthenticating).await;
        assert!(rig.last().withdrawn);
        let login_b = rig.runner.ask(CurrentLogin).await.unwrap().0;
        assert_ne!(login_b, login_before, "automatic reauth submitted goal B");

        // Repeated expired maps for the same old key A (e.g. committed-key poll reconnects while
        // B waits for authorization) must keep the tunnel blocked without replacing B's login goal.
        for _ in 0..5 {
            rig.map(E0, Some(at(-60)), &peers).await;
            rig.settle().await;
            assert_eq!(*rig.state.borrow(), DeviceState::Reauthenticating);
            assert_eq!(
                rig.runner.ask(CurrentLogin).await.unwrap().0,
                login_b,
                "pending goal B must not be replaced by old-key maps"
            );
            assert!(rig.last().withdrawn);
        }

        // Once the new key B commits and delivers a map, B is judged normally: if B itself is
        // still expired, stay Expired until a live map.
        let key_b = ts_keys::NodeKeyPair::new().public;
        for _ in 0..2 {
            rig.status(map_status(
                E0,
                rig.self_node(key_b, Some(at(-60))),
                &peers,
                None,
            ))
            .await;
        }
        rig.state(DeviceState::Expired).await;
    }

    /// Expired maps for the old key A that the old poll queued are not the new login's failures,
    /// even when they are handled after that login's result: they must not trigger another login before a map for the new key decides.
    #[tokio::test(start_paused = true)]
    async fn old_key_expired_maps_after_the_login_result_keep_the_goal() {
        old_key_expired_maps_after(AuthKind::Succeeded).await;
    }

    /// A login that waits for admin approval has committed the new key as well, so the old
    /// poll's queued maps must keep the goal while the node waits.
    #[tokio::test(start_paused = true)]
    async fn old_key_expired_maps_while_awaiting_approval_keep_the_goal() {
        old_key_expired_maps_after(AuthKind::NeedsMachineApproval).await;
    }

    async fn old_key_expired_maps_after(kind: AuthKind) {
        let _clock = test_clock::install(at(0));
        let rig = Rig::with(Setup {
            auth_key: true,
            reauth: Some(true),
            open_commands: true,
            ..Setup::default()
        })
        .await;
        let peers = [row("a", 2, 2)];
        rig.map(E0, Some(at(600)), &peers).await;
        rig.state(DeviceState::Running).await;

        rig.map(E0, Some(at(-60)), &peers).await;
        rig.state(DeviceState::Reauthenticating).await;
        let login_b = rig.runner.ask(CurrentLogin).await.unwrap().0;
        rig.status(Status {
            auth: Some(AuthOutcome {
                login_gen: login_b,
                kind: kind.clone(),
            }),
            ..rig.login_result(kind)
        })
        .await;
        rig.settle().await;
        let waiting = rig.state.borrow().clone();
        assert_ne!(waiting, DeviceState::Expired);

        for _ in 0..5 {
            rig.map(E0, Some(at(-60)), &peers).await;
            rig.settle().await;
            assert_eq!(*rig.state.borrow(), waiting);
            assert_eq!(
                rig.runner.ask(CurrentLogin).await.unwrap().0,
                login_b,
                "an old-key map must not start another rotation"
            );
            assert!(rig.last().withdrawn);
        }

        // The new key's own map restores the device.
        let key_b = ts_keys::NodeKeyPair::new().public;
        rig.status(map_status(
            E0,
            rig.self_node(key_b, Some(at(600))),
            &peers,
            None,
        ))
        .await;
        rig.state(DeviceState::Running).await;
    }

    /// Go commits on a URL-free response (control/controlclient/direct.go:892-899).
    /// A replacement that is already expired must not trigger a chain of new rotations.
    #[tokio::test(start_paused = true)]
    async fn an_expired_replacement_does_not_start_another_rotation() {
        let _clock = test_clock::install(at(0));
        let rig = Rig::with(Setup {
            auth_key: true,
            reauth: Some(true),
            open_commands: true,
            ..Setup::default()
        })
        .await;
        let peers = [row("a", 2, 2)];
        rig.map(E0, Some(at(600)), &peers).await;
        rig.state(DeviceState::Running).await;
        rig.map(E0, Some(at(-60)), &peers).await;
        rig.state(DeviceState::Reauthenticating).await;
        let login_b = rig.runner.ask(CurrentLogin).await.unwrap().0;
        rig.status(Status {
            auth: Some(AuthOutcome {
                login_gen: login_b,
                kind: AuthKind::Succeeded,
            }),
            ..rig.login_result(AuthKind::Succeeded)
        })
        .await;
        rig.map(E0, Some(at(-60)), &peers).await;
        rig.settle().await;
        assert_eq!(*rig.state.borrow(), DeviceState::Reauthenticating);

        let key_b = ts_keys::NodeKeyPair::new().public;
        for _ in 0..2 {
            rig.status(map_status(
                E0,
                rig.self_node(key_b, Some(at(-60))),
                &peers,
                None,
            ))
            .await;
            rig.settle().await;
        }
        rig.state(DeviceState::Expired).await;
        assert_eq!(rig.runner.ask(CurrentLogin).await.unwrap().0, login_b);
    }

    /// A cache without a self node says nothing about the key: nothing is stamped.
    #[tokio::test(start_paused = true)]
    async fn a_cache_with_no_self_node_is_not_stamped() {
        let _clock = test_clock::install(at(0));
        let rig = Rig::with(Setup {
            cache: Some(Box::new(|_| cache_with("selfless", "", PEER))),
            ..Setup::default()
        })
        .await;
        assert!(
            rig.states
                .lock()
                .unwrap()
                .iter()
                .all(|state| !state.withdrawn)
        );
    }

    /// A cached self that is live at start-up arms the timer; it expires with no map, and the
    /// tunnel is withdrawn.
    #[tokio::test(start_paused = true)]
    async fn a_cached_self_that_expires_after_start_up_withdraws() {
        let _clock = test_clock::install(at(0));
        let rig = Rig::with(Setup {
            cache: Some(Box::new(|key| {
                cache_with("later", &self_json(&rfc3339(60), key), PEER)
            })),
            ..Setup::default()
        })
        .await;
        assert_eq!(rig.runner.ask(TimerState).await.unwrap().2, Some(at(70)));
        assert_eq!(rig.blocks().await, 0);
        tokio::time::advance(Duration::from_secs(71)).await;
        rig.settle().await;
        assert_eq!(rig.blocks().await, 1);
        assert!(rig.last().withdrawn);
    }
}

/// A logout withdraws the tunnel whatever the key says, with and without peers.
#[tokio::test]
async fn a_logout_withdraws_the_tunnel_whatever_the_key_says() {
    for hours in [-1, 1] {
        for peers in [vec![], vec![row("a", 2, 2)]] {
            let rig = Rig::start().await;
            let expiry = local_now() + TimeDelta::hours(hours);
            rig.map(E0, Some(expiry), &peers).await;
            rig.settle().await;
            let withdrawn = || rig.states.lock().unwrap().last().unwrap().withdrawn;
            assert_eq!(withdrawn(), hours < 0);
            let _ = rig.runner.ask(Logout).await;
            rig.settle().await;
            assert!(withdrawn(), "the key ends in {hours} h");
        }
    }
}

/// A map held for a lock sync is stamped with the verdict when the sync ends, not when the map
/// arrived: the node is removed while the sync runs, and the released map, whose self node is
/// live, does not lift the withdrawal.
#[tokio::test]
async fn a_held_map_released_after_a_removal_does_not_lift_it() {
    let rig = Rig::with(Setup {
        hanging_lock: true,
        ..Setup::default()
    })
    .await;
    let live = Some(local_now() + TimeDelta::hours(1));
    let peers = [row("a", 2, 2)];
    rig.map(E0, live, &peers).await;
    rig.routes(&[("a", 2)]).await;
    let lock = Some(TkaStatus {
        head: "ahead".into(),
        disabled: false,
    });
    // The held map has a row of its own: it can only appear once the map is released.
    let held_peers = [row("a", 2, 2), row("b", 3, 3)];
    rig.status(map_status(
        E0,
        rig.self_node(rig.own, live),
        &held_peers,
        lock,
    ))
    .await;
    rig.status(rig.removed()).await;
    rig.state(DeviceState::NodeRemoved).await;
    assert!(rig.down("a", 2).await);
    let before = rig.states.lock().unwrap().len();

    // The sync ends without a chain (control did not answer); the held map is released.
    rig.runner.ask(tka_synced_without_a_chain()).await.unwrap();
    rig.settle().await;
    let released = rig.last();
    assert!(rig.states.lock().unwrap().len() > before, "a new snapshot");
    assert!(released.withdrawn, "the release is stamped blocked");
    assert!(
        (released.peers.peers().values()).any(|node| node.stable_id.0 == "b"),
        "the held map's row is in it"
    );
    assert!(rig.down("a", 2).await);
    assert!(rig.held_id(rig.peer("b"), 3).await.key.is_none());
}

/// The end of the first lock sync, which control did not answer.
fn tka_synced_without_a_chain() -> super::TkaSynced {
    super::TkaSynced {
        result: Err(crate::tka_sync::TkaSyncDriverError::Rpc(
            ts_control::TkaSyncError::NetworkError,
        )),
        generation: 0,
    }
}

/// The verdict and the arming of the timer read the clock once. With a clock that moves a second
/// on with every reading, a key that expires this second is live to the verdict; a second reading
/// for the arming would find it expired and leave a live verdict with nothing armed.
#[tokio::test(start_paused = true)]
async fn the_verdict_and_the_arming_read_the_clock_once() {
    let _clock = test_clock::install(at(0));
    let rig = Rig::start().await;
    test_clock::tick(TimeDelta::seconds(1));
    rig.map(E0, Some(at(0)), &[]).await;
    rig.state(DeviceState::Running).await;
    assert_eq!(rig.runner.ask(TimerState).await.unwrap().2, Some(at(10)));
}

/// A replayed self node keeps the deadline its replay found, however long registration takes: the
/// timer is armed from the replay's own verdict, not from a later reading that would find the key
/// expired and arm nothing.
#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn a_replay_deadline_survives_the_time_before_the_runner_starts() {
    let _clock = test_clock::install(at(0));
    test_clock::tick(TimeDelta::seconds(1));
    let rig = Rig::with(Setup {
        cache: Some(Box::new(|key| {
            replay::cache_with("deadline", &replay::self_json(&replay::rfc3339(0), key), "")
        })),
        ..Setup::default()
    })
    .await;
    assert_eq!(rig.runner.ask(TimerState).await.unwrap().2, Some(at(10)));
    tokio::time::advance(Duration::from_secs(11)).await;
    rig.settle().await;
    assert_eq!(rig.blocks().await, 1);
}

/// A recovery map held for its lock sync, discarded by a logout, leaves the tunnel withdrawn, and
/// a map of a fresh key installs no peer before the tunnel runs that key: the withdrawal is the
/// tracker's and the dataplane's, not the held map's.
/// The logout waits for the sync's request timeout, which the paused clock runs out at once.
#[tokio::test(start_paused = true)]
async fn a_held_recovery_discarded_by_a_logout_leaves_the_tunnel_withdrawn_until_the_key_handoff() {
    let rig = Rig::with(Setup {
        hanging_lock: true,
        ..Setup::default()
    })
    .await;
    let live = Some(local_now() + TimeDelta::hours(1));
    let peers = [row("a", 2, 2)];
    rig.map(E0, live, &peers).await;
    rig.routes(&[("a", 2)]).await;
    rig.status(rig.removed()).await;
    rig.state(DeviceState::NodeRemoved).await;

    let lock = Some(TkaStatus {
        head: "ahead".into(),
        disabled: false,
    });
    rig.status(map_status(E0, rig.self_node(rig.own, live), &peers, lock))
        .await;
    let _ = rig.runner.ask(Logout).await;
    rig.settle().await;
    assert!(rig.last().withdrawn, "the held recovery was dropped");
    assert_ne!(*rig.state.borrow(), DeviceState::Running);
    let (epoch, ..) = rig.runner.ask(TimerState).await.unwrap();

    // The fresh key's map is accepted; the tunnel's key handoff waits behind a stalled DERP step.
    let fresh = Arc::new(NodeKeyPair::new());
    let (unpark, parked) = tokio::sync::oneshot::channel();
    rig.multiderp.tell(ParkDerp(parked)).await.unwrap();
    let status = Status {
        persist: Some(persist(&fresh)),
        ..map_status(
            epoch,
            rig.self_node(fresh.public, live),
            &[row("a", 2, 2)],
            None,
        )
    };
    let runner = rig.runner.clone();
    let delivered = tokio::spawn(async move { runner.ask(status).await });
    // The fresh map's own publication: a snapshot that names the fresh key.
    tokio::time::timeout(Duration::from_secs(5), async {
        while !(rig.states.lock().unwrap().iter()).any(|s| s.self_key == Some(fresh.public)) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the fresh map is published");
    rig.settle_bus().await;
    assert!(!rig.last().withdrawn);
    assert_eq!(rig.last().self_key, Some(fresh.public));
    assert_eq!(rig.dataplane.ask(TunnelKey).await.unwrap(), Some(rig.own));
    assert!(
        rig.held("a", 2).await.key.is_none(),
        "no peer before the key"
    );

    unpark.send(()).unwrap();
    delivered.await.unwrap().unwrap();
    rig.routes(&[("a", 2)]).await;
    assert!(rig.up("a", 2, 2).await, "recovered at the tunnel step");
    // The hold of the dropped map does not keep the state of the fresh one back.
    rig.state(DeviceState::Running).await;
}

/// A snapshot that waits behind a stalled dataplane is judged when it is applied, on control's
/// clock as the tracker measured it. A key freed by a removal, expiring at 125 s: a correction of
/// +120 s at 1 s puts control's time at 126 s when the snapshot is applied at 6 s, so the claim is
/// refused; and when a correction backwards then makes the key live, the refused row claims again
/// with no change of its own.
#[tokio::test(start_paused = true)]
async fn a_queued_claim_is_judged_at_apply_time_and_claims_again_after_a_backward_correction() {
    let _clock = test_clock::install(at(0));
    let rig = Rig::start().await;
    let b_row = Node {
        node_key_expiry: Some(at(125)),
        ..row("b", 3, 7)
    };
    rig.map(E0, Some(at(100_000)), &[row("a", 2, 7)]).await;
    assert!(rig.held("a", 2).await.key.is_some());

    let (unpark, parked) = tokio::sync::oneshot::channel();
    rig.dataplane.tell(Park(parked)).await.unwrap();
    // A is removed and B takes its key: the snapshot is in the dataplane's mailbox, behind the park,
    // before the clock and the offset move.
    rig.map(E0, Some(at(100_000)), std::slice::from_ref(&b_row))
        .await;
    rig.settle_bus().await;
    let b = rig.peer("b");

    tokio::time::advance(Duration::from_secs(1)).await;
    rig.correct_clock(120).await;
    tokio::time::advance(Duration::from_secs(5)).await;
    unpark.send(()).unwrap();
    assert!(
        rig.held_id(b, 3).await.key.is_none(),
        "refused at 6 s, control at 126 s"
    );

    tokio::time::advance(Duration::from_secs(1)).await;
    rig.correct_clock(-120).await;
    // The dataplane hears of the correction from the cell and judges its refused row again.
    tokio::time::timeout(Duration::from_secs(5), async {
        while rig.held_id(b, 3).await.key.is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("claimed once it is live");
}

/// The loser of a contested key claims it through the winner's removal with no upsert of its own,
/// and is judged at apply time like any claim: refused under a correction of +120 s, claiming
/// again once a correction backwards makes its key live.
#[tokio::test(start_paused = true)]
async fn a_contested_loser_claims_through_the_winners_removal_under_a_correction() {
    let _clock = test_clock::install(at(0));
    let rig = Rig::start().await;
    let b_row = Node {
        node_key_expiry: Some(at(125)),
        ..row("b", 2, 7)
    };
    rig.map(E0, Some(at(100_000)), &[row("a", 3, 7), b_row.clone()])
        .await;
    assert!(rig.held("a", 3).await.key.is_some());
    let b = rig.peer("b");
    assert!(rig.held_id(b, 2).await.key.is_none(), "B lost the key");

    let (unpark, parked) = tokio::sync::oneshot::channel();
    rig.dataplane.tell(Park(parked)).await.unwrap();
    // A is removed; B's row is unchanged, so the snapshot has no upsert for it.
    rig.map(E0, Some(at(100_000)), std::slice::from_ref(&b_row))
        .await;
    rig.settle_bus().await;

    tokio::time::advance(Duration::from_secs(1)).await;
    rig.correct_clock(120).await;
    tokio::time::advance(Duration::from_secs(5)).await;
    unpark.send(()).unwrap();
    assert!(
        rig.held_id(b, 2).await.key.is_none(),
        "refused at 6 s, control at 126 s"
    );

    tokio::time::advance(Duration::from_secs(1)).await;
    rig.correct_clock(-120).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while rig.held_id(b, 2).await.key.is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("claimed once it is live");
}

/// The other direction: a correction of -120 s at 1 s keeps the claim live when the snapshot is
/// applied at 126 s, past the key's 125 s on the local clock alone.
#[tokio::test(start_paused = true)]
async fn a_queued_claim_is_admitted_when_control_is_behind() {
    let _clock = test_clock::install(at(0));
    let rig = Rig::start().await;
    let b_row = Node {
        node_key_expiry: Some(at(125)),
        ..row("b", 3, 7)
    };
    rig.map(E0, Some(at(100_000)), &[row("a", 2, 7)]).await;
    let (unpark, parked) = tokio::sync::oneshot::channel();
    rig.dataplane.tell(Park(parked)).await.unwrap();
    rig.map(E0, Some(at(100_000)), std::slice::from_ref(&b_row))
        .await;
    rig.settle_bus().await;
    let b = rig.peer("b");

    tokio::time::advance(Duration::from_secs(1)).await;
    rig.correct_clock(-120).await;
    tokio::time::advance(Duration::from_secs(125)).await;
    unpark.send(()).unwrap();
    assert!(rig.held_id(b, 3).await.key.is_some(), "control is at 6 s");
}

/// The timer's sleeping task holds a weak reference to the runner; a stopped runner takes the
/// task with it instead of leaving it asleep until the key expires. The references left once the
/// runner has stopped are the same with a timer armed as without.
#[tokio::test(start_paused = true)]
async fn a_stopped_runner_takes_its_timer_task_with_it() {
    async fn weak_after_stop(arm: bool) -> usize {
        let _clock = test_clock::install(at(0));
        let rig = Rig::start().await;
        if arm {
            rig.map(E0, Some(at(100_000)), &[]).await;
            assert!(rig.runner.ask(TimerState).await.unwrap().2.is_some());
        }
        rig.runner.stop_gracefully().await.unwrap();
        rig.runner.wait_for_shutdown().await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        rig.runner.weak_count()
    }
    assert_eq!(weak_after_stop(true).await, weak_after_stop(false).await);
}

/// Registration held while a replayed self key runs out.
#[cfg(unix)]
mod held {
    use super::replay::{PEER, cache_with, rfc3339, self_json};
    use super::*;

    /// A replayed self key that is live at start-up and expires while registration is still
    /// waiting withdraws the cached peers then, not when registration finishes.
    #[tokio::test(start_paused = true)]
    async fn a_replayed_self_that_expires_while_registration_waits_withdraws() {
        let _clock = test_clock::install(at(0));
        let (_release, hold) = tokio::sync::oneshot::channel();
        let rig = held_rig("held", hold).await;
        assert!(!rig.last().withdrawn);
        assert_eq!(rig.blocks().await, 0);
        tokio::time::advance(Duration::from_secs(71)).await;
        rig.settle().await;
        assert_eq!(rig.blocks().await, 1);
        assert!(rig.last().withdrawn);
        assert!(rig.down("p", 2).await);
    }

    /// Registration that ends after the deadline has already withdrawn the tunnel adds no second
    /// block, and the runner still takes the self node's verdict.
    #[tokio::test(start_paused = true)]
    async fn a_registration_that_ends_after_the_deadline_adds_no_second_block() {
        let _clock = test_clock::install(at(0));
        let (release, hold) = tokio::sync::oneshot::channel();
        let rig = held_rig("late", hold).await;
        tokio::time::advance(Duration::from_secs(71)).await;
        rig.settle().await;
        assert_eq!(rig.blocks().await, 1);
        release.send(true).unwrap();
        rig.registered().await;
        rig.settle().await;
        assert_eq!(rig.blocks().await, 1, "no second block");
        assert_eq!(*rig.state.borrow(), DeviceState::Expired);
        assert!(rig.last().withdrawn);
    }

    /// A start-up that fails leaves nothing behind: the deadline passing afterwards publishes nothing.
    #[tokio::test(start_paused = true)]
    async fn a_failed_start_up_ends_the_replay_deadline() {
        let _clock = test_clock::install(at(0));
        let (release, hold) = tokio::sync::oneshot::channel();
        let rig = held_rig("failed", hold).await;
        release.send(false).unwrap();
        rig.runner.wait_for_shutdown().await;
        tokio::time::advance(Duration::from_secs(71)).await;
        rig.settle().await;
        assert_eq!(rig.blocks().await, 0);
        assert!(!rig.last().withdrawn);
    }

    /// A start-up that succeeds before the deadline hands it to the runner's own timer: one block.
    #[tokio::test(start_paused = true)]
    async fn a_started_runner_takes_over_the_replay_deadline() {
        let _clock = test_clock::install(at(0));
        let (release, hold) = tokio::sync::oneshot::channel();
        let rig = held_rig("started", hold).await;
        release.send(true).unwrap();
        rig.registered().await;
        tokio::time::advance(Duration::from_secs(71)).await;
        rig.settle().await;
        assert_eq!(rig.blocks().await, 1);
        assert!(rig.last().withdrawn);
    }

    /// The wall clock decides: a monotonic sleep that ends while the wall clock has stepped back
    /// publishes nothing, and the block comes when the wall clock reaches the deadline.
    #[tokio::test(start_paused = true)]
    async fn a_wall_clock_step_back_moves_the_replay_deadline() {
        let _clock = test_clock::install(at(0));
        let (_release, hold) = tokio::sync::oneshot::channel();
        let rig = held_rig("stepped", hold).await;
        let _stepped = test_clock::install(at(-50));
        tokio::time::advance(Duration::from_secs(71)).await;
        rig.settle().await;
        assert_eq!(rig.blocks().await, 0, "the wall clock is at 21 s of 70");
        tokio::time::advance(Duration::from_secs(50)).await;
        rig.settle().await;
        assert_eq!(rig.blocks().await, 1);
        assert!(rig.last().withdrawn);
    }

    /// The start-up block is not lifted by the wall clock: after it, a clock stepped back before
    /// registration ends leaves the verdict `Expired`, with no second block.
    #[tokio::test(start_paused = true)]
    async fn a_wall_clock_step_back_after_the_start_up_block_keeps_it() {
        let _clock = test_clock::install(at(0));
        let (release, hold) = tokio::sync::oneshot::channel();
        let rig = held_rig("rolled", hold).await;
        tokio::time::advance(Duration::from_secs(71)).await;
        rig.settle().await;
        assert_eq!(rig.blocks().await, 1);
        let _stepped = test_clock::install(at(-500));
        release.send(true).unwrap();
        rig.registered().await;
        rig.settle().await;
        assert_eq!(*rig.state.borrow(), DeviceState::Expired);
        assert_eq!(rig.blocks().await, 1, "no second block");
        assert!(rig.last().withdrawn);
    }

    /// Registration released in the instant the deadline elapses does not win: the node is never
    /// running, and the block is published once.
    #[tokio::test(start_paused = true)]
    async fn registration_ready_with_the_deadline_is_never_running() {
        let _clock = test_clock::install(at(0));
        let (release, hold) = tokio::sync::oneshot::channel();
        crate::backend::PUBLISHED.with_borrow_mut(Vec::clear);
        let rig = held_rig("tied", hold).await;
        release.send(true).unwrap();
        tokio::time::advance(Duration::from_secs(71)).await;
        rig.registered().await;
        rig.settle().await;
        assert_eq!(rig.blocks().await, 1);
        assert_eq!(*rig.state.borrow(), DeviceState::Expired);
        // The log sees the backend's writes: the final state is in it.
        assert!(published().contains(&DeviceState::Expired));
        assert!(!published().contains(&DeviceState::Running));
    }

    /// Registration that ends after the wall clock stepped past the deadline, while the monotonic
    /// wait still runs, wins the race: the deadline check on that branch alone blocks, so the
    /// node never shows as running, and the block is published once.
    #[tokio::test(start_paused = true)]
    async fn registration_winning_after_a_forward_wall_step_is_never_running() {
        let _clock = test_clock::install(at(0));
        let (release, hold) = tokio::sync::oneshot::channel();
        crate::backend::PUBLISHED.with_borrow_mut(Vec::clear);
        let rig = held_rig("forward", hold).await;
        // The wall clock is past the deadline; tokio's clock, which the wait sleeps on, is not.
        let _stepped = test_clock::install(at(100));
        release.send(true).unwrap();
        rig.registered().await;
        rig.settle().await;
        assert_eq!(rig.blocks().await, 1);
        assert_eq!(*rig.state.borrow(), DeviceState::Expired);
        // The log sees the backend's writes: the final state is in it.
        assert!(published().contains(&DeviceState::Expired));
        assert!(!published().contains(&DeviceState::Running));
    }

    /// Every state the backend wrote on this thread, including one a later write replaced before
    /// any receiver polled the cell.
    fn published() -> Vec<DeviceState> {
        crate::backend::PUBLISHED.with_borrow(Clone::clone)
    }

    /// A rig whose registration is held, with a cached self expiring in 60 s and its peer replayed.
    async fn held_rig(label: &'static str, hold: tokio::sync::oneshot::Receiver<bool>) -> Rig {
        let (entered, ready) = tokio::sync::oneshot::channel();
        let rig = Rig::with(Setup {
            cache: Some(Box::new(move |key| {
                cache_with(label, &self_json(&rfc3339(60), key), PEER)
            })),
            hold: Some((hold, entered)),
            ..Setup::default()
        })
        .await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while rig.states.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the cache is replayed");
        // Registration waits on the hold: the start-up deadline is armed by now.
        ready.await.expect("registration is entered");
        rig.settle().await;
        rig
    }
}

/// An expiry too far out for the timer's slack has no timer, and does not panic.
#[test]
fn an_unrepresentable_expiry_has_no_deadline() {
    let node = |expiry| {
        Arc::new(Node {
            node_key_expiry: Some(expiry),
            ..row("a", 2, 2)
        })
    };
    let now = at(0);
    let far = chrono::DateTime::<chrono::Utc>::MAX_UTC;
    assert!(super::expiry_deadline(node(far), now).is_none());
    assert!(super::expiry_deadline(node(at(60)), now).is_some());
}

/// Both paths publish Expired once. Verified disablement must reconsider it
/// without a second wake or a map (Go ipn/ipnlocal/local.go:1995-2002,2106-2107).
#[tokio::test(start_paused = true)]
async fn unlock_after_expiry_wake_starts_login_without_a_map() {
    unlock_after_expiry(false).await;
}

#[tokio::test(start_paused = true)]
async fn unlock_after_omitted_self_expiry_needs_no_second_wake() {
    unlock_after_expiry(true).await;
}

/// The authority of a verified Tailnet Lock chain.
fn lock_authority() -> Arc<ts_tka::Authority> {
    use ed25519_dalek::SigningKey;

    let signer = SigningKey::from_bytes(&[7u8; 32]);
    let key = ts_tka::AumKey {
        kind: ts_tka::KeyKind::Ed25519,
        votes: 1,
        public: signer.verifying_key().to_bytes().to_vec(),
        meta: Vec::new(),
    };
    let mut genesis = ts_tka::Aum::new_genesis_checkpoint(vec![key], vec![vec![0x11; 32]])
        .expect("a genesis checkpoint");
    genesis.sign(&signer);
    let oldest = genesis.hash();
    let store = ts_tka::MemAumStore::from_aums([genesis]);
    let blob = crate::tka_sync::encode_chain(&store, oldest).expect("encode");
    crate::tka_sync::synced_from_encoded_chain(&blob)
        .expect("verified chain")
        .authority
}

/// The program can switch the lock off while a refusal of the login is on its way to the runner. The
/// client tries again then, so a wait must not end with that old answer. If control asks for a
/// signature, the refusal does not depend on the lock of this node.
#[tokio::test]
async fn a_refusal_from_before_the_lock_went_is_dropped() {
    use ts_control::{TAILNET_LOCK_DEMAND, TAILNET_LOCK_REFUSAL};

    for (locked, reason, shown) in [
        (true, TAILNET_LOCK_REFUSAL, true),
        (false, TAILNET_LOCK_REFUSAL, false),
        (false, TAILNET_LOCK_DEMAND, true),
    ] {
        let (_registering, hold) = tokio::sync::oneshot::channel();
        let rig = Rig::with(Setup {
            hold: Some((hold, tokio::sync::oneshot::channel().0)),
            ..Setup::default()
        })
        .await;
        let lock = locked.then(lock_authority);
        rig.runner.ask(SetTkaAuthority(lock)).await.unwrap();
        rig.status(rig.login_result(AuthKind::Rejected(reason.into())))
            .await;
        rig.settle().await;
        let want = match shown {
            true => DeviceState::Failed(crate::RegistrationError::TailnetLocked),
            false => DeviceState::Connecting,
        };
        assert_eq!(*rig.state.borrow(), want, "{locked} {reason}");
    }
}

/// The same with the real call: a wait that starts after it does not end with the late refusal, but
/// with the login that follows.
#[cfg(unix)]
#[tokio::test]
async fn a_wait_after_the_lock_went_ends_with_the_next_login() {
    let (_registering, hold) = tokio::sync::oneshot::channel();
    let rig = Rig::with(Setup {
        hold: Some((hold, tokio::sync::oneshot::channel().0)),
        damaged_lock: Some("late-refusal"),
        ..Setup::default()
    })
    .await;
    let refusal = || rig.login_result(AuthKind::Rejected(ts_control::TAILNET_LOCK_REFUSAL.into()));
    let locked = crate::RegistrationError::TailnetLocked;
    rig.status(refusal()).await;
    assert_eq!(*rig.state.borrow(), DeviceState::Failed(locked));

    rig.runner.ask(super::TkaForceLocalDisable).await.unwrap();
    let wait = crate::device_state::wait_for_running(rig.state.clone(), None);
    let mut wait = std::pin::pin!(wait);
    rig.status(refusal()).await;
    let now = futures::poll!(&mut wait);
    assert!(now.is_pending(), "{now:?}");
    rig.status(rig.login_result(AuthKind::Succeeded)).await;
    rig.map(E0, None, &[]).await;
    let end = tokio::time::timeout(Duration::from_secs(20), wait).await;
    assert_eq!(end.unwrap(), Ok(()));
}

async fn unlock_after_expiry(omitted_self: bool) {
    let _clock = test_clock::install(at(0));
    let rig = Rig::with(Setup {
        auth_key: true,
        reauth: Some(true),
        open_commands: true,
        ..Setup::default()
    })
    .await;

    let me = Arc::new(rig.self_node(rig.own, Some(at(60))));
    rig.status(map_status(E0, me.clone(), &[], None)).await;
    rig.state(DeviceState::Running).await;
    assert_eq!(rig.runner.ask(TimerState).await.unwrap().2, Some(at(70)));

    // Enforce a verified Tailnet Lock authority on the runner.
    rig.runner
        .ask(SetTkaAuthority(Some(lock_authority())))
        .await
        .unwrap();

    assert!(matches!(
        rig.runner.ask(interactive()).await,
        Err(kameo::error::SendError::HandlerError(
            super::LoginError::TailnetLocked
        ))
    ));

    let _stepped = omitted_self.then(|| test_clock::install(at(100)));
    if omitted_self {
        let mut continuing = map_status(E0, me, &[], None);
        if let Some(ref mut map) = continuing.map
            && let MapChange::Rebuild { ref mut open, .. } = map.change
        {
            *open = SessionOpen::Continuing;
        }
        rig.status(continuing).await;
    } else {
        tokio::time::advance(Duration::from_secs(71)).await;
    }
    rig.state(DeviceState::Expired).await;
    assert_eq!(rig.blocks().await, 1, "expired map blocks at once");
    assert_eq!(rig.runner.ask(TimerState).await.unwrap().2, None);
    assert_eq!(rig.runner.ask(CurrentLogin).await.unwrap().0, rig.login);
    // Go control/controlclient/direct.go:653,667-674. Even default flags
    // would rotate a known-expired key, so the lock must veto them too.
    assert!(matches!(
        rig.runner
            .ask(super::Login {
                flags: ts_control::LoginFlags::default(),
                resume: false,
            })
            .await,
        Err(kameo::error::SendError::HandlerError(
            super::LoginError::TailnetLocked
        ))
    ));
    rig.runner.ask(SetTkaAuthority(None)).await.unwrap();
    rig.state(DeviceState::Reauthenticating).await;
    assert_eq!(
        rig.blocks().await,
        1,
        "already-blocked backend must not publish a second Block"
    );
}

/// A hostname and routes set through the runner's mailbox while the first registration dials are in
/// the request that goes out when the connection is made (Go stores them in `Direct` and `doLogin`
/// reads them, `control/controlclient/auto.go:681-705`, `direct.go:651`).
#[tokio::test]
async fn a_setting_made_while_the_node_registers_is_in_the_next_request() {
    use tokio::io::AsyncReadExt as _;

    let (control, taken) = tokio::io::duplex(64 * 1024);
    let (connected, connect) = tokio::sync::oneshot::channel::<()>();
    let first = std::sync::Mutex::new(Some((taken, connect)));
    let (_hold, held) = tokio::sync::oneshot::channel();
    let rig = Rig::with(Setup {
        connect: Some(Box::new(move || {
            let first = first.lock().unwrap().take();
            Box::pin(async move {
                let Some((stream, connect)) = first else {
                    return std::future::pending().await;
                };
                connect.await.unwrap();
                stream
            })
        })),
        hold: Some((held, tokio::sync::oneshot::channel().0)),
        ..Setup::default()
    })
    .await;
    rig.runner
        .ask(SetHostname {
            hostname: "renamed-while-registering".into(),
        })
        .await
        .unwrap();
    rig.runner
        .ask(SetAdvertiseRoutes {
            routes: vec!["198.51.100.0/24".parse().unwrap()],
        })
        .await
        .unwrap();
    connected.send(()).unwrap();

    // The request's JSON goes out as it is, in the data of an HTTP/2 stream.
    let mut control = control;
    let mut sent = Vec::new();
    let both = async {
        loop {
            assert_ne!(control.read_buf(&mut sent).await.unwrap(), 0);
            let text = String::from_utf8_lossy(&sent);
            if text.contains("renamed-while-registering") && text.contains("198.51.100.0/24") {
                break;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), both)
        .await
        .expect("the registration carries the hostname and the routes");
}

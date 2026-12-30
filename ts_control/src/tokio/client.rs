use alloc::{collections::BTreeMap, sync::Arc};
use core::{
    pin::Pin,
    task::{Context, Poll},
};

use futures_util::{
    Stream, StreamExt,
    future::BoxFuture,
    stream::{BoxStream, FuturesUnordered},
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinSet,
};
use tokio_stream::wrappers::WatchStream;
use ts_control_serde::MapResponse;
use ts_http_util::{BytesBody, Http2};
use url::Url;

use crate::{
    ClientVersion, ControlDialer, DialPlan, Error, RateLimitError,
    control_dialer::ControlKeyCache,
    map_request_builder::MapRequestBuilder,
    tokio::{
        fold::MapSessionFold,
        map_stream::{
            MapFrame, MapStreamError, StateUpdate, for_trace, map_stream_with_watchdog,
            send_map_request,
        },
        map_watchdog::{MapPollState, MapPollWatchdog, PollPhase, set_connected},
        netmap_cache::NetmapCache,
        netmap_cache_writer::NetmapCacheWriter,
        ping::{PingDedupe, handle_ping},
        register::{
            LoginAnswer, RegistrationError, TAILNET_LOCK_DEMAND, TAILNET_LOCK_REFUSAL,
            register_login, register_once,
        },
        status::{
            AuthFailure, AuthKind, AuthOutcome, CONSENT_URL_QUEUE, ControlTimeSample, Epoch,
            FoldCursor, LoginGen, MapChange, MapUpdate, Outbox, Persist, STATUS_CHANNEL, SessionId,
            SessionOpen, Sideband, Status, StatusError, StatusReceiver, StatusSource,
        },
    },
};

/// The owned, run-loop-local mirror of the node's state that changes at runtime (its `NetInfo`,
/// endpoints, routes and hostname), carried across every map request the way Go's
/// `control/controlclient.Direct` keeps `netinfo`, `endpoints` and `hostinfo`.
///
/// Go keeps one persistent `c.netinfo`, mutates it incrementally (`SetNetInfo`), and attaches its
/// **whole** clone to every register/map request (`hostInfoLocked`: `hi.NetInfo = c.netinfo.Clone()`).
/// The fork instead builds a fresh `MapRequestBuilder` per command, so without a carried mirror each
/// request would carry only the one NetInfo facet that command knows about — and because every
/// `NetInfo` field is `skip_serializing_if = "Option::is_none"`, an omitted field is wire-absent and
/// decodes to its zero value at control. A `SetEndpoints` request carrying only `working_udp` would
/// therefore arrive with `PreferredDERP` absent → 0, transiently nulling the home region control had
/// stored. Carrying the full set on every request (this struct) is the only correct, Go-faithful
/// shape. Owned (not a borrowed `NetInfo<'a>`) so it can outlive a single `run_once` and survive
/// reconnects, exactly as `c.netinfo` survives Go's poll restarts.
///
/// All-`None` (the initial state, before any signal) applies nothing to the builder, so a node that
/// has not yet learned anything sends no `NetInfo` at all — byte-identical to the prior behavior.
///
/// The last advertised endpoints ride along for the same reason, although they are not part of
/// `NetInfo`: Go attaches `c.endpoints` to every map request too
/// (`control/controlclient/direct.go:1048-1104`).
///
/// So do the routes and hostname set at runtime. Control replaces a node's Hostinfo wholesale with
/// each non-streaming update, so a request that rebuilt them from the start-up `config` would revert
/// a runtime `SetRoutableIPs` or `SetHostname` at control. Go builds every request's Hostinfo from
/// one current `c.hostinfo` (`hostInfoLocked`, `control/controlclient/direct.go:575-579`), which
/// `SetHostinfo` replaces (`direct.go:441-457`). That includes the register request sent on every
/// reconnect (`doLogin`, `direct.go:644`).
#[derive(Debug, Clone, Default)]
pub(super) struct CarriedNodeState {
    /// Smoothed home DERP region (Go `NetInfo.PreferredDERP`), set by `SetDerpHomeRegion`.
    preferred_derp: Option<ts_derp::RegionId>,
    /// Per-region DERP latency map (Go `NetInfo.DERPLatency`), set by `SetDerpHomeRegion`.
    derp_latency: Option<BTreeMap<String, f64>>,
    /// Whether UDP works (a STUN reflexive was learned) — Go `NetInfo.WorkingUDP`. Set by
    /// `SetEndpoints` from the advertised endpoint set.
    working_udp: Option<bool>,
    /// Whether the NAT maps the socket to different reflexive addr:ports per destination (symmetric
    /// NAT) — Go `NetInfo.MappingVariesByDestIP`. Set by `SetEndpoints`.
    mapping_varies_by_dest_ip: Option<bool>,
    /// The port-mapping facets (Go `NetInfo.UPnP`/`PMP`/`PCP`/`HavePortMap`), set by
    /// `SetEndpoints` when the runtime runs a port mapper. `None` (no port mapper) sends none of
    /// them, like Go without a portmapper.
    port_map: Option<crate::PortMapFacets>,
    /// What the last netcheck report said about IPv6 (Go `NetInfo.WorkingIPv6`/`OSHasIPv6`), set by
    /// `set_ipv6`.
    ipv6: Option<crate::Ipv6Facts>,
    /// Whether a ping got an answer in the last netcheck report (Go `NetInfo.WorkingICMPv4`), set by
    /// `set_working_icmpv4`.
    working_icmpv4: Option<bool>,
    /// Which Linux firewall the node uses and why (Go `NetInfo.FirewallMode`), set by
    /// `set_firewall_mode`. Empty (nothing sent) until the node manages one.
    firewall_mode: &'static str,
    /// The endpoints from the last `SetEndpoints` (Go `MapRequest.Endpoints`/`EndpointTypes`),
    /// empty until the first one. Control treats a map request with `OmitPeers`, without `Stream`
    /// and without `ReadOnly` as an endpoint update (tailcfg `MapRequest.OmitPeers`), so such a
    /// request without them clears the node's endpoints. A peer that starts from a fresh netmap
    /// then has no candidate to ping, and Go sends a `CallMeMaybe` only after a ping
    /// (`wgengine/magicsock/endpoint.go:1446-1462`), so it cannot start a direct path to us.
    endpoints: Vec<ts_control_serde::Endpoint>,
    /// The routes from the last `SetRoutableIPs` (Go `Hostinfo.RoutableIPs`). `None` until the
    /// first one, which sends `config.advertised_routes()`; `Some` of an empty list withdraws them
    /// all.
    routes: Option<Vec<ipnet::IpNet>>,
    /// The hostname from the last `SetHostname` (Go `Hostinfo.Hostname`). `None` until the first
    /// one, which sends `config.hostname`.
    hostname: Option<String>,
    /// The last `IngressEnabled` value pushed through `ControlHandle::set_ingress_enabled`
    /// (seeded from `config.ingress_active` when the loop starts). Used only to deduplicate
    /// `set_ingress_enabled` notifications; the live `config.ingress_active` atomic remains the
    /// single source of truth read into every register and map request (Go
    /// `ipn/ipnlocal/serve.go:1893-1913`).
    ingress_enabled_pushed: bool,
    /// Whether this node advertises `Hostinfo.PeerRelay` (`None` until a live update overrides
    /// `config.relay_server_port.is_some()`).
    peer_relay: Option<bool>,
    /// The ID of the exit node from the last `set_exit_node_id`, empty for none (Go
    /// `Hostinfo.ExitNodeID`). `None` until the first one, which sends the one in the config.
    exit_node_id: Option<String>,
    /// Whether the host refused the node's last network settings, set by `set_router_unhealthy`.
    router_unhealthy: bool,
}

impl CarriedNodeState {
    /// Record the endpoints and the NAT facets that come with them. Both ride on every later
    /// request, including those after a reconnect, so endpoints whose own request was lost are
    /// sent again. Returns whether anything changed.
    fn set_endpoints(
        &mut self,
        endpoints: Vec<ts_control_serde::Endpoint>,
        stun: crate::StunFacts,
        port_map: Option<crate::PortMapFacets>,
    ) -> bool {
        let changed = self.endpoints != endpoints
            || self.working_udp != Some(stun.working_udp)
            || self.mapping_varies_by_dest_ip != Some(stun.mapping_varies)
            || self.port_map != port_map;
        self.working_udp = Some(stun.working_udp);
        self.mapping_varies_by_dest_ip = Some(stun.mapping_varies);
        self.port_map = port_map;
        self.endpoints = endpoints;
        changed
    }

    /// Record the home DERP region and the per-region latencies. Returns whether the home region
    /// changed — ignoring latency jitter, matching Go `NetInfo.BasicallyEqual`
    /// (`tailcfg/tailcfg.go:1224-1245`, `wgengine/magicsock/magicsock.go:1110`).
    fn set_home_region(&mut self, id: ts_derp::RegionId, latencies: BTreeMap<String, f64>) -> bool {
        let changed = self.preferred_derp != Some(id);
        self.preferred_derp = Some(id);
        self.derp_latency = Some(latencies);
        changed
    }

    /// Record the routable IP prefixes. Returns whether they changed.
    fn set_routes(&mut self, routes: Vec<ipnet::IpNet>) -> bool {
        let changed = self.routes.as_ref() != Some(&routes);
        self.routes = Some(routes);
        changed
    }

    /// Record the hostname. Returns whether it changed.
    fn set_hostname(&mut self, hostname: String) -> bool {
        let changed = self.hostname.as_ref() != Some(&hostname);
        self.hostname = Some(hostname);
        changed
    }

    /// Record the last pushed `Hostinfo.IngressEnabled` value for dedup. `prev_live` is the
    /// live `config.ingress_active` value before this call, so an external atomic mutation (such
    /// as plain `FunnelManager::advertise`) is never hidden by a stale pushed value.
    fn note_ingress_pushed(&mut self, prev_live: bool, enabled: bool) -> bool {
        let changed = prev_live != enabled || self.ingress_enabled_pushed != enabled;
        self.ingress_enabled_pushed = enabled;
        changed
    }

    /// Record whether `Hostinfo.PeerRelay` is advertised. Returns whether it changed.
    fn set_peer_relay(&mut self, enabled: bool) -> bool {
        let changed = self.peer_relay != Some(enabled);
        self.peer_relay = Some(enabled);
        changed
    }

    /// The ID of the exit node this node uses, empty for none.
    pub(super) fn current_exit_node_id<'a>(&'a self, config: &'a crate::Config) -> &'a str {
        match &self.exit_node_id {
            Some(id) => id,
            None => config.exit_node_id(),
        }
    }

    /// Whether this node advertises `Hostinfo.PeerRelay`: the last live update when set, else
    /// `config.relay_server_port.is_some()` (Go `ipn/ipnlocal/local.go:7102-7103`).
    pub(super) fn current_peer_relay(&self, config: &crate::Config) -> bool {
        self.peer_relay
            .unwrap_or(config.relay_server_port.is_some())
    }

    /// Set the node's current routes, hostname, and Funnel ingress state on a [`MapRequestBuilder`]:
    /// the runtime ones when set, else the start-up ones from `config`. Then [`apply`](Self::apply)
    /// the rest. Every map request is built through here, so none of them reverts a runtime change
    /// at control.
    fn apply_hostinfo<'a>(
        &'a self,
        builder: MapRequestBuilder<'a>,
        config: &'a crate::Config,
    ) -> MapRequestBuilder<'a> {
        let mut builder = builder.routable_ips(self.current_routes(config));
        if let Some(hostname) = self.current_hostname(config) {
            builder = builder.hostname(hostname);
        }
        let ingress_enabled = self.current_ingress_enabled(config);
        builder = builder
            .wire_ingress(config.wire_ingress && !ingress_enabled)
            .ingress_enabled(ingress_enabled)
            .peer_relay(self.current_peer_relay(config))
            .exit_node_id(self.current_exit_node_id(config));
        self.apply(builder)
    }

    /// Whether a Funnel ingress listener is currently live: always reads the live
    /// `config.ingress_active` atomic so callers that only flip the atomic (e.g. plain
    /// `FunnelManager::advertise`) are never shadowed.
    pub(super) fn current_ingress_enabled(&self, config: &crate::Config) -> bool {
        config
            .ingress_active
            .load(core::sync::atomic::Ordering::Relaxed)
    }

    /// The node's current routes: those from the last `SetRoutableIPs`, else the start-up ones.
    pub(super) fn current_routes(&self, config: &crate::Config) -> Vec<ipnet::IpNet> {
        match &self.routes {
            Some(routes) => routes.clone(),
            None => config.advertised_routes(),
        }
    }

    /// The node's current hostname: the one from the last `SetHostname`, else the start-up one.
    pub(super) fn current_hostname<'a>(&'a self, config: &'a crate::Config) -> Option<&'a str> {
        self.hostname.as_deref().or(config.hostname.as_deref())
    }

    /// The carried NetInfo, exactly as [`apply`](Self::apply) sets it on a map request; `None`
    /// before any facet is known. A register request carries it too (Go `doLogin` sends
    /// `hostInfoLocked()`, which sets `hi.NetInfo = c.netinfo.Clone()`,
    /// `control/controlclient/direct.go:577-580,651`).
    pub(super) fn net_info(&self) -> Option<ts_control_serde::NetInfo<'_>> {
        self.apply(MapRequestBuilder::empty())
            .build()
            .host_info
            .and_then(|host_info| host_info.net_info)
    }

    /// Apply the carried NetInfo and endpoints to a [`MapRequestBuilder`], setting only the `Some`
    /// facets. An all-`None` carried state with no endpoints is a no-op (leaves
    /// `host_info.net_info == None`, wire-identical to sending no NetInfo). Called on EVERY map
    /// request so NetInfo and endpoints are always whole, never partial.
    fn apply<'a>(&'a self, mut builder: MapRequestBuilder<'a>) -> MapRequestBuilder<'a> {
        if let Some(derp) = self.preferred_derp {
            builder = builder.preferred_derp(derp);
        }
        if let Some(latencies) = &self.derp_latency {
            builder = builder.derp_latencies(latencies.iter().map(|(k, v)| (k.as_str(), *v)));
        }
        if let Some(working_udp) = self.working_udp {
            builder = builder.working_udp(working_udp);
        }
        if let Some(varies) = self.mapping_varies_by_dest_ip {
            builder = builder.mapping_varies_by_dest_ip(varies);
        }
        if let Some(pm) = self.port_map {
            if let Some(v) = pm.upnp {
                builder = builder.upnp(v);
            }
            if let Some(v) = pm.pmp {
                builder = builder.pmp(v);
            }
            if let Some(v) = pm.pcp {
                builder = builder.pcp(v);
            }
            // Go's `HavePortMap` is `omitzero`: false is never on the wire.
            if pm.have_port_map {
                builder = builder.have_port_map(true);
            }
        }
        if let Some(ipv6) = self.ipv6 {
            builder = builder.os_has_ipv6(ipv6.os_has);
            if let Some(v) = ipv6.working {
                builder = builder.working_ipv6(v);
            }
        }
        if let Some(v) = self.working_icmpv4 {
            builder = builder.working_icmpv4(v);
        }
        if !self.firewall_mode.is_empty() {
            builder = builder.firewall_mode(self.firewall_mode);
        }
        builder.endpoints(self.endpoints.iter().copied())
    }
}

/// A client to communicate with control.
#[derive(Debug)]
pub struct AsyncControlClient {
    base_url: Url,
    handle: ControlHandle,
    netmap_cache: Option<NetmapCacheWriter>,
    _tasks: JoinSet<()>,
}

impl AsyncControlClient {
    /// Check whether it is possible to login with the given config, node keys, and auth
    /// key.
    pub async fn check_auth(
        config: &crate::Config,
        node_keys: &ts_keys::NodeState,
        auth_key: Option<&str>,
        followup: Option<&Url>,
    ) -> Result<(), Error> {
        config.validate()?;
        let control_url = &config.server_url;

        let h2_client = crate::tokio::connect(
            control_url,
            &node_keys.machine_keys,
            config.allow_http_key_fetch,
        )
        .await?;

        register_once(config, auth_key, followup, node_keys, &h2_client).await?;

        Ok(())
    }

    /// Connect to the control plane, register this node, and start the client's run loop, which
    /// reports everything it learns as one ordered [`Status`] stream (Go `controlclient.Auto`).
    ///
    /// `epoch` is stamped on every status until a logout replaces it, and `gen` is the login goal
    /// this registration and every reconnect's registration run under until a new login replaces
    /// it. The caller records both before it calls this, so the first status it receives already
    /// matches what it accepts.
    ///
    /// An expired node key fails with [`InternalErrorKind::NodeKeyExpired`](crate::InternalErrorKind)
    /// and a demand for a re-signed key with [`Error::Registration`]: this call makes no other key.
    ///
    /// The run loop ends when every [`ControlHandle`] is gone, when the [`StatusReceiver`] is
    /// dropped, or when this client is dropped.
    #[tracing::instrument(skip_all, fields(control_url = %crate::origin(&config.server_url)))]
    pub async fn start_registered(
        config: &crate::Config,
        node_keys: &ts_keys::NodeState,
        auth_key: Option<&str>,
        epoch: Epoch,
        login_gen: LoginGen,
    ) -> Result<(Self, StatusReceiver, Sideband), Error> {
        config.validate()?;
        let params = LoopParams::new(config, node_keys, auth_key, epoch, login_gen);
        let h2_client = params.connector.connect().await?;
        tracing::info!("connected to control, registering");
        register_once(config, auth_key, None, node_keys, &h2_client).await?;
        tracing::info!("registered, starting the map poll");

        Ok(Self::spawn(ClientLoop::new(params)))
    }

    /// Start the client's run loop and have the loop register this node, as Go's `NewNoStart`,
    /// `Start` and `Login` do (`control/controlclient/auto.go:178`, `:209`, `:752`). It returns at
    /// once.
    ///
    /// The loop registers until control authorizes the node, as `authRoutine` does
    /// (`auto.go:314-425`), and reports each result as an [`AuthOutcome`] under `login_gen`. It
    /// follows a login URL, waits out a rate limit, and tries again after every other error, a
    /// rejected auth key included (`auto.go:356-375`). The wait between two tries grows to 30 s, Go's
    /// maximum, and Go's random factor then makes it 15 to 45 s. [`AuthKind::Rejected`] tells the
    /// caller, who can stop the client. The map poll starts after the first success. A value set
    /// through the [`ControlHandle`] meanwhile goes into the next register request.
    ///
    /// With `paused`, the client starts as [`ControlHandle::set_paused`] leaves it: nothing dials
    /// control until that is lifted (`auto.go:169-174`).
    ///
    /// If control says that the node key expired, the loop makes one new key and registers that, with
    /// the old one as its `OldNodeKey` (Go `doLoginOrRegen`, v1.106.8 `direct.go:539-550`). The
    /// first status after control took it carries the new key. A caller that knows about Tailnet Lock
    /// uses [`start_guarded`](Self::start_guarded).
    ///
    /// Fails only for a configuration that no retry can fix.
    pub fn start(
        config: &crate::Config,
        node_keys: &ts_keys::NodeState,
        auth_key: Option<&str>,
        epoch: Epoch,
        login_gen: LoginGen,
        paused: bool,
    ) -> Result<(Self, StatusReceiver, Sideband), Error> {
        let login = (login_gen, LoginFlags::default());
        Self::start_with(config, node_keys, auth_key, epoch, login, paused, None)
    }

    /// Like [`start`](Self::start), but ask `locked` before every registration that carries a new
    /// node key. While it says yes, the new key stays here and the login fails with
    /// [`TAILNET_LOCK_REFUSAL`], unless the auth key signs the new key. The callback must be
    /// synchronous and nonblocking.
    ///
    /// `login` is the goal of the first registration and its flags. With
    /// [`new_node_key`](LoginFlags::new_node_key), that registration carries a new key from the
    /// beginning, and every try of it carries the same one. The key in `node_keys` goes out only as
    /// the `OldNodeKey`, so an auth key that works once is not spent on it.
    pub fn start_guarded(
        config: &crate::Config,
        node_keys: &ts_keys::NodeState,
        auth_key: Option<&str>,
        epoch: Epoch,
        login: (LoginGen, LoginFlags),
        paused: bool,
        locked: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<(Self, StatusReceiver, Sideband), Error> {
        let guard = Some(RotationGuard(Arc::new(locked)));
        Self::start_with(config, node_keys, auth_key, epoch, login, paused, guard)
    }

    fn start_with(
        config: &crate::Config,
        node_keys: &ts_keys::NodeState,
        auth_key: Option<&str>,
        epoch: Epoch,
        (login_gen, flags): (LoginGen, LoginFlags),
        paused: bool,
        guard: Option<RotationGuard>,
    ) -> Result<(Self, StatusReceiver, Sideband), Error> {
        config.validate()?;
        let params = LoopParams::new(config, node_keys, auth_key, epoch, login_gen);
        let mut started = ClientLoop::new(params);
        started.0.register_first(guard, flags);
        // The loop applies the pause before it first polls that registration.
        started.1.set_paused(paused);
        Ok(Self::spawn(started))
    }

    /// Run `client_loop` in a task that ends with the client.
    fn spawn(
        (client_loop, handle, statuses, sideband): (
            ClientLoop,
            ControlHandle,
            StatusReceiver,
            Sideband,
        ),
    ) -> (Self, StatusReceiver, Sideband) {
        let base_url = client_loop.shared.config.server_url.clone();
        let netmap_cache = client_loop.shared.netmap_cache.clone();
        let mut tasks = JoinSet::new();
        tasks.spawn(client_loop.run());
        (
            Self {
                base_url,
                handle,
                netmap_cache,
                _tasks: tasks,
            },
            statuses,
            sideband,
        )
    }

    /// End the client's run loop once `stop` turns true, and with it every request in flight, a
    /// registration included (Go `Auto.Shutdown` cancels `authCtx` and `mapCtx`,
    /// `control/controlclient/auto.go:915-933`). It does not wait for the owner of this client.
    pub fn stop_on(&mut self, mut stop: watch::Receiver<bool>) {
        let mut tasks = std::mem::take(&mut self._tasks);
        self._tasks.spawn(async move {
            tokio::select! {
                Ok(_) = stop.wait_for(|stop| *stop) => tasks.abort_all(),
                _ = async { while tasks.join_next().await.is_some() {} } => {}
            }
        });
    }

    /// A client as [`start_registered`](Self::start_registered) returns it, with no control: no
    /// connection is made and the run loop never starts, so its status stream ends at once and
    /// its commands go nowhere. For other crates' tests of what consumes a client. Not API.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn unstarted_for_test(
        config: &crate::Config,
        node_keys: &ts_keys::NodeState,
        epoch: Epoch,
        login_gen: LoginGen,
    ) -> (Self, StatusReceiver, Sideband) {
        let (_client_loop, handle, statuses, sideband) = ClientLoop::new(LoopParams {
            config: config.clone(),
            keys: node_keys.clone(),
            auth_key: None,
            epoch,
            login_gen,
            connector: Connector::dial(config, node_keys),
            netmap_cache: None,
        });
        (
            Self {
                base_url: config.server_url.clone(),
                handle,
                netmap_cache: None,
                _tasks: JoinSet::new(),
            },
            statuses,
            sideband,
        )
    }

    /// [`start`](Self::start) over the streams `connect` makes, each an HTTP/2 connection to
    /// control, instead of dialing. For other crates' tests of what reaches control. Not API.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn start_over_for_test<S>(
        config: &crate::Config,
        node_keys: &ts_keys::NodeState,
        connect: impl Fn() -> BoxFuture<'static, S> + Send + Sync + 'static,
    ) -> (Self, StatusReceiver, Sideband)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let mut params =
            LoopParams::new(config, node_keys, None, Epoch::initial(), LoginGen::next());
        params.connector = Connector::Fake(Arc::new(move || {
            let stream = connect();
            Box::pin(async move {
                ts_http_util::http2::connect(stream.await)
                    .await
                    .map_err(|_| Error::NetworkError(crate::Operation::ConnectToControlServer))
            })
        }));
        let mut started = ClientLoop::new(params);
        started.0.register_first(None, LoginFlags::default());
        Self::spawn(started)
    }

    /// Like [`unstarted_for_test`](Self::unstarted_for_test), but keeps the unpolled `ClientLoop`
    /// alive in `_tasks` so command submissions (such as `try_reserve_login`) succeed instead of
    /// returning `SubmitError::Closed`.
    #[doc(hidden)]
    pub fn unstarted_with_open_commands_for_test(
        config: &crate::Config,
        node_keys: &ts_keys::NodeState,
        epoch: Epoch,
        login_gen: LoginGen,
    ) -> (Self, StatusReceiver, Sideband) {
        let (client_loop, handle, statuses, sideband) = ClientLoop::new(LoopParams {
            config: config.clone(),
            keys: node_keys.clone(),
            auth_key: None,
            epoch,
            login_gen,
            connector: Connector::dial(config, node_keys),
            netmap_cache: None,
        });
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let _keep_alive = client_loop;
            core::future::pending::<()>().await;
        });
        (
            Self {
                base_url: config.server_url.clone(),
                handle,
                netmap_cache: None,
                _tasks: tasks,
            },
            statuses,
            sideband,
        )
    }

    /// Like [`unstarted_with_open_commands_for_test`](Self::unstarted_with_open_commands_for_test),
    /// but constructs the real [`NetmapCacheWriter`] from `config.netmap_cache_dir` and answers
    /// each `Logout` command using `respond`. For testing `ControlRunner::logout` without a
    /// network server. Not API.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn with_logout_responder_for_test(
        config: &crate::Config,
        node_keys: &ts_keys::NodeState,
        respond: impl Fn() -> Result<(), crate::tokio::LogoutError> + Send + Sync + 'static,
    ) -> (Self, StatusReceiver, Sideband) {
        let params = LoopParams::new(config, node_keys, None, Epoch::initial(), LoginGen::next());
        let (mut client_loop, handle, statuses, sideband) = ClientLoop::new(params);
        let netmap_cache = client_loop.shared.netmap_cache.clone();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            while let Some(cmd) = client_loop.cmd_rx.recv().await {
                if let ControlCommand::Logout { done, .. } = cmd {
                    drop(done.send(respond()));
                }
            }
        });
        (
            Self {
                base_url: config.server_url.clone(),
                handle,
                netmap_cache,
                _tasks: tasks,
            },
            statuses,
            sideband,
        )
    }

    /// Connects to the control plane, registers this Tailscale node, and starts handling the
    /// message stream from control.
    ///
    /// The second element of the return value is every map status of the client's [`Status`]
    /// stream, in order, each the whole folded netmap as one full `StateUpdate`. A slow reader
    /// makes the client wait; while it is behind, a map held next to an undelivered one that Go's
    /// `canSkipStatus` lets it skip replaces it (adjacent held maps only; a map already delivered
    /// is never recalled). Keep-alives are not in it. Dropping the stream does not stop the
    /// client: it keeps polling, and discards what it would have sent, until it is dropped.
    ///
    /// **Changed with the folded map:** each `StateUpdate` describes the netmap, not the frame it
    /// came in, so its per-frame fields are empty: `session_handle` is `None`, `seq` is `0`, and
    /// `ping`, `pop_browser_url`, `dial_plan` and `control_time` are `None`. The client acts on
    /// those itself (it resumes sessions, answers pings and applies dial plans), and reports
    /// control time and consent URLs on the [`Sideband`] of
    /// [`start_registered`](Self::start_registered), which this method discards. Read the netmap
    /// through [`NetmapView`](crate::NetmapView) over the [`Status`] stream there.
    ///
    /// `auth_url_tx` gets the URL a registration on a reconnect returns when the node must be
    /// authorized again, and is cleared by the next status that reports the node logged in with
    /// no login pending, or by the first status of a new epoch (a logout). It is updated as the
    /// statuses are read for the stream, at most one response ahead of its reader, and also after
    /// the stream is dropped.
    #[tracing::instrument(skip_all, fields(control_url = %crate::origin(&config.server_url)))]
    pub async fn connect(
        config: &crate::Config,
        node_keys: &ts_keys::NodeState,
        auth_key: Option<&str>,
        auth_url_tx: watch::Sender<Option<Url>>,
    ) -> Result<
        (
            Self,
            impl Stream<Item = Arc<StateUpdate>> + Send + Sync + use<>,
        ),
        Error,
    > {
        let (mut client, statuses, _sideband) = Self::start_registered(
            config,
            node_keys,
            auth_key,
            Epoch::initial(),
            LoginGen::next(),
        )
        .await?;
        let frames = map_frames(statuses, auth_url_tx, &mut client._tasks);
        Ok((client, frames))
    }

    /// The handle to this client's run loop.
    pub fn handle(&self) -> &ControlHandle {
        &self.handle
    }

    /// Whether the current map poll has received a response and has not disconnected.
    /// Reconnection attempts and registration do not count until a map response arrives.
    pub fn is_connected(&self) -> bool {
        self.handle.is_connected()
    }

    /// Set the DERP home region for this node.
    pub async fn set_home_region<'c>(
        &mut self,
        region_id: ts_derp::RegionId,
        latencies: impl IntoIterator<Item = (&'c str, f64)>,
    ) {
        self.handle.set_home_region(
            region_id,
            latencies
                .into_iter()
                .map(|(name, sample)| (name.to_owned(), sample))
                .collect(),
        );
    }

    /// Advertise this node's magicsock UDP endpoints (ip:port candidates) to the control server
    /// so peers can learn where to attempt direct connections, with the NetInfo facts that go with
    /// them: `stun` (computed from the reflexive set before de-duplication) and `port_map` (`None`
    /// when no port mapper runs).
    pub async fn set_endpoints(
        &mut self,
        endpoints: Vec<ts_control_serde::Endpoint>,
        stun: crate::StunFacts,
        port_map: Option<crate::PortMapFacets>,
    ) {
        self.handle.set_endpoints(endpoints, stun, port_map);
    }

    /// Re-advertise this node's routable IP prefixes (`Hostinfo.RoutableIPs`) to control mid-session
    /// — the wire half of a runtime `set_advertise_routes`. `routes` is the final advertised set
    /// (already filtered).
    pub async fn set_routable_ips(&mut self, routes: Vec<ipnet::IpNet>) {
        self.handle.set_routable_ips(routes);
    }

    /// Update this node's `Hostinfo.Hostname` to `hostname` at control mid-session — the wire half of
    /// a runtime `set_hostname`.
    pub async fn set_hostname(&mut self, hostname: String) {
        self.handle.set_hostname(hostname);
    }

    /// Update this node's `Hostinfo.IngressEnabled` at control mid-session and push a non-streaming
    /// Hostinfo update when the value changes (Go `ipn/ipnlocal/local.go:8052-8066`,
    /// `ipn/ipnlocal/serve.go:1893-1913`).
    pub async fn set_ingress_enabled(&mut self, enabled: bool) {
        self.handle.set_ingress_enabled(enabled);
    }

    /// Update `Hostinfo.PeerRelay` and push a non-streaming Hostinfo update to control if changed.
    pub async fn set_peer_relay(&mut self, enabled: bool) {
        self.handle.set_peer_relay(enabled);
    }

    /// Return the current `Hostinfo.PeerRelay` flag carried by this control client.
    pub fn peer_relay(&self) -> bool {
        self.handle.peer_relay()
    }

    /// The `Hostinfo.RoutableIPs` that every later map request carries, `None` before the first
    /// [`set_routable_ips`](Self::set_routable_ips). For other crates' tests. Not API.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn routable_ips_for_test(&self) -> Option<Vec<ipnet::IpNet>> {
        self.handle.carried.borrow().routes.clone()
    }

    /// The `Hostinfo.NetInfo` that every later request carries, as JSON. For other crates' tests.
    /// Not API.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn net_info_for_test(&self) -> serde_json::Value {
        serde_json::to_value(self.handle.carried.borrow().net_info()).expect("NetInfo serializes")
    }

    /// Whether the client tells control of an unhealthy router, for other crates' tests. Not API.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn router_unhealthy_for_test(&self) -> bool {
        self.handle.carried.borrow().router_unhealthy
    }

    /// The exit node ID the client sends, for other crates' tests. Not API.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn exit_node_id_for_test(&self) -> Option<String> {
        self.handle.carried.borrow().exit_node_id.clone()
    }

    /// Construct the URL that should be used to fetch the netmap.
    pub fn map_url(&self) -> Url {
        self.base_url
            .join("machine/map")
            .expect("map_url was parsed without issue before")
    }

    /// The netmap cache writer, when the embedder configured
    /// [`Config::netmap_cache_dir`](crate::Config::netmap_cache_dir): the runtime tells it about
    /// home DERP changes and a home region restored from the cache.
    pub fn netmap_cache(&self) -> Option<&NetmapCacheWriter> {
        self.netmap_cache.as_ref()
    }
}

/// Everything the runtime or an embedder may ask of the client's run loop. Cloneable; the run
/// loop ends when every handle is gone.
///
/// The node state that rides on every map request (endpoints, home DERP, routes, hostname) is a
/// latest-value cell: setting it never waits, and setting an unchanged value sends nothing. The
/// rare commands (login, logout) go through a small queue the run loop always reads.
#[derive(Clone, Debug)]
pub struct ControlHandle {
    cmd: mpsc::Sender<ControlCommand>,
    carried: watch::Sender<CarriedNodeState>,
    connected: watch::Receiver<MapPollState>,
    pauses: Arc<PauseState>,
    link: watch::Sender<LinkLevel>,
    ingress_active: Arc<core::sync::atomic::AtomicBool>,
}

/// Whether the host link is down, as the embedder last said (Go `Auto.SetPaused`), and how many
/// times it went down. The count lets the loop apply a down-then-up that it never saw as a level
/// change: Go cancels its contexts on the down edge itself.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct LinkLevel {
    paused: bool,
    outages: u64,
}

/// The producer pause (design §2a.3), shared between the run loop and its handles: how often it
/// paused, and whether it is paused now, for the embedder's health surface.
#[derive(Debug, Default)]
struct PauseState {
    count: core::sync::atomic::AtomicU64,
    paused: core::sync::atomic::AtomicBool,
}

/// How many commands the run loop's queue holds, and how many it reads per iteration.
const COMMAND_QUEUE: usize = 8;

/// Why a command was not submitted.
#[derive(Debug, Clone, Copy, Eq, PartialEq, thiserror::Error)]
pub enum SubmitError {
    /// The command queue is full; nothing was submitted.
    #[error("the control client's command queue is full")]
    Busy,
    /// The run loop has ended.
    #[error("the control client has stopped")]
    Closed,
}

/// How a login goal logs in (Go `LoginFlags`, as far as this client implements them).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LoginFlags {
    /// Register a newly generated node key, keeping the current one as `OldNodeKey` until control
    /// accepts the new one (Go control/controlclient/direct.go:675-678,717-722).
    pub new_node_key: bool,
}

impl LoginFlags {
    /// Force a key refresh (Go control/controlclient/client.go:23-25).
    /// Ephemerality still comes from the device configuration.
    pub const INTERACTIVE: Self = Self { new_node_key: true };
}

/// Re-read the lock at the point of use. Even a login with no flags can
/// rotate in response to NodeKeyExpired (Go control/controlclient/direct.go:536-547).
#[derive(Clone)]
pub(crate) struct RotationGuard(Arc<dyn Fn() -> bool + Send + Sync>);

impl core::fmt::Debug for RotationGuard {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RotationGuard")
    }
}

/// A reserved slot in the run loop's command queue for one login goal (Go `Auto.Login`).
///
/// Reserving before the goal's [`LoginGen`] exists lets the submitter record the goal it will
/// accept results for before the client can produce one: reserve, allocate and record the
/// generation, then [`send`](Self::send). Dropping the permit submits nothing.
#[derive(Debug)]
pub struct LoginPermit(mpsc::OwnedPermit<ControlCommand>);

impl LoginPermit {
    /// Submit the goal `gen`: the client replaces its current goal with it, drops any
    /// registration in flight and restarts its map poll.
    pub fn send(self, login_gen: LoginGen, flags: LoginFlags) {
        self.0.send(ControlCommand::Login {
            login_gen,
            flags,
            guard: None,
        });
    }

    /// Like [`send`](Self::send), but consult `locked` before every registration
    /// carrying a trial key. The callback must be synchronous and nonblocking.
    pub fn send_guarded(
        self,
        login_gen: LoginGen,
        flags: LoginFlags,
        locked: impl Fn() -> bool + Send + Sync + 'static,
    ) {
        self.0.send(ControlCommand::Login {
            login_gen,
            flags,
            guard: Some(RotationGuard(Arc::new(locked))),
        });
    }
}

impl ControlHandle {
    /// Reserve a slot for a login goal without waiting; a full queue is
    /// [`Busy`](SubmitError::Busy).
    pub fn try_reserve_login(&self) -> Result<LoginPermit, SubmitError> {
        self.cmd
            .clone()
            .try_reserve_owned()
            .map(LoginPermit)
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => SubmitError::Busy,
                mpsc::error::TrySendError::Closed(_) => SubmitError::Closed,
            })
    }

    /// Log out (Go `Auto.Logout`) without waiting for room: the client drops its login goal,
    /// everything it holds for the consumer and its map session, stamps every later status with
    /// `epoch`, and expires the node key control accepted, as Go's `TryLogout` does. A key that a
    /// rotating login only proposed is dropped, not expired: if its registration already reached
    /// control, it stays registered until it expires (Go has the same gap). The returned future
    /// resolves with the result of the one expiry request. A logout while one is in flight shares
    /// its request; when eight are already waiting, the client still logs out locally but the
    /// future resolves to an error at once.
    ///
    /// The client stops its map poll and drops its state before the expiry request, whatever its
    /// outcome; a caller shuts the client down after a logout either way. Go's `Auto.Logout`
    /// stops only once `TryLogout` succeeds (`auto.go:871-880`), but its caller,
    /// `LocalBackend.Logout`, has already set `WantRunning=false` and `LoggedOut` by then
    /// (`ipn/ipnlocal/local.go:7505-7511`).
    pub fn submit_logout(
        &self,
        epoch: Epoch,
    ) -> Result<
        impl Future<Output = Result<(), crate::tokio::LogoutError>> + Send + use<>,
        SubmitError,
    > {
        let (done, result) = oneshot::channel();
        self.cmd
            .try_send(ControlCommand::Logout { epoch, done })
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => SubmitError::Busy,
                mpsc::error::TrySendError::Closed(_) => SubmitError::Closed,
            })?;
        Ok(async move {
            result
                .await
                .unwrap_or(Err(crate::tokio::LogoutError::NetworkError))
        })
    }

    /// Pause or resume the client while the host link is down or up (Go `Auto.SetPaused`,
    /// `auto.go:217-238`). When the run loop sees the link go down it ends the map attempt, its
    /// registration, any reconnect or `Retry-After` wait and the pending non-streaming update, and
    /// keeps the login goal; while paused none of these starts. When it sees the link come back it
    /// starts the next attempt without waiting, unless a logout or a slow status consumer still
    /// holds it back. Logout and answers to c2n pings already in flight are not paused.
    ///
    /// This sets a level, not a command: it never waits, and a full command queue cannot lose it.
    /// A down edge that the loop did not see as a level change (down, then up before it runs) still
    /// cancels. Unlike Go's `SetPaused`, which cancels inside the call, the cancellation happens
    /// when the loop next runs, so [`link_paused`](Self::link_paused) does not say it has happened.
    ///
    /// Differences from Go (`ipn/ipnlocal/local.go:1159-1197`, `auto.go:473-484`, `:625-648`):
    /// the caller decides what counts as down (here the network monitor's `Offline`, with none of
    /// Go's Stopped, Sync-preference, test or environment inputs); every observed down edge resets
    /// the map backoff, where Go resets it when a poll ends paused or on a full netmap; and the
    /// cancelled map poll is reported as stopped. [`AsyncControlClient::start`] takes the first
    /// level (`auto.go:169-174`, `local.go:3473`).
    pub fn set_paused(&self, paused: bool) {
        self.link.send_if_modified(|link| {
            if link.paused == paused {
                return false;
            }
            link.paused = paused;
            link.outages += u64::from(paused);
            true
        });
    }

    /// Whether [`set_paused`](Self::set_paused) last paused the client: the level asked for, not
    /// an acknowledgement that the loop has applied it.
    pub fn link_paused(&self) -> bool {
        self.link.borrow().paused
    }

    /// Whether the current map poll has received a response and has not disconnected.
    pub fn is_connected(&self) -> bool {
        self.connected.has_changed().is_ok() && self.connected.borrow().connected
    }

    /// A receiver for the state [`is_connected`](Self::is_connected) reads, to follow each change
    /// as it happens, with the time the last live map poll ended. Like `is_connected`, treat a
    /// closed channel as disconnected.
    pub fn subscribe_connected(&self) -> watch::Receiver<MapPollState> {
        self.connected.clone()
    }

    /// How many times the client has paused its map poll because the status consumer fell
    /// behind by the client's whole bound. Each pause is also logged.
    pub fn status_pauses(&self) -> u64 {
        self.pauses
            .count
            .load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Whether the client's map poll is paused right now because the status consumer is a whole
    /// bound behind (design §2a.3): what an embedder reports as a health warning while it lasts.
    pub fn status_consumer_behind(&self) -> bool {
        self.pauses
            .paused
            .load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Set this node's home DERP region and the per-region latencies (Go `NetInfo.PreferredDERP`,
    /// `DERPLatency`).
    pub fn set_home_region(&self, id: ts_derp::RegionId, latencies: BTreeMap<String, f64>) {
        self.carried
            .send_if_modified(|carried| carried.set_home_region(id, latencies));
    }

    /// Set this node's endpoints and the NAT facets that come with them.
    pub fn set_endpoints(
        &self,
        endpoints: Vec<ts_control_serde::Endpoint>,
        stun: crate::StunFacts,
        port_map: Option<crate::PortMapFacets>,
    ) {
        self.carried
            .send_if_modified(|carried| carried.set_endpoints(endpoints, stun, port_map));
    }

    /// Set what the last netcheck report said about IPv6 (Go `NetInfo.WorkingIPv6`/`OSHasIPv6`,
    /// `wgengine/magicsock/magicsock.go:1092-1093`).
    pub fn set_ipv6(&self, facts: crate::Ipv6Facts) {
        self.carried
            .send_if_modified(|carried| carried.ipv6.replace(facts) != Some(facts));
    }

    /// Set whether a ping got an answer in the last netcheck report (Go `NetInfo.WorkingICMPv4`).
    ///
    /// Go sets it from every report (v1.106.8 `wgengine/magicsock/magicsock.go:1095`), and only an
    /// answered ping makes it true (`net/netcheck/netcheck.go:1264`). So `false` also means that no ping
    /// was sent, because UDP works or the process may not open a raw socket. Control gets nothing only
    /// until the first report.
    pub fn set_working_icmpv4(&self, working: bool) {
        self.carried
            .send_if_modified(|carried| carried.working_icmpv4.replace(working) != Some(working));
    }

    /// Set which Linux firewall this node uses and why (Go `NetInfo.FirewallMode`,
    /// `wgengine/magicsock/magicsock.go:1097`).
    pub fn set_firewall_mode(&self, mode: &'static str) {
        self.carried.send_if_modified(|carried| {
            std::mem::replace(&mut carried.firewall_mode, mode) != mode
        });
    }

    /// Set this node's routable IP prefixes (`Hostinfo.RoutableIPs`).
    pub fn set_routable_ips(&self, routes: Vec<ipnet::IpNet>) {
        self.carried
            .send_if_modified(|carried| carried.set_routes(routes));
    }

    /// Set this node's `Hostinfo.Hostname`.
    pub fn set_hostname(&self, hostname: String) {
        self.carried
            .send_if_modified(|carried| carried.set_hostname(hostname));
    }

    /// Set whether a Funnel ingress listener is currently live (`Hostinfo.IngressEnabled`),
    /// updating the shared `Config::ingress_active` atomic and pushing a non-streaming Hostinfo
    /// update to control when the value changes (Go `ipn/ipnlocal/local.go:8052-8066`,
    /// `ipn/ipnlocal/serve.go:1893-1913`).
    pub fn set_ingress_enabled(&self, enabled: bool) {
        let prev = self
            .ingress_active
            .swap(enabled, core::sync::atomic::Ordering::Relaxed);
        self.carried
            .send_if_modified(|carried| carried.note_ingress_pushed(prev, enabled));
    }

    /// Whether Funnel ingress is currently marked active in the live `Config::ingress_active`
    /// atomic.
    pub fn ingress_enabled(&self) -> bool {
        self.ingress_active
            .load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Set whether this node advertises `Hostinfo.PeerRelay` (Go `ipn/ipnlocal/local.go:7102-7103`),
    /// pushing a non-streaming Hostinfo update to control when the value changes.
    pub fn set_peer_relay(&self, enabled: bool) {
        self.carried
            .send_if_modified(|carried| carried.set_peer_relay(enabled));
    }

    /// Set which exit node this node uses (`Hostinfo.ExitNodeID`, Go
    /// `ipn/ipnlocal/local.go:7225-7243`), `None` for none.
    ///
    /// Go's `"auto:any"` placeholder (`ipn.UnresolvedExitNodeID`) means resolution is still pending,
    /// so it is skipped here without overwriting the last real ID (Go
    /// `ipn/ipnlocal/local.go:7239-7243,7773-7784`).
    pub fn set_exit_node_id(&self, id: Option<crate::StableNodeId>) {
        if id
            .as_ref()
            .is_some_and(|id| id.0 == crate::config::UNRESOLVED_EXIT_NODE_ID)
        {
            return;
        }
        let id = id.map_or_else(String::new, |id| id.0);
        self.carried.send_if_modified(|carried| {
            let changed = carried.exit_node_id.as_ref() != Some(&id);
            carried.exit_node_id = Some(id);
            changed
        });
    }

    /// Set whether the host refused the node's network settings (Go `health.RouterHealth`). The
    /// next map request tells control. As in Go, this alone does not send one.
    pub fn set_router_unhealthy(&self, unhealthy: bool) {
        self.carried.send_if_modified(|carried| {
            carried.router_unhealthy = unhealthy;
            false
        });
    }

    /// Return whether this node currently advertises `Hostinfo.PeerRelay`.
    pub fn peer_relay(&self) -> bool {
        self.carried.borrow().peer_relay.unwrap_or(false)
    }
}

/// A command for the run loop: the rare, ordered requests that change its login state.
#[derive(Debug)]
pub(crate) enum ControlCommand {
    /// Go `Auto.Login`: replace the login goal, drop registration in flight, restart the map poll.
    Login {
        login_gen: LoginGen,
        flags: LoginFlags,
        guard: Option<RotationGuard>,
    },
    /// Go `Auto.Logout`: clear the goal, the held statuses and the map session, stamp later
    /// statuses with `epoch`, and expire the node key at control.
    Logout {
        epoch: Epoch,
        done: oneshot::Sender<Result<(), crate::tokio::LogoutError>>,
    },
}

/// Identifies a map-poll session so a reconnect can resume the delta stream instead of
/// cold-restarting. Control assigns the `handle` in the first [`MapResponse`] of a session and
/// stamps each response with a monotonically increasing `seq`; on reconnect we offer the last
/// `(handle, seq)` we processed and control either resumes after `seq` or ignores it and starts a
/// fresh session with a full netmap (both are safe — see [`MapRequestBuilder::map_session`]).
#[derive(Clone, Default)]
struct MapSession {
    handle: String,
    seq: i64,
    /// A non-keep-alive response of this session was folded and queued, so a resume has a
    /// baseline to continue. Only then is the handle offered.
    baseline: bool,
}

/// Upper bound on the control-supplied session handle we will store/echo. The handle is an opaque
/// token; anything beyond this is rejected to avoid unbounded memory growth and log injection.
const MAX_SESSION_HANDLE_LEN: usize = 256;

/// Whether `handle` is a map-session handle this client stores and offers back: non-empty, at
/// most [`MAX_SESSION_HANDLE_LEN`] bytes, all `ascii_graphic`.
pub(super) fn is_valid_session_handle(handle: &str) -> bool {
    !handle.is_empty()
        && handle.len() <= MAX_SESSION_HANDLE_LEN
        && handle.bytes().all(|b| b.is_ascii_graphic())
}

/// Advance the resume cursor from a freshly received response. The handle is assigned once,
/// by the first response of a poll (`opening`), the only one control puts it on
/// (`tailcfg.MapResponse.MapSessionHandle`); `seq` advances on substantive responses and is 0 on
/// keep-alives.
///
/// If control issues a *new* handle (a fresh session), `seq` is reset to 0 so we never carry a
/// stale cursor from the prior session into the new one. A control-supplied handle that is empty,
/// over [`MAX_SESSION_HANDLE_LEN`], or contains non-`ascii_graphic` bytes is rejected (the cursor
/// is left unchanged) to bound memory and prevent log injection.
///
/// A different handle on a later response of the poll names no session this client folded from
/// its start, so it is not adopted: the cursor is dropped instead, and the next poll resumes
/// nothing and starts the map afresh, as Go always does (review 89 R1-H4). Adopting it would let
/// the next poll resume that handle onto the map folded under the first one.
fn advance_session(session: &mut MapSession, update: &MapResponse<'_>, opening: bool) {
    if let Some(handle) = Some(&*update.map_session_handle).filter(|h| !h.is_empty()) {
        let valid = is_valid_session_handle(handle);
        if valid && !opening && handle != session.handle {
            tracing::warn!(
                "control named another map session mid-poll; the next poll starts afresh"
            );
            *session = MapSession::default();
            return;
        } else if valid && handle != session.handle {
            session.handle = handle.to_owned();
            session.seq = 0;
            session.baseline = false;
        } else if !valid {
            tracing::warn!(
                handle_len = handle.len(),
                "control sent an invalid map-session handle; ignoring it"
            );
        }
    }
    if update.seq != 0 {
        session.seq = update.seq;
    }
}

/// Whether a received response is a **substantive** netmap response (not a bare keep-alive)
/// and so should reset the reconnect backoff. The discriminator is the `KeepAlive` flag, NOT `seq`:
/// `seq` is a map-session resume cursor that is only assigned within a named session and is left `0`
/// on *every* response by a control plane that doesn't implement resumption (e.g. Headscale), so a
/// substantive netmap can legitimately carry `seq == 0` — gating on `seq` would wrongly withhold the
/// reset against such a server and let the backoff climb to its cap against a perfectly healthy
/// control plane. This mirrors Go exactly: its map-poll backoff resets only in `UpdateFullNetmap`
/// (`controlclient/auto.go`), reached only from `HandleNonKeepAliveMapResponse`, while a keep-alive
/// is consumed with `metricMapResponseKeepAlives.Add(1); continue` (`direct.go`) and never resets —
/// classified solely by the `KeepAlive` bool, never by `seq`. So a keep-alive-only-then-close
/// control server escalates the backoff in both Go and this fork rather than pinning it at the
/// bottom.
fn frame_resets_backoff(update: &MapResponse<'_>) -> bool {
    !update.keep_alive.unwrap_or(false)
}

/// Reconnect backoff for the map-poll loop, mirroring Go's `util/backoff` (the schedule
/// `controlclient`'s `mapRoutine` uses): the delay grows as `n²·10ms`, is capped at
/// [`MAP_BACKOFF_MAX`], and is jittered to a uniform `[0.5×, 1.5×)` to avoid a thundering herd of
/// clients reconnecting in lock-step against a control server that just came back. `n` increments
/// on each consecutive failed poll and resets to 0 once a poll has delivered a **substantive**
/// (non-keep-alive) netmap response, so a flaky control plane is retried with increasing spacing
/// instead of a flat 2 Hz storm (or, on the clean-EOF path, an unthrottled hot loop).
///
/// This is the same shape as `ts_runtime`'s `DerpBackoff`; it is duplicated here (rather than
/// shared) because `ts_control` is an upstream crate that cannot depend on `ts_runtime`, and the
/// cap differs (Go passes `30*time.Second` to `NewBackoff` for `mapRoutine`, vs `5s` for the DERP
/// readers).
///
/// Reset granularity matches Go: a bare keep-alive does **not** reset the schedule. Go resets its
/// map-poll backoff only in `UpdateFullNetmap` (`controlclient/auto.go` `bo.Reset()`), which is
/// reached only from `HandleNonKeepAliveMapResponse`, and when a poll ends paused (`SetPaused`); a keep-alive frame is consumed with
/// `metricMapResponseKeepAlives.Add(1); continue` (`direct.go`) and never touches the backoff, after
/// which Go runs `bo.BackOff` on the poll's end (a non-paused poll always backs off). So a control
/// server that sends only keep-alives then closes the body escalates the `n²·10ms` schedule in both
/// Go and this fork — it cannot pin the backoff at the bottom. The reset is gated at the receive
/// site on [`frame_resets_backoff`], i.e. the `KeepAlive` flag — NOT on `seq` (which is a resume
/// cursor a non-resuming control plane like Headscale leaves `0` on every response, including real
/// netmaps; gating on `seq` would never reset against such a server). Go relies on the existing
/// machine-key relationship (no max-consecutive-reconnect cap), and so does this fork: a substantive
/// netmap resets and reconnects promptly, a keep-alive-only stream escalates.
#[derive(Debug, Default)]
struct ControlBackoff {
    n: u32,
}

/// Cap on the map-poll reconnect backoff delay (Go `controlclient` passes `30*time.Second` to
/// `NewBackoff` for `mapRoutine`).
const MAP_BACKOFF_MAX: core::time::Duration = core::time::Duration::from_secs(30);

impl ControlBackoff {
    /// Reset the backoff after a poll that actually received a response, so the next failure starts
    /// from the bottom of the schedule again. Crucially this is driven by *receiving a frame*, not
    /// by the poll merely ending: a control server that accepts the request then closes the body
    /// with zero frames never resets, so the clean-EOF path still backs off and escalates.
    fn reset(&mut self) {
        self.n = 0;
    }

    /// The delay after a failed login. Go counts the failure before it computes the delay
    /// (`util/backoff/backoff.go:82-91`), so the first one is not zero either.
    fn next_login_delay(&mut self, rng: &mut impl rand::RngExt) -> core::time::Duration {
        self.n = self.n.max(1);
        self.next_delay(rng)
    }

    /// The next backoff delay, advancing the counter. `n²·10ms` capped at [`MAP_BACKOFF_MAX`], then
    /// scaled by a random factor in `[0.5, 1.5)` (matching Go's `rand.Float64()+0.5`).
    fn next_delay(&mut self, rng: &mut impl rand::RngExt) -> core::time::Duration {
        // n² growth on a 10ms base, saturating so a long outage can't overflow the multiply.
        let base_ms = u64::from(self.n)
            .saturating_mul(u64::from(self.n))
            .saturating_mul(10);
        let capped = core::time::Duration::from_millis(base_ms).min(MAP_BACKOFF_MAX);
        self.n = self.n.saturating_add(1);
        let factor = rng.random::<f64>() + 0.5;
        capped.mul_f64(factor)
    }
}

/// Decide how long to wait before the next map-poll reconnect, resetting the schedule when the poll
/// made progress. This is the **single, tested site of the load-bearing anti-DoS gate**: a poll
/// that delivered at least one frame (`received_frame`) proves the whole connect→register→poll path
/// works, so it resets the backoff and the next reconnect is immediate (Go resets its backoff on a
/// received netmap); a poll that delivered **zero** frames — a clean-EOF hot-loop, a watchdog kill,
/// or a frame the stream swallowed to `None` — does **not** reset, so a zero-progress control server
/// escalates up the `n²·10ms` schedule instead of being hammered at full speed.
///
/// The gate lives in this named function rather than as a bare `backoff.reset()` buried in the poll
/// loop precisely so it cannot be silently relocated: moving the reset onto the poll-*end* path
/// (e.g. resetting unconditionally on `Ok(())`) would reintroduce the clean-EOF hot loop, and
/// [`reconnect_delay_resets_only_when_a_frame_arrived`] would fail. The reset granularity is
/// observationally identical to resetting the instant a frame arrives: the backoff is only ever
/// read here (after the poll returns), so deferring the reset to this point changes nothing the
/// schedule can observe.
fn reconnect_delay_after_poll(
    received_frame: bool,
    backoff: &mut ControlBackoff,
    rng: &mut impl rand::RngExt,
) -> core::time::Duration {
    if received_frame {
        backoff.reset();
    }
    backoff.next_delay(rng)
}

/// How long to wait before the next map-poll reconnect, given how the poll ended. A rate-limited
/// poll (its re-register or its map request answered 429, or 503 with a `Retry-After`) waits the
/// delay control asked for, capped at [`MAX_RETRY_WINDOW`](crate::MAX_RETRY_WINDOW), and leaves the
/// local backoff alone, as Go `mapRoutine` skips `bo.BackOff` and calls `waitRetryAfter`
/// (`control/controlclient/auto.go`). Any other ending takes [`reconnect_delay_after_poll`].
fn reconnect_delay(
    outcome: &Result<(), Error>,
    received_frame: bool,
    backoff: &mut ControlBackoff,
    rng: &mut impl rand::RngExt,
) -> core::time::Duration {
    match outcome {
        Err(Error::RateLimited(rle)) => rle.wait(),
        _ => reconnect_delay_after_poll(received_frame, backoff, rng),
    }
}

/// How the run loop opens a control connection: a dial through a [`ControlDialer`] for the
/// current dial plan, which a map response updates; tests hand it a fake control server.
#[derive(Clone)]
pub(super) enum Connector {
    Dial {
        /// The latest dial plan from control. Go stores it atomically
        /// (`controlclient/direct.go:1332-1336`) and each dial loads it once
        /// (`direct.go:1728-1730`, `controlhttp/client.go:104-109`), so the lock is never held
        /// across a dial: a plan that arrives while one is in flight is kept, and concurrent
        /// dials (the logout's and the map poll's) do not wait for each other.
        plan: Arc<std::sync::Mutex<DialPlan>>,
        control_url: Url,
        machine_keys: ts_keys::MachineKeyPair,
        allow_http_key_fetch: bool,
        /// Control server public key cached across reconnects and concurrent dials, matching
        /// Go's `Direct.serverNoiseKey` (`control/controlclient/direct.go:682-699,1719-1740`).
        control_key: Arc<ControlKeyCache>,
    },
    #[cfg(any(test, feature = "test-util"))]
    Fake(Arc<dyn Fn() -> BoxFuture<'static, Result<Http2<BytesBody>, Error>> + Send + Sync>),
}

impl Connector {
    fn dial(config: &crate::Config, node_keys: &ts_keys::NodeState) -> Self {
        Self::Dial {
            plan: Arc::default(),
            control_url: config.server_url.clone(),
            machine_keys: node_keys.machine_keys.clone(),
            allow_http_key_fetch: config.allow_http_key_fetch,
            control_key: Arc::default(),
        }
    }

    async fn connect(&self) -> Result<Http2<BytesBody>, Error> {
        match self {
            Self::Dial {
                plan,
                control_url,
                machine_keys,
                allow_http_key_fetch,
                control_key,
            } => {
                let plan = plan.lock().unwrap_or_else(|e| e.into_inner()).clone();
                let mut dialer = ControlDialer::with_key_cache(Arc::clone(control_key));
                dialer.update_dial_plan(&plan);
                dialer
                    .full_connect_next(control_url, machine_keys, *allow_http_key_fetch)
                    .await
            }
            #[cfg(any(test, feature = "test-util"))]
            Self::Fake(connect) => connect().await,
        }
    }

    fn update_dial_plan(&self, plan: &DialPlan) {
        match self {
            Self::Dial { plan: current, .. } => {
                let mut current = current.lock().unwrap_or_else(|e| e.into_inner());
                if *current != *plan {
                    tracing::trace!(new_dial_plan = ?plan);
                    *current = plan.clone();
                }
            }
            #[cfg(any(test, feature = "test-util"))]
            Self::Fake(_) => {}
        }
    }

    #[cfg(test)]
    fn dial_plan(&self) -> DialPlan {
        match self {
            Self::Dial { plan, .. } => plan.lock().unwrap().clone(),
            Self::Fake(_) => DialPlan::UseDns,
        }
    }
}

/// [`AsyncControlClient::connect`]'s stream: the map responses of `statuses`, in order, with
/// `auth_url_tx` kept in step. A task in `tasks` reads the statuses, so the run loop ends with
/// its handles, as it did when the stream was a broadcast subscriber, not when the stream is
/// dropped. A reader that falls behind still makes the client wait.
fn map_frames(
    mut statuses: StatusReceiver,
    auth_url_tx: watch::Sender<Option<Url>>,
    tasks: &mut JoinSet<()>,
) -> impl Stream<Item = Arc<StateUpdate>> + Send + Sync + use<> {
    let (tx, rx) = mpsc::channel(1);
    tasks.spawn(async move {
        let mut epoch = None;
        while let Some(st) = statuses.recv().await {
            // A new epoch is a logout: a URL shown before it is stale, and the stopped poll may
            // send no later status to clear it.
            if epoch.replace(st.epoch).is_some_and(|e| e != st.epoch) {
                auth_url_tx.send_if_modified(|current| current.take().is_some());
            }
            let auth = st.auth.map(|auth| auth.kind);
            if let Some(AuthKind::Url(url)) = auth {
                auth_url_tx.send_if_modified(|current| {
                    let changed = current.as_ref() != Some(&url);
                    *current = Some(url);
                    changed
                });
            } else if st.logged_in || matches!(auth, Some(AuthKind::UrlGone)) {
                // Logged in with no login pending, or control consumed the URL: one shown before
                // is stale.
                auth_url_tx.send_if_modified(|current| current.take().is_some());
            }
            if let Some(map) = st.map {
                let MapChange::Rebuild { map: folded, .. } = map.change;
                let mut update = folded.state_update();
                update.netmap_cache = map.cache_ack;
                // A dropped stream discards the update; the client keeps running.
                let _ignore = tx.send(Arc::new(update)).await;
            }
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

/// What the run loop starts from.
pub(super) struct LoopParams {
    pub(super) config: crate::Config,
    pub(super) keys: ts_keys::NodeState,
    pub(super) auth_key: Option<String>,
    pub(super) epoch: Epoch,
    pub(super) login_gen: LoginGen,
    pub(super) connector: Connector,
    pub(super) netmap_cache: Option<NetmapCacheWriter>,
}

impl LoopParams {
    fn new(
        config: &crate::Config,
        node_keys: &ts_keys::NodeState,
        auth_key: Option<&str>,
        epoch: Epoch,
        login_gen: LoginGen,
    ) -> Self {
        Self {
            config: config.clone(),
            keys: node_keys.clone(),
            auth_key: auth_key.map(ToOwned::to_owned),
            epoch,
            login_gen,
            connector: Connector::dial(config, node_keys),
            // One writer for the life of the client, across map polls: a resumed map session
            // continues the netmap it holds. `None` when the embedder configured no cache
            // directory.
            netmap_cache: config
                .netmap_cache_dir
                .as_ref()
                .map(|dir| NetmapCacheWriter::new(NetmapCache::new(dir))),
        }
    }
}

/// What every map attempt shares with the loop.
struct Shared {
    config: crate::Config,
    auth_key: Option<String>,
    /// The auth key signs a new node key for Tailnet Lock ([`signs_new_node_key`]).
    signed_auth_key: bool,
    connector: Connector,
    netmap_cache: Option<NetmapCacheWriter>,
    map_url: Url,
}

/// Go `Auto.loginGoal`. Only a submitted login has a registration running independently
/// of the map poll. Reconnects can also report a URL or approval wait, but never make a key.
#[derive(Debug, Default)]
struct Goal {
    /// The client's first registration ([`AsyncControlClient::start`]). A rejection does not end
    /// it. Unless its flags ask for a new key, it sends the start-up key, and makes one new key if
    /// control says that this one expired, as Go does (`doLoginOrRegen`, v1.106.8
    /// `direct.go:539-550`).
    first: bool,
    url: Option<Url>,
    /// Go `tryingNewKey`: sent to control, but never used by a poll until committed.
    trial: Option<ts_keys::NodeKeyPair>,
    /// Persists even after an approval wait has consumed the trial.
    made_key: bool,
    guard: Option<RotationGuard>,
}

/// Anchor the trial on the committed key, even if it already had an older anchor
/// (Go `doLogin`, `direct.go:717-722`). Only the node key changes.
fn install_trial(keys: &mut ts_keys::NodeState, trial: ts_keys::NodeKeyPair) {
    keys.old_node_key = Some(keys.node_keys.public);
    keys.node_keys = trial;
}

/// Whether `auth_key` is signed for Tailnet Lock: it carries a credential that signs a new node key,
/// as `register_login` does with it.
pub fn signs_new_node_key(auth_key: Option<&str>) -> bool {
    auth_key.is_some_and(|key| matches!(ts_tka::decode_wrapped_authkey(key), Ok(Some(_))))
}

type LoginResult = Result<(Http2<BytesBody>, LoginAnswer), RegistrationError>;

/// The login goal and the generation under which its results are published.
struct AuthMachine {
    goal: Option<Goal>,
    login_gen: LoginGen,
    logged_in: bool,
}

impl AuthMachine {
    /// The outcome a registration under `self.gen` reports, and its effect on the goal. A
    /// successful registration on a reconnect, with no goal, reports nothing, as Go does not
    /// register then.
    fn on_registered(&mut self, result: Result<(), RegistrationError>) -> Option<AuthOutcome> {
        let login_gen = self.login_gen;
        let kind = match result {
            Ok(()) => {
                self.logged_in = true;
                self.goal.take()?;
                AuthKind::Succeeded
            }
            Err(RegistrationError::MachineNotAuthorized(Some(url))) => {
                self.goal.get_or_insert_default().url = Some(url.clone());
                AuthKind::Url(url)
            }
            Err(RegistrationError::MachineNotAuthorized(None)) => {
                self.goal.get_or_insert_default();
                AuthKind::NeedsMachineApproval
            }
            Err(RegistrationError::FollowupGone) => AuthKind::UrlGone,
            Err(RegistrationError::Rejected(reason)) => {
                // Go retries a rejected registration too (`auto.go:366-374`).
                self.goal.take_if(|goal| !goal.first);
                AuthKind::Rejected(reason)
            }
            Err(e) => AuthKind::Failed(AuthFailure {
                error: Arc::new(e.into()),
            }),
        };
        Some(AuthOutcome { login_gen, kind })
    }
}

/// One map attempt's events: connect, register, the streaming request, then each frame.
enum AttemptEvent {
    Registered(Result<(), RegistrationError>),
    Streaming(Http2<BytesBody>),
    Frame(MapFrame),
    Ended(Result<(), Error>),
}

/// The in-flight map attempt. Every piece of in-flight I/O (a dial, a register request, a
/// partially read frame) lives inside `events`, so not polling it pauses it without losing
/// anything.
struct Attempt {
    events: BoxStream<'static, AttemptEvent>,
    watchdog: MapPollWatchdog,
    deadline: Pin<Box<tokio::time::Sleep>>,
    /// The handle this attempt asked to resume, empty for none.
    requested: String,
    /// How the session opened, decided by the attempt's first frame.
    open: Option<SessionOpen>,
    /// The session opened `Fresh` and nothing is folded yet: the next response must carry the
    /// self node.
    needs_full: bool,
    /// Whether the first map status of the attempt has been produced.
    opened_map: bool,
    received_frame: bool,
    register_failed: bool,
    conn: Option<Http2<BytesBody>>,
}

/// Go `mapRoutine`: the map attempt, its backoff and the session it resumes.
#[derive(Default)]
struct MapMachine {
    /// Reuse a successful login's connection once, without re-registering.
    registered: Option<Http2<BytesBody>>,
    attempt: Option<Attempt>,
    wait: Option<Pin<Box<tokio::time::Sleep>>>,
    backoff: ControlBackoff,
    session: MapSession,
    session_id: u64,
    cursor_n: u64,
    in_map_poll: bool,
}

/// Go `updateRoutine`: one non-streaming update in flight, and whether the node state changed
/// since it started.
#[derive(Default)]
struct LiteMachine {
    inflight: Option<BoxFuture<'static, Result<Option<tokio::time::Instant>, Error>>>,
    pending: bool,
    /// While control's rate limit, or a failure's backoff, lasts. It outlives a map attempt: only
    /// a login or a host link going down ends it, as Go's `Login` and `SetPaused` cancel the
    /// context the update routine waits on.
    retry: Option<Pin<Box<tokio::time::Sleep>>>,
    backoff: ControlBackoff,
}

/// How many c2n pings are answered at once; more are dropped. Go starts a goroutine for each
/// ping whose URL differs from the last one, with no cap (`go c.answerPing(pr)`,
/// `direct.go:1307-1309`).
const MAX_PINGS: usize = 4;

/// The run loop's ordinary work sources, polled round-robin.
struct Machines {
    /// Submitted login, including its retry wait. Dropped on replacement or logout.
    login: Option<BoxFuture<'static, LoginResult>>,
    login_backoff: ControlBackoff,
    map: MapMachine,
    lite: LiteMachine,
    pings: FuturesUnordered<BoxFuture<'static, Url>>,
    pinging: Vec<Url>,
    /// The last ping URL seen, kept across map sessions (Go `Direct.lastPingURL`).
    last_ping: PingDedupe,
    carried: WatchStream<CarriedNodeState>,
    hosted_services: WatchStream<u64>,
    /// The `ServicesHash` the last Hostinfo update carried (Go `hi.ServicesHash`). A change to
    /// the registry queues an update only when the live hash differs from it, and each update
    /// sends the snapshot it records here, so the two cannot disagree.
    services_hash: String,
    ssh_servers: WatchStream<u64>,
    /// The SSH host keys the last Hostinfo update carried (Go `hi.SSH_HostKeys`), used like
    /// `services_hash`.
    ssh_host_keys: Vec<String>,
    logout: Option<BoxFuture<'static, Result<(), crate::tokio::LogoutError>>>,
    /// The status stream is at its bound: the map attempt (register and frame reads) and the
    /// reconnect wait are not polled.
    paused: bool,
    next: usize,
}

enum Work {
    Login(LoginResult),
    Map(AttemptEvent),
    Watchdog,
    Reconnect,
    Lite(Result<Option<tokio::time::Instant>, Error>),
    LiteRetry,
    Ping(Url),
    Carried,
    HostedServices,
    SshServers,
    LoggedOut(Result<(), crate::tokio::LogoutError>),
}

const WORK_SOURCES: usize = 8;

impl Machines {
    fn poll_source(&mut self, i: usize, cx: &mut Context<'_>) -> Poll<Work> {
        match i {
            0 if !self.paused => {
                if let Some(attempt) = self.map.attempt.as_mut() {
                    let deadline = attempt.watchdog.deadline();
                    if attempt.deadline.deadline() != deadline {
                        attempt.deadline.as_mut().reset(deadline);
                    }
                    if attempt.deadline.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Work::Watchdog);
                    }
                    if let Poll::Ready(event) = attempt.events.poll_next_unpin(cx) {
                        let event = event.unwrap_or(AttemptEvent::Ended(Ok(())));
                        return Poll::Ready(Work::Map(event));
                    }
                } else if let Some(wait) = self.map.wait.as_mut()
                    && wait.as_mut().poll(cx).is_ready()
                {
                    self.map.wait = None;
                    return Poll::Ready(Work::Reconnect);
                }
                Poll::Pending
            }
            1 => {
                if let Some(inflight) = self.lite.inflight.as_mut()
                    && let Poll::Ready(result) = inflight.as_mut().poll(cx)
                {
                    self.lite.inflight = None;
                    return Poll::Ready(Work::Lite(result));
                }
                if let Some(retry) = self.lite.retry.as_mut()
                    && retry.as_mut().poll(cx).is_ready()
                {
                    self.lite.retry = None;
                    return Poll::Ready(Work::LiteRetry);
                }
                Poll::Pending
            }
            2 => match self.pings.poll_next_unpin(cx) {
                Poll::Ready(Some(url)) => Poll::Ready(Work::Ping(url)),
                _ => Poll::Pending,
            },
            3 => match self.carried.poll_next_unpin(cx) {
                Poll::Ready(Some(_)) => Poll::Ready(Work::Carried),
                _ => Poll::Pending,
            },
            4 => match self.logout.as_mut().map(|f| f.as_mut().poll(cx)) {
                Some(Poll::Ready(result)) => {
                    self.logout = None;
                    Poll::Ready(Work::LoggedOut(result))
                }
                _ => Poll::Pending,
            },
            5 if !self.paused && self.logout.is_none() => {
                if let Some(login) = self.login.as_mut()
                    && let Poll::Ready(result) = login.as_mut().poll(cx)
                {
                    self.login = None;
                    return Poll::Ready(Work::Login(result));
                }
                Poll::Pending
            }
            6 => match self.hosted_services.poll_next_unpin(cx) {
                Poll::Ready(Some(_)) => Poll::Ready(Work::HostedServices),
                _ => Poll::Pending,
            },
            7 => match self.ssh_servers.poll_next_unpin(cx) {
                Poll::Ready(Some(_)) => Poll::Ready(Work::SshServers),
                _ => Poll::Pending,
            },
            _ => Poll::Pending,
        }
    }

    /// The next ordinary work item, starting each search after the source that produced the last
    /// one, so a busy source cannot starve another.
    async fn next(&mut self) -> Work {
        core::future::poll_fn(|cx| {
            for k in 0..WORK_SOURCES {
                let i = (self.next + k) % WORK_SOURCES;
                if let Poll::Ready(work) = self.poll_source(i, cx) {
                    self.next = (i + 1) % WORK_SOURCES;
                    return Poll::Ready(work);
                }
            }
            Poll::Pending
        })
        .await
    }
}

/// The control client's run loop (Go `controlclient.Auto`): one task that does all control I/O
/// through independent machines, reads every command promptly, and hands its statuses to the
/// consumer in production order without ever waiting for it.
///
/// Each iteration reads the queued commands, delivers what the status channel has room for, then
/// waits for one ordinary work item, a command, or room in the channel. When the consumer falls
/// behind and the held statuses reach their bound, the map attempt (its registration and frame
/// reads) and the reconnect wait pause until one is delivered; commands, the non-streaming
/// updates, c2n pings and the watchdog-free timers keep running. Nothing is dropped.
pub(super) struct ClientLoop {
    shared: Arc<Shared>,
    /// The committed keys. The map request, lite updates, logout and `Persist` use these.
    keys: ts_keys::NodeState,
    /// One shared copy of `keys.node_keys`, rebuilt only when that key changes, so each map status
    /// costs an `Arc` clone.
    node_pair: Arc<ts_keys::NodeKeyPair>,
    epoch: Epoch,
    auth: AuthMachine,
    m: Machines,
    cmd_rx: mpsc::Receiver<ControlCommand>,
    cmd_peek: Option<ControlCommand>,
    carried: watch::Receiver<CarriedNodeState>,
    status_tx: mpsc::Sender<Status>,
    outbox: Outbox,
    /// Go `mapSession`: the folded map of the current session.
    fold: MapSessionFold,
    pauses: Arc<PauseState>,
    paused_at: Option<tokio::time::Instant>,
    /// The host link ([`ControlHandle::set_paused`]); `link_paused` is the level applied, and
    /// `outages_seen` the down edges already applied.
    link: watch::Receiver<LinkLevel>,
    link_paused: bool,
    outages_seen: u64,
    /// The goal's login request was cancelled or held back by the link; it starts when the link
    /// is up.
    login_waits: bool,
    /// Whether a handle still holds the link cell. Its end does not end the loop: a reserved login
    /// slot keeps the command queue open after the last handle, and the queue decides the end.
    link_open: bool,
    control_time: watch::Sender<Option<ControlTimeSample>>,
    consent_urls: mpsc::Sender<(Epoch, Url)>,
    last_consent_url: Option<Url>,
    connected: watch::Sender<MapPollState>,
    client_version: watch::Sender<Option<ClientVersion>>,
    /// Everyone waiting for the logout request in flight.
    logout_done: Vec<oneshot::Sender<Result<(), crate::tokio::LogoutError>>>,
}

enum Wake {
    Closed,
    Work(Work),
    Command(Option<ControlCommand>),
    Room,
    Link,
}

impl Drop for ClientLoop {
    /// The producer is gone, however the loop ended (its receiver closed, its handles dropped, its
    /// task cancelled): a retained handle must not report a pause that no longer exists (review 88
    /// R2-M2), and a live map poll ends here if [`finish`](Self::finish) did not run.
    fn drop(&mut self) {
        set_connected(&self.connected, false);
        self.pauses
            .paused
            .store(false, core::sync::atomic::Ordering::Relaxed);
    }
}

impl ClientLoop {
    pub(super) fn new(p: LoopParams) -> (Self, ControlHandle, StatusReceiver, Sideband) {
        let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_QUEUE);
        let ingress_active = p.config.ingress_active.clone();
        let initial_ingress = ingress_active.load(core::sync::atomic::Ordering::Relaxed);
        let initial_peer_relay = p.config.relay_server_port.is_some();
        let (carried_tx, carried) = watch::channel(CarriedNodeState {
            ingress_enabled_pushed: initial_ingress,
            peer_relay: Some(initial_peer_relay),
            exit_node_id: Some(p.config.exit_node_id().to_owned()),
            ..CarriedNodeState::default()
        });
        let (connected, connected_rx) = watch::channel(MapPollState::default());
        let (link_tx, link) = watch::channel(LinkLevel::default());
        let (status_tx, status_rx) = mpsc::channel(STATUS_CHANNEL);
        let (control_time, control_time_rx) = watch::channel(None);
        let (consent_urls, consent_urls_rx) = mpsc::channel(CONSENT_URL_QUEUE);
        let (client_version, client_version_rx) = watch::channel(None);
        let map_url = p
            .config
            .server_url
            .join("machine/map")
            .expect("the control URL takes a path");
        let hosted_services = WatchStream::from_changes(p.config.hosted_services.subscribe());
        let services_hash = crate::services_hash(&p.config.advertised_vip_services());
        let ssh_servers = WatchStream::from_changes(p.config.ssh_servers.subscribe());
        let ssh_host_keys = p.config.ssh_servers.host_keys();
        let client_loop = Self {
            shared: Arc::new(Shared {
                config: p.config,
                signed_auth_key: signs_new_node_key(p.auth_key.as_deref()),
                auth_key: p.auth_key,
                connector: p.connector,
                netmap_cache: p.netmap_cache,
                map_url,
            }),
            node_pair: Arc::new(p.keys.node_keys.clone()),
            keys: p.keys,
            epoch: p.epoch,
            // The caller registered under `gen` before the loop starts.
            auth: AuthMachine {
                goal: None,
                login_gen: p.login_gen,
                logged_in: true,
            },
            m: Machines {
                login: None,
                login_backoff: ControlBackoff::default(),
                map: MapMachine::default(),
                lite: LiteMachine::default(),
                pings: FuturesUnordered::new(),
                pinging: Vec::new(),
                last_ping: PingDedupe::default(),
                carried: WatchStream::from_changes(carried.clone()),
                hosted_services,
                services_hash,
                ssh_servers,
                ssh_host_keys,
                logout: None,
                paused: false,
                next: 0,
            },
            cmd_rx,
            cmd_peek: None,
            carried,
            status_tx,
            outbox: Outbox::default(),
            fold: MapSessionFold::default(),
            pauses: Arc::default(),
            paused_at: None,
            link,
            link_paused: false,
            outages_seen: 0,
            login_waits: false,
            link_open: true,
            control_time,
            consent_urls,
            last_consent_url: None,
            client_version,
            connected,
            logout_done: Vec::new(),
        };
        let handle = ControlHandle {
            cmd: cmd_tx,
            carried: carried_tx,
            connected: connected_rx,
            pauses: client_loop.pauses.clone(),
            link: link_tx,
            ingress_active,
        };
        let sideband = Sideband {
            control_time: control_time_rx,
            consent_urls: consent_urls_rx,
            client_version: client_version_rx,
        };
        (client_loop, handle, StatusReceiver(status_rx), sideband)
    }

    /// Begin the first registration, before [`run`](Self::run).
    fn register_first(&mut self, guard: Option<RotationGuard>, flags: LoginFlags) {
        self.auth.logged_in = false;
        let trial = flags.new_node_key.then(ts_keys::NodeKeyPair::new);
        self.auth.goal = Some(Goal {
            first: true,
            url: None,
            made_key: trial.is_some(),
            trial,
            guard,
        });
        self.start_login(None, core::time::Duration::ZERO);
    }

    pub(super) async fn run(mut self) {
        loop {
            // Commands: everything queued now, at most a queue's worth, before this iteration's
            // delivery, so a goal change purges obsolete login results before they go out.
            for _ in 0..COMMAND_QUEUE {
                let command = match self.cmd_peek.take() {
                    Some(command) => command,
                    None => match self.cmd_rx.try_recv() {
                        Ok(command) => command,
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => return self.finish(),
                    },
                };
                self.on_command(command);
            }
            // Delivery: a few statuses, each only with room in the channel.
            let mut closed = false;
            for _ in 0..DELIVERY_BUDGET {
                if !self.outbox.has_pending() {
                    break;
                }
                match self.status_tx.try_reserve() {
                    Ok(permit) => permit.send(self.outbox.pop().expect("pending")),
                    Err(mpsc::error::TrySendError::Full(())) => break,
                    Err(mpsc::error::TrySendError::Closed(())) => {
                        closed = true;
                        break;
                    }
                }
            }
            if closed {
                return self.finish();
            }
            // The link first: cancelling can queue a status that takes the outbox to its bound.
            self.apply_link();
            self.update_pause();
            self.maybe_start_attempt();
            self.maybe_start_lite();

            let pending = self.outbox.has_pending();
            let wake = tokio::select! {
                biased;
                () = self.status_tx.closed() => Wake::Closed,
                changed = self.link.changed(), if self.link_open => {
                    self.link_open = changed.is_ok();
                    Wake::Link
                }
                work = self.m.next() => Wake::Work(work),
                command = self.cmd_rx.recv(), if self.cmd_peek.is_none() => Wake::Command(command),
                permit = self.status_tx.reserve(), if pending => match permit {
                    Ok(permit) => {
                        permit.send(self.outbox.pop().expect("pending"));
                        Wake::Room
                    }
                    Err(_) => Wake::Closed,
                },
            };
            match wake {
                Wake::Closed | Wake::Command(None) => return self.finish(),
                Wake::Command(Some(command)) => self.cmd_peek = Some(command),
                Wake::Room | Wake::Link => {}
                Wake::Work(work) => self.on_work(work),
            }
        }
    }

    fn finish(mut self) {
        tracing::debug!("control client run loop ended");
        self.end_attempt();
    }

    /// A status with the login and map-poll facts as they are now.
    fn status(&self) -> Status {
        Status {
            source: StatusSource::Client,
            epoch: self.epoch,
            auth: None,
            err: None,
            logged_in: self.auth.logged_in && self.auth.goal.is_none(),
            auth_cant_continue: !self.auth.logged_in
                && self.auth.goal.as_ref().is_none_or(|g| g.url.is_some()),
            in_map_poll: self.m.map.in_map_poll,
            map: None,
            persist: None,
        }
    }

    /// The committed node key, for whoever stores it.
    fn persist(&mut self) -> Persist {
        if self.node_pair.public != self.keys.node_keys.public {
            self.node_pair = Arc::new(self.keys.node_keys.clone());
        }
        Persist::new(self.node_pair.clone(), self.keys.old_node_key)
    }

    fn update_pause(&mut self) {
        let at_bound = self.outbox.at_bound();
        if at_bound == self.m.paused {
            return;
        }
        self.m.paused = at_bound;
        self.pauses
            .paused
            .store(at_bound, core::sync::atomic::Ordering::Relaxed);
        let now = tokio::time::Instant::now();
        if at_bound {
            let pauses = self
                .pauses
                .count
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed)
                + 1;
            self.paused_at = Some(now);
            let (held, maps) = self.outbox.occupancy();
            tracing::warn!(
                held,
                maps,
                pauses,
                "control status consumer is behind; pausing the map poll until it catches up"
            );
        } else {
            let paused_for = self.paused_at.take().map(|at| now - at).unwrap_or_default();
            tracing::info!(?paused_for, "control status consumer caught up; resuming");
            // The stalled read was ours: give the attempt a fresh watchdog period, and do not let
            // the pause count against a reconnect wait.
            if let Some(attempt) = self.m.map.attempt.as_mut() {
                attempt.watchdog.rearm();
            }
            if let Some(wait) = self.m.map.wait.as_mut() {
                let deadline = wait.deadline() + paused_for;
                wait.as_mut().reset(deadline);
            }
        }
    }

    /// Apply the host link (Go `SetPaused`, `auto.go:220-238`): every down edge since the last
    /// iteration cancels the attempt (its registration and non-streaming update), the reconnect
    /// wait and the update retry, and resets the map backoff (`auto.go:635-637`), even when the
    /// link is up again already. A down edge also cancels the login request (Go cancels the auth
    /// context, `auto.go:229-230`); its goal stays, and the request starts again once the link is
    /// up (`authRoutine` waits for the unpause, `auto.go:320`). The goal, keys and epoch are not
    /// touched.
    fn apply_link(&mut self) {
        let level = *self.link.borrow_and_update();
        if level.outages != self.outages_seen {
            self.outages_seen = level.outages;
            tracing::info!("host link went down; stopping control requests");
            self.cancel_attempt();
            self.m.map.wait = None;
            self.m.map.backoff.reset();
            self.m.lite.retry = None;
            self.login_waits |= self.m.login.take().is_some();
            self.m.map.registered = None;
        }
        if level.paused != self.link_paused {
            self.link_paused = level.paused;
            if !level.paused {
                tracing::info!("host link is up; resuming control requests");
            }
        }
        if !self.link_paused && core::mem::take(&mut self.login_waits) {
            self.start_login(None, core::time::Duration::ZERO);
        }
    }

    fn on_command(&mut self, command: ControlCommand) {
        match command {
            ControlCommand::Login {
                login_gen,
                flags,
                guard,
            } => {
                tracing::info!(?flags, "login requested");
                self.outbox.purge_auth(Some(login_gen));
                self.auth.login_gen = login_gen;
                let trial = flags.new_node_key.then(ts_keys::NodeKeyPair::new);
                self.auth.goal = Some(Goal {
                    first: false,
                    url: None,
                    made_key: trial.is_some(),
                    guard,
                    trial,
                });
                self.m.map.registered = None;
                self.m.login_backoff.reset();
                self.start_login(None, core::time::Duration::ZERO);
                // Go's `Login` cancels the context the update routine waits on.
                self.m.lite.retry = None;
                self.cancel_attempt();
                self.m.map.wait = None;
            }
            ControlCommand::Logout { epoch, done } => {
                tracing::info!("logout requested");
                // Go `TryLogout`: discard the proposal and expire only the committed key.
                // A cancelled POST may already have reached control (see `submit_logout`).
                self.m.login = None;
                self.m.map.registered = None;
                self.end_attempt();
                self.epoch = epoch;
                self.outbox.clear();
                self.auth.goal = None;
                self.auth.logged_in = false;
                self.m.map.wait = None;
                self.m.map.session = MapSession::default();
                self.fold.reset();
                self.m.lite = LiteMachine::default();
                self.last_consent_url = None;
                self.outbox.push(self.status());
                // One expiry request at a time: a second logout waits for the one in flight,
                // which expires the same key. The waiters are bounded like the command queue.
                self.logout_done.retain(|waiter| !waiter.is_closed());
                if self.logout_done.len() >= COMMAND_QUEUE {
                    drop(done.send(Err(crate::tokio::LogoutError::NetworkError)));
                } else {
                    self.logout_done.push(done);
                }
                if self.m.logout.is_some() {
                    return;
                }
                // Expire the key control accepted, not one a login only proposed.
                let shared = self.shared.clone();
                let keys = self.keys.clone();
                let carried = self.carried.borrow().clone();
                self.m.logout = Some(Box::pin(async move {
                    let rpc = async {
                        let conn = shared.connector.connect().await.map_err(|e| {
                            tracing::warn!(error = %e, "connecting to control to log out");
                            crate::tokio::LogoutError::NetworkError
                        })?;
                        let control_url = &shared.config.server_url;
                        crate::tokio::logout::logout_with(
                            &shared.config,
                            &carried,
                            control_url,
                            &keys,
                            &conn,
                        )
                        .await
                    };
                    tokio::time::timeout(crate::tokio::logout::LOGOUT_TIMEOUT, rpc)
                        .await
                        .unwrap_or(Err(crate::tokio::LogoutError::NetworkError))
                }));
            }
        }
    }

    fn on_work(&mut self, work: Work) {
        match work {
            Work::Login(result) => self.on_login(result),
            Work::Map(event) => self.on_map_event(event),
            Work::Watchdog => {
                if let Some(attempt) = self.m.map.attempt.as_ref() {
                    attempt.watchdog.log_timeout();
                }
                self.on_attempt_end(Err(Error::NetworkError(crate::Operation::MapRequest)));
            }
            Work::Reconnect => {}
            Work::Lite(result) => self.on_lite_done(result),
            Work::LiteRetry => self.m.lite.pending = true,
            Work::Ping(url) => self.m.pinging.retain(|u| *u != url),
            Work::Carried => self.m.lite.pending = true,
            Work::HostedServices => {
                // Go sends the Hostinfo only when `ServicesHash` changes
                // (`maybeUpdateHostinfoServicesHashLocked`, `ipn/ipnlocal/serve.go:1884-1891`).
                let hash = crate::services_hash(&self.shared.config.advertised_vip_services());
                if hash != self.m.services_hash {
                    self.m.lite.pending = true;
                }
            }
            Work::SshServers => {
                if self.shared.config.ssh_servers.host_keys() != self.m.ssh_host_keys {
                    self.m.lite.pending = true;
                }
            }
            Work::LoggedOut(result) => {
                for done in self.logout_done.drain(..) {
                    drop(done.send(result.clone()));
                }
            }
        }
    }

    /// One registration under the submitted goal. Its own wait and deadline leave the map
    /// free to stream and reconnect while the user visits an auth URL (Go `authRoutine`).
    fn start_login(&mut self, conn: Option<Http2<BytesBody>>, delay: core::time::Duration) {
        let Some(goal) = &self.auth.goal else {
            return;
        };
        // While the link is down the goal waits; `apply_link` starts its request on the way up.
        if self.link_paused {
            self.m.login = None;
            self.login_waits = true;
            return;
        }
        let mut keys = self.keys.clone();
        if let Some(trial) = &goal.trial {
            install_trial(&mut keys, trial.clone());
        }
        // A new key that the auth key signs needs no guard.
        let guard = goal
            .trial
            .as_ref()
            .filter(|_| !self.shared.signed_auth_key)
            .and(goal.guard.clone());
        let followup = goal.url.clone();
        let shared = self.shared.clone();
        let carried = self.carried.clone();
        self.m.login = Some(Box::pin(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let rpc = async {
                let conn = match conn {
                    Some(conn) => conn,
                    None => shared
                        .connector
                        .connect()
                        .await
                        .map_err(|_| RegistrationError::NetworkError)?,
                };
                let state = carried.borrow().clone();
                // A lock may have appeared during backoff, dial, or the first POST.
                // Go re-signs here (direct.go:741-751). Until then fail uncommitted.
                if guard.is_some_and(|guard| (guard.0)()) {
                    return Err(RegistrationError::Rejected(TAILNET_LOCK_REFUSAL.into()));
                }
                let answer = register_login(
                    &shared.config,
                    &state,
                    &shared.config.server_url,
                    shared.auth_key.as_deref(),
                    followup.as_ref(),
                    &keys,
                    &conn,
                )
                .await?;
                Ok((conn, answer))
            };
            tokio::time::timeout(SIDE_REQUEST_TIMEOUT, rpc)
                .await
                .unwrap_or(Err(RegistrationError::NetworkError))
        }));
    }

    /// Apply a submitted registration before polling either machine again. Only the current
    /// goal's future is polled, so a superseded request cannot commit a key.
    fn on_login(&mut self, answer: LoginResult) {
        let mut new_key = false;
        let Some(goal) = self.auth.goal.as_mut() else {
            return;
        };
        // Control refuses the key of a first registration, so the login at the old URL cannot end
        // well either. The next request asks anew.
        if goal.first && matches!(answer, Ok((_, LoginAnswer::Expired | LoginAnswer::Demand))) {
            goal.url = None;
        }
        // Control sends the old signature back when Tailnet Lock is on. Only an auth key that carries
        // its own credential signs a new key then.
        let may_rotate = match &answer {
            Ok((_, LoginAnswer::Expired)) => true,
            Ok((_, LoginAnswer::Demand)) => self.shared.signed_auth_key,
            _ => false,
        };
        let result = match answer {
            Ok((conn, _)) if may_rotate && goal.url.is_none() && !goal.made_key => {
                // Go `doLoginOrRegen` (`direct.go:536-547`). Remember this key before the
                // second call so a timeout or transport failure cannot regenerate again.
                goal.trial = Some(ts_keys::NodeKeyPair::new());
                goal.made_key = true;
                self.start_login(Some(conn), core::time::Duration::ZERO);
                return;
            }
            Ok((_, LoginAnswer::Expired)) => Err(RegistrationError::Internal(
                super::register::InternalErrorKind::NodeKeyExpired,
            )),
            // Go re-signs and registers again (`direct.go:541-544`). Until then stop here.
            Ok((_, LoginAnswer::Demand)) => {
                Err(RegistrationError::Rejected(TAILNET_LOCK_DEMAND.into()))
            }
            Ok((_, LoginAnswer::Url(url))) => {
                Err(RegistrationError::MachineNotAuthorized(Some(url)))
            }
            Ok((conn, LoginAnswer::Commit { authorized })) => {
                // A URL-free answer commits even if admin approval is pending. End the old
                // poll (and its lite update) before changing the key. The login status itself
                // reports that the poll stopped.
                goal.url = None;
                let trial = goal.trial.take();
                new_key = trial.is_some();
                self.end_attempt();
                self.m.map.wait = None;
                if let Some(trial) = trial {
                    install_trial(&mut self.keys, trial);
                    self.m.map.session = MapSession::default();
                }
                if authorized {
                    self.keys.clear_old_node_key();
                    self.m.map.registered = Some(conn);
                    Ok(())
                } else {
                    Err(RegistrationError::MachineNotAuthorized(None))
                }
            }
            Err(RegistrationError::FollowupGone) => {
                // Control consumed or expired the follow-up URL (HTTP 410): clear only the URL
                // and retry with the same trial key, keeping the URL on ordinary transport errors.
                goal.url = None;
                Err(RegistrationError::FollowupGone)
            }
            Err(e) => Err(e),
        };
        let first = self.auth.goal.as_ref().is_some_and(|goal| goal.first);
        let delay = match &result {
            Err(RegistrationError::RateLimited(rle)) => rle.wait(),
            // Nothing changes until an admin acts.
            Err(RegistrationError::MachineNotAuthorized(None)) if first => APPROVAL_POLL,
            Err(RegistrationError::MachineNotAuthorized(Some(url)))
                if self.auth.goal.as_ref().and_then(|g| g.url.as_ref()) != Some(url) =>
            {
                self.m.login_backoff.reset();
                core::time::Duration::ZERO
            }
            Err(_) => self.m.login_backoff.next_login_delay(&mut rand::rng()),
            Ok(()) => core::time::Duration::ZERO,
        };
        // Control knows this node by the new key from now on, so it goes out with the login's result.
        // Go sends it with the next netmap (`auto.go:730-732`): a crash before that loses the key.
        let persist = new_key.then(|| self.persist());
        if let Some(outcome) = self.auth.on_registered(result) {
            self.outbox.push(Status {
                auth: Some(outcome),
                persist,
                ..self.status()
            });
        }
        if self.auth.goal.is_some() {
            self.start_login(None, delay);
        }
    }

    /// Start a map attempt when the client is logged in or has a goal, no attempt runs, the
    /// reconnect wait is over and the status stream is not at its bound.
    fn maybe_start_attempt(&mut self) {
        let map = &mut self.m.map;
        // A login waits for a logout's expiry request, so the expiry cannot land after the new
        // registration of the same key.
        if self.m.paused
            || self.link_paused
            || self.m.logout.is_some()
            || map.attempt.is_some()
            || map.wait.is_some()
            || !(self.auth.logged_in || self.auth.goal.is_some())
            // A pending URL allows the old key to poll, but a login after logout has no
            // live registration. No reconnect registers a key over an outstanding login.
            || (self.m.login.is_some()
                && !(self.auth.logged_in && self.auth.goal.as_ref().is_some_and(|g| g.url.is_some())))
        {
            return;
        }
        // The netmap cache refused a frame of the session, or its netmap differed from the fold
        // after one: resuming it would bring frames that build on that one, and the cache would
        // refuse the whole poll or never write again. Open a new session, as Go does for every
        // poll (`direct.go:1236`).
        if map.session.baseline
            && self
                .shared
                .netmap_cache
                .as_ref()
                .is_some_and(NetmapCacheWriter::needs_fresh_session)
        {
            tracing::info!(
                "the netmap cache fell behind the map session; the next poll opens a new session"
            );
            map.session = MapSession::default();
        }
        let requested = if map.session.baseline {
            map.session.handle.clone()
        } else {
            String::new()
        };
        // Go dedups consent URLs per map session (`sess.lastPopBrowserURL`).
        self.last_consent_url = None;
        let watchdog = MapPollWatchdog::new(self.connected.clone());
        let deadline = Box::pin(tokio::time::sleep_until(watchdog.deadline()));
        let start = if let Some(conn) = map.registered.take() {
            PollStart::Registered(conn)
        } else if self.m.login.is_some() {
            PollStart::Committed
        } else {
            PollStart::Register
        };
        let events = attempt_events(
            start,
            self.shared.clone(),
            self.keys.clone(),
            self.carried.clone(),
            MapSession {
                handle: requested.clone(),
                seq: if requested.is_empty() {
                    0
                } else {
                    map.session.seq
                },
                baseline: !requested.is_empty(),
            },
            watchdog.clone(),
        );
        map.attempt = Some(Attempt {
            events,
            watchdog,
            deadline,
            requested,
            open: None,
            needs_full: false,
            opened_map: false,
            received_frame: false,
            register_failed: false,
            conn: None,
        });
    }

    /// Drop the map attempt and everything that used its connection. Returns it, and whether
    /// the client was in the map poll.
    fn end_attempt(&mut self) -> Option<(Attempt, bool)> {
        let attempt = self.m.map.attempt.take()?;
        set_connected(&self.connected, false);
        self.m.lite.inflight = None;
        Some((attempt, core::mem::take(&mut self.m.map.in_map_poll)))
    }

    /// Cancel the map attempt (a login, logout or shutdown), reporting that the map poll stopped.
    fn cancel_attempt(&mut self) {
        if let Some((_, true)) = self.end_attempt() {
            let st = self.status();
            self.outbox.push(st);
        }
    }

    fn on_attempt_end(&mut self, outcome: Result<(), Error>) {
        let Some((attempt, was_in_poll)) = self.end_attempt() else {
            return;
        };
        // The poll's end is reported with its error; a failed registration has reported its
        // own outcome already.
        match &outcome {
            Err(e) if !attempt.register_failed => {
                let st = Status {
                    // Go control/controlclient/auto.go:625-645 reports removal
                    // through the ordinary retrying poll loop.
                    err: Some(match e {
                        Error::Internal(
                            crate::InternalErrorKind::NodeRemoved,
                            crate::Operation::MapRequest,
                        ) => {
                            // Go starts a new map session on each poll (direct.go:1236).
                            // After removal, resuming a delta could reuse the old self node
                            // and report recovery without control sending a new one.
                            self.m.map.session = MapSession::default();
                            StatusError::NodeRemoved
                        }
                        _ => StatusError::Poll(Arc::new(e.clone())),
                    }),
                    ..self.status()
                };
                self.outbox.push(st);
            }
            _ if was_in_poll => {
                let st = self.status();
                self.outbox.push(st);
            }
            _ => {}
        }
        let map = &mut self.m.map;
        let delay = reconnect_delay(
            &outcome,
            attempt.received_frame,
            &mut map.backoff,
            &mut rand::rng(),
        );
        match &outcome {
            Ok(()) => tracing::warn!(
                backoff_ms = delay.as_millis() as u64,
                "netmap stream ended without error, attempting restart"
            ),
            Err(Error::RateLimited(rle)) => tracing::warn!(
                routine = "mapRoutine",
                retry_after = ?rle.retry_after,
                wait = ?delay,
                "control rate-limited the map poll; waiting the delay it asked for"
            ),
            Err(e) => tracing::error!(
                error = %e.for_log(),
                backoff_ms = delay.as_millis() as u64,
                "netmap stream failed, attempting restart"
            ),
        }
        map.wait = Some(Box::pin(tokio::time::sleep(delay)));
    }

    fn on_map_event(&mut self, event: AttemptEvent) {
        match event {
            AttemptEvent::Registered(result) => {
                if let Some(attempt) = self.m.map.attempt.as_mut() {
                    attempt.register_failed = result.is_err();
                }
                if result.is_ok() {
                    // Control accepted this node key: a later rotation anchors on it.
                    self.keys.clear_old_node_key();
                }
                if let Some(outcome) = self.auth.on_registered(result) {
                    self.outbox.push(Status {
                        auth: Some(outcome),
                        ..self.status()
                    });
                }
            }
            AttemptEvent::Streaming(conn) => {
                if let Some(attempt) = self.m.map.attempt.as_mut() {
                    attempt.conn = Some(conn);
                }
                // Publish this node's Hostinfo: control ignores it on the streaming request (Go
                // sends the same non-streaming update once the map poll is up).
                self.m.lite.pending = true;
            }
            AttemptEvent::Frame(frame) => self.on_frame(&frame.json, frame.received_at),
            // A frame control sent that is not a frame this client accepts (an oversized length,
            // a corrupt zstd frame): rejected like an undecodable one, so the next poll resumes
            // nothing (design §2b.2). Go then opens a new map session (`direct.go:1293-1297`):
            // the session the frame belonged to cannot be resumed, since the frame was never
            // installed.
            AttemptEvent::Ended(Err(Error::Internal(
                crate::InternalErrorKind::MessageFormat,
                crate::Operation::MapRequest,
            ))) => {
                tracing::warn!("rejected a map frame; the next poll opens a new session");
                self.reject_frame();
            }
            AttemptEvent::Ended(outcome) => self.on_attempt_end(outcome),
        }
    }

    /// One frame: decode it, decide the session, hand the out-of-band values on, start a c2n
    /// answer, fold it and queue the map status, with no await in between.
    fn on_frame(&mut self, frame: &[u8], received_at: chrono::DateTime<chrono::Utc>) {
        let resp: MapResponse = match serde_json::from_slice(frame) {
            Ok(resp) => resp,
            Err(e) => {
                // The error's category and position only: a `serde_json` message quotes the value
                // it rejected, which can be the self node's log-upload bearer token.
                tracing::error!(
                    category = ?e.classify(),
                    line = e.line(),
                    column = e.column(),
                    "deserializing netmap"
                );
                return self.reject_frame();
            }
        };
        if tracing::enabled!(tracing::Level::TRACE) {
            tracing::trace!(map_response = ?for_trace(&resp));
        }
        let map = &mut self.m.map;
        let Some(attempt) = map.attempt.as_mut() else {
            return;
        };
        attempt.watchdog.response_received();
        attempt.watchdog.resume_stream();
        let keep_alive = resp.keep_alive.unwrap_or(false);
        // The first frame of an attempt decides whether control resumed the session, keep-alive
        // or not. Anything but the handle asked for, no handle included, is a new session: the
        // fold starts empty, and its first response must be a whole map.
        let opening = attempt.open.is_none();
        if opening {
            let resumed = !attempt.requested.is_empty()
                && resp.map_session_handle == attempt.requested.as_str();
            if resumed {
                attempt.open = Some(SessionOpen::Resumed);
            } else {
                attempt.open = Some(SessionOpen::Fresh);
                attempt.needs_full = true;
                map.session = MapSession::default();
                map.session_id += 1;
                map.cursor_n = 0;
                self.fold.reset();
            }
        }
        if !keep_alive && attempt.needs_full && resp.node.is_none() {
            tracing::error!("a new map session's first response has no self node; reconnecting");
            return self.reject_frame();
        }
        advance_session(&mut map.session, &resp, opening);
        if frame_resets_backoff(&resp) {
            attempt.received_frame = true;
        }
        if let Some(plan) = resp.control_dial_plan.clone() {
            self.shared
                .connector
                .update_dial_plan(&DialPlan::from(plan));
        }

        // Go publishes every version it is sent, a keep-alive's too, and never clears the last one
        // (`direct.go:1320-1322`, `ipn/ipnlocal/local.go:4738-4749`).
        if let Some(version) = &resp.client_version {
            self.client_version.send_replace(Some(version.into()));
        }

        let now = crate::tokio::netmap_cache_writer::now();
        // Go ignores a zero `ControlTime` (`direct.go:1323`).
        if let Some(control) = resp.control_time
            && control != go_zero_time()
        {
            self.control_time.send_replace(Some(ControlTimeSample {
                epoch: self.epoch,
                control,
                local_at_receive: received_at,
            }));
        }
        let consent_url = resp.pop_browser_url.as_deref().and_then(|u| {
            u.parse::<Url>()
                .inspect_err(|e| tracing::error!(error = %e, "invalid pop browser url"))
                .ok()
        });
        if let Some(url) = consent_url
            && self.last_consent_url.as_ref() != Some(&url)
        {
            self.last_consent_url = Some(url.clone());
            if let Err(mpsc::error::TrySendError::Full(_)) =
                self.consent_urls.try_send((self.epoch, url))
            {
                tracing::warn!("consent URL queue full; dropping the new URL");
            }
        }
        if let (Some(ping), Some(conn)) = (&resp.ping_request, &attempt.conn) {
            // Go drops a ping whose URL repeats the last one (`direct.go:1307`).
            if !self.m.last_ping.is_unique(&ping.url) {
                tracing::debug!("ping URL repeats the last one; ignoring it");
            } else if self.m.pinging.contains(&ping.url) {
                tracing::debug!("c2n ping already being answered; ignoring the duplicate");
            } else if self.m.pinging.len() >= MAX_PINGS {
                tracing::warn!("too many c2n pings in flight; dropping one");
            } else {
                self.m.pinging.push(ping.url.clone());
                let (ping, conn, shared) = (ping.clone(), conn.clone(), self.shared.clone());
                self.m.pings.push(Box::pin(async move {
                    let answer =
                        handle_ping(&ping, &shared.config.server_url, &conn, &shared.config);
                    if tokio::time::timeout(SIDE_REQUEST_TIMEOUT, answer)
                        .await
                        .is_err()
                    {
                        tracing::warn!("c2n answer timed out");
                    }
                    ping.url
                }));
            }
        }

        // The netmap cache folds every frame on its raw bytes, a keep-alive included (it can open
        // the cache's session), and is written once the runtime has installed the update.
        let cache = self.shared.netmap_cache.as_ref();
        let cache_ack = cache.and_then(|cache| cache.fold(frame, now));
        if keep_alive {
            return;
        }
        self.fold.fold(&resp, frame, now);
        if let Some(cache) = cache {
            cache.check_agrees(&resp, self.fold.map(), attempt.needs_full);
        }
        attempt.needs_full = false;
        self.outbox.keep_maps = self.fold.skip_disabled();
        map.session.baseline = true;
        map.in_map_poll = true;
        map.cursor_n += 1;
        let open = if attempt.opened_map {
            SessionOpen::Continuing
        } else {
            attempt.opened_map = true;
            attempt.open.unwrap_or(SessionOpen::Fresh)
        };
        let cursor = FoldCursor {
            session: SessionId::new(map.session_id),
            n: map.cursor_n,
        };
        // Go sends a netmap status only while logged in and in the map poll.
        if !self.auth.logged_in {
            return;
        }
        let persist = self.persist();
        let st = Status {
            map: Some(MapUpdate {
                cursor,
                change: MapChange::Rebuild {
                    open,
                    map: self.fold.snapshot(cursor),
                },
                cache_ack,
            }),
            persist: Some(persist),
            ..self.status()
        };
        self.outbox.push(st);
    }

    /// A frame that could not be decoded or does not fit its session: the poll ends, and the next
    /// one opens a new session (nothing of this one can be resumed).
    fn reject_frame(&mut self) {
        self.m.map.session = MapSession::default();
        self.on_attempt_end(Err(Error::Internal(
            crate::InternalErrorKind::MessageFormat,
            crate::Operation::MapRequest,
        )));
    }

    /// Send the node's current state in one non-streaming update when it changed, nothing is in
    /// flight, a map attempt has its connection, and no rate limit or failure backoff is running.
    fn maybe_start_lite(&mut self) {
        let lite = &mut self.m.lite;
        if !lite.pending || lite.inflight.is_some() || lite.retry.is_some() {
            return;
        }
        let Some(attempt) = self.m.map.attempt.as_ref() else {
            return;
        };
        let Some(conn) = attempt.conn.clone() else {
            return;
        };
        lite.pending = false;
        let (shared, keys) = (self.shared.clone(), self.keys.clone());
        let carried = self.carried.borrow().clone();
        let watchdog = attempt.watchdog.clone();
        // One snapshot of the hosted services and SSH host keys for both the dedup and the
        // request: the registries can change on another thread before the request is built.
        let services_hash = crate::services_hash(&shared.config.advertised_vip_services());
        self.m.services_hash.clone_from(&services_hash);
        let ssh_host_keys = shared.config.ssh_servers.host_keys();
        self.m.ssh_host_keys.clone_from(&ssh_host_keys);
        lite.inflight = Some(Box::pin(async move {
            watchdog.startup_request_started();
            let mut request = MapRequests::new(&keys, &shared.config);
            request.services_hash = services_hash;
            request.ssh_host_keys = ssh_host_keys;
            let result = tokio::time::timeout(
                SIDE_REQUEST_TIMEOUT,
                send_update(request.update(&carried), &shared.map_url, &conn),
            )
            .await
            .unwrap_or_else(|_elapsed| {
                tracing::warn!("map update timed out");
                Err(Error::NetworkError(crate::Operation::MapRequest))
            });
            watchdog.startup_request_finished();
            result
        }));
    }

    fn on_lite_done(&mut self, result: Result<Option<tokio::time::Instant>, Error>) {
        let lite = &mut self.m.lite;
        match result {
            Ok(None) => lite.backoff.reset(),
            Ok(Some(deadline)) => {
                lite.pending = true;
                lite.retry = Some(Box::pin(tokio::time::sleep_until(deadline)));
            }
            Err(e) => {
                let delay = lite.backoff.next_delay(&mut rand::rng());
                tracing::warn!(error = %e.for_log(), ?delay, "map update failed; retrying");
                lite.pending = true;
                lite.retry = Some(Box::pin(tokio::time::sleep(delay)));
            }
        }
    }
}

/// Go's zero `time.Time`, 0001-01-01T00:00:00Z.
pub(super) fn go_zero_time() -> chrono::DateTime<chrono::Utc> {
    chrono::NaiveDate::from_ymd_opt(1, 1, 1)
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .expect("a valid date")
        .and_utc()
}

/// How long a non-streaming update or a c2n answer may take before it is given up: Go bounds
/// each request (the map request's two-minute watchdog, c2n's one minute to handle and one to
/// reply).
const SIDE_REQUEST_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(120);

/// How often the first registration asks again while the node waits for an admin's approval.
const APPROVAL_POLL: core::time::Duration = core::time::Duration::from_secs(5);

/// How many statuses one iteration hands to the channel before it does other work.
const DELIVERY_BUDGET: usize = 4;

#[cfg(test)]
#[path = "client_loop_tests.rs"]
mod loop_tests;

enum PollStart {
    /// Ordinary startup or reconnect.
    Register,
    /// The submitted login has just registered this key.
    Registered(Http2<BytesBody>),
    /// Poll the committed key while its replacement is awaiting authorization.
    Committed,
}

/// One map attempt as a stream of events: connect, register, send the streaming request, then
/// decompress each frame. Everything in flight lives in the
/// stream, so the loop pauses the attempt by not polling it.
fn attempt_events(
    start: PollStart,
    shared: Arc<Shared>,
    keys: ts_keys::NodeState,
    carried: watch::Receiver<CarriedNodeState>,
    session: MapSession,
    watchdog: MapPollWatchdog,
) -> BoxStream<'static, AttemptEvent> {
    enum Step {
        Connect,
        Request(Option<Http2<BytesBody>>),
        Frames(BoxStream<'static, Result<MapFrame, Error>>),
        Fail(Error),
        Done,
    }
    let first = match start {
        PollStart::Register => Step::Connect,
        PollStart::Registered(conn) => Step::Request(Some(conn)),
        PollStart::Committed => Step::Request(None),
    };
    futures_util::stream::unfold(first, move |step| {
        let (shared, keys, carried, session, watchdog) = (
            shared.clone(),
            keys.clone(),
            carried.clone(),
            session.clone(),
            watchdog.clone(),
        );
        async move {
            match step {
                Step::Connect => {
                    watchdog.set_phase(PollPhase::Connect);
                    let conn = match shared.connector.connect().await {
                        Ok(conn) => conn,
                        Err(e) => return Some((AttemptEvent::Ended(Err(e)), Step::Done)),
                    };
                    // Re-register on every reconnect, with the current routes and hostname, so a
                    // reconnect does not revert a runtime change at control.
                    watchdog.set_phase(PollPhase::Register);
                    let state = carried.borrow().clone();
                    let result = crate::tokio::register(
                        &shared.config,
                        &state,
                        &shared.config.server_url,
                        shared.auth_key.as_deref(),
                        None,
                        &keys,
                        &[],
                        &conn,
                    )
                    .await;
                    let next = match &result {
                        Ok(()) => Step::Request(Some(conn)),
                        Err(e) => Step::Fail(e.clone().into()),
                    };
                    Some((AttemptEvent::Registered(result), next))
                }
                Step::Request(conn) => {
                    let conn = match conn {
                        Some(conn) => conn,
                        None => match shared.connector.connect().await {
                            Ok(conn) => conn,
                            Err(e) => return Some((AttemptEvent::Ended(Err(e)), Step::Done)),
                        },
                    };
                    let state = carried.borrow().clone();
                    let requests = MapRequests::new(&keys, &shared.config);
                    watchdog.set_phase(PollPhase::MapResponseHeaders);
                    match send_map_request(
                        requests.streaming(&session, &state),
                        &shared.map_url,
                        &conn,
                    )
                    .await
                    {
                        Ok(reader) => {
                            // The cache folds each frame on its raw bytes; the poll's first frame
                            // starts its netmap afresh unless control resumed `session`.
                            if let Some(cache) = &shared.netmap_cache {
                                cache.begin_stream(&session.handle);
                            }
                            tracing::info!("netmap stream started");
                            let frames = map_stream_with_watchdog(reader, watchdog.clone()).boxed();
                            Some((AttemptEvent::Streaming(conn), Step::Frames(frames)))
                        }
                        Err(e) => Some((AttemptEvent::Ended(Err(e.into())), Step::Done)),
                    }
                }
                Step::Frames(mut frames) => Some(match frames.next().await {
                    Some(Ok(frame)) => (AttemptEvent::Frame(frame), Step::Frames(frames)),
                    Some(Err(e)) => (AttemptEvent::Ended(Err(e)), Step::Done),
                    None => (AttemptEvent::Ended(Ok(())), Step::Done),
                }),
                Step::Fail(e) => Some((AttemptEvent::Ended(Err(e)), Step::Done)),
                Step::Done => None,
            }
        }
    })
    .boxed()
}

/// Send a non-streaming map update. A rate limit returns the time the update may be retried.
async fn send_update(
    request: ts_control_serde::MapRequest<'_>,
    map_url: &Url,
    h2_client: &Http2<BytesBody>,
) -> Result<Option<tokio::time::Instant>, Error> {
    match send_map_request(request, map_url, h2_client).await {
        Ok(_) => Ok(None),
        Err(MapStreamError::RateLimited(rle)) => Ok(Some(update_retry_deadline(&rle))),
        Err(e) => Err(e.into()),
    }
}

/// When a rate-limited update may be retried: after [`RateLimitError::wait`], which caps control's
/// delay at five minutes (Go `updateRoutine` calls `waitRetryAfter`).
fn update_retry_deadline(rle: &RateLimitError) -> tokio::time::Instant {
    let wait = rle.wait();
    tracing::warn!(
        routine = "updateRoutine",
        retry_after = ?rle.retry_after,
        ?wait,
        "control rate-limited a map update; sending the current state after the delay"
    );
    tokio::time::Instant::now() + wait
}

/// Builds the map requests a poll sends, each from the whole current [`CarriedNodeState`], so none
/// of them reverts a runtime change at control.
struct MapRequests<'a> {
    node_keys: &'a ts_keys::NodeState,
    config: &'a crate::Config,
    client_name: String,
    /// Host-environment facts advertised on every map poll, so control persistently sees a dense,
    /// genuine-looking Hostinfo (OS / version / arch / machine) rather than an empty shell.
    host: crate::hostinfo::HostInfoData,
    /// Advertise-side VIP services: the validated hosted-service set hashed into
    /// `HostInfo.ServicesHash`. Empty config -> empty hash -> wire field omitted.
    services_hash: String,
    /// The host keys of the SSH servers now running (Go `hi.SSH_HostKeys`).
    ssh_host_keys: Vec<String>,
    /// Whether an upgrade of the distribution turned off the package source of Tailscale.
    apt_source_disabled: bool,
}

impl<'a> MapRequests<'a> {
    fn new(node_keys: &'a ts_keys::NodeState, config: &'a crate::Config) -> Self {
        Self {
            node_keys,
            config,
            client_name: config.format_client_name(),
            host: crate::hostinfo::HostInfoData::detect(),
            services_hash: crate::services_hash(&config.advertised_vip_services()),
            ssh_host_keys: config.ssh_servers.host_keys(),
            apt_source_disabled: crate::hostinfo::apt_source_is_disabled(),
        }
    }

    /// The streaming request that opens the netmap poll, resuming `session`.
    fn streaming<'b>(
        &'b self,
        session: &'b MapSession,
        carried: &'b CarriedNodeState,
    ) -> ts_control_serde::MapRequest<'b> {
        let builder = MapRequestBuilder::new(self.node_keys)
            .keep_alive(true)
            .omit_peers(false)
            .stream(true);
        let builder = self
            .with_hostinfo(builder)
            .map_session(&session.handle, session.seq)
            .debug_flags(self.debug_flags(carried));
        carried.apply_hostinfo(builder, self.config).build()
    }

    /// A non-streaming Hostinfo update: the one sent once the poll is up, and each side
    /// command's.
    fn update<'b>(&'b self, carried: &'b CarriedNodeState) -> ts_control_serde::MapRequest<'b> {
        let builder = MapRequestBuilder::new(self.node_keys)
            .keep_alive(false)
            .omit_peers(true)
            .stream(false)
            .debug_flags(self.debug_flags(carried));
        carried
            .apply_hostinfo(self.with_hostinfo(builder), self.config)
            .build()
    }

    /// What is wrong with the node, in Go's words and order (`MapRequest.DebugFlags`,
    /// `control/controlclient/direct.go:1136-1147`).
    ///
    /// `netstack` is no warning: the node forwards for its subnet routes in user space. For that
    /// reason `warn-ip-forwarding-off` never applies, in Go neither. `warn-network-category-unhealthy`
    /// belongs to a setting of Windows that this library does not change.
    fn debug_flags(&self, carried: &CarriedNodeState) -> Vec<&'static str> {
        let mut flags = vec!["netstack"];
        if carried.router_unhealthy {
            flags.push("warn-router-unhealthy");
        }
        if self.apt_source_disabled {
            flags.push("warn-etc-apt-source-disabled");
        }
        flags
    }

    /// Every map request carries the complete Hostinfo; see [`with_hostinfo`].
    fn with_hostinfo<'b>(&'b self, builder: MapRequestBuilder<'b>) -> MapRequestBuilder<'b> {
        with_hostinfo(
            builder,
            self.config,
            &self.client_name,
            &self.host,
            &self.services_hash,
        )
        .ssh_host_keys(self.ssh_host_keys.iter().map(String::as_str))
    }
}

/// Add this node's complete Hostinfo to a map request. Control replaces a node's Hostinfo
/// wholesale with each non-streaming update, so an update that leaves out a field (services,
/// client version, ...) erases it for every peer; and it ignores Hostinfo on a streaming request
/// (Go `MapRequest.Stream`, version >= 68). Routes and hostname are set per request.
fn with_hostinfo<'a>(
    b: MapRequestBuilder<'a>,
    config: &'a crate::Config,
    client_name: &'a str,
    host: &'a crate::hostinfo::HostInfoData,
    services_hash: &'a str,
) -> MapRequestBuilder<'a> {
    let ingress_enabled = config
        .ingress_active
        .load(core::sync::atomic::Ordering::Relaxed);
    b.client_info(client_name, crate::PKG_VERSION)
        .host_environment(host)
        .request_tags(config.tags.iter().map(String::as_str))
        .services(config.advertised_services())
        .services_hash(services_hash)
        .wire_ingress(config.wire_ingress && !ingress_enabled)
        .ingress_enabled(ingress_enabled)
        .peer_relay(config.relay_server_port.is_some())
        .configuration(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A substantive (non-keep-alive) response with the given session handle + seq.
    fn update(handle: Option<&str>, seq: i64) -> MapResponse<'_> {
        update_ka(handle, seq, false)
    }

    /// A response with an explicit keep-alive flag, for the backoff-reset gate tests.
    fn update_ka(handle: Option<&str>, seq: i64, keep_alive: bool) -> MapResponse<'_> {
        MapResponse {
            map_session_handle: handle.unwrap_or_default().into(),
            seq,
            keep_alive: Some(keep_alive),
            ..MapResponse::default()
        }
    }

    #[test]
    fn advance_session_captures_handle_and_seq() {
        let mut session = MapSession::default();

        advance_session(&mut session, &update(Some("sess-1"), 5), true);

        assert_eq!(session.handle, "sess-1");
        assert_eq!(session.seq, 5);
    }

    #[test]
    fn advance_session_keepalive_preserves_cursor() {
        let mut session = MapSession {
            handle: "sess-1".to_owned(),
            seq: 7,
            baseline: false,
        };

        // Keep-alive: no handle, seq == 0. The cursor must not regress.
        advance_session(&mut session, &update(None, 0), false);

        assert_eq!(session.handle, "sess-1");
        assert_eq!(session.seq, 7);
    }

    #[test]
    fn advance_session_resets_seq_on_new_handle() {
        let mut session = MapSession {
            handle: "sess-1".to_owned(),
            seq: 42,
            baseline: false,
        };

        // Control started a fresh session: a new handle must reset seq so we never carry a stale
        // cursor from the prior session.
        advance_session(&mut session, &update(Some("sess-2"), 0), true);

        assert_eq!(session.handle, "sess-2");
        assert_eq!(session.seq, 0);
    }

    /// Review 89 R1-H4: a different handle on a later response of the poll is not adopted; the
    /// cursor is dropped, so the next poll offers no handle.
    #[test]
    fn advance_session_drops_the_cursor_on_a_late_new_handle() {
        let mut session = MapSession {
            handle: "sess-1".to_owned(),
            seq: 42,
            baseline: true,
        };

        advance_session(&mut session, &update(Some("sess-2"), 43), false);

        assert_eq!(session.handle, "");
        assert_eq!(session.seq, 0);
        assert!(!session.baseline);
    }

    #[test]
    fn advance_session_same_handle_keeps_seq() {
        let mut session = MapSession {
            handle: "sess-1".to_owned(),
            seq: 10,
            baseline: false,
        };

        // Re-issuing the same handle (not a new session) must not reset the cursor.
        advance_session(&mut session, &update(Some("sess-1"), 0), false);

        assert_eq!(session.handle, "sess-1");
        assert_eq!(session.seq, 10);
    }

    /// The backoff-reset gate keys on the `KeepAlive` flag, NOT on `seq`. A bare keep-alive must NOT
    /// flag progress (else a keep-alive-only-then-close server pins the backoff at the bottom — the
    /// deviation this fixes). A substantive netmap MUST reset **even when its `seq` is 0** — a
    /// control plane without map-session resumption (e.g. Headscale) leaves `seq == 0` on every
    /// response including full netmaps, so gating on `seq` would never reset the backoff against a
    /// healthy such server (a silent regression worse than the original bug). Mirrors Go, which
    /// classifies keep-alives solely by the `KeepAlive` bool and resets on every non-keep-alive
    /// netmap (`UpdateFullNetmap`), never consulting `seq`.
    #[test]
    fn backoff_reset_keys_on_keepalive_not_seq() {
        // Keep-alives never reset, regardless of seq or handle.
        assert!(
            !frame_resets_backoff(&update_ka(None, 0, true)),
            "a keep-alive must not reset the backoff"
        );
        assert!(
            !frame_resets_backoff(&update_ka(Some("sess-1"), 0, true)),
            "a session-opening keep-alive must not reset the backoff"
        );

        // Substantive responses reset — INCLUDING seq == 0 (the Headscale / no-resumption case).
        // This is the regression guard: gating on `seq != 0` would FAIL this assertion.
        assert!(
            frame_resets_backoff(&update_ka(None, 0, false)),
            "a substantive netmap with seq==0 (Headscale-style) MUST reset the backoff"
        );
        assert!(
            frame_resets_backoff(&update_ka(Some("sess-1"), 0, false)),
            "a session-opening substantive netmap with seq==0 MUST reset the backoff"
        );
        // And the seq-bearing (SaaS resume-cursor) case still resets.
        assert!(
            frame_resets_backoff(&update_ka(Some("sess-1"), 1, false)),
            "a substantive response with a resume cursor (seq==1) must reset the backoff"
        );
    }

    #[test]
    fn advance_session_rejects_overlong_handle() {
        let mut session = MapSession::default();
        let huge = "a".repeat(MAX_SESSION_HANDLE_LEN + 1);

        advance_session(&mut session, &update(Some(&huge), 3), true);

        // The handle is rejected (cursor handle stays empty); seq still advances.
        assert_eq!(session.handle, "");
        assert_eq!(session.seq, 3);
    }

    #[test]
    fn advance_session_rejects_non_graphic_handle() {
        let mut session = MapSession::default();

        // A handle with control/whitespace bytes (log-injection risk) is rejected.
        advance_session(&mut session, &update(Some("bad\nhandle"), 1), true);

        assert_eq!(session.handle, "");
        assert_eq!(session.seq, 1);
    }

    /// The backoff delay for a given `n` must always land in `[0.5, 1.5)` of the unjittered
    /// `min(n²·10ms, MAP_BACKOFF_MAX)` — the Go `util/backoff` envelope. Probing each `n` with a
    /// fresh fixed-`n` `ControlBackoff` (the same technique `ts_runtime` uses for `DerpBackoff`)
    /// keeps the assertion independent of the process RNG.
    #[test]
    fn control_backoff_delay_is_within_the_go_jitter_envelope() {
        let mut rng = rand::rng();
        for n in 0u32..80 {
            let unjittered_ms = u64::from(n)
                .saturating_mul(u64::from(n))
                .saturating_mul(10)
                .min(MAP_BACKOFF_MAX.as_millis() as u64);
            let unjittered = core::time::Duration::from_millis(unjittered_ms);

            // 100 draws per n to exercise the jitter range.
            for _ in 0..100 {
                let mut probe = ControlBackoff { n };
                let d = probe.next_delay(&mut rng);
                if unjittered.is_zero() {
                    // n=0: the unjittered base is 0, so any jitter factor still yields exactly 0.
                    assert_eq!(d, core::time::Duration::ZERO, "n=0 delay must be zero");
                } else {
                    assert!(
                        d >= unjittered.mul_f64(0.5) && d < unjittered.mul_f64(1.5),
                        "n={n}: delay {d:?} outside [0.5,1.5) x {unjittered:?}"
                    );
                }
            }
        }
    }

    /// The delay grows monotonically (in expectation) until the cap, then is bounded by the cap's
    /// jitter envelope. We assert the *unjittered* schedule directly via the cap: by `n` large
    /// enough that `n²·10ms >= 30s`, every draw is `< 1.5 × 30s` and `>= 0.5 × 30s`.
    #[test]
    fn control_backoff_saturates_at_the_cap() {
        let mut rng = rand::rng();
        // 30_000ms / 10 = 3000 = 55² (54.7..), so n >= 55 is past the cap.
        let mut probe = ControlBackoff { n: 1000 };
        let d = probe.next_delay(&mut rng);
        assert!(
            d >= MAP_BACKOFF_MAX.mul_f64(0.5) && d < MAP_BACKOFF_MAX.mul_f64(1.5),
            "saturated delay {d:?} outside the cap's jitter envelope"
        );
        // A huge `n` must not overflow the n²·10 multiply (saturating math).
        let mut probe = ControlBackoff { n: u32::MAX };
        let d = probe.next_delay(&mut rng);
        assert!(d < MAP_BACKOFF_MAX.mul_f64(1.5), "overflowed at u32::MAX");
    }

    /// `reset()` returns the schedule to the bottom: after several advances, a reset makes the next
    /// delay the `n=0` delay (which is zero — `0²·10ms`), and the counter climbs again from there.
    #[test]
    fn control_backoff_reset_returns_to_bottom() {
        let mut rng = rand::rng();
        let mut bo = ControlBackoff::default();

        // Advance a few times.
        for _ in 0..5 {
            let _ = bo.next_delay(&mut rng);
        }
        assert!(bo.n > 0, "counter advanced");

        bo.reset();
        assert_eq!(bo.n, 0, "reset zeroes the counter");

        // The n=0 draw is 0ms (0²·10ms · jitter == 0), and the counter advances to 1 afterward.
        let d = bo.next_delay(&mut rng);
        assert_eq!(d, core::time::Duration::ZERO, "n=0 delay is zero");
        assert_eq!(bo.n, 1, "counter advances after the n=0 draw");
    }

    /// The load-bearing anti-DoS gate: [`reconnect_delay_after_poll`] resets the schedule ONLY when
    /// the poll delivered a frame. A poll that delivered ZERO frames (the clean-EOF hot-loop, a
    /// watchdog kill, or a frame swallowed to `None`) must NOT reset, so a zero-progress control
    /// server escalates up the schedule instead of being hammered at full speed.
    ///
    /// This pins the gate that protects the whole fix: if a future change resets the backoff on the
    /// poll-*end* path (e.g. unconditionally on `Ok(())`) instead of on frame receipt, this test
    /// fails — the frameless branch would start returning the `n=0` (zero) delay.
    #[test]
    fn reconnect_delay_resets_only_when_a_frame_arrived() {
        let mut rng = rand::rng();
        let mut backoff = ControlBackoff::default();

        // A run of frameless polls (zero progress) must escalate: each delay strictly larger than
        // the last in expectation, and crucially NONE collapses back to the n=0 zero delay.
        let mut last_n = backoff.n;
        for i in 0..6 {
            let d = reconnect_delay_after_poll(false, &mut backoff, &mut rng);
            assert!(
                backoff.n > last_n,
                "frameless poll {i} must advance the counter (no reset)"
            );
            last_n = backoff.n;
            if i > 0 {
                // Past n=0, a frameless reconnect is never the zero delay (the hot-loop we fixed).
                assert!(
                    d > core::time::Duration::ZERO,
                    "frameless reconnect {i} must be delayed, not a 0ms spin"
                );
            }
        }

        // Now a poll that DID receive a frame resets the schedule: the next delay is the n=0 zero
        // delay (immediate reconnect for a healthy, progressing poll), and the counter is back to 1.
        let d = reconnect_delay_after_poll(true, &mut backoff, &mut rng);
        assert_eq!(
            d,
            core::time::Duration::ZERO,
            "a poll that delivered a frame resets to the immediate (n=0) reconnect"
        );
        assert_eq!(backoff.n, 1, "reset then one draw leaves the counter at 1");
    }

    fn ep(addr: &str, ty: ts_control_serde::EndpointType) -> ts_control_serde::Endpoint {
        ts_control_serde::Endpoint {
            endpoint: addr.parse().unwrap(),
            ty,
        }
    }

    /// THE load-bearing invariant: carried NetInfo is sent WHOLE on every request, never partial.
    /// After a `SetDerpHomeRegion` sets the home region, a subsequent `SetEndpoints` (which sets the
    /// UDP/NAT facets) must STILL carry the home region — otherwise control would see `PreferredDERP`
    /// absent (→ 0) and flap the node's home relay. Mirror the command-arm mutate-then-build by
    /// driving `CarriedNodeState` + the builder directly (no network).
    // Incremental field mutation is the POINT here: it models the two separate commands
    // (SetDerpHomeRegion, then SetEndpoints) each mutating the carried state in turn, exactly as the
    // run-loop arms do. Struct-init syntax would hide that sequential semantics.
    #[allow(clippy::field_reassign_with_default)]
    #[test]
    fn carried_net_info_sends_whole_set_not_partial() {
        use ts_control_serde::EndpointType::Stun;
        let node_keys = ts_keys::NodeState::generate();
        let mut carried = CarriedNodeState::default();

        // SetDerpHomeRegion: home region 5 + a latency sample.
        carried.preferred_derp = Some(region(5));
        carried.derp_latency = Some(BTreeMap::from([("5-v4".to_owned(), 0.012)]));

        // SetEndpoints arrives next: it sets the UDP/NAT facets...
        let endpoints = [
            ep("203.0.113.7:41641", Stun),
            ep("198.51.100.9:51000", Stun),
        ];
        let stun =
            crate::StunFacts::from_reflexive(&[endpoints[0].endpoint, endpoints[1].endpoint]);
        carried.working_udp = Some(stun.working_udp);
        carried.mapping_varies_by_dest_ip = Some(stun.mapping_varies);

        // ...and the request it builds must carry the WHOLE NetInfo (home region NOT dropped).
        let builder = carried.apply(MapRequestBuilder::new(&node_keys));
        let req = builder.build();
        let ni = req
            .host_info
            .as_ref()
            .and_then(|h| h.net_info.as_ref())
            .expect("net_info present");
        // `preferred_derp` on the wire is the serde `DerpRegionId`, which the builder derives from
        // the `ts_derp::RegionId` via `.0.into()`. Assert it persisted (region 5), non-None.
        let want = ts_control_serde::DerpRegionId::from(core::num::NonZeroU32::new(5).unwrap());
        assert_eq!(
            ni.preferred_derp,
            Some(want),
            "home region must persist across the endpoints request"
        );
        assert!(ni.derp_latency.is_some(), "derp latency must persist too");
        assert_eq!(ni.working_udp, Some(true));
        assert_eq!(ni.mapping_varies_by_dest_ip, Some(true));
    }

    /// Ten latency measurements with moving RTTs and one unchanged home region must report only
    /// one change (matching Go `NetInfo.BasicallyEqual`, `tailcfg/tailcfg.go:1224-1245`), while
    /// still storing the latest latencies for the next real update.
    #[test]
    fn set_home_region_ignores_latency_jitter_for_same_home() {
        let mut carried = CarriedNodeState::default();
        let mut updates = 0usize;
        for i in 0..10 {
            let latency = (10 + i) as f64 / 1000.0;
            let latencies = BTreeMap::from([("5-v4".to_owned(), latency)]);
            if carried.set_home_region(region(5), latencies) {
                updates += 1;
            }
        }
        assert_eq!(
            updates, 1,
            "unchanged home region with moving latencies must trigger only the first update"
        );
        // Latest latency is retained in carried state for the next outgoing request.
        let latest = carried
            .derp_latency
            .as_ref()
            .and_then(|m| m.get("5-v4"))
            .copied();
        assert_eq!(latest, Some(0.019));
        // Switching to a different home region triggers an update.
        assert!(carried.set_home_region(region(7), BTreeMap::from([("7-v4".to_owned(), 0.008)])));
    }

    /// Control takes the endpoints of every endpoint update (a non-streaming, non-read-only map
    /// request) as the node's endpoints, so the home-region update and the post-connect Hostinfo
    /// update must repeat the last advertised ones. Without them control dropped the node's
    /// endpoints after a reconnect until they next changed.
    #[allow(clippy::field_reassign_with_default)]
    #[test]
    fn every_request_carries_the_last_advertised_endpoints() {
        use ts_control_serde::EndpointType::{Local, PortMapped};
        let node_keys = ts_keys::NodeState::generate();
        let mut carried = CarriedNodeState::default();

        // SetEndpoints, as its run-loop arm records it.
        let endpoints = vec![
            ep("203.0.113.7:41642", PortMapped),
            ep("192.168.1.2:41642", Local),
        ];
        let stun = crate::StunFacts::from_reflexive(&[]);
        carried.set_endpoints(endpoints.clone(), stun, None);
        // Then a SetDerpHomeRegion, which changes only the home region.
        carried.preferred_derp = Some(region(4));
        let after_reconnect = carried.clone();

        let lite = || {
            MapRequestBuilder::new(&node_keys)
                .keep_alive(false)
                .omit_peers(true)
                .stream(false)
        };
        let requests = [
            ("home-region update", carried.apply(lite()).build()),
            (
                "hostinfo update after a reconnect",
                after_reconnect.apply(lite()).build(),
            ),
            (
                "streaming poll",
                carried
                    .apply(
                        MapRequestBuilder::new(&node_keys)
                            .keep_alive(true)
                            .stream(true),
                    )
                    .build(),
            ),
        ];
        for (what, req) in &requests {
            assert_eq!(req.endpoints, endpoints, "{what}");
            let json = serde_json::to_value(req).unwrap();
            assert_eq!(
                json["Endpoints"],
                serde_json::json!(["203.0.113.7:41642", "192.168.1.2:41642"]),
                "{what}"
            );
            assert_eq!(json["EndpointTypes"], serde_json::json!([3, 1]), "{what}");
        }

        // A later SetEndpoints replaces them...
        let moved = vec![ep("198.51.100.9:41642", PortMapped)];
        carried.set_endpoints(moved.clone(), stun, None);
        carried.preferred_derp = Some(region(8));
        assert_eq!(carried.apply(lite()).build().endpoints, moved);

        // ...and one with no endpoints withdraws them: empty is wire-absent (Go `omitempty`),
        // which is also all that every request but `SetEndpoints` sent before.
        carried.set_endpoints(Vec::new(), stun, None);
        let json = serde_json::to_value(carried.apply(lite()).build()).unwrap();
        assert!(json.get("Endpoints").is_none(), "{json}");
        assert!(json.get("EndpointTypes").is_none(), "{json}");
    }

    /// One change of the node state, as the runtime makes it through a [`ControlHandle`] setter.
    #[derive(Debug)]
    #[allow(
        clippy::enum_variant_names,
        reason = "named after the runtime's setters"
    )]
    pub(super) enum Command {
        SetDerpHomeRegion {
            id: ts_derp::RegionId,
            latencies: BTreeMap<String, f64>,
        },
        SetEndpoints {
            endpoints: Vec<ts_control_serde::Endpoint>,
            stun: crate::StunFacts,
            port_map: Option<crate::PortMapFacets>,
        },
        SetRoutableIPs {
            routes: Vec<ipnet::IpNet>,
        },
        SetHostname {
            hostname: String,
        },
    }

    impl Command {
        /// Make the change on `handle`.
        pub(super) fn send(self, handle: &ControlHandle) {
            handle.carried.send_modify(|carried| {
                self.apply(carried);
            });
        }

        fn apply(self, carried: &mut CarriedNodeState) -> bool {
            match self {
                Self::SetDerpHomeRegion { id, latencies } => carried.set_home_region(id, latencies),
                Self::SetEndpoints {
                    endpoints,
                    stun,
                    port_map,
                } => carried.set_endpoints(endpoints, stun, port_map),
                Self::SetRoutableIPs { routes } => carried.set_routes(routes),
                Self::SetHostname { hostname } => carried.set_hostname(hostname),
            }
        }
    }

    /// Record `command` the way the run loop's node state does.
    async fn record(carried: &mut CarriedNodeState, command: Command) {
        command.apply(carried);
    }

    /// Which request, and the `HostInfo.RoutableIPs` and `HostInfo.Hostname` it sent.
    type Sent = (&'static str, Option<Vec<ipnet::IpNet>>, Option<String>);

    /// The routes and hostname of each request the run loop builds from `carried`: a side update,
    /// and after a reconnect the re-register, the streaming map request and the post-connect
    /// Hostinfo update. Built with the run loop's own [`MapRequests`] and `register_hostinfo`.
    fn routes_and_hostname(carried: &CarriedNodeState, config: &crate::Config) -> [Sent; 4] {
        let node_keys = ts_keys::NodeState::generate();
        let requests = MapRequests::new(&node_keys, config);
        let session = MapSession::default();
        let after_reconnect = carried.clone();
        let fields = |what, hi: ts_control_serde::HostInfo<'_>| {
            (what, hi.routable_ips, hi.hostname.map(|h| h.into_owned()))
        };
        let map = |what, req: ts_control_serde::MapRequest<'_>| {
            fields(what, req.host_info.expect("hostinfo present"))
        };
        [
            map("side update", requests.update(carried)),
            fields(
                "re-register after a reconnect",
                crate::tokio::register::register_hostinfo(
                    config,
                    &after_reconnect,
                    &requests.client_name,
                    &requests.host,
                    &requests.services_hash,
                    &requests.ssh_host_keys,
                ),
            ),
            map(
                "streaming map request after a reconnect",
                requests.streaming(&session, &after_reconnect),
            ),
            map(
                "hostinfo update after a reconnect",
                requests.update(&after_reconnect),
            ),
        ]
    }

    /// Routes set at runtime ride on every later map request. Control replaces the node's Hostinfo
    /// with each update, so the home-region, endpoint and hostname updates that rebuilt the routes
    /// from the start-up config reverted a runtime `SetRoutableIPs` at control, and so did the
    /// requests after a reconnect.
    #[tokio::test]
    async fn runtime_routes_ride_on_every_later_request() {
        let start_up: ipnet::IpNet = "10.0.0.0/24".parse().unwrap();
        let runtime: ipnet::IpNet = "192.168.50.0/24".parse().unwrap();
        let config = crate::Config {
            advertise_routes: vec![start_up],
            ..Default::default()
        };
        let mut carried = CarriedNodeState::default();

        // Until a `SetRoutableIPs`, the start-up routes.
        for (what, routes, _) in routes_and_hostname(&carried, &config) {
            assert_eq!(routes, Some(vec![start_up]), "{what}");
        }

        record(
            &mut carried,
            Command::SetRoutableIPs {
                routes: vec![runtime],
            },
        )
        .await;
        for (what, routes, _) in routes_and_hostname(&carried, &config) {
            assert_eq!(routes, Some(vec![runtime]), "SetRoutableIPs: {what}");
        }

        let side_commands = [
            Command::SetDerpHomeRegion {
                id: region(4),
                latencies: BTreeMap::new(),
            },
            Command::SetEndpoints {
                endpoints: vec![ep(
                    "203.0.113.7:41642",
                    ts_control_serde::EndpointType::Local,
                )],
                stun: crate::StunFacts::from_reflexive(&[]),
                port_map: None,
            },
            Command::SetHostname {
                hostname: "renamed".to_owned(),
            },
        ];
        for command in side_commands {
            let name = format!("{command:?}");
            record(&mut carried, command).await;
            for (what, routes, _) in routes_and_hostname(&carried, &config) {
                assert_eq!(routes, Some(vec![runtime]), "{name}: {what}");
            }
        }

        // Withdrawing every route at runtime does not bring the start-up ones back.
        record(&mut carried, Command::SetRoutableIPs { routes: Vec::new() }).await;
        for (what, routes, _) in routes_and_hostname(&carried, &config) {
            assert_eq!(routes, None, "withdrawn: {what}");
        }
    }

    /// A hostname set at runtime rides on every later map request, for the same reason as the
    /// routes: an update that rebuilt it from the start-up config renamed the node back at control.
    #[tokio::test]
    async fn runtime_hostname_rides_on_every_later_request() {
        let config = crate::Config {
            hostname: Some("start-up".to_owned()),
            ..Default::default()
        };
        let mut carried = CarriedNodeState::default();

        // Until a `SetHostname`, the start-up hostname.
        for (what, _, hostname) in routes_and_hostname(&carried, &config) {
            assert_eq!(hostname.as_deref(), Some("start-up"), "{what}");
        }

        record(
            &mut carried,
            Command::SetHostname {
                hostname: "renamed".to_owned(),
            },
        )
        .await;
        for (what, _, hostname) in routes_and_hostname(&carried, &config) {
            assert_eq!(hostname.as_deref(), Some("renamed"), "SetHostname: {what}");
        }

        let side_commands = [
            Command::SetDerpHomeRegion {
                id: region(4),
                latencies: BTreeMap::new(),
            },
            Command::SetEndpoints {
                endpoints: Vec::new(),
                stun: crate::StunFacts::from_reflexive(&[]),
                port_map: None,
            },
            Command::SetRoutableIPs {
                routes: vec!["192.168.50.0/24".parse().unwrap()],
            },
        ];
        for command in side_commands {
            let name = format!("{command:?}");
            record(&mut carried, command).await;
            for (what, _, hostname) in routes_and_hostname(&carried, &config) {
                assert_eq!(hostname.as_deref(), Some("renamed"), "{name}: {what}");
            }
        }

        // A runtime hostname also applies to a node configured without one.
        let unnamed = crate::Config::default();
        for (what, _, hostname) in routes_and_hostname(&carried, &unnamed) {
            assert_eq!(
                hostname.as_deref(),
                Some("renamed"),
                "unnamed config: {what}"
            );
        }
    }

    /// The port-mapping facets ride on every request built from the carried state (the
    /// streaming re-register after a reconnect included, since the state lives in `run`); UPnP stays
    /// unset; `HavePortMap` false is omitted like Go's `omitzero`; a port-map-only endpoint list does
    /// not make `WorkingUDP` true.
    #[allow(clippy::field_reassign_with_default)]
    #[test]
    fn carried_port_map_facets_ride_on_every_request() {
        use ts_control_serde::EndpointType::{Local, PortMapped};
        let node_keys = ts_keys::NodeState::generate();
        let mut carried = CarriedNodeState::default();
        // A port-map-only advertisement: no reflexive address at all.
        let _endpoints = [
            ep("203.0.113.7:41641", PortMapped),
            ep("192.168.1.2:41641", Local),
        ];
        let stun = crate::StunFacts::from_reflexive(&[]);
        carried.working_udp = Some(stun.working_udp);
        carried.mapping_varies_by_dest_ip = Some(stun.mapping_varies);
        carried.port_map = Some(crate::PortMapFacets {
            upnp: None,
            pmp: Some(true),
            pcp: Some(false),
            have_port_map: true,
        });
        for _request in 0..3 {
            let req = carried.apply(MapRequestBuilder::new(&node_keys)).build();
            let ni = req.host_info.as_ref().unwrap().net_info.as_ref().unwrap();
            assert_eq!(ni.pmp, Some(true));
            assert_eq!(ni.pcp, Some(false));
            assert_eq!(ni.have_port_map, Some(true));
            assert_eq!(ni.upnp, None, "never probed, never claimed");
            assert_eq!(ni.working_udp, Some(false));
            let json = serde_json::to_string(ni).unwrap();
            assert!(json.contains(r#""PMP":true"#) && json.contains(r#""HavePortMap":true"#));
            assert!(!json.contains("UPnP"), "{json}");
        }
        carried.port_map = Some(crate::PortMapFacets {
            have_port_map: false,
            ..carried.port_map.unwrap()
        });
        let req = carried.apply(MapRequestBuilder::new(&node_keys)).build();
        let ni = req.host_info.as_ref().unwrap().net_info.as_ref().unwrap();
        assert_eq!(ni.have_port_map, None, "false is omitted");
        // No port mapper: none of the facets.
        carried.port_map = None;
        let req = carried.apply(MapRequestBuilder::new(&node_keys)).build();
        let ni = req.host_info.as_ref().unwrap().net_info.as_ref().unwrap();
        assert_eq!((ni.pmp, ni.pcp, ni.have_port_map), (None, None, None));
    }

    /// An all-`None` carried state applies nothing: the builder emits no NetInfo at all (wire-
    /// identical to a node that has not yet learned anything — preserves the pre-change behavior).
    #[test]
    fn empty_carried_net_info_emits_no_net_info() {
        let node_keys = ts_keys::NodeState::generate();
        let carried = CarriedNodeState::default();
        let req = carried.apply(MapRequestBuilder::new(&node_keys)).build();
        assert!(
            req.host_info
                .as_ref()
                .and_then(|h| h.net_info.as_ref())
                .is_none(),
            "empty carried NetInfo must leave net_info absent on the wire"
        );
    }

    /// Every non-streaming update carries the complete Hostinfo, not only the host facts: control
    /// replaces a node's Hostinfo wholesale with each one, so a field left out (tags, the peerAPI
    /// service, the client name, ...) is erased for every peer.
    #[test]
    fn update_request_carries_the_complete_hostinfo() {
        let node_keys = ts_keys::NodeState::generate();
        let config = crate::Config {
            client_name: Some("test".to_owned()),
            tags: vec!["tag:web".to_owned()],
            peerapi_port: Some(4242),
            wire_ingress: true,
            advertise_app_connector: false,
            auto_update_apply: Some(true),
            program: crate::ProgramInfo {
                can_update: true,
                ..Default::default()
            },
            remote_config: true,
            local_api: Some(Arc::new(NoLocalApiCalls)),
            ..Default::default()
        };
        let client_name = config.format_client_name();
        let host = crate::hostinfo::HostInfoData::detect();
        let req = with_hostinfo(
            MapRequestBuilder::new(&node_keys),
            &config,
            &client_name,
            &host,
            "services-hash",
        )
        .stream(false)
        .build();

        let hi = req.host_info.as_ref().expect("hostinfo present");
        assert_eq!(hi.app, client_name);
        assert_eq!(hi.ipn_version, host.ipn_version);
        assert_eq!(hi.os, host.os);
        assert_eq!(hi.request_tags.as_deref(), Some(&["tag:web".into()][..]));
        assert!(
            hi.services
                .as_ref()
                .is_some_and(|s| s.iter().any(|s| s.port == 4242)),
            "peerAPI service advertised"
        );
        assert_eq!(hi.services_hash, "services-hash");
        assert!(hi.wire_ingress);
        assert_eq!(hi.app_connector, Some(false));
        assert!(hi.allows_update);
        assert!(hi.remote_config);
    }

    /// Register and map Hostinfo builders advertise `AppConnector: true` when
    /// `advertise_app_connector = true`, and explicit `false` when disabled.
    #[test]
    fn register_and_map_advertise_app_connector_matches_config() {
        let node_keys = ts_keys::NodeState::generate();
        let config = crate::Config {
            advertise_app_connector: true,
            ..Default::default()
        };
        let carried = CarriedNodeState::default();
        let client_name = config.format_client_name();
        let host = crate::hostinfo::HostInfoData::detect();

        let reg_hi = crate::tokio::register::register_hostinfo(
            &config,
            &carried,
            &client_name,
            &host,
            "",
            &[],
        );
        assert_eq!(reg_hi.app_connector, Some(true));

        let map_req = with_hostinfo(
            MapRequestBuilder::new(&node_keys),
            &config,
            &client_name,
            &host,
            "",
        )
        .build();
        assert_eq!(map_req.host_info.unwrap().app_connector, Some(true));
    }

    /// A LocalAPI for a config whose Hostinfo is built but whose c2n proxy is never called.
    struct NoLocalApiCalls;

    impl crate::LocalApi for NoLocalApiCalls {
        fn serve<'a>(
            &'a self,
            _method: &'a str,
            _target: &'a str,
            _body: &'a str,
        ) -> core::pin::Pin<Box<dyn core::future::Future<Output = String> + Send + 'a>> {
            unreachable!("only the Hostinfo is built")
        }

        fn supports_remote_config(&self) -> bool {
            true
        }
    }

    fn region(n: u32) -> ts_derp::RegionId {
        ts_derp::RegionId(core::num::NonZeroU32::new(n).unwrap())
    }

    /// The rotation `run` performs when a `Reauth` breaks the poll loop: rotating the loop's owned
    /// `NodeState` records the PRIOR node public key as `old_node_key` and installs a fresh node key,
    /// so the next `register` sends new+`OldNodeKey` (Go `doLogin`). Only the node key changes —
    /// disco/machine keys are preserved, which is why an established tunnel does not flap. This pins
    /// the exact mutation in `run`'s `if reauth_requested` arm.
    #[test]
    fn reauth_rotation_records_old_node_key_and_preserves_other_keys() {
        let mut node_keys = ts_keys::NodeState::generate();
        let prior_node = node_keys.node_keys.public;
        let disco_before = node_keys.disco_keys.public;
        let machine_before = node_keys.machine_keys.public;

        // The exact call `run` makes on the reauth path.
        node_keys.rotate_node_key();

        assert_eq!(
            node_keys.old_node_key,
            Some(prior_node),
            "the prior node key must be recorded as OldNodeKey for the re-register"
        );
        assert_ne!(
            node_keys.node_keys.public, prior_node,
            "a fresh node key must replace the expired one"
        );
        // Disco + machine keys are NOT rotated — the no-flap guarantee.
        assert_eq!(node_keys.disco_keys.public, disco_before);
        assert_eq!(node_keys.machine_keys.public, machine_before);
    }

    /// A rate-limited poll waits the delay control asked for, capped at five minutes, and neither
    /// advances nor resets the local backoff (Go `mapRoutine`: no `bo.BackOff` when rate-limited,
    /// then `waitRetryAfter`). Any other ending still backs off.
    #[test]
    fn rate_limited_poll_skips_backoff_and_caps_the_wait() {
        let mut rng = rand::rng();
        let rate_limited = |secs| {
            Err(Error::RateLimited(RateLimitError::new(
                core::time::Duration::from_secs(secs),
                "",
            )))
        };
        for (secs, want) in [(30, 30), (299, 299), (300, 300), (301, 300), (3600, 300)] {
            for received_frame in [false, true] {
                let mut backoff = ControlBackoff { n: 3 };
                assert_eq!(
                    reconnect_delay(&rate_limited(secs), received_frame, &mut backoff, &mut rng),
                    core::time::Duration::from_secs(want),
                    "Retry-After {secs}s, received_frame={received_frame}"
                );
                assert_eq!(backoff.n, 3, "a rate limit leaves the backoff alone");
            }
        }
        let mut backoff = ControlBackoff { n: 3 };
        let failed = Err(Error::Internal(
            crate::InternalErrorKind::Http,
            crate::Operation::MapRequest,
        ));
        reconnect_delay(&failed, false, &mut backoff, &mut rng);
        assert_eq!(backoff.n, 4, "any other failure backs off");
    }

    /// The public [`crate::HostInfoData`] a daemon prints for `debug hostinfo` is what a register
    /// request sends: the same OS, version, arch and machine facts. Read from the request body a
    /// fake control server received.
    #[tokio::test]
    async fn the_public_host_info_is_what_register_sends() {
        let node_keys = ts_keys::NodeState::generate();
        let control_url: Url = "http://control.example/".parse().unwrap();
        let (h2_client, mut received) = crate::tokio::fake_control::connect().await;
        crate::tokio::register(
            &crate::Config::default(),
            &CarriedNodeState::default(),
            &control_url,
            None,
            None,
            &node_keys,
            &[],
            &h2_client,
        )
        .await
        .expect("the fake control accepts the registration");
        let (_, json, _) = received.try_recv().expect("a register request");
        let host = crate::HostInfoData::detect();
        let sent = &json["Hostinfo"];
        assert_eq!(sent["IPNVersion"], host.ipn_version, "{json}");
        assert_eq!(sent["OS"], host.os, "{json}");
        assert_eq!(sent["GoArch"], host.go_arch, "{json}");
        // An empty fact is left out of the request.
        let text = |key: &str| sent[key].as_str().unwrap_or_default().to_owned();
        assert_eq!(text("OSVersion"), host.os_version, "{json}");
        assert_eq!(text("Machine"), host.machine, "{json}");
        assert_eq!(sent["GoVersion"], host.go_version, "{json}");
        assert_eq!(sent["Package"], crate::PACKAGE_TSNET, "{json}");
    }

    /// A registration, a logout and both kinds of map request send the same Hostinfo, with what
    /// changed at runtime in it (Go builds each from `hostInfoLocked`). Control replaces the whole
    /// Hostinfo of a node, so a request that leaves something out erases it.
    #[tokio::test]
    async fn every_request_sends_the_same_hostinfo() {
        let config = crate::Config {
            client_name: Some("test".to_owned()),
            tags: vec!["tag:web".to_owned()],
            peerapi_port: Some(4242),
            advertise_services: vec!["svc:web".to_owned()],
            wire_ingress: true,
            block_incoming: true,
            advertise_app_connector: true,
            auto_update_apply: Some(true),
            program: crate::ProgramInfo {
                can_update: true,
                ..Default::default()
            },
            remote_config: true,
            local_api: Some(Arc::new(NoLocalApiCalls)),
            ..Default::default()
        };
        let mut carried = CarriedNodeState::default();
        carried.set_routes(vec!["192.168.50.0/24".parse().unwrap()]);
        carried.set_hostname("renamed".to_owned());
        carried.set_peer_relay(true);
        carried.exit_node_id = Some("exit-1".to_owned());
        carried.set_home_region(region(7), BTreeMap::from([("7-v4".to_owned(), 0.012)]));
        carried.firewall_mode = "nft-inuse";

        let keys = ts_keys::NodeState::generate();
        let control_url: Url = "http://control.example/".parse().unwrap();
        let (conn, mut received) = crate::tokio::fake_control::connect().await;
        register_login(&config, &carried, &control_url, None, None, &keys, &conn)
            .await
            .expect("the fake control accepts the registration");
        crate::tokio::logout::logout_with(&config, &carried, &control_url, &keys, &conn)
            .await
            .expect("the fake control accepts the logout");
        let mut sent = || {
            let (_, mut json, _) = received.try_recv().expect("a request");
            json["Hostinfo"].take()
        };
        let registered = sent();
        assert_eq!(registered["ShieldsUp"], true, "{registered}");
        assert_eq!(registered["Hostname"], "renamed", "{registered}");
        assert_eq!(registered["ExitNodeID"], "exit-1", "{registered}");
        assert_eq!(sent(), registered, "logout");

        let requests = MapRequests::new(&keys, &config);
        let session = MapSession::default();
        for request in [
            requests.streaming(&session, &carried),
            requests.update(&carried),
        ] {
            let json = serde_json::to_value(&request).unwrap();
            assert_eq!(json["Hostinfo"], registered, "map request");
        }
    }

    /// Go's flags, in Go's order, on both kinds of map request.
    #[test]
    fn map_requests_say_what_is_wrong_with_the_node() {
        let keys = ts_keys::NodeState::generate();
        let config = crate::Config::default();
        let mut requests = MapRequests::new(&keys, &config);
        let mut carried = CarriedNodeState::default();
        for (router_unhealthy, apt_source_disabled, want) in [
            (false, false, &["netstack"][..]),
            (true, false, &["netstack", "warn-router-unhealthy"]),
            (
                true,
                true,
                &[
                    "netstack",
                    "warn-router-unhealthy",
                    "warn-etc-apt-source-disabled",
                ],
            ),
        ] {
            carried.router_unhealthy = router_unhealthy;
            requests.apt_source_disabled = apt_source_disabled;
            let session = MapSession::default();
            for request in [
                requests.streaming(&session, &carried),
                requests.update(&carried),
            ] {
                let json = serde_json::to_value(&request).unwrap();
                assert_eq!(json["DebugFlags"], serde_json::json!(want));
            }
        }
    }

    /// Every registration names the tailnet the node should join, a logout too, as Go's `doLogin`
    /// does. An empty name is left out.
    #[tokio::test]
    async fn every_registration_names_the_tailnet() {
        let control_url: Url = "http://control.example/".parse().unwrap();
        for (tailnet, want) in [
            (None, None),
            (Some(""), None),
            (Some("required:tn1,tn2"), Some("required:tn1,tn2")),
        ] {
            let config = crate::Config {
                tailnet: tailnet.map(str::to_owned),
                ..Default::default()
            };
            let keys = ts_keys::NodeState::generate();
            let (conn, mut received) = crate::tokio::fake_control::connect().await;
            register_once(&config, None, None, &keys, &conn)
                .await
                .expect("the fake control accepts the registration");
            crate::tokio::logout::logout_with(
                &config,
                &CarriedNodeState::default(),
                &control_url,
                &keys,
                &conn,
            )
            .await
            .expect("the fake control accepts the logout");
            for request in ["registration", "logout"] {
                let (_, json, _) = received.try_recv().expect("a register request");
                assert_eq!(json["Tailnet"].as_str(), want, "{request}: {json}");
                assert_eq!(json.get("Tailnet").is_some(), want.is_some(), "{request}");
            }
        }
    }

    /// The register request `register()` sends carries the carried runtime routes and hostname in
    /// its Hostinfo, not the start-up ones from `config`, so the re-register on a reconnect does
    /// not revert them at control. Read from the request body a fake control server received.
    #[tokio::test]
    async fn register_on_the_wire_carries_runtime_routes_and_hostname() {
        let config = crate::Config {
            advertise_routes: vec!["10.0.0.0/24".parse().unwrap()],
            hostname: Some("start-up".to_owned()),
            ..Default::default()
        };
        let mut carried = CarriedNodeState::default();
        record(
            &mut carried,
            Command::SetRoutableIPs {
                routes: vec!["192.168.50.0/24".parse().unwrap()],
            },
        )
        .await;
        record(
            &mut carried,
            Command::SetHostname {
                hostname: "renamed".to_owned(),
            },
        )
        .await;

        let node_keys = ts_keys::NodeState::generate();
        let control_url: Url = "http://control.example/".parse().unwrap();
        let (h2_client, mut received) = crate::tokio::fake_control::connect().await;
        crate::tokio::register(
            &config,
            &carried,
            &control_url,
            None,
            None,
            &node_keys,
            &[],
            &h2_client,
        )
        .await
        .expect("the fake control accepts the registration");

        let (path, json, _) = received.try_recv().expect("a register request");
        assert_eq!(path, "/machine/register");
        assert_eq!(
            json["Hostinfo"]["RoutableIPs"],
            serde_json::json!(["192.168.50.0/24"]),
            "{json}"
        );
        assert_eq!(json["Hostinfo"]["Hostname"], "renamed", "{json}");
    }

    /// The register request carries the node's NetInfo, as every map request does (Go `doLogin`
    /// sends `hostInfoLocked()`, which sets `hi.NetInfo`, `control/controlclient/direct.go:577-580,
    /// 651`). Before anything is known it carries none. Read from the request body a fake control
    /// server received.
    #[tokio::test]
    async fn register_on_the_wire_carries_net_info() {
        let config = crate::Config::default();
        let node_keys = ts_keys::NodeState::generate();
        let control_url: Url = "http://control.example/".parse().unwrap();
        let register = async |carried: &CarriedNodeState| {
            let (h2_client, mut received) = crate::tokio::fake_control::connect().await;
            crate::tokio::register(
                &config,
                carried,
                &control_url,
                None,
                None,
                &node_keys,
                &[],
                &h2_client,
            )
            .await
            .expect("the fake control accepts the registration");
            let (path, json, _) = received.try_recv().expect("a register request");
            assert_eq!(path, "/machine/register");
            json
        };

        let mut carried = CarriedNodeState::default();
        let json = register(&carried).await;
        assert!(json["Hostinfo"].get("NetInfo").is_none(), "{json}");

        record(
            &mut carried,
            Command::SetDerpHomeRegion {
                id: region(7),
                latencies: BTreeMap::from([("7-v4".to_owned(), 0.012)]),
            },
        )
        .await;
        record(
            &mut carried,
            Command::SetEndpoints {
                endpoints: Vec::new(),
                stun: crate::StunFacts {
                    working_udp: true,
                    mapping_varies: false,
                },
                port_map: None,
            },
        )
        .await;
        let json = register(&carried).await;
        let net_info = &json["Hostinfo"]["NetInfo"];
        assert_eq!(net_info["PreferredDERP"], 7, "{json}");
        assert_eq!(net_info["WorkingUDP"], true, "{json}");
        assert_eq!(net_info["MappingVariesByDestIP"], false, "{json}");
        assert_eq!(net_info["DERPLatency"]["7-v4"], 0.012, "{json}");
        for (ipv6, firewall_mode) in [
            (None, ""),
            (
                Some(crate::Ipv6Facts {
                    working: Some(false),
                    os_has: true,
                }),
                "nft-inuse",
            ),
            (
                Some(crate::Ipv6Facts {
                    working: None,
                    os_has: false,
                }),
                "",
            ),
        ] {
            carried.ipv6 = ipv6;
            carried.working_icmpv4 = ipv6.map(|f| f.os_has);
            carried.firewall_mode = firewall_mode;
            let json = register(&carried).await;
            let sent = &json["Hostinfo"]["NetInfo"];
            let text = |key| sent[key].as_str().unwrap_or_default();
            assert_eq!(sent["OSHasIPv6"].as_bool(), ipv6.map(|f| f.os_has));
            assert_eq!(sent["WorkingIPv6"].as_bool(), ipv6.and_then(|f| f.working));
            assert_eq!(sent["WorkingICMPv4"].as_bool(), carried.working_icmpv4);
            assert_eq!(text("FirewallMode"), firewall_mode);
        }
        (carried.ipv6, carried.firewall_mode) = (None, "");
        carried.working_icmpv4 = None;
        // The same NetInfo a map request built from `carried` sends.
        let map_request = carried.apply(MapRequestBuilder::new(&node_keys)).build();
        assert_eq!(
            *net_info,
            serde_json::to_value(map_request.host_info.unwrap().net_info).unwrap()
        );
    }
}

#[cfg(test)]
mod watchdog_reconnect_tests {
    use crate::tokio::map_stream::map_stream;
    use core::sync::atomic::{AtomicBool, Ordering};

    use tokio::{io::AsyncWriteExt, time::Instant};

    use super::*;

    struct PollResource(Arc<AtomicBool>);

    impl Drop for PollResource {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// Drive the production watchdog and reconnect schedule with a real framed reader.
    #[tokio::test(start_paused = true)]
    async fn watchdog_reconnects_stalled_reader_or_side_rpc_and_recovers_health() {
        for stall_in_side_rpc in [false, true] {
            let (connected_tx, connected_rx) = watch::channel(MapPollState::default());
            let mut backoff = ControlBackoff::default();
            let started = Instant::now();
            let dropped = Arc::new(AtomicBool::new(false));
            let mut attempts = 0;
            for attempt in 0..2 {
                assert!(
                    !connected_rx.borrow().connected,
                    "disconnected until a response arrives"
                );
                attempts += 1;
                let watchdog = MapPollWatchdog::new(connected_tx.clone());
                let (reader, mut writer) = tokio::io::duplex(1024);
                let body = br#"{"Seq":1}"#;
                writer
                    .write_all(&(body.len() as u32).to_le_bytes())
                    .await
                    .unwrap();
                writer.write_all(body).await.unwrap();
                dropped.store(false, Ordering::SeqCst);
                let resource = PollResource(dropped.clone());
                let mut received_frame = false;
                let poll = async {
                    let _resource = resource;
                    let mut stream = core::pin::pin!(map_stream(reader));
                    let response = stream.next().await.unwrap();
                    watchdog.response_received();
                    received_frame = !response.keep_alive;
                    assert!(
                        connected_rx.borrow().connected,
                        "response clears the warning"
                    );
                    if attempt == 0 {
                        if stall_in_side_rpc {
                            // A pending endpoint update / C2N reply suspends the body's read timer.
                            core::future::pending::<()>().await;
                        } else {
                            // Keep the writer open: silence without FIN/RST or keep-alives.
                            assert!(stream.next().await.is_none());
                        }
                    }
                    Ok(())
                };
                let outcome = watchdog.run(poll).await;
                assert!(!connected_rx.borrow().connected);
                assert!(
                    dropped.load(Ordering::SeqCst),
                    "poll resources must be cancelled"
                );
                if attempt == 0 {
                    if stall_in_side_rpc {
                        assert!(matches!(
                            outcome,
                            Err(Error::NetworkError(crate::Operation::MapRequest))
                        ));
                    }
                    assert_eq!(started.elapsed(), core::time::Duration::from_secs(120));
                    let delay =
                        reconnect_delay_after_poll(received_frame, &mut backoff, &mut rand::rng());
                    tokio::time::sleep(delay).await;
                } else {
                    assert!(outcome.is_ok());
                }
            }
            assert_eq!(attempts, 2);
            assert!(started.elapsed() < core::time::Duration::from_secs(121));
        }
    }
}

/// Node attributes this client correctly ignores (capability versions 130, 131, 143 and 150),
/// driven through the client's own register and map poll against a fake control server.
#[cfg(test)]
mod nodeattr_inert_tests {
    use super::*;
    use crate::tokio::fake_control::FakeControl;

    /// One length-prefixed, uncompressed map response frame per body.
    fn frames(bodies: &[&str]) -> bytes::Bytes {
        let mut out = Vec::new();
        for body in bodies {
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(body.as_bytes());
        }
        out.into()
    }

    /// What one map poll sent and published.
    struct Poll {
        /// Every request the client sent, in order: its path and JSON body.
        requests: Vec<(String, serde_json::Value)>,
        /// Every update the poll published.
        updates: Vec<Arc<StateUpdate>>,
    }

    impl Poll {
        /// The `Hostinfo` of every register and map request, with its path.
        fn host_infos(&self) -> Vec<(String, serde_json::Value)> {
            self.requests
                .iter()
                .filter(|(path, _)| path.starts_with("/machine/"))
                .map(|(path, json)| (path.clone(), json["Hostinfo"].clone()))
                .collect()
        }

        /// The self node of the one update that carries one.
        fn self_node(&self) -> &crate::Node {
            let mut nodes = self.updates.iter().filter_map(|u| u.node.as_ref());
            let node = nodes.next().expect("the frame was decoded into an update");
            assert!(nodes.next().is_none());
            node
        }
    }

    /// One client across polls: each [`poll`](Self::poll) hands its run loop the control server
    /// for its next map attempt.
    #[derive(Default)]
    struct Client {
        client: Option<super::loop_tests::Loop>,
        bodies: Option<mpsc::UnboundedSender<String>>,
    }

    impl Client {
        /// Register and run one map poll that control answers with `body` and then closes.
        async fn poll(
            &mut self,
            config: &crate::Config,
            node_keys: &ts_keys::NodeState,
            body: &str,
        ) -> Poll {
            self.poll_with_commands(config, node_keys, body, Vec::new())
                .await
        }

        /// [`poll`](Self::poll), with `commands` made once the poll's post-connect update is out.
        async fn poll_with_commands(
            &mut self,
            config: &crate::Config,
            node_keys: &ts_keys::NodeState,
            body: &str,
            commands: Vec<super::tests::Command>,
        ) -> Poll {
            if self.client.is_none() {
                let (tx, rx) = mpsc::unbounded_channel::<String>();
                let rx = Arc::new(tokio::sync::Mutex::new(rx));
                let setup = super::loop_tests::Setup {
                    config: config.clone(),
                    keys: node_keys.clone(),
                    ..Default::default()
                };
                self.client = Some(super::loop_tests::start_waiting(setup, move |_| {
                    let rx = rx.clone();
                    Box::pin(async move {
                        let body = rx.lock().await.recv().await.unwrap_or_default();
                        FakeControl {
                            stream_prefix: frames(&[&body]),
                            stream_ends_after: Some(core::time::Duration::from_secs(1)),
                            ..Default::default()
                        }
                    })
                }));
                self.bodies = Some(tx);
            }
            let client = self.client.as_mut().unwrap();
            self.bodies.as_ref().unwrap().send(body.to_owned()).unwrap();

            let mut requests = Vec::new();
            let mut updates = Vec::new();
            let mut commands = Some(commands);
            loop {
                tokio::select! {
                    request = client.received.recv() => {
                        let (path, json, _) = request.expect("control is reachable");
                        let update = path == "/machine/map" && json["Stream"] != true;
                        requests.push((path, json));
                        if update && let Some(commands) = commands.take() {
                            for command in commands {
                                command.send(&client.handle);
                            }
                        }
                    }
                    st = client.statuses.recv() => {
                        let st = st.expect("the client is running");
                        if let Some(map) = st.map {
                            let MapChange::Rebuild { map: folded, .. } = map.change;
                            updates.push(Arc::new(folded.state_update()));
                        } else if !st.in_map_poll && !updates.is_empty() {
                            break;
                        }
                    }
                }
            }
            while let Ok((path, json, _)) = client.received.try_recv() {
                requests.push((path, json));
            }
            // A register, the streaming map request and at least one non-streaming update (the
            // post-connect Hostinfo update), so a test reading every request covers all three.
            let map = |streaming: bool| {
                requests.iter().any(|(path, json)| {
                    path == "/machine/map" && (json["Stream"] == true) == streaming
                })
            };
            assert!(
                requests.iter().any(|(path, _)| path == "/machine/register")
                    && map(true)
                    && map(false),
                "{requests:?}"
            );
            Poll { requests, updates }
        }
    }

    /// The `MapRequest` fields of capability version 130.
    const HARDWARE_ATTESTATION_FIELDS: [&str; 3] = [
        "HardwareAttestationKey",
        "HardwareAttestationKeySignature",
        "HardwareAttestationKeySignatureTimestamp",
    ];

    /// Capability version 131: control sends the tailnet's default auto-update setting as the
    /// `default-auto-update` node attribute, and as the older top-level `DefaultAutoUpdate`.
    ///
    /// Go `ipn/ipnlocal/local_test.go:TestOnTailnetDefaultAutoUpdate` and
    /// `tstest/integration/integration_test.go:TestAutoUpdateDefaults` /
    /// `TestAutoUpdateDefaults_cap`, as a build where `feature.CanAutoUpdate()` is false. That is
    /// this client: it has no updater, so, as Go's unit test expects of such a build
    /// (`if !feature.CanAutoUpdate() { want = tt.before }`), the default never becomes the node's
    /// setting. For every setting the node starts with (unset, which is Go's `""` and `"unset"`;
    /// `false`; `true`), each delivery form, and Go's integration sequences (default `true` then
    /// `false` on reconnect, and `false` then `true`; `true` comes first, because a remembered
    /// `false` advertises the same as no setting):
    ///
    /// - every frame is decoded into an update, the attribute's value carried on the self node as
    ///   sent, including the value Go logs as `[unexpected]` (`"x"`) and a top-level `null`;
    /// - every register and map request advertises the node's own setting
    ///   (`Hostinfo.AllowsUpdate` only for `true`), before and after;
    /// - no request carries a hardware-attestation field (capability version 130; Go
    ///   `TestHardwareAttested`'s default: a node without a hardware key sends none).
    #[tokio::test(start_paused = true)]
    async fn default_auto_update_changes_nothing() {
        let self_node = |cap_map: &str| {
            format!(r#"{{"Node": {{"ID": 1, "StableID": "self-1", "CapMap": {{{cap_map}}}}}}}"#)
        };
        let as_cap = |value: &str| self_node(&format!(r#""default-auto-update": [{value}]"#));
        let top_level = |value: &str| {
            format!(
                r#"{{"Node": {{"ID": 1, "StableID": "self-1"}}, "DefaultAutoUpdate": {value}}}"#
            )
        };

        for before in [None, Some(false), Some(true)] {
            let config = crate::Config {
                auto_update_apply: before,
                program: crate::ProgramInfo {
                    can_update: true,
                    ..Default::default()
                },
                ..Default::default()
            };
            let node_keys = ts_keys::NodeState::generate();
            for (form, sequence) in [
                ("cap", [as_cap("true"), as_cap("false")]),
                ("cap", [as_cap("false"), as_cap("true")]),
                ("cap", [as_cap(r#""x""#), as_cap("true")]),
                ("top-level", [top_level("true"), top_level("false")]),
                ("top-level", [top_level("false"), top_level("true")]),
                ("top-level", [top_level("null"), top_level("true")]),
            ] {
                let mut client = Client::default();
                for body in &sequence {
                    let poll = client.poll(&config, &node_keys, body).await;
                    let node = poll.self_node();
                    if form == "cap" {
                        let sent: serde_json::Value = serde_json::from_str(body).unwrap();
                        let carried: Vec<serde_json::Value> = node.cap_map["default-auto-update"]
                            .iter()
                            .map(|v| serde_json::from_str(v).unwrap())
                            .collect();
                        assert_eq!(
                            serde_json::Value::from(carried),
                            sent["Node"]["CapMap"]["default-auto-update"],
                            "{body}"
                        );
                    }
                    for (path, json) in &poll.requests {
                        let allows_update = &json["Hostinfo"]["AllowsUpdate"];
                        if before == Some(true) {
                            assert_eq!(allows_update, true, "{before:?} {path} after {body}");
                        } else {
                            assert!(allows_update.is_null(), "{before:?} {path} after {body}");
                        }
                        for field in HARDWARE_ATTESTATION_FIELDS {
                            assert!(json.get(field).is_none(), "{field} in {path}: {json}");
                        }
                    }
                }
            }
        }
    }

    /// The self-node `CapMap`s and tags of Go v1.106.0's conn25 and app-connector tests, as Go
    /// marshals them (`feature/conn25/conn25_test.go`: every case of `TestAppDNSRoutes` and
    /// `TestConfigFromNodeView`, and `TestExtraDNSRoutesHook`'s node, also under the pre-150
    /// attribute name `tailscale.com/app-connectors-experimental`;
    /// `ipn/ipnlocal/local_test.go:TestReconfigureAppConnector`'s `magicip` and subnet configs).
    /// `TestConfigFromNodeView`'s raw `bad` values, which are not JSON and so cannot be sent, are
    /// the JSON string `"bad"`, which fails to decode the same way.
    const CONN25_SELF_CAP_MAPS: &str = include_str!("../../testdata/conn25_self_cap_maps.json");

    /// Capability versions 143 and 150: control sends app-connector configuration in the self
    /// node's `tailscale.com/app-connectors` attribute (`"mode": "magicip"` for conn25, since 150),
    /// in `tailscale.com/app-connectors-experimental` (the name before 150) and in
    /// `tailscale.com/app-connectors-experimental-ippools`. This client has no conn25, as Go's
    /// `ts_omit_conn25` build (and Go `tsnet`), and no app-connector data path, so it rejects
    /// `advertise_app_connector = true` before connecting and ignores all app-connector attributes
    /// with advertising off.
    ///
    /// The Go tests' assertions inverted (Go `TestAppDNSRoutes`, `TestExtraDNSRoutesHook`,
    /// `TestConfigFromNodeView`, `TestReconfigureAppConnector`): for each of their self nodes,
    /// with advertising off (`advertise_app_connector = false`):
    ///
    /// - the update's DNS configuration is the one control sent, no split-DNS route added, the
    ///   same as for the node without the attributes;
    /// - the self node is that node's, the attributes carried in its `CapMap` as sent and nothing
    ///   else changed;
    /// - every register and map request has the `Hostinfo` it has without the attributes, and
    ///   `Hostinfo.AppConnector` stays `false`;
    /// - all of this on a reconnect that sends them again, and on one after control stops sending
    ///   them, so nothing learned from them is kept.
    #[tokio::test(start_paused = true)]
    async fn app_connector_attributes_change_nothing() {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Case {
            name: String,
            cap_map: serde_json::Map<String, serde_json::Value>,
            tags: Option<Vec<String>>,
        }
        let cases: Vec<Case> = serde_json::from_str(CONN25_SELF_CAP_MAPS).unwrap();
        assert_eq!(cases.len(), 27);

        let frame =
            |tags: &[String], cap_map: Option<&serde_json::Map<String, serde_json::Value>>| {
                let mut node = serde_json::json!({
                    "ID": 1, "StableID": "self-1", "Name": "example.ts.net.", "Tags": tags,
                });
                if let Some(cap_map) = cap_map {
                    node["CapMap"] = cap_map.clone().into();
                }
                serde_json::json!({
                    "Node": node,
                    "DNSConfig": {
                        "Resolvers": [{"Addr": "192.0.2.53"}],
                        "Routes": {"corp.example.": [{"Addr": "192.0.2.54"}]},
                        "Domains": ["example.ts.net"],
                    },
                })
                .to_string()
            };

        let config = crate::Config {
            advertise_app_connector: false,
            ..Default::default()
        };
        assert_eq!(config.validate(), Ok(()));
        let node_keys = ts_keys::NodeState::generate();
        for case in &cases {
            let tags = case.tags.clone().unwrap_or_default();
            let (plain, attributed) = (frame(&tags, None), frame(&tags, Some(&case.cap_map)));
            // One client always without the attributes, and one that gets them on two polls
            // (a reconnect) and then loses them: a client that learned anything from them
            // would show it in a later poll's requests.
            let (mut without_client, mut with_client) = (Client::default(), Client::default());
            for (poll, attributes) in [(1, true), (2, true), (3, false)] {
                let without = without_client.poll(&config, &node_keys, &plain).await;
                let with = with_client
                    .poll(
                        &config,
                        &node_keys,
                        if attributes { &attributed } else { &plain },
                    )
                    .await;
                let name = format!("{} (poll {poll})", case.name);

                let dns = |poll: &Poll| {
                    let mut configs = poll.updates.iter().filter_map(|u| u.dns_config.clone());
                    configs.next().expect("a DNS configuration")
                };
                assert_eq!(dns(&with), dns(&without), "{name}");
                assert_eq!(dns(&with).routes.len(), 1, "{name}: only control's route");

                let mut node = with.self_node().clone();
                let carried = core::mem::take(&mut node.cap_map);
                assert_eq!(&node, without.self_node(), "{name}");
                let sent: BTreeMap<String, serde_json::Value> = if attributes {
                    case.cap_map
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                } else {
                    BTreeMap::new()
                };
                let carried: BTreeMap<String, serde_json::Value> = carried
                    .into_iter()
                    .map(|(k, values)| {
                        let values: Vec<serde_json::Value> = values
                            .iter()
                            .map(|v| serde_json::from_str(v).unwrap())
                            .collect();
                        (k, values.into())
                    })
                    .collect();
                assert_eq!(carried, sent, "{name}");

                assert_eq!(with.host_infos(), without.host_infos(), "{name}");
                for (path, host_info) in with.host_infos() {
                    assert_eq!(
                        host_info["AppConnector"], false,
                        "{name}: {path} {host_info}"
                    );
                }
            }
        }
    }

    /// The `200` answer [`TestLocalApi`] gives every request.
    const LOCAL_API_ANSWER: &str =
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"RemoteConfig\":true}";

    /// A LocalAPI that answers every request with [`LOCAL_API_ANSWER`], records the targets it
    /// served, and declares remote-management support when `manages` is set.
    #[derive(Default)]
    struct TestLocalApi {
        manages: bool,
        served: std::sync::Mutex<Vec<String>>,
    }

    impl crate::LocalApi for TestLocalApi {
        fn serve<'a>(
            &'a self,
            method: &'a str,
            target: &'a str,
            _body: &'a str,
        ) -> core::pin::Pin<Box<dyn core::future::Future<Output = String> + Send + 'a>> {
            self.served
                .lock()
                .unwrap()
                .push(format!("{method} {target}"));
            Box::pin(async { LOCAL_API_ANSWER.to_owned() })
        }

        fn supports_remote_config(&self) -> bool {
            self.manages
        }
    }

    /// Capability version 142: the node advertises `Hostinfo.RemoteConfig` only when the pref is
    /// on **and** the LocalAPI behind the `/remoteapi/localapi/*` proxy declares remote-management
    /// support, as Go's `applyPrefsToHostinfoLocked` sets `hi.RemoteConfig = HasRemoteConfig &&
    /// prefs.RemoteConfig() && feature.IsRegistered("remoteconfig")` (`ipn/ipnlocal/local.go`).
    /// A LocalAPI that does not declare it (the `tsnet` facade's) is still the proxy's target, but
    /// is not advertised, as Go's `tsnet` never advertises.
    ///
    /// For the pref and no LocalAPI, a LocalAPI without the declaration, and one with it, through
    /// the client's own register and map poll against the fake control server, and across a
    /// reconnect:
    ///
    /// - the register, the streaming map request, the post-connect update and the update a
    ///   `SetHostname` side command sends (each poll renames the node anew, and both updates are
    ///   required) all carry `"RemoteConfig":true` exactly when advertised,
    ///   and no key otherwise (Go `omitzero`);
    /// - control's c2n `GET /remoteapi/localapi/v0/prefs` (Go `TestRemoteConfigIntegration`'s
    ///   request), arriving as a Go-shaped `PingRequest` in the poll's first frame, is answered by a
    ///   `POST` to the ping's URL, query included (the fake server, as Go testcontrol, takes no
    ///   other method): `200` with the LocalAPI's body when the pref is
    ///   on and a LocalAPI is installed, the `403` of case 1 with the pref off, and the
    ///   `400 unknown c2n path` of a build without the handler.
    /// The client remembers the last ping URL across reconnects and drops a repeat of it, as Go's
    /// `Direct.lastPingURL` does (`control/controlclient/direct.go:1307,1607-1620`); a new URL is
    /// answered. Before, a repeat was answered again once the first answer had finished.
    #[tokio::test(start_paused = true)]
    async fn a_repeated_ping_url_is_answered_once_across_reconnects() {
        let body = |id: &str| {
            format!(
                r#"{{"Node": {{"ID": 1, "StableID": "self-1"}}, "PingRequest": {{
                "URL": "https://unused/c2n/s1/n/{id}", "URLIsNoise": true, "Types": "c2n",
                "Payload": "R0VUIC9lY2hvIEhUVFAvMS4xDQpIb3N0OiANCg0K"
            }}}}"#
            )
        };
        let config = crate::Config::default();
        let node_keys = ts_keys::NodeState::generate();
        let mut client = Client::default();
        for (id, answers) in [("a", 1), ("a", 0), ("b", 1), ("a", 1)] {
            let poll = client
                .poll_with_commands(&config, &node_keys, &body(id), alloc::vec![])
                .await;
            let path = format!("/c2n/s1/n/{id}");
            let got = poll.requests.iter().filter(|(p, _)| *p == path).count();
            assert_eq!(got, answers, "ping {id}: {:?}", poll.requests);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn remote_config_is_advertised_with_the_pref_and_a_managing_local_api() {
        // Control sends a fresh ping URL each time, and the client drops a repeat of the last one
        // across reconnects (Go `isUniquePingRequest`, `direct.go:1607-1620`), so each poll's
        // ping gets its own URL.
        let body = |reconnect: usize| {
            r#"{"Node": {"ID": 1, "StableID": "self-1"}, "PingRequest": {
            "URL": "https://unused/c2n/s1/nNodeKey/abcRECONNECT?ttl=60", "URLIsNoise": true,
            "Types": "c2n", "IP": "",
            "Payload": "R0VUIC9yZW1vdGVhcGkvbG9jYWxhcGkvdjAvcHJlZnMgSFRUUC8xLjENCkhvc3Q6IA0KVXNlci1BZ2VudDogR28taHR0cC1jbGllbnQvMS4xDQoNCg=="
        }}"#
                .replace("RECONNECT", &reconnect.to_string())
        };
        for remote_config in [false, true] {
            for local_api in [None, Some(false), Some(true)] {
                let api = local_api.map(|manages| {
                    Arc::new(TestLocalApi {
                        manages,
                        ..Default::default()
                    })
                });
                let config = crate::Config {
                    remote_config,
                    local_api: api.clone().map(|api| api as Arc<dyn crate::LocalApi>),
                    // Not the machine's name, which could be one of the names below.
                    hostname: Some("starting-name".to_owned()),
                    ..Default::default()
                };
                let case = format!("pref {remote_config}, LocalAPI {local_api:?}");
                let advertised = remote_config && local_api == Some(true);
                assert_eq!(config.advertises_remote_config(), advertised, "{case}");

                let node_keys = ts_keys::NodeState::generate();
                let mut client = Client::default();
                for reconnect in 0..2 {
                    // A new name on each poll, so the reconnect's requests, which carry the
                    // previous poll's name, cannot stand in for this poll's side update.
                    let renamed = format!("renamed-{reconnect}");
                    let hostname = super::tests::Command::SetHostname {
                        hostname: renamed.clone(),
                    };
                    let poll = client
                        .poll_with_commands(
                            &config,
                            &node_keys,
                            &body(reconnect),
                            alloc::vec![hostname],
                        )
                        .await;
                    // Both non-streaming updates were sent: the post-connect one, still under the
                    // poll's starting name, and the side command's, under the new one.
                    let updates: Vec<&serde_json::Value> = poll
                        .requests
                        .iter()
                        .filter(|(path, json)| path == "/machine/map" && json["Stream"] != true)
                        .map(|(_, json)| &json["Hostinfo"]["Hostname"])
                        .collect();
                    assert!(
                        updates.iter().any(|name| **name != *renamed.as_str())
                            && updates.iter().any(|name| **name == *renamed.as_str()),
                        "{case}: the post-connect and side-command updates: {updates:?}"
                    );
                    let host_infos = poll.host_infos();
                    for (path, host_info) in host_infos {
                        assert!(host_info.is_object(), "{case}: {path} carries a Hostinfo");
                        if advertised {
                            assert_eq!(host_info["RemoteConfig"], true, "{case}: {path}");
                        } else {
                            assert!(
                                host_info.get("RemoteConfig").is_none(),
                                "{case}: {path}: {host_info}"
                            );
                        }
                    }

                    let answers: Vec<&str> = poll
                        .requests
                        .iter()
                        .filter(|(path, _)| {
                            *path == format!("/c2n/s1/nNodeKey/abc{reconnect}?ttl=60")
                        })
                        .map(|(_, answer)| answer.as_str().expect("an HTTP answer"))
                        .collect();
                    let [answer] = answers[..] else {
                        panic!("{case}: one c2n answer: {:?}", poll.requests);
                    };
                    let (head, answer_body) = answer.split_once("\r\n\r\n").expect("a full answer");
                    let status = head.lines().next().unwrap_or_default();
                    let (want_status, want_body) = match (remote_config, local_api) {
                        (_, None) => ("HTTP/1.1 400 Bad Request", "unknown c2n path\n"),
                        (false, Some(_)) => (
                            "HTTP/1.1 403 Forbidden",
                            "remote config not enabled by local machine\n",
                        ),
                        (true, Some(_)) => ("HTTP/1.1 200 OK", r#"{"RemoteConfig":true}"#),
                    };
                    assert_eq!((status, answer_body), (want_status, want_body), "{case}");
                }
                if let Some(api) = api {
                    let served = api.served.lock().unwrap().clone();
                    let want: Vec<String> = if remote_config {
                        alloc::vec!["GET /localapi/v0/prefs".to_owned(); 2]
                    } else {
                        Vec::new()
                    };
                    assert_eq!(served, want, "{case}");
                }
            }
        }
    }
}

#[cfg(test)]
mod connector_key_cache_tests {
    use super::*;
    use crate::control_dialer::key_test_server;

    // The run loop's reconnects (and the logout's dial, through a clone) share one cached
    // control key, as Go's `Direct.serverNoiseKey` is shared by every noise dial of one client
    // (`control/controlclient/direct.go:682-699,1719-1740`).
    #[tokio::test]
    async fn connector_caches_control_key_across_reconnects_and_clones() {
        let server = key_test_server::spawn(key_test_server::Upgrade::Refuse).await;
        let config = crate::Config {
            server_url: server.url.clone(),
            allow_http_key_fetch: true,
            ..crate::Config::default()
        };
        let connector = Connector::dial(&config, &ts_keys::NodeState::generate());
        let cloned = connector.clone();

        drop(
            connector
                .connect()
                .await
                .expect_err("503 upgrade must fail"),
        );
        drop(cloned.connect().await.expect_err("503 upgrade must fail"));

        assert_eq!(
            server.key_fetches(),
            1,
            "Connector::Dial and its clones must share the cached control key"
        );
        assert_eq!(server.upgrades(), 2);
    }
}

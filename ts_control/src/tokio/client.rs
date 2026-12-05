use alloc::{collections::BTreeMap, sync::Arc};

use futures_util::{Stream, StreamExt};
use tokio::{
    sync::{broadcast, mpsc, watch},
    task::JoinSet,
};
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use ts_http_util::{BytesBody, Http2};
use url::Url;

use crate::{
    ControlDialer, Error, RateLimitError,
    map_request_builder::MapRequestBuilder,
    tokio::{
        map_stream::{MapStreamError, StateUpdate, map_stream_with_watchdog, send_map_request},
        map_watchdog::{MapPollWatchdog, PollPhase},
        netmap_cache::NetmapCache,
        netmap_cache_writer::NetmapCacheWriter,
        ping::handle_ping,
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
    /// When control rate-limited a non-streaming update: the time the current state may next be
    /// sent. No update goes out before it, the post-connect one of a later poll included; the
    /// poll's retry sends the state as it is then. It lives here rather than in the poll because
    /// an ordinary reconnect (EOF, transport error, watchdog) must not cut control's wait short:
    /// Go's `updateRoutine` waits on `c.mapCtx` (`auto.go:76,98`), which a failed map poll does
    /// not cancel. Only a reauth clears it, as Go's `Login` cancels `mapCtx`.
    update_retry: Option<tokio::time::Instant>,
}

impl CarriedNodeState {
    /// Record a `SetEndpoints`: the endpoints and the NAT facets that come with them. Both ride on
    /// every later request, including those after a reconnect, so endpoints whose own request was
    /// lost are sent again.
    fn set_endpoints(
        &mut self,
        endpoints: Vec<ts_control_serde::Endpoint>,
        stun: crate::StunFacts,
        port_map: Option<crate::PortMapFacets>,
    ) {
        self.working_udp = Some(stun.working_udp);
        self.mapping_varies_by_dest_ip = Some(stun.mapping_varies);
        self.port_map = port_map;
        self.endpoints = endpoints;
    }

    /// Set the node's current routes and hostname on a [`MapRequestBuilder`]: the runtime ones when
    /// set, else the start-up ones from `config`. Then [`apply`](Self::apply) the rest. Every map
    /// request is built through here, so none of them reverts a runtime change at control.
    fn apply_hostinfo<'a>(
        &'a self,
        builder: MapRequestBuilder<'a>,
        config: &'a crate::Config,
    ) -> MapRequestBuilder<'a> {
        let mut builder = builder.routable_ips(self.current_routes(config));
        if let Some(hostname) = self.current_hostname(config) {
            builder = builder.hostname(hostname);
        }
        self.apply(builder)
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
        builder.endpoints(self.endpoints.iter().copied())
    }
}

/// A client to communicate with control.
#[derive(Debug)]
pub struct AsyncControlClient {
    base_url: Url,
    state_tx: broadcast::Sender<Arc<StateUpdate>>,
    command_tx: mpsc::Sender<Command>,
    connected_rx: watch::Receiver<bool>,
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
        let control_url = &config.server_url;

        let h2_client = crate::tokio::connect(
            control_url,
            &node_keys.machine_keys,
            config.allow_http_key_fetch,
        )
        .await?;

        crate::tokio::register(
            config,
            &CarriedNodeState::default(),
            control_url,
            auth_key,
            followup,
            node_keys,
            &h2_client,
        )
        .await?;

        Ok(())
    }

    /// Connects to the control plane, registers this Tailscale node, and starts handling the
    /// message stream from control.
    ///
    /// The second element of the return value is a netmap stream which started listening
    /// _before_ the client connected, i.e. it will not miss any updates from control.
    ///
    /// `auth_url_tx` is the embedder-owned "current pending re-auth URL" cell: if the live
    /// map-poll loop hits a mid-session re-auth (control returns
    /// [`MachineNotAuthorized`](crate::Error::MachineNotAuthorized) on a re-register because the
    /// node key expired or was revoked), `run` publishes that URL here without tearing the loop
    /// down, so the embedder can prompt the user to re-authorize while registration keeps retrying.
    /// The caller creates the channel and keeps the [`Receiver`](watch::Receiver) (this crate must
    /// not depend on the embedder's device-state types, so the cell carries a bare `Option<Url>`).
    #[tracing::instrument(skip_all, fields(control_url = %config.server_url))]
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
        let control_url = &config.server_url;
        let mut tasks = JoinSet::new();

        let h2_client = crate::tokio::connect(
            control_url,
            &node_keys.machine_keys,
            config.allow_http_key_fetch,
        )
        .await?;
        tracing::info!("connected to control, registering");

        crate::tokio::register(
            config,
            &CarriedNodeState::default(),
            control_url,
            auth_key,
            None,
            node_keys,
            &h2_client,
        )
        .await?;

        tracing::info!("registered, starting netmap stream");

        let (state_tx, state_rx) = broadcast::channel(32);
        let (command_tx, command_rx) = mpsc::channel(32);
        let (connected_tx, connected_rx) = watch::channel(false);
        // One writer for the life of the client, across map polls: a resumed map session continues
        // the netmap it holds. `None` when the embedder configured no cache directory.
        let netmap_cache = config
            .netmap_cache_dir
            .as_ref()
            .map(|dir| NetmapCacheWriter::new(NetmapCache::new(dir)));

        tasks.spawn({
            let state_tx = state_tx.clone();
            let control_url = control_url.clone();
            let node_keys = node_keys.clone();
            let auth_key = auth_key.map(ToOwned::to_owned);
            let config = config.clone();
            let netmap_cache = netmap_cache.clone();

            async move {
                run(
                    state_tx,
                    command_rx,
                    control_url.clone(),
                    node_keys.clone(),
                    auth_key,
                    config,
                    auth_url_tx,
                    connected_tx,
                    netmap_cache,
                )
                .await
            }
        });

        Ok((
            Self {
                base_url: control_url.clone(),
                state_tx,
                command_tx,
                connected_rx,
                netmap_cache,
                _tasks: tasks,
            },
            netmap_stream(state_rx),
        ))
    }

    /// Whether the current map poll has received a response and has not disconnected.
    /// Reconnection attempts and registration do not count until a map response arrives.
    pub fn is_connected(&self) -> bool {
        self.connected_rx.has_changed().is_ok() && *self.connected_rx.borrow()
    }

    /// Set the DERP home region for this node.
    #[tracing::instrument(skip_all, fields(map_url = %self.map_url(), %region_id), level = "trace")]
    pub async fn set_home_region<'c>(
        &mut self,
        region_id: ts_derp::RegionId,
        latencies: impl IntoIterator<Item = (&'c str, f64)>,
    ) {
        tracing::trace!(region = %region_id, "reporting home derp to control server");

        if let Err(e) = self
            .command_tx
            .send(Command::SetDerpHomeRegion {
                id: region_id,
                latencies: latencies
                    .into_iter()
                    .map(|(name, sample)| (name.to_owned(), sample))
                    .collect(),
            })
            .await
        {
            tracing::error!(error = %e, "setting home derp region");
        }
    }

    /// Advertise this node's magicsock UDP endpoints (ip:port candidates) to the control server
    /// so peers can learn where to attempt direct connections, with the NetInfo facts that go with
    /// them: `stun` (computed from the reflexive set before de-duplication) and `port_map` (`None`
    /// when no port mapper runs).
    #[tracing::instrument(skip_all, fields(map_url = %self.map_url(), n_endpoints), level = "trace")]
    pub async fn set_endpoints(
        &mut self,
        endpoints: Vec<ts_control_serde::Endpoint>,
        stun: crate::StunFacts,
        port_map: Option<crate::PortMapFacets>,
    ) {
        tracing::Span::current().record("n_endpoints", endpoints.len());
        tracing::trace!("reporting magicsock endpoints to control server");

        if let Err(e) = self
            .command_tx
            .send(Command::SetEndpoints {
                endpoints,
                stun,
                port_map,
            })
            .await
        {
            tracing::error!(error = %e, "setting endpoints");
        }
    }

    /// Re-advertise this node's routable IP prefixes (`Hostinfo.RoutableIPs`) to control mid-session
    /// — the wire half of a runtime `set_advertise_routes`. `routes` is the final advertised set
    /// (already filtered); it is sent on the live map-poll connection without tearing down the
    /// long-poll, exactly like [`set_endpoints`](Self::set_endpoints).
    #[tracing::instrument(skip_all, fields(map_url = %self.map_url(), n_routes = routes.len()), level = "trace")]
    pub async fn set_routable_ips(&mut self, routes: Vec<ipnet::IpNet>) {
        tracing::trace!("reporting routable IPs to control server");

        if let Err(e) = self
            .command_tx
            .send(Command::SetRoutableIPs { routes })
            .await
        {
            tracing::error!(error = %e, "setting routable IPs");
        }
    }

    /// Update this node's `Hostinfo.Hostname` to `hostname` at control mid-session — the wire half of
    /// a runtime `set_hostname`. Sent on the live map-poll connection without tearing down the
    /// long-poll, exactly like [`set_routable_ips`](Self::set_routable_ips).
    #[tracing::instrument(skip_all, fields(map_url = %self.map_url()), level = "trace")]
    pub async fn set_hostname(&mut self, hostname: String) {
        tracing::trace!("reporting hostname to control server");

        if let Err(e) = self
            .command_tx
            .send(Command::SetHostname { hostname })
            .await
        {
            tracing::error!(error = %e, "setting hostname");
        }
    }

    /// Request a node-key re-authentication on the live map-poll loop (Go `doLogin`): the loop
    /// rotates its node key (recording the prior key as `OldNodeKey`) and re-registers with the
    /// stored auth key, recovering a node whose key expired without tearing down the connection.
    ///
    /// Send this when control reports the self-node's key has expired (the runtime's
    /// `Reauthenticating` decision; `ts_control` cannot name the runtime's `DeviceState`). Best-effort
    /// like the `set_*` commands: if the channel is closed (the run loop ended) the error is logged
    /// and dropped — the runtime's terminal-state handling owns the final outcome.
    #[tracing::instrument(skip_all, fields(map_url = %self.map_url()))]
    pub async fn reauth(&mut self) {
        tracing::info!("requesting node-key reauth on the live map-poll loop");

        if let Err(e) = self.command_tx.send(Command::Reauth).await {
            // A closed channel here is a benign teardown race (the run loop already ended), so the
            // error is logged and dropped — the runtime's terminal-state handling owns the final
            // outcome. `debug!`, not `error!`: this is expected at shutdown, not a fault.
            tracing::debug!(error = %e, "requesting reauth");
        }
    }

    /// Construct the URL that should be used to fetch the netmap.
    pub fn map_url(&self) -> Url {
        self.base_url
            .join("machine/map")
            .expect("map_url was parsed without issue before")
    }

    /// Get a stream of all netmap updates.
    pub fn netmap_stream(&self) -> impl Stream<Item = Arc<StateUpdate>> + Send + Sync + use<> {
        netmap_stream(self.state_tx.subscribe())
    }

    /// The netmap cache writer, when the embedder configured
    /// [`Config::netmap_cache_dir`](crate::Config::netmap_cache_dir): the runtime tells it about
    /// home DERP changes and a home region restored from the cache.
    pub fn netmap_cache(&self) -> Option<&NetmapCacheWriter> {
        self.netmap_cache.as_ref()
    }
}

/// A command sent to the live map-poll [`run`] loop over the [`AsyncControlClient`] command
/// channel. Most variants are a "set X on the next map request" mutation (each mirrors a
/// control-side field a side MapRequest carries); [`Reauth`](Command::Reauth) is the exception — it
/// drives a node-key rotation + re-register (Go `doLogin`), so it cannot be a side request and is
/// propagated up to [`run`] (which owns the key state) instead of handled in `run_once`.
#[derive(Debug)]
pub enum Command {
    SetDerpHomeRegion {
        id: ts_derp::RegionId,
        latencies: BTreeMap<String, f64>,
    },
    SetEndpoints {
        endpoints: Vec<ts_control_serde::Endpoint>,
        /// `WorkingUDP` / `MappingVariesByDestIP`, from the reflexive set.
        stun: crate::StunFacts,
        /// `UPnP` / `PMP` / `PCP` / `HavePortMap`, or `None` without a port mapper.
        port_map: Option<crate::PortMapFacets>,
    },
    /// Re-advertise this node's routable IP prefixes (`Hostinfo.RoutableIPs`) mid-session — the wire
    /// half of a runtime `set_advertise_routes`. The routes travel IN the command (not read from the
    /// run-loop's frozen `config` clone), already filtered to the final advertised set the caller
    /// wants control to see.
    /// Every later map request carries these routes too, including those after a reconnect.
    SetRoutableIPs { routes: Vec<ipnet::IpNet> },
    /// Update this node's `Hostinfo.Hostname` mid-session — the wire half of a runtime
    /// `set_hostname`. The hostname travels IN the command (the run-loop's `config` clone is frozen,
    /// so a runtime change can only reach here through the command). Hostname is display-only, so
    /// there is no local/dataplane half; control reflects the new name on the next netmap. Every
    /// later map request carries it too, including those after a reconnect.
    SetHostname { hostname: String },
    /// Re-authenticate after a node-key expiry: rotate the node key (recording the prior key as
    /// `OldNodeKey`) and re-register over the live connection, mirroring Go's `doLogin` (a fresh node
    /// key re-registered against `/machine/register` with the stored auth key). Carries no fields —
    /// the rotation acts on the loop's owned key state. Unlike the `Set*` variants this cannot be
    /// applied as a side MapRequest in `run_once` (which only borrows the keys `&`): `run_once` breaks
    /// its poll loop and signals reauth back to [`run`], which owns the `NodeState` and performs the
    /// rotation, then reconnects immediately (skipping the backoff, as this is an intentional
    /// re-register).
    Reauth,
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

/// Advance the resume cursor from a freshly received [`StateUpdate`]. The handle is assigned once
/// (first response of a session); `seq` advances on substantive responses and is 0 on keep-alives.
///
/// If control issues a *new* handle (a fresh session), `seq` is reset to 0 so we never carry a
/// stale cursor from the prior session into the new one. A control-supplied handle that is empty,
/// over [`MAX_SESSION_HANDLE_LEN`], or contains non-`ascii_graphic` bytes is rejected (the cursor
/// is left unchanged) to bound memory and prevent log injection.
fn advance_session(session: &mut MapSession, update: &StateUpdate) {
    if let Some(handle) = &update.session_handle {
        let valid = is_valid_session_handle(handle);
        if valid && *handle != session.handle {
            session.handle = handle.clone();
            session.seq = 0;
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

/// Whether a received [`StateUpdate`] is a **substantive** netmap response (not a bare keep-alive)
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
fn frame_resets_backoff(update: &StateUpdate) -> bool {
    !update.keep_alive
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
/// reached only from `HandleNonKeepAliveMapResponse`; a keep-alive frame is consumed with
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

/// Surface a mid-session re-auth URL to the embedder without disturbing the retry loop.
///
/// On a live map-poll re-register, control returning [`Error::MachineNotAuthorized`] means the
/// node key lapsed (expiry/revoke) and the user must re-authorize at the carried URL. Unlike the
/// initial-registration path (which the runtime's `check_auth` loop already surfaces), the live
/// `run` loop only logs and backs off, dropping the URL — so we publish it into the
/// embedder-owned `auth_url_tx` cell here (→ the runtime maps it to its "needs login" state). The
/// caller still propagates the error so `run` backs off and retries; a later successful
/// re-register clears the state for free (Go's `authRoutine` keeps `urlToVisit` and keeps polling).
///
/// **Only `MachineNotAuthorized` sets the cell.** `MachineNotAuthorized(None)` (no auth URL on
/// offer) maps upstream to [`Error::NeedsMachineAuth`], not this variant, so it correctly does
/// *not* set a (nonexistent) URL. The write is sticky via
/// [`send_if_modified`](watch::Sender::send_if_modified): the cell is updated only when the URL
/// actually differs from its current value, so a re-auth URL that persists across several failed
/// re-register attempts does not thrash the cell or wake the runtime's bridge spuriously.
///
/// Factored out of [`run_once`] so this classify-then-surface decision is unit-testable against a
/// plain `watch` channel without the real network round-trip [`crate::tokio::register`] performs.
fn surface_reauth_url(err: &Error, auth_url_tx: &watch::Sender<Option<Url>>) {
    if let Error::MachineNotAuthorized(url) = err {
        auth_url_tx.send_if_modified(|current| {
            if current.as_ref() == Some(url) {
                false
            } else {
                *current = Some(url.clone());
                true
            }
        });
    }
}

/// Clear any pending re-auth URL (set the cell back to `None`), used when a re-register succeeds or
/// a poll delivers a frame — both prove the node is authorized again so the surfaced URL is stale.
/// Sticky `send_if_modified` so an already-`None` cell never wakes the runtime bridge. Clearing at
/// register-success (rather than only at stream end) is what prevents a recovering poll from leaving
/// a stale `Some(url)` for the bridge to re-read and clobber the netmap's `Running` flip with.
fn clear_reauth_url(auth_url_tx: &watch::Sender<Option<Url>>) {
    auth_url_tx.send_if_modified(|current| {
        if current.is_some() {
            *current = None;
            true
        } else {
            false
        }
    });
}

pub async fn run(
    state_tx: broadcast::Sender<Arc<StateUpdate>>,
    mut command_rx: mpsc::Receiver<Command>,
    control_url: Url,
    mut node_keys: ts_keys::NodeState,
    auth_key: Option<String>,
    config: crate::Config,
    auth_url_tx: watch::Sender<Option<Url>>,
    connected_tx: watch::Sender<bool>,
    netmap_cache: Option<NetmapCacheWriter>,
) {
    let mut dialer = ControlDialer::default();
    let mut session = MapSession::default();
    let mut backoff = ControlBackoff::default();
    // The node's NetInfo, endpoints, routes and hostname, carried across reconnects so every map
    // request (including the post-reconnect streaming re-register) sends the WHOLE current state —
    // Go's `c.netinfo` / `c.endpoints` / `c.hostinfo` invariant. Mutated by the side commands in
    // `run_once`; persists here so a reconnect re-sends the last known state rather than reverting
    // to the start-up config.
    let mut carried = CarriedNodeState::default();

    loop {
        // `run_once` sets this to `true` the moment it receives its first frame on this poll, so
        // the flag survives an error that occurs *after* frames flowed (a poll that worked then
        // dropped still counts as progress and reconnects promptly).
        let mut received_frame = false;
        // Set by `run_once` when a `Command::Reauth` breaks the poll loop: `run` owns `node_keys`,
        // so the node-key rotation must happen HERE (the poll loop only borrows the keys `&`). When
        // true we rotate + reconnect IMMEDIATELY, skipping the backoff sleep — an intentional
        // re-register (Go `doLogin`), not a failure retry.
        let mut reauth_requested = false;
        // Set by `run_once` when its re-register SUCCEEDS. `run` owns `node_keys`, so the
        // `old_node_key` rotation-anchor lifecycle is managed HERE: a successful register confirms the
        // (possibly rotated) node key as control's known identity, so the anchor is released
        // (`clear_old_node_key`) — the next genuine rotation then re-anchors on the now-current key.
        // Paired with `rotate_node_key`'s preserve-if-`Some` guard, this keeps the ORIGINAL pre-expiry
        // key pinned across repeated rotations *before* a success, and re-anchors correctly *after* one.
        let mut register_succeeded = false;
        let watchdog = MapPollWatchdog::new(connected_tx.clone());
        let outcome = watchdog
            .run(run_once(
                &state_tx,
                &mut command_rx,
                &control_url,
                &node_keys,
                auth_key.as_deref(),
                &config,
                &mut dialer,
                &mut session,
                &mut carried,
                &mut received_frame,
                &mut reauth_requested,
                &mut register_succeeded,
                &auth_url_tx,
                &watchdog,
                netmap_cache.as_ref(),
            ))
            .await;

        // Release the rotation anchor on a successful re-register (before the reauth/backoff branches
        // below): once control accepts the node key, that key IS the node's identity, so a later
        // rotation must capture it fresh rather than re-send a stale prior key. Done before the
        // `reauth_requested` rotation just below so the FIRST rotation of an episode still captures the
        // pre-rotation key as its anchor (the clear is a no-op when no anchor is held — the steady
        // state — so this does not disturb a normal map-poll re-register).
        if register_succeeded {
            node_keys.clear_old_node_key();
        }

        // A `Command::Reauth` was received mid-poll: rotate the node key (recording the prior key as
        // `OldNodeKey`) and reconnect at once so the next `run_once` re-registers with the rotated key
        // + `OldNodeKey` (Go `doLogin` links the new key to the existing node identity). Only the node
        // key rotates — disco/machine keys are untouched, so established tunnels do not flap. This is
        // checked BEFORE the backoff decision so the re-register is immediate, not delayed by the
        // n²·10ms schedule. `run_once` always returns `Ok(())` when it breaks for reauth (the command
        // arm `break`s the poll loop), so no error is dropped here.
        if reauth_requested {
            node_keys.rotate_node_key();
            tracing::info!("rotated node key for reauth; reconnecting to re-register (Go doLogin)");
            // TODO(tsr-ajvm): refresh magicsock our_node_key after rotation. magicsock embeds the
            // (now-stale) old node key as the claimed-sender identity inside outbound disco pings
            // (ts_magicsock seal_ping), so until the next netmap re-syncs peers a peer may reject a
            // ping whose claimed node key no longer matches its netmap — a brief path-rediscovery
            // hiccup, NOT a tunnel teardown (established WG sessions key on disco/machine/per-peer
            // keys, which do not rotate, so they persist). Self-healing either way. Wiring a refresh
            // is a cross-actor change (ControlRunner rotates here; the DataplaneActor owns the
            // Arc<MagicSock>, whose our_node_key is an immutable field) plus an interior-mutable
            // our_node_key + an update path on MagicSock — deferred as a follow-up rather than
            // bolting on a fragile cross-actor channel for a self-healing transient.
            continue;
        }

        // A poll that delivered any frame proves the connect→register→poll path works again, so a
        // re-auth URL surfaced by an earlier failed re-register is stale: clear the cell. The
        // primary clear is at register-success above (so the cell empties before the bridge can
        // re-read a stale `Some(url)` on recovery); this is a secondary clear for the case where the
        // stream itself delivered frames after a register that did not need re-auth. Sticky
        // `send_if_modified` so we never wake the bridge unless the cell actually changes.
        if received_frame {
            clear_reauth_url(&auth_url_tx);
        }

        // Decide how long to wait before reconnecting (`reconnect_delay`). A rate limit on the
        // re-register or the map request (`Error::RateLimited`) overrides the local backoff: wait
        // the delay control asked for, capped at five minutes, and do NOT advance the backoff
        // counter, as Go's `mapRoutine` calls `waitRetryAfter` *instead of* `bo.BackOff`. Otherwise
        // back off before every reconnect on BOTH the clean-EOF and error paths — Go's `mapRoutine`
        // runs `bo.BackOff` after every poll regardless of how it ended. The clean-EOF arm (`Ok(())`) previously reconnected
        // with ZERO delay: a control server that returns 200 then closes the body (or sends one frame
        // the stream swallows to `None`) would spin a full-speed connect→TLS→Noise→register loop,
        // hammering control and pinning CPU. The reset is gated on `received_frame` (see
        // `reconnect_delay_after_poll`), so a healthy long-lived poll that delivered frames reconnects
        // promptly while a zero-progress server escalates up the n²·10ms schedule.
        let delay = reconnect_delay(&outcome, received_frame, &mut backoff, &mut rand::rng());
        match outcome {
            Ok(()) => {
                tracing::warn!(
                    resume_handle = %session.handle,
                    resume_seq = session.seq,
                    backoff_ms = delay.as_millis() as u64,
                    "netmap stream ended without error, attempting restart"
                );
            }
            Err(Error::RateLimited(rle)) => {
                tracing::warn!(
                    routine = "mapRoutine",
                    error = %rle,
                    wait = ?delay,
                    resume_handle = %session.handle,
                    resume_seq = session.seq,
                    "control rate-limited the map poll; waiting the delay it asked for"
                );
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    resume_handle = %session.handle,
                    resume_seq = session.seq,
                    backoff_ms = delay.as_millis() as u64,
                    "netmap stream failed, attempting restart"
                );
            }
        }
        wait_before_reconnect(delay, &mut command_rx, &mut carried, &mut node_keys).await;
    }
}

/// Wait `delay` before the next map-poll reconnect, reading commands meanwhile. A
/// [`Command::Reauth`] ends the wait early: it drops any pending update wait, rotates the node key
/// and returns `true`, so the next poll re-registers with the new key at once. Any other command
/// is recorded into `carried`, so the next poll's post-connect update sends it, and the wait goes
/// on.
///
/// Go waits on `mapCtx` here (`mapRoutine`'s `waitRetryAfter` or `bo.BackOff`, in
/// `control/controlclient/auto.go`), and `Login` cancels it. Without this, a reauth sent during a
/// rate-limit wait of up to five minutes waited it out, and the command channel filled up behind it.
async fn wait_before_reconnect(
    delay: core::time::Duration,
    command_rx: &mut mpsc::Receiver<Command>,
    carried: &mut CarriedNodeState,
    node_keys: &mut ts_keys::NodeState,
) -> bool {
    let sleep = tokio::time::sleep(delay);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            () = &mut sleep => return false,
            command = command_rx.recv() => match command {
                Some(Command::Reauth) => {
                    tracing::info!("reauth requested while waiting to reconnect; rotating node key");
                    carried.update_retry = None;
                    node_keys.rotate_node_key();
                    return true;
                }
                Some(command) => record_command(&command, carried),
                // Every sender is gone, so nothing can end the wait early.
                None => {
                    sleep.await;
                    return false;
                }
            },
        }
    }
}

async fn run_once(
    state_tx: &broadcast::Sender<Arc<StateUpdate>>,
    command_rx: &mut mpsc::Receiver<Command>,
    control_url: &Url,
    node_keys: &ts_keys::NodeState,
    auth_key: Option<&str>,
    config: &crate::Config,
    control_dialer: &mut ControlDialer,
    session: &mut MapSession,
    carried: &mut CarriedNodeState,
    received_frame: &mut bool,
    reauth_requested: &mut bool,
    register_succeeded: &mut bool,
    auth_url_tx: &watch::Sender<Option<Url>>,
    watchdog: &MapPollWatchdog,
    netmap_cache: Option<&NetmapCacheWriter>,
) -> Result<(), Error> {
    watchdog.set_phase(PollPhase::Connect);
    let h2_client = control_dialer
        .full_connect_next(
            control_url,
            &node_keys.machine_keys,
            config.allow_http_key_fetch,
        )
        .await?;

    poll_connection(
        &h2_client,
        state_tx,
        command_rx,
        control_url,
        node_keys,
        auth_key,
        config,
        control_dialer,
        session,
        carried,
        received_frame,
        reauth_requested,
        register_succeeded,
        auth_url_tx,
        watchdog,
        netmap_cache,
    )
    .await
}

/// Register and run the map poll over an established control connection: the part of
/// [`run_once`] after the connect, split out so tests can drive it over a fake control connection
/// and read the requests it sends.
async fn poll_connection(
    h2_client: &Http2<BytesBody>,
    state_tx: &broadcast::Sender<Arc<StateUpdate>>,
    command_rx: &mut mpsc::Receiver<Command>,
    control_url: &Url,
    node_keys: &ts_keys::NodeState,
    auth_key: Option<&str>,
    config: &crate::Config,
    control_dialer: &mut ControlDialer,
    session: &mut MapSession,
    carried: &mut CarriedNodeState,
    received_frame: &mut bool,
    reauth_requested: &mut bool,
    register_succeeded: &mut bool,
    auth_url_tx: &watch::Sender<Option<Url>>,
    watchdog: &MapPollWatchdog,
    netmap_cache: Option<&NetmapCacheWriter>,
) -> Result<(), Error> {
    // Re-register on every reconnect. On a mid-session re-auth (key expiry/revoke) control answers
    // `MachineNotAuthorized(Some(url))`: surface that URL to the embedder (→ "needs login") via
    // `surface_reauth_url`, then still propagate the error so `run` backs off and retries — Go's
    // `authRoutine` keeps the URL and keeps polling, and a later successful re-register recovers.
    // It sends the carried routes and hostname too, like every map request, so a reconnect does not
    // briefly revert a runtime change at control (Go `doLogin` uses the same `hostInfoLocked`).
    watchdog.set_phase(PollPhase::Register);
    let registered = crate::tokio::register(
        config,
        carried,
        control_url,
        auth_key,
        None,
        node_keys,
        h2_client,
    )
    .await;
    match registered {
        Ok(()) => {
            // Re-register succeeded — clear any pending re-auth URL NOW (not at stream end), so a
            // recovering poll empties the cell BEFORE the runtime bridge can wake and re-read a
            // stale `Some(url)`. Without this, the bridge could clobber the netmap's `Running` flip
            // back to `NeedsLogin` on recovery (a recovered node would show "needs login" until the
            // next keep-alive).
            clear_reauth_url(auth_url_tx);
            // Signal `run` to release the node-key rotation anchor (`old_node_key`): control has
            // accepted this node key, so it is now the node's known identity. `run` owns `node_keys`
            // (this fn only borrows `&`), so the actual `clear_old_node_key` happens there.
            *register_succeeded = true;
        }
        Err(e) => {
            let err = Error::from(e);
            surface_reauth_url(&err, auth_url_tx);
            return Err(err);
        }
    }

    let requests = MapRequests::new(node_keys, config);
    // Carry the whole current state on the streaming re-register too (Go attaches `c.netinfo` and
    // `c.hostinfo` to every `sendMapRequest`), so a reconnect re-advertises the last-known
    // home/UDP/NAT facets, routes and hostname instead of the start-up ones.
    let request = requests.streaming(session, carried);

    let map_url = control_url.join("machine/map").unwrap();

    watchdog.set_phase(PollPhase::MapResponseHeaders);
    let reader = send_map_request(request, &map_url, h2_client).await?;

    // The netmap cache folds each frame from inside the stream, on the raw frame bytes, because that
    // is the only place they still exist — a `StateUpdate` is the decoded netmap, not the wire
    // message. The poll's first frame starts the cache's netmap afresh unless control resumed the
    // session this request asked for. `None` when the embedder configured no cache directory.
    if let Some(cache) = netmap_cache {
        cache.begin_stream(&session.handle);
    }
    let mut stream = core::pin::pin!(map_stream_with_watchdog(
        reader,
        netmap_cache.cloned(),
        watchdog
    ));
    tracing::info!("netmap stream started");

    // Publish this node's Hostinfo: control ignores it on the streaming request above, so without
    // this a node keeps whatever Hostinfo it registered with (Go sends the same non-streaming
    // update from `SendUpdate` once the map poll is up). Go sends it from its own update
    // goroutine, so it runs alongside the netmap loop here rather than before it: a slow control
    // server must not hold up the first netmap on every reconnect. It is dropped with the poll.
    // The carried state is cloned because the loop below mutates it.
    let startup_state = carried.clone();
    let startup_request = requests.update(&startup_state);
    let mut hostinfo_update = core::pin::pin!(async {
        watchdog.startup_request_started();
        let rate_limited = match send_map_request(startup_request, &map_url, h2_client).await {
            Ok(_) => None,
            Err(MapStreamError::RateLimited(rle)) => Some(rle),
            Err(e) => {
                tracing::warn!(error = %e, "initial hostinfo update failed");
                None
            }
        };
        watchdog.startup_request_finished();
        rate_limited
    });
    let mut hostinfo_sent = false;
    // While control's rate limit on non-streaming updates lasts (`carried.update_retry`, kept
    // across reconnects), a side command only records its state in `carried`, and the retry sends
    // it all at once. The poll itself carries on. Go's `updateRoutine` waits the same way
    // (`waitRetryAfter`, then a send of the latest state), separately from its map poll. A wait
    // left by an earlier poll also holds back this poll's post-connect update: the retry sends
    // the same current state at the deadline instead. A deadline that has passed is dropped, and
    // the post-connect update sends the state as usual.
    if let Some(deadline) = carried.update_retry {
        if deadline <= tokio::time::Instant::now() {
            carried.update_retry = None;
        } else {
            hostinfo_sent = true;
        }
    }

    loop {
        watchdog.resume_stream();
        tokio::select! {
            rate_limited = &mut hostinfo_update, if !hostinfo_sent => {
                hostinfo_sent = true;
                carried.update_retry = rate_limited.as_ref().map(update_retry_deadline);
            }

            () = tokio::time::sleep_until(
                carried.update_retry.unwrap_or_else(tokio::time::Instant::now),
            ), if carried.update_retry.is_some() =>
            {
                watchdog.set_phase(PollPhase::RetryMapUpdate);
                carried.update_retry =
                    send_update(requests.update(carried), &map_url, h2_client).await?;
            }

            state_update = stream.next() => {
                let Some(state_update) = state_update else {
                    break;
                };

                // Every complete response, including KeepAlive, proves poll liveness.
                // Do this before awaiting side work, which must not disable the watchdog.
                watchdog.response_received();

                // A *substantive* (non-keep-alive) frame proves the full
                // connect→register→poll→netmap path works, so record it and `run` resets the
                // reconnect backoff. This mirrors Go, which resets its map-poll backoff only in
                // `UpdateFullNetmap` (control/controlclient/auto.go `bo.Reset()`), reached only via
                // `HandleNonKeepAliveMapResponse`; a bare keep-alive does
                // `metricMapResponseKeepAlives.Add(1); continue` in Go (direct.go) and never resets.
                // The discriminator is the `KeepAlive` flag, NOT `seq` (see `frame_resets_backoff`) —
                // a substantive netmap can carry `seq == 0` on a control plane without map-session
                // resumption (e.g. Headscale), so gating on `seq` would wrongly withhold the reset.
                // Gating on `!keep_alive` keeps a keep-alive-only-then-close control server from
                // pinning the backoff at the bottom while still resetting on every real netmap. The
                // reset decision itself lives in `reconnect_delay_after_poll` (the single tested
                // gate); here we only flag substantive progress.
                if frame_resets_backoff(&state_update) {
                    *received_frame = true;
                }

                // Track the session cursor so a reconnect can resume after the last processed
                // message instead of cold-restarting.
                advance_session(session, &state_update);

                watchdog.set_phase(PollPhase::C2nPing);
                let _ = handle_ping(&state_update, control_url, h2_client, config).await;
                watchdog.set_phase(PollPhase::ProcessingResponse);

                if let Some(dial_plan) = &state_update.dial_plan
                    && control_dialer.update_dial_plan(dial_plan)
                {
                    tracing::trace!(new_dial_plan = ?dial_plan);
                }

                // This errors only if there are no receivers. That's not semantically an error for
                // us, so just ignore it.
                let _ignore = state_tx.send(Arc::new(state_update));
            }

            command = command_rx.recv() => {
                let command = command.unwrap();
                if !hostinfo_sent && !matches!(command, Command::Reauth) {
                    watchdog.set_phase(PollPhase::StartupMapRequest);
                }
                if let Some(rle) = begin_side_command(
                    &command,
                    carried,
                    hostinfo_update.as_mut(),
                    &mut hostinfo_sent,
                )
                .await
                {
                    carried.update_retry = Some(update_retry_deadline(&rle));
                }
                let phase = match command {
                    Command::SetDerpHomeRegion { .. } => PollPhase::SetDerpHomeRegion,
                    Command::SetEndpoints { .. } => PollPhase::SetEndpoints,
                    Command::SetRoutableIPs { .. } => PollPhase::SetRoutableIps,
                    Command::SetHostname { .. } => PollPhase::SetHostname,
                    Command::Reauth => {
                        // A node-key rotation cannot be applied here: `run_once` only borrows
                        // `node_keys` `&`, while a rotation mutates it. Signal `run` (which OWNS the
                        // key state) to rotate + reconnect, and break the poll loop so the next
                        // `run_once` re-registers with the rotated key + `OldNodeKey` (Go `doLogin`).
                        // Return `Ok(())` (via the post-loop return) so `run` takes the immediate
                        // reauth reconnect path, not the error/backoff path.
                        // A reauth ends a pending update wait, as Go's `Login` cancels the
                        // `mapCtx` that `updateRoutine` waits on: the re-registered poll's
                        // post-connect update sends the current state at once.
                        tracing::info!("reauth requested; breaking poll loop to rotate node key");
                        carried.update_retry = None;
                        *reauth_requested = true;
                        break;
                    },
                };
                // Every side update sends the WHOLE carried state that `begin_side_command` just
                // updated, so it also carries the previously learned NetInfo, endpoints, routes
                // and hostname rather than nulling or reverting them at control. Runtime routes and
                // hostname reach here only through their commands: `config` is a frozen clone.
                // While control's rate limit lasts, the state waits in `carried` for the retry.
                if carried.update_retry.is_some() {
                    continue;
                }
                watchdog.set_phase(phase);
                carried.update_retry =
                    send_update(requests.update(carried), &map_url, h2_client).await?;
            }
        }
    }

    Ok(())
}

/// Send a non-streaming map update. A rate limit does not end the poll: it returns the time the
/// update may be retried. Any other failure ends the poll, as before.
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
        error = %rle,
        ?wait,
        "control rate-limited a map update; sending the current state after the delay"
    );
    tokio::time::Instant::now() + wait
}

/// Start a side command: record the state it carries, then finish the post-connect Hostinfo
/// update if it is still unsent or in flight. The caller then sends the command's own update.
/// Returns the post-connect update's rate limit, if this call finished it and control limited it.
///
/// The Hostinfo update carries the state from when the poll started; a side command sends newer
/// state. Both are separate requests on the same connection, so if they overlapped, the older one
/// could be applied last and undo the newer one, for example clearing endpoints the command had
/// just advertised. Go sends all of these from one `updateRoutine`, one at a time
/// (`control/controlclient/auto.go:61-109`).
///
/// The state is recorded first because the wait can end in a watchdog restart, which drops the
/// command. The carried state outlives the poll, so the next one sends it.
async fn begin_side_command(
    command: &Command,
    carried: &mut CarriedNodeState,
    startup: core::pin::Pin<&mut impl core::future::Future<Output = Option<RateLimitError>>>,
    startup_sent: &mut bool,
) -> Option<RateLimitError> {
    if matches!(command, Command::Reauth) {
        return None;
    }
    record_command(command, carried);
    if *startup_sent {
        return None;
    }
    let rate_limited = startup.await;
    *startup_sent = true;
    rate_limited
}

/// Record the state a side command carries into `carried`. A [`Command::Reauth`] carries none.
fn record_command(command: &Command, carried: &mut CarriedNodeState) {
    match command {
        Command::SetDerpHomeRegion { id, latencies } => {
            carried.preferred_derp = Some(*id);
            carried.derp_latency = Some(latencies.clone());
        }
        // The NAT facets come with the endpoints, computed by the runtime from the reflexive set
        // before de-duplication (a reflexive address equal to the port-mapped one still counts):
        // working_udp = a STUN reflexive was learned; mapping_varies = >= 2 DISTINCT IPv4
        // reflexive addrs.
        Command::SetEndpoints {
            endpoints,
            stun,
            port_map,
        } => carried.set_endpoints(endpoints.clone(), *stun, *port_map),
        Command::SetRoutableIPs { routes } => carried.routes = Some(routes.clone()),
        Command::SetHostname { hostname } => carried.hostname = Some(hostname.clone()),
        Command::Reauth => {}
    }
}

fn netmap_stream(
    rx: broadcast::Receiver<Arc<StateUpdate>>,
) -> impl Stream<Item = Arc<StateUpdate>> + Send + Sync {
    tokio_stream::wrappers::BroadcastStream::new(rx).filter_map(async |x| {
        if let Err(BroadcastStreamRecvError::Lagged(n)) = &x {
            tracing::warn!(messages_missed = n, "map_stream lagged");
        }

        x.ok()
    })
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
}

impl<'a> MapRequests<'a> {
    fn new(node_keys: &'a ts_keys::NodeState, config: &'a crate::Config) -> Self {
        Self {
            node_keys,
            config,
            client_name: config.format_client_name(),
            host: crate::hostinfo::HostInfoData::detect(),
            services_hash: crate::services_hash(&config.advertised_vip_services()),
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
            .map_session(&session.handle, session.seq);
        carried.apply_hostinfo(builder, self.config).build()
    }

    /// A non-streaming Hostinfo update: the one sent once the poll is up, and each side
    /// command's.
    fn update<'b>(&'b self, carried: &'b CarriedNodeState) -> ts_control_serde::MapRequest<'b> {
        let builder = MapRequestBuilder::new(self.node_keys)
            .keep_alive(false)
            .omit_peers(true)
            .stream(false);
        carried
            .apply_hostinfo(self.with_hostinfo(builder), self.config)
            .build()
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
    b.client_info(client_name, crate::PKG_VERSION)
        .host_environment(host)
        .request_tags(config.tags.iter().map(String::as_str))
        .services(config.advertised_services())
        .services_hash(services_hash)
        .wire_ingress(config.wire_ingress)
        .ingress_enabled(
            config
                .ingress_active
                .load(core::sync::atomic::Ordering::Relaxed),
        )
        // App-connector advertise (Go `Prefs.AppConnector.Advertise` -> `Hostinfo.AppConnector`)
        // and auto-update-apply advertise (Go `Prefs.AutoUpdate.Apply` -> `Hostinfo.AllowsUpdate`).
        .app_connector(config.advertise_app_connector)
        .allows_update(config.auto_update_apply == Some(true))
        // Go `hi.RemoteConfig`: the pref and a registered `/remoteapi/localapi/*` handler.
        .remote_config(config.advertises_remote_config())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A substantive (non-keep-alive) response with the given session handle + seq.
    fn update(handle: Option<&str>, seq: i64) -> StateUpdate {
        update_ka(handle, seq, false)
    }

    /// A response with an explicit keep-alive flag, for the backoff-reset gate tests.
    fn update_ka(handle: Option<&str>, seq: i64, keep_alive: bool) -> StateUpdate {
        StateUpdate {
            session_handle: handle.map(ToOwned::to_owned),
            seq,
            keep_alive,
            derp: None,
            node: None,
            peer_update: None,
            peer_patches: Vec::new(),
            user_profiles: Vec::new(),
            ping: None,
            packetfilter: None,
            cap_grants: None,
            pop_browser_url: None,
            dial_plan: None,
            dns_config: None,
            ssh_policy: None,
            tka: None,
            online_change: Default::default(),
            peer_seen_change: Default::default(),
            control_time: None,
            netmap_cache: None,
        }
    }

    #[test]
    fn advance_session_captures_handle_and_seq() {
        let mut session = MapSession::default();

        advance_session(&mut session, &update(Some("sess-1"), 5));

        assert_eq!(session.handle, "sess-1");
        assert_eq!(session.seq, 5);
    }

    #[test]
    fn advance_session_keepalive_preserves_cursor() {
        let mut session = MapSession {
            handle: "sess-1".to_owned(),
            seq: 7,
        };

        // Keep-alive: no handle, seq == 0. The cursor must not regress.
        advance_session(&mut session, &update(None, 0));

        assert_eq!(session.handle, "sess-1");
        assert_eq!(session.seq, 7);
    }

    #[test]
    fn advance_session_resets_seq_on_new_handle() {
        let mut session = MapSession {
            handle: "sess-1".to_owned(),
            seq: 42,
        };

        // Control started a fresh session: a new handle must reset seq so we never carry a stale
        // cursor from the prior session.
        advance_session(&mut session, &update(Some("sess-2"), 0));

        assert_eq!(session.handle, "sess-2");
        assert_eq!(session.seq, 0);
    }

    #[test]
    fn advance_session_same_handle_keeps_seq() {
        let mut session = MapSession {
            handle: "sess-1".to_owned(),
            seq: 10,
        };

        // Re-issuing the same handle (not a new session) must not reset the cursor.
        advance_session(&mut session, &update(Some("sess-1"), 0));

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

        advance_session(&mut session, &update(Some(&huge), 3));

        // The handle is rejected (cursor handle stays empty); seq still advances.
        assert_eq!(session.handle, "");
        assert_eq!(session.seq, 3);
    }

    #[test]
    fn advance_session_rejects_non_graphic_handle() {
        let mut session = MapSession::default();

        // A handle with control/whitespace bytes (log-injection risk) is rejected.
        advance_session(&mut session, &update(Some("bad\nhandle"), 1));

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

    fn auth_url() -> Url {
        "https://login.example/a/abc123".parse().unwrap()
    }

    /// A mid-session `MachineNotAuthorized(url)` sets the re-auth cell to `Some(url)` — the exact
    /// drop the bug fixes (the live `run` loop used to discard this URL and only log+backoff).
    #[test]
    fn mid_session_machine_not_authorized_sets_auth_url_cell() {
        let (tx, rx) = watch::channel(None);
        let url = auth_url();

        surface_reauth_url(&Error::MachineNotAuthorized(url.clone()), &tx);

        assert_eq!(*rx.borrow(), Some(url));
    }

    /// `MachineNotAuthorized(None)` (control offered no auth URL) maps upstream to
    /// `Error::NeedsMachineAuth`, NOT `Error::MachineNotAuthorized`, so the helper must leave the
    /// cell untouched (there is no URL to surface). Built from the *exact* upstream mapping
    /// (register.rs `From<RegistrationError> for Error`) so this stays honest if that mapping ever
    /// changes.
    #[test]
    fn machine_not_authorized_none_does_not_set_url_cell() {
        let (tx, rx) = watch::channel(None);
        let err =
            Error::from(crate::tokio::register::RegistrationError::MachineNotAuthorized(None));
        // Confirm the mapping is the no-URL await-approval variant (the precondition for the
        // assertion): it is the distinct `NeedsMachineAuth`, not a URL-carrying re-auth signal.
        assert!(matches!(err, Error::NeedsMachineAuth));

        surface_reauth_url(&err, &tx);

        assert_eq!(
            *rx.borrow(),
            None,
            "no auth URL on offer must not set the cell"
        );
    }

    /// A non-auth error (e.g. a transient network failure) must never set the cell either — only
    /// `MachineNotAuthorized` is a re-auth signal.
    #[test]
    fn non_auth_error_does_not_set_url_cell() {
        let (tx, rx) = watch::channel(None);

        surface_reauth_url(&Error::NetworkError(crate::Operation::Registration), &tx);

        assert_eq!(*rx.borrow(), None);
    }

    /// The clear path: a re-register success (or a poll that delivered a frame) means a
    /// previously-surfaced re-auth URL is stale, so `clear_reauth_url` resets the cell to `None`.
    /// This is the recovery half of the fix — clearing at register-success (run_once's `Ok` arm)
    /// empties the cell before the runtime bridge can re-read a stale `Some(url)` and clobber the
    /// netmap's `Running` flip back to `NeedsLogin` (the review's recovery-race finding).
    #[test]
    fn clear_reauth_url_resets_a_pending_url() {
        let (tx, rx) = watch::channel(Some(auth_url()));
        clear_reauth_url(&tx);
        assert_eq!(*rx.borrow(), None);
    }

    /// Clearing an already-`None` cell is a no-op that does NOT notify (so the runtime bridge isn't
    /// woken spuriously on every frame of a healthy, never-deauthorized session).
    #[test]
    fn clear_reauth_url_on_empty_cell_does_not_notify() {
        let (tx, rx) = watch::channel::<Option<Url>>(None);
        clear_reauth_url(&tx);
        // No change was published, so the receiver sees nothing new.
        assert!(!rx.has_changed().unwrap());
        assert_eq!(*rx.borrow(), None);
    }

    /// Recovery sequence at the cell level: surface a URL (failed re-register), then clear it
    /// (the next re-register succeeds). The terminal cell state is `None`, so when the bridge next
    /// reads it there is no stale `Some(url)` to re-assert `NeedsLogin` from.
    #[test]
    fn surface_then_clear_leaves_cell_empty() {
        let (tx, rx) = watch::channel(None);
        let url = auth_url();

        surface_reauth_url(&Error::MachineNotAuthorized(url.clone()), &tx);
        assert_eq!(*rx.borrow(), Some(url));

        clear_reauth_url(&tx); // models run_once's `Ok(())` arm on the recovering poll
        assert_eq!(*rx.borrow(), None);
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

    /// A side command that arrives while the post-connect Hostinfo update is unsent or in flight
    /// must wait for it. Otherwise control could apply that older snapshot after the command's
    /// update and undo it.
    #[tokio::test]
    async fn startup_update_is_applied_before_a_side_update() {
        use std::sync::Mutex;

        for in_flight in [false, true] {
            // Control applies each update when its request completes; the last one applied wins.
            let applied = Arc::new(Mutex::new(Vec::new()));
            let (release_startup, released) = tokio::sync::oneshot::channel::<()>();
            let startup = {
                let applied = applied.clone();
                async move {
                    let _ = released.await;
                    applied.lock().unwrap().push("startup snapshot");
                    None::<RateLimitError>
                }
            };
            let mut startup = core::pin::pin!(startup);
            let mut sent = false;
            if in_flight {
                // Sent, but control has not answered yet.
                let polled =
                    core::future::poll_fn(|cx| core::task::Poll::Ready(startup.as_mut().poll(cx)))
                        .await;
                assert!(polled.is_pending());
            }

            let command = Command::SetHostname {
                hostname: "renamed".to_owned(),
            };
            let mut carried = CarriedNodeState::default();
            let side_update = async {
                begin_side_command(&command, &mut carried, startup.as_mut(), &mut sent).await;
                applied.lock().unwrap().push("side update");
            };
            let respond = async {
                tokio::task::yield_now().await;
                release_startup.send(()).unwrap();
            };
            tokio::join!(side_update, respond);

            assert!(sent, "in_flight={in_flight}");
            assert_eq!(
                *applied.lock().unwrap(),
                ["startup snapshot", "side update"],
                "in_flight={in_flight}"
            );
        }
    }

    /// A side command's state is recorded before it waits for the post-connect Hostinfo update.
    /// If that update stalls, the watchdog drops the poll and the dequeued command with it; the
    /// next poll must still send the command's endpoints, because the runtime does not advertise
    /// an unchanged set again.
    #[tokio::test(start_paused = true)]
    async fn side_command_state_survives_a_watchdog_restart_while_waiting_for_startup() {
        use ts_control_serde::EndpointType::PortMapped;
        let node_keys = ts_keys::NodeState::generate();
        let endpoints = vec![ep("203.0.113.7:41642", PortMapped)];
        let command = Command::SetEndpoints {
            endpoints: endpoints.clone(),
            stun: crate::StunFacts::from_reflexive(&[]),
            port_map: None,
        };
        let mut carried = CarriedNodeState::default();

        let watchdog = MapPollWatchdog::new(watch::channel(false).0);
        let poll = async {
            // Control never answers the Hostinfo update.
            let mut startup = core::pin::pin!(core::future::pending::<Option<RateLimitError>>());
            let mut sent = false;
            begin_side_command(&command, &mut carried, startup.as_mut(), &mut sent).await;
            Ok(())
        };
        assert!(
            watchdog.run(poll).await.is_err(),
            "the watchdog restarts the poll"
        );

        // The next poll's requests, built from the carried state.
        let req = carried.apply(MapRequestBuilder::new(&node_keys)).build();
        assert_eq!(req.endpoints, endpoints);
    }

    /// Record `command` the way the run loop does, after the post-connect Hostinfo update went out.
    async fn record(carried: &mut CarriedNodeState, command: Command) {
        let mut startup = core::pin::pin!(core::future::pending::<Option<RateLimitError>>());
        begin_side_command(&command, carried, startup.as_mut(), &mut true).await;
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

    /// Runtime routes and hostname are recorded before the wait for the post-connect Hostinfo
    /// update, like endpoints, so a watchdog restart during that wait does not lose them.
    #[tokio::test(start_paused = true)]
    async fn runtime_routes_and_hostname_survive_a_watchdog_restart_while_waiting_for_startup() {
        let runtime: ipnet::IpNet = "192.168.50.0/24".parse().unwrap();
        let config = crate::Config {
            advertise_routes: vec!["10.0.0.0/24".parse().unwrap()],
            hostname: Some("start-up".to_owned()),
            ..Default::default()
        };
        let mut carried = CarriedNodeState::default();

        let commands = [
            Command::SetRoutableIPs {
                routes: vec![runtime],
            },
            Command::SetHostname {
                hostname: "renamed".to_owned(),
            },
        ];
        for command in commands {
            let watchdog = MapPollWatchdog::new(watch::channel(false).0);
            let poll = async {
                // Control never answers the Hostinfo update.
                let mut startup =
                    core::pin::pin!(core::future::pending::<Option<RateLimitError>>());
                let mut sent = false;
                begin_side_command(&command, &mut carried, startup.as_mut(), &mut sent).await;
                Ok(())
            };
            assert!(
                watchdog.run(poll).await.is_err(),
                "{command:?}: the watchdog restarts the poll"
            );
        }

        // The next poll's requests, built from the carried state.
        for (what, routes, hostname) in routes_and_hostname(&carried, &config) {
            assert_eq!(routes, Some(vec![runtime]), "{what}");
            assert_eq!(hostname.as_deref(), Some("renamed"), "{what}");
        }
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
            advertise_app_connector: true,
            auto_update_apply: Some(true),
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
        assert_eq!(hi.request_tags.as_deref(), Some(&["tag:web"][..]));
        assert!(
            hi.services
                .as_ref()
                .is_some_and(|s| s.iter().any(|s| s.port == 4242)),
            "peerAPI service advertised"
        );
        assert_eq!(hi.services_hash, "services-hash");
        assert!(hi.wire_ingress);
        assert_eq!(hi.app_connector, Some(true));
        assert!(hi.allows_update);
        assert!(hi.remote_config);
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

    /// `AsyncControlClient::reauth` enqueues a `Command::Reauth` on the command channel — the wire
    /// that carries the runtime's reauth decision to the live `run` loop (where `run_once`'s select
    /// arm turns it into the break-for-reauth). Drive the public method against the raw receiver so
    /// the test exercises the exact send path the runtime uses, without a control server.
    #[tokio::test]
    async fn reauth_enqueues_reauth_command() {
        let (command_tx, mut command_rx) = mpsc::channel(4);
        let (state_tx, _state_rx) = broadcast::channel(4);
        let mut client = AsyncControlClient {
            connected_rx: watch::channel(false).1,
            base_url: "https://control.example/".parse().unwrap(),
            state_tx,
            command_tx,
            netmap_cache: None,
            _tasks: JoinSet::new(),
        };

        client.reauth().await;

        let cmd = command_rx.try_recv().expect("a command was enqueued");
        assert!(
            matches!(cmd, Command::Reauth),
            "reauth() must enqueue Command::Reauth, got {cmd:?}"
        );
    }

    /// Every request a poll sends carries the whole current state on the wire. The poll starts
    /// from a carried state left by an earlier connection (routes, hostname and endpoints set at
    /// runtime), as after a reconnect: the re-register, the streaming map request and the
    /// post-connect Hostinfo update carry that state, not the start-up one from `config`. Then,
    /// after a `SetEndpoints` and a `SetRoutableIPs`, both the `SetRoutableIPs` update and a later
    /// `SetDerpHomeRegion` update carry the new routes and the last endpoints, and a final empty
    /// `SetRoutableIPs` withdraws every route instead of falling back to `config`. Read from the
    /// requests a fake control server received, so a send site that built its request from
    /// `config` (or from a fresh state) fails here even though the builders are right.
    #[tokio::test]
    async fn side_updates_on_the_wire_carry_runtime_routes_and_last_endpoints() {
        let runtime: ipnet::IpNet = "192.168.50.0/24".parse().unwrap();
        let config = crate::Config {
            advertise_routes: vec!["10.0.0.0/24".parse().unwrap()],
            hostname: Some("start-up".to_owned()),
            ..Default::default()
        };
        // The state an earlier connection left behind.
        let mut carried = CarriedNodeState::default();
        for command in [
            Command::SetEndpoints {
                endpoints: vec![ep(
                    "198.51.100.1:41641",
                    ts_control_serde::EndpointType::Local,
                )],
                stun: crate::StunFacts::from_reflexive(&[]),
                port_map: None,
            },
            Command::SetRoutableIPs {
                routes: vec!["172.16.0.0/24".parse().unwrap()],
            },
            Command::SetHostname {
                hostname: "renamed".to_owned(),
            },
        ] {
            record(&mut carried, command).await;
        }
        let node_keys = ts_keys::NodeState::generate();
        let control_url: Url = "http://control.example/".parse().unwrap();
        let (h2_client, mut received) = crate::tokio::fake_control::connect().await;

        let (command_tx, mut command_rx) = mpsc::channel(4);
        let commands = [
            Command::SetEndpoints {
                endpoints: vec![ep(
                    "203.0.113.7:41642",
                    ts_control_serde::EndpointType::Local,
                )],
                stun: crate::StunFacts::from_reflexive(&[]),
                port_map: None,
            },
            Command::SetRoutableIPs {
                routes: vec![runtime],
            },
            Command::SetDerpHomeRegion {
                id: region(4),
                latencies: BTreeMap::new(),
            },
            Command::SetRoutableIPs { routes: Vec::new() },
        ];
        for command in commands {
            command_tx.send(command).await.unwrap();
        }

        let (state_tx, _state_rx) = broadcast::channel(4);
        let watchdog = MapPollWatchdog::new(watch::channel(false).0);
        let (auth_url_tx, _auth_url_rx) = watch::channel(None);
        let mut dialer = ControlDialer::default();
        let mut session = MapSession::default();
        let (mut received_frame, mut reauth_requested, mut register_succeeded) =
            (false, false, false);
        let poll = poll_connection(
            &h2_client,
            &state_tx,
            &mut command_rx,
            &control_url,
            &node_keys,
            None,
            &config,
            &mut dialer,
            &mut session,
            &mut carried,
            &mut received_frame,
            &mut reauth_requested,
            &mut register_succeeded,
            &auth_url_tx,
            &watchdog,
            None,
        );
        // Every request, in order: the register, the streaming map request, then the non-streaming
        // map requests (the post-connect Hostinfo update and one per side command). Each is sent
        // only after the one before it was answered.
        let requests = async {
            let mut requests = Vec::new();
            let mut updates = 0;
            while updates < 5 {
                let (path, json, _) = received.recv().await.expect("the poll is still running");
                if path == "/machine/map" && json["Stream"] != true {
                    updates += 1;
                }
                requests.push((path, json));
            }
            requests
        };
        let requests = tokio::time::timeout(core::time::Duration::from_secs(10), async {
            tokio::select! {
                outcome = poll => panic!("the poll ended early: {outcome:?}"),
                requests = requests => requests,
            }
        })
        .await
        .expect("five map updates within 10s");
        let paths: Vec<&str> = requests.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/machine/register",
                "/machine/map",
                "/machine/map",
                "/machine/map",
                "/machine/map",
                "/machine/map",
                "/machine/map"
            ]
        );
        let (register, streaming) = (&requests[0].1, &requests[1].1);
        assert_eq!(streaming["Stream"], true, "{streaming}");
        let updates: Vec<&serde_json::Value> = requests[2..].iter().map(|(_, j)| j).collect();

        // The reconnect's requests carry the state the earlier connection left.
        for (what, request) in [
            ("register", register),
            ("streaming", streaming),
            ("post-connect update", updates[0]),
        ] {
            assert_eq!(
                request["Hostinfo"]["RoutableIPs"],
                serde_json::json!(["172.16.0.0/24"]),
                "{what}: {request}"
            );
            assert_eq!(
                request["Hostinfo"]["Hostname"], "renamed",
                "{what}: {request}"
            );
        }
        // The endpoints ride on the streaming request and the post-connect update too.
        for (what, request) in [
            ("streaming", streaming),
            ("post-connect update", updates[0]),
        ] {
            assert_eq!(
                request["Endpoints"],
                serde_json::json!(["198.51.100.1:41641"]),
                "{what}: {request}"
            );
        }

        // The side updates carry the new routes and the last endpoints, and keep the hostname.
        for (what, update) in [
            ("SetRoutableIPs", &updates[2]),
            ("SetDerpHomeRegion", &updates[3]),
        ] {
            assert_eq!(
                update["Hostinfo"]["RoutableIPs"],
                serde_json::json!(["192.168.50.0/24"]),
                "{what}: {update}"
            );
            assert_eq!(
                update["Endpoints"],
                serde_json::json!(["203.0.113.7:41642"]),
                "{what}: {update}"
            );
            assert_eq!(
                update["Hostinfo"]["Hostname"], "renamed",
                "{what}: {update}"
            );
        }
        assert_eq!(
            updates[3]["Hostinfo"]["NetInfo"]["PreferredDERP"], 4,
            "{}",
            updates[3]
        );

        // An empty SetRoutableIPs withdraws every route; the start-up routes do not come back.
        assert_eq!(
            updates[4]["Hostinfo"]["RoutableIPs"],
            serde_json::Value::Null,
            "empty SetRoutableIPs: {}",
            updates[4]
        );
        assert_eq!(
            updates[4]["Hostinfo"]["Hostname"], "renamed",
            "{}",
            updates[4]
        );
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

    /// The streaming map request of a poll answered with `429` and `Retry-After: 30` ends the poll
    /// with that rate limit, so `run` waits 30 s (`reconnect_delay`) instead of its backoff. Before
    /// capability version 147 this was an opaque HTTP error.
    #[tokio::test]
    async fn rate_limited_map_poll_ends_with_the_rate_limit() {
        use crate::tokio::fake_control::{FakeControl, Rejection};

        let control = FakeControl {
            reject: Some(Arc::new(|path: &str, json: &serde_json::Value| {
                (path == "/machine/map" && json["Stream"] == true).then_some(Rejection {
                    status: 429,
                    retry_after: Some("30"),
                    body: "slow down\n",
                })
            })),
            ..Default::default()
        };
        let (h2_client, _received) = crate::tokio::fake_control::connect_with(control).await;
        let (_command_tx, mut command_rx) = mpsc::channel(4);
        let (state_tx, _state_rx) = broadcast::channel(4);
        let watchdog = MapPollWatchdog::new(watch::channel(false).0);
        let (auth_url_tx, _auth_url_rx) = watch::channel(None);
        let node_keys = ts_keys::NodeState::generate();
        let (mut received_frame, mut reauth_requested, mut register_succeeded) =
            (false, false, false);
        let outcome = poll_connection(
            &h2_client,
            &state_tx,
            &mut command_rx,
            &"http://control.example/".parse().unwrap(),
            &node_keys,
            None,
            &crate::Config::default(),
            &mut ControlDialer::default(),
            &mut MapSession::default(),
            &mut CarriedNodeState::default(),
            &mut received_frame,
            &mut reauth_requested,
            &mut register_succeeded,
            &auth_url_tx,
            &watchdog,
            None,
        )
        .await;
        assert!(register_succeeded);
        assert_eq!(
            outcome,
            Err(Error::RateLimited(RateLimitError::new(
                core::time::Duration::from_secs(30),
                "slow down"
            )))
        );
        let mut backoff = ControlBackoff::default();
        assert_eq!(
            reconnect_delay(&outcome, received_frame, &mut backoff, &mut rand::rng()),
            core::time::Duration::from_secs(30)
        );
    }

    /// A rate-limited non-streaming update (Go's lite `SendUpdate`) does not end the poll. The
    /// update is retried once the delay control asked for has passed, capped at five minutes,
    /// with the state as it is then: a side command that arrives during the wait is not sent on
    /// its own, but rides on the retry. Once a retry succeeds, the next command is sent at once.
    /// Go `updateRoutine` waits with `waitRetryAfter` and then sends the latest state.
    ///
    /// Run for the post-connect Hostinfo update (`429`, `Retry-After: 30`) and for a side update
    /// (`503`, `Retry-After: 600`, which waits the five-minute cap), under the production watchdog:
    /// control's keep-alives keep the poll connected through a wait longer than its 120 s deadline.
    #[tokio::test(start_paused = true)]
    async fn rate_limited_update_waits_then_sends_the_latest_state() {
        use core::sync::atomic::{AtomicUsize, Ordering};

        use crate::tokio::fake_control::{FakeControl, Rejection};

        let hostname = |name: &str| Command::SetHostname {
            hostname: name.to_owned(),
        };
        for (name, rejected, status, retry_after, want_wait) in [
            ("post-connect update, 429", 0, 429, "30", 30),
            ("side update, 503, capped", 1, 503, "600", 300),
        ] {
            let updates = Arc::new(AtomicUsize::new(0));
            let control = FakeControl {
                reject: Some(Arc::new({
                    let updates = updates.clone();
                    move |path: &str, json: &serde_json::Value| {
                        (path == "/machine/map"
                            && json["Stream"] != true
                            && updates.fetch_add(1, Ordering::SeqCst) == rejected)
                            .then_some(Rejection {
                                status,
                                retry_after: Some(retry_after),
                                body: "slow down",
                            })
                    }
                })),
                ..FakeControl::with_keep_alives()
            };
            let (h2_client, mut received) = crate::tokio::fake_control::connect_with(control).await;
            let (command_tx, mut command_rx) = mpsc::channel(4);
            if rejected == 1 {
                command_tx.send(hostname("one")).await.unwrap();
            }
            let (state_tx, _state_rx) = broadcast::channel(4);
            let (connected_tx, connected) = watch::channel(false);
            let watchdog = MapPollWatchdog::new(connected_tx);
            let (auth_url_tx, _auth_url_rx) = watch::channel(None);
            let node_keys = ts_keys::NodeState::generate();
            let config = crate::Config::default();
            let control_url: Url = "http://control.example/".parse().unwrap();
            let (mut dialer, mut session, mut carried) = Default::default();
            let (mut received_frame, mut reauth_requested, mut register_succeeded) =
                (false, false, false);
            let poll = poll_connection(
                &h2_client,
                &state_tx,
                &mut command_rx,
                &control_url,
                &node_keys,
                None,
                &config,
                &mut dialer,
                &mut session,
                &mut carried,
                &mut received_frame,
                &mut reauth_requested,
                &mut register_succeeded,
                &auth_url_tx,
                &watchdog,
                None,
            );
            let script = async {
                let mut next_update = async || loop {
                    let (path, json, at) = received.recv().await.expect("the poll is running");
                    if path == "/machine/map" && json["Stream"] != true {
                        return (json, at);
                    }
                };
                let mut rejected_at = None;
                for _ in 0..=rejected {
                    rejected_at = Some(next_update().await.1);
                }
                let rejected_at = rejected_at.unwrap();

                tokio::time::sleep(core::time::Duration::from_secs(10)).await;
                command_tx.send(hostname("two")).await.unwrap();
                let (retry, retried_at) = next_update().await;
                assert_eq!(
                    retried_at - rejected_at,
                    core::time::Duration::from_secs(want_wait),
                    "{name}: the retry waits out the rate limit, and the command does not jump it"
                );
                assert_eq!(retry["Hostinfo"]["Hostname"], "two", "{name}: {retry}");
                assert!(
                    *connected.borrow(),
                    "{name}: still connected after the wait"
                );

                command_tx.send(hostname("three")).await.unwrap();
                let (update, sent_at) = next_update().await;
                assert_eq!(
                    sent_at, retried_at,
                    "{name}: no wait after a successful retry"
                );
                assert_eq!(update["Hostinfo"]["Hostname"], "three", "{name}: {update}");
            };
            tokio::select! {
                outcome = watchdog.run(poll) => panic!("{name}: the poll ended: {outcome:?}"),
                () = script => {}
            }
            assert_eq!(updates.load(Ordering::SeqCst), rejected + 3, "{name}");
        }
    }

    /// A rate-limit wait does not hold a silent poll open: with no keep-alives, the watchdog still
    /// ends the poll at its 120 s deadline, before the 300 s retry. The wait outlives the poll:
    /// the next poll holds back its post-connect update, and a command that arrives then, until
    /// the 300 s are up, as Go's `updateRoutine` keeps waiting on `mapCtx` while the map poll
    /// restarts. That update carries the state of every command that arrived during the wait.
    #[tokio::test(start_paused = true)]
    async fn rate_limited_update_state_survives_a_watchdog_restart() {
        use core::sync::atomic::{AtomicUsize, Ordering};

        use crate::tokio::fake_control::{FakeControl, Rejection};

        let hostname = |name: &str| Command::SetHostname {
            hostname: name.to_owned(),
        };
        let node_keys = ts_keys::NodeState::generate();
        let config = crate::Config::default();
        let control_url: Url = "http://control.example/".parse().unwrap();
        let (state_tx, _state_rx) = broadcast::channel(4);
        let (auth_url_tx, _auth_url_rx) = watch::channel(None);
        let (command_tx, mut command_rx) = mpsc::channel(4);
        let (mut dialer, mut session, mut carried) = Default::default();

        // First poll: control rejects the post-connect update for 600 s and then goes silent.
        let updates = Arc::new(AtomicUsize::new(0));
        let control = FakeControl {
            reject: Some(Arc::new({
                let updates = updates.clone();
                move |path: &str, json: &serde_json::Value| {
                    (path == "/machine/map"
                        && json["Stream"] != true
                        && updates.fetch_add(1, Ordering::SeqCst) == 0)
                        .then_some(Rejection {
                            status: 503,
                            retry_after: Some("600"),
                            body: "slow down",
                        })
                }
            })),
            ..Default::default()
        };
        let (h2_client, mut received) = crate::tokio::fake_control::connect_with(control).await;
        let watchdog = MapPollWatchdog::new(watch::channel(false).0);
        let start = tokio::time::Instant::now();
        let (mut received_frame, mut reauth_requested, mut register_succeeded) =
            (false, false, false);
        let poll = watchdog.run(poll_connection(
            &h2_client,
            &state_tx,
            &mut command_rx,
            &control_url,
            &node_keys,
            None,
            &config,
            &mut dialer,
            &mut session,
            &mut carried,
            &mut received_frame,
            &mut reauth_requested,
            &mut register_succeeded,
            &auth_url_tx,
            &watchdog,
            None,
        ));
        let command = async {
            tokio::time::sleep(core::time::Duration::from_secs(10)).await;
            command_tx.send(hostname("two")).await.unwrap();
            core::future::pending::<()>().await;
        };
        let outcome = tokio::select! {
            outcome = poll => outcome,
            () = command => unreachable!(),
        };
        // The stream's body-read watchdog (the stream ends) and the poll watchdog (a network
        // error) share the 120 s deadline, so either may end the poll.
        assert!(
            matches!(
                outcome,
                Ok(()) | Err(Error::NetworkError(crate::Operation::MapRequest))
            ),
            "{outcome:?}"
        );
        assert_eq!(start.elapsed(), core::time::Duration::from_secs(120));
        assert_eq!(
            updates.load(Ordering::SeqCst),
            1,
            "no update after the rejected one"
        );
        let rejected_at = core::iter::from_fn(|| received.try_recv().ok())
            .find(|(path, json, _)| path == "/machine/map" && json["Stream"] != true)
            .expect("the rejected update")
            .2;

        // Next poll, kept up by keep-alives: no update until the wait is over, and then one that
        // carries both commands' state.
        let (h2_client, mut received) =
            crate::tokio::fake_control::connect_with(FakeControl::with_keep_alives()).await;
        let watchdog = MapPollWatchdog::new(watch::channel(false).0);
        let poll = watchdog.run(poll_connection(
            &h2_client,
            &state_tx,
            &mut command_rx,
            &control_url,
            &node_keys,
            None,
            &config,
            &mut dialer,
            &mut session,
            &mut carried,
            &mut received_frame,
            &mut reauth_requested,
            &mut register_succeeded,
            &auth_url_tx,
            &watchdog,
            None,
        ));
        let post_connect = async {
            tokio::time::sleep(core::time::Duration::from_secs(60)).await;
            command_tx.send(hostname("three")).await.unwrap();
            loop {
                let (path, json, at) = received.recv().await.expect("the poll is running");
                if path == "/machine/map" && json["Stream"] != true {
                    return (json, at);
                }
            }
        };
        let (update, sent_at) = tokio::select! {
            outcome = poll => panic!("the poll ended: {outcome:?}"),
            update = post_connect => update,
        };
        assert_eq!(
            sent_at - rejected_at,
            core::time::Duration::from_secs(300),
            "the reconnect does not cut the capped 300 s wait short"
        );
        assert_eq!(update["Hostinfo"]["Hostname"], "three", "{update}");
        assert_eq!(
            updates.load(Ordering::SeqCst),
            1,
            "the first control saw no more"
        );
    }

    /// Drive one [`poll_connection`] under its [`MapPollWatchdog`], as `run_once` does, with
    /// fresh per-poll state and the given run-owned `carried` state.
    async fn drive_poll(
        h2_client: &Http2<BytesBody>,
        command_rx: &mut mpsc::Receiver<Command>,
        carried: &mut CarriedNodeState,
        reauth_requested: &mut bool,
    ) -> Result<(), Error> {
        let node_keys = ts_keys::NodeState::generate();
        let control_url: Url = "http://control.example/".parse().unwrap();
        let config = crate::Config::default();
        let (state_tx, _state_rx) = broadcast::channel(4);
        let (auth_url_tx, _auth_url_rx) = watch::channel(None);
        let watchdog = MapPollWatchdog::new(watch::channel(false).0);
        let (mut received_frame, mut register_succeeded) = (false, false);
        watchdog
            .run(poll_connection(
                h2_client,
                &state_tx,
                command_rx,
                &control_url,
                &node_keys,
                None,
                &config,
                &mut ControlDialer::default(),
                &mut MapSession::default(),
                carried,
                &mut received_frame,
                reauth_requested,
                &mut register_succeeded,
                &auth_url_tx,
                &watchdog,
                None,
            ))
            .await
    }

    /// The netmap cache follows the map polls the client runs: a poll that control answers with a
    /// fresh session starts the cached netmap afresh (Go starts every poll with a new
    /// `mapSession`), and one it resumes continues it. Each poll asks to resume the session the
    /// one before it named, and every update is acknowledged as the runtime does once it has
    /// installed it.
    #[tokio::test(start_paused = true)]
    async fn map_polls_mark_the_cached_netmaps_sessions() {
        use crate::tokio::{
            fake_control::FakeControl, netmap_cache::NetmapCache,
            netmap_cache_writer::NetmapCacheWriter,
        };

        fn frames(bodies: &[&str]) -> bytes::Bytes {
            let mut out = Vec::new();
            for body in bodies {
                out.extend_from_slice(&(body.len() as u32).to_le_bytes());
                out.extend_from_slice(body.as_bytes());
            }
            out.into()
        }
        const OPENING: &str = r#"{"MapSessionHandle": "sess-1", "Seq": 1,
            "Node": {"ID": 1, "StableID": "self-1", "CapMap": {"cache-network-maps": null}},
            "Peers": [{"ID": 2, "StableID": "peer-2"}]}"#;

        for (name, second, want_peers) in [
            (
                "fresh session",
                r#"{"MapSessionHandle": "sess-2", "Seq": 1,
                    "Node": {"ID": 1, "StableID": "self-1", "CapMap": {"cache-network-maps": null}}}"#,
                0,
            ),
            (
                "resumed session",
                r#"{"MapSessionHandle": "sess-1", "Seq": 2,
                    "PeersChanged": [{"ID": 3, "StableID": "peer-3"}]}"#,
                2,
            ),
        ] {
            let dir = std::env::temp_dir().join(format!(
                "ts-rs-netmap-cache-polls-{}-{}",
                std::process::id(),
                name.replace(' ', "-")
            ));
            std::fs::remove_dir_all(&dir).ok();
            let writer = NetmapCacheWriter::new(NetmapCache::new(&dir));
            let node_keys = ts_keys::NodeState::generate();
            let control_url: Url = "http://control.example/".parse().unwrap();
            let config = crate::Config::default();
            let (auth_url_tx, _auth_url_rx) = watch::channel(None);
            let (_command_tx, mut command_rx) = mpsc::channel(4);
            let (mut carried, mut session) = Default::default();

            for body in [OPENING, second] {
                let control = FakeControl {
                    stream_prefix: frames(&[body]),
                    stream_ends_after: Some(core::time::Duration::from_secs(1)),
                    ..Default::default()
                };
                let (h2_client, _received) =
                    crate::tokio::fake_control::connect_with(control).await;
                let (state_tx, mut state_rx) = broadcast::channel(4);
                let watchdog = MapPollWatchdog::new(watch::channel(false).0);
                let (mut received_frame, mut reauth_requested, mut register_succeeded) =
                    (false, false, false);
                let outcome = watchdog
                    .run(poll_connection(
                        &h2_client,
                        &state_tx,
                        &mut command_rx,
                        &control_url,
                        &node_keys,
                        None,
                        &config,
                        &mut ControlDialer::default(),
                        &mut session,
                        &mut carried,
                        &mut received_frame,
                        &mut reauth_requested,
                        &mut register_succeeded,
                        &auth_url_tx,
                        &watchdog,
                        Some(&writer),
                    ))
                    .await;
                assert_eq!(outcome, Ok(()), "{name}: control closed the poll");
                while let Ok(update) = state_rx.try_recv() {
                    if let Some(ack) = update.netmap_cache.as_ref() {
                        ack.installed().await;
                    }
                }
            }

            let cached = NetmapCache::new(&dir)
                .load_state_update()
                .await
                .unwrap_or_else(|| panic!("{name}: nothing cached"));
            let peers = match cached.peer_update {
                Some(crate::PeerUpdate::Full(peers)) => peers.len(),
                None => 0,
                other => panic!("{name}: {other:?}"),
            };
            assert_eq!(peers, want_peers, "{name}");
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// The first non-streaming map request `received`, and when it arrived.
    async fn next_update(
        received: &mut mpsc::UnboundedReceiver<crate::tokio::fake_control::Received>,
    ) -> (serde_json::Value, tokio::time::Instant) {
        loop {
            let (path, json, at) = received.recv().await.expect("the poll is running");
            if path == "/machine/map" && json["Stream"] != true {
                return (json, at);
            }
        }
    }

    /// Control closes the poll at 1 s, right after it rate-limited the post-connect update for
    /// 30 s, and a command arrives before the next poll. A poll that reconnects within the 30 s
    /// sends nothing until they are up, and then one update that carries the command. One that
    /// reconnects after them sends its post-connect update at once, and the command's own update
    /// right after it. Go's `updateRoutine` wait does not end with the map poll
    /// (`auto.go:76,98`).
    #[tokio::test(start_paused = true)]
    async fn rate_limited_update_wait_survives_an_early_eof() {
        use crate::tokio::fake_control::{FakeControl, Rejection};

        for (name, reconnect_after, want_sent_after, held_back) in [
            ("within the wait", 5, 30, true),
            ("after the wait", 40, 40, false),
        ] {
            let control = FakeControl {
                reject: Some(Arc::new(|path: &str, json: &serde_json::Value| {
                    (path == "/machine/map" && json["Stream"] != true).then_some(Rejection {
                        status: 429,
                        retry_after: Some("30"),
                        body: "slow down",
                    })
                })),
                stream_ends_after: Some(core::time::Duration::from_secs(1)),
                ..FakeControl::with_keep_alives()
            };
            let (h2_client, mut received) = crate::tokio::fake_control::connect_with(control).await;
            let (command_tx, mut command_rx) = mpsc::channel(4);
            let mut carried = CarriedNodeState::default();
            let mut reauth_requested = false;
            let start = tokio::time::Instant::now();
            let outcome = drive_poll(
                &h2_client,
                &mut command_rx,
                &mut carried,
                &mut reauth_requested,
            )
            .await;
            assert_eq!(outcome, Ok(()), "{name}: control closed the poll");
            assert_eq!(
                start.elapsed(),
                core::time::Duration::from_secs(1),
                "{name}"
            );
            let rejected_at = next_update(&mut received).await.1;
            assert_eq!(rejected_at, start, "{name}");

            command_tx
                .send(Command::SetHostname {
                    hostname: "two".to_owned(),
                })
                .await
                .unwrap();
            tokio::time::sleep_until(start + core::time::Duration::from_secs(reconnect_after))
                .await;
            let (h2_client, mut received) =
                crate::tokio::fake_control::connect_with(FakeControl::with_keep_alives()).await;
            let (update, sent_at) = tokio::select! {
                outcome = drive_poll(&h2_client, &mut command_rx, &mut carried, &mut reauth_requested) =>
                    panic!("{name}: the poll ended: {outcome:?}"),
                updates = async {
                    let (first, sent_at) = next_update(&mut received).await;
                    if held_back {
                        return (first, sent_at);
                    }
                    // The post-connect update carries the state from the start of the poll; the
                    // command's own update follows it at once.
                    let (second, second_at) = next_update(&mut received).await;
                    assert_eq!(second_at, sent_at, "{name}");
                    (second, sent_at)
                } => updates,
            };
            assert_eq!(
                sent_at - rejected_at,
                core::time::Duration::from_secs(want_sent_after),
                "{name}"
            );
            assert_eq!(update["Hostinfo"]["Hostname"], "two", "{name}: {update}");
        }
    }

    /// A reconnect that fails during a 30 s update wait, at the re-register or at the streaming
    /// map request, ends its poll with an error and does not end the wait: the poll after it
    /// still holds the update back until the 30 s are up. Go's `updateRoutine` wait does not end
    /// with a failed map poll either (`auto.go:76,98`).
    #[tokio::test(start_paused = true)]
    async fn rate_limited_update_wait_survives_a_failed_reconnect() {
        use crate::tokio::fake_control::{FakeControl, Rejection};

        let server_error = Rejection {
            status: 500,
            retry_after: None,
            body: "internal error",
        };
        for (name, failing) in [
            ("register", "/machine/register"),
            ("streaming map request", "/machine/map"),
        ] {
            let control = FakeControl {
                reject: Some(Arc::new(|path: &str, json: &serde_json::Value| {
                    (path == "/machine/map" && json["Stream"] != true).then_some(Rejection {
                        status: 429,
                        retry_after: Some("30"),
                        body: "slow down",
                    })
                })),
                stream_ends_after: Some(core::time::Duration::from_secs(1)),
                ..FakeControl::with_keep_alives()
            };
            let (h2_client, mut received) = crate::tokio::fake_control::connect_with(control).await;
            let (command_tx, mut command_rx) = mpsc::channel(4);
            let mut carried = CarriedNodeState::default();
            let mut reauth_requested = false;
            let start = tokio::time::Instant::now();
            let outcome = drive_poll(
                &h2_client,
                &mut command_rx,
                &mut carried,
                &mut reauth_requested,
            )
            .await;
            assert_eq!(outcome, Ok(()), "{name}: control closed the poll");
            let rejected_at = next_update(&mut received).await.1;
            assert_eq!(rejected_at, start, "{name}");

            // A reconnect at 5 s fails before any update is sent.
            tokio::time::sleep_until(start + core::time::Duration::from_secs(5)).await;
            let control = FakeControl {
                reject: Some(Arc::new(move |path: &str, json: &serde_json::Value| {
                    (path == failing && (path != "/machine/map" || json["Stream"] == true))
                        .then_some(server_error)
                })),
                ..FakeControl::with_keep_alives()
            };
            let (h2_client, mut received) = crate::tokio::fake_control::connect_with(control).await;
            let outcome = drive_poll(
                &h2_client,
                &mut command_rx,
                &mut carried,
                &mut reauth_requested,
            )
            .await;
            assert!(outcome.is_err(), "{name}: the reconnect fails: {outcome:?}");
            let paths: Vec<_> = core::iter::from_fn(|| received.try_recv().ok())
                .map(|(path, json, _)| (path, json["Stream"] == true))
                .collect();
            assert!(
                paths
                    .iter()
                    .all(|(path, streaming)| path != "/machine/map" || *streaming),
                "{name}: no update from the failed poll: {paths:?}"
            );

            // The next poll, at 10 s, still waits for the 30 s, then sends the command's state.
            command_tx
                .send(Command::SetHostname {
                    hostname: "two".to_owned(),
                })
                .await
                .unwrap();
            tokio::time::sleep_until(start + core::time::Duration::from_secs(10)).await;
            let (h2_client, mut received) =
                crate::tokio::fake_control::connect_with(FakeControl::with_keep_alives()).await;
            let (update, sent_at) = tokio::select! {
                outcome = drive_poll(&h2_client, &mut command_rx, &mut carried, &mut reauth_requested) =>
                    panic!("{name}: the poll ended: {outcome:?}"),
                update = next_update(&mut received) => update,
            };
            assert_eq!(
                sent_at - rejected_at,
                core::time::Duration::from_secs(30),
                "{name}"
            );
            assert_eq!(update["Hostinfo"]["Hostname"], "two", "{name}: {update}");
        }
    }

    /// A reauth ends a pending update wait, as Go's `Login` cancels the `mapCtx` its
    /// `updateRoutine` waits on: the poll breaks for the reauth at once, and the re-registered
    /// poll sends its post-connect update straight away.
    #[tokio::test(start_paused = true)]
    async fn reauth_ends_a_rate_limited_update_wait() {
        use crate::tokio::fake_control::{FakeControl, Rejection};

        let control = FakeControl {
            reject: Some(Arc::new(|path: &str, json: &serde_json::Value| {
                (path == "/machine/map" && json["Stream"] != true).then_some(Rejection {
                    status: 503,
                    retry_after: Some("600"),
                    body: "slow down",
                })
            })),
            ..FakeControl::with_keep_alives()
        };
        let (h2_client, mut received) = crate::tokio::fake_control::connect_with(control).await;
        let (command_tx, mut command_rx) = mpsc::channel(4);
        let mut carried = CarriedNodeState::default();
        let mut reauth_requested = false;
        let start = tokio::time::Instant::now();
        let reauth = async {
            tokio::time::sleep(core::time::Duration::from_secs(10)).await;
            command_tx.send(Command::Reauth).await.unwrap();
            core::future::pending::<()>().await;
        };
        let outcome = tokio::select! {
            outcome = drive_poll(&h2_client, &mut command_rx, &mut carried, &mut reauth_requested) =>
                outcome,
            () = reauth => unreachable!(),
        };
        assert_eq!(outcome, Ok(()));
        assert!(reauth_requested);
        assert_eq!(start.elapsed(), core::time::Duration::from_secs(10));
        assert_eq!(
            next_update(&mut received).await.1,
            start,
            "the rejected update"
        );

        let (h2_client, mut received) =
            crate::tokio::fake_control::connect_with(FakeControl::with_keep_alives()).await;
        let sent_at = tokio::select! {
            outcome = drive_poll(&h2_client, &mut command_rx, &mut carried, &mut reauth_requested) =>
                panic!("the poll ended: {outcome:?}"),
            update = next_update(&mut received) => update.1,
        };
        assert_eq!(sent_at - start, core::time::Duration::from_secs(10));
    }

    /// A reauth ends the wait before a map-poll reconnect (up to five minutes after a rate limit),
    /// as Go's `Login` cancels the `mapCtx` that `mapRoutine` waits on (`auto.go`). Another command
    /// sent during the wait is recorded for the next poll, and the wait goes on.
    #[tokio::test(start_paused = true)]
    async fn reauth_ends_the_reconnect_wait() {
        use core::time::Duration;

        let (command_tx, mut command_rx) = mpsc::channel(4);
        let mut carried = CarriedNodeState {
            update_retry: Some(tokio::time::Instant::now() + crate::MAX_RETRY_WINDOW),
            ..CarriedNodeState::default()
        };
        let mut node_keys = ts_keys::NodeState::generate();
        let first_key = node_keys.node_keys.public;
        let start = tokio::time::Instant::now();
        let commands = async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            command_tx
                .send(Command::SetHostname {
                    hostname: "renamed".to_owned(),
                })
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
            command_tx.send(Command::Reauth).await.unwrap();
            core::future::pending::<()>().await;
        };
        let reauth = tokio::select! {
            reauth = wait_before_reconnect(
                crate::MAX_RETRY_WINDOW,
                &mut command_rx,
                &mut carried,
                &mut node_keys,
            ) => reauth,
            () = commands => unreachable!(),
        };
        assert!(reauth, "the reauth ended the wait");
        assert_eq!(start.elapsed(), Duration::from_secs(10));
        assert_eq!(carried.hostname.as_deref(), Some("renamed"));
        // The reauth rotated the node key, keeping the old one as the anchor, and dropped the
        // pending update wait, as Go's `Login` cancels `mapCtx`.
        assert_ne!(node_keys.node_keys.public, first_key);
        assert_eq!(node_keys.old_node_key, Some(first_key));
        assert_eq!(carried.update_retry, None);
        let rotated = node_keys.node_keys.public;

        // Without a command the wait lasts its delay, and so it does once every sender is gone.
        let start = tokio::time::Instant::now();
        let wait = Duration::from_secs(30);
        assert!(!wait_before_reconnect(wait, &mut command_rx, &mut carried, &mut node_keys).await);
        assert_eq!(start.elapsed(), wait);
        drop(command_tx);
        let start = tokio::time::Instant::now();
        assert!(!wait_before_reconnect(wait, &mut command_rx, &mut carried, &mut node_keys).await);
        assert_eq!(start.elapsed(), wait);
        assert_eq!(
            node_keys.node_keys.public, rotated,
            "no reauth, no rotation"
        );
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
            let (connected_tx, connected_rx) = watch::channel(false);
            let mut backoff = ControlBackoff::default();
            let started = Instant::now();
            let dropped = Arc::new(AtomicBool::new(false));
            let mut attempts = 0;
            for attempt in 0..2 {
                assert!(
                    !*connected_rx.borrow(),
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
                    let mut stream = core::pin::pin!(map_stream(reader, None));
                    let response = stream.next().await.unwrap();
                    watchdog.response_received();
                    received_frame = frame_resets_backoff(&response);
                    assert!(*connected_rx.borrow(), "response clears the warning");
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
                assert!(!*connected_rx.borrow());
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
    use crate::tokio::fake_control::{FakeControl, connect_with};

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

    /// The client's state across polls, as `run` keeps it across reconnects.
    #[derive(Default)]
    struct Client {
        carried: CarriedNodeState,
        session: MapSession,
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

        /// [`poll`](Self::poll), with `commands` queued for the poll as the runtime sends them.
        async fn poll_with_commands(
            &mut self,
            config: &crate::Config,
            node_keys: &ts_keys::NodeState,
            body: &str,
            commands: Vec<Command>,
        ) -> Poll {
            let control = FakeControl {
                stream_prefix: frames(&[body]),
                stream_ends_after: Some(core::time::Duration::from_secs(1)),
                ..Default::default()
            };
            let (h2_client, mut received) = connect_with(control).await;
            let control_url: Url = "http://control.example/".parse().unwrap();
            let (state_tx, mut state_rx) = broadcast::channel(16);
            let (auth_url_tx, _auth_url_rx) = watch::channel(None);
            let (command_tx, mut command_rx) = mpsc::channel(4);
            for command in commands {
                command_tx.try_send(command).expect("room for the command");
            }
            let watchdog = MapPollWatchdog::new(watch::channel(false).0);
            let (mut received_frame, mut reauth_requested, mut register_succeeded) =
                (false, false, false);
            let outcome = watchdog
                .run(poll_connection(
                    &h2_client,
                    &state_tx,
                    &mut command_rx,
                    &control_url,
                    node_keys,
                    None,
                    config,
                    &mut ControlDialer::default(),
                    &mut self.session,
                    &mut self.carried,
                    &mut received_frame,
                    &mut reauth_requested,
                    &mut register_succeeded,
                    &auth_url_tx,
                    &watchdog,
                    None,
                ))
                .await;
            assert_eq!(outcome, Ok(()), "control closed the poll: {body}");
            assert!(received_frame, "the frame was read: {body}");

            let mut requests = Vec::new();
            while let Ok((path, json, _)) = received.try_recv() {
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
            let mut updates = Vec::new();
            while let Ok(update) = state_rx.try_recv() {
                updates.push(update);
            }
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
    /// `ts_omit_conn25` build, and no app-connector data path, so it must ignore all of them.
    /// (Go's classic connector would configure the subnet-mode apps of a node that advertises
    /// itself; this client never has: `crate::Config::advertise_app_connector` sets
    /// `Hostinfo.AppConnector` only.)
    ///
    /// The Go tests' assertions inverted (Go `TestAppDNSRoutes`, `TestExtraDNSRoutesHook`,
    /// `TestConfigFromNodeView`, `TestReconfigureAppConnector`): for each of their self nodes,
    /// with the node advertising itself as an app connector and not (Go `Prefs.AppConnector`):
    ///
    /// - the update's DNS configuration is the one control sent, no split-DNS route added, the
    ///   same as for the node without the attributes;
    /// - the self node is that node's, the attributes carried in its `CapMap` as sent and nothing
    ///   else changed;
    /// - every register and map request has the `Hostinfo` it has without the attributes, and
    ///   `Hostinfo.AppConnector` follows the node's own setting only (Go's
    ///   `TestReconfigureAppConnector` checks the same of `b.hostinfo.AppConnector`);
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

        for advertise in [false, true] {
            let config = crate::Config {
                advertise_app_connector: advertise,
                ..Default::default()
            };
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
                    let name = format!("{} (advertise {advertise}, poll {poll})", case.name);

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
                            host_info["AppConnector"], advertise,
                            "{name}: {path} {host_info}"
                        );
                    }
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
    #[tokio::test(start_paused = true)]
    async fn remote_config_is_advertised_with_the_pref_and_a_managing_local_api() {
        let body = r#"{"Node": {"ID": 1, "StableID": "self-1"}, "PingRequest": {
            "URL": "https://unused/c2n/s1/nNodeKey/abc123?ttl=60", "URLIsNoise": true,
            "Types": "c2n", "IP": "",
            "Payload": "R0VUIC9yZW1vdGVhcGkvbG9jYWxhcGkvdjAvcHJlZnMgSFRUUC8xLjENCkhvc3Q6IA0KVXNlci1BZ2VudDogR28taHR0cC1jbGllbnQvMS4xDQoNCg=="
        }}"#;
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
                    let hostname = Command::SetHostname {
                        hostname: renamed.clone(),
                    };
                    let poll = client
                        .poll_with_commands(&config, &node_keys, body, alloc::vec![hostname])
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
                        .filter(|(path, _)| path == "/c2n/s1/nNodeKey/abc123?ttl=60")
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

use std::{
    collections::HashMap,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use tokio::sync::{mpsc::UnboundedSender, watch};
use ts_derp::RegionId;
use ts_magicsock::{MagicSock, NetcheckReply};
use ts_netcheck::{
    NetcheckClient, ProbeReply, ProbeSocket, RegionResult, Report, ReportConfig, ReportError,
};

use crate::{Error, env::Env};

#[derive(Clone)]
pub struct DerpLatencyMeasurement {
    pub measurement: Arc<Vec<RegionResult>>,
    /// What the report says about IPv6. `None` when there is no report.
    pub ipv6: Option<ts_control::Ipv6Facts>,
    /// Whether the report has an answered ping. `None` when there is no report.
    pub icmpv4: Option<bool>,
}

/// When each DERP region last sent a frame (Go `health.Tracker.GetDERPRegionReceivedTime`, which
/// magicsock hands to netcheck, `wgengine/magicsock/magicsock.go:1064`).
#[derive(Clone, Default)]
pub struct DerpActivity(Arc<Mutex<HashMap<RegionId, watch::Receiver<tokio::time::Instant>>>>);

impl DerpActivity {
    /// Follow the frames of a new connection to `id`, in place of the one before it.
    pub(crate) fn connected(&self, id: RegionId, frames: watch::Receiver<tokio::time::Instant>) {
        self.regions().insert(id, frames);
    }

    /// When `id` last sent a frame, `None` if this node never connected to it.
    pub(crate) fn last_heard(&self, id: RegionId) -> Option<Instant> {
        self.regions()
            .get(&id)
            .map(|frames| frames.borrow().into_std())
    }

    fn regions(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<RegionId, watch::Receiver<tokio::time::Instant>>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Whether the home region `current` stays home although the last probe did not reach it: its DERP
/// connection sent a frame within the last 8 seconds, or within two KeepAlive periods when no
/// region answered at all (Go `net/netcheck/netcheck.go:1487-1522,1535-1540`). `silent_for` is the
/// time since its last frame. A region that control no longer allows as home is not kept.
///
/// The report took less than 8 seconds, so Go's "since the report started" is covered too.
pub(crate) fn keeps_unprobed_home(
    current: RegionId,
    silent_for: Option<Duration>,
    measurements: &[RegionResult],
    map: Option<&ts_control::FoldedDerpMap>,
) -> bool {
    let window = if measurements.is_empty() {
        ts_netcheck::PREFERRED_DERP_KEEP_ALIVE_TIMEOUT
    } else {
        ts_netcheck::PREFERRED_DERP_FRAME_TIME
    };
    measurements.iter().all(|m| m.id != current)
        && silent_for.is_some_and(|silent| silent < window)
        && map
            .and_then(|m| m.regions.as_ref())
            .and_then(|regions| regions.get(&current))
            .is_some_and(ts_netcheck::region_can_serve_derp)
}

/// Go net/netcheck/netcheck.go:1437-1485,1487-1522. Rank reachable regions by their
/// recent minimum, then compare the challenger with the incumbent's current sample.
/// Apply this map's scores to both comparisons only. History, control and the report
/// all need the original measurements, even if a later map changes the scores.
pub(crate) fn select_home_region<'a>(
    current: Option<RegionId>,
    measurements: &'a [RegionResult],
    best_recent: &HashMap<RegionId, Duration>,
    map: Option<&ts_control::FoldedDerpMap>,
) -> Option<&'a RegionResult> {
    let scores = map
        .and_then(|m| m.home_params.as_ref())
        .and_then(|p| p.region_score.as_ref());
    let scored = |id: RegionId, latency: Duration| {
        match scores.and_then(|s| s.get(&id)) {
            // Go converts the product to an integer number of nanoseconds, truncating
            // fractions. The saturating cast also keeps extreme scores from panicking.
            Some(&score) if score > 0.0 => {
                Duration::from_nanos((latency.as_nanos() as f64 * score) as u64)
            }
            _ => latency,
        }
    };
    let (best, best_any) = measurements
        .iter()
        .map(|m| {
            let recent = best_recent.get(&m.id).copied().unwrap_or(m.latency);
            (m, scored(m.id, recent))
        })
        .min_by_key(|&(_, latency)| latency)?;

    // Go net/netcheck/netcheck.go:1380-1387,1503-1517. Divide before multiplying
    // to preserve Go's integer rounding at the two-thirds boundary.
    if let Some(old_id) = current.filter(|&id| id != best.id)
        && let Some(old) = measurements.iter().find(|m| m.id == old_id)
    {
        let old_now = scored(old.id, old.latency);
        if !old_now.is_zero()
            && (old_now.saturating_sub(best_any) < Duration::from_millis(10)
                || best_any > old_now / 3 * 2)
        {
            return Some(old);
        }
    }
    Some(best)
}

/// Bus request to re-measure DERP latency **now**, against the most recently seen derp map.
///
/// Published by the [`NetmonSupervisor`](crate::netmon::NetmonSupervisor) on a coalesced link
/// change: today the measurer only re-measures when control pushes a *new* derp map, so without
/// this a Wi-Fi switch / sleep-wake would leave the home-region selection (driven downstream off
/// `DerpLatencyMeasurement`) stale until the next map arrives. This keeps the decoupled bus
/// architecture — the supervisor needs no `ActorRef<DerpLatencyMeasurer>`, it just publishes this
/// onto the same bus the measurer already subscribes to. A no-op if no derp map has been seen yet
/// (there is nothing to measure against).
#[derive(Clone, Copy, Debug)]
pub struct MeasureNow;

/// Actor request to run an on-demand full netcheck against the cached DERP map with custom
/// [`ReportConfig`] (including optional `--bind-address` / `--bind-port`).
pub struct RunNetcheck(pub ReportConfig);

/// Lets netcheck send its STUN probes from the socket that carries WireGuard, as Go does
/// (v1.106.0 `wgengine/magicsock/magicsock.go:731-738`).
struct MagicSockProbes(Arc<MagicSock>);

impl core::fmt::Debug for MagicSockProbes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MagicSockProbes")
    }
}

impl ProbeSocket for MagicSockProbes {
    fn send_probe<'a>(
        &'a self,
        tx_id: [u8; 12],
        request: &'a [u8],
        server: SocketAddr,
        replies: &'a UnboundedSender<ProbeReply>,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let replies = replies.clone();
            let on_reply = move |reply: NetcheckReply| {
                // The report may have ended.
                drop(replies.send(ProbeReply {
                    packet: reply.packet,
                    generation: reply.generation,
                    sent: reply.sent,
                    received: reply.received,
                }));
            };
            self.0
                .send_netcheck_probe(tx_id, request, server, on_reply)
                .await
                .map_err(io::Error::other)
        })
    }

    fn generation(&self) -> u64 {
        self.0.socket_generation()
    }
}

pub struct DerpLatencyMeasurer {
    env: Env,
    /// The underlay socket, `None` when the node runs over DERP only.
    sock: Option<Arc<MagicSock>>,
    /// Stateful netcheck client holding rolling report history for `PreferredDERP` smoothing,
    /// shared between the coalesced background worker and on-demand [`RunNetcheck`].
    client: Arc<tokio::sync::Mutex<NetcheckClient>>,
    /// The most recently observed derp map, cached so [`MeasureNow`] and [`RunNetcheck`] can
    /// probe on demand without waiting for control to push a fresh map. `None` until the first
    /// map arrives.
    last_derp_map: Option<ts_control::DerpMap>,
    /// Coalescing trigger for background measurements (at most one running and one waiting,
    /// matching Go's `ReSTUN` / `wantEndpointsUpdate`).
    measure_tx: watch::Sender<Option<(u64, ts_control::DerpMap)>>,
    measure_seq: u64,
    worker: tokio::task::JoinHandle<()>,
}

/// Apply the device's IPv6 and TCP-443 limits to `config`.
fn limit_report_config(env: &Env, sock: Option<&Arc<MagicSock>>, config: &mut ReportConfig) {
    // An IPv4-only device sends no IPv6 probe.
    config.enable_ipv6 &= env.enable_ipv6;
    // In TCP-443-only mode netcheck sends no UDP (Go v1.106.0
    // `wgengine/magicsock/magicsock.go:1055`). A bind address or port asks for sockets of its
    // own, which that mode does not cover.
    config.only_tcp_443 |=
        !config.bind.is_explicit() && sock.is_some_and(|sock| sock.only_tcp_443());
}

/// Run a full netcheck against `derp_map`, update [`Env::last_netcheck_report`] (and
/// [`Env::prefer_ipv6`]), and publish [`DerpLatencyMeasurement`] on the bus.
async fn measure_and_publish_with(
    client: &Arc<tokio::sync::Mutex<NetcheckClient>>,
    env: &Env,
    sock: Option<&Arc<MagicSock>>,
    derp_map: &ts_control::DerpMap,
) {
    // Before the check below: the wait for another netcheck can outlast the network.
    let mut client = client.lock().await;

    // Go `wgengine/magicsock/magicsock.go:1051-1053`: when the network is down, do not run a
    // netcheck or count it as a report.
    if !env.network_up().await {
        tracing::trace!("network down; skipping DERP latency measurement");
        return;
    }

    let mut config = ReportConfig::default();
    limit_report_config(env, sock, &mut config);

    let (latencies, ipv6, icmpv4) = match client.get_report(derp_map, &config).await {
        Ok(report) => {
            if !env.network_up().await {
                tracing::trace!("network went down during measurement; discarding report");
                return;
            }
            let latencies = report.to_region_results(derp_map);
            let ipv6 = ts_control::Ipv6Facts {
                working: config.enable_ipv6.then_some(report.ipv6),
                os_has: report.os_has_ipv6,
            };
            let icmpv4 = report.icmpv4;
            env.set_last_netcheck_report(Arc::new(report));
            (latencies, Some(ipv6), Some(icmpv4))
        }
        Err(e) => {
            if !env.network_up().await {
                tracing::trace!("network went down during measurement; discarding fallback");
                return;
            }
            tracing::warn!(error = %e, "full netcheck failed; falling back to HTTPS latency probe");
            let Some(latencies) = measure_by_https(env, derp_map).await else {
                return;
            };
            (latencies, None, None)
        }
    };
    drop(client);

    tracing::trace!(?latencies, "measurement complete");

    if let Err(e) = env
        .publish(DerpLatencyMeasurement {
            measurement: Arc::new(latencies),
            ipv6,
            icmpv4,
        })
        .await
    {
        tracing::error!(error = %e, "publishing");
    };
}

/// The latencies by HTTPS alone, for when no netcheck can run. `None` if the network went down
/// meanwhile.
async fn measure_by_https(
    env: &Env,
    derp_map: &ts_control::DerpMap,
) -> Option<Vec<ts_netcheck::RegionResult>> {
    let latencies = ts_netcheck::measure_derp_map(derp_map, &Default::default()).await;
    if !env.network_up().await {
        tracing::trace!("network went down during measurement; discarding fallback");
        return None;
    }
    Some(latencies)
}

impl DerpLatencyMeasurer {
    /// Apply the limits of this device to `config`, whatever its caller asked for.
    fn limit(&self, config: &mut ReportConfig) {
        limit_report_config(&self.env, self.sock.as_ref(), config);
    }

    /// Schedule a background measurement against `derp_map`, merging any burst of triggers into at
    /// most one running measurement and one pending follow-up.
    fn schedule_measure(&mut self, derp_map: ts_control::DerpMap) {
        self.measure_seq = self.measure_seq.wrapping_add(1);
        self.measure_tx
            .send_replace(Some((self.measure_seq, derp_map)));
    }
}

impl kameo::Actor for DerpLatencyMeasurer {
    type Args = (
        Env,
        Option<Arc<MagicSock>>,
        watch::Receiver<Option<ts_derp::RegionId>>,
    );
    type Error = Error;

    async fn on_start(
        (env, sock, home_region): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;
        // Also listen for on-demand re-measure requests (the supervisor publishes `MeasureNow` on a
        // link change). Same bus, no extra ActorRef threading.
        env.subscribe::<MeasureNow>(&slf).await?;

        tracing::trace!("derp latency measurer running");

        let mut client = NetcheckClient::new();
        if let Some(sock) = &sock {
            client = client.with_probe_socket(Arc::new(MagicSockProbes(sock.clone())));
        }
        let activity = env.derp_activity.clone();
        client.set_last_derp_activity(move |id| activity.last_heard(id));
        client.set_home_derp(move || *home_region.borrow());
        let client = Arc::new(tokio::sync::Mutex::new(client));

        let (measure_tx, mut measure_rx) =
            watch::channel::<Option<(u64, ts_control::DerpMap)>>(None);
        let worker_client = client.clone();
        let worker_env = env.clone();
        let worker_sock = sock.clone();
        let mut shutdown = env.shutdown.clone();
        let worker = tokio::spawn(async move {
            loop {
                let derp_map = tokio::select! {
                    biased;
                    _ = async { drop(shutdown.wait_for(|s| *s).await) } => break,
                    changed = measure_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        let Some((_, derp_map)) = measure_rx.borrow_and_update().clone() else {
                            continue;
                        };
                        derp_map
                    }
                };
                tokio::select! {
                    biased;
                    _ = async { drop(shutdown.wait_for(|s| *s).await) } => break,
                    () = measure_and_publish_with(
                        &worker_client,
                        &worker_env,
                        worker_sock.as_ref(),
                        &derp_map,
                    ) => {}
                }
            }
        });

        Ok(Self {
            env,
            sock,
            client,
            last_derp_map: None,
            measure_tx,
            measure_seq: 0,
            worker,
        })
    }

    async fn on_stop(
        &mut self,
        _actor_ref: kameo::actor::WeakActorRef<Self>,
        _reason: kameo::error::ActorStopReason,
    ) -> Result<(), Self::Error> {
        self.worker.abort();
        Ok(())
    }
}

impl Message<Arc<ts_control::StateUpdate>> for DerpLatencyMeasurer {
    type Reply = ();

    async fn handle(
        &mut self,
        state_update: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let Some(derp_map) = &state_update.derp else {
            return;
        };

        tracing::trace!("new derp map: beginning measurement");

        // Cache the map so a later `MeasureNow` (link change) or `RunNetcheck` can re-measure
        // against it without a fresh map from control.
        self.last_derp_map = Some(derp_map.clone());
        self.schedule_measure(derp_map.clone());
    }
}

impl Message<MeasureNow> for DerpLatencyMeasurer {
    type Reply = ();

    async fn handle(&mut self, _msg: MeasureNow, _ctx: &mut Context<Self, Self::Reply>) {
        let Some(derp_map) = self.last_derp_map.clone() else {
            // No derp map seen yet — nothing to measure against. The next new-map update will
            // measure and cache; a subsequent `MeasureNow` will then have a map.
            tracing::trace!("MeasureNow with no cached derp map; skipping on-demand re-measure");
            return;
        };

        tracing::trace!("on-demand re-measure (MeasureNow) against cached derp map");
        self.schedule_measure(derp_map);
    }
}

impl Message<RunNetcheck> for DerpLatencyMeasurer {
    type Reply = Result<Report, ReportError>;

    async fn handle(
        &mut self,
        RunNetcheck(mut config): RunNetcheck,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.limit(&mut config);
        let Some(derp_map) = self.last_derp_map.clone() else {
            return Err(ReportError::NoDerpMap);
        };
        let report = self
            .client
            .lock()
            .await
            .get_report(&derp_map, &config)
            .await?;
        self.env.set_last_netcheck_report(Arc::new(report.clone()));
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        time::Duration,
    };

    use kameo::actor::Spawn;

    use super::*;

    /// A minimal `ForwarderConfig` for standing up an `Env` in these bus tests (mirrors the inline
    /// configs the sibling actor tests use; nothing here depends on the forwarding fields).
    fn forwarder_cfg(enable_ipv6: bool) -> crate::env::ForwarderConfig {
        crate::env::ForwarderConfig {
            accept_routes: false,
            accept_dns: true,
            exit_node: None,
            exit_node_allow_lan_access: false,
            forward_routes: vec![],
            advertise_exit_node: false,
            forward_tcp_ports: vec![],
            forward_udp_ports: vec![],
            forward_all_ports: false,
            forward_exit_egress: false,
            block_incoming: false,
            exit_proxy: None,
            exit_node_dns: None,
            peerapi_port: None,
            taildrop_dir: None,
            enable_ipv6,
            wireguard_listen_port: None,
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
            ingress_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// A `StateUpdate` carrying the supplied derp map.
    fn derp_update_with(derp: ts_control::DerpMap) -> Arc<ts_control::StateUpdate> {
        Arc::new(ts_control::StateUpdate {
            session_handle: None,
            seq: 0,
            keep_alive: false,
            derp: Some(derp),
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
        })
    }

    fn derp_update() -> Arc<ts_control::StateUpdate> {
        derp_update_with(ts_control::DerpMap::new())
    }

    /// Feeding a derp map then publishing `MeasureNow` produces a SECOND `DerpLatencyMeasurement`
    /// (the on-demand re-measure fires against the cached map). With an empty derp map the
    /// measurement completes immediately (no regions to probe), so this exercises the cache + the
    /// `MeasureNow` re-publish without any network.
    #[tokio::test]
    async fn measure_now_re_publishes_against_cached_map() {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env = Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            forwarder_cfg(false),
        );

        // A tap actor that counts published DerpLatencyMeasurements.
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tap = MeasurementTap::spawn((env.clone(), counter.clone()));
        env.subscribe::<DerpLatencyMeasurement>(&tap).await.unwrap();

        let measurer = DerpLatencyMeasurer::spawn((env.clone(), None, watch::channel(None).1));

        // Push an (empty) derp map: this measures + publishes once and caches the map.
        measurer
            .tell(derp_update())
            .await
            .expect("state update delivered to measurer");

        // Wait for the first publish to land at the tap.
        wait_until(&counter, 1, "first measurement (new derp map)").await;
        assert!(
            env.last_netcheck_report().is_some(),
            "last_netcheck_report must be populated after first measurement"
        );

        // Now publish MeasureNow on the bus: the measurer must re-measure against the cached map
        // and publish a second measurement.
        env.publish(MeasureNow).await.unwrap();
        wait_until(&counter, 2, "second measurement (MeasureNow re-measure)").await;
    }

    /// Keeps the IPv6 facts of each measurement.
    struct FactsTap(
        tokio::sync::mpsc::UnboundedSender<(Option<ts_control::Ipv6Facts>, Option<bool>)>,
    );

    impl kameo::Actor for FactsTap {
        type Args = Self;
        type Error = Error;
        async fn on_start(tap: Self, _: ActorRef<Self>) -> Result<Self, Self::Error> {
            Ok(tap)
        }
    }

    impl Message<DerpLatencyMeasurement> for FactsTap {
        type Reply = ();
        async fn handle(&mut self, msg: DerpLatencyMeasurement, _: &mut Context<Self, ()>) {
            self.0.send((msg.ipv6, msg.icmpv4)).ok();
        }
    }

    /// A node that uses no IPv6 sends no IPv6 probe, so it does not say that IPv6 is broken. What
    /// the host can do is known without a probe. Without an answered ping it says that ICMP does not
    /// work, as Go does.
    #[tokio::test]
    async fn a_measurement_says_what_the_report_found_about_ipv6_and_icmp() {
        for enable_ipv6 in [false, true] {
            let (_shutdown_tx, shutdown_rx) = watch::channel(false);
            let env = Env::new(
                ts_keys::NodeState::generate(),
                shutdown_rx,
                forwarder_cfg(enable_ipv6),
            );
            let (tx, mut facts) = tokio::sync::mpsc::unbounded_channel();
            let tap = FactsTap::spawn(FactsTap(tx));
            env.subscribe::<DerpLatencyMeasurement>(&tap).await.unwrap();
            let measurer = DerpLatencyMeasurer::spawn((env, None, watch::channel(None).1));
            // No region, so no answer.
            measurer.tell(derp_update()).await.unwrap();
            let facts = tokio::time::timeout(Duration::from_secs(5), facts.recv()).await;
            let (ipv6, icmpv4) = facts.expect("a measurement").unwrap();
            assert_eq!(icmpv4, Some(false));
            assert_eq!(
                ipv6,
                Some(ts_control::Ipv6Facts {
                    working: enable_ipv6.then_some(false),
                    os_has: ts_netcheck::check_os_has_ipv6(),
                })
            );
        }
    }

    /// `MeasureNow` with no derp map ever seen is a no-op: no measurement is published.
    #[tokio::test]
    async fn measure_now_without_cached_map_is_noop() {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env = Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            forwarder_cfg(false),
        );

        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tap = MeasurementTap::spawn((env.clone(), counter.clone()));
        env.subscribe::<DerpLatencyMeasurement>(&tap).await.unwrap();

        let _measurer = DerpLatencyMeasurer::spawn((env.clone(), None, watch::channel(None).1));

        env.publish(MeasureNow).await.unwrap();

        // Give the bus + actor time to (not) publish. A short sleep is enough: with no cached map
        // the handler returns without publishing.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            counter.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "MeasureNow with no cached derp map must not publish a measurement"
        );
    }

    /// `RunNetcheck` returns `NoDerpMap` before any DERP map arrives, and honors explicit
    /// `--bind-address` / `--bind-port` once a DERP map is cached.
    #[tokio::test]
    async fn run_netcheck_before_and_after_derp_map() {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env = Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            forwarder_cfg(false),
        );
        let measurer = DerpLatencyMeasurer::spawn((env.clone(), None, watch::channel(None).1));

        let err = measurer
            .ask(RunNetcheck(ReportConfig::default()))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            kameo::error::SendError::HandlerError(ReportError::NoDerpMap)
        ));

        // Stand up a loopback IPv4 mock STUN server.
        let stun_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_port = stun_sock.local_addr().unwrap().port();
        let stun_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = stun_sock.recv_from(&mut buf).await {
                if let Some(tx) = ts_netcheck::stun::parse_binding_request(&buf[..n]) {
                    let resp = ts_netcheck::stun::encode_binding_response(tx, src);
                    drop(stun_sock.send_to(&resp, src).await);
                }
            }
        });

        let mut map = ts_control::DerpMap::new();
        map.insert(
            RegionId(core::num::NonZeroU32::new(1).unwrap()),
            ts_control::DerpRegion {
                info: ts_derp::RegionInfo {
                    name: "Local".to_owned(),
                    code: "loc".to_owned(),
                    no_measure_no_home: false,
                    avoid: false,
                },
                servers: vec![ts_derp::ServerConnInfo {
                    hostname: "local.test".to_owned(),
                    ipv4: ts_derp::IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
                    ipv6: ts_derp::IpUsage::Disable,
                    tls_validation_config: ts_derp::TlsValidationConfig::CommonName {
                        common_name: "local.test".to_owned(),
                    },
                    https_port: 443,
                    stun_port: Some(stun_port),
                    stun_only: false,
                    supports_port_80: false,
                }],
            },
        );

        measurer.tell(derp_update_with(map)).await.unwrap();

        let cfg = ReportConfig {
            enable_ipv6: false,
            bind: ts_netcheck::ProbeBindConfig {
                bind_address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                bind_port: Some(0),
            },
            skip_external_network: true,
            captive_portal_check: false,
            stun_probe_timeout: Duration::from_millis(500),
            complete_threshold: 1,
            ..Default::default()
        };
        let report = measurer
            .ask(RunNetcheck(cfg))
            .await
            .expect("netcheck succeeds");
        stun_task.abort();

        assert!(report.udp);
        assert!(report.ipv4);
        assert!(!report.ipv6);
        assert!(!env.prefer_ipv6());
        assert_eq!(report.preferred_derp, Some(1));
    }

    /// With `enable_ipv6: true`, IPv6 STUN probing populates `report.ipv6`, `region_v6_latency`,
    /// `global_v6`, and flips the live `env.prefer_ipv6()` signal to `true`.
    #[tokio::test]
    async fn enable_ipv6_stun_flips_live_prefer_ipv6_signal() {
        if !ts_netcheck::check_os_has_ipv6() {
            return;
        }
        let stun_sock = tokio::net::UdpSocket::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let stun_port = stun_sock.local_addr().unwrap().port();
        let stun_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = stun_sock.recv_from(&mut buf).await {
                if let Some(tx) = ts_netcheck::stun::parse_binding_request(&buf[..n]) {
                    let resp = ts_netcheck::stun::encode_binding_response(tx, src);
                    drop(stun_sock.send_to(&resp, src).await);
                }
            }
        });

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env = Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            forwarder_cfg(true),
        );
        assert!(!env.prefer_ipv6(), "false before first report");

        let measurer = DerpLatencyMeasurer::spawn((env.clone(), None, watch::channel(None).1));

        let mut map = ts_control::DerpMap::new();
        map.insert(
            RegionId(core::num::NonZeroU32::new(7).unwrap()),
            ts_control::DerpRegion {
                info: ts_derp::RegionInfo {
                    name: "LocalV6".to_owned(),
                    code: "lv6".to_owned(),
                    no_measure_no_home: false,
                    avoid: false,
                },
                servers: vec![ts_derp::ServerConnInfo {
                    hostname: "localv6.test".to_owned(),
                    ipv4: ts_derp::IpUsage::Disable,
                    ipv6: ts_derp::IpUsage::FixedAddr(Ipv6Addr::LOCALHOST),
                    tls_validation_config: ts_derp::TlsValidationConfig::CommonName {
                        common_name: "local.test".to_owned(),
                    },
                    https_port: 443,
                    stun_port: Some(stun_port),
                    stun_only: false,
                    supports_port_80: false,
                }],
            },
        );

        let mut rx = env.watch_last_netcheck_report();
        measurer.tell(derp_update_with(map)).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), rx.changed())
            .await
            .expect("netcheck report published")
            .unwrap();
        stun_task.abort();

        let report = env.last_netcheck_report().expect("report stored");
        assert!(report.udp);
        assert!(report.ipv6);
        assert!(report.ipv6_can_send);
        assert!(report.region_v6_latency.contains_key(&7));
        assert!(report.global_v6.is_some());
        assert!(env.prefer_ipv6(), "live prefer_ipv6 signal must flip true");
    }

    /// The netcheck of a running node probes from its underlay socket, so that the mapping it
    /// reports is the one WireGuard uses. In TCP-443-only mode it sends no probe, and with a bind
    /// address it uses a socket of its own.
    #[tokio::test]
    async fn netcheck_probes_from_the_underlay_socket() {
        let stun_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_port = stun_sock.local_addr().unwrap().port();
        let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = stun_sock.recv_from(&mut buf).await {
                if let Some(tx_id) = ts_netcheck::stun::parse_binding_request(&buf[..n]) {
                    seen_tx.send(src).unwrap();
                    let resp = ts_netcheck::stun::encode_binding_response(tx_id, src);
                    drop(stun_sock.send_to(&resp, src).await);
                }
            }
        });
        let map = ts_control::DerpMap::from_iter([(
            RegionId(core::num::NonZeroU32::new(7).unwrap()),
            ts_control::DerpRegion {
                info: ts_derp::RegionInfo {
                    name: "Local".to_owned(),
                    code: "l".to_owned(),
                    no_measure_no_home: false,
                    avoid: false,
                },
                servers: vec![ts_derp::ServerConnInfo {
                    hostname: "local.test".to_owned(),
                    ipv4: ts_derp::IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
                    ipv6: ts_derp::IpUsage::Disable,
                    tls_validation_config: ts_derp::TlsValidationConfig::CommonName {
                        common_name: "local.test".to_owned(),
                    },
                    https_port: 1,
                    stun_port: Some(stun_port),
                    stun_only: false,
                    supports_port_80: false,
                }],
            },
        )]);

        let sock = Arc::new(
            MagicSock::bind(
                "127.0.0.1:0".parse().unwrap(),
                ts_keys::DiscoPrivateKey::random(),
                ts_keys::NodePrivateKey::random().public_key(),
            )
            .await
            .unwrap(),
        );
        let reader = sock.clone();
        tokio::spawn(async move { while reader.recv_data().await.is_ok() {} });
        let underlay = sock.local_addr().unwrap();

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env = Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            forwarder_cfg(false),
        );
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tap = MeasurementTap::spawn((env.clone(), counter.clone()));
        env.subscribe::<DerpLatencyMeasurement>(&tap).await.unwrap();
        let measurer =
            DerpLatencyMeasurer::spawn((env.clone(), Some(sock.clone()), watch::channel(None).1));
        measurer.tell(derp_update_with(map)).await.unwrap();
        wait_until(&counter, 1, "initial derp map measurement").await;
        let config = ReportConfig {
            skip_external_network: true,
            captive_portal_check: false,
            report_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let report = measurer.ask(RunNetcheck(config.clone())).await.unwrap();
        assert_eq!(report.global_v4.map(SocketAddr::V4), Some(underlay));
        while let Ok(src) = seen.try_recv() {
            assert_eq!(src, underlay);
        }

        sock.set_only_tcp_443(true);
        let report = measurer.ask(RunNetcheck(config.clone())).await.unwrap();
        assert!(!report.udp);
        assert!(seen.try_recv().is_err(), "a UDP probe left");
        // The report knows the mode, so it does not wait for replies that cannot come.
        let only_stun = ReportConfig {
            only_stun: true,
            ..config.clone()
        };
        let refused = measurer.ask(RunNetcheck(only_stun)).await;
        assert!(
            matches!(
                refused,
                Err(kameo::error::SendError::HandlerError(
                    ReportError::ConflictingOptions
                ))
            ),
            "{refused:?}"
        );

        let bind = ts_netcheck::ProbeBindConfig {
            bind_address: Some(Ipv4Addr::LOCALHOST.into()),
            bind_port: None,
        };
        let own = ReportConfig { bind, ..config };
        assert!(measurer.ask(RunNetcheck(own)).await.unwrap().udp);
        assert_ne!(seen.try_recv().unwrap(), underlay);
    }

    /// An on-demand netcheck on an IPv4-only device sends no IPv6 probe, even though the config's
    /// default asks for them.
    #[tokio::test]
    async fn on_demand_netcheck_keeps_the_device_ipv6_gate() {
        let Ok(stun_sock) =
            tokio::net::UdpSocket::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).await
        else {
            return;
        };
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env = Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            forwarder_cfg(false),
        );
        let map = ts_control::DerpMap::from_iter([(
            RegionId(core::num::NonZeroU32::new(7).unwrap()),
            ts_control::DerpRegion {
                info: ts_derp::RegionInfo {
                    name: "LocalV6".to_owned(),
                    code: "lv6".to_owned(),
                    no_measure_no_home: false,
                    avoid: false,
                },
                servers: vec![ts_derp::ServerConnInfo {
                    hostname: "localv6.test".to_owned(),
                    ipv4: ts_derp::IpUsage::Disable,
                    ipv6: ts_derp::IpUsage::FixedAddr(Ipv6Addr::LOCALHOST),
                    tls_validation_config: ts_derp::TlsValidationConfig::CommonName {
                        common_name: "local.test".to_owned(),
                    },
                    https_port: 443,
                    stun_port: Some(stun_sock.local_addr().unwrap().port()),
                    stun_only: false,
                    supports_port_80: false,
                }],
            },
        )]);
        let measurer = DerpLatencyMeasurer::spawn((env, None, watch::channel(None).1));
        measurer.tell(derp_update_with(map)).await.unwrap();
        let config = ReportConfig {
            only_stun: true,
            stun_probe_timeout: Duration::from_millis(300),
            ..Default::default()
        };
        assert!(config.enable_ipv6);
        measurer.ask(RunNetcheck(config)).await.expect("a report");
        let probe = tokio::time::timeout(
            Duration::from_millis(100),
            stun_sock.recv_from(&mut [0u8; 64]),
        )
        .await;
        assert!(probe.is_err(), "an IPv6 probe was sent: {probe:?}");
    }

    /// Counts `DerpLatencyMeasurement`s published on the bus.
    struct MeasurementTap {
        count: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl kameo::Actor for MeasurementTap {
        type Args = (Env, Arc<std::sync::atomic::AtomicUsize>);
        type Error = Error;

        async fn on_start(
            (_env, count): Self::Args,
            _slf: ActorRef<Self>,
        ) -> Result<Self, Self::Error> {
            Ok(Self { count })
        }
    }

    impl Message<DerpLatencyMeasurement> for MeasurementTap {
        type Reply = ();

        async fn handle(
            &mut self,
            _msg: DerpLatencyMeasurement,
            _ctx: &mut Context<Self, Self::Reply>,
        ) {
            self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Poll `counter` until it reaches `want` or a generous timeout elapses (the bus + actor mailbox
    /// hops are async). Fails the test with `what` on timeout rather than hanging.
    async fn wait_until(counter: &std::sync::atomic::AtomicUsize, want: usize, what: &str) {
        for _ in 0..1000 {
            if counter.load(std::sync::atomic::Ordering::SeqCst) >= want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "timed out waiting for {what}: count={} want={want}",
            counter.load(std::sync::atomic::Ordering::SeqCst)
        );
    }

    /// Merging pending measurement requests (Go `ReSTUN` / `wantEndpointsUpdate`): a burst of 5
    /// `MeasureNow` triggers while one measurement is in flight must collapse into at most one
    /// follow-up measurement (2 total, not 6).
    #[tokio::test(start_paused = true)]
    async fn burst_of_measure_now_coalesces_to_one_running_and_one_waiting() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let env = Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            forwarder_cfg(false),
        );

        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tap = MeasurementTap::spawn((env.clone(), counter.clone()));
        env.subscribe::<DerpLatencyMeasurement>(&tap).await.unwrap();

        let measurer = DerpLatencyMeasurer::spawn((env.clone(), None, watch::channel(None).1));

        // Use a 1-region map whose UDP STUN port never answers so each measurement blocks until
        // `REPORT_TIMEOUT`, letting us enqueue a burst of `MeasureNow` while #1 is running.
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = blackhole.local_addr().unwrap().port();
        let mut server =
            ts_derp::ServerConnInfo::default_from_url(&url::Url::parse("https://bh.test").unwrap())
                .unwrap();
        server.ipv4 = ts_derp::IpUsage::FixedAddr(Ipv4Addr::LOCALHOST);
        server.ipv6 = ts_derp::IpUsage::Disable;
        server.stun_port = Some(port);
        server.stun_only = true;
        let mut map = ts_control::DerpMap::new();
        map.insert(
            RegionId(core::num::NonZeroU32::new(1).unwrap()),
            ts_control::DerpRegion {
                info: ts_derp::RegionInfo {
                    name: "Blackhole".to_owned(),
                    code: "bh".to_owned(),
                    no_measure_no_home: false,
                    avoid: false,
                },
                servers: vec![server],
            },
        );

        // Start measurement #1.
        measurer.ask(derp_update_with(map)).await.unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Enqueue 5 `MeasureNow` requests while #1 is in flight.
        for _ in 0..5 {
            measurer.ask(MeasureNow).await.unwrap();
        }

        // Advance past two `REPORT_TIMEOUT` windows so #1 and the single merged follow-up finish.
        tokio::time::sleep(ts_netcheck::REPORT_TIMEOUT * 3).await;
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            counter.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "burst of 5 MeasureNow while running must coalesce to 1 running + 1 waiting (2 total)"
        );

        shutdown_tx.send(true).unwrap();
    }

    /// Measurements triggered while the network is down must not be run or counted as a report
    /// (Go `wgengine/magicsock/magicsock.go:1051-1053`).
    #[tokio::test]
    async fn network_down_skips_measurement_and_does_not_record_report() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let env = Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            forwarder_cfg(false),
        );
        let health = crate::health::HealthTracker::new();
        env.report_network(&health, false).await.unwrap();

        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tap = MeasurementTap::spawn((env.clone(), counter.clone()));
        env.subscribe::<DerpLatencyMeasurement>(&tap).await.unwrap();

        let measurer = DerpLatencyMeasurer::spawn((env.clone(), None, watch::channel(None).1));
        measurer.ask(derp_update()).await.unwrap();
        measurer.ask(MeasureNow).await.unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            counter.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "network-down measurement must not publish a report"
        );
        assert!(
            env.last_netcheck_report().is_none(),
            "network-down measurement must not populate last_netcheck_report"
        );

        // Once the network comes back up, `MeasureNow` measures and publishes normally.
        env.report_network(&health, true).await.unwrap();
        measurer.ask(MeasureNow).await.unwrap();
        wait_until(&counter, 1, "measurement after network comes up").await;
        assert!(env.last_netcheck_report().is_some());

        shutdown_tx.send(true).unwrap();
    }

    /// A map with one region at `127.0.0.1`: STUN on `stun_port`, HTTPS on `https_port`.
    fn one_region(stun_port: u16, https_port: u16) -> ts_control::DerpMap {
        let mut server =
            ts_derp::ServerConnInfo::default_from_url(&url::Url::parse("https://r1.test").unwrap())
                .unwrap();
        server.ipv4 = ts_derp::IpUsage::FixedAddr(Ipv4Addr::LOCALHOST);
        server.ipv6 = ts_derp::IpUsage::Disable;
        server.stun_port = Some(stun_port);
        server.https_port = https_port;
        ts_control::DerpMap::from_iter([(
            RegionId(core::num::NonZeroU32::new(1).unwrap()),
            ts_control::DerpRegion {
                info: ts_derp::RegionInfo {
                    name: "R1".to_owned(),
                    code: "r1".to_owned(),
                    no_measure_no_home: false,
                    avoid: false,
                },
                servers: vec![server],
            },
        )])
    }

    /// A measurement that waited for another netcheck sends nothing if the network went down
    /// meanwhile.
    #[tokio::test]
    async fn no_probe_when_the_network_went_down_during_the_wait_for_the_client() {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env = Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            forwarder_cfg(false),
        );
        let health = crate::health::HealthTracker::new();
        env.report_network(&health, true).await.unwrap();
        let stun = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let map = one_region(stun.local_addr().unwrap().port(), 1);
        let client = Arc::new(tokio::sync::Mutex::new(NetcheckClient::default()));

        let other = client.clone().lock_owned().await;
        let task = tokio::spawn({
            let (client, env, map) = (client.clone(), env.clone(), map);
            async move { measure_and_publish_with(&client, &env, None, &map).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        env.report_network(&health, false).await.unwrap();
        drop(other);
        tokio::time::timeout(Duration::from_secs(20), task)
            .await
            .expect("the measurement ends")
            .unwrap();
        let mut buf = [0; 64];
        assert!(stun.try_recv(&mut buf).is_err(), "a probe was sent");
    }

    /// The HTTPS fallback gives no result if the network went down while it ran.
    #[tokio::test]
    async fn the_https_fallback_is_dropped_when_the_network_goes_down() {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env = Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            forwarder_cfg(false),
        );
        let health = crate::health::HealthTracker::new();
        env.report_network(&health, true).await.unwrap();
        let https = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let map = one_region(1, https.local_addr().unwrap().port());

        let up = async {
            // The probe has begun. It fails when the server hangs up.
            drop(https.accept().await.unwrap());
        };
        let (kept, ()) = tokio::join!(measure_by_https(&env, &map), up);
        assert!(kept.is_some(), "a result with the network up counts");

        let down = async {
            let (probe, _) = https.accept().await.unwrap();
            env.report_network(&health, false).await.unwrap();
            drop(probe);
            // A retry finds nobody.
            drop(https);
        };
        let (dropped, ()) = tokio::join!(measure_by_https(&env, &map), down);
        assert!(dropped.is_none());
    }

    /// `DerpLatencyMeasurer` wires the runner's `home_region` watch into `NetcheckClient::set_home_derp`,
    /// so even before any prior report exists, a lost first STUN packet to the runner's home region
    /// waits for its retransmit instead of stopping early after 3 other answers.
    #[tokio::test]
    async fn measurer_wires_runner_home_derp_into_netcheck_client() {
        // Spawn 4 loopback STUN servers. Region 1 drops its first STUN request and answers the
        // second; regions 2, 3, 4 answer every request immediately.
        let mut ports = Vec::new();
        for rid in 1u32..=4 {
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            ports.push((rid, sock.local_addr().unwrap().port()));
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                let mut seen = 0usize;
                while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                    seen += 1;
                    if rid == 1 && seen == 1 {
                        // Drop the first STUN packet to the home region.
                        continue;
                    }
                    if n >= 20 {
                        let mut tx_id = [0u8; 12];
                        tx_id.copy_from_slice(&buf[8..20]);
                        let resp = ts_netcheck::stun::encode_binding_response(tx_id, from);
                        drop(sock.send_to(&resp, from).await);
                    }
                }
            });
        }

        let map = ts_control::DerpMap::from_iter(ports.into_iter().map(|(rid, stun_port)| {
            (
                RegionId(core::num::NonZeroU32::new(rid).unwrap()),
                ts_control::DerpRegion {
                    info: ts_derp::RegionInfo {
                        name: format!("R{rid}"),
                        code: format!("r{rid}"),
                        no_measure_no_home: false,
                        avoid: false,
                    },
                    servers: vec![ts_derp::ServerConnInfo {
                        hostname: format!("r{rid}.test"),
                        ipv4: ts_derp::IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
                        ipv6: ts_derp::IpUsage::Disable,
                        tls_validation_config: ts_derp::TlsValidationConfig::CommonName {
                            common_name: format!("r{rid}.test"),
                        },
                        https_port: 1,
                        stun_port: Some(stun_port),
                        stun_only: false,
                        supports_port_80: false,
                    }],
                },
            )
        }));

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let env = Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx,
            forwarder_cfg(false),
        );
        // Set network down during `derp_update_with` so the background worker does not populate
        // `client.last`; only `home_region` (region 1) tells `NetcheckClient` who the home is.
        let health = crate::health::HealthTracker::new();
        env.report_network(&health, false).await.unwrap();

        let home_r1 = RegionId(core::num::NonZeroU32::new(1).unwrap());
        let (_home_tx, home_rx) = watch::channel(Some(home_r1));
        let measurer = DerpLatencyMeasurer::spawn((env.clone(), None, home_rx));
        measurer.ask(derp_update_with(map)).await.unwrap();

        let config = ReportConfig {
            only_stun: true,
            enable_ipv6: false,
            captive_portal_check: false,
            skip_external_network: true,
            complete_threshold: 3,
            stun_probe_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let report = measurer.ask(RunNetcheck(config)).await.unwrap();
        assert!(
            report.region_latency.contains_key(&1),
            "measurer must pass runner's home_region (1) to NetcheckClient so retransmit is awaited: {:?}",
            report.region_latency
        );
        shutdown_tx.send(true).unwrap();
    }
}

//! Network-link-change supervisor (opt-in, `network-monitor` feature).
//!
//! Bridges an OS [`LinkMonitor`](ts_netmon::LinkMonitor) to the engine's auto-recovery path. On
//! loss of connectivity it cancels pending work. Minor online changes ask for a STUN refresh.
//! Major changes such as a default-route switch trigger both recovery steps below.
//!
//! 1. **Re-bind + re-ping + immediate STUN** — `direct.ask(`[`RebindAndReprobe`]`)`. The single
//!    message swaps the underlay socket, re-pings all candidates on it, and fires an immediate STUN
//!    sweep, all atomically inside [`DirectManager`] (which owns the socket, peer db, and multiderp
//!    ref). Folding all three into one message keeps every magicsock/STUN touch inside the manager
//!    and makes this supervisor trivially thin — it never threads a `MagicSock` or a STUN server
//!    list itself.
//! 2. **Re-netcheck** — `env.publish(`[`MeasureNow`]`)`. The [`DerpLatencyMeasurer`] subscribes to
//!    this on the same bus and re-measures DERP latency against its cached derp map, which feeds the
//!    downstream home-region re-selection (in `control_runner`). Using the bus means no
//!    `ActorRef<DerpLatencyMeasurer>` has to be threaded here.
//!
//! Events are processed **serially** (the `ask` completes before the next event is handled) and a
//! **minimum interval between rebinds** ([`MIN_REBIND_INTERVAL`]) throttles them: an event arriving
//! too soon after the last completed rebind is **coalesced and deferred**, not dropped — a flag is
//! set and exactly one rebind runs when the interval elapses, folding any number of within-interval
//! events into that single deferred rebind. So an event storm (a sleep-wake can emit a long flurry
//! even after the debouncer) cannot drive a rebind loop, yet a genuinely distinct second link change
//! within the interval is still honored (bounded to [`MIN_REBIND_INTERVAL`] worst-case latency)
//! rather than lost until the periodic pinger/STUN eventually catch up. The loop ends on
//! `env.shutdown` (which wins over a pending deferred rebind), and the
//! [`LinkMonitorHandle`](ts_netmon::LinkMonitorHandle) (held for the actor's life) aborts the
//! monitor's watcher task on drop, so no monitor task outlives the device.
//!
//! [`RebindAndReprobe`]: crate::direct::RebindAndReprobe
//! [`DirectManager`]: crate::direct::DirectManager
//! [`MeasureNow`]: crate::derp_latency::MeasureNow
//! [`DerpLatencyMeasurer`]: crate::derp_latency::DerpLatencyMeasurer

use std::{sync::Arc, time::Duration};

use kameo::{actor::ActorRef, message::Message};
use ts_netmon::{LinkAction, LinkChangeEvent, LinkMonitor, LinkMonitorHandle};

use crate::{
    Env, Error,
    derp_latency::MeasureNow,
    direct::{DirectManager, ReStun, RebindAndReprobe},
    health::HealthTracker,
};

/// Minimum wall-clock interval between two rebinds. An event arriving within this window of the
/// **last completed** rebind is **coalesced and deferred** (a pending flag is set, logged at trace);
/// one rebind then runs when the interval elapses. This is the event-storm backstop: a sleep-wake or
/// a flapping link can emit notifications faster than the underlay can usefully be re-bound, and
/// re-binding mid-recovery would just re-clear paths that are still re-confirming. Deferring rather
/// than dropping means a genuinely distinct second change within the interval still drives a rebind
/// (bounded to this interval), instead of being lost until the periodic pinger/STUN re-probe. 1s is
/// comfortably longer than a rebind+reprobe round-trip yet short enough that recovery stays prompt.
const MIN_REBIND_INTERVAL: Duration = Duration::from_secs(1);

/// Supervises an OS link monitor and fires the engine's re-bind / re-probe / re-netcheck kicks on
/// each coalesced link change. See the [module docs](self).
pub struct NetmonSupervisor {
    /// Held for the actor's life: its `Drop` aborts the monitor's watcher task (clean shutdown).
    _handle: LinkMonitorHandle,
    _reaction: LinkMonitorHandle,
}

/// Construction args: the link monitor to watch, the direct manager to drive, the env (bus +
/// shutdown) and the health tracker that shows a lost network.
pub struct NetmonSupervisorArgs {
    /// The OS or synthetic link-change source.
    pub monitor: Arc<dyn LinkMonitor>,
    /// The direct underlay manager that handles the selected action.
    pub direct: ActorRef<DirectManager>,
    /// Bus + shutdown signal. `MeasureNow` is published here; the loop exits when `shutdown` flips.
    pub env: Env,
    /// Told on every link event whether any interface is up, from the first event on: control
    /// registration may still be retrying, so health cannot wait for the runner.
    pub health: HealthTracker,
}

/// Snapshot the current default-route interface's IP addresses, or `None` when unavailable
/// (Go v1.106.0 `c.netMon.InterfaceState().InterfaceIPs[defIf]`,
/// wgengine/magicsock/magicsock.go:4081-4083).
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) async fn default_route_ips() -> Option<Vec<std::net::IpAddr>> {
    match system::snapshot().await {
        Ok(state) => {
            let ips = state.default_route_ips();
            (!ips.is_empty()).then_some(ips)
        }
        Err(e) => {
            tracing::trace!(error = %e, "reading default-route interface IPs on rebind");
            None
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) async fn default_route_ips() -> Option<Vec<std::net::IpAddr>> {
    None
}

// Production startup supplies the direct manager, env and health. Tests can still inject
// a manual source using the full args struct.
impl From<(ActorRef<DirectManager>, Env, HealthTracker)> for NetmonSupervisorArgs {
    fn from((direct, env, health): (ActorRef<DirectManager>, Env, HealthTracker)) -> Self {
        Self {
            monitor: Arc::new(SystemLinkMonitor),
            direct,
            env,
            health,
        }
    }
}

impl kameo::Actor for NetmonSupervisor {
    type Args = NetmonSupervisorArgs;
    type Error = Error;

    async fn on_start(args: Self::Args, _slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let NetmonSupervisorArgs {
            monitor,
            direct,
            env,
            health,
        } = args;

        // Watch failures remain non-fatal. Keep the same actor lifetime on unsupported targets.
        let (mut events, handle) = monitor.watch(env.shutdown.clone()).unwrap_or_else(|e| {
            tracing::error!(error = %e, "network monitor failed to start; link-change auto-rebind disabled");
            ts_netmon::NoopLinkMonitor
                .watch(env.shutdown.clone())
                .expect("noop monitor watch is infallible")
        });
        let reaction = tokio::spawn(async move {
            run(&mut events, &direct, &env, &health).await;
        });
        Ok(Self {
            _handle: handle,
            _reaction: LinkMonitorHandle::new(reaction),
        })
    }
}

/// Stop even if startup races shutdown or an actor is blocked accepting a request.
async fn run<A>(
    events: &mut tokio::sync::mpsc::Receiver<LinkChangeEvent>,
    direct: &ActorRef<A>,
    env: &Env,
    health: &HealthTracker,
) where
    A: kameo::Actor
        + Message<RebindAndReprobe, Reply = Result<(), ts_magicsock::Error>>
        + Message<ReStun, Reply = Result<(), ts_magicsock::Error>>,
{
    let mut shutdown = env.shutdown.clone();
    tokio::select! {
        biased;
        _ = shutdown.wait_for(|stop| *stop) => {}
        () = reactions(events, direct, env, health) => {}
    }
}

async fn reactions<A>(
    events: &mut tokio::sync::mpsc::Receiver<LinkChangeEvent>,
    direct: &ActorRef<A>,
    env: &Env,
    health: &HealthTracker,
) where
    A: kameo::Actor
        + Message<RebindAndReprobe, Reply = Result<(), ts_magicsock::Error>>
        + Message<ReStun, Reply = Result<(), ts_magicsock::Error>>,
{
    // The reaction itself: rebind + re-ping + immediate STUN (atomic in DirectManager, serial), then
    // re-netcheck via the bus. Shared by the immediate and deferred paths. Returns the completion
    // instant so the caller can update `last_rebind` (the interval measures quiet-since-done).
    async fn react<A>(direct: &ActorRef<A>, env: &Env) -> tokio::time::Instant
    where
        A: kameo::Actor + Message<RebindAndReprobe, Reply = Result<(), ts_magicsock::Error>>,
    {
        tracing::debug!("link change: rebinding + re-probing connectivity");
        // (1) Rebind + re-ping + immediate STUN, atomically in DirectManager.
        if let Err(e) = direct.ask(RebindAndReprobe).await {
            tracing::warn!(error = %e, "rebind-and-reprobe on link change");
        }
        // Completion instant, captured AFTER the rebind.
        let done = tokio::time::Instant::now();
        // (2) Re-netcheck: ask the derp-latency measurer to re-measure now (it subscribes to
        //     MeasureNow on the bus). Best-effort.
        if let Err(e) = env.publish(MeasureNow).await {
            tracing::warn!(error = %e, "publishing MeasureNow on link change");
        }
        // (3) Re-apply host DNS (Go v1.106.0 wgengine/userspace.go:1183-1215): NetworkManager
        //     and suspend/resume can wipe per-link resolver settings. Best-effort.
        if let Err(e) = env.publish(crate::MajorLinkChange).await {
            tracing::warn!(error = %e, "publishing MajorLinkChange on link change");
        }
        done
    }

    // `None` until the first rebind completes; then the `Instant` the last rebind finished.
    let mut last_rebind: Option<tokio::time::Instant> = None;
    // Set when an event lands inside `MIN_REBIND_INTERVAL`: a rebind is owed and runs when the
    // interval elapses, coalescing any further within-interval events into that one deferred rebind.
    let mut pending_event = false;
    // Fires the deferred rebind when the interval elapses. Armed only while `pending_event` (the arm
    // is gated on it, so the idle already-elapsed timer never busy-spins). Starts disabled.
    let timer = tokio::time::sleep(Duration::from_secs(0));
    tokio::pin!(timer);
    timer.as_mut().await; // consume the initial immediate expiry so idle truly waits.

    loop {
        tokio::select! {
            // Go v1.106.0 wgengine/userspace.go:1165-1178,1218-1234. A queued
            // loss of connectivity wins over a simultaneously due rebind.
            biased;
            event = events.recv() => {
                let action = event.map(LinkChangeEvent::action);
                // Down only when no path is up, which is `Offline`. Before any await below.
                if let Some(action) = action
                    && let Err(e) =
                        env.report_network(health, action != LinkAction::Offline).await
                {
                    tracing::warn!(error = %e, "publishing the link state");
                }
                match action {
                    Some(LinkAction::Minor { viable }) => {
                        pending_event &= viable;
                        if let Err(e) = direct.ask(ReStun).await {
                            tracing::warn!(error = %e, "STUN refresh on minor link change");
                        }
                    }
                    Some(LinkAction::Major) => {
                        // Event-storm backstop: an event landing too soon after the last completed
                        // rebind is DEFERRED, not dropped. (The debouncer already coalesces a single
                        // change's burst; this guards distinct settled events arriving back-to-back,
                        // e.g. a long sleep-wake — a genuine second change is still honored, bounded
                        // to MIN_REBIND_INTERVAL, instead of lost until the periodic re-probe.)
                        if let Some(prev) = last_rebind
                            && prev.elapsed() < MIN_REBIND_INTERVAL
                        {
                            if !pending_event {
                                // First within-interval event: owe one deferred rebind and arm the
                                // timer to the interval boundary. Coalesces later within-interval
                                // events (the arm only happens on this false->true transition).
                                pending_event = true;
                                timer.as_mut().reset(prev + MIN_REBIND_INTERVAL);
                                tracing::trace!("link change within min-rebind interval; deferring");
                            } else {
                                tracing::trace!("link change within min-rebind interval; already deferred");
                            }
                            continue;
                        }

                        // Far enough from the last rebind: react now. Any earlier deferral is
                        // subsumed by this immediate rebind.
                        pending_event = false;
                        last_rebind = Some(react(direct, env).await);
                    }
                    Some(_) => pending_event = false, // Offline or an unknown action.
                    None => {
                        // Event stream closed (monitor watcher ended, e.g. handle dropped on actor
                        // stop, or a no-op monitor). Nothing more to react to.
                        tracing::trace!("link-change event stream closed; supervisor loop exiting");
                        break;
                    }
                }
            }

            // Deferred rebind: the interval has elapsed and at least one event was coalesced while
            // throttled. Run exactly one rebind for all of them. Gated by `pending_event` so the
            // idle timer never fires this arm.
            _ = &mut timer, if pending_event => {
                pending_event = false;
                last_rebind = Some(react(direct, env).await);
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use kameo::{
        actor::Spawn,
        message::{Context, Message},
    };
    use tokio::sync::watch;
    use ts_netmon::ManualLinkMonitor;

    use super::*;
    use crate::control_runner::LinkState;

    /// Build a minimal `Env` for the supervisor tests (only the bus + shutdown matter here).
    fn test_env(shutdown_rx: watch::Receiver<bool>) -> Env {
        Env::new(
            ts_keys::NodeState::generate(),
            shutdown_rx,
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
                enable_ipv6: false,
                wireguard_listen_port: None,
                network_monitor: true,
                port_mapper: None,
                persistent_keepalive_interval: None,
                ingress_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            },
        )
    }

    /// Count both kinds of direct request without starting any network services.
    struct RebindCounter {
        count: Arc<AtomicUsize>,
        stuns: Arc<AtomicUsize>,
    }
    impl kameo::Actor for RebindCounter {
        type Args = (Arc<AtomicUsize>, Arc<AtomicUsize>);
        type Error = Error;
        async fn on_start(
            (count, stuns): Self::Args,
            _s: ActorRef<Self>,
        ) -> Result<Self, Self::Error> {
            Ok(Self { count, stuns })
        }
    }
    impl Message<ReStun> for RebindCounter {
        type Reply = Result<(), ts_magicsock::Error>;
        async fn handle(&mut self, _m: ReStun, _c: &mut Context<Self, Self::Reply>) -> Self::Reply {
            self.stuns.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }
    impl Message<RebindAndReprobe> for RebindCounter {
        type Reply = Result<(), ts_magicsock::Error>;
        async fn handle(
            &mut self,
            _m: RebindAndReprobe,
            _c: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            self.count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// Counts `MeasureNow`s published on the bus.
    struct MeasureNowTap {
        count: Arc<AtomicUsize>,
    }
    impl kameo::Actor for MeasureNowTap {
        type Args = Arc<AtomicUsize>;
        type Error = Error;
        async fn on_start(count: Self::Args, _s: ActorRef<Self>) -> Result<Self, Self::Error> {
            Ok(Self { count })
        }
    }
    impl Message<MeasureNow> for MeasureNowTap {
        type Reply = ();
        async fn handle(&mut self, _m: MeasureNow, _c: &mut Context<Self, Self::Reply>) {
            self.count.fetch_add(1, Ordering::SeqCst);
        }
    }

    async fn wait_until(counter: &AtomicUsize, want: usize, what: &str) {
        for _ in 0..300 {
            if counter.load(Ordering::SeqCst) >= want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "timed out waiting for {what}: got {} want {want}",
            counter.load(Ordering::SeqCst)
        );
    }

    /// The KEY property: one synthetic link event drives EXACTLY one `RebindAndReprobe` AND one
    /// `MeasureNow`. Proves the whole pipeline end-to-end (ManualLinkMonitor → debouncer →
    /// supervisor → both kicks) with no OS code.
    #[tokio::test]
    async fn one_link_event_fires_one_rebind_and_one_measure_now() {
        let (_sd_tx, sd_rx) = watch::channel(false);
        let env = test_env(sd_rx);

        let rebinds = Arc::new(AtomicUsize::new(0));
        let measures = Arc::new(AtomicUsize::new(0));

        // A real `ActorRef` answering only `RebindAndReprobe` — the one message the supervisor
        // sends. Because the production `run` is generic over the actor type, the test drives the
        // EXACT production loop with this stand-in (no dataplane required, no logic duplicated).
        let direct = RebindCounter::spawn((rebinds.clone(), Arc::default()));

        let tap = MeasureNowTap::spawn(measures.clone());
        env.subscribe::<MeasureNow>(&tap).await.unwrap();

        // Use a short settle so the test is quick.
        let (monitor, trigger) = ManualLinkMonitor::with_settle(Duration::from_millis(50));
        let (mut events, _handle) = monitor.watch(env.shutdown.clone()).unwrap();

        // Drive the production reaction loop directly against the stand-in ref.
        let loop_env = env.clone();
        let loop_task = tokio::spawn(async move {
            run(&mut events, &direct, &loop_env, &HealthTracker::new()).await
        });

        // Fire ONE synthetic link change (a small burst that coalesces to one event).
        for _ in 0..4 {
            assert!(trigger.trigger());
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        wait_until(&rebinds, 1, "one RebindAndReprobe").await;
        wait_until(&measures, 1, "one MeasureNow").await;

        // No spurious extra reactions for a single coalesced event.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(rebinds.load(Ordering::SeqCst), 1, "exactly one rebind");
        assert_eq!(
            measures.load(Ordering::SeqCst),
            1,
            "exactly one measure-now"
        );

        drop(trigger);
        drop(tokio::time::timeout(Duration::from_secs(1), loop_task).await);
    }

    /// The 1s min-rebind backstop now DEFERS (does not drop): a second distinct coalesced event
    /// arriving within `MIN_REBIND_INTERVAL` of the first rebind is coalesced into a single deferred
    /// rebind that fires once the interval elapses — WITHOUT any further event being fired. Proves
    /// Fix 2: a genuine second link change inside the interval still drives a rebind (bounded to the
    /// interval) instead of being lost until the periodic re-probe. Driven through a real
    /// `ManualLinkMonitor` against the production `run` loop via the generic stand-in.
    #[tokio::test]
    async fn min_interval_defers_within_interval_event() {
        let (_sd_tx, sd_rx) = watch::channel(false);
        let env = test_env(sd_rx);

        let rebinds = Arc::new(AtomicUsize::new(0));
        let direct = RebindCounter::spawn((rebinds.clone(), Arc::default()));

        // Real monitor with a tiny settle so each burst coalesces quickly into one real event.
        let (monitor, trigger) = ManualLinkMonitor::with_settle(Duration::from_millis(30));
        let (mut events, _handle) = monitor.watch(env.shutdown.clone()).unwrap();
        let loop_env = env.clone();
        let loop_task = tokio::spawn(async move {
            run(&mut events, &direct, &loop_env, &HealthTracker::new()).await
        });

        // First coalesced event → rebind #1 (completes immediately; nothing pending yet).
        trigger.trigger();
        wait_until(&rebinds, 1, "first rebind").await;

        // A second distinct coalesced event lands well inside the 1s backstop. It must be DEFERRED
        // (pending flag set), not dropped and not run immediately.
        trigger.trigger();
        // Advance a fraction of the interval: the deferred rebind must NOT have fired yet, but the
        // event must NOT have been dropped either — it is owed.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            rebinds.load(Ordering::SeqCst),
            1,
            "the within-interval event must be deferred, not run immediately"
        );

        // WITHOUT firing any further event, once the interval elapses the deferred rebind fires →
        // rebind #2. (The OLD behavior dropped this event and would stay at 1 forever.)
        wait_until(
            &rebinds,
            2,
            "deferred rebind fires after the interval elapses",
        )
        .await;

        // And it is exactly ONE deferred rebind — no runaway loop (the flag was cleared on fire).
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            rebinds.load(Ordering::SeqCst),
            2,
            "exactly one deferred rebind for the within-interval event (no extra)"
        );

        drop(trigger);
        drop(tokio::time::timeout(Duration::from_secs(1), loop_task).await);
    }

    /// Multiple distinct events arriving within `MIN_REBIND_INTERVAL` COALESCE into a single deferred
    /// rebind (not one per event), bounding storm load to one rebind per interval. Real (short)
    /// time, same rationale as `min_interval_defers_within_interval_event`.
    #[tokio::test]
    async fn min_interval_coalesces_multiple_deferred_into_one() {
        let (_sd_tx, sd_rx) = watch::channel(false);
        let env = test_env(sd_rx);

        let rebinds = Arc::new(AtomicUsize::new(0));
        let direct = RebindCounter::spawn((rebinds.clone(), Arc::default()));

        let (monitor, trigger) = ManualLinkMonitor::with_settle(Duration::from_millis(30));
        let (mut events, _handle) = monitor.watch(env.shutdown.clone()).unwrap();
        let loop_env = env.clone();
        let loop_task = tokio::spawn(async move {
            run(&mut events, &direct, &loop_env, &HealthTracker::new()).await
        });

        // First coalesced event → rebind #1.
        trigger.trigger();
        wait_until(&rebinds, 1, "first rebind").await;

        // Three more distinct coalesced events, each comfortably inside the interval (spaced by a
        // couple of settle windows so each is its OWN coalesced LinkChangeEvent, all still < 1s).
        for _ in 0..3 {
            trigger.trigger();
            tokio::time::sleep(Duration::from_millis(70)).await;
        }
        // Still inside the interval: no second rebind yet, all three folded into one pending rebind.
        assert_eq!(
            rebinds.load(Ordering::SeqCst),
            1,
            "within-interval events must not each trigger a rebind"
        );

        // After the interval elapses: exactly ONE deferred rebind for all three.
        wait_until(&rebinds, 2, "one coalesced deferred rebind").await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            rebinds.load(Ordering::SeqCst),
            2,
            "three within-interval events coalesce to exactly one deferred rebind"
        );

        drop(trigger);
        drop(tokio::time::timeout(Duration::from_secs(1), loop_task).await);
    }

    #[tokio::test(start_paused = true)]
    async fn minor_refreshes_only_and_offline_cancels_deferred_rebind() {
        use LinkAction::*;
        for (change, expected, probes) in [
            (Offline, 1, 0),
            (Minor { viable: false }, 1, 1),
            (Minor { viable: true }, 2, 1),
        ] {
            let (sd_tx, sd_rx) = watch::channel(false);
            let env = test_env(sd_rx);
            let rebinds = Arc::new(AtomicUsize::new(0));
            let stuns = Arc::new(AtomicUsize::new(0));
            let measures = Arc::new(AtomicUsize::new(0));
            let direct = RebindCounter::spawn((rebinds.clone(), stuns.clone()));
            let tap = MeasureNowTap::spawn(measures.clone());
            env.subscribe::<MeasureNow>(&tap).await.unwrap();
            let (tx, mut events) = tokio::sync::mpsc::channel(4);
            let task = tokio::spawn(async move {
                run(&mut events, &direct, &env, &HealthTracker::new()).await
            });
            for event in [Major, Major, change] {
                tx.try_send(event.into()).unwrap();
            }
            tokio::time::sleep(MIN_REBIND_INTERVAL * 2).await;
            assert_eq!(stuns.load(Ordering::SeqCst), probes);
            assert_eq!(rebinds.load(Ordering::SeqCst), expected);
            assert_eq!(measures.load(Ordering::SeqCst), expected);
            drop(sd_tx);
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    /// Collects the `LinkState`s published on the bus.
    struct LinkTap {
        seen: Arc<std::sync::Mutex<Vec<bool>>>,
    }
    impl kameo::Actor for LinkTap {
        type Args = Arc<std::sync::Mutex<Vec<bool>>>;
        type Error = Error;
        async fn on_start(seen: Self::Args, _s: ActorRef<Self>) -> Result<Self, Self::Error> {
            Ok(Self { seen })
        }
    }
    impl Message<LinkState> for LinkTap {
        type Reply = ();
        async fn handle(&mut self, m: LinkState, _c: &mut Context<Self, Self::Reply>) {
            self.seen.lock().unwrap().push(m.up);
        }
    }

    /// Every link event tells control whether the link is up (Go pauses the control client only when
    /// no interface is up): `Offline` is down, however often it repeats, and anything else is up,
    /// including a minor change with no viable default route.
    #[tokio::test(start_paused = true)]
    async fn every_link_event_publishes_the_link_state() {
        use LinkAction::*;
        let (sd_tx, sd_rx) = watch::channel(false);
        let env = test_env(sd_rx);
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let tap = LinkTap::spawn(seen.clone());
        env.subscribe::<LinkState>(&tap).await.unwrap();
        let direct = RebindCounter::spawn(Default::default());
        let (tx, mut events) = tokio::sync::mpsc::channel(8);
        let task =
            tokio::spawn(
                async move { run(&mut events, &direct, &env, &HealthTracker::new()).await },
            );
        for event in [Offline, Offline, Major, Minor { viable: false }, Offline] {
            tx.send(event.into()).await.unwrap();
            tokio::time::sleep(MIN_REBIND_INTERVAL * 2).await;
        }
        assert_eq!(*seen.lock().unwrap(), [false, false, true, true, false]);
        drop(sd_tx);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }

    /// The monitor itself tells health when every link is down, so an outage shows while control
    /// registration is still retrying and the runner is not yet listening (Go subscribes the
    /// engine before the monitor starts, `wgengine/userspace.go:585-596`).
    #[tokio::test(start_paused = true)]
    async fn a_link_down_reaches_health_with_no_control_runner() {
        let (sd_tx, sd_rx) = watch::channel(false);
        let env = test_env(sd_rx);
        let health = HealthTracker::new();
        let direct = RebindCounter::spawn(Default::default());
        let (tx, mut events) = tokio::sync::mpsc::channel(8);
        let task = tokio::spawn({
            let health = health.clone();
            async move { run(&mut events, &direct, &env, &health).await }
        });
        tx.send(LinkAction::Offline.into()).await.unwrap();
        tokio::time::sleep(MIN_REBIND_INTERVAL).await;
        assert!(health.is_unhealthy(crate::health::codes::NETWORK_STATUS));
        tx.send(LinkAction::Major.into()).await.unwrap();
        tokio::time::sleep(MIN_REBIND_INTERVAL).await;
        assert!(!health.is_unhealthy(crate::health::codes::NETWORK_STATUS));
        drop(sd_tx);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn stopped_system_monitor_never_opens_a_subscription() {
        let (_tx, shutdown) = watch::channel(true);
        let (mut events, _handle) = SystemLinkMonitor.watch(shutdown).unwrap();
        assert_eq!(events.recv().await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn already_stopped_supervisor_exits_even_with_idle_source() {
        let (_sd_tx, sd_rx) = watch::channel(true);
        let env = test_env(sd_rx);
        let direct = RebindCounter::spawn(Default::default());
        let (_tx, mut events) = tokio::sync::mpsc::channel(1);
        tokio::time::timeout(
            Duration::from_secs(1),
            run(&mut events, &direct, &env, &HealthTracker::new()),
        )
        .await
        .expect("already true must stop the reaction loop");
    }

    /// A shutdown flip ends the reaction loop even with the monitor still alive (no events fired).
    #[tokio::test]
    async fn shutdown_ends_loop() {
        let (sd_tx, sd_rx) = watch::channel(false);
        let env = test_env(sd_rx);
        let rebinds = Arc::new(AtomicUsize::new(0));
        let direct = RebindCounter::spawn((rebinds.clone(), Arc::default()));

        // A real monitor's event stream that we never trigger — the loop should still end on the
        // shutdown flip alone.
        let (monitor, _trigger) = ManualLinkMonitor::new();
        let (mut events, _handle) = monitor.watch(env.shutdown.clone()).unwrap();
        let loop_env = env.clone();
        let loop_task = tokio::spawn(async move {
            run(&mut events, &direct, &loop_env, &HealthTracker::new()).await
        });

        sd_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(1), loop_task)
            .await
            .expect("loop must end on shutdown")
            .expect("loop task joins");
    }

    /// Go v1.106.8 `wgengine/router/osrouter/router_linux.go:143,356-372`.
    #[tokio::test(start_paused = true)]
    async fn deleted_rules_are_restored_at_a_bounded_rate() {
        let (tx, deleted) = tokio::sync::mpsc::channel(1);
        let start = tokio::time::Instant::now();
        let mut calls = Vec::new();
        // Another program that deletes the rules as soon as they are back.
        tx.send(RuleHint::Deleted).await.unwrap();
        pace_restores(deleted, async || {
            calls.push(start.elapsed());
            tx.send(RuleHint::Deleted).await.unwrap();
            calls.len() < 13
        })
        .await;
        let burst: Vec<_> = (1..=10).map(|n| Duration::from_millis(250 * n)).collect();
        assert_eq!(calls[..10], burst);
        for n in 10..13 {
            let wait = calls[n] - calls[n - 1];
            assert!(wait > Duration::from_secs(2), "call {n} after {wait:?}");
        }
        assert_eq!(calls[12] - calls[11], Duration::from_secs(5));
    }

    /// The socket of the watch closes with the device, and a watch that fails takes no hint with it.
    #[tokio::test(start_paused = true)]
    async fn a_watch_ends_with_its_restores() {
        let socket = Arc::new(());
        let watched = socket.clone();
        let (tx, hints) = tokio::sync::mpsc::channel(1);
        tx.send(RuleHint::Deleted).await.unwrap();
        let watch = async move {
            let _open = (watched, tx);
            std::future::pending::<()>().await;
        };
        let end = Duration::from_secs(60);
        tokio::time::timeout(end, restore_while(watch, hints, async || false))
            .await
            .expect("no restore is left to watch for");
        assert_eq!(Arc::strong_count(&socket), 1);

        let (tx, hints) = tokio::sync::mpsc::channel(1);
        let mut restores = 0;
        let watch = async move { tx.send(RuleHint::Deleted).await.unwrap() };
        let restore = async || {
            restores += 1;
            true
        };
        restore_while(watch, hints, restore).await;
        assert_eq!(restores, 1);
    }

    type TestWatch = std::pin::Pin<Box<dyn Future<Output = std::io::Result<()>> + Send>>;

    /// [`restore_with`], which must end within an hour of the paused clock.
    async fn restore_in_time(
        open: impl FnMut(tokio::sync::mpsc::Sender<RuleHint>) -> std::io::Result<TestWatch>,
        restore: impl AsyncFnMut() -> bool,
    ) {
        let hour = Duration::from_secs(3600);
        let restored = tokio::time::timeout(hour, restore_with(open, restore)).await;
        restored.expect("no more checks");
    }

    /// When `restore` is called, until `count` calls, if the watches come from `open`.
    async fn checks(
        count: usize,
        open: impl FnMut(tokio::sync::mpsc::Sender<RuleHint>) -> std::io::Result<TestWatch>,
    ) -> Vec<Duration> {
        let start = tokio::time::Instant::now();
        let mut calls = Vec::new();
        restore_in_time(open, async || {
            calls.push(start.elapsed());
            calls.len() < count
        })
        .await;
        calls
    }

    fn seconds_and_settle(seconds: &[u64]) -> Vec<Duration> {
        let settle = Duration::from_millis(250);
        let at = |s: &u64| Duration::from_secs(*s) + settle;
        seconds.iter().map(at).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn the_rules_are_checked_after_the_watch_is_open_again() {
        let mut opened = 0;
        let mut calls = Vec::new();
        let start = tokio::time::Instant::now();
        let (open_now, is_open) = watch::channel(false);
        let restored = restore_in_time(
            |tx| {
                opened += 1;
                let first = opened == 1;
                open_now.send_replace(!first);
                let watch: TestWatch = Box::pin(async move {
                    if first {
                        return Err(std::io::ErrorKind::ConnectionReset.into());
                    }
                    // A hint of the new watch arrives too.
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    tx.send(RuleHint::Deleted).await.unwrap();
                    std::future::pending().await
                });
                Ok(watch)
            },
            async || {
                assert!(*is_open.borrow(), "a deletion could fall between the two");
                calls.push(start.elapsed());
                calls.len() < 2
            },
        );
        restored.await;
        assert_eq!(calls, seconds_and_settle(&[1, 61]));
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_watch_the_rules_are_checked_from_time_to_time() {
        let never = |_| Err(std::io::ErrorKind::Unsupported.into());
        assert_eq!(
            checks(6, never).await,
            seconds_and_settle(&[1, 3, 7, 15, 25, 35])
        );
    }

    /// A watch that opens and ends at once must not bring back the short pauses, but one that held does.
    #[tokio::test(start_paused = true)]
    async fn only_a_watch_that_held_brings_back_the_short_pause() {
        let lasts = |seconds: u64| -> TestWatch {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(seconds)).await;
                Err(std::io::ErrorKind::ConnectionReset.into())
            })
        };
        let at_once = |_| Ok(lasts(0));
        assert_eq!(
            checks(5, at_once).await,
            seconds_and_settle(&[1, 3, 7, 15, 25])
        );
        let mut held = [0, 0, 0, 11, 0].into_iter();
        let one_holds = |_| Ok(lasts(held.next().unwrap()));
        // The fourth watch opens at 7 s and ends at 18 s.
        assert_eq!(
            checks(4, one_holds).await,
            seconds_and_settle(&[1, 3, 7, 19])
        );
    }

    /// A check can take longer than the pause when `ip` hangs. The others must not wait in a line.
    #[tokio::test(start_paused = true)]
    async fn checks_do_not_pile_up_behind_a_slow_one() {
        let start = tokio::time::Instant::now();
        let mut calls = Vec::new();
        let never = |_| -> std::io::Result<TestWatch> { Err(std::io::ErrorKind::Other.into()) };
        restore_in_time(never, async || {
            calls.push(start.elapsed());
            if calls.len() == 1 {
                tokio::time::sleep(Duration::from_secs(100)).await;
            }
            calls.len() < 3
        })
        .await;
        let slow_end = Duration::from_millis(101_250);
        let settle = Duration::from_millis(250);
        assert_eq!(calls[1], slow_end + settle, "one waited");
        assert_eq!(calls[2], Duration::from_secs(105) + settle, "and no more");
    }

    /// The device can end while no watch is open, and nothing may stay open after that.
    #[tokio::test(start_paused = true)]
    async fn the_end_of_the_device_ends_the_pause() {
        let socket = Arc::new(());
        let opened = socket.clone();
        let open = move |_| -> std::io::Result<TestWatch> {
            let held = opened.clone();
            Ok(Box::pin(async move {
                let _open = held;
                tokio::time::sleep(Duration::from_millis(1)).await;
                Err(std::io::ErrorKind::ConnectionReset.into())
            }))
        };
        let mut task = tokio::spawn(restore_with(open, async || true));
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(Arc::strong_count(&socket), 2, "in the pause: only `open`");
        task.abort();
        assert!((&mut task).await.unwrap_err().is_cancelled());
        assert_eq!(Arc::strong_count(&socket), 1);
    }

    /// The watch of the policy rules, which cannot open, and one of a file that changes every 5 s. Each
    /// gives its number to `check`.
    pub(crate) fn watches<F>(check: F) -> [std::pin::Pin<Box<dyn Future<Output = ()> + Send>>; 2]
    where
        F: Fn(usize) -> bool + Clone + Send + Sync + 'static,
    {
        let never = |_| Err::<TestWatch, _>(std::io::ErrorKind::Unsupported.into());
        let dns = check.clone();
        let file = async |tx: tokio::sync::mpsc::Sender<()>| {
            while tx.send(()).await.is_ok() {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        };
        [
            Box::pin(restore_with(never, async move || check(0))),
            Box::pin(check_changes(file, Duration::ZERO, async move || dns(1))),
        ]
    }

    /// After every change of a file there is a check, and changes that wait are one.
    #[tokio::test(start_paused = true)]
    async fn a_file_is_checked_after_every_change() {
        for (pause, count) in [(0, 30), (1, 12)] {
            let start = tokio::time::Instant::now();
            let mut checks = 0;
            let watch = async |tx: tokio::sync::mpsc::Sender<()>| {
                for _ in 0..30 {
                    tx.try_send(()).ok();
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            };
            let check = async || {
                checks += 1;
                true
            };
            check_changes(watch, Duration::from_secs(pause), check).await;
            assert!((count..=count + 1).contains(&checks), "{checks}");
            // No change waited in a line.
            assert!(start.elapsed() < Duration::from_secs(18));
        }
    }

    /// A check that wants no more ends the watch. A watch that ends takes no hint with it.
    #[tokio::test(start_paused = true)]
    async fn a_watch_of_a_file_ends_with_its_checks() {
        for more in [false, true] {
            let mut checks = 0;
            let watch = async |tx: tokio::sync::mpsc::Sender<()>| {
                tx.send(()).await.unwrap();
                if !more {
                    std::future::pending().await
                }
            };
            let check = async || {
                checks += 1;
                more
            };
            let end = Duration::from_secs(60);
            tokio::time::timeout(end, check_changes(watch, Duration::ZERO, check))
                .await
                .expect("nothing is left to watch for");
            assert_eq!(checks, 1);
        }
    }

    /// The other names are files that both programs write there too.
    #[test]
    fn only_the_locks_of_resolvconf_are_a_hint() {
        for name in ["lock", "run-lock"] {
            assert!(is_resolvconf_lock(name.as_bytes()), "{name}");
        }
        for name in ["resolv.conf", "enable-updates", "interface", "interfaces"] {
            assert!(!is_resolvconf_lock(name.as_bytes()), "{name}");
        }
    }

    /// A file that is written beside the old one and moved there, as most programs do.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    #[tokio::test]
    async fn a_replaced_file_is_a_hint() {
        let dir = std::env::temp_dir().join(format!("ts-watch-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let (tx, mut hints) = tokio::sync::mpsc::channel(1);
        let path = dir.to_str().unwrap().to_owned();
        let watch = tokio::spawn(async move {
            system::changed_file(&path, |name| name == b"resolv.conf", &tx).await
        });
        let hint = async |hints: &mut tokio::sync::mpsc::Receiver<()>, millis| {
            tokio::time::timeout(Duration::from_millis(millis), hints.recv()).await
        };
        hint(&mut hints, 5000).await.expect("one for the start");
        std::fs::write(dir.join("stub-resolv.conf"), "").unwrap();
        hint(&mut hints, 100).await.expect_err("another file");
        std::fs::rename(dir.join("stub-resolv.conf"), dir.join("resolv.conf")).unwrap();
        assert_eq!(hint(&mut hints, 5000).await, Ok(Some(())));

        std::fs::remove_dir_all(&dir).unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(5), watch).await;
        ended.unwrap().unwrap().unwrap_err();
    }

    /// End-to-end through the REAL `NetmonSupervisor` actor and a REAL `ManualLinkMonitor`, driving
    /// a REAL `DirectManager` (full underlay stack: dataplane + multiderp + direct). Fires ONE
    /// synthetic link event and asserts the reaction actually happened: the underlay socket is
    /// rebound AND a `MeasureNow`-driven re-measure path is exercised (the supervisor publishes
    /// `MeasureNow` on the bus). This proves the whole slice-(a) pipeline with no OS code — the
    /// manual monitor stands in for the OS backend.
    ///
    /// A rebind is a NEW socket on the SAME port, as Go's `Rebind` (`rebind(keepCurrentPort)`,
    /// `wgengine/magicsock/magicsock.go:3840-3846`) followed by `ReSTUN`
    /// (`wgengine/userspace.go:1201-1205`): the advertised port survives the link change and the
    /// probes run again on the fresh socket. So the port is asserted UNCHANGED, and the new socket
    /// is proved by what only a rebind does: the STUN transaction sent from the old socket before
    /// the event is dropped (its reply could never arrive on the new socket, `MagicSock::rebind`),
    /// and the kept port is live again, since a STUN request sent after the event reaches the sink
    /// from that same port. The test env has no peers and no DERP map, so the re-ping and STUN
    /// sweep inside `RebindAndReprobe` have nothing to probe; the re-measure the supervisor kicks
    /// (`MeasureNow`) is the reprobe this test can see.
    #[tokio::test]
    async fn supervisor_reacts_end_to_end_with_manual_monitor() {
        let (_sd_tx, sd_rx) = watch::channel(false);
        let env = test_env(sd_rx);

        // Stand up the real underlay stack the supervisor drives.
        let dataplane = crate::dataplane::DataplaneActor::spawn(env.clone());
        let (_home_tx, home_rx) = watch::channel(None);
        let multiderp =
            crate::multiderp::Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
        let direct = crate::direct::DirectManager::spawn((
            env.clone(),
            dataplane.clone(),
            multiderp.clone(),
        ));

        // The underlay socket's local port before the link event.
        let sock_before = direct
            .ask(crate::direct::SockHandle)
            .await
            .expect("direct manager up");
        let sock_before = sock_before.expect("the underlay socket must be bound (not inert)");
        let port_before = sock_before
            .local_addr()
            .expect("bound socket has a local addr")
            .port();

        // A STUN sink on loopback that never answers, so a request to it stays in flight until the
        // rebind drops it. The request also shows which port the underlay socket sends from.
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink.local_addr().unwrap();
        async fn stun_from(sink: &tokio::net::UdpSocket) -> u16 {
            let mut buf = [0u8; 64];
            tokio::time::timeout(Duration::from_secs(2), sink.recv_from(&mut buf))
                .await
                .expect("a STUN request must reach the sink")
                .unwrap()
                .1
                .port()
        }
        let budget_idle = sock_before.stun_in_flight_remaining();
        sock_before
            .send_stun_request(sink_addr)
            .await
            .expect("a STUN request goes out of the underlay socket");
        assert_eq!(
            stun_from(&sink).await,
            port_before,
            "precondition: the request left the underlay socket on its bound port"
        );
        assert_eq!(
            sock_before.stun_in_flight_remaining(),
            budget_idle - 1,
            "precondition: one STUN transaction is in flight on the old socket"
        );

        // Tap MeasureNow on the bus.
        let measures = Arc::new(AtomicUsize::new(0));
        let tap = MeasureNowTap::spawn(measures.clone());
        env.subscribe::<MeasureNow>(&tap).await.unwrap();

        // The REAL supervisor actor + a REAL manual monitor (short settle for a quick test).
        let (monitor, trigger) = ManualLinkMonitor::with_settle(Duration::from_millis(50));
        let monitor: Arc<dyn ts_netmon::LinkMonitor> = Arc::new(monitor);
        let _supervisor = NetmonSupervisor::spawn(NetmonSupervisorArgs {
            monitor,
            direct: direct.clone(),
            env: env.clone(),
            health: HealthTracker::new(),
        });

        // Fire ONE synthetic link change (a small burst → one coalesced event).
        for _ in 0..4 {
            assert!(trigger.trigger());
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // The re-netcheck kick must reach the bus exactly once.
        wait_until(&measures, 1, "MeasureNow published end-to-end").await;

        // The rebind kick must have swapped the underlay socket for a new one on the same port.
        let sock_after = direct
            .ask(crate::direct::SockHandle)
            .await
            .expect("direct manager up");
        let sock_after = sock_after.expect("the underlay socket must still be bound (not inert)");
        let port_after = sock_after
            .local_addr()
            .expect("bound socket has a local addr")
            .port();
        assert_eq!(
            port_after, port_before,
            "RebindAndReprobe must keep the underlay socket's port, as Go's Rebind keeps it"
        );
        assert_eq!(
            sock_after.stun_in_flight_remaining(),
            budget_idle,
            "RebindAndReprobe must have rebound the underlay socket: the STUN transaction sent \
             from the old socket is dropped, since its reply cannot arrive on the new one"
        );
        sock_after
            .send_stun_request(sink_addr)
            .await
            .expect("a STUN request goes out of the new underlay socket");
        assert_eq!(
            stun_from(&sink).await,
            port_before,
            "and the new socket is live on the kept port"
        );

        // A single coalesced event must not produce a second re-netcheck.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            measures.load(Ordering::SeqCst),
            1,
            "exactly one MeasureNow for one coalesced link event"
        );

        drop(trigger);
    }
}

/// Call `restore` after another program deleted policy rules of a TUN device, as systemd-networkd does
/// when it restarts (Go v1.106.8 `wgengine/router/osrouter/router_linux.go:334-373`). Ends when
/// `restore` returns `false`. Independent of the opt-in link monitor: without these rules a TUN device
/// does not work.
///
/// It sees every deletion from this call on, also before the future is polled. So call it before the
/// rules go in. While the watch is broken, it calls `restore` from time to time: see [`keep_watching`].
#[cfg(all(target_os = "linux", feature = "tun"))]
pub(crate) fn restore_deleted_rules<R: AsyncFnMut() -> bool>(
    restore: R,
) -> impl Future<Output = ()> + use<R> {
    restore_with(system::deleted_rules, restore)
}

/// [`restore_deleted_rules`] with `open` to start a watch.
#[cfg(any(test, all(target_os = "linux", feature = "tun")))]
fn restore_with<O, W, R>(mut open: O, restore: R) -> impl Future<Output = ()> + use<O, W, R>
where
    O: FnMut(tokio::sync::mpsc::Sender<RuleHint>) -> std::io::Result<W>,
    W: Future<Output = std::io::Result<()>>,
    R: AsyncFnMut() -> bool,
{
    // One waiting hint is enough: it covers everything before the next call.
    let (tx, hints) = tokio::sync::mpsc::channel(1);
    let first = open(tx.clone());
    restore_while(keep_watching(first, open, tx), hints, restore)
}

/// Why the policy rules need a look.
#[cfg(any(test, all(target_os = "linux", feature = "tun")))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuleHint {
    /// Somebody deleted one, or the kernel dropped messages.
    Deleted,
    /// Nobody watched for a while, so one can be missing.
    Unwatched,
}

/// Run the watch `current`, and after an error a new one from `open`, until nobody takes the hints.
///
/// The pause before each try grows from 1 s to 10 s, the interval at which Go polls the interfaces when
/// it cannot subscribe (v1.106.8 `net/netmon/polling.go:59-80`). A watch that held for longer than that
/// starts it again. After each try the rules are checked: a new watch does not see what went before it,
/// and without one nothing else tells of a deletion.
#[cfg(any(test, all(target_os = "linux", feature = "tun")))]
async fn keep_watching<W: Future<Output = std::io::Result<()>>>(
    mut current: std::io::Result<W>,
    mut open: impl FnMut(tokio::sync::mpsc::Sender<RuleHint>) -> std::io::Result<W>,
    hints: tokio::sync::mpsc::Sender<RuleHint>,
) {
    const FIRST: Duration = Duration::from_secs(1);
    const LONGEST: Duration = Duration::from_secs(10);

    let mut pause = FIRST;
    // The last error in the log, so that each new one is there once.
    let mut logged = None;
    loop {
        let error = match current {
            Ok(watch) => {
                let mut watch = std::pin::pin!(watch);
                let result = match tokio::time::timeout(LONGEST, &mut watch).await {
                    Ok(result) => result,
                    Err(_held) => {
                        pause = FIRST;
                        if logged.take().is_some() {
                            tracing::info!("watching for deleted policy rules again");
                        }
                        watch.await
                    }
                };
                let Err(error) = result else { return };
                error
            }
            Err(error) => error,
        };
        let reason = Some(error.to_string());
        if logged != reason {
            tracing::warn!(%error, "cannot see whether other programs delete the policy rules; checking them from time to time");
            logged = reason;
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(LONGEST);
        current = open(hints.clone());
        // After the new watch is there, so that no deletion falls between the two. If a hint waits
        // already, that one is enough.
        let _one_waits = hints.try_send(RuleHint::Unwatched);
    }
}

/// Call `check` after systemd-resolved can have started again. It then writes its `resolv.conf`, but
/// also at other times. Ends when `check` returns `false`.
#[cfg(all(target_os = "linux", feature = "tun"))]
pub(crate) async fn watch_resolved(check: impl AsyncFnMut() -> bool) {
    // It writes `.#resolv.conf<random>` first, and since version 249 only that if nothing changed.
    let written_to = |name: &[u8]| name.starts_with(b".#resolv.conf");
    watch_program("/run/systemd/resolve", written_to, check).await;
}

/// Call `check` after `resolvconf` can have got other DNS servers, as from a new lease. Ends when `check`
/// returns `false`.
#[cfg(all(target_os = "linux", feature = "tun"))]
pub(crate) async fn watch_resolvconf(check: impl AsyncFnMut() -> bool) {
    watch_program("/run/resolvconf", is_resolvconf_lock, check).await;
}

/// Whether a file in `/run/resolvconf` with this name is a lock that is there during each change: the
/// first is the one of openresolv, the other that of Debian's `resolvconf`. To read the servers, as a
/// check does, nobody takes it.
#[cfg(any(test, all(target_os = "linux", feature = "tun")))]
fn is_resolvconf_lock(name: &[u8]) -> bool {
    name == b"lock" || name == b"run-lock"
}

/// Call `check` after a program that sets DNS can have changed a file in `dir` with a `wanted` name. Ends
/// when `check` returns `false`.
#[cfg(all(target_os = "linux", feature = "tun"))]
async fn watch_program(
    dir: &str,
    wanted: impl Fn(&[u8]) -> bool,
    check: impl AsyncFnMut() -> bool,
) {
    let watch = async |changed| {
        while let Err(error) = system::changed_file(dir, &wanted, &changed).await {
            // The directory is there once the program has run.
            tracing::debug!(dir, %error, "cannot see whether another program changes the DNS settings");
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    };
    // The check runs a program, so there is one each second at most.
    check_changes(watch, Duration::from_secs(1), check).await;
}

/// Call `check` after another program can have changed `/etc/resolv.conf`, as a DHCP client does (Go
/// v1.106.8 `feature/linuxdnsfight/linuxdnsfight.go`). Ends when `check` returns `false`. Our own changes
/// count too, so `check` must know them, and the end of a fight with the other program.
#[cfg(all(target_os = "linux", feature = "tun"))]
pub(crate) async fn watch_resolv_conf(check: impl AsyncFnMut() -> bool) {
    let resolv_conf = |name: &[u8]| name == b"resolv.conf";
    let watch = async |changed| {
        if let Err(error) = system::changed_file("/etc", resolv_conf, &changed).await {
            tracing::warn!(%error, "cannot see whether other programs change /etc/resolv.conf");
        }
    };
    check_changes(watch, Duration::ZERO, check).await;
}

/// Call `check` a little after each hint that `watch` sends, and then wait for `pause`. It ends when
/// `check` returns `false`, and the `watch` with it. After the end of the `watch`, `check` still gets the
/// last hint.
///
/// It has nothing in common with the watch of the policy rules ([`restore_deleted_rules`]), so neither
/// can hold up or stop the other.
#[cfg(any(test, all(target_os = "linux", feature = "tun")))]
async fn check_changes(
    watch: impl AsyncFnOnce(tokio::sync::mpsc::Sender<()>),
    pause: Duration,
    mut check: impl AsyncFnMut() -> bool,
) {
    // Programs change a file in several steps. One call after this time covers them all.
    const SETTLE: Duration = Duration::from_millis(250);

    let (tx, mut changed) = tokio::sync::mpsc::channel(1);
    let watch = async {
        watch(tx).await;
        std::future::pending::<()>().await;
    };
    let checks = async {
        while changed.recv().await.is_some() {
            tokio::time::sleep(SETTLE).await;
            while changed.try_recv().is_ok() {}
            if !check().await {
                return;
            }
            tokio::time::sleep(pause).await;
        }
    };
    tokio::select! {
        () = watch => {}
        () = checks => {}
    }
}

/// [`pace_restores`] beside the `watch` that sends the hints. It ends when `restore` returns `false`,
/// and the `watch` with it. After the end of the `watch`, `restore` still gets the last hint.
#[cfg(any(test, all(target_os = "linux", feature = "tun")))]
async fn restore_while(
    watch: impl Future<Output = ()>,
    hints: tokio::sync::mpsc::Receiver<RuleHint>,
    restore: impl AsyncFnMut() -> bool,
) {
    let watch = async {
        watch.await;
        std::future::pending::<()>().await;
    };
    tokio::select! {
        () = watch => {}
        () = pace_restores(hints, restore) => {}
    }
}

/// Call `restore` for each hint. It waits a little first, so one call covers all the rules that go
/// together. When they go again and again, it waits longer: ten calls are free, and then there is one
/// every 5 s, so that it does not fight with the other program at full speed.
#[cfg(any(test, all(target_os = "linux", feature = "tun")))]
async fn pace_restores(
    mut hints: tokio::sync::mpsc::Receiver<RuleHint>,
    mut restore: impl AsyncFnMut() -> bool,
) {
    const SETTLE: Duration = Duration::from_millis(250);
    const EVERY: Duration = Duration::from_secs(5);
    const BURST: u32 = 10;

    // When all of the free calls are there again.
    let mut full = tokio::time::Instant::now();
    while let Some(hint) = hints.recv().await {
        let now = tokio::time::Instant::now();
        full = full.max(now) + EVERY;
        tokio::time::sleep((full - now).saturating_sub(EVERY * BURST) + SETTLE).await;
        // Those that came while waiting are part of this one.
        let mut deleted = hint == RuleHint::Deleted;
        while let Ok(hint) = hints.try_recv() {
            deleted |= hint == RuleHint::Deleted;
        }
        if deleted {
            tracing::warn!("policy rules were deleted; restoring them");
        }
        if !restore().await {
            return;
        }
    }
}

/// Production selector. Constructing it does no work until the opt-in supervisor starts.
struct SystemLinkMonitor;

impl LinkMonitor for SystemLinkMonitor {
    fn watch(
        &self,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> std::io::Result<(
        tokio::sync::mpsc::Receiver<LinkChangeEvent>,
        LinkMonitorHandle,
    )> {
        if *shutdown.borrow() || shutdown.has_changed().is_err() {
            return ts_netmon::NoopLinkMonitor.watch(shutdown);
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            Ok(ts_netmon::watch_changes(
                shutdown,
                system::subscribe,
                system::snapshot,
            ))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            drop(shutdown);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "no link monitor on this platform",
            ))
        }
    }
}

// Keep platform bindings here: the opt-in runtime already depends on Unix libc and Tokio net.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod system {
    use std::{
        ffi::CStr,
        io,
        net::IpAddr,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        ptr,
    };
    use tokio::{io::unix::AsyncFd, sync::mpsc};
    use ts_netmon::NetworkState;

    pub(super) fn subscribe(
        tx: mpsc::Sender<()>,
    ) -> io::Result<impl Future<Output = io::Result<()>>> {
        // No route payload becomes state. Even a truncated or multi-message
        // datagram can only schedule a fresh snapshot after the burst settles.
        forward(open()?, tx, (), interesting)
    }

    /// Wait for a nonblocking `fd` with Tokio.
    fn readable(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
        // SAFETY: the OwnedFd is moved into AsyncFd and its descriptor stays open and unchanged until
        // deregistration and drop.
        unsafe { AsyncFd::register_with_interest(fd, tokio::io::Interest::READABLE) }
            .map_err(io::Error::other)
    }

    /// Send `hint` for each message on `fd` that is `wanted`.
    fn forward<T: Copy>(
        fd: OwnedFd,
        tx: mpsc::Sender<T>,
        hint: T,
        wanted: fn(&[u8]) -> bool,
    ) -> io::Result<impl Future<Output = io::Result<()>>> {
        let socket = readable(fd)?;
        Ok(async move {
            let mut buf = [0u8; 2048];
            let mut dropped = false;
            loop {
                let mut ready = socket.readable().await?;
                let result = ready.try_io(|fd| {
                    // SAFETY: the descriptor is live and buf has space for the entire read.
                    let n = unsafe {
                        libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0)
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                });
                let Ok(n) = result else {
                    // The socket is empty. Up to here Linux dropped every new message after `ENOBUFS`,
                    // without another error (`netlink_overrun` in net/netlink/af_netlink.c).
                    if std::mem::take(&mut dropped) && tx.send(hint).await.is_err() {
                        return Ok(());
                    }
                    continue;
                };
                let n = match n {
                    // The kernel dropped messages, and any of them can be a wanted one.
                    Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                        dropped = true;
                        if tx.send(hint).await.is_err() {
                            return Ok(());
                        }
                        continue;
                    }
                    n => n?,
                };
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                if wanted(&buf[..n]) && tx.send(hint).await.is_err() {
                    return Ok(());
                }
            }
        })
    }

    // Go v1.106.0 net/netmon/netmon_linux.go:59-81. No RTMGRP_LINK. Go subscribes to the policy
    // rules here too, but a change of those is no link change (lines 222-250): see `deleted_rules`.
    #[cfg(target_os = "linux")]
    fn open() -> io::Result<OwnedFd> {
        netlink(
            libc::RTMGRP_IPV4_IFADDR
                | libc::RTMGRP_IPV6_IFADDR
                | libc::RTMGRP_IPV4_ROUTE
                | libc::RTMGRP_IPV6_ROUTE,
        )
    }

    /// Send a hint each time that somebody deletes a policy rule with a priority of ours (Go
    /// v1.106.8 `net/netmon/netmon_linux.go:225-250`). Go watches the IPv4 rules only, although it
    /// has the same rules for IPv6.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(super) fn deleted_rules(
        tx: mpsc::Sender<super::RuleHint>,
    ) -> io::Result<impl Future<Output = io::Result<()>> + use<>> {
        // `RTNLGRP_IPV6_RULE` is group 19. It has no `RTMGRP_` name.
        let ipv6_rules = 1 << (libc::RTNLGRP_IPV6_RULE - 1);
        forward(
            netlink(libc::RTMGRP_IPV4_RULE | ipv6_rules)?,
            tx,
            super::RuleHint::Deleted,
            is_deleted_rule,
        )
    }

    /// Send a hint each time that a file in `dir` with a `wanted` name can have changed.
    #[cfg(all(target_os = "linux", feature = "tun"))]
    pub(super) async fn changed_file(
        dir: &str,
        wanted: impl Fn(&[u8]) -> bool,
        tx: &mpsc::Sender<()>,
    ) -> io::Result<()> {
        use mpsc::error::TrySendError;
        use rustix::{
            fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags},
            io::Errno,
        };

        let fd = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)?;
        let events = WatchFlags::ATTRIB
            | WatchFlags::CLOSE_WRITE
            | WatchFlags::CREATE
            | WatchFlags::DELETE
            | WatchFlags::MODIFY
            | WatchFlags::MOVE
            | WatchFlags::ONLYDIR;
        inotify::add_watch(&fd, dir, events)?;
        let fd = readable(fd)?;
        // For a change from before the watch.
        tx.try_send(()).ok();
        loop {
            let mut ready = fd.readable().await?;
            let mut buf = [std::mem::MaybeUninit::uninit(); 1024];
            let mut reader = inotify::Reader::new(fd.get_ref(), &mut buf);
            loop {
                let event = match reader.next() {
                    Ok(event) => event,
                    Err(Errno::AGAIN) => break,
                    Err(Errno::INTR) => continue,
                    Err(e) => return Err(e.into()),
                };
                if event.events().contains(ReadFlags::IGNORED) {
                    return Err(io::Error::other(format!("{dir} is gone")));
                }
                // Lost events can be about this file too.
                let hint = event.events().contains(ReadFlags::QUEUE_OVERFLOW)
                    || event
                        .file_name()
                        .is_some_and(|name| wanted(name.to_bytes()));
                // A hint that still waits covers this change.
                if hint && matches!(tx.try_send(()), Err(TrySendError::Closed(()))) {
                    return Ok(());
                }
            }
            ready.clear_ready();
        }
    }

    /// Whether a netlink datagram says that a policy rule with a priority of ours is gone: one of the
    /// hundred from 5200 on, as in Go (v1.106.8 `wgengine/router/osrouter/router_linux.go:350-354`).
    #[cfg(any(test, all(target_os = "linux", feature = "tun")))]
    fn is_deleted_rule(mut buf: &[u8]) -> bool {
        // From the kernel's `linux/rtnetlink.h` and `linux/fib_rules.h`.
        const RTM_DELRULE: u16 = 33;
        const FRA_PRIORITY: u16 = 6;
        // `struct nlmsghdr` and `struct fib_rule_hdr`.
        const HEADERS: usize = 16 + 12;
        let u16_at = |b: &[u8], at: usize| Some(u16::from_ne_bytes(*b.get(at..)?.first_chunk()?));
        let u32_at = |b: &[u8], at: usize| Some(u32::from_ne_bytes(*b.get(at..)?.first_chunk()?));
        while let (Some(len), Some(kind)) = (u32_at(buf, 0), u16_at(buf, 4)) {
            let len = len as usize;
            let mut attributes = buf.get(HEADERS..len).unwrap_or_default();
            while let (Some(size), Some(name)) = (u16_at(attributes, 0), u16_at(attributes, 2)) {
                if kind == RTM_DELRULE
                    && name == FRA_PRIORITY
                    && u32_at(attributes, 4).is_some_and(|p| (5200..5300).contains(&p))
                {
                    return true;
                }
                let next = usize::from(size).max(4).next_multiple_of(4);
                attributes = attributes.get(next..).unwrap_or_default();
            }
            buf = buf
                .get(len.max(16).next_multiple_of(4)..)
                .unwrap_or_default();
        }
        false
    }

    /// A route netlink socket for the messages of `groups`.
    #[cfg(target_os = "linux")]
    fn netlink(groups: libc::c_int) -> io::Result<OwnedFd> {
        // SAFETY: socket takes only scalar arguments.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: this task takes sole ownership of the just-created descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: the integer fields, including reserved padding, can all be zero.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as _;
        addr.nl_groups = groups as _;
        // SAFETY: addr is a fully initialized sockaddr_nl, live for the call.
        if unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const addr).cast(),
                std::mem::size_of_val(&addr) as _,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }

    #[cfg(target_os = "linux")]
    fn interesting(buf: &[u8]) -> bool {
        buf.len() >= size_of::<libc::nlmsghdr>()
    }

    // Go v1.106.0 net/netmon/netmon_darwin.go:34-43,60-119,150-165.
    #[cfg(target_os = "macos")]
    fn open() -> io::Result<OwnedFd> {
        // SAFETY: socket takes only scalar arguments.
        let fd = unsafe { libc::socket(libc::AF_ROUTE, libc::SOCK_RAW, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: take sole ownership, including on a later fcntl failure.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: both commands take an integer argument and the descriptor is live.
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0
            || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }

    #[cfg(target_os = "macos")]
    fn interesting(buf: &[u8]) -> bool {
        // One routing message per datagram. Never feed failed lookups (RTM_MISS)
        // from the runtime's own probes back into the monitor.
        matches!(buf, [_, _, 5, 1 | 2 | 3 | 0xc | 0xd | 0xe | 0x12, ..])
    }

    pub(super) async fn snapshot() -> io::Result<NetworkState> {
        tokio::task::spawn_blocking(interfaces)
            .await
            .map_err(io::Error::other)?
    }

    fn interfaces() -> io::Result<NetworkState> {
        let mut state = NetworkState::new(default_route()?);
        let mut head = ptr::null_mut();
        // SAFETY: getifaddrs initializes head on success. All pointers are borrowed
        // only while walking this list and no borrow escapes into the snapshot.
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut cur = head;
        while !cur.is_null() {
            // SAFETY: cur is a live node in the returned list.
            let row = unsafe { &*cur };
            cur = row.ifa_next;
            if row.ifa_name.is_null() {
                continue;
            }
            // SAFETY: the name is a C string owned by the list.
            let name = unsafe { CStr::from_ptr(row.ifa_name) }.to_string_lossy();
            let flags = row.ifa_flags as libc::c_int;
            // SAFETY: address and mask, if non-null, are owned by this row.
            let prefix = unsafe { prefix(row.ifa_addr, row.ifa_netmask) };
            state.record(
                &name,
                flags & libc::IFF_UP != 0,
                flags & libc::IFF_RUNNING != 0,
                prefix,
            );
        }
        // SAFETY: a single free of the head returned by getifaddrs.
        unsafe { libc::freeifaddrs(head) };
        Ok(state)
    }

    // SAFETY: addr and mask must come from the same live getifaddrs entry.
    unsafe fn prefix(
        addr: *const libc::sockaddr,
        mask: *const libc::sockaddr,
    ) -> Option<(IpAddr, u8)> {
        if addr.is_null() || mask.is_null() {
            return None;
        }
        // SAFETY: non-null sockaddr, with its concrete layout identified by sa_family.
        let (offset, width) = match unsafe { (*addr).sa_family } as libc::c_int {
            libc::AF_INET => (std::mem::offset_of!(libc::sockaddr_in, sin_addr), 4),
            libc::AF_INET6 => (std::mem::offset_of!(libc::sockaddr_in6, sin6_addr), 16),
            _ => return None,
        };
        // Darwin can omit trailing zero mask bytes. Do not form an aligned struct
        // reference to a compact or unaligned sockaddr.
        #[cfg(target_os = "macos")]
        let mask_len = {
            // SAFETY: both pointers are non-null and point at least to a length byte.
            if usize::from(unsafe { (*addr).sa_len }) < offset + width {
                return None;
            }
            usize::from(unsafe { (*mask).sa_len })
                .saturating_sub(offset)
                .min(width)
        };
        #[cfg(target_os = "linux")]
        let mask_len = width;
        // SAFETY: the IP bytes fit the address layout identified above. Read only
        // present bytes of a compact mask, including no bytes for a /0.
        let ip = unsafe { std::slice::from_raw_parts(addr.cast::<u8>().add(offset), width) };
        let len = if mask_len == 0 {
            0
        } else {
            let bytes =
                unsafe { std::slice::from_raw_parts(mask.cast::<u8>().add(offset), mask_len) };
            bytes.iter().map(|b| b.count_ones() as u8).sum()
        };
        let ip = match ip {
            &[a, b, c, d] => IpAddr::from([a, b, c, d]),
            _ => IpAddr::from(<[u8; 16]>::try_from(ip).ok()?),
        };
        Some((ip, len))
    }

    // Go v1.106.0 net/netmon/interfaces_linux.go:129-153,201-235. Also look for an
    // IPv6-only default. Ignore the kernel's unreachable (::/0, lo, reject) sentinel.
    #[cfg(target_os = "linux")]
    fn default_route() -> io::Result<Option<String>> {
        use std::{fs::File, io::BufReader};
        for (path, v6) in [("/proc/net/route", false), ("/proc/net/ipv6_route", true)] {
            let file = match File::open(path) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            if let Some(name) = best_default(BufReader::new(file), v6)? {
                return Ok(Some(name));
            }
        }
        Ok(None)
    }

    /// The lowest-metric default row of one route table. Rows are read as bytes: Linux allows
    /// interface names that are not UTF-8, and one on an unrelated row must not fail the scan.
    /// Names convert lossily, the same way the getifaddrs snapshot converts them.
    #[cfg(any(test, target_os = "linux"))]
    fn best_default(table: impl std::io::BufRead, v6: bool) -> io::Result<Option<String>> {
        let mut best: Option<(u32, String)> = None;
        for line in table.split(b'\n').take(1000) {
            let line = line?;
            let line = String::from_utf8_lossy(&line);
            if let Some((metric, name)) = route_row(&line, v6)
                && best.as_ref().is_none_or(|(old, _)| metric < *old)
            {
                best = Some((metric, name.to_owned()));
            }
        }
        Ok(best.map(|(_, name)| name))
    }

    #[cfg(any(test, target_os = "linux"))]
    fn route_row(line: &str, v6: bool) -> Option<(u32, &str)> {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let (name, metric, flags) = match fields.as_slice() {
            // Destination ::/0 with a zero-length source prefix. A source-specific default
            // applies only to that source, so it is not the general default
            // (Linux net/ipv6/ip6_fib.c, subtrees).
            [
                "00000000000000000000000000000000",
                "00",
                _,
                "00",
                _,
                metric,
                _,
                _,
                flags,
                name,
            ] if v6 => (*name, u32::from_str_radix(metric, 16).ok()?, flags),
            [name, "00000000", _, flags, _, _, metric, "00000000", ..] if !v6 => {
                (*name, metric.parse().ok()?, flags)
            }
            _ => return None,
        };
        let flags = u32::from_str_radix(flags, 16).ok()?;
        (flags & 0x201 == 1
            && name != "lo"
            && !name.starts_with("tailscale")
            && !name.starts_with("wg"))
        .then_some((metric, name))
    }

    // Go v1.106.0 net/netmon/defaultroute_darwin.go:44-76 and interfaces_bsd.go:24-65,112-148.
    #[cfg(target_os = "macos")]
    fn default_route() -> io::Result<Option<String>> {
        let mut mib = [
            libc::CTL_NET,
            libc::PF_ROUTE,
            0,
            libc::AF_UNSPEC,
            libc::NET_RT_DUMP2,
            0,
        ];
        let mut len = 0;
        // SAFETY: a read-only size query with a valid MIB and output length.
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as _,
                ptr::null_mut(),
                &mut len,
                ptr::null_mut(),
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if len > 4 << 20 {
            return Err(io::Error::other("routing table too large"));
        }
        len += len / 4;
        if len == 0 {
            return Ok(None);
        }
        let mut buf = vec![0u8; len];
        // SAFETY: the buffer has len writable bytes. A growing table returns ENOMEM,
        // which the monitor will retry without replacing its last good snapshot.
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as _,
                buf.as_mut_ptr().cast(),
                &mut len,
                ptr::null_mut(),
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let Some(index) = route_index(buf.get(..len).ok_or(io::ErrorKind::InvalidData)?)? else {
            return Ok(None);
        };
        let mut name = [0; libc::IF_NAMESIZE];
        // SAFETY: the buffer has IF_NAMESIZE bytes and success writes a C string.
        if unsafe { libc::if_indextoname(index.into(), name.as_mut_ptr()) }.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: if_indextoname succeeded above.
        Ok(Some(
            unsafe { CStr::from_ptr(name.as_ptr()) }
                .to_string_lossy()
                .into_owned(),
        ))
    }

    #[cfg(target_os = "macos")]
    fn route_index(mut buf: &[u8]) -> io::Result<Option<u16>> {
        const HEADER: usize = size_of::<libc::rt_msghdr2>();
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        while !buf.is_empty() {
            let Some(&[a, b, 5, kind]) = buf.first_chunk::<4>() else {
                return Err(invalid());
            };
            let len = usize::from(u16::from_ne_bytes([a, b]));
            if len < HEADER || len > buf.len() {
                return Err(invalid());
            }
            let (msg, rest) = buf.split_at(len);
            buf = rest;
            let flags = u32::from_ne_bytes(msg[8..12].try_into().map_err(|_| invalid())?);
            let present = u32::from_ne_bytes(msg[12..16].try_into().map_err(|_| invalid())?);
            // UP | GATEWAY, no RTF_IFSCOPE, DST/GATEWAY/NETMASK all present.
            if kind != libc::RTM_GET2 as u8 || flags & 0x1000003 != 3 || present & 7 != 7 {
                continue;
            }
            let mut tail = &msg[HEADER..];
            let mut next = || {
                let len = usize::from(*tail.first()?);
                let addr = tail.get(..len)?;
                tail = tail.get(len.max(1).next_multiple_of(4)..)?;
                Some(addr)
            };
            let dst = next().ok_or_else(invalid)?;
            let _gateway = next().ok_or_else(invalid)?;
            let mask = next().ok_or_else(invalid)?;
            let zero = match dst.get(1).copied().map(i32::from) {
                Some(libc::AF_INET) => dst.get(4..8) == Some(&[0; 4]),
                Some(libc::AF_INET6) => dst.get(8..24) == Some(&[0; 16]),
                _ => false,
            };
            if zero && mask.iter().skip(2).all(|&b| b == 0) {
                return Ok(Some(u16::from_ne_bytes([msg[4], msg[5]])));
            }
        }
        Ok(None)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Real netlink messages from a real kernel, in a network namespace of its own.
        #[cfg(target_os = "linux")]
        #[tokio::test]
        #[ignore = "needs root"]
        async fn root_link_changes_come_from_the_kernel() {
            use ts_netmon::LinkAction;
            use ts_test_util::sh;

            if !ts_test_util::in_new_netns(
                "netmon::system::tests::root_link_changes_come_from_the_kernel",
            ) {
                return;
            }

            async fn watch_links() {
                let (_shutdown, stop) = tokio::sync::watch::channel(false);
                let (reads, mut read) = tokio::sync::watch::channel(0);
                let (mut events, _handle) = ts_netmon::watch_changes(stop, subscribe, move || {
                    let reads = reads.clone();
                    async move {
                        let state = snapshot().await;
                        reads.send_modify(|n| *n += 1);
                        state
                    }
                });
                // The first read is the silent baseline: no network at all.
                read.wait_for(|n| *n > 0).await.unwrap();

                sh("ip link add lan0 type dummy");
                sh("ip addr add 192.0.2.2/24 dev lan0");
                sh("ip link set lan0 up");
                sh("ip route add default via 192.0.2.1");
                assert_eq!(events.recv().await.unwrap().action(), LinkAction::Major);
                let ips = snapshot().await.unwrap().default_route_ips();
                assert!(ips.contains(&[192, 0, 2, 2].into()), "{ips:?}");

                sh("ip link del lan0");
                assert_eq!(events.recv().await.unwrap().action(), LinkAction::Offline);
                assert!(snapshot().await.unwrap().default_route_ips().is_empty());
            }

            // Shorter than the fallback, which reads the state every 10 s.
            let limit = std::time::Duration::from_secs(8);
            tokio::time::timeout(limit, watch_links())
                .await
                .expect("both changes, from kernel messages");
        }

        /// The watch starts before the rules go in, and nobody polls it until the node is up. A rule
        /// that goes in between must count.
        #[cfg(all(target_os = "linux", feature = "tun"))]
        #[tokio::test]
        #[ignore = "needs root"]
        async fn root_a_rule_that_goes_before_the_first_poll_counts() {
            use ts_test_util::sh;

            if !ts_test_util::in_new_netns(
                "netmon::system::tests::root_a_rule_that_goes_before_the_first_poll_counts",
            ) {
                return;
            }
            for family in ["-4", "-6"] {
                sh(&format!("ip {family} rule add pref 5270 table 52"));
                let mut restores = 0;
                let restored = super::super::restore_deleted_rules(async || {
                    restores += 1;
                    false
                });
                sh(&format!("ip {family} rule del pref 5270"));
                tokio::time::timeout(std::time::Duration::from_secs(5), restored)
                    .await
                    .expect(family);
                // Without a watch it ends too, but restores nothing.
                assert_eq!(restores, 1, "{family}");
            }
        }

        /// The first watch ends with an error, and the rule goes before the next one is open.
        #[cfg(all(target_os = "linux", feature = "tun"))]
        #[tokio::test]
        #[ignore = "needs root"]
        async fn root_a_rule_that_goes_while_the_watch_is_broken_comes_back() {
            use ts_test_util::sh;

            if !ts_test_util::in_new_netns(
                "netmon::system::tests::root_a_rule_that_goes_while_the_watch_is_broken_comes_back",
            ) {
                return;
            }
            type Watch = std::pin::Pin<Box<dyn Future<Output = io::Result<()>>>>;
            for family in ["-4", "-6"] {
                let add = format!("ip {family} rule add pref 5270 table 52");
                let del = format!("ip {family} rule del pref 5270");
                let list = format!("ip {family} rule show pref 5270");
                sh(&add);
                let mut broken = true;
                let mut restores = 0;
                let open = |tx| -> io::Result<Watch> {
                    if std::mem::take(&mut broken) {
                        return Ok(Box::pin(async {
                            Err(io::ErrorKind::ConnectionReset.into())
                        }));
                    }
                    // Before the new socket is there, so only the check can find it.
                    sh(&del);
                    Ok(Box::pin(deleted_rules(tx)?))
                };
                let restored = super::super::restore_with(open, async || {
                    assert!(sh(&list).trim().is_empty(), "{family}: nothing to restore");
                    sh(&add);
                    restores += 1;
                    if restores == 1 {
                        // The new watch must see this one.
                        sh(&del);
                    }
                    restores < 2
                });
                tokio::time::timeout(std::time::Duration::from_secs(10), restored)
                    .await
                    .expect(family);
                assert!(!sh(&list).trim().is_empty(), "{family}");
            }
        }

        /// Nobody reads the socket during a restore here, so other messages fill it and the kernel drops
        /// the one about our rule.
        #[cfg(all(target_os = "linux", feature = "tun"))]
        #[tokio::test]
        #[ignore = "needs root"]
        async fn root_a_deletion_that_the_full_socket_dropped_counts() {
            use ts_test_util::sh;

            if !ts_test_util::in_new_netns(
                "netmon::system::tests::root_a_deletion_that_the_full_socket_dropped_counts",
            ) {
                return;
            }
            let batch = std::env::temp_dir().join(format!("ts-rules-{}", std::process::id()));
            let two = "rule add pref 99 table 99\nrule del pref 99\n";
            std::fs::write(&batch, two.repeat(2000)).unwrap();
            for family in ["-4", "-6"] {
                let flood = format!("ip {family} -batch {}", batch.display());
                let add = format!("ip {family} rule add pref 5270 table 52");
                let del = format!("ip {family} rule del pref 5270");
                let list = format!("ip {family} rule show pref 5270");
                sh(&add);
                let mut restores = 0;
                let restored = super::super::restore_deleted_rules(async || {
                    assert!(sh(&list).trim().is_empty(), "{family}: nothing to restore");
                    sh(&add);
                    restores += 1;
                    if restores == 1 {
                        sh(&flood);
                        sh(&del);
                    }
                    restores < 2
                });
                sh(&del);
                tokio::time::timeout(std::time::Duration::from_secs(20), restored)
                    .await
                    .expect(family);
            }
            std::fs::remove_file(&batch).unwrap();
        }

        /// The datagram that the kernel sent for `ip -4 rule del pref 5210`, cut to the priority and
        /// one attribute before it.
        fn rule_message(kind: u16, priority: u32) -> Vec<u8> {
            let mut msg = Vec::new();
            msg.extend(44u32.to_ne_bytes());
            msg.extend(kind.to_ne_bytes());
            msg.extend([0; 10]);
            msg.extend([2, 0, 0, 0, 254, 0, 0, 1, 0, 0, 0, 0]);
            for (name, value) in [(15u16, 254), (6, priority)] {
                msg.extend(8u16.to_ne_bytes());
                msg.extend(name.to_ne_bytes());
                msg.extend(value.to_ne_bytes());
            }
            msg
        }

        // Go v1.106.8 wgengine/router/osrouter/router_linux.go:350-354.
        #[test]
        fn a_deleted_rule_is_ours_by_its_priority() {
            const NEW: u16 = 32;
            const DEL: u16 = 33;
            for ours in [5200, 5210, 5270, 5299] {
                assert!(is_deleted_rule(&rule_message(DEL, ours)), "{ours}");
                assert!(!is_deleted_rule(&rule_message(NEW, ours)), "{ours}");
            }
            for other in [0, 5199, 5300, 32766] {
                assert!(!is_deleted_rule(&rule_message(DEL, other)), "{other}");
            }
            // One datagram can hold more messages, and ours can be the last one.
            let two = [rule_message(DEL, 100), rule_message(DEL, 5230)].concat();
            assert!(is_deleted_rule(&two));
            // Cut off anywhere, it must neither count nor loop.
            let msg = rule_message(DEL, 5210);
            for len in 0..msg.len() {
                assert!(!is_deleted_rule(&msg[..len]), "{len}");
            }
            assert!(!is_deleted_rule(&[0; 64]));
        }

        #[test]
        fn getifaddrs_prefix_uses_network_byte_order_and_compact_masks() {
            // SAFETY: sockaddr_in contains only integers and byte arrays.
            let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            addr.sin_family = libc::AF_INET as _;
            addr.sin_addr.s_addr = u32::from_ne_bytes([192, 0, 2, 1]);
            let mut mask = addr;
            mask.sin_addr.s_addr = u32::from_ne_bytes([255, 255, 255, 0]);
            #[cfg(target_os = "macos")]
            {
                addr.sin_len = size_of::<libc::sockaddr_in>() as u8;
                mask.sin_len = 7;
            }
            // SAFETY: addr and mask are matching, live AF_INET structures.
            let got = unsafe { prefix((&raw const addr).cast(), (&raw const mask).cast()) };
            assert_eq!(got, Some(("192.0.2.1".parse().unwrap(), 24)));
        }

        #[test]
        fn linux_default_rows() {
            assert_eq!(
                route_row("eth0 00000000 00000000 0001 0 0 20 00000000", false),
                Some((20, "eth0"))
            );
            for line in [
                "",
                "short row",
                "tailscale0 00000000 0 0003 0 0 1 00000000",
                "eth0 00000000 0 0003 0 0 1 00ffffff",
            ] {
                assert_eq!(route_row(line, false), None);
            }
            let v6 = "00000000000000000000000000000000 00 0 00 0 000000ff 0 0 00000003 eth1";
            assert_eq!(route_row(v6, true), Some((255, "eth1")));
            assert_eq!(route_row(&v6.replace("00000003", "00200200"), true), None);
            // A source-specific ::/0 (source prefix length 0x40) is not the general default.
            let sourced = "00000000000000000000000000000000 00 20010db8000000000000000000000000 40 \
                           0 00000001 0 0 00000003 eth2";
            assert_eq!(route_row(sourced, true), None);
            let table = format!("{sourced}\n{v6}\n");
            assert_eq!(
                best_default(table.as_bytes(), true).unwrap().as_deref(),
                Some("eth1")
            );
        }

        #[test]
        fn non_utf8_interface_names_do_not_fail_the_route_scan() {
            let table: &[u8] = b"Iface Destination Gateway Flags RefCnt Use Metric Mask\n\
                eth0 00000000 0100A8C0 0003 0 0 100 00000000\n\
                \xffbad 0000A8C0 00000000 0001 0 0 0 00FFFFFF\n";
            assert_eq!(best_default(table, false).unwrap().as_deref(), Some("eth0"));
            // A non-UTF-8 default keeps the lossy name the getifaddrs snapshot records.
            let table: &[u8] = b"w\xfflan0 00000000 0100A8C0 0003 0 0 5 00000000\n";
            let lossy = c"w\xfflan0".to_string_lossy().into_owned();
            assert_eq!(best_default(table, false).unwrap(), Some(lossy));
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn darwin_default_and_noise() {
            assert!(!interesting(&[4, 0, 5, 7])); // RTM_MISS
            assert!(!interesting(&[4, 0, 5, 4])); // RTM_GET, the lookups of ts_netns
            assert!(!interesting(&[1]));
            assert!(interesting(&[4, 0, 5, 0xc])); // RTM_NEWADDR
            let hdr = size_of::<libc::rt_msghdr2>();
            let mut msg = vec![0; hdr + 36];
            let len = msg.len() as u16;
            msg[..2].copy_from_slice(&len.to_ne_bytes());
            msg[2..6].copy_from_slice(&[5, 0x14, 4, 0]);
            msg[8..12].copy_from_slice(&3u32.to_ne_bytes());
            msg[12..16].copy_from_slice(&7u32.to_ne_bytes());
            msg[hdr..hdr + 2].copy_from_slice(&[16, 2]);
            msg[hdr + 16..hdr + 18].copy_from_slice(&[16, 2]);
            assert_eq!(route_index(&msg).unwrap(), Some(4));
            msg[8..12].copy_from_slice(&0x1000003u32.to_ne_bytes());
            assert_eq!(route_index(&msg).unwrap(), None);
            assert!(route_index(&msg[..hdr]).is_err());
        }
    }
}

#[cfg(windows)]
mod system {
    use std::{future::Future, io};

    use tokio::sync::mpsc;
    use ts_netmon::NetworkState;

    pub(super) fn subscribe(
        tx: mpsc::Sender<()>,
    ) -> io::Result<impl Future<Output = io::Result<()>>> {
        ts_netmon::windows::subscribe(tx)
    }

    pub(super) async fn snapshot() -> io::Result<NetworkState> {
        ts_netmon::windows::snapshot().await
    }
}

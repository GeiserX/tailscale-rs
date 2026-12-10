//! What the crate's benches reach inside the crate (feature `bench-hooks`).
//!
//! The feature is off by default. Only this crate's own dev-dependency on itself turns it on, so
//! the benches build in every lane that builds them, and no crate that depends on this one compiles
//! this module unless it asks for the feature. Hidden and unstable: none of this is API.
//!
//! Every bench touch point lives here, so when the way a map reaches the peer tracker changes, this
//! module is the one place to re-point.

use std::sync::Arc;

use kameo::{
    actor::{ActorRef, Spawn as _},
    message::{Context, Message},
};
use kameo_actors::message_bus::Unregister;
use tokio::sync::watch;
use ts_control::{FoldedMap, SessionOpen};

use crate::{Env, compat::LegacyProjection, env::ForwarderConfig, peer_tracker::PeerTracker};

/// A peer tracker on a bus of its own, fed folded maps the way the control runner feeds it.
///
/// The tracker is spawned with the arguments `Runtime::spawn` gives it: a Tailnet-Lock authority
/// cell, an empty control-clock cell and the initial epoch. Nothing else subscribes to the bus, so
/// only the tracker installs the updates.
pub struct PeerTrackerRig {
    env: Env,
    tracker: ActorRef<PeerTracker>,
    projection: LegacyProjection,
    _authority: watch::Sender<Option<Arc<ts_tka::Authority>>>,
    _control_time: watch::Sender<Option<ts_control::ControlTimeSample>>,
    _epoch: watch::Sender<ts_control::Epoch>,
}

impl PeerTrackerRig {
    /// Spawn the tracker. With `authority`, Tailnet Lock is on from the start, as for a node whose
    /// chain store held a verified chain at start-up.
    pub async fn spawn(authority: Option<ts_tka::Authority>) -> Self {
        let (shutdown_tx, shutdown) = watch::channel(false);
        // The tracker does not read the shutdown cell; the runtime's own tests drop its sender too.
        drop(shutdown_tx);
        let env = Env::new(
            ts_keys::NodeState::generate(),
            shutdown,
            ForwarderConfig::from_control_config(&ts_control::Config::default()),
        );
        let (authority_tx, authority) = watch::channel(authority.map(Arc::new));
        let (control_time_tx, control_time) = watch::channel(None);
        let (epoch_tx, epoch) = watch::channel(ts_control::Epoch::initial());
        let tracker = PeerTracker::spawn((env.clone(), authority, control_time, epoch));
        // The tracker subscribes in `on_start`; this answer comes after it.
        tracker
            .ask(Barrier)
            .await
            .expect("the peer tracker started");
        Self {
            env,
            tracker,
            projection: LegacyProjection::default(),
            _authority: authority_tx,
            _control_time: control_time_tx,
            _epoch: epoch_tx,
        }
    }

    /// Hand `map` to the tracker as the control runner hands it a map status that opened its
    /// session as `open`: project it onto a `StateUpdate` (a `Full` peer set for a session's first
    /// map, a `Rebuild` after that), publish that on the bus, and return once the tracker has
    /// installed it.
    ///
    /// The runner's other per-map work (self-node expiry, SSH policy, the lock status, DNS) is not
    /// done here, and the update carries no netmap-cache acknowledgement.
    pub async fn install_map(&mut self, open: SessionOpen, map: &FoldedMap) {
        let update = self.projection.project(open, map);
        self.env
            .publish(Arc::new(update))
            .await
            .expect("the bus is running");
        // The bus hands a published message to each subscriber's mailbox before it reads its next
        // message, so once it has answered this no-op the update is in the tracker's mailbox, and
        // the tracker answers the barrier only after it has handled the update.
        self.env
            .bus
            .ask(Unregister::<Barrier>::new(self.tracker.id()))
            .await
            .expect("the bus is running");
        self.tracker
            .ask(Barrier)
            .await
            .expect("the peer tracker is running");
    }

    /// The tracker, for its public queries (`AllPeers`, `PeerByStableId`).
    pub fn tracker(&self) -> &ActorRef<PeerTracker> {
        &self.tracker
    }
}

/// A message the tracker answers with nothing, once it has handled every message queued before it.
#[derive(Clone, Copy)]
struct Barrier;

impl Message<Barrier> for PeerTracker {
    type Reply = ();

    async fn handle(&mut self, _: Barrier, _: &mut Context<Self, Self::Reply>) {}
}

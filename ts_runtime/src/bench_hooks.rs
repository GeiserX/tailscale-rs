//! What the crate's benches reach inside the crate (feature `bench-hooks`).
//!
//! The feature is off by default. Only this crate's own dev-dependency on itself turns it on, so
//! the benches build in every lane that builds them, and no crate that depends on this one compiles
//! this module unless it asks for the feature (`cargo run -p checks` fails if a normal dependency
//! does). Hidden and unstable: none of this is API.
//!
//! Every bench touch point lives here, so when the way a map reaches the peer tracker changes, this
//! module is the one place to re-point.

use std::sync::Arc;

use kameo::actor::{ActorRef, Spawn as _};
use tokio::sync::watch;
use ts_control::{FoldedMap, SessionOpen};

use crate::{Env, compat::LegacyProjection, env::ForwarderConfig, peer_tracker::PeerTracker};

/// A peer tracker fed folded maps the way the control runner feeds it.
///
/// The tracker is spawned with the arguments `Runtime::spawn` gives it: a Tailnet-Lock authority
/// cell, an empty control-clock cell and the initial epoch. Its bus has no other subscriber, so
/// only the tracker's own work is measured, not the dataplane's, MagicDNS's or the route
/// updater's.
pub struct PeerTrackerRig {
    tracker: ActorRef<PeerTracker>,
    projection: LegacyProjection,
    _env: Env,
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
        Self {
            tracker,
            projection: LegacyProjection::default(),
            _env: env,
            _authority: authority_tx,
            _control_time: control_time_tx,
            _epoch: epoch_tx,
        }
    }

    /// Hand `map` to the tracker as the control runner hands it a map status that opened its
    /// session as `open`: build the pair the runner publishes (the legacy `StateUpdate`, a `Full`
    /// peer set for a session's first map and a `Rebuild` after that, and the `Install` that
    /// carries the map), and return once the tracker has installed the map.
    ///
    /// This repeats the runner's `MapChange::Rebuild` arm (`ControlRunner`'s `Status` handler in
    /// `control_runner.rs`). When the runner hands the tracker maps another way, change this too,
    /// or the bench keeps timing the old path. The `Install` goes to the tracker with an `ask`, the
    /// same handler the runner's bus publish reaches. The runner's other per-map work (self-node
    /// expiry, SSH policy, the lock status, DNS, the two bus sends) is not done here, and the map
    /// carries no netmap-cache acknowledgement.
    pub async fn install_map(&mut self, open: SessionOpen, map: &FoldedMap) {
        let (_update, install) = crate::control_runner::map_messages(
            &mut self.projection,
            open,
            Arc::new(map.clone()),
            None,
            ts_control::Epoch::initial(),
        );
        self.tracker
            .ask(install)
            .await
            .expect("the peer tracker is running");
    }

    /// The tracker, for its public queries (`AllPeers`, `PeerByStableId`).
    pub fn tracker(&self) -> &ActorRef<PeerTracker> {
        &self.tracker
    }
}

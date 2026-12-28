//! The runtime's node key after a re-auth: which key control RPCs use, and when the engine (disco,
//! DERP, the tunnel) switches to it.
//!
//! Go stores `Persist` from each status (`SetControlClientStatus`), and `authReconfig` hands the
//! engine `Persist.PrivateNodeKey` only when its public half is the netmap's node key
//! (`ipn/ipnlocal/local.go:6486-6489`). The engine then sets magicsock, and with it DERP, before
//! wireguard (`wgengine/userspace.go:888-899`).

use std::sync::Arc;

use kameo::actor::ActorRef;
use tokio::sync::watch;
use ts_control::Persist;
use ts_keys::{NodeKeyPair, NodePublicKey, NodeState, PersistState};

use ts_magicsock::MagicSock;

use crate::{dataplane::DataplaneActor, multiderp::Multiderp};

/// The keys the runner uses, and the node key the engine runs under.
#[derive(Clone)]
pub(crate) struct KeyHandoff {
    /// The keys control RPCs use: the latest `Persist`'s node key over the start-up keys.
    keys: Arc<NodeState>,
    /// The latest `Persist`'s key pair, shared, the one key the engine may be handed.
    pair: Arc<NodeKeyPair>,
    /// The node key the magicsock cell, every DERP region and the tunnel all hold.
    applied: NodePublicKey,
    /// The underlay socket whose disco and relay pings carry the node key, held directly so the
    /// handoff never waits in the direct manager's mailbox. `None` when the bind failed at start-up.
    sock: Option<Arc<MagicSock>>,
    derp: ActorRef<Multiderp>,
    dataplane: ActorRef<DataplaneActor>,
    /// Where an adopted identity is published for the embedder to commit. Runner-owned, so it
    /// closes with the runner and a receiver still reads the last value sent.
    key_tx: watch::Sender<PersistState>,
    /// The handoff steps taken, in order, for a test.
    #[cfg(test)]
    pub(crate) steps: Arc<std::sync::Mutex<Vec<&'static str>>>,
}

impl KeyHandoff {
    pub(crate) fn new(
        keys: Arc<NodeState>,
        sock: Option<Arc<MagicSock>>,
        derp: ActorRef<Multiderp>,
        dataplane: ActorRef<DataplaneActor>,
        key_tx: watch::Sender<PersistState>,
    ) -> Self {
        Self {
            applied: keys.node_keys.public,
            pair: Arc::new(keys.node_keys.clone()),
            keys,
            sock,
            derp,
            dataplane,
            key_tx,
            #[cfg(test)]
            steps: Default::default(),
        }
    }

    /// The keys control RPCs use now.
    pub(crate) fn keys(&self) -> &Arc<NodeState> {
        &self.keys
    }

    /// Take the node key a status's `Persist` names for control RPCs, as Go stores `Persist` before
    /// anything else of the status runs. The rotation anchor follows the client's, which clears it
    /// once control accepts the key, so a `Persist` that only clears the anchor is taken too.
    ///
    /// A change is also published on the key-state watch, where Go calls `SetPrefs` (`local.go:2039-2043`,
    /// `:2083`), and never waits on whoever commits it. The machine, network-lock and ACME keys are
    /// those of the boot state.
    pub(crate) fn adopt(&mut self, persist: Option<&Persist>) {
        let Some(persist) = persist.filter(|p| {
            p.node_key() != self.keys.node_keys.public || p.old_node_key != self.keys.old_node_key
        }) else {
            return;
        };
        let mut keys = (*self.keys).clone();
        keys.node_keys = (**persist.private()).clone();
        keys.old_node_key = persist.old_node_key;
        self.keys = Arc::new(keys);
        self.pair = persist.private().clone();
        self.key_tx.send_replace(PersistState::from(&*self.keys));
    }

    /// Record a locally force-disabled Tailnet Lock state ID (`"<id1>:<id2>"`) on the node's
    /// persisted state and publish it on `key_tx` so embedders commit it to disk (Go
    /// `TailnetLockForceLocalDisable`, `ipn/ipnlocal/tailnet-lock.go:820-828`).
    pub(crate) fn disallow_tka_state_id(&mut self, state_id: String) {
        if self.keys.disallowed_tka_state_ids.contains(&state_id) {
            return;
        }
        let mut keys = (*self.keys).clone();
        keys.disallowed_tka_state_ids.push(state_id);
        self.keys = Arc::new(keys);
        self.key_tx.send_replace(PersistState::from(&*self.keys));
    }

    /// Hand the engine the latest `Persist` key right after the bus took a map whose own self node
    /// key (the folded map's) is that key, if the engine is not on it yet. This is Go's
    /// `authReconfig` rule (`ipn/ipnlocal/local.go:6486-6489`): the engine key is the current
    /// `Persist.PrivateNodeKey`, used only when its public half is the netmap's node key. A failed
    /// handoff records nothing, so the next such map retries it.
    pub(crate) async fn apply(&mut self, self_key: Option<NodePublicKey>) {
        if self_key == Some(self.pair.public) && self.pair.public != self.applied {
            let keys = self.pair.clone();
            self.hand_off(&keys).await;
        }
    }

    /// Go's order (`userspace.go:888-899`): magicsock, DERP, then the tunnel. The magicsock step
    /// writes the socket's key cell and cannot fail. A failed later step stops the handoff and the
    /// key stays unapplied, so the next map retries all three.
    async fn hand_off(&mut self, keys: &Arc<NodeKeyPair>) {
        self.step("magicsock");
        let key = keys.public;
        if let Some(sock) = &self.sock {
            sock.set_node_key(key);
        }
        self.step("derp");
        let set = crate::multiderp::SetNodeKey { keys: keys.clone() };
        if let Err(e) = self.derp.ask(set).await {
            tracing::warn!(error = %e, "node-key handoff: the DERP step failed");
            return;
        }
        self.step("tunnel");
        let set = crate::dataplane::SetPrivateKey { keys: keys.clone() };
        if let Err(e) = self.dataplane.ask(set).await {
            tracing::warn!(error = %e, "node-key handoff: the tunnel step failed");
            return;
        }
        self.applied = key;
    }

    fn step(&self, _step: &'static str) {
        #[cfg(test)]
        self.steps.lock().unwrap().push(_step);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use core::time::Duration;

    use kameo::actor::Spawn as _;
    use tokio::sync::watch;
    use ts_bart::RoutingTable as _;
    use ts_transport::PeerId;

    use super::*;
    use crate::{
        dataplane::test_support::TunnelKey,
        direct::DirectManager,
        multiderp::test_support::{RegionKey, derp_update},
    };

    /// The real dataplane, DERP and direct actors the handoff drives, on the start-up key.
    pub(crate) struct Stack {
        pub(crate) startup: NodePublicKey,
        pub(crate) handoff: KeyHandoff,
        pub(crate) dataplane: ActorRef<DataplaneActor>,
        pub(crate) multiderp: ActorRef<Multiderp>,
        pub(crate) direct: ActorRef<DirectManager>,
        /// The bus and the start-up keys every actor here was spawned with.
        pub(crate) env: crate::Env,
        sock: Arc<MagicSock>,
        /// The key-state cell the handoff publishes to; the sender is also what a runner gets.
        pub(crate) key_tx: watch::Sender<PersistState>,
        pub(crate) key_rx: watch::Receiver<PersistState>,
        _home: watch::Sender<Option<ts_derp::RegionId>>,
        /// Kept so the DERP region workers stay up instead of taking the shutdown branch.
        _shutdown: watch::Sender<bool>,
    }

    impl Stack {
        /// Regions 7 (live) and 8 (withdrawn) exist.
        pub(crate) async fn start() -> Self {
            let (mut env, shutdown) = crate::peer_tracker::tka_tests::test_env_with_shutdown();
            // A throwaway ACME account key, so a publication that dropped it would show.
            let mut keys = (*env.keys).clone();
            keys.acme_account_key = Some(vec![7u8; 32].into());
            env.keys = Arc::new(keys);
            let dataplane = DataplaneActor::spawn(env.clone());
            let (home, home_rx) = watch::channel(None);
            let multiderp = Multiderp::spawn((env.clone(), dataplane.clone(), home_rx));
            let direct = DirectManager::spawn((env.clone(), dataplane.clone(), multiderp.clone()));
            multiderp.tell(derp_update(&[7, 8])).await.unwrap();
            multiderp.tell(derp_update(&[7])).await.unwrap();
            let sock = direct.ask(crate::direct::SockHandle).await.unwrap();
            let (key_tx, key_rx) = watch::channel(PersistState::from(&*env.keys));
            let stack = Self {
                startup: env.keys.node_keys.public,
                handoff: KeyHandoff::new(
                    env.keys.clone(),
                    sock.clone(),
                    multiderp.clone(),
                    dataplane.clone(),
                    key_tx.clone(),
                ),
                dataplane,
                multiderp,
                direct,
                env,
                sock: sock.expect("the underlay bound"),
                key_tx,
                key_rx,
                _home: home,
                _shutdown: shutdown,
            };
            assert_eq!(stack.engine_keys().await, [stack.startup; 4]);
            stack
        }

        /// The key the magicsock cell, region 7, region 8 (withdrawn) and the tunnel hold.
        pub(crate) async fn engine_keys(&self) -> [NodePublicKey; 4] {
            let region = async |id| {
                let key = self.multiderp.ask(RegionKey(ts_derp::RegionId(id))).await;
                key.unwrap().expect("the region exists")
            };
            [
                self.sock.node_key(),
                region(7.try_into().unwrap()).await,
                region(8.try_into().unwrap()).await,
                self.dataplane.ask(TunnelKey).await.unwrap().unwrap(),
            ]
        }

        pub(crate) fn steps(&self) -> Vec<&'static str> {
            self.handoff.steps.lock().unwrap().clone()
        }

        /// One map: its `Persist` adopted first, then, if the bus `took` the map, its self key
        /// applied. Returns the RPC keys the map's frame sees.
        async fn map(
            &mut self,
            persist: Option<&Persist>,
            self_key: Option<NodePublicKey>,
            took: bool,
        ) -> NodePublicKey {
            self.handoff.adopt(persist);
            let seen = self.handoff.keys().node_keys.public;
            self.handoff.apply(self_key.filter(|_| took)).await;
            seen
        }
    }

    pub(crate) fn persist(pair: &Arc<NodeKeyPair>) -> Persist {
        Persist::new(pair.clone(), None)
    }

    /// The whole life of one rotation: before the register's map nothing changes; a map that still
    /// names the old self key moves only the RPC keys; the matching map moves magicsock, then DERP
    /// (live and withdrawn regions), then the tunnel; a repeat of it asks nothing.
    #[tokio::test]
    async fn a_rotation_reaches_the_engine_with_the_map_that_carries_it() {
        let mut stack = Stack::start().await;
        let old = stack.startup;
        let new = Arc::new(NodeKeyPair::new());

        // An auth status carries no `Persist`, and its maps are withheld: no frame runs.
        stack.handoff.adopt(None);
        assert_eq!(stack.handoff.keys().node_keys.public, old);
        assert_eq!(stack.engine_keys().await, [old; 4]);

        // The map with the old self node and `Persist = K`: the frame already sees K for its RPCs.
        let seen = stack.map(Some(&persist(&new)), Some(old), true).await;
        assert_eq!(seen, new.public, "the RPC keys switch before the frame");
        assert_eq!(stack.handoff.keys().node_keys.public, new.public);
        assert_eq!(stack.engine_keys().await, [old; 4], "the engine waits");
        assert!(stack.steps().is_empty());

        // A map that was not handed on runs no handoff either.
        stack
            .map(Some(&persist(&new)), Some(new.public), false)
            .await;
        assert!(stack.steps().is_empty(), "a failed publish");
        assert_eq!(stack.engine_keys().await, [old; 4]);

        // The matching map.
        stack
            .map(Some(&persist(&new)), Some(new.public), true)
            .await;
        assert_eq!(stack.steps(), ["magicsock", "derp", "tunnel"], "Go's order");
        assert_eq!(stack.engine_keys().await, [new.public; 4]);

        // The same map again: one compare, no ask.
        stack
            .map(Some(&persist(&new)), Some(new.public), true)
            .await;
        assert_eq!(stack.steps().len(), 3, "no second handoff");
    }

    /// A stopped DERP actor fails step 2: the tunnel stays on the old key, `K` is not recorded,
    /// and the next map retries from step 1.
    #[tokio::test]
    async fn a_stopped_derp_step_leaves_the_tunnel_on_the_old_key_and_the_next_map_retries() {
        let mut stack = Stack::start().await;
        let old = stack.startup;
        let new = Arc::new(NodeKeyPair::new());
        stack.multiderp.stop_gracefully().await.unwrap();
        stack.multiderp.wait_for_shutdown().await;

        stack
            .map(Some(&persist(&new)), Some(new.public), true)
            .await;
        assert_eq!(stack.steps(), ["magicsock", "derp"], "no tunnel step");
        assert_eq!(stack.sock.node_key(), new.public, "step 1 ran");
        assert_eq!(
            stack.dataplane.ask(TunnelKey).await.unwrap().unwrap(),
            old,
            "the tunnel keeps the old key"
        );
        assert_eq!(stack.handoff.applied, old, "K is not recorded");

        stack
            .map(Some(&persist(&new)), Some(new.public), true)
            .await;
        assert_eq!(
            stack.steps(),
            ["magicsock", "derp", "magicsock", "derp"],
            "the next map retries the whole handoff"
        );
    }

    /// The tunnel step failing is not recorded either; a later map retries it.
    #[tokio::test]
    async fn a_failed_tunnel_step_is_not_recorded() {
        let mut stack = Stack::start().await;
        let new = Arc::new(NodeKeyPair::new());
        stack.dataplane.stop_gracefully().await.unwrap();
        stack.dataplane.wait_for_shutdown().await;

        stack
            .map(Some(&persist(&new)), Some(new.public), true)
            .await;
        assert_eq!(stack.steps(), ["magicsock", "derp", "tunnel"]);
        assert_eq!(stack.handoff.applied, stack.startup, "K is not recorded");
        stack
            .map(Some(&persist(&new)), Some(new.public), true)
            .await;
        assert_eq!(stack.steps().len(), 6, "retried");
    }

    /// The magicsock step does not wait in the direct manager's mailbox. A STUN sweep that waits
    /// there for a socket after a failed rebind holds every later direct message behind it; the
    /// control runner awaits the handoff, so a mailbox step would stall every later status too.
    /// With the direct manager parked, the whole handoff still completes.
    #[tokio::test]
    async fn a_busy_direct_manager_does_not_hold_up_the_handoff() {
        let mut stack = Stack::start().await;
        let new = Arc::new(NodeKeyPair::new());
        let (unpark, parked) = tokio::sync::oneshot::channel();
        stack
            .direct
            .tell(crate::direct::test_support::Park(parked))
            .await
            .unwrap();

        tokio::time::timeout(
            Duration::from_secs(5),
            stack.map(Some(&persist(&new)), Some(new.public), true),
        )
        .await
        .expect("the handoff does not wait for the direct manager");
        assert_eq!(stack.steps(), ["magicsock", "derp", "tunnel"]);
        assert_eq!(stack.sock.node_key(), new.public);
        assert_eq!(stack.handoff.applied, new.public);
        unpark.send(()).unwrap();
        assert_eq!(stack.engine_keys().await, [new.public; 4]);
    }

    /// A map whose self key is not the `Persist` key (stale, or out of order) changes no engine key.
    #[tokio::test]
    async fn a_map_that_does_not_carry_the_persist_key_changes_no_engine_key() {
        let mut stack = Stack::start().await;
        let new = Arc::new(NodeKeyPair::new());
        let other = NodeKeyPair::new().public;
        stack.map(Some(&persist(&new)), Some(other), true).await;
        stack.map(Some(&persist(&new)), None, true).await;
        assert!(stack.steps().is_empty());
        assert_eq!(stack.engine_keys().await, [stack.startup; 4]);
    }

    /// `Persist` carries a private key that neither its `Debug` nor a `Status`'s prints, and
    /// compares by public key. The messages are fixed: a failure never prints the value.
    #[test]
    fn persist_redacts_its_private_half() {
        let pair = Arc::new(NodeKeyPair::new());
        let secret = pair.private.to_string();
        let persist = Persist::new(pair.clone(), None);
        let shown = format!("{persist:?}");
        assert!(
            shown.contains("redacted"),
            "Persist's Debug names no redaction"
        );
        assert!(
            !shown.contains(&secret),
            "Persist's Debug prints the private key"
        );
        let status = ts_control::Status {
            source: ts_control::StatusSource::Client,
            epoch: ts_control::Epoch::initial(),
            auth: None,
            err: None,
            logged_in: true,
            auth_cant_continue: false,
            in_map_poll: true,
            map: None,
            persist: Some(persist.clone()),
        };
        let shown = format!("{status:?}");
        assert!(
            shown.contains("redacted"),
            "Status's Debug names no redaction"
        );
        assert!(
            !shown.contains(&secret),
            "Status's Debug prints the private key"
        );
        let again = Persist::new(Arc::new((*pair).clone()), None);
        assert_eq!(persist, again);
        assert_ne!(persist, Persist::new(Arc::new(NodeKeyPair::new()), None));
    }

    /// A status carrying a map whose self node is `self_key`, as the control client sends it.
    pub(crate) fn map_status(
        persist: Option<&Persist>,
        self_node: &Arc<ts_control::Node>,
    ) -> ts_control::Status {
        let folded = ts_control::FoldedMap {
            self_node: Some(self_node.clone()),
            ..Default::default()
        };
        ts_control::Status {
            source: ts_control::StatusSource::Client,
            epoch: ts_control::Epoch::initial(),
            auth: None,
            err: None,
            logged_in: true,
            auth_cant_continue: false,
            in_map_poll: true,
            map: Some(ts_control::MapUpdate {
                cursor: Default::default(),
                change: ts_control::MapChange::Rebuild {
                    open: ts_control::SessionOpen::Continuing,
                    map: Arc::new(folded),
                },
                cache_ack: None,
            }),
            persist: persist.cloned(),
        }
    }

    /// The runner's status path, on real `Status` values: the `Persist` is adopted for RPCs first,
    /// and a map carries its own folded self key, even when the projected update omits the self
    /// node. The engine takes the `Persist` key only after a map whose self key is that key.
    #[tokio::test]
    async fn a_status_map_carries_the_self_key_of_its_own_map() {
        use crate::control_runner::status_map;

        let mut stack = Stack::start().await;
        let old = stack.startup;
        let new = Arc::new(NodeKeyPair::new());
        let other = Arc::new(NodeKeyPair::new());
        let node_of = |pair: &Arc<NodeKeyPair>| {
            Arc::new(crate::peer_tracker::tka_tests::peer_node(
                "self",
                pair.public.to_bytes(),
                Vec::new(),
            ))
        };
        let node = node_of(&new);
        let mut legacy = crate::compat::LegacyProjection::default();

        // An auth success has no map and no `Persist`: nothing is offered and no key changes.
        let mut auth = map_status(None, &node);
        auth.map = None;
        auth.auth = Some(ts_control::AuthOutcome {
            login_gen: ts_control::LoginGen::next(),
            kind: ts_control::AuthKind::Succeeded,
        });
        assert!(
            status_map(
                &mut stack.handoff,
                &mut legacy,
                ts_control::Epoch::initial(),
                auth,
            )
            .is_none()
        );
        assert_eq!(stack.handoff.keys().node_keys.public, old);

        // The map that carries K: RPC keys are K, and the map's self key is K, with the self node
        // projected.
        let m = status_map(
            &mut stack.handoff,
            &mut legacy,
            ts_control::Epoch::initial(),
            map_status(Some(&persist(&new)), &node),
        )
        .unwrap();
        assert_eq!(stack.handoff.keys().node_keys.public, new.public);
        assert_eq!(m.self_key, Some(new.public));
        assert!(m.update.node.is_some());

        // The same self node again: the projected update omits it, and the self key is still K.
        let m = status_map(
            &mut stack.handoff,
            &mut legacy,
            ts_control::Epoch::initial(),
            map_status(Some(&persist(&new)), &node),
        )
        .unwrap();
        assert!(
            m.update.node.is_none(),
            "a continuing map omits the self node"
        );
        assert_eq!(m.self_key, Some(new.public));

        // A map whose self key is not its `Persist` key: RPCs follow `Persist`, and the engine,
        // handed that map, takes nothing.
        let m = status_map(
            &mut stack.handoff,
            &mut legacy,
            ts_control::Epoch::initial(),
            map_status(Some(&persist(&other)), &node),
        )
        .unwrap();
        assert_eq!(stack.handoff.keys().node_keys.public, other.public);
        stack.handoff.apply(m.self_key).await;
        assert!(stack.steps().is_empty(), "a mismatch changes no engine key");
        assert_eq!(stack.engine_keys().await, [old; 4]);
    }

    /// The rotation anchor follows the client's, a `Persist` that only clears it included.
    #[tokio::test]
    async fn the_anchor_follows_a_persist_that_only_clears_it() {
        let mut stack = Stack::start().await;
        let new = Arc::new(NodeKeyPair::new());
        let old = stack.startup;
        stack
            .handoff
            .adopt(Some(&Persist::new(new.clone(), Some(old))));
        assert_eq!(stack.handoff.keys().old_node_key, Some(old));
        stack.handoff.adopt(Some(&Persist::new(new.clone(), None)));
        assert_eq!(
            stack.handoff.keys().old_node_key,
            None,
            "the anchor is cleared"
        );
        assert_eq!(stack.handoff.keys().node_keys.public, new.public);
    }

    /// The published identity with `node` and `old` as its node key and anchor, and every other key
    /// the start-up one: compared as serialized (a private key has no equality).
    fn is_boot_state_with(
        stack: &Stack,
        got: &PersistState,
        node: &Arc<NodeKeyPair>,
        old: Option<NodePublicKey>,
    ) -> bool {
        let mut want = PersistState::from(&*stack.env.keys);
        want.node_key = node.private.clone();
        want.old_node_key = old;
        assert!(
            want.acme_account_key.is_some(),
            "the fixture seeds an ACME key"
        );
        serde_json::to_vec(got).unwrap() == serde_json::to_vec(&want).unwrap()
    }

    /// A `Persist` equal to the current keys, or no `Persist`, publishes nothing.
    #[tokio::test]
    async fn an_unchanged_persist_publishes_nothing() {
        let mut stack = Stack::start().await;
        let boot = Arc::new(stack.env.keys.node_keys.clone());
        stack.handoff.adopt(None);
        stack.handoff.adopt(Some(&persist(&boot)));
        assert!(!stack.key_rx.has_changed().unwrap());
    }

    /// A rotation is published with the new node key, the anchor the `Persist` carries
    /// and the start-up machine, network-lock and ACME keys; so is the same key with the anchor
    /// cleared, and a repeat of either publishes nothing more.
    #[tokio::test]
    async fn an_adopted_rotation_is_published_and_the_anchor_clear_follows() {
        let mut stack = Stack::start().await;
        let old = stack.startup;
        let new = Arc::new(NodeKeyPair::new());
        let state = |stack: &mut Stack| stack.key_rx.borrow_and_update().clone();

        stack
            .handoff
            .adopt(Some(&Persist::new(new.clone(), Some(old))));
        assert!(stack.key_rx.has_changed().unwrap());
        let got = state(&mut stack);
        assert!(is_boot_state_with(&stack, &got, &new, Some(old)));

        stack
            .handoff
            .adopt(Some(&Persist::new(new.clone(), Some(old))));
        assert!(!stack.key_rx.has_changed().unwrap(), "a repeat");

        stack.handoff.adopt(Some(&persist(&new)));
        assert!(stack.key_rx.has_changed().unwrap(), "the anchor clear");
        let got = state(&mut stack);
        assert!(is_boot_state_with(&stack, &got, &new, None));
    }

    /// The packet filter that accepts everything, so the tunnel is all that can stop a packet.
    pub(crate) struct AllowAll;

    impl ts_packetfilter::Filter for AllowAll {
        fn match_for(
            &self,
            _: &ts_packetfilter::PacketInfo,
            _: ts_packetfilter::filter::CapIter,
        ) -> Option<&str> {
            Some("allow-all")
        }
    }

    /// An IPv4 UDP datagram from `src` to `dst` carrying `payload`.
    pub(crate) fn udp(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> ts_packet::PacketMut {
        let total = 28 + payload.len();
        let mut ip = vec![
            0x45,
            0,
            (total >> 8) as u8,
            total as u8,
            0,
            0,
            0,
            0,
            64,
            17,
            0,
            0,
        ];
        ip.extend([src, dst].concat());
        let sum = ip.chunks(2).fold(0u32, |sum, w| {
            sum + u32::from(u16::from_be_bytes([w[0], w[1]]))
        });
        let sum = !(((sum & 0xffff) + (sum >> 16)) as u16);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
        let udp_len = 8 + payload.len();
        ip.extend([
            0x30,
            0x39,
            0x30,
            0x3a,
            (udp_len >> 8) as u8,
            udp_len as u8,
            0,
            0,
        ]);
        ip.extend(payload);
        ts_packet::PacketMut::from(ip)
    }

    /// One node's tunnel on loopback: a dataplane actor with an overlay transport to inject and
    /// read IP packets, and an underlay transport pumped through a loopback UDP socket, which stands
    /// in for the direct path.
    struct Node {
        dataplane: ActorRef<DataplaneActor>,
        overlay: crate::dataplane::OverlayToDataplane,
        received: crate::dataplane::OverlayFromDataplane,
        udp: Arc<tokio::net::UdpSocket>,
        underlay: ts_transport::UnderlayTransportId,
        overlay_id: ts_transport::OverlayTransportId,
        /// The tunnel peer inbound datagrams are attributed to.
        remote: Arc<std::sync::atomic::AtomicU32>,
        /// The datagrams the pump has taken off the socket.
        inbound: Arc<std::sync::atomic::AtomicUsize>,
        pending: Option<(
            crate::dataplane::UnderlayFromDataplane,
            crate::dataplane::UnderlayToDataplane,
        )>,
        pumps: Vec<tokio::task::JoinHandle<()>>,
    }

    impl Node {
        async fn new(dataplane: ActorRef<DataplaneActor>) -> Self {
            let (overlay_id, overlay, received) = dataplane
                .ask(crate::dataplane::NewOverlayTransport)
                .await
                .unwrap();
            let (underlay, up, down) = dataplane
                .ask(crate::dataplane::NewUnderlayTransport)
                .await
                .unwrap();
            Self {
                dataplane,
                overlay,
                received,
                udp: Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap()),
                underlay,
                overlay_id,
                remote: Default::default(),
                inbound: Default::default(),
                pending: Some((up, down)),
                pumps: vec![],
            }
        }

        /// Carry the underlay transport to and from the datagram socket of `other`.
        fn connect(&mut self, other: std::net::SocketAddr) {
            let (mut up, down) = self.pending.take().unwrap();
            let udp = self.udp.clone();
            self.pumps.push(tokio::spawn(async move {
                while let Some((_, packets)) = up.recv().await {
                    for packet in packets {
                        udp.send_to(packet.as_ref(), other).await.ok();
                    }
                }
            }));
            let (udp, remote) = (self.udp.clone(), self.remote.clone());
            let inbound = self.inbound.clone();
            self.pumps.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                while let Ok((n, _)) = udp.recv_from(&mut buf).await {
                    inbound.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let peer =
                        ts_transport::PeerId(remote.load(std::sync::atomic::Ordering::SeqCst));
                    down.send((peer, vec![ts_packet::PacketMut::from(&buf[..n])]))
                        .ok();
                }
            }));
        }

        /// Make `peer` (a tunnel peer holding `key`) this node's only peer, at tailnet address
        /// `100.64.0.<octet>`: its row, its routes and its source filter.
        async fn set_peer(
            &self,
            old: Option<PeerId>,
            db: &mut crate::peer_tracker::PeerDb,
            key: NodePublicKey,
            octet: u8,
        ) -> PeerId {
            let mut node =
                crate::peer_tracker::tka_tests::peer_node("peer", key.to_bytes(), vec![]);
            node.id = octet.into();
            self.set_row(old, db, &node, octet).await
        }

        /// [`set_peer`](Self::set_peer) with the whole row.
        async fn set_row(
            &self,
            old: Option<PeerId>,
            db: &mut crate::peer_tracker::PeerDb,
            node: &ts_control::Node,
            octet: u8,
        ) -> PeerId {
            let peer = db.upsert(node);
            let mut deletions = std::collections::HashSet::new();
            deletions.extend(old.filter(|old| *old != peer));
            let state = crate::peer_tracker::PeerState {
                deletions,
                upserts: [peer].into(),
                peers: Arc::new(db.clone()),
                silent_disco: false,
                withdrawn: false,
                self_key: None,
                map: None,
            };
            self.dataplane.ask(Arc::new(state)).await.unwrap();
            self.remote
                .store(peer.0, std::sync::atomic::Ordering::SeqCst);
            let prefix: ipnet::IpNet = format!("100.64.0.{octet}/32").parse().unwrap();
            let mut out = ts_bart::Table::default();
            out.insert(
                prefix,
                ts_overlay_router::outbound::RouteAction::Wireguard(peer),
            );
            let routes = crate::route_updater::PeerRoutesInner {
                underlay_routes: [(peer, self.underlay)].into(),
                derp_routes: Default::default(),
                udp_mirror_routes: Default::default(),
                overlay_out_routes: out,
            };
            let update = crate::route_updater::PeerRouteUpdate {
                inner: Arc::new(routes),
            };
            self.dataplane.ask(update).await.unwrap();
            let mut src = ts_bart::Table::default();
            src.insert(prefix, peer);
            self.dataplane
                .ask(crate::src_filter::SourceFilterState(
                    Arc::new(src),
                    Default::default(),
                ))
                .await
                .unwrap();
            peer
        }

        async fn accept_to(&self, octet: u8) {
            let mut table = ts_bart::Table::default();
            let own: ipnet::IpNet = format!("100.64.0.{octet}/32").parse().unwrap();
            table.insert(
                own,
                ts_overlay_router::inbound::RouteAction::ToOverlay(self.overlay_id),
            );
            let update = crate::route_updater::SelfRouteUpdate {
                overlay_in_routes: Arc::new(table),
                self_addrs: vec![own.addr()],
            };
            self.dataplane.ask(update).await.unwrap();
            let filter = crate::packetfilter::PacketFilterState(Arc::new(AllowAll));
            self.dataplane.ask(filter).await.unwrap();
        }

        async fn delivered(&mut self, wait: Duration) -> Option<Vec<u8>> {
            let batch = tokio::time::timeout(wait, self.received.recv())
                .await
                .ok()??;
            // The tunnel pads to a block; the datagrams carry no trailing zeros of their own.
            let mut payload = batch[0][28..].to_vec();
            while payload.last() == Some(&0) {
                payload.pop();
            }
            Some(payload)
        }
    }

    impl Drop for Node {
        fn drop(&mut self) {
            for pump in &self.pumps {
                pump.abort();
            }
        }
    }

    /// Go's `TestOneNodeUpAuth/up-with-force-reauth-and-auth-key`, on the tunnel: A re-authenticates
    /// under a new node key `K`, and B's map swaps A's row for `K`. Until A's engine takes `K`, A
    /// cannot answer B's handshake to `K`. After the handoff A, sending nothing, answers B's retried
    /// initiation to `K`, B's staged packet arrives on that session, and A's own follows.
    ///
    /// A is the real runtime stack (dataplane, DERP, direct manager, handoff); the direct path is a
    /// loopback datagram pump on the tunnel's underlay, since the production candidate filter keeps
    /// loopback endpoints out of the magicsock.
    #[tokio::test]
    async fn a_fresh_handshake_to_the_new_key_completes_after_the_handoff() {
        let mut a_stack = Stack::start().await;
        let b_env = crate::peer_tracker::tka_tests::test_env();
        let b_key = b_env.keys.node_keys.public;
        let a_old = a_stack.startup;
        let mut a = Node::new(a_stack.dataplane.clone()).await;
        let mut b = Node::new(DataplaneActor::spawn(b_env.clone())).await;
        a.connect(b.udp.local_addr().unwrap());
        b.connect(a.udp.local_addr().unwrap());
        let (mut a_db, mut b_db) = (Default::default(), Default::default());
        a.accept_to(1).await;
        b.accept_to(2).await;
        let a_peer = a.set_peer(None, &mut a_db, b_key, 2).await;
        let b_peer = b.set_peer(None, &mut b_db, a_old, 1).await;
        let _ = a_peer;

        // Under the start-up key, A reaches B.
        a.overlay
            .send_async(vec![udp([100, 64, 0, 1], [100, 64, 0, 2], b"before")])
            .await
            .unwrap();
        assert_eq!(
            b.delivered(Duration::from_secs(10)).await.as_deref(),
            Some(&b"before"[..])
        );

        // A re-authenticates under K; B's map replaces A's row, and B writes to A under K: B
        // initiates a handshake to A's new key, and A's pump takes it off the socket.
        let new = Arc::new(NodeKeyPair::new());
        let seen = a.inbound.load(std::sync::atomic::Ordering::SeqCst);
        b.set_peer(Some(b_peer), &mut b_db, new.public, 1).await;
        b.overlay
            .send_async(vec![udp([100, 64, 0, 2], [100, 64, 0, 1], b"to K")])
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while a.inbound.load(std::sync::atomic::Ordering::SeqCst) == seen {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("B's initiation to K reaches A's socket");
        assert_eq!(
            a.delivered(Duration::from_millis(500)).await,
            None,
            "an engine still on the start-up key cannot answer a handshake to K"
        );

        // A's first map under K reaches the engine. A sends nothing: B's retry of the initiation
        // is answered under K, and B's staged packet arrives on that session.
        // Delivery is checked before the engine keys, so a missing handoff fails on the
        // connectivity it costs.
        a_stack
            .map(Some(&persist(&new)), Some(new.public), true)
            .await;
        assert_eq!(
            a.delivered(Duration::from_secs(20)).await.as_deref(),
            Some(&b"to K"[..]),
            "A answers B's initiation to K"
        );
        assert_eq!(a_stack.engine_keys().await, [new.public; 4]);
        // Then the session carries A's own packet too.
        a.overlay
            .send_async(vec![udp([100, 64, 0, 1], [100, 64, 0, 2], b"after")])
            .await
            .unwrap();
        assert_eq!(
            b.delivered(Duration::from_secs(10)).await.as_deref(),
            Some(&b"after"[..])
        );
    }

    /// A peer whose route covers the whole tailnet, as an exit node's does, never speaks for this
    /// node. The routes of the peer and the packet filter come first here: until the node knows its
    /// own addresses, the tunnel delivers nothing at all. After a change it goes by the new one.
    #[tokio::test]
    async fn no_peer_speaks_for_this_node_whenever_it_learns_its_addresses() {
        let envs = [(); 2].map(|()| crate::peer_tracker::tka_tests::test_env());
        let [a_key, b_key] = [&envs[0], &envs[1]].map(|env| env.keys.node_keys.public);
        let [a_env, b_env] = envs;
        let mut a = Node::new(DataplaneActor::spawn(a_env)).await;
        let mut b = Node::new(DataplaneActor::spawn(b_env)).await;
        a.connect(b.udp.local_addr().unwrap());
        b.connect(a.udp.local_addr().unwrap());
        let (mut a_db, mut b_db) = (Default::default(), Default::default());
        let filter = crate::packetfilter::PacketFilterState(Arc::new(AllowAll));
        a.dataplane.ask(filter).await.unwrap();
        let b_at_a = a.set_peer(None, &mut a_db, b_key, 2).await;
        let mut src = ts_bart::Table::default();
        src.insert("0.0.0.0/0".parse().unwrap(), b_at_a);
        a.dataplane
            .ask(crate::src_filter::SourceFilterState(
                Arc::new(src),
                Default::default(),
            ))
            .await
            .unwrap();
        b.accept_to(2).await;
        b.set_peer(None, &mut b_db, a_key, 1).await;

        let from = |octet: u8, text: &[u8]| udp([100, 64, 0, octet], [100, 64, 0, 1], text);
        let early = vec![from(1, b"as A, early"), from(2, b"early")];
        b.overlay.send_async(early).await.unwrap();
        assert_eq!(a.delivered(Duration::from_millis(500)).await, None);

        let deliver_to_a = |own: ipnet::IpNet, id| {
            let mut routes = ts_bart::Table::default();
            routes.insert(
                "100.64.0.1/32".parse().unwrap(),
                ts_overlay_router::inbound::RouteAction::ToOverlay(id),
            );
            crate::route_updater::SelfRouteUpdate {
                overlay_in_routes: Arc::new(routes),
                self_addrs: vec![own.addr()],
            }
        };
        // B sends in this order, so a packet that A let in would come before the last one.
        for (own, refused) in [("100.64.0.1/32", 1), ("100.64.0.9/32", 9)] {
            let update = deliver_to_a(own.parse().unwrap(), a.overlay_id);
            a.dataplane.ask(update).await.unwrap();
            let batch = vec![from(refused, b"as A"), from(2, b"as B")];
            b.overlay.send_async(batch).await.unwrap();
            assert_eq!(
                a.delivered(Duration::from_secs(10)).await.as_deref(),
                Some(&b"as B"[..])
            );
        }
        b.overlay
            .send_async(vec![from(1, b"the old address")])
            .await
            .unwrap();
        assert_eq!(
            a.delivered(Duration::from_secs(10)).await.as_deref(),
            Some(&b"the old address"[..])
        );
    }

    /// A peer outside tailnet lock never meets a filter that lets it in, also when the filter of the
    /// map that brings it has not come yet: here it never comes, and the old one accepts everything.
    /// B's datagram is dropped while A's row for it has the mark. Its answer to A gets in.
    #[tokio::test]
    async fn a_peer_outside_the_lock_gets_nothing_from_the_filter_before_it() {
        let a_env = crate::peer_tracker::tka_tests::test_env();
        let b_env = crate::peer_tracker::tka_tests::test_env();
        let (a_key, b_key) = (a_env.keys.node_keys.public, b_env.keys.node_keys.public);
        let mut a = Node::new(DataplaneActor::spawn(a_env.clone())).await;
        let mut b = Node::new(DataplaneActor::spawn(b_env.clone())).await;
        a.connect(b.udp.local_addr().unwrap());
        b.connect(a.udp.local_addr().unwrap());
        let (mut a_db, mut b_db) = (Default::default(), Default::default());
        a.accept_to(1).await;
        b.accept_to(2).await;
        let mut row = crate::peer_tracker::tka_tests::peer_node("b", b_key.to_bytes(), vec![]);
        row.id = 2;
        row.unsigned_peer_api_only = true;
        a.set_row(None, &mut a_db, &row, 2).await;
        b.set_peer(None, &mut b_db, a_key, 1).await;

        let wait = Duration::from_secs(10);
        let (a_ip, b_ip) = ([100, 64, 0, 1], [100, 64, 0, 2]);
        let ask = vec![udp(a_ip, b_ip, b"question")];
        a.overlay.send_async(ask).await.unwrap();
        assert_eq!(b.delivered(wait).await.as_deref(), Some(&b"question"[..]));

        // They arrive in this order.
        let mut answer = udp(b_ip, a_ip, b"answer");
        answer[20..24].rotate_left(2);
        b.overlay
            .send_async(vec![udp(b_ip, a_ip, b"unasked"), answer])
            .await
            .unwrap();
        assert_eq!(a.delivered(wait).await.as_deref(), Some(&b"answer"[..]));

        row.unsigned_peer_api_only = false;
        a.set_row(None, &mut a_db, &row, 2).await;
        let unasked = vec![udp(b_ip, a_ip, b"unasked")];
        b.overlay.send_async(unasked).await.unwrap();
        assert_eq!(a.delivered(wait).await.as_deref(), Some(&b"unasked"[..]));
    }

    /// A withdrawn tunnel carries nothing in either direction, and recovery restores both. B's
    /// packet, sent under its live session while A is withdrawn, reaches A's socket and is dropped;
    /// after recovery A holds no session for it, so the old ciphertext is never decrypted, and the
    /// first packet A delivers is the one B sends once the new handshake can carry it.
    #[tokio::test]
    async fn a_withdrawn_tunnel_carries_nothing_and_recovery_restores_it() {
        let a_stack = Stack::start().await;
        let b_env = crate::peer_tracker::tka_tests::test_env();
        let b_key = b_env.keys.node_keys.public;
        let a_key = a_stack.startup;
        let mut a = Node::new(a_stack.dataplane.clone()).await;
        let mut b = Node::new(DataplaneActor::spawn(b_env.clone())).await;
        a.connect(b.udp.local_addr().unwrap());
        b.connect(a.udp.local_addr().unwrap());
        let (mut a_db, mut b_db) = (Default::default(), Default::default());
        a.accept_to(1).await;
        b.accept_to(2).await;
        a.set_peer(None, &mut a_db, b_key, 2).await;
        b.set_peer(None, &mut b_db, a_key, 1).await;

        a.overlay
            .send_async(vec![udp([100, 64, 0, 1], [100, 64, 0, 2], b"before")])
            .await
            .unwrap();
        assert_eq!(
            b.delivered(Duration::from_secs(10)).await.as_deref(),
            Some(&b"before"[..])
        );

        // Withdrawn, as the tracker publishes it: the row is still there, stamped.
        let snapshot = |withdrawn| {
            Arc::new(crate::peer_tracker::PeerState {
                deletions: Default::default(),
                upserts: Default::default(),
                peers: Arc::new(a_db.clone()),
                silent_disco: false,
                withdrawn,
                self_key: Some(a_key),
                map: None,
            })
        };
        a.dataplane.ask(snapshot(true)).await.unwrap();
        // A sends nothing (no route); B's packet, under its live session, reaches A's socket.
        // A's capture tee runs at the start of its outbound step, under the dataplane guard that
        // recovery takes too: once it has seen A's packet, recovery cannot route that packet.
        let (outbound_tx, mut outbound_rx) = tokio::sync::mpsc::unbounded_channel();
        a.dataplane
            .ask(crate::dataplane::InstallCapture {
                hook: Some(Arc::new(
                    move |path: ts_dataplane::CapturePath, bytes: &[u8]| {
                        if path == ts_dataplane::CapturePath::FromLocal && bytes.ends_with(b"while")
                        {
                            outbound_tx.send(()).ok();
                        }
                    },
                )),
            })
            .await
            .unwrap();
        a.overlay
            .send_async(vec![udp([100, 64, 0, 1], [100, 64, 0, 2], b"while")])
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), outbound_rx.recv())
            .await
            .expect("A's outbound step takes its packet")
            .expect("the hook is installed");
        a.dataplane
            .ask(crate::dataplane::InstallCapture { hook: None })
            .await
            .unwrap();
        let seen = a.inbound.load(std::sync::atomic::Ordering::SeqCst);
        b.overlay
            .send_async(vec![udp([100, 64, 0, 2], [100, 64, 0, 1], b"while")])
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while a.inbound.load(std::sync::atomic::Ordering::SeqCst) == seen {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("B's packet reaches A's socket");

        // Recovered under its own key: a fresh handshake. Each side's first delivery is the packet
        // sent after recovery: neither A's withdrawn-time packet nor B's old ciphertext is delivered.
        a.dataplane.ask(snapshot(false)).await.unwrap();
        a.overlay
            .send_async(vec![udp([100, 64, 0, 1], [100, 64, 0, 2], b"after")])
            .await
            .unwrap();
        assert_eq!(
            b.delivered(Duration::from_secs(20)).await.as_deref(),
            Some(&b"after"[..])
        );
        b.overlay
            .send_async(vec![udp([100, 64, 0, 2], [100, 64, 0, 1], b"back")])
            .await
            .unwrap();
        assert_eq!(
            a.delivered(Duration::from_secs(20)).await.as_deref(),
            Some(&b"back"[..])
        );
    }

    #[tokio::test]
    async fn disallow_tka_state_id_publishes_and_survives_key_rotation() {
        let mut stack = Stack::start().await;
        stack.handoff.disallow_tka_state_id("10:20".into());
        assert_eq!(stack.handoff.keys().disallowed_tka_state_ids, ["10:20"]);
        assert_eq!(
            stack.key_rx.borrow_and_update().disallowed_tka_state_ids,
            ["10:20"]
        );

        // Idempotent: a second call with the same ID does not duplicate or re-publish.
        stack.handoff.disallow_tka_state_id("10:20".into());
        assert_eq!(stack.handoff.keys().disallowed_tka_state_ids, ["10:20"]);

        // Adopting a rotated Persist preserves disallowed_tka_state_ids.
        let rotated = Persist::new(Arc::new(NodeKeyPair::new()), None);
        stack.handoff.adopt(Some(&rotated));
        assert_eq!(stack.handoff.keys().disallowed_tka_state_ids, ["10:20"]);
        assert_eq!(
            stack.key_rx.borrow_and_update().disallowed_tka_state_ids,
            ["10:20"]
        );
    }
}

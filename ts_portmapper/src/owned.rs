//! The owned-rule ledger: every rule this process may have created on a router, so that a rule
//! whose reply was lost, or whose commit arrived after an invalidation, can still be deleted.
//!
//! An entry is added **before** each MAP is sent. A rule is enough to delete it: NAT-PMP needs
//! only the internal port, PCP also the nonce it was created with. The ledger is bounded
//! ([`MAX_OWNED`]), which bounds the router state one process can leave behind, not just its tasks.

use std::sync::Arc;

use tokio::time::Instant;

use crate::{
    cap::{NetGen, SendEvidence},
    gateway::Gateway,
    oneshot::{Proto, Rule},
};

/// The most rules one client tracks at once. New attempts are refused while it is full.
pub(crate) const MAX_OWNED: usize = 4;
/// Maximum distinct UPnP delete targets tracked for a single owned rule (bounds memory and
/// shutdown work if renewals switch WAN services or external ports).
pub(crate) const MAX_UPNP_TARGETS: usize = 8;
/// Maximum unreachable or refusing permanent UPnP rules parked outside [`MAX_OWNED`] admission
/// slots so permanent leases on gone networks cannot starve new mappings.
pub(crate) const MAX_PARKED_PERMANENT: usize = 8;
/// Delay before a second "not found" (SOAP 714/713) may retire an unconfirmed UPnP target,
/// covering a slow router that installs a rule shortly after the client gave up or cancelled.
pub(crate) const UNCONFIRMED_RECHECK_DELAY: std::time::Duration = std::time::Duration::from_secs(5);

/// Lifecycle state of one UPnP `(service, external_port)` delete target.
///
/// Invariants:
/// 1. **Only the mapping that is live on the present network is `Current`.** Non-closing cleanup
///    demotes `Current` before deleting, and a sleep/clock jump ages and demotes `Current` so a
///    stale mapping is always verified with the router before deletion.
/// 2. **A permanent rule we cannot reach never holds an admission slot.** Network-down, failed
///    validation (`defer_delete`), in-flight cancellation after network-down, and exhausted fast
///    delete retries park permanent UPnP rules in `parked_permanent` outside [`MAX_OWNED`].
/// 3. **Every parked rule has a next try.** Parked rules carry `retry_at` (`DELETE_RETRY_INTERVAL`,
///    10 min) and are retried by `cleanup` (and `close`) whenever the current gateway matches.
///
/// Rules for when each state may be forgotten (retired without sending `DeletePortMapping`):
/// - **`Current`**: the live mapping held by `Lifecycle::mapping`. Never evicted when the target
///   list is full, deleted *first* on cleanup/close, and deleted directly while its lease is live.
/// - **`ConfirmedFinite { expires_at }`**: a prior confirmed mapping with a finite router lease.
///   Dropped automatically once `now >= expires_at` so cleanup never deletes a port another device
///   later took. Before deleting while `now < expires_at`, ownership is verified via
///   `GetSpecificPortMappingEntry` (exact match of ours).
/// - **`ConfirmedPermanent`**: a prior confirmed permanent mapping (`NewLeaseDuration = 0`). Never
///   expires on time; before deleting, ownership is verified via `GetSpecificPortMappingEntry`.
/// - **`Unconfirmed { permanent, absent_since }`**: recorded before sending `AddPortMapping` or
///   `AddAnyPortMapping`, never confirmed with 200 OK. Kept distinct from confirmed targets so a
///   refused retry or lost V2 renewal never mutates or merges into a confirmed target. Before
///   deleting, ownership is proven via `GetSpecificPortMappingEntry` (and bounded
///   `GetGenericPortMappingEntry` on V2, skipping confirmed ports). A single early "absent"
///   records `absent_since = Some(now)` and retries after [`UNCONFIRMED_RECHECK_DELAY`]; only a
///   second "absent" after that delay retires it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UpnpTargetKind {
    /// The live mapping currently held by the client (`None` expiry = permanent lease).
    Current { expires_at: Option<Instant> },
    /// A previous confirmed mapping with a finite lease.
    ConfirmedFinite { expires_at: Instant },
    /// A previous confirmed permanent mapping (`NewLeaseDuration = 0`).
    ConfirmedPermanent,
    /// An in-flight or lost create whose reply never arrived.
    Unconfirmed {
        permanent: bool,
        absent_since: Option<Instant>,
    },
}

/// One UPnP service + port target to clean up for an [`OwnedRule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UpnpTarget {
    /// The WAN connection service endpoint.
    pub(crate) service: crate::upnp::ServiceEndpoint,
    /// The external UDP port (confirmed after reply, or requested before reply).
    pub(crate) external_port: std::num::NonZeroU16,
    /// Lifecycle state governing ordering, expiry, and ownership verification.
    pub(crate) kind: UpnpTargetKind,
}

impl UpnpTarget {
    pub(crate) fn is_current(&self) -> bool {
        matches!(self.kind, UpnpTargetKind::Current { .. })
    }

    pub(crate) fn is_permanent(&self) -> bool {
        matches!(
            self.kind,
            UpnpTargetKind::Current { expires_at: None }
                | UpnpTargetKind::ConfirmedPermanent
                | UpnpTargetKind::Unconfirmed {
                    permanent: true,
                    ..
                }
        )
    }

    pub(crate) fn is_expired(&self, now: Instant) -> bool {
        match self.kind {
            UpnpTargetKind::Current {
                expires_at: Some(t),
            }
            | UpnpTargetKind::ConfirmedFinite { expires_at: t } => now >= t,
            UpnpTargetKind::Current { expires_at: None }
            | UpnpTargetKind::ConfirmedPermanent
            | UpnpTargetKind::Unconfirmed { .. } => false,
        }
    }
}
/// Initial unacknowledged deletes before switching to infrequent recovery attempts.
pub(crate) const MAX_DELETE_TRIES: u32 = 3;
/// After the initial attempts, at most one delete per rule per ten minutes, with fresh gateway
/// validation each time. An unanswered MAP keeps its admission slot for the requested lifetime
/// from its last send attempt (RFC 6886 §3.3), unless per-rule evidence (a matched reply/delete
/// or accepted reset) resolves it first.
pub(crate) const DELETE_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(600);

/// Where an owned rule stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleState {
    /// A MAP for it was (or is about to be) sent; no reply committed yet.
    Pending,
    /// A committed reply backs the current mapping.
    Active,
    /// No longer wanted: to be deleted (when allowed) or left to router expiry.
    Orphaned,
}

/// Opaque handle to a ledger entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct RuleId(u64);

/// One rule this process may own on a router.
#[derive(Debug, Clone)]
pub(crate) struct OwnedRule {
    /// Handle.
    pub(crate) id: RuleId,
    /// What it takes to delete it.
    pub(crate) rule: Rule,
    /// The network it was created on.
    pub(crate) net_gen: NetGen,
    /// That network's gateway, self address and interface.
    pub(crate) gateway: Gateway,
    ownership: Ownership,
    release: Release,
    /// Admission time, used only by the independent ownership journal.
    #[cfg(test)]
    pub(crate) sent_at: Instant,
    /// Prior settled possible ownership. A live MAP can expand this bound only with syscall
    /// evidence; a matched grant replaces it. Fresh unsent reservations start with no grant.
    settled_expiry: Instant,
    /// Deletes already sent without an acknowledgement.
    pub(crate) delete_tries: u32,
    /// Recovery/validation cooldown, independent of possible router expiry.
    pub(crate) retry_at: Option<Instant>,
    /// For UPnP rules, the service endpoint(s) and external port(s) needed by
    /// `DeletePortMapping`, ordered oldest-to-newest with any `Current` target at the back.
    pub(crate) upnp_targets: Vec<UpnpTarget>,
}

/// Reservations are exclusive by construction; a delete can only own an orphan.
#[derive(Debug, Clone)]
enum Ownership {
    Idle(RuleState),
    Map(RuleState, MapGrant),
    Delete,
}

#[derive(Debug, Clone)]
enum MapGrant {
    Pending {
        evidence: Arc<SendEvidence>,
        existed: bool,
        // A reply can settle only this MAP. Save earlier ambiguous
        // creates, including their lease kind and absence evidence.
        prior_upnp: Vec<UpnpTarget>,
    },
    Settled,
}

#[derive(Debug, Clone, Copy)]
enum FinalDuty {
    None,
    Owed,
}

#[derive(Debug, Clone, Copy)]
enum Release {
    Allowed(FinalDuty),
    Fenced(FinalDuty),
}

impl Release {
    fn duty(self) -> FinalDuty {
        match self {
            Self::Allowed(d) | Self::Fenced(d) => d,
        }
    }
}

impl OwnedRule {
    pub(crate) fn state(&self) -> RuleState {
        match &self.ownership {
            Ownership::Idle(s) | Ownership::Map(s, _) => *s,
            Ownership::Delete => RuleState::Orphaned,
        }
    }

    pub(crate) fn mapping(&self) -> bool {
        matches!(self.ownership, Ownership::Map(..))
    }
    pub(crate) fn deleting(&self) -> bool {
        matches!(self.ownership, Ownership::Delete)
    }
    pub(crate) fn releasable(&self) -> bool {
        matches!(self.release, Release::Allowed(_))
    }
    fn reserved(&self) -> bool {
        self.mapping() || self.deleting()
    }
    fn set_state(&mut self, state: RuleState) {
        match &mut self.ownership {
            Ownership::Map(s, _) | Ownership::Idle(s) => *s = state,
            Ownership::Delete => debug_assert_eq!(state, RuleState::Orphaned),
        }
    }

    /// A live reservation owns no additional grant until its MAP syscall may have run.
    pub(crate) fn router_expiry(&self) -> Instant {
        match &self.ownership {
            Ownership::Map(_, MapGrant::Pending { evidence, .. }) => evidence
                .possible_until()
                .map_or(self.settled_expiry, |until| self.settled_expiry.max(until)),
            _ => self.settled_expiry,
        }
    }

    /// Whether this rule holds (or may hold) a permanent lease that never expires on the router.
    pub(crate) fn is_permanent(&self) -> bool {
        self.upnp_targets.iter().any(UpnpTarget::is_permanent)
    }

    /// Drop any confirmed finite UPnP targets whose own router lease has ended by `now`.
    pub(crate) fn prune_expired_upnp_targets(&mut self, now: Instant) {
        self.upnp_targets.retain(|t| !t.is_expired(now));
    }

    /// Demote any `Current` UPnP target to its historical confirmed state (`ConfirmedFinite` or
    /// `ConfirmedPermanent`).
    pub(crate) fn demote_current_upnp(&mut self) {
        for t in &mut self.upnp_targets {
            if let UpnpTargetKind::Current { expires_at } = t.kind {
                t.kind = match expires_at {
                    Some(t_exp) => UpnpTargetKind::ConfirmedFinite { expires_at: t_exp },
                    None => UpnpTargetKind::ConfirmedPermanent,
                };
            }
        }
    }

    /// Age all finite UPnP target deadlines after host sleep/wall-clock jump, prune expired
    /// targets, and demote `Current` so even `close()` checks ownership if a lease may have
    /// ended while asleep.
    pub(crate) fn age_upnp_targets(&mut self, by: std::time::Duration, now: Instant) {
        for t in &mut self.upnp_targets {
            match &mut t.kind {
                UpnpTargetKind::Current {
                    expires_at: Some(exp),
                }
                | UpnpTargetKind::ConfirmedFinite { expires_at: exp } => {
                    *exp = crate::schedule::earlier(*exp, by, now);
                }
                UpnpTargetKind::Current { expires_at: None }
                | UpnpTargetKind::ConfirmedPermanent
                | UpnpTargetKind::Unconfirmed { .. } => {}
            }
        }
        self.prune_expired_upnp_targets(now);
        self.demote_current_upnp();
    }

    /// Move a timed-out or failing target to the oldest position (index 0, visited last in
    /// reverse cleanup order) and demote it if it was `Current`, so one dead target cannot
    /// starve healthy targets on every subsequent cleanup pass.
    pub(crate) fn defer_upnp_target(&mut self, target: &UpnpTarget) {
        if let Some(pos) = self.upnp_targets.iter().position(|t| {
            t.service == target.service
                && t.external_port == target.external_port
                && std::mem::discriminant(&t.kind) == std::mem::discriminant(&target.kind)
        }) {
            let mut moved = self.upnp_targets.remove(pos);
            if let UpnpTargetKind::Current { expires_at } = moved.kind {
                moved.kind = match expires_at {
                    Some(t_exp) => UpnpTargetKind::ConfirmedFinite { expires_at: t_exp },
                    None => UpnpTargetKind::ConfirmedPermanent,
                };
            }
            self.upnp_targets.insert(0, moved);
        }
    }

    /// Confirmed external ports currently held on `service` (skipped by V2 unconfirmed scans so
    /// a live or historical confirmed target is not mistaken for a lost create).
    pub(crate) fn confirmed_ports_for_service(
        &self,
        service: &crate::upnp::ServiceEndpoint,
    ) -> Vec<std::num::NonZeroU16> {
        self.upnp_targets
            .iter()
            .filter(|t| {
                t.service == *service && !matches!(t.kind, UpnpTargetKind::Unconfirmed { .. })
            })
            .map(|t| t.external_port)
            .collect()
    }

    /// UPnP targets ordered for cleanup/close: `Current` first, then newest to oldest.
    pub(crate) fn ordered_upnp_targets(&self, now: Instant) -> Vec<UpnpTarget> {
        let mut out = Vec::with_capacity(self.upnp_targets.len());
        for t in self.upnp_targets.iter().rev() {
            if !t.is_expired(now) && t.is_current() {
                out.push(t.clone());
            }
        }
        for t in self.upnp_targets.iter().rev() {
            if !t.is_expired(now) && !t.is_current() {
                out.push(t.clone());
            }
        }
        out
    }

    fn grant_observed(&mut self, until: Instant) {
        self.settled_expiry = until;
        if let Ownership::Map(_, grant) = &mut self.ownership {
            *grant = MapGrant::Settled;
        }
    }

    fn unclaim_delete(&mut self) {
        if self.deleting() {
            self.ownership = Ownership::Idle(RuleState::Orphaned);
        }
    }
    fn fence(&mut self) {
        self.release = Release::Fenced(self.release.duty());
    }
}

/// Why a rule left the ledger without a delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeftReason {
    /// Its network no longer validates, or is down: a delete could reach the wrong router.
    NetworkGone,
    /// The router's grant already ended.
    Expired,
}

/// The ledger. See the module docs.
#[derive(Debug, Default)]
pub(crate) struct OwnedRules {
    entries: Vec<OwnedRule>,
    /// Permanent UPnP rules on unreachable or delete-refusing routers, parked outside the
    /// [`MAX_OWNED`] admission slots so they cannot starve future mappings.
    parked_permanent: Vec<OwnedRule>,
    next_id: u64,
    #[cfg(test)]
    pub(crate) model: crate::ownership_model::OwnershipModel,
}

// Prefix length and interface name are validation metadata, not fields on a router's UDP
// mapping key. A rename/prefix update must not split a live operation's reservation.
pub(crate) fn same_wire_gateway(a: &Gateway, b: &Gateway) -> bool {
    a.gw == b.gw && a.self_ip == b.self_ip && a.if_index == b.if_index
}

impl OwnedRules {
    /// All entries (active admission slots).
    pub(crate) fn entries(&self) -> &[OwnedRule] {
        &self.entries
    }

    /// Parked permanent UPnP rules (outside admission slots).
    pub(crate) fn parked_entries(&self) -> &[OwnedRule] {
        &self.parked_permanent
    }

    /// Whether a cleanup is deleting a parked rule with this UDP wire identity.
    pub(crate) fn parked_delete_running(
        &self,
        internal: std::num::NonZeroU16,
        gateway: &Gateway,
    ) -> bool {
        self.parked_permanent.iter().any(|e| {
            e.deleting() && e.rule.internal() == internal && same_wire_gateway(&e.gateway, gateway)
        })
    }

    /// Look up an entry in either `entries` or `parked_permanent`.
    pub(crate) fn get_any(&self, id: RuleId) -> Option<&OwnedRule> {
        self.get(id)
            .or_else(|| self.parked_permanent.iter().find(|e| e.id == id))
    }

    fn find_parked(&self, id: RuleId) -> Option<usize> {
        self.parked_permanent.iter().position(|e| e.id == id)
    }

    fn get_any_mut(&mut self, id: RuleId) -> Option<&mut OwnedRule> {
        if let Some(i) = self.find(id) {
            Some(&mut self.entries[i])
        } else if let Some(i) = self.find_parked(id) {
            Some(&mut self.parked_permanent[i])
        } else {
            None
        }
    }

    /// Number of entries in any state.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the ledger is empty.
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether a new entry fits.
    pub(crate) fn has_room(&self) -> bool {
        self.entries.len() < MAX_OWNED
    }

    fn find(&self, id: RuleId) -> Option<usize> {
        self.entries.iter().position(|e| e.id == id)
    }

    /// The entry with this id.
    pub(crate) fn get(&self, id: RuleId) -> Option<&OwnedRule> {
        self.find(id).map(|i| &self.entries[i])
    }

    /// The live (pending or active) entry for exactly this rule on this network, if any: a renewal
    /// reuses it in place.
    pub(crate) fn live_for(&self, rule: &Rule, net_gen: NetGen) -> Option<RuleId> {
        self.entries
            .iter()
            .find(|e| e.state() != RuleState::Orphaned && e.net_gen == net_gen && e.rule == *rule)
            .map(|e| e.id)
    }

    /// The UDP wire identity, independent of protocol, nonce and local network generation.
    /// A router may share one table between PCP and PMP.
    pub(crate) fn for_identity(
        &self,
        internal: std::num::NonZeroU16,
        gateway: &Gateway,
    ) -> Option<&OwnedRule> {
        self.entries
            .iter()
            .find(|e| e.rule.internal() == internal && same_wire_gateway(&e.gateway, gateway))
    }

    /// Reserve a MAP through completion/cancellation. All callers hold the client state lock.
    pub(crate) fn claim_map(
        &mut self,
        id: RuleId,
        now: Instant,
        existed: bool,
    ) -> Option<Arc<SendEvidence>> {
        let i = self.find(id)?;
        let e = &mut self.entries[i];
        if e.reserved() {
            return None;
        }
        let evidence = Arc::new(SendEvidence::new(
            if e.rule.proto() == Proto::Pmp { 1 } else { 0 },
            now,
        ));
        e.ownership = Ownership::Map(
            e.state(),
            MapGrant::Pending {
                evidence: evidence.clone(),
                existed,
                prior_upnp: e
                    .upnp_targets
                    .iter()
                    .filter(|t| matches!(t.kind, UpnpTargetKind::Unconfirmed { .. }))
                    .cloned()
                    .collect(),
            },
        );
        #[cfg(test)]
        self.model.map_started(id, evidence.clone());
        Some(evidence)
    }

    /// Settle only after the transport future ended or was dropped, so its evidence cannot
    /// change concurrently. Local absence affects this attempt only; retain prior ownership.
    /// A fresh entry that took over parked permanent targets hands them back to the parked list.
    pub(crate) fn discard_unsent(&mut self, id: RuleId, now: Instant) {
        let Some(i) = self.find(id) else {
            return;
        };
        let Ownership::Map(
            _,
            MapGrant::Pending {
                evidence, existed, ..
            },
        ) = &self.entries[i].ownership
        else {
            return;
        };
        if evidence.possible_until().is_some() {
            return;
        }
        if *existed {
            if let Ownership::Map(_, grant) = &mut self.entries[i].ownership {
                *grant = MapGrant::Settled;
            }
        } else if !self.park_recovered(id, now) {
            #[cfg(test)]
            self.record_retirement(id, crate::ownership_model::Retirement::ProvenUnsent);
            self.entries.remove(i);
        }
    }

    /// Release a completed/cancelled MAP. Retire fresh never-sent identities; otherwise return
    /// unsettled entries to cleanup, materializing any attempted MAP's possible grant. Active
    /// renewals retain their held mapping and no unsent attempt extends ownership. If a permanent
    /// UPnP rule was fenced while its MAP was in flight, park it immediately outside `MAX_OWNED`.
    pub(crate) fn finish_map(&mut self, id: RuleId, now: Instant) {
        self.discard_unsent(id, now);
        if let Some(i) = self.find(id) {
            let e = &mut self.entries[i];
            if e.mapping() {
                e.settled_expiry = e.router_expiry();
                e.ownership = Ownership::Idle(match e.state() {
                    RuleState::Pending => RuleState::Orphaned,
                    s => s,
                });
            }
            if self.entries[i].state() == RuleState::Orphaned
                && !self.entries[i].releasable()
                && !self.entries[i].reserved()
                && self.entries[i].is_permanent()
            {
                let parked = self.entries.remove(i);
                self.park_permanent(parked, now);
            }
        }
    }

    /// Reserve an identity before I/O. No router grant is recorded until a MAP syscall is
    /// attempted. Returns `None` when the ledger is full.
    pub(crate) fn add_pending(
        &mut self,
        rule: Rule,
        net_gen: NetGen,
        gateway: Gateway,
        now: Instant,
    ) -> Option<RuleId> {
        if !self.has_room() || self.for_identity(rule.internal(), &gateway).is_some() {
            return None;
        }
        let mut upnp_targets = Vec::new();
        if rule.proto() == Proto::Upnp {
            let mut kept = Vec::with_capacity(self.parked_permanent.len());
            for mut p in std::mem::take(&mut self.parked_permanent) {
                if p.rule.internal() == rule.internal() && same_wire_gateway(&p.gateway, &gateway) {
                    p.prune_expired_upnp_targets(now);
                    for t in p.upnp_targets {
                        if upnp_targets.len() < MAX_UPNP_TARGETS {
                            upnp_targets.push(t);
                        } else {
                            tracing::warn!(
                                port = t.external_port.get(),
                                service = %t.service.control_path,
                                "portmapper: dropping parked UPnP delete target on adopt; limit reached"
                            );
                        }
                    }
                } else {
                    kept.push(p);
                }
            }
            self.parked_permanent = kept;
        }
        let id = RuleId(self.next_id);
        self.next_id += 1;
        self.entries.push(OwnedRule {
            id,
            rule,
            net_gen,
            gateway,
            ownership: Ownership::Idle(RuleState::Pending),
            release: Release::Allowed(FinalDuty::None),
            #[cfg(test)]
            sent_at: now,
            settled_expiry: now,
            delete_tries: 0,
            retry_at: None,
            upnp_targets,
        });
        #[cfg(test)]
        self.model.admit(self.entries.last().unwrap().clone());
        Some(id)
    }

    /// A reply committed for `id`: it is active until `router_expiry`.
    pub(crate) fn commit(&mut self, id: RuleId, router_expiry: Instant) {
        if let Some(i) = self.find(id) {
            let e = &mut self.entries[i];
            e.set_state(RuleState::Active);
            e.grant_observed(router_expiry);
        }
    }

    /// Record a confirmed `Current` UPnP target for `id`, demoting any previous `Current` target
    /// to its historical confirmed state and never evicting `Current` when at capacity.
    pub(crate) fn record_upnp_current(
        &mut self,
        id: RuleId,
        service: crate::upnp::ServiceEndpoint,
        external_port: std::num::NonZeroU16,
        expires_at: Option<Instant>,
        now: Instant,
    ) {
        let Some(i) = self.find(id) else {
            return;
        };
        let e = &mut self.entries[i];
        e.prune_expired_upnp_targets(now);
        e.demote_current_upnp();
        // A successful AddPortMapping replaces even an unanswered create for
        // that port. Keep ambiguous V2 attempts because AddAnyPortMapping
        // could have assigned a different port on the earlier request.
        e.upnp_targets.retain(|t| {
            t.service != service
                || t.external_port != external_port
                || (service.kind == crate::upnp::ServiceKind::WanIp2
                    && matches!(t.kind, UpnpTargetKind::Unconfirmed { .. }))
        });
        Self::push_upnp_target(
            &mut e.upnp_targets,
            UpnpTarget {
                service,
                external_port,
                kind: UpnpTargetKind::Current { expires_at },
            },
        );
    }

    /// Push `target` onto `targets` (bounded at [`MAX_UPNP_TARGETS`]). Never drops `Current`;
    /// when full, drops the oldest other target (preferring non-permanent first) and logs it.
    pub(crate) fn push_upnp_target(targets: &mut Vec<UpnpTarget>, target: UpnpTarget) {
        if targets.len() >= MAX_UPNP_TARGETS {
            let evict = targets
                .iter()
                .position(|t| !t.is_current() && !t.is_permanent())
                .or_else(|| targets.iter().position(|t| !t.is_current()));
            if let Some(idx) = evict {
                let dropped = targets.remove(idx);
                tracing::warn!(
                    port = dropped.external_port.get(),
                    service = %dropped.service.control_path,
                    "portmapper: dropping oldest UPnP delete target; limit reached"
                );
            } else {
                return;
            }
        }
        targets.push(target);
    }

    /// Record an `Unconfirmed` UPnP target before sending `AddPortMapping` or
    /// `AddAnyPortMapping`. Kept distinct from confirmed targets so a refused retry or lost V2
    /// renewal never mutates or merges into a confirmed target.
    pub(crate) fn record_upnp_unconfirmed(
        &mut self,
        id: RuleId,
        service: crate::upnp::ServiceEndpoint,
        external_port: std::num::NonZeroU16,
        permanent: bool,
    ) {
        let Some(i) = self.find(id) else {
            return;
        };
        let targets = &mut self.entries[i].upnp_targets;
        if let Some(existing) = targets.iter_mut().find(|t| {
            t.service == service
                && t.external_port == external_port
                && matches!(t.kind, UpnpTargetKind::Unconfirmed { .. })
        }) {
            if let UpnpTargetKind::Unconfirmed {
                permanent: p,
                absent_since,
            } = &mut existing.kind
            {
                *p |= permanent;
                *absent_since = None;
            }
            return;
        }
        Self::push_upnp_target(
            targets,
            UpnpTarget {
                service,
                external_port,
                kind: UpnpTargetKind::Unconfirmed {
                    permanent,
                    absent_since: None,
                },
            },
        );
    }

    /// Undo this attempt's provisional target after a definitive SOAP refusal
    /// or confirmation. An earlier unanswered create can still need a delete,
    /// even when both requests used the same service and external port.
    pub(crate) fn remove_upnp_unconfirmed(
        &mut self,
        id: RuleId,
        service: &crate::upnp::ServiceEndpoint,
        external_port: std::num::NonZeroU16,
    ) {
        if let Some(i) = self.find(id) {
            let entry = &mut self.entries[i];
            let same = |t: &UpnpTarget| {
                t.service == *service
                    && t.external_port == external_port
                    && matches!(t.kind, UpnpTargetKind::Unconfirmed { .. })
            };
            let Some(pos) = entry.upnp_targets.iter().position(same) else {
                return;
            };
            if let Ownership::Map(_, MapGrant::Pending { prior_upnp, .. }) = &entry.ownership
                && let Some(previous) = prior_upnp.iter().find(|t| same(t))
            {
                entry.upnp_targets[pos].kind = previous.kind.clone();
            } else {
                entry.upnp_targets.remove(pos);
            }
        }
    }

    /// Record that an `Unconfirmed` target was reported absent (714/713) at `now`.
    ///
    /// A single early "absent" records `absent_since = Some(now)` and schedules a recheck after
    /// [`UNCONFIRMED_RECHECK_DELAY`] (5 s). Only a second "absent" at or after that delay removes
    /// the target and returns `true`. During `closing`, there is no time to wait 5 s, so returns
    /// `false` without retiring.
    pub(crate) fn note_upnp_unconfirmed_absent(
        &mut self,
        id: RuleId,
        target: &UpnpTarget,
        now: Instant,
        closing: bool,
    ) -> bool {
        let Some(e) = self.get_any_mut(id) else {
            return true;
        };
        let Some(pos) = e.upnp_targets.iter().position(|t| {
            t.service == target.service
                && t.external_port == target.external_port
                && matches!(t.kind, UpnpTargetKind::Unconfirmed { .. })
        }) else {
            return true;
        };
        if closing {
            return false;
        }
        if let UpnpTargetKind::Unconfirmed { absent_since, .. } = &mut e.upnp_targets[pos].kind {
            match *absent_since {
                None => {
                    *absent_since = Some(now);
                    e.retry_at = Some(now + UNCONFIRMED_RECHECK_DELAY);
                    false
                }
                Some(first) if now.saturating_duration_since(first) < UNCONFIRMED_RECHECK_DELAY => {
                    e.retry_at = Some(first + UNCONFIRMED_RECHECK_DELAY);
                    false
                }
                Some(_) => {
                    e.upnp_targets.remove(pos);
                    true
                }
            }
        } else {
            false
        }
    }

    /// Release the delete reservation on `id` while waiting for an unconfirmed target's 5 s
    /// absence recheck, without incrementing `delete_tries` or slowing to the 10-minute backoff.
    pub(crate) fn defer_unconfirmed_recheck(&mut self, id: RuleId, now: Instant) {
        if let Some(e) = self.get_any_mut(id) {
            e.unclaim_delete();
            let next = e
                .upnp_targets
                .iter()
                .filter_map(|t| match t.kind {
                    UpnpTargetKind::Unconfirmed {
                        absent_since: Some(first),
                        ..
                    } => Some(first + UNCONFIRMED_RECHECK_DELAY),
                    _ => None,
                })
                .min()
                .unwrap_or(now + UNCONFIRMED_RECHECK_DELAY);
            e.retry_at = Some(next);
        }
    }

    /// Remove one acknowledged UPnP target from `id` during cleanup (in `entries` or parked).
    pub(crate) fn remove_upnp_target(&mut self, id: RuleId, target: &UpnpTarget) {
        if let Some(e) = self.get_any_mut(id)
            && let Some(pos) = e.upnp_targets.iter().position(|t| {
                t.service == target.service
                    && t.external_port == target.external_port
                    && std::mem::discriminant(&t.kind) == std::mem::discriminant(&target.kind)
            })
        {
            e.upnp_targets.remove(pos);
        }
    }

    /// Move a failing/timed-out UPnP target to the back of the cleanup order on `id`.
    pub(crate) fn defer_upnp_target(&mut self, id: RuleId, target: &UpnpTarget) {
        if let Some(e) = self.get_any_mut(id) {
            e.defer_upnp_target(target);
        }
    }

    /// Age all UPnP target deadlines and demote `Current` after host sleep or a wall-clock jump.
    pub(crate) fn age_all_upnp_targets(&mut self, by: std::time::Duration, now: Instant) {
        for e in &mut self.entries {
            e.age_upnp_targets(by, now);
        }
        for e in &mut self.parked_permanent {
            e.age_upnp_targets(by, now);
        }
    }

    /// Park `id`, whose own mapping never came to exist, if it holds permanent targets it took over
    /// in [`Self::add_pending`]: the router still has those. Returns whether it did.
    pub(crate) fn park_recovered(&mut self, id: RuleId, now: Instant) -> bool {
        let Some(i) = self.find(id).filter(|&i| self.entries[i].is_permanent()) else {
            return false;
        };
        let mut entry = self.entries.remove(i);
        entry.ownership = Ownership::Idle(RuleState::Orphaned);
        entry.fence();
        self.park_permanent(entry, now);
        true
    }

    fn park_permanent(&mut self, mut entry: OwnedRule, now: Instant) {
        entry.demote_current_upnp();
        entry.retry_at = Some(now + DELETE_RETRY_INTERVAL);
        #[cfg(test)]
        self.model.retire(
            entry.clone(),
            crate::ownership_model::Retirement::ParkedPermanent,
        );
        // Never drop a rule whose delete is running: its result has to find the entry. The list may
        // pass its limit until those deletes end.
        while self.parked_permanent.len() >= MAX_PARKED_PERMANENT
            && let Some(oldest) = self.parked_permanent.iter().position(|e| !e.reserved())
        {
            let dropped = self.parked_permanent.remove(oldest);
            tracing::warn!(
                internal = dropped.rule.internal().get(),
                gateway = %dropped.gateway.gw,
                "portmapper: dropping oldest parked permanent UPnP rule; limit reached"
            );
        }
        self.parked_permanent.push(entry);
    }

    /// A reply arrived but is stale: the router holds the rule until `router_expiry`, and nobody
    /// wants it.
    pub(crate) fn orphan_committed(&mut self, id: RuleId, router_expiry: Instant) {
        if let Some(i) = self.find(id) {
            let e = &mut self.entries[i];
            e.set_state(RuleState::Orphaned);
            e.grant_observed(router_expiry);
        }
    }

    /// Mark one entry orphaned.
    pub(crate) fn orphan(&mut self, id: RuleId) {
        if let Some(i) = self.find(id) {
            self.entries[i].set_state(RuleState::Orphaned);
        }
    }

    /// Mark every pending and active entry orphaned (an invalidation: nothing is in use any more).
    pub(crate) fn orphan_all(&mut self) {
        for e in &mut self.entries {
            e.set_state(RuleState::Orphaned);
        }
    }

    /// Remove `id` without a delete (the router refused the create, or lost the rule).
    pub(crate) fn remove(&mut self, id: RuleId) -> Option<OwnedRule> {
        self.find(id).map(|i| self.entries.remove(i))
    }

    #[cfg(test)]
    pub(crate) fn record_retirement(
        &mut self,
        id: RuleId,
        reason: crate::ownership_model::Retirement,
    ) {
        if let Some(e) = self.get(id).cloned() {
            self.model.retire(e, reason);
        }
    }

    /// Mark every orphaned entry as never to be deleted (a network-down); returns those that
    /// changed, for logging. Permanent UPnP rules on gone networks are parked outside the
    /// [`MAX_OWNED`] admission slots so they cannot starve future networks.
    pub(crate) fn forget_orphans(&mut self, now: Instant) -> Vec<OwnedRule> {
        let mut out = Vec::new();
        let mut to_park = Vec::new();
        let mut kept = Vec::with_capacity(self.entries.len());
        for mut e in std::mem::take(&mut self.entries) {
            if e.state() == RuleState::Orphaned && e.releasable() {
                e.fence();
                e.demote_current_upnp();
                out.push(e.clone());
            }
            if e.state() == RuleState::Orphaned
                && !e.releasable()
                && !e.reserved()
                && e.is_permanent()
            {
                to_park.push(e);
            } else {
                kept.push(e);
            }
        }
        self.entries = kept;
        for e in to_park {
            self.park_permanent(e, now);
        }
        out
    }

    /// An orphaned entry for the same protocol and internal port on the same network
    /// (`gateway`), not being deleted: a new create adopts it (and, for PCP, its nonce) instead of
    /// asking for a second rule. It becomes pending again, on `net_gen`.
    pub(crate) fn adopt(
        &mut self,
        proto: Proto,
        internal: std::num::NonZeroU16,
        gateway: &Gateway,
        net_gen: NetGen,
    ) -> Option<(RuleId, Rule)> {
        let e = self.entries.iter_mut().find(|e| {
            e.state() == RuleState::Orphaned
                && !e.reserved()
                && e.rule.proto() == proto
                && e.rule.internal() == internal
                && same_wire_gateway(&e.gateway, gateway)
        })?;
        e.set_state(RuleState::Pending);
        e.release = Release::Allowed(e.release.duty());
        e.delete_tries = 0;
        e.retry_at = None;
        e.net_gen = net_gen;
        e.gateway = gateway.clone();
        Some((e.id, e.rule.clone()))
    }

    /// Remove this reporting router's entries for `proto` on an accepted epoch rollback,
    /// except `keep`. A different gateway's reset says nothing about this rule's ownership:
    /// the rule of an attempt in flight, whose MAP may reach the restarted router and be committed
    /// there. It stays, so an invalidation orphans it and a cleanup deletes it.
    pub(crate) fn drop_proto(
        &mut self,
        proto: Proto,
        gateway: &Gateway,
        keep: Option<RuleId>,
    ) -> Vec<OwnedRule> {
        let (gone, kept): (Vec<OwnedRule>, Vec<OwnedRule>) = std::mem::take(&mut self.entries)
            .into_iter()
            .partition(|e| {
                e.rule.proto() == proto
                    && same_wire_gateway(&e.gateway, gateway)
                    && !e.reserved()
                    && Some(e.id) != keep
            });
        #[cfg(test)]
        for e in &gone {
            self.model.retire(
                e.clone(),
                crate::ownership_model::Retirement::Reset {
                    observation: self.model.latest_reset(),
                    gateway: gateway.clone(),
                    proto,
                },
            );
        }
        self.entries = kept;
        gone
    }

    /// Remove every orphaned entry whose router grant has ended by `now`. Also prunes expired
    /// finite UPnP targets; permanent UPnP leases never expire on the router.
    pub(crate) fn drop_expired(&mut self, now: Instant) -> Vec<OwnedRule> {
        for e in &mut self.entries {
            if !e.reserved() {
                e.prune_expired_upnp_targets(now);
            }
        }
        let (gone, keep): (Vec<OwnedRule>, Vec<OwnedRule>) = std::mem::take(&mut self.entries)
            .into_iter()
            .partition(|e| {
                e.state() == RuleState::Orphaned
                    && !e.reserved()
                    && !e.is_permanent()
                    && now >= e.router_expiry()
            });
        #[cfg(test)]
        for e in &gone {
            self.model.retire(
                e.clone(),
                crate::ownership_model::Retirement::Expiry { observed_at: now },
            );
        }
        self.entries = keep;
        gone
    }

    /// Releasable orphaned entries (and parked permanent rules matching `current_gw`) that are
    /// not being deleted yet; each is marked as being deleted.
    pub(crate) fn claim_orphans(
        &mut self,
        now: Instant,
        current_gw: Option<&Gateway>,
    ) -> Vec<OwnedRule> {
        self.claim_orphans_inner(now, false, current_gw)
    }

    /// Shutdown gets one final attempt, even when ordinary recovery is cooling down, including
    /// parked permanent rules on `current_gw`.
    pub(crate) fn claim_for_close(
        &mut self,
        now: Instant,
        current_gw: Option<&Gateway>,
    ) -> Vec<OwnedRule> {
        self.claim_orphans_inner(now, true, current_gw)
    }

    fn claim_orphans_inner(
        &mut self,
        now: Instant,
        closing: bool,
        current_gw: Option<&Gateway>,
    ) -> Vec<OwnedRule> {
        let mut out = Vec::new();
        for e in &mut self.entries {
            if e.state() == RuleState::Orphaned
                && e.releasable()
                && !e.reserved()
                && (closing || e.retry_at.is_none_or(|at| now >= at))
            {
                if !closing {
                    // Only the mapping that is live on the present network may remain `Current`;
                    // non-closing cleanup always verifies ownership before deleting.
                    e.demote_current_upnp();
                }
                e.ownership = Ownership::Delete;
                // Reserve the recovery interval before awaiting OS work or sending, so
                // cancellation cannot bypass its spacing.
                if e.delete_tries >= MAX_DELETE_TRIES {
                    e.retry_at = Some(now + DELETE_RETRY_INTERVAL);
                }
                out.push(e.clone());
            }
        }
        if let Some(gw) = current_gw {
            for e in &mut self.parked_permanent {
                if !e.reserved()
                    && same_wire_gateway(&e.gateway, gw)
                    && (closing || e.retry_at.is_none_or(|at| now >= at))
                {
                    e.demote_current_upnp();
                    e.ownership = Ownership::Delete;
                    e.retry_at = Some(now + DELETE_RETRY_INTERVAL);
                    out.push(e.clone());
                }
            }
        }
        out
    }

    /// Transfer final-release duty to each operation (or claim idle entries immediately).
    pub(crate) fn request_final_release(&mut self) {
        for e in &mut self.entries {
            e.release = match e.release {
                Release::Allowed(_) => Release::Allowed(FinalDuty::Owed),
                Release::Fenced(_) => Release::Fenced(FinalDuty::Owed),
            };
        }
    }

    /// Any operation still holds a reservation.
    pub(crate) fn has_claims(&self) -> bool {
        self.entries.iter().any(|e| e.reserved())
            || self.parked_permanent.iter().any(|e| e.reserved())
    }

    /// Claim one final best-effort send per rule, independent of normal recovery cooldowns.
    /// Existing operations keep their reservations until their finalizers hand them back.
    pub(crate) fn claim_final_releases(&mut self, now: Instant) -> Vec<OwnedRule> {
        let mut out = Vec::new();
        for e in &mut self.entries {
            if matches!(e.release.duty(), FinalDuty::Owed)
                && e.releasable()
                && !e.reserved()
                && e.state() == RuleState::Orphaned
                && (e.is_permanent() || now < e.router_expiry())
            {
                e.release = Release::Allowed(FinalDuty::None);
                e.ownership = Ownership::Delete;
                out.push(e.clone());
            }
        }
        out
    }

    /// Stop deleting an unreachable rule, retaining its admission slot until expiry (or parking a
    /// permanent UPnP rule outside the admission slots).
    pub(crate) fn abandon(&mut self, id: RuleId, now: Instant) {
        if let Some(i) = self.find(id) {
            self.entries[i].fence();
            self.entries[i].unclaim_delete();
            if self.entries[i].is_permanent() && !self.entries[i].reserved() {
                let e = self.entries.remove(i);
                self.park_permanent(e, now);
            }
        } else if let Some(i) = self.find_parked(id) {
            self.parked_permanent[i].unclaim_delete();
            self.parked_permanent[i].retry_at = Some(now + DELETE_RETRY_INTERVAL);
        }
    }

    /// A delete finished. Only an acknowledgement retires ownership. After the initial
    /// attempts, keep the admission slot and try once per recovery interval, indefinitely (or
    /// park a permanent UPnP rule outside the admission slots so a refusing router cannot block
    /// NAT-PMP/PCP or future networks).
    /// Returns an entry just once when its fast attempts are exhausted (for logging).
    pub(crate) fn finish_delete(
        &mut self,
        id: RuleId,
        acked: bool,
        now: Instant,
    ) -> Option<OwnedRule> {
        if let Some(i) = self.find_parked(id) {
            if acked {
                self.parked_permanent.remove(i);
            } else {
                let e = &mut self.parked_permanent[i];
                e.unclaim_delete();
                e.retry_at = Some(now + DELETE_RETRY_INTERVAL);
            }
            return None;
        }
        let i = self.find(id)?;
        if acked {
            #[cfg(test)]
            self.record_retirement(
                id,
                crate::ownership_model::Retirement::Delete { matched: acked },
            );
            self.entries.remove(i);
            return None;
        }
        let e = &mut self.entries[i];
        e.unclaim_delete();
        e.delete_tries = e.delete_tries.saturating_add(1);
        if e.delete_tries >= MAX_DELETE_TRIES {
            if e.is_permanent() {
                let parked = self.entries.remove(i);
                self.park_permanent(parked.clone(), now);
                return Some(parked);
            }
            e.retry_at = Some(now + DELETE_RETRY_INTERVAL);
        }
        (e.delete_tries == MAX_DELETE_TRIES).then(|| e.clone())
    }

    /// Validation failed or its worker timed out. Keep ownership and allow another fresh
    /// validation later; an unavailable worker is not evidence that the network is gone.
    /// Permanent UPnP rules are fenced and parked outside [`MAX_OWNED`] so direct network
    /// switches or DHCP changes never fill the admission slots.
    pub(crate) fn defer_delete(&mut self, id: RuleId, now: Instant) {
        if let Some(i) = self.find(id) {
            let e = &mut self.entries[i];
            e.unclaim_delete();
            e.retry_at = Some(now + DELETE_RETRY_INTERVAL);
            if e.is_permanent() && !e.reserved() {
                e.fence();
                let parked = self.entries.remove(i);
                self.park_permanent(parked, now);
            }
        } else if let Some(i) = self.find_parked(id) {
            self.parked_permanent[i].unclaim_delete();
            self.parked_permanent[i].retry_at = Some(now + DELETE_RETRY_INTERVAL);
        }
    }

    /// Earliest cleanup worth waking for, independent of node activity or peers. Network-down
    /// rules and reservations owned by other operations cannot be sent by this timer; parked
    /// permanent rules matching `current_gw` are included on their 10-minute retry schedule.
    pub(crate) fn next_cleanup(
        &self,
        now: Instant,
        current_gw: Option<&Gateway>,
    ) -> Option<Instant> {
        let active = self
            .entries
            .iter()
            .filter(|e| e.state() == RuleState::Orphaned && e.releasable() && !e.reserved())
            .map(|e| e.retry_at.unwrap_or(now));
        let parked = self
            .parked_permanent
            .iter()
            .filter(|e| {
                !e.reserved() && current_gw.is_some_and(|gw| same_wire_gateway(&e.gateway, gw))
            })
            .map(|e| e.retry_at.unwrap_or(now));
        active.chain(parked).min()
    }

    /// Give a claimed entry back without a delete attempt.
    pub(crate) fn unclaim(&mut self, id: RuleId) {
        if let Some(e) = self.get_any_mut(id) {
            e.unclaim_delete();
        }
    }

    /// Whether any entry is orphaned and may be deleted.
    pub(crate) fn has_orphans(&self) -> bool {
        self.entries
            .iter()
            .any(|e| e.state() == RuleState::Orphaned && e.releasable())
    }
}

#[cfg(test)]
mod tests {
    use std::{num::NonZeroU16, time::Duration};

    use crate::oneshot::Proto;

    use super::*;

    fn gw() -> Gateway {
        Gateway {
            gw: "192.168.1.1".parse().unwrap(),
            self_ip: "192.168.1.20".parse().unwrap(),
            prefix_len: 24,
            if_index: 4,
            if_name: "en0".to_owned(),
        }
    }

    fn pmp(port: u16) -> Rule {
        Rule::Pmp {
            internal: NonZeroU16::new(port).unwrap(),
        }
    }

    #[test]
    fn a_v1_success_on_another_port_keeps_the_unanswered_create() {
        let now = Instant::now();
        let old = NonZeroU16::new(41641).unwrap();
        let new = NonZeroU16::new(41642).unwrap();
        let service = crate::upnp::ServiceEndpoint {
            kind: crate::upnp::ServiceKind::WanIp1,
            port: 1900,
            control_path: "/ctl".into(),
        };
        let mut rules = OwnedRules::default();
        let id = rules
            .add_pending(Rule::Upnp { internal: old }, NetGen(1), gw(), now)
            .unwrap();
        rules.record_upnp_unconfirmed(id, service.clone(), old, true);
        let expiry = now + Duration::from_secs(3600);
        rules.record_upnp_current(id, service, new, Some(expiry), now);

        let targets = rules.get(id).unwrap().ordered_upnp_targets(expiry);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].external_port, old);
        assert!(targets[0].is_permanent());
    }

    #[test]
    fn a_successful_v1_retry_replaces_a_lost_permanent_create() {
        use crate::upnp::{ServiceEndpoint, ServiceKind};
        let now = Instant::now();
        let port = NonZeroU16::new(41641).unwrap();
        let expiry = now + Duration::from_secs(3600);
        for kind in [ServiceKind::WanIp1, ServiceKind::WanIp2] {
            let service = ServiceEndpoint {
                kind,
                port: 1900,
                control_path: "/ctl".into(),
            };
            let mut rules = OwnedRules::default();
            let id = rules
                .add_pending(Rule::Upnp { internal: port }, NetGen(1), gw(), now)
                .unwrap();
            let first = rules.claim_map(id, now, false).unwrap();
            rules.record_upnp_unconfirmed(id, service.clone(), port, true);
            first.enter(0);
            rules.finish_map(id, now);

            let retry = rules.claim_map(id, now, true).unwrap();
            rules.record_upnp_unconfirmed(id, service.clone(), port, false);
            retry.enter(0);
            rules.remove_upnp_unconfirmed(id, &service, port);
            rules.record_upnp_current(id, service, port, Some(expiry), now);
            rules.commit(id, expiry);
            rules.finish_map(id, now);
            assert_eq!(
                rules.get(id).unwrap().is_permanent(),
                kind == ServiceKind::WanIp2
            );
        }
    }

    #[test]
    fn a_refused_retry_keeps_an_earlier_unanswered_upnp_create() {
        let now = Instant::now();
        let port = NonZeroU16::new(41641).unwrap();
        let service = crate::upnp::ServiceEndpoint {
            kind: crate::upnp::ServiceKind::WanIp1,
            port: 1900,
            control_path: "/ctl".to_owned(),
        };
        for permanent in [true, false] {
            let mut rules = OwnedRules::default();
            let id = rules
                .add_pending(Rule::Upnp { internal: port }, NetGen(1), gw(), now)
                .unwrap();
            let first = rules.claim_map(id, now, false).unwrap();
            rules.record_upnp_unconfirmed(id, service.clone(), port, permanent);
            first.enter(0);
            rules.finish_map(id, now); // No reply.

            let retry = rules.claim_map(id, now, true).unwrap();
            rules.record_upnp_unconfirmed(id, service.clone(), port, false);
            if !permanent {
                // The opposite order: a refused permanent fallback cannot
                // extend the earlier timed lease either.
                rules.record_upnp_unconfirmed(id, service.clone(), port, true);
            }
            retry.enter(0);
            rules.remove_upnp_unconfirmed(id, &service, port);
            rules.finish_map(id, now);
            assert_eq!(rules.get(id).unwrap().is_permanent(), permanent);
            let later = now + Duration::from_secs(86400);
            rules.drop_expired(later);
            let cleanup = rules.claim_for_close(later, Some(&gw()));
            assert_eq!(cleanup.len(), usize::from(permanent));
            if permanent {
                let targets = cleanup[0].ordered_upnp_targets(later);
                assert_eq!(targets.len(), 1);
                assert_eq!(targets[0].service, service);
                assert_eq!(targets[0].external_port, port);
            }
        }
    }

    #[test]
    fn bounded_and_renewals_reuse_the_entry() {
        let now = Instant::now();
        let mut l = OwnedRules::default();
        let a = l.add_pending(pmp(1), NetGen(1), gw(), now).unwrap();
        assert_eq!(l.live_for(&pmp(1), NetGen(1)), Some(a));
        assert_eq!(l.live_for(&pmp(1), NetGen(2)), None);
        assert_eq!(l.live_for(&pmp(2), NetGen(1)), None);
        for p in 2..=4 {
            assert!(l.add_pending(pmp(p), NetGen(1), gw(), now).is_some());
        }
        assert!(!l.has_room());
        assert!(l.add_pending(pmp(5), NetGen(1), gw(), now).is_none());
        assert_eq!(l.len(), MAX_OWNED);
    }

    #[test]
    fn orphans_are_claimed_once_and_retried_a_bounded_number_of_times() {
        let now = Instant::now();
        let mut l = OwnedRules::default();
        let a = l.add_pending(pmp(1), NetGen(1), gw(), now).unwrap();
        l.commit(a, now + Duration::from_secs(60));
        assert!(l.claim_orphans(now, None).is_empty());
        l.orphan_all();
        assert_eq!(l.claim_orphans(now, None).len(), 1);
        // Claimed: a second cleanup does not see it.
        assert!(l.claim_orphans(now, None).is_empty());
        assert!(l.finish_delete(a, false, now).is_none());
        for _ in 1..MAX_DELETE_TRIES - 1 {
            assert_eq!(l.claim_orphans(now, None).len(), 1);
            assert!(l.finish_delete(a, false, now).is_none());
        }
        assert_eq!(l.claim_orphans(now, None).len(), 1);
        assert!(l.finish_delete(a, false, now).is_some());
        assert_eq!(l.len(), 1, "unacknowledged rule remains a tombstone");
        assert!(l.claim_orphans(now, None).is_empty());
        assert_eq!(l.drop_expired(now + Duration::from_secs(60)).len(), 1);

        let b = l.add_pending(pmp(2), NetGen(1), gw(), now).unwrap();
        l.orphan(b);
        l.claim_orphans(now, None);
        assert!(l.finish_delete(b, true, now).is_none());
        assert!(l.is_empty());
    }

    #[test]
    fn forgotten_rules_are_never_claimed_but_can_be_adopted_and_count() {
        let now = Instant::now();
        let mut l = OwnedRules::default();
        let a = l.add_pending(pmp(1), NetGen(1), gw(), now).unwrap();
        l.orphan_all();
        assert_eq!(l.forget_orphans(now).len(), 1);
        assert!(!l.has_orphans());
        assert!(l.claim_orphans(now, None).is_empty());
        // Same rule, same network, a later generation: adopted.
        let p1 = NonZeroU16::new(1).unwrap();
        let mut other = gw();
        other.gw = "10.0.0.1".parse().unwrap();
        assert!(l.adopt(Proto::Pmp, p1, &other, NetGen(2)).is_none());
        assert!(l.adopt(Proto::Pcp, p1, &gw(), NetGen(2)).is_none());
        let mut refreshed = gw();
        refreshed.prefix_len = 23;
        refreshed.if_name = "renamed-interface".to_owned();
        let (id, rule) = l.adopt(Proto::Pmp, p1, &refreshed, NetGen(2)).unwrap();
        assert_eq!(
            l.get(id).unwrap().gateway,
            refreshed,
            "adoption uses the fresh validated snapshot"
        );
        assert_eq!((id, rule), (a, pmp(1)));
        assert_eq!(l.live_for(&pmp(1), NetGen(2)), Some(a));
        // Forgotten rules still count against admission until expiry.
        l.orphan_all();
        l.forget_orphans(now);
        for p in 2..=4 {
            l.add_pending(pmp(p), NetGen(2), gw(), now + Duration::from_secs(1))
                .unwrap();
        }
        assert!(l.add_pending(pmp(5), NetGen(2), gw(), now).is_none());
        assert!(l.get(a).is_some());
        assert!(l.add_pending(pmp(6), NetGen(2), gw(), now).is_none());
    }

    fn upnp(port: u16) -> Rule {
        Rule::Upnp {
            internal: NonZeroU16::new(port).unwrap(),
        }
    }

    /// Park a permanent rule for `port`.
    fn park(l: &mut OwnedRules, port: u16, now: Instant) -> RuleId {
        let id = l.add_pending(upnp(port), NetGen(1), gw(), now).unwrap();
        let service = crate::upnp::ServiceEndpoint {
            kind: crate::upnp::ServiceKind::WanIp2,
            port: 1900,
            control_path: "/ctl".to_owned(),
        };
        l.record_upnp_unconfirmed(id, service, NonZeroU16::new(port).unwrap(), true);
        l.orphan(id);
        l.defer_delete(id, now);
        assert!(l.get(id).is_none() && l.get_any(id).is_some(), "parked");
        id
    }

    /// A new create takes over the parked targets of its port. When it is never sent, or the router
    /// refuses it, the router still has the old rule, so its targets are parked again.
    #[test]
    fn targets_taken_over_by_a_create_that_came_to_nothing_are_parked_again() {
        let now = Instant::now();
        for sent in [false, true] {
            let mut l = OwnedRules::default();
            park(&mut l, 1, now);
            let id = l.add_pending(upnp(1), NetGen(1), gw(), now).unwrap();
            assert!(l.parked_entries().is_empty(), "taken over");
            if sent {
                assert!(l.park_recovered(id, now));
            } else {
                l.claim_map(id, now, false).unwrap();
                l.discard_unsent(id, now);
            }
            assert!(l.is_empty(), "no admission slot is held");
            assert_eq!(l.parked_entries().len(), 1);
            assert_eq!(l.parked_entries()[0].upnp_targets.len(), 1);
            let later = now + DELETE_RETRY_INTERVAL;
            assert_eq!(l.claim_orphans(later, Some(&gw())).len(), 1);
        }
    }

    #[test]
    fn a_full_parked_list_keeps_the_rules_whose_delete_is_running() {
        let now = Instant::now();
        let mut l = OwnedRules::default();
        let first = park(&mut l, 1, now);
        let later = now + DELETE_RETRY_INTERVAL;
        assert_eq!(l.claim_orphans(later, Some(&gw())).len(), 1);
        for port in 2..=MAX_PARKED_PERMANENT as u16 + 1 {
            park(&mut l, port, later);
        }
        assert_eq!(l.parked_entries().len(), MAX_PARKED_PERMANENT);
        assert!(l.get_any(first).is_some(), "its delete still runs");
        l.finish_delete(first, true, later);
        assert!(l.get_any(first).is_none());
    }

    #[test]
    fn stale_commit_records_the_grant() {
        let now = Instant::now();
        let mut l = OwnedRules::default();
        let a = l.add_pending(pmp(1), NetGen(1), gw(), now).unwrap();
        l.orphan_committed(a, now + Duration::from_secs(86_400));
        let e = l.get(a).unwrap();
        assert_eq!(e.state(), RuleState::Orphaned);
        assert_eq!(e.router_expiry(), now + Duration::from_secs(86_400));
        assert!(l.drop_expired(now + Duration::from_secs(60)).is_empty());
        assert_eq!(l.drop_expired(now + Duration::from_secs(86_400)).len(), 1);
    }
}

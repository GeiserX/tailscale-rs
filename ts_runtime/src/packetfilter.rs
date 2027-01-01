use std::sync::Arc;

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use tokio::sync::watch;

use crate::{Error, env::Env};

/// The latest peer-capability grants retained from control's packet-filter application rules, shared
/// from the [`PacketfilterUpdater`] to [`Runtime::whois`](crate::Runtime::whois) for flow-scoped cap
/// resolution. `Arc`-wrapped so a `watch` clone is cheap.
pub type CapGrants = Arc<Vec<ts_packetfilter_state::CapGrant>>;

pub struct PacketfilterUpdater {
    env: Env,
    pf_state: ts_packetfilter::CheckingFilter<
        ts_packetfilter::HashbrownFilter,
        ts_bart_packetfilter::BartFilter,
    >,
    /// This node's own host addresses (tailnet IPv4/IPv6 + MagicDNS + VIP-service addresses), from
    /// the latest netmap self node — the destinations shields-up ([`Env::block_incoming`]) denies.
    /// Empty until the first netmap carrying a self node.
    self_addrs: Vec<std::net::IpAddr>,
    /// Sender for the latest retained cap-grants. The control runner publishes the compiled filter
    /// on the bus (no replay), but `Runtime::whois` needs the *current* grants on demand, so they
    /// ride a `watch` cell whose receiver `Runtime` holds — mirroring `active_exit_rx`/`state_rx`.
    cap_grants_tx: watch::Sender<CapGrants>,
    /// The cap-grants control's latest packet filter carried. Kept even while
    /// [`effective_cap_grants`](Self::effective_cap_grants) withholds them, so they come back when
    /// the filter is accepted again.
    retained_cap_grants: CapGrants,
    /// Sender for the live compiled filter the peerAPI DoH source gate reads on demand
    /// ([`LiveFilterRx`]). Written here, at the point of compilation, rather than by a bus
    /// subscriber downstream: the bus has no replay (see [`LiveFilterRx`]), so this cell is what the
    /// gate reads instead of a `PacketFilterState` subscription of its own.
    live_filter_tx: LiveFilterTx,
    /// The allowed-IP prefixes of every peer control marked `UnsignedPeerAPIOnly`, keyed by node
    /// id so a delta netmap can drop one. Such a peer carries no tailnet-lock signature, so nothing
    /// control says about it is covered by the lock — including any ACL that names it. Kept here,
    /// rather than read from the peer db, because this actor is where the filter is compiled and
    /// the two have to be judged against each other at the same instant. Mirrors the `nb.peers`
    /// walk in Go's `nodeBackend.unlockedNodesPermitted`.
    unlocked_allowed_ips: std::collections::BTreeMap<ts_control::NodeId, Vec<ipnet::IpNet>>,
    /// Whether the compiled filter currently in [`pf_state`](Self::pf_state) grants one of those
    /// peers network access. While set, the published filter is a deny-all instead of the compiled
    /// one — Go's `packetFilter = nil`. Re-derived on every netmap that moves either side.
    unlocked_nodes_permitted: bool,
    /// Sender for [`InvalidPacketFilterRx`]: mirrors
    /// [`unlocked_nodes_permitted`](Self::unlocked_nodes_permitted) out to
    /// [`Runtime::status`](crate::Runtime::status), which reports it as a health warning.
    invalid_filter_tx: InvalidPacketFilterTx,
    /// Self node's single-IP addresses and non-empty capabilities (Go `nodeBackend.nodeByAddr` +
    /// `Node.CapMap`).
    self_node_caps: Option<NodeCapEntry>,
    /// Known peers' single-IP addresses, non-empty capabilities, and unsigned flag, keyed by
    /// [`ts_control::NodeId`] so deltas, removals, and `PeerChange` patches update in place.
    peer_caps: std::collections::BTreeMap<ts_control::NodeId, NodeCapEntry>,
    /// Every capability name a `cap:` source of the compiled filter names. The source-IP table
    /// keeps only these, so a packet from a peer holding many capabilities carries at most the few
    /// the ACL can test into the per-packet match (Go only calls `hasCap` for a rule's `SrcCaps`,
    /// `wgengine/filter/match.go:44-53`).
    rule_caps: std::collections::BTreeSet<String>,
    /// Pre-built source-IP capability table embedded in the published
    /// [`ts_packetfilter::NodeCapsFilter`]. Rebuilt only when self or peer cap state, or the set of
    /// capabilities the filter names, changes. Empty when no tracked node holds a capability the
    /// filter names; the published filter is then not wrapped at all.
    src_caps: Arc<ts_packetfilter::NodeCapTable>,
}

#[derive(Clone, PartialEq, Eq)]
struct NodeCapEntry {
    addrs: Vec<std::net::IpAddr>,
    caps: Arc<[String]>,
    unsigned_peer_api_only: bool,
}

impl NodeCapEntry {
    fn from_node(node: &ts_control::Node) -> Self {
        // Go `nodeBackend.updateNodeByAddrLocked` (`ipn/ipnlocal/node_backend.go:756-762`):
        // only single-IP prefixes (`/32`, `/128`) in `Node.Addresses` index the node.
        // Deduplicate so one node listing an address twice still counts as a single claimant.
        let mut addrs: Vec<std::net::IpAddr> = node
            .addresses
            .iter()
            .filter(|pfx| pfx.prefix_len() == pfx.max_prefix_len())
            .map(ipnet::IpNet::addr)
            .collect();
        addrs.sort_unstable();
        addrs.dedup();
        Self {
            addrs,
            caps: non_empty_caps(&node.cap_map),
            unsigned_peer_api_only: node.unsigned_peer_api_only,
        }
    }
}

fn non_empty_caps(cap_map: &ts_control::NodeCapMap) -> Arc<[String]> {
    // Go `LocalBackend.srcIPHasCapForFilter` (`ipn/ipnlocal/local.go:9645-9649`): an empty
    // capability name never matches.
    cap_map
        .keys()
        .filter(|cap| !cap.is_empty())
        .cloned()
        .collect::<Vec<_>>()
        .into()
}

/// The text of the health warning raised while control's packet filter is rejected for granting an
/// unlocked peer access — Go's `invalidPacketFilterWarnable` (code `invalid-packet-filter`,
/// `SeverityHigh`) in `ipn/ipnlocal/local.go`, word for word.
pub const INVALID_PACKET_FILTER_WARNING: &str = "The coordination server sent an invalid packet \
     filter permitting traffic to unlocked nodes; rejecting all packets for safety";

/// The rejection of the current packet filter, if it is rejected, with the time it began (Go
/// `health.SetUnhealthy(invalidPacketFilterWarnable)` / `SetHealthy`). A `watch` for the same reason
/// [`CapGrants`] rides one: `Runtime::status` reads the current value on demand.
pub(crate) type InvalidPacketFilterRx = crate::failure::FailureRx;

/// The writing half of [`InvalidPacketFilterRx`], held by [`PacketfilterUpdater`].
pub(crate) type InvalidPacketFilterTx = crate::failure::FailureTx;

/// The health warnings [`Status::health`](crate::Status::health) reports, given whether the
/// invalid-packet-filter warning is raised. Go's `ipnstate.Status.Health` is the text of every
/// unhealthy warnable; this helper supplies the packet-filter warning.
#[cfg(test)]
pub(crate) fn health_warnings(invalid_packet_filter: bool) -> Vec<String> {
    if invalid_packet_filter {
        vec![INVALID_PACKET_FILTER_WARNING.to_string()]
    } else {
        Vec::new()
    }
}

#[derive(Clone)]
pub struct PacketFilterState(pub Arc<dyn ts_packetfilter::Filter + Send + Sync>);

/// The live inbound packet filter, as an L7 peerAPI gate reads it on demand.
///
/// The peerAPI DoH gate ([`peerapi_doh::dns_source_allowed`](crate::peerapi_doh::dns_source_allowed))
/// has to consult the *current* filter when a peer's query arrives, so it rides a `watch` cell
/// alongside the shared `DnsView` — the same shape [`CapGrants`] uses for `Runtime::whois`.
///
/// The cell is written directly by [`PacketfilterUpdater`]. The bus now guarantees ordered
/// delivery to registered consumers, and runtime startup waits for security subscribers before
/// control can publish. It still has no replay for late readers. This cell gives the L7 gate the
/// current compiled filter without a second mailbox hop, even while its actor handles a query.
///
/// Control-to-updater delivery uses the guaranteed bus. Compilation and publication remain
/// asynchronous: queued revocations take effect when processed, not atomically at control receipt.
///
/// `None` means no filter has been compiled yet (no netmap since start). That is a **deny** for the
/// gate, not an "allow until control speaks": Go's `isPeerAPIDNSAllowed` returns false outright when
/// `b.filterAtomic.Load()` is nil.
pub(crate) type LiveFilterRx = watch::Receiver<Option<PacketFilterState>>;

/// The writing half of [`LiveFilterRx`], held by [`PacketfilterUpdater`]. Created by
/// `Runtime::spawn` before either end's actor spawns, so neither end depends on start-up order.
pub(crate) type LiveFilterTx = watch::Sender<Option<PacketFilterState>>;

impl kameo::Actor for PacketfilterUpdater {
    type Args = (
        Env,
        watch::Sender<CapGrants>,
        LiveFilterTx,
        InvalidPacketFilterTx,
    );
    type Error = Error;

    async fn on_start(
        (env, cap_grants_tx, live_filter_tx, invalid_filter_tx): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;

        Ok(Self {
            env,
            pf_state: Default::default(),
            self_addrs: Vec::new(),
            cap_grants_tx,
            retained_cap_grants: Default::default(),
            live_filter_tx,
            unlocked_allowed_ips: Default::default(),
            unlocked_nodes_permitted: false,
            invalid_filter_tx,
            self_node_caps: None,
            peer_caps: Default::default(),
            rule_caps: Default::default(),
            src_caps: Arc::new(ts_packetfilter::NodeCapTable::new()),
        })
    }
}

impl PacketfilterUpdater {
    /// The filter to hand the dataplane: the live control-derived one, unless control has been
    /// caught granting an unlocked peer network access, in which case none of it is installed.
    fn published_filter(&self) -> PacketFilterState {
        if self.unlocked_nodes_permitted {
            // Control handed us an ACL that grants network access to a peer outside tailnet lock's
            // coverage, so the whole filter is untrustworthy and none of it is installed. Deny-all,
            // not allow-all: Go replaces the match list with `nil` and builds the filter from that,
            // which admits nothing. The shields-up wrapper still goes on when it is enabled, so a
            // dropped packet is still reported to the peer as a shields-up drop rather than an ACL
            // one.
            self.wrap_for_publication(ts_packetfilter::HashbrownFilter::default())
        } else if self.src_caps.is_empty() {
            // No source address holds a capability the filter names, so every `cap:` source is
            // already unmatchable: publish the filter bare and keep the per-packet lookup off the
            // path entirely.
            self.wrap_for_publication(self.pf_state.clone())
        } else {
            self.wrap_for_publication(ts_packetfilter::NodeCapsFilter::new(
                self.pf_state.clone(),
                Arc::clone(&self.src_caps),
            ))
        }
    }

    /// The cap-grants to publish to WhoIs and the peerAPI handler gates. In Go a peer's
    /// capabilities come from the installed filter itself (`nodeBackend.peerCapsLocked` calls
    /// `filt.CapsWithValues`, `ipn/ipnlocal/node_backend.go:455-479`), so when that filter is built
    /// without control's rules it carries no capabilities either: the deny-all that replaces a
    /// filter granting an unlocked peer access (`packetFilter = nil`,
    /// `ipn/ipnlocal/local.go:3636-3638`, then `filter.New(nil, ...)`) and the shields-up filter
    /// (`filter.NewShieldsUpFilter`, `ipn/ipnlocal/local.go:3719-3721`,
    /// `wgengine/filter/filter.go:208-216`). Withhold the grants in both cases, so a rejected
    /// filter cannot still award `file-send` or `ingress`.
    fn effective_cap_grants(&self) -> CapGrants {
        if self.unlocked_nodes_permitted || self.env.block_incoming {
            CapGrants::default()
        } else {
            self.retained_cap_grants.clone()
        }
    }

    /// Apply shields-up to whichever filter is being published, when [`Env::block_incoming`] is
    /// set: inbound packets destined to one of this node's own addresses are dropped (refuse
    /// inbound peer connections terminating on us), while forwarded transit and replies handled by
    /// the underlying ACL pass through. A no-op wrapper when shields-up is off, so the non-shielded
    /// path is byte-for-byte the prior behavior.
    fn wrap_for_publication(
        &self,
        inner: impl ts_packetfilter::Filter + Send + Sync + 'static,
    ) -> PacketFilterState {
        if self.env.block_incoming {
            PacketFilterState(Arc::new(ts_packetfilter::ShieldsUpFilter {
                inner,
                self_addrs: self.self_addrs.clone(),
            }))
        } else {
            PacketFilterState(Arc::new(inner))
        }
    }

    /// Re-track the unlocked (`UnsignedPeerAPIOnly`) peers this netmap carries, reporting whether
    /// the tracked set changed. A full peer set replaces; a delta upserts and removes. Field-level
    /// `PeerChange` patches are deliberately not consulted: the wire form carries neither
    /// `UnsignedPeerAPIOnly` nor `AllowedIPs`, so a patch can never move either side of this.
    fn track_unlocked_peers(&mut self, state_update: &ts_control::StateUpdate) -> bool {
        let Some(peer_update) = state_update.peer_update.as_ref() else {
            return false;
        };

        let before = self.unlocked_allowed_ips.clone();
        match peer_update {
            ts_control::PeerUpdate::Full(peers) => {
                self.unlocked_allowed_ips = peers
                    .iter()
                    .filter(|peer| peer.unsigned_peer_api_only)
                    .map(|peer| (peer.id, peer.accepted_routes.clone()))
                    .collect();
            }
            ts_control::PeerUpdate::Delta { upsert, remove }
            | ts_control::PeerUpdate::Rebuild { upsert, remove, .. } => {
                // Remove first, then upsert: Go applies `PeersRemoved` before `PeersChanged`
                // (`control/controlclient/map.go:582-589`), and `Rebuild` is defined as remove then
                // upsert. An id in both lists is still a peer afterwards.
                for id in remove {
                    self.unlocked_allowed_ips.remove(id);
                }
                for peer in upsert {
                    if peer.unsigned_peer_api_only {
                        self.unlocked_allowed_ips
                            .insert(peer.id, peer.accepted_routes.clone());
                    } else {
                        // A peer that control has since signed is no longer unlocked.
                        self.unlocked_allowed_ips.remove(&peer.id);
                    }
                }
            }
        }
        self.unlocked_allowed_ips != before
    }

    /// Re-run Go's `unlockedNodesPermitted` over the compiled filter and the tracked unlocked
    /// peers, returning whether the verdict changed. Logged on every transition, in both
    /// directions, because "the ACL this node is enforcing is not the one control sent" is not
    /// something an operator should have to infer from dropped traffic.
    fn reassess_unlocked_nodes(&mut self) -> bool {
        let allowed: Vec<ipnet::IpNet> = self
            .unlocked_allowed_ips
            .values()
            .flatten()
            .copied()
            .collect();
        let permitted = self
            .pf_state
            .0
            .values()
            .any(|ruleset| ts_packetfilter::permits_unlocked_nodes(ruleset, &allowed));

        if permitted == self.unlocked_nodes_permitted {
            return false;
        }
        if permitted {
            tracing::warn!(
                unlocked_peers = self.unlocked_allowed_ips.len(),
                "control's packet filter grants network access to a peer outside tailnet lock \
                 (UnsignedPeerAPIOnly); ignoring the whole filter"
            );
        } else {
            tracing::info!("control's packet filter no longer grants an unlocked peer access");
        }
        self.unlocked_nodes_permitted = permitted;
        // Go raises `invalidPacketFilterWarnable` on the same transition and clears it once the
        // filter is acceptable again, so the rejection reaches `Status` and not only the log.
        crate::failure::publish_failure(
            &self.invalid_filter_tx,
            permitted.then(|| INVALID_PACKET_FILTER_WARNING.to_owned()),
        );
        true
    }

    /// Update tracked self and peer node capabilities from `state_update`. Returns whether any
    /// tracked entry changed; [`rebuild_src_caps`](Self::rebuild_src_caps) turns them into the
    /// published table.
    ///
    /// Mirrors the inputs of Go's `nodeBackend.updateNodeByAddrLocked`
    /// (`ipn/ipnlocal/node_backend.go:749-771`): the self node and the peer set, kept in step with
    /// full sets, deltas, removals and `PeerChange` patches.
    fn track_node_caps(&mut self, state_update: &ts_control::StateUpdate) -> bool {
        let mut dirty = false;

        if let Some(self_node) = state_update.node.as_ref() {
            let entry = NodeCapEntry::from_node(self_node);
            if self.self_node_caps.as_ref() != Some(&entry) {
                self.self_node_caps = Some(entry);
                dirty = true;
            }
        }

        if let Some(peer_update) = state_update.peer_update.as_ref() {
            match peer_update {
                ts_control::PeerUpdate::Full(peers) => {
                    let next: std::collections::BTreeMap<_, _> = peers
                        .iter()
                        .map(|peer| (peer.id, NodeCapEntry::from_node(peer)))
                        .collect();
                    if self.peer_caps != next {
                        self.peer_caps = next;
                        dirty = true;
                    }
                }
                ts_control::PeerUpdate::Delta { upsert, remove }
                | ts_control::PeerUpdate::Rebuild { upsert, remove, .. } => {
                    // Remove first, then upsert: Go applies `PeersRemoved` before `PeersChanged`
                    // (`control/controlclient/map.go:582-589`), and `Rebuild` is defined as remove
                    // then upsert. An id in both lists is still a peer afterwards.
                    for id in remove {
                        if self.peer_caps.remove(id).is_some() {
                            dirty = true;
                        }
                    }
                    for peer in upsert {
                        let entry = NodeCapEntry::from_node(peer);
                        if self.peer_caps.get(&peer.id) != Some(&entry) {
                            self.peer_caps.insert(peer.id, entry);
                            dirty = true;
                        }
                    }
                }
            }
        }

        // Go `mapSession.updateStateFromResponse` applies `PeersChangedPatch` after the peer
        // set (`control/controlclient/map.go:621`). A patch for an unknown id creates nothing.
        for patch in &state_update.peer_patches {
            if let Some(cap_map) = &patch.cap_map
                && let Some(entry) = self.peer_caps.get_mut(&patch.id)
            {
                let next_caps = non_empty_caps(cap_map);
                if entry.caps != next_caps {
                    entry.caps = next_caps;
                    dirty = true;
                }
            }
        }

        dirty
    }

    /// Collect every capability name a `cap:` source of the compiled filter names.
    fn collect_rule_caps(&self) -> std::collections::BTreeSet<String> {
        self.pf_state
            .0
            .values()
            .flatten()
            .flat_map(|rule| rule.src.caps.iter())
            .filter(|cap| !cap.is_empty())
            .cloned()
            .collect()
    }

    /// Rebuild [`src_caps`](Self::src_caps) from the tracked nodes, returning whether it changed.
    ///
    /// Go `nodeBackend.updateNodeByAddrLocked` (`ipn/ipnlocal/node_backend.go:749-771`) indexes
    /// each single-IP address to the last node listing it, and `LocalBackend.srcIPHasCapForFilter`
    /// (`ipn/ipnlocal/local.go:9644-9660`) answers from that node (denying when
    /// `UnsignedPeerAPIOnly` or lacking the cap). Because our inbound source filter
    /// (`src_filter.rs`) builds over `PeerDb`'s `HashMap` and may select a different owner than
    /// ascending-ID order when two nodes claim the same address, we fail closed and withhold
    /// capability grants for any address claimed by more than one node, keeping grants only for
    /// unambiguous signed sources. Only the capabilities the filter names are kept; the answer for
    /// every other name is "no" either way (`wgengine/filter/match.go:42-54`).
    fn rebuild_src_caps(&mut self) -> bool {
        let rule_caps = &self.rule_caps;
        let mut claimant_count: std::collections::HashMap<std::net::IpAddr, usize> =
            std::collections::HashMap::new();
        for entry in self.self_node_caps.iter().chain(self.peer_caps.values()) {
            for &addr in &entry.addrs {
                *claimant_count.entry(addr).or_insert(0) += 1;
            }
        }

        let mut table = ts_packetfilter::NodeCapTable::new();
        for entry in self.self_node_caps.iter().chain(self.peer_caps.values()) {
            if entry.unsigned_peer_api_only {
                continue;
            }
            let held: Vec<String> = entry
                .caps
                .iter()
                .filter(|cap| rule_caps.contains(cap.as_str()))
                .cloned()
                .collect();
            if held.is_empty() {
                continue;
            }
            let held: Arc<[String]> = held.into();
            for &addr in &entry.addrs {
                if claimant_count.get(&addr).copied().unwrap_or(0) == 1 {
                    table.insert(addr, Arc::clone(&held));
                }
            }
        }

        if table == *self.src_caps {
            return false;
        }
        self.src_caps = Arc::new(table);
        true
    }
}

impl Message<Arc<ts_control::StateUpdate>> for PacketfilterUpdater {
    type Reply = ();

    async fn handle(
        &mut self,
        state_update: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        // Track this node's own addresses (for the shields-up deny set) whenever the netmap carries a
        // self node — independent of the packet-filter ruleset, which may update on a different
        // response. The published filter holds a copy of them, so a change publishes it again below:
        // the node takes a new address at once, and Go drops every inbound connection with shields
        // up, whatever address it is for.
        let mut self_addrs_changed = false;
        if self.env.block_incoming
            && let Some(self_node) = state_update.node.as_ref()
        {
            let addrs = self_node_addresses(self_node);
            self_addrs_changed = addrs != self.self_addrs;
            self.self_addrs = addrs;
        }

        // Retain the cap-grants for flow-scoped WhoIs and the peerAPI gates. They ride the same
        // response as the compiled filter (`Some` exactly when `packetfilter` is `Some`). They are
        // published below, once this response's filter verdict is known.
        let grants_changed = match &state_update.cap_grants {
            Some(grants) => {
                self.retained_cap_grants = Arc::new(grants.clone());
                true
            }
            None => false,
        };

        // Track the unlocked peers *before* judging the filter: a single response carries both, and
        // a filter compiled against last response's peer set is exactly the gap this check closes.
        let peers_changed = self.track_unlocked_peers(&state_update);
        let caps_dirty = self.track_node_caps(&state_update);

        let filter_changed = match &state_update.packetfilter {
            Some((pf_ruleset, pf_map)) => {
                ts_packetfilter_state::apply_update(&mut self.pf_state, pf_ruleset.clone(), pf_map);
                tracing::trace!(updated_packet_filter = ?self.pf_state.0);
                true
            }
            None => false,
        };

        // The capability table depends on both the nodes and the names the filter tests.
        if filter_changed {
            self.rule_caps = self.collect_rule_caps();
        }
        let caps_changed = (caps_dirty || filter_changed) && self.rebuild_src_caps();

        if !filter_changed && !peers_changed && !caps_changed && !self_addrs_changed {
            if grants_changed {
                self.cap_grants_tx.send_replace(self.effective_cap_grants());
            }
            return;
        }

        // Go re-runs this whenever either side moves, so a netmap that only *adds* an unlocked peer
        // invalidates a filter that was fine when it was compiled.
        let verdict_changed = if filter_changed || peers_changed {
            self.reassess_unlocked_nodes()
        } else {
            false
        };

        // `send_replace` keeps the latest current even with no active receiver. Written before the
        // filter cell, so a reader that sees the new filter never pairs it with the grants of a
        // filter that was rejected.
        if grants_changed || verdict_changed {
            self.cap_grants_tx.send_replace(self.effective_cap_grants());
        }

        // Republish on an update of only the capabilities or our own addresses only once a filter has
        // already been compiled, so `live_filter_tx` stays `None` until control sends a packet
        // filter.
        let republish =
            (caps_changed || self_addrs_changed) && self.live_filter_tx.borrow().is_some();
        if !filter_changed && !verdict_changed && !republish {
            return;
        }

        let filter = self.published_filter();

        // The L7 gate's copy first, and by assignment rather than by publication: the cell can
        // neither drop it nor deliver it out of order, so the peerAPI DoH gate can never be left
        // refusing peers against a filter older than the one the dataplane is enforcing. See
        // [`LiveFilterRx`] for why the bus alone is not enough for this consumer.
        self.live_filter_tx.send_replace(Some(filter.clone()));

        if let Err(e) = self.env.publish(filter).await {
            tracing::error!(error = %e, "publishing packet filter state");
        }
    }
}

/// This node's own host addresses for the shields-up deny set: both tailnet addresses, both
/// MagicDNS service addresses, and the VIP-service addresses control assigned.
///
/// The IPv6 ones are in the set whatever `Config::enable_ipv6` says. That flag does not decide what
/// the host can receive: in TUN mode the packet goes to the kernel, not to our netstack. Go drops
/// every inbound connection with shields up, of either family (v1.106.0
/// `wgengine/filter/filter.go:208-216`).
fn self_node_addresses(self_node: &ts_control::Node) -> Vec<std::net::IpAddr> {
    let own = &self_node.tailnet_address;
    let mut addrs: Vec<std::net::IpAddr> = Vec::new();
    for addr in [own.ipv4.addr().into(), own.ipv6.addr().into()]
        .into_iter()
        .chain([
            core::net::Ipv4Addr::new(100, 100, 100, 100).into(),
            core::net::Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53).into(),
        ])
        .chain(self_node.service_addresses())
    {
        let addr: std::net::IpAddr = addr;
        if !addr.is_unspecified() && !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    addrs
}

#[cfg(test)]
mod unlocked_node_tests {
    //! Go refuses to install a packet filter that grants network access to a peer control marked
    //! `UnsignedPeerAPIOnly` — `packetFilterPermitsUnlockedNodes` in `ipn/ipnlocal/local.go`,
    //! reached from `nodeBackend.unlockedNodesPermitted`, at
    //! `023255e8a27ec9f6a21d24e3eda21c052ff72af3`. Such a peer carries no tailnet-lock signature,
    //! so the lock covers nothing control says about it; the route clamp closes `AllowedIPs`, and
    //! this closes the other door, where control writes the peer's own address into the ACL
    //! instead.
    //!
    //! These drive the production `PacketfilterUpdater` over real netmaps and read the filter it
    //! publishes, so they fail if the check is removed anywhere along that path.

    use std::sync::Arc;

    use kameo::actor::Spawn;
    use tokio::sync::watch;
    use ts_control::{Node, StableNodeId, TailnetAddress};
    use ts_packetfilter::FilterExt;

    use super::*;

    fn forwarder_cfg() -> crate::env::ForwarderConfig {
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
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
            ingress_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Stand up the production updater, returning it with the live-filter cell and the
    /// invalid-packet-filter health cell it writes — the same cell `Runtime::status` reads.
    fn updater_with_health() -> (
        ActorRef<PacketfilterUpdater>,
        LiveFilterRx,
        InvalidPacketFilterRx,
    ) {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env =
            crate::env::Env::new(ts_keys::NodeState::generate(), shutdown_rx, forwarder_cfg());
        let (cap_grants_tx, _cap_grants_rx) = watch::channel(Default::default());
        let (filter_tx, filter_rx) = watch::channel(None);
        let (health_tx, health_rx) = watch::channel(None);
        let updater = PacketfilterUpdater::spawn((env, cap_grants_tx, filter_tx, health_tx));
        (updater, filter_rx, health_rx)
    }

    struct Pause {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    impl Message<Pause> for PacketfilterUpdater {
        type Reply = ();
        async fn handle(&mut self, pause: Pause, _: &mut Context<Self, ()>) {
            pause.entered.notify_one();
            pause.release.notified().await;
        }
    }

    /// Exercise a real incremental security consumer, not just a bus test double.
    #[tokio::test]
    async fn a_filter_delta_revocation_survives_a_saturated_mailbox() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (_shutdown, shutdown_rx) = watch::channel(false);
            let env = crate::Env::new(ts_keys::NodeState::generate(), shutdown_rx, forwarder_cfg());
            let (cap_tx, _cap_rx) = watch::channel(Default::default());
            let (filter_tx, mut filter_rx) = watch::channel(None);
            let (health_tx, _health_rx) = watch::channel(None);
            let updater = PacketfilterUpdater::spawn_with_mailbox(
                (env.clone(), cap_tx, filter_tx, health_tx),
                kameo::mailbox::bounded(1),
            );
            updater.wait_for_startup_result().await.unwrap();
            let mut grant = Arc::try_unwrap(netmap(None, None)).unwrap();
            grant.packetfilter = Some((
                None,
                [("exit".to_owned(), Some(vec![tcp_rule("100.64.0.0/24")]))].into(),
            ));
            env.publish(Arc::new(grant)).await.unwrap();
            filter_rx.changed().await.unwrap();
            assert!(admits(&filter_rx, "100.64.0.9"));

            let entered = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            updater
                .tell(Pause {
                    entered: entered.clone(),
                    release: release.clone(),
                })
                .await
                .unwrap();
            entered.notified().await;
            for _ in 0..128 {
                env.publish(netmap(None, None)).await.unwrap();
            }
            let mut revoke = Arc::try_unwrap(netmap(None, None)).unwrap();
            revoke.packetfilter = Some((None, [("exit".to_owned(), None)].into()));
            env.publish(Arc::new(revoke)).await.unwrap();
            while updater.mailbox_sender().capacity() != Some(0) {
                tokio::task::yield_now().await;
            }
            assert!(admits(&filter_rx, "100.64.0.9"));
            release.notify_one();
            filter_rx.changed().await.unwrap();
            assert!(!admits(&filter_rx, "100.64.0.9"));
            updater.kill();
            env.bus.kill();
        })
        .await
        .unwrap();
    }

    /// Go raises `invalidPacketFilterWarnable` when it rejects the filter and clears it when the
    /// filter is acceptable again. Without it a node dropping all inbound traffic tells the
    /// operator nothing outside its logs.
    #[tokio::test]
    async fn a_rejected_filter_raises_the_health_warning_and_recovery_clears_it() {
        let (updater, mut filter_rx, health_rx) = updater_with_health();

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Full(vec![peer(9, false)])),
                Some(vec![tcp_rule("100.64.0.0/24")]),
            ),
        )
        .await;
        assert!(
            health_warnings(health_rx.borrow().is_some()).is_empty(),
            "an accepted filter raises no warning"
        );

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Delta {
                    upsert: vec![peer(9, true)],
                    remove: vec![],
                }),
                None,
            ),
        )
        .await;
        assert_eq!(
            health_warnings(health_rx.borrow().is_some()),
            vec![INVALID_PACKET_FILTER_WARNING.to_string()],
            "rejecting the filter must raise Go's invalid-packet-filter warning"
        );

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Delta {
                    upsert: vec![],
                    remove: vec![9],
                }),
                None,
            ),
        )
        .await;
        assert!(
            health_warnings(health_rx.borrow().is_some()).is_empty(),
            "the warning clears once the filter is acceptable again"
        );
    }

    /// A peer at `100.64.0.<id>`, `unsigned_peer_api_only` as given. `accepted_routes` mirrors what
    /// `From<ts_control_serde::Node>` produces: its own address, since the #365 clamp has already
    /// run by the time a `Node` exists.
    fn peer(id: i64, unsigned: bool) -> Node {
        let v4: ipnet::IpNet = format!("100.64.0.{id}/32").parse().unwrap();
        Node {
            id,
            stable_id: StableNodeId(format!("n{id}")),
            hostname: format!("peer{id}"),
            user_id: 0,
            tailnet: None,
            tags: vec![],
            addresses: vec![v4],
            tailnet_address: TailnetAddress {
                ipv4: v4.to_string().parse().unwrap(),
                ipv6: "fd7a::1/128".parse().unwrap(),
            },
            node_key: [0u8; 32].into(),
            node_key_expiry: None,
            expired: false,
            online: None,
            last_seen: None,
            key_signature: vec![],
            machine_key: None,
            disco_key: None,
            accepted_routes: vec![v4],
            underlay_addresses: vec![],
            derp_region: None,
            cap: Default::default(),
            cap_map: Default::default(),
            peerapi_port: None,
            peerapi_dns_proxy: false,
            is_wireguard_only: false,
            exit_node_dns_resolvers: vec![],
            stable_tailnet_id: None,
            peer_relay: false,
            ssh_host_keys: vec![],
            service_vips: Default::default(),
            unsigned_peer_api_only: unsigned,
            extra: Default::default(),
        }
    }

    /// A rule letting `src` reach this node on every TCP port.
    fn tcp_rule(src: &str) -> ts_packetfilter::Rule {
        ts_packetfilter::Rule {
            src: ts_packetfilter::SrcMatch {
                pfxs: vec![src.parse().unwrap()],
                caps: vec![],
            },
            protos: vec![ts_packetfilter::IpProto::TCP],
            dst: vec![ts_packetfilter::DstMatch {
                ports: 0..=u16::MAX,
                ips: vec!["100.64.0.1/32".parse().unwrap()],
            }],
        }
    }

    /// A netmap update carrying whichever of the peer set and the packet filter is given.
    fn netmap(
        peer_update: Option<ts_control::PeerUpdate>,
        rules: Option<Vec<ts_packetfilter::Rule>>,
    ) -> Arc<ts_control::StateUpdate> {
        Arc::new(ts_control::StateUpdate {
            session_handle: None,
            seq: 0,
            keep_alive: false,
            derp: None,
            node: None,
            peer_update,
            peer_patches: Vec::new(),
            user_profiles: Vec::new(),
            ping: None,
            packetfilter: rules.map(|r| (Some(r), Default::default())),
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

    /// Ask the published filter whether `src` may open TCP 22 on this node — the same question the
    /// inbound dataplane asks.
    fn admits(filter_rx: &LiveFilterRx, src: &str) -> bool {
        let filter = filter_rx.borrow().clone().expect("a filter was published");
        filter.0.can_access(
            &ts_packetfilter::PacketInfo {
                src: src.parse().unwrap(),
                dst: "100.64.0.1".parse().unwrap(),
                ip_proto: ts_packetfilter::IpProto::TCP,
                port: 22,
                l4: ts_packetfilter::L4Header::Unknown,
            },
            core::iter::empty(),
        )
    }

    /// Deliver a netmap and wait for the updater to republish. Every netmap in these tests moves
    /// either the filter or the verdict, so each one is followed by exactly one write to the cell.
    async fn deliver(
        updater: &ActorRef<PacketfilterUpdater>,
        filter_rx: &mut LiveFilterRx,
        update: Arc<ts_control::StateUpdate>,
    ) {
        filter_rx.mark_unchanged();
        updater.tell(update).await.expect("netmap delivered");
        tokio::time::timeout(std::time::Duration::from_secs(5), filter_rx.changed())
            .await
            .expect("the updater republished within five seconds")
            .expect("the live-filter cell is still open");
    }

    /// The whole filter goes, not just the unlocked peer's rule. Upstream drops the match list
    /// wholesale on the reasoning that a control server writing this ACL is broken or malicious, so
    /// nothing else it sent in the same filter is trustworthy either.
    #[tokio::test]
    async fn an_acl_granting_an_unlocked_peer_access_is_ignored_wholesale() {
        let (updater, mut filter_rx, health_rx) = updater_with_health();

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Full(vec![
                    peer(9, true),
                    peer(10, false),
                ])),
                Some(vec![tcp_rule("100.64.0.9/32"), tcp_rule("100.64.0.10/32")]),
            ),
        )
        .await;

        assert!(
            !admits(&filter_rx, "100.64.0.9"),
            "an ACL naming a peer outside tailnet lock must not be installed"
        );
        assert!(
            !admits(&filter_rx, "100.64.0.10"),
            "the rest of that filter must go with it, not be kept as a partial ACL"
        );
        // Dropping every inbound packet must not be visible only in the logs: Go raises
        // `invalidPacketFilterWarnable`, which reaches `ipnstate.Status.Health`.
        assert_eq!(
            health_warnings(health_rx.borrow().is_some()),
            vec![INVALID_PACKET_FILTER_WARNING.to_string()],
            "a rejected filter must raise the invalid-packet-filter health warning"
        );
    }

    /// The negative direction, without which the test above would pass against a filter that simply
    /// never installs anything: the identical ACL, with the peer signed, is installed as sent.
    #[tokio::test]
    async fn the_same_acl_is_installed_when_no_peer_is_unlocked() {
        let (updater, mut filter_rx, health_rx) = updater_with_health();

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Full(vec![
                    peer(9, false),
                    peer(10, false),
                ])),
                Some(vec![tcp_rule("100.64.0.9/32"), tcp_rule("100.64.0.10/32")]),
            ),
        )
        .await;

        assert!(admits(&filter_rx, "100.64.0.9"));
        assert!(admits(&filter_rx, "100.64.0.10"));
        assert!(
            health_warnings(health_rx.borrow().is_some()).is_empty(),
            "an accepted filter raises no health warning"
        );
    }

    /// Either side can move first. A filter that was valid when it was compiled becomes invalid the
    /// moment control adds an unlocked peer the ACL already covers — and that netmap carries no
    /// packet filter at all, so a check wired only to the filter update would miss it.
    #[tokio::test]
    async fn an_unlocked_peer_arriving_later_invalidates_the_installed_filter() {
        let (updater, mut filter_rx, health_rx) = updater_with_health();

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Full(vec![peer(9, false)])),
                Some(vec![tcp_rule("100.64.0.0/24")]),
            ),
        )
        .await;
        assert!(
            admits(&filter_rx, "100.64.0.9"),
            "a filter with no unlocked peer in the netmap is installed"
        );
        assert!(health_rx.borrow().is_none());

        // Peers only: control marks the same peer unsigned, and sends no new ACL.
        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Delta {
                    upsert: vec![peer(9, true)],
                    remove: vec![],
                }),
                None,
            ),
        )
        .await;
        assert!(
            !admits(&filter_rx, "100.64.0.9"),
            "an unlocked peer appearing under an existing ACL must invalidate that ACL"
        );
        assert!(
            health_rx.borrow().is_some(),
            "invalidating an installed filter from a peers-only netmap raises the warning too"
        );
    }

    /// And back again: the filter is set aside, not destroyed, so once the unlocked peer leaves the
    /// netmap the ACL control sent is enforced again without control having to resend it.
    #[tokio::test]
    async fn removing_the_unlocked_peer_restores_the_filter() {
        let (updater, mut filter_rx, health_rx) = updater_with_health();

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Full(vec![peer(9, true)])),
                Some(vec![tcp_rule("100.64.0.0/24")]),
            ),
        )
        .await;
        assert!(!admits(&filter_rx, "100.64.0.9"));
        assert!(health_rx.borrow().is_some());

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Delta {
                    upsert: vec![],
                    remove: vec![9],
                }),
                None,
            ),
        )
        .await;
        assert!(
            admits(&filter_rx, "100.64.0.9"),
            "the compiled filter is set aside while an unlocked peer is present, not dropped"
        );
        assert!(
            health_rx.borrow().is_none(),
            "the warning clears once the filter is acceptable again (Go `SetHealthy`)"
        );
    }

    /// A filter control sent with a `file-send` grant to `100.64.0.0/24`.
    fn netmap_with_grant(
        peer_update: Option<ts_control::PeerUpdate>,
    ) -> Arc<ts_control::StateUpdate> {
        let mut update =
            Arc::try_unwrap(netmap(peer_update, Some(vec![tcp_rule("100.64.0.0/24")]))).unwrap();
        update.cap_grants = Some(vec![ts_packetfilter_state::CapGrant {
            src_pfxs: vec!["100.64.0.0/24".parse().unwrap()],
            src_node_caps: Vec::new(),
            dst_pfxs: vec!["100.64.0.1/32".parse().unwrap()],
            caps: [("https://tailscale.com/cap/file-send".to_owned(), Vec::new())].into(),
        }]);
        Arc::new(update)
    }

    /// Stand up the production updater with `block_incoming` as given, returning the live-filter
    /// and cap-grant cells it writes.
    fn updater_with_grants(
        block_incoming: bool,
    ) -> (
        ActorRef<PacketfilterUpdater>,
        LiveFilterRx,
        watch::Receiver<CapGrants>,
    ) {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let cfg = crate::env::ForwarderConfig {
            block_incoming,
            ..forwarder_cfg()
        };
        let env = crate::env::Env::new(ts_keys::NodeState::generate(), shutdown_rx, cfg);
        let (cap_grants_tx, cap_grants_rx) = watch::channel(Default::default());
        let (filter_tx, filter_rx) = watch::channel(None);
        let (health_tx, _health_rx) = watch::channel(None);
        let updater = PacketfilterUpdater::spawn((env, cap_grants_tx, filter_tx, health_tx));
        (updater, filter_rx, cap_grants_rx)
    }

    /// Go reads a peer's capabilities out of the installed filter (`nodeBackend.peerCapsLocked`,
    /// `ipn/ipnlocal/node_backend.go:455-479`). The deny-all that replaces a filter granting an
    /// unlocked peer access is built from no rules (`ipn/ipnlocal/local.go:3636-3638`), so it awards
    /// no capability either. The grants come back with the filter once the peer is gone.
    #[tokio::test]
    async fn a_rejected_filter_withholds_its_cap_grants_until_it_is_accepted_again() {
        let (updater, mut filter_rx, grants_rx) = updater_with_grants(false);

        deliver(
            &updater,
            &mut filter_rx,
            netmap_with_grant(Some(ts_control::PeerUpdate::Full(vec![peer(9, false)]))),
        )
        .await;
        assert_eq!(
            grants_rx.borrow().len(),
            1,
            "an accepted filter's grants are published"
        );

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Delta {
                    upsert: vec![peer(9, true)],
                    remove: vec![],
                }),
                None,
            ),
        )
        .await;
        assert!(!admits(&filter_rx, "100.64.0.9"));
        assert!(
            grants_rx.borrow().is_empty(),
            "a rejected filter must not still award capabilities"
        );

        // A new filter in the same rejected state carries grants too: they stay withheld.
        deliver(&updater, &mut filter_rx, netmap_with_grant(None)).await;
        assert!(grants_rx.borrow().is_empty());

        deliver(
            &updater,
            &mut filter_rx,
            netmap(
                Some(ts_control::PeerUpdate::Delta {
                    upsert: vec![],
                    remove: vec![9],
                }),
                None,
            ),
        )
        .await;
        assert!(admits(&filter_rx, "100.64.0.9"));
        assert_eq!(
            grants_rx.borrow().len(),
            1,
            "the retained grants return with the filter, without control resending them"
        );
    }

    /// Go's shields-up filter is built from no rules (`filter.NewShieldsUpFilter`,
    /// `wgengine/filter/filter.go:208-216`, installed at `ipn/ipnlocal/local.go:3719-3721`), so a
    /// shielded node reports no peer capabilities.
    #[tokio::test]
    async fn shields_up_publishes_no_cap_grants() {
        let (updater, mut filter_rx, grants_rx) = updater_with_grants(true);
        deliver(
            &updater,
            &mut filter_rx,
            netmap_with_grant(Some(ts_control::PeerUpdate::Full(vec![peer(9, false)]))),
        )
        .await;
        assert!(grants_rx.borrow().is_empty());
    }
}

#[cfg(test)]
mod node_cap_tests {
    //! Go parity tests for `LocalBackend.srcIPHasCapForFilter` (`ipn/ipnlocal/local.go:9644-9660`)
    //! and `nodeBackend.updateNodeByAddrLocked` (`ipn/ipnlocal/node_backend.go:749-771`), driven
    //! through the production `PacketfilterUpdater` and its published `PacketFilterState`.

    use std::sync::Arc;

    use kameo::actor::Spawn;
    use tokio::sync::watch;
    use ts_control::{Node, NodeCapMap, PeerChange, StableNodeId, TailnetAddress};
    use ts_packetfilter::FilterExt;

    use super::*;

    fn forwarder_cfg() -> crate::env::ForwarderConfig {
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
            network_monitor: false,
            port_mapper: None,
            persistent_keepalive_interval: None,
            ingress_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    fn spawn_updater() -> (
        ActorRef<PacketfilterUpdater>,
        LiveFilterRx,
        InvalidPacketFilterRx,
    ) {
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let env =
            crate::env::Env::new(ts_keys::NodeState::generate(), shutdown_rx, forwarder_cfg());
        let (cap_grants_tx, _cap_grants_rx) = watch::channel(Default::default());
        let (filter_tx, filter_rx) = watch::channel(None);
        let (health_tx, health_rx) = watch::channel(None);
        let updater = PacketfilterUpdater::spawn((env, cap_grants_tx, filter_tx, health_tx));
        (updater, filter_rx, health_rx)
    }

    fn node_with_caps(id: i64, addr: &str, caps: &[&str], unsigned: bool) -> Node {
        let pfx: ipnet::IpNet = addr.parse().unwrap();
        let mut cap_map = NodeCapMap::new();
        for &c in caps {
            cap_map.insert(c.to_string(), vec![]);
        }
        Node {
            id,
            stable_id: StableNodeId(format!("n{id}")),
            hostname: format!("peer{id}"),
            user_id: 0,
            tailnet: None,
            tags: vec![],
            addresses: vec![pfx],
            tailnet_address: TailnetAddress {
                ipv4: "100.64.0.1/32".parse().unwrap(),
                ipv6: "fd7a::1/128".parse().unwrap(),
            },
            node_key: [0u8; 32].into(),
            node_key_expiry: None,
            expired: false,
            online: None,
            last_seen: None,
            key_signature: vec![],
            machine_key: None,
            disco_key: None,
            accepted_routes: vec![pfx],
            underlay_addresses: vec![],
            derp_region: None,
            cap: Default::default(),
            cap_map,
            peerapi_port: None,
            peerapi_dns_proxy: false,
            is_wireguard_only: false,
            exit_node_dns_resolvers: vec![],
            stable_tailnet_id: None,
            peer_relay: false,
            ssh_host_keys: vec![],
            service_vips: Default::default(),
            unsigned_peer_api_only: unsigned,
            extra: Default::default(),
        }
    }

    /// With shields up, a new inbound connection to the node's own IPv6 address is refused like one
    /// to its IPv4 address, with `enable_ipv6` off: in TUN mode the host's kernel would answer it.
    #[tokio::test]
    async fn shields_up_covers_the_nodes_ipv6_address() {
        use ts_packetfilter::FilterExt as _;

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut cfg = forwarder_cfg();
        cfg.block_incoming = true;
        assert!(!cfg.enable_ipv6);
        let env = crate::env::Env::new(ts_keys::NodeState::generate(), shutdown_rx, cfg);
        let (cap_grants_tx, _cap_grants_rx) = watch::channel(Default::default());
        let (filter_tx, filter_rx) = watch::channel(None);
        let (health_tx, _health_rx) = watch::channel(None);
        let updater = PacketfilterUpdater::spawn((env, cap_grants_tx, filter_tx, health_tx));

        let any = ts_packetfilter::Rule {
            src: ts_packetfilter::SrcMatch {
                pfxs: vec![
                    "100.64.0.0/10".parse().unwrap(),
                    "fd7a::/16".parse().unwrap(),
                ],
                caps: vec![],
            },
            protos: vec![ts_packetfilter::IpProto::TCP],
            dst: vec![ts_packetfilter::DstMatch {
                ports: 0..=65535,
                ips: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
            }],
        };
        let node = |v4: &str, v6: &str, vips: &[&str]| {
            let mut node = node_with_caps(1, v4, &[], false);
            node.tailnet_address.ipv4 = v4.parse().unwrap();
            node.tailnet_address.ipv6 = v6.parse().unwrap();
            let vips = vips.iter().map(|ip| ip.parse().unwrap()).collect();
            node.service_vips.insert("svc:web".to_owned(), vips);
            node
        };
        let mut update = base_update();
        update.node = Some(node("100.64.0.1/32", "fd7a::1/128", &["fd7a::50"]));
        update.packetfilter = Some((Some(vec![any]), Default::default()));
        updater.ask(Arc::new(update)).await.unwrap();

        let allowed = |src: &str, dst: &str| {
            let filter = filter_rx.borrow().clone().expect("a filter is published");
            filter.0.can_access(
                &ts_packetfilter::PacketInfo {
                    src: src.parse().unwrap(),
                    dst: dst.parse().unwrap(),
                    ip_proto: ts_packetfilter::IpProto::TCP,
                    port: 22,
                    l4: ts_packetfilter::L4Header::Unknown,
                },
                core::iter::empty(),
            )
        };
        assert!(!allowed("100.64.0.2", "100.64.0.1"));
        assert!(!allowed("fd7a::2", "fd7a::1"), "own IPv6 address");
        assert!(!allowed("fd7a::2", "fd7a:115c:a1e0::53"), "MagicDNS");
        assert!(!allowed("fd7a::2", "fd7a::50"), "a service of ours");
        assert!(allowed("fd7a::2", "2001:db8::1"), "transit is not ours");

        // New addresses in a map that brings no packet filter.
        let mut open = Vec::new();
        for (v4, v6, vips, new) in [
            (
                "100.64.0.9/32",
                "fd7a::1/128",
                &["fd7a::50"][..],
                "100.64.0.9",
            ),
            ("100.64.0.9/32", "fd7a::9/128", &["fd7a::50"], "fd7a::9"),
            (
                "100.64.0.9/32",
                "fd7a::9/128",
                &["fd7a::50", "100.64.0.60"],
                "100.64.0.60",
            ),
            (
                "100.64.0.9/32",
                "fd7a::9/128",
                &["fd7a::50", "fd7a::60"],
                "fd7a::60",
            ),
        ] {
            let src = if new.contains(':') {
                "fd7a::2"
            } else {
                "100.64.0.2"
            };
            assert!(allowed(src, new), "{new} is not ours yet");
            let mut update = base_update();
            update.node = Some(node(v4, v6, vips));
            updater.ask(Arc::new(update)).await.unwrap();
            if allowed(src, new) {
                open.push(new);
            }
        }
        assert!(open.is_empty(), "ours now, and still open: {open:?}");
    }

    fn cap_tcp_rule(cap: &str) -> ts_packetfilter::Rule {
        ts_packetfilter::Rule {
            src: ts_packetfilter::SrcMatch {
                pfxs: vec![],
                caps: vec![cap.to_string()],
            },
            protos: vec![ts_packetfilter::IpProto::TCP],
            dst: vec![ts_packetfilter::DstMatch {
                ports: 22..=22,
                ips: vec!["100.64.0.1/32".parse().unwrap()],
            }],
        }
    }

    fn base_update() -> ts_control::StateUpdate {
        ts_control::StateUpdate {
            session_handle: None,
            seq: 0,
            keep_alive: false,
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

    fn admits_tcp(filter_rx: &LiveFilterRx, src: &str) -> bool {
        let filter = filter_rx.borrow().clone().expect("a filter was published");
        filter.0.can_access(
            &ts_packetfilter::PacketInfo {
                src: src.parse().unwrap(),
                dst: "100.64.0.1".parse().unwrap(),
                ip_proto: ts_packetfilter::IpProto::TCP,
                port: 22,
                l4: ts_packetfilter::L4Header::Unknown,
            },
            core::iter::empty(),
        )
    }

    fn admits_icmp(filter_rx: &LiveFilterRx, src: &str) -> bool {
        let filter = filter_rx.borrow().clone().expect("a filter was published");
        filter.0.can_access(
            &ts_packetfilter::PacketInfo {
                src: src.parse().unwrap(),
                dst: "100.64.0.1".parse().unwrap(),
                ip_proto: ts_packetfilter::IpProto::ICMP,
                port: 0,
                l4: ts_packetfilter::L4Header::Unknown,
            },
            core::iter::empty(),
        )
    }

    async fn deliver(
        updater: &ActorRef<PacketfilterUpdater>,
        filter_rx: &mut LiveFilterRx,
        update: ts_control::StateUpdate,
    ) {
        filter_rx.mark_unchanged();
        updater
            .tell(Arc::new(update))
            .await
            .expect("netmap delivered");
        tokio::time::timeout(std::time::Duration::from_secs(5), filter_rx.changed())
            .await
            .expect("updater republished within five seconds")
            .expect("live-filter cell is still open");
    }

    /// Port of Go's `TestPacketFilterUnsignedPeerCap` (`ipn/ipnlocal/local_test.go:9010-9044`):
    /// a signed peer holding `cap-X` is admitted; an `UnsignedPeerAPIOnly` peer holding `cap-X`
    /// is dropped without invalidating the whole filter; a signed peer lacking `cap-X` and an
    /// unknown source IP are dropped.
    #[tokio::test]
    async fn cap_sourced_rule_admits_signed_peer_and_drops_unsigned_or_missing() {
        let (updater, mut filter_rx, health_rx) = spawn_updater();

        let mut upd = base_update();
        upd.peer_update = Some(ts_control::PeerUpdate::Full(vec![
            node_with_caps(2, "100.64.0.2/32", &["cap-X"], false),
            node_with_caps(3, "100.64.0.3/32", &["cap-X"], true),
            node_with_caps(4, "100.64.0.4/32", &[], false),
        ]));
        upd.packetfilter = Some((Some(vec![cap_tcp_rule("cap-X")]), Default::default()));
        deliver(&updater, &mut filter_rx, upd).await;

        assert!(admits_tcp(&filter_rx, "100.64.0.2"), "signed peer with cap");
        assert!(
            admits_icmp(&filter_rx, "100.64.0.2"),
            "signed peer with cap gets ICMP (Go matchIPsOnly)"
        );
        assert!(
            !admits_tcp(&filter_rx, "100.64.0.3"),
            "UnsignedPeerAPIOnly peer must never match by capability"
        );
        assert!(!admits_icmp(&filter_rx, "100.64.0.3"));
        assert!(!admits_tcp(&filter_rx, "100.64.0.4"), "peer without cap");
        assert!(!admits_tcp(&filter_rx, "100.64.0.99"), "unknown source IP");
        assert!(
            health_warnings(health_rx.borrow().is_some()).is_empty(),
            "cap-only rule with unsigned peer does not invalidate the whole filter"
        );
    }

    /// A rule carrying both `Srcs` prefixes and `SrcCaps` still admits on the prefix when the
    /// source node does not hold the capability.
    #[tokio::test]
    async fn prefix_and_cap_rule_matches_either() {
        let (updater, mut filter_rx, _health_rx) = spawn_updater();

        let mut rule = cap_tcp_rule("cap-X");
        rule.src.pfxs.push("100.64.0.4/32".parse().unwrap());

        let mut upd = base_update();
        upd.peer_update = Some(ts_control::PeerUpdate::Full(vec![
            node_with_caps(2, "100.64.0.2/32", &["cap-X"], false),
            node_with_caps(4, "100.64.0.4/32", &[], false),
        ]));
        upd.packetfilter = Some((Some(vec![rule]), Default::default()));
        deliver(&updater, &mut filter_rx, upd).await;

        assert!(admits_tcp(&filter_rx, "100.64.0.2"), "matched by cap");
        assert!(admits_tcp(&filter_rx, "100.64.0.4"), "matched by prefix");
        assert!(!admits_tcp(&filter_rx, "100.64.0.5"), "matched by neither");
    }

    /// Go `LocalBackend.srcIPHasCapForFilter` (`ipn/ipnlocal/local.go:9645-9649`): an empty
    /// capability name matches nothing even if present in both the rule and the node's cap map.
    #[tokio::test]
    async fn empty_cap_name_never_matches() {
        let (updater, mut filter_rx, _health_rx) = spawn_updater();

        let mut upd = base_update();
        upd.peer_update = Some(ts_control::PeerUpdate::Full(vec![node_with_caps(
            2,
            "100.64.0.2/32",
            &[""],
            false,
        )]));
        upd.packetfilter = Some((Some(vec![cap_tcp_rule("")]), Default::default()));
        deliver(&updater, &mut filter_rx, upd).await;

        assert!(!admits_tcp(&filter_rx, "100.64.0.2"));
    }

    /// Mid-session capability changes (`PeerChange` patches, peer deltas toggling
    /// `unsigned_peer_api_only`, and peer removal) republish the filter and take effect without
    /// control resending the packet filter.
    #[tokio::test]
    async fn mid_session_cap_updates_republish_filter() {
        let (updater, mut filter_rx, _health_rx) = spawn_updater();

        // Start: peer 2 has no cap.
        let mut upd = base_update();
        upd.peer_update = Some(ts_control::PeerUpdate::Full(vec![node_with_caps(
            2,
            "100.64.0.2/32",
            &[],
            false,
        )]));
        upd.packetfilter = Some((Some(vec![cap_tcp_rule("cap-X")]), Default::default()));
        deliver(&updater, &mut filter_rx, upd).await;
        assert!(!admits_tcp(&filter_rx, "100.64.0.2"));

        // Patch adds cap-X.
        let mut grant_patch = base_update();
        grant_patch.peer_patches = vec![PeerChange {
            id: 2,
            derp_region: None,
            cap: None,
            cap_map: Some([("cap-X".to_string(), vec![])].into_iter().collect()),
            underlay_addresses: None,
            node_key: None,
            key_signature: None,
            disco_key: None,
            node_key_expiry: None,
            online: None,
            last_seen: None,
        }];
        deliver(&updater, &mut filter_rx, grant_patch).await;
        assert!(
            admits_tcp(&filter_rx, "100.64.0.2"),
            "PeerChange cap_map addition must take effect immediately"
        );

        // Patch clears cap_map to empty.
        let mut revoke_patch = base_update();
        revoke_patch.peer_patches = vec![PeerChange {
            id: 2,
            derp_region: None,
            cap: None,
            cap_map: Some(NodeCapMap::new()),
            underlay_addresses: None,
            node_key: None,
            key_signature: None,
            disco_key: None,
            node_key_expiry: None,
            online: None,
            last_seen: None,
        }];
        deliver(&updater, &mut filter_rx, revoke_patch).await;
        assert!(
            !admits_tcp(&filter_rx, "100.64.0.2"),
            "PeerChange empty cap_map must revoke capability"
        );

        // Delta restores cap-X.
        let mut delta_grant = base_update();
        delta_grant.peer_update = Some(ts_control::PeerUpdate::Delta {
            upsert: vec![node_with_caps(2, "100.64.0.2/32", &["cap-X"], false)],
            remove: vec![],
        });
        deliver(&updater, &mut filter_rx, delta_grant).await;
        assert!(admits_tcp(&filter_rx, "100.64.0.2"));

        // Delta marks peer unsigned -> capability withheld.
        let mut delta_unsigned = base_update();
        delta_unsigned.peer_update = Some(ts_control::PeerUpdate::Delta {
            upsert: vec![node_with_caps(2, "100.64.0.2/32", &["cap-X"], true)],
            remove: vec![],
        });
        deliver(&updater, &mut filter_rx, delta_unsigned).await;
        assert!(!admits_tcp(&filter_rx, "100.64.0.2"));

        // Delta signs peer again, then removes it.
        let mut delta_signed = base_update();
        delta_signed.peer_update = Some(ts_control::PeerUpdate::Delta {
            upsert: vec![node_with_caps(2, "100.64.0.2/32", &["cap-X"], false)],
            remove: vec![],
        });
        deliver(&updater, &mut filter_rx, delta_signed).await;
        assert!(admits_tcp(&filter_rx, "100.64.0.2"));

        let mut delta_remove = base_update();
        delta_remove.peer_update = Some(ts_control::PeerUpdate::Delta {
            upsert: vec![],
            remove: vec![2],
        });
        deliver(&updater, &mut filter_rx, delta_remove).await;
        assert!(!admits_tcp(&filter_rx, "100.64.0.2"));
    }

    /// Go `nodeBackend.updateNodeByAddrLocked` (`ipn/ipnlocal/node_backend.go:756-770`): only
    /// single-IP prefixes (`/32`, `/128`) are indexed, and self is indexed alongside peers.
    #[tokio::test]
    async fn indexes_self_and_ignores_non_single_ip_prefixes() {
        let (updater, mut filter_rx, _health_rx) = spawn_updater();

        let mut upd = base_update();
        upd.node = Some(node_with_caps(1, "100.64.0.1/32", &["cap-self"], false));
        upd.peer_update = Some(ts_control::PeerUpdate::Full(vec![node_with_caps(
            5,
            "100.64.5.0/24",
            &["cap-subnet"],
            false,
        )]));
        upd.packetfilter = Some((
            Some(vec![cap_tcp_rule("cap-self"), cap_tcp_rule("cap-subnet")]),
            Default::default(),
        ));
        deliver(&updater, &mut filter_rx, upd).await;

        assert!(admits_tcp(&filter_rx, "100.64.0.1"), "self /32 is indexed");
        assert!(
            !admits_tcp(&filter_rx, "100.64.5.1"),
            "non-single-IP /24 prefix in Node.addresses must not be indexed"
        );
    }

    /// When control's filter is rejected wholesale (`unlocked_nodes_permitted`), even a signed peer
    /// matching a separate `cap:`-sourced rule is denied.
    #[tokio::test]
    async fn invalidated_filter_stays_deny_all_for_cap_peers() {
        let (updater, mut filter_rx, health_rx) = spawn_updater();

        let prefix_rule_hitting_unlocked = ts_packetfilter::Rule {
            src: ts_packetfilter::SrcMatch {
                pfxs: vec!["100.64.0.9/32".parse().unwrap()],
                caps: vec![],
            },
            protos: vec![ts_packetfilter::IpProto::TCP],
            dst: vec![ts_packetfilter::DstMatch {
                ports: 22..=22,
                ips: vec!["100.64.0.1/32".parse().unwrap()],
            }],
        };

        let mut upd = base_update();
        upd.peer_update = Some(ts_control::PeerUpdate::Full(vec![
            node_with_caps(2, "100.64.0.2/32", &["cap-X"], false),
            node_with_caps(9, "100.64.0.9/32", &[], true),
        ]));
        upd.packetfilter = Some((
            Some(vec![cap_tcp_rule("cap-X"), prefix_rule_hitting_unlocked]),
            Default::default(),
        ));
        deliver(&updater, &mut filter_rx, upd).await;

        assert!(health_rx.borrow().is_some());
        assert!(!admits_tcp(&filter_rx, "100.64.0.2"));
        assert!(!admits_tcp(&filter_rx, "100.64.0.9"));
    }

    /// A no-op message: `ask`ing it returns only after every earlier message was handled, so a
    /// test can read the published filter after an update that must *not* republish it.
    struct Barrier;

    impl Message<Barrier> for PacketfilterUpdater {
        type Reply = ();
        async fn handle(&mut self, _: Barrier, _: &mut Context<Self, ()>) {}
    }

    async fn deliver_quiet(
        updater: &ActorRef<PacketfilterUpdater>,
        update: ts_control::StateUpdate,
    ) {
        updater
            .tell(Arc::new(update))
            .await
            .expect("netmap delivered");
        updater.ask(Barrier).await.expect("barrier handled");
    }

    fn admits_tcp_from_to(filter_rx: &LiveFilterRx, src: &str, dst: &str) -> bool {
        let filter = filter_rx.borrow().clone().expect("a filter was published");
        filter.0.can_access(
            &ts_packetfilter::PacketInfo {
                src: src.parse().unwrap(),
                dst: dst.parse().unwrap(),
                ip_proto: ts_packetfilter::IpProto::TCP,
                port: 22,
                l4: ts_packetfilter::L4Header::Unknown,
            },
            core::iter::empty(),
        )
    }

    /// When more than one peer claims the same single-IP address, the inbound source filter
    /// (`src_filter.rs`, built over a `HashMap`) and the capability table can assign that address
    /// to different peers. Withhold capability grants for any ambiguous address so a peer without
    /// the capability (or an unsigned peer) can never inherit another claimant's cap-only rule,
    /// while unambiguous signed peers keep their grants and removing the conflict restores them.
    #[tokio::test]
    async fn shared_address_withholds_capabilities_until_unambiguous() {
        let (updater, mut filter_rx, _health_rx) = spawn_updater();

        // Lower-id peer holds cap-X, higher-id peer does not; peer 3 is unambiguous.
        let mut upd = base_update();
        upd.peer_update = Some(ts_control::PeerUpdate::Full(vec![
            node_with_caps(2, "100.64.0.2/32", &["cap-X"], false),
            node_with_caps(3, "100.64.0.3/32", &["cap-X"], false),
            node_with_caps(7, "100.64.0.2/32", &[], false),
        ]));
        upd.packetfilter = Some((Some(vec![cap_tcp_rule("cap-X")]), Default::default()));
        deliver(&updater, &mut filter_rx, upd).await;
        assert!(
            !admits_tcp(&filter_rx, "100.64.0.2"),
            "ambiguous address must not receive capability grants"
        );
        assert!(
            admits_tcp(&filter_rx, "100.64.0.3"),
            "unambiguous signed peer keeps its capability grant"
        );

        // Reversed: unsigned lower-id peer 2 and signed higher-id peer 7 with cap-X both claim
        // 100.64.0.2/32. If the source filter picks peer 2, peer 2 must not match a cap-X rule.
        let mut swap = base_update();
        swap.peer_update = Some(ts_control::PeerUpdate::Full(vec![
            node_with_caps(2, "100.64.0.2/32", &[], true),
            node_with_caps(3, "100.64.0.3/32", &["cap-X"], false),
            node_with_caps(7, "100.64.0.2/32", &["cap-X"], false),
        ]));
        deliver_quiet(&updater, swap).await;
        assert!(
            !admits_tcp(&filter_rx, "100.64.0.2"),
            "unsigned claimant must not inherit higher-id peer's capability on a shared address"
        );
        assert!(
            admits_tcp(&filter_rx, "100.64.0.3"),
            "unambiguous signed peer still keeps its capability grant"
        );

        // Removing the conflicting peer makes 100.64.0.2/32 unambiguous again.
        let mut resolved = base_update();
        resolved.peer_update = Some(ts_control::PeerUpdate::Delta {
            upsert: vec![],
            remove: vec![2],
        });
        deliver(&updater, &mut filter_rx, resolved).await;
        assert!(
            admits_tcp(&filter_rx, "100.64.0.2"),
            "once only one signed peer claims the address, its capability applies"
        );

        // A single peer listing the same /32 twice is still one claimant, not ambiguous.
        let mut dup_self_addr = node_with_caps(7, "100.64.0.2/32", &["cap-X"], false);
        dup_self_addr
            .addresses
            .push("100.64.0.2/32".parse().unwrap());
        let mut dup = base_update();
        dup.peer_update = Some(ts_control::PeerUpdate::Full(vec![dup_self_addr]));
        deliver_quiet(&updater, dup).await;
        assert!(
            admits_tcp(&filter_rx, "100.64.0.2"),
            "duplicate address within one node is not ambiguous"
        );
    }

    /// Self is indexed first and peers after it (`node_backend.go:763-769`), so a peer that
    /// claims one of this node's addresses decides that address, never the self node's caps.
    #[tokio::test]
    async fn peer_claiming_a_self_address_does_not_inherit_self_caps() {
        let (updater, mut filter_rx, _health_rx) = spawn_updater();

        let mut upd = base_update();
        upd.node = Some(node_with_caps(1, "100.64.0.1/32", &["cap-X"], false));
        upd.peer_update = Some(ts_control::PeerUpdate::Full(vec![node_with_caps(
            2,
            "100.64.0.1/32",
            &[],
            false,
        )]));
        upd.packetfilter = Some((Some(vec![cap_tcp_rule("cap-X")]), Default::default()));
        deliver(&updater, &mut filter_rx, upd).await;
        assert!(!admits_tcp(&filter_rx, "100.64.0.1"));
    }

    /// A peer that moves address loses the capability on the old one, and a peer removed while
    /// another takes its address in the same delta leaves nothing behind.
    #[tokio::test]
    async fn address_change_and_reuse_leave_no_stale_capability() {
        let (updater, mut filter_rx, _health_rx) = spawn_updater();

        let mut upd = base_update();
        upd.peer_update = Some(ts_control::PeerUpdate::Full(vec![node_with_caps(
            2,
            "100.64.0.2/32",
            &["cap-X"],
            false,
        )]));
        upd.packetfilter = Some((Some(vec![cap_tcp_rule("cap-X")]), Default::default()));
        deliver(&updater, &mut filter_rx, upd).await;
        assert!(admits_tcp(&filter_rx, "100.64.0.2"));

        let mut moved = base_update();
        moved.peer_update = Some(ts_control::PeerUpdate::Delta {
            upsert: vec![node_with_caps(2, "100.64.0.20/32", &["cap-X"], false)],
            remove: vec![],
        });
        deliver(&updater, &mut filter_rx, moved).await;
        assert!(
            !admits_tcp(&filter_rx, "100.64.0.2"),
            "old address is stale"
        );
        assert!(admits_tcp(&filter_rx, "100.64.0.20"));

        let mut reused = base_update();
        reused.peer_update = Some(ts_control::PeerUpdate::Delta {
            upsert: vec![node_with_caps(3, "100.64.0.20/32", &[], false)],
            remove: vec![2],
        });
        deliver(&updater, &mut filter_rx, reused).await;
        assert!(
            !admits_tcp(&filter_rx, "100.64.0.20"),
            "a new peer on a removed peer's address gets none of its capabilities"
        );
    }

    /// Go applies `PeersRemoved` before `PeersChanged` (`control/controlclient/map.go:582-589`),
    /// so a delta that removes and re-adds the same id leaves the re-added node in place.
    #[tokio::test]
    async fn delta_removing_and_upserting_one_id_keeps_the_upsert() {
        let (updater, mut filter_rx, _health_rx) = spawn_updater();

        let mut upd = base_update();
        upd.peer_update = Some(ts_control::PeerUpdate::Full(vec![node_with_caps(
            2,
            "100.64.0.2/32",
            &[],
            false,
        )]));
        upd.packetfilter = Some((Some(vec![cap_tcp_rule("cap-X")]), Default::default()));
        deliver(&updater, &mut filter_rx, upd).await;
        assert!(!admits_tcp(&filter_rx, "100.64.0.2"));

        let mut readd = base_update();
        readd.peer_update = Some(ts_control::PeerUpdate::Delta {
            upsert: vec![node_with_caps(2, "100.64.0.2/32", &["cap-X"], false)],
            remove: vec![2],
        });
        deliver(&updater, &mut filter_rx, readd).await;
        assert!(admits_tcp(&filter_rx, "100.64.0.2"));
    }

    /// The same ordering for the unlocked-peer check: an `UnsignedPeerAPIOnly` peer removed and
    /// re-added in one delta is still unlocked, so a filter granting it access stays rejected.
    #[tokio::test]
    async fn delta_removing_and_upserting_an_unlocked_peer_still_invalidates() {
        let (updater, mut filter_rx, health_rx) = spawn_updater();

        let prefix_rule = ts_packetfilter::Rule {
            src: ts_packetfilter::SrcMatch {
                pfxs: vec!["100.64.0.9/32".parse().unwrap()],
                caps: vec![],
            },
            protos: vec![ts_packetfilter::IpProto::TCP],
            dst: vec![ts_packetfilter::DstMatch {
                ports: 22..=22,
                ips: vec!["100.64.0.1/32".parse().unwrap()],
            }],
        };
        let mut upd = base_update();
        upd.packetfilter = Some((Some(vec![prefix_rule]), Default::default()));
        deliver(&updater, &mut filter_rx, upd).await;
        assert!(health_rx.borrow().is_none());
        assert!(admits_tcp(&filter_rx, "100.64.0.9"));

        let mut readd = base_update();
        readd.peer_update = Some(ts_control::PeerUpdate::Delta {
            upsert: vec![node_with_caps(9, "100.64.0.9/32", &[], true)],
            remove: vec![9],
        });
        deliver(&updater, &mut filter_rx, readd).await;
        assert!(
            health_rx.borrow().is_some(),
            "the re-added unlocked peer is tracked"
        );
        assert!(!admits_tcp(&filter_rx, "100.64.0.9"));
    }

    /// IPv6 `/128` addresses index the node like IPv4 `/32`; a wider IPv6 prefix does not.
    #[tokio::test]
    async fn ipv6_single_addresses_are_indexed() {
        let (updater, mut filter_rx, _health_rx) = spawn_updater();

        let mut v6_peer = node_with_caps(2, "100.64.0.2/32", &["cap-X"], false);
        v6_peer
            .addresses
            .push("fd7a:115c:a1e0::2/128".parse().unwrap());
        let wide_peer = node_with_caps(3, "fd7a:115c:a1e0:1::/64", &["cap-X"], false);

        let mut rule = cap_tcp_rule("cap-X");
        rule.dst[0]
            .ips
            .push("fd7a:115c:a1e0::1/128".parse().unwrap());

        let mut upd = base_update();
        upd.peer_update = Some(ts_control::PeerUpdate::Full(vec![v6_peer, wide_peer]));
        upd.packetfilter = Some((Some(vec![rule]), Default::default()));
        deliver(&updater, &mut filter_rx, upd).await;

        assert!(admits_tcp_from_to(
            &filter_rx,
            "fd7a:115c:a1e0::2",
            "fd7a:115c:a1e0::1"
        ));
        assert!(admits_tcp(&filter_rx, "100.64.0.2"));
        assert!(!admits_tcp_from_to(
            &filter_rx,
            "fd7a:115c:a1e0:1::5",
            "fd7a:115c:a1e0::1"
        ));
    }

    /// Capability names compare exactly (Go `CapMap.Contains`, `tailcfg/tailcfg.go:589-591`):
    /// no case folding, no prefix match.
    #[tokio::test]
    async fn capability_names_compare_exactly() {
        let (updater, mut filter_rx, _health_rx) = spawn_updater();

        let mut upd = base_update();
        upd.peer_update = Some(ts_control::PeerUpdate::Full(vec![
            node_with_caps(2, "100.64.0.2/32", &["cap-x"], false),
            node_with_caps(3, "100.64.0.3/32", &["cap"], false),
            node_with_caps(4, "100.64.0.4/32", &["cap-X2"], false),
            node_with_caps(5, "100.64.0.5/32", &["cap-X"], false),
        ]));
        upd.packetfilter = Some((Some(vec![cap_tcp_rule("cap-X")]), Default::default()));
        deliver(&updater, &mut filter_rx, upd).await;

        assert!(!admits_tcp(&filter_rx, "100.64.0.2"));
        assert!(!admits_tcp(&filter_rx, "100.64.0.3"));
        assert!(!admits_tcp(&filter_rx, "100.64.0.4"));
        assert!(admits_tcp(&filter_rx, "100.64.0.5"));
    }

    /// The table keeps only the names the filter tests, so it must follow the filter: a new
    /// filter naming a capability a peer already holds grants it, and one that stops naming it
    /// revokes it, with no peer change in between.
    #[tokio::test]
    async fn filter_changes_re_resolve_held_capabilities() {
        let (updater, mut filter_rx, _health_rx) = spawn_updater();

        let mut upd = base_update();
        upd.peer_update = Some(ts_control::PeerUpdate::Full(vec![node_with_caps(
            2,
            "100.64.0.2/32",
            &["cap-X"],
            false,
        )]));
        upd.packetfilter = Some((Some(vec![cap_tcp_rule("cap-Y")]), Default::default()));
        deliver(&updater, &mut filter_rx, upd).await;
        assert!(!admits_tcp(&filter_rx, "100.64.0.2"));

        let mut grant = base_update();
        grant.packetfilter = Some((Some(vec![cap_tcp_rule("cap-X")]), Default::default()));
        deliver(&updater, &mut filter_rx, grant).await;
        assert!(admits_tcp(&filter_rx, "100.64.0.2"));

        let mut revoke = base_update();
        revoke.packetfilter = Some((Some(vec![cap_tcp_rule("cap-Y")]), Default::default()));
        deliver(&updater, &mut filter_rx, revoke).await;
        assert!(!admits_tcp(&filter_rx, "100.64.0.2"));
    }

    /// A capability change the filter does not test leaves the published filter alone: no
    /// republish, and prefix rules answer as before.
    #[tokio::test]
    async fn untested_capability_changes_do_not_republish() {
        let (updater, mut filter_rx, _health_rx) = spawn_updater();

        let mut rule = cap_tcp_rule("cap-X");
        rule.src.caps.clear();
        rule.src.pfxs.push("100.64.0.4/32".parse().unwrap());

        let mut upd = base_update();
        upd.peer_update = Some(ts_control::PeerUpdate::Full(vec![node_with_caps(
            2,
            "100.64.0.2/32",
            &[],
            false,
        )]));
        upd.packetfilter = Some((Some(vec![rule]), Default::default()));
        deliver(&updater, &mut filter_rx, upd).await;
        filter_rx.mark_unchanged();

        let mut caps_only = base_update();
        caps_only.peer_update = Some(ts_control::PeerUpdate::Delta {
            upsert: vec![node_with_caps(2, "100.64.0.2/32", &["cap-X"], false)],
            remove: vec![],
        });
        deliver_quiet(&updater, caps_only).await;
        assert!(
            !filter_rx.has_changed().unwrap(),
            "a capability no rule names must not republish the filter"
        );
        assert!(admits_tcp(&filter_rx, "100.64.0.4"));
        assert!(!admits_tcp(&filter_rx, "100.64.0.2"));
    }
}

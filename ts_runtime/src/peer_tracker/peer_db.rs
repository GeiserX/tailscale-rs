use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fmt::{Debug, Formatter},
    hash::Hash,
    net::IpAddr,
};

use ts_bart::{RouteModification, RoutingTable, RoutingTableExt};
use ts_control::{Node, StableNodeId};
use ts_keys::{DiscoPublicKey, NodePublicKey};
use ts_transport::PeerId;

mod private {
    use super::*;

    pub trait Sealed {}

    impl Sealed for PeerId {}
    impl Sealed for NodePublicKey {}
    impl Sealed for DiscoPublicKey {}
    impl Sealed for StableNodeId {}
    impl Sealed for ts_control::NodeId {}
    impl Sealed for PeerName {}
    impl Sealed for &str {}
    impl Sealed for IpAddr {}
    impl Sealed for ipnet::IpNet {}
}

/// Which of a peer's two known disco keys an inbound frame resolved through.
///
/// The two outcomes Go's [`endpoint.checkAndUpdateDiscoKey`] accepts (a third key is refused, which
/// is the whole point of the check).
///
/// [`endpoint.checkAndUpdateDiscoKey`]: https://github.com/tailscale/tailscale/blob/9ea7cba44591e0cd840c6c94d23274dd222059bf/wgengine/magicsock/endpoint.go
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoKeyMatch {
    /// The key we would send disco to — the node's [`Node::disco_key`], Go `endpointDisco.key()`.
    Active,
    /// The peer's *other* known key. Go compare-and-swaps `tsmpActive` here so that key becomes the
    /// active one: receiving under it is proof of what the peer is actually using.
    Inactive,
}

/// A [`Node`] field indexed by [`PeerDb`].
pub trait IndexedField: Debug + private::Sealed {
    /// Look up the peer id that has this field.
    fn lookup(&self, db: &PeerDb) -> Option<PeerId>;
}

/// Every row that claims a value, oldest claim first. A lookup resolves to the latest claim, and a
/// row that drops its claim or leaves the db hands the value back to the rows that still claim it.
type Index<T> = HashMap<T, Holders>;
/// The rows that claim one indexed value, oldest claim first.
type Holders = smallvec::SmallVec<[PeerId; 1]>;
type PeerName = String;

/// Canonicalize a DNS name as a key for [`IndexState::name_idx`].
///
/// DNS names are case-insensitive, and an fqdn may be presented with or without the root
/// (trailing) dot. We store and look names up in a single canonical form — lowercased, with a
/// single trailing dot stripped — so lookups match regardless of the caller's casing or trailing
/// dot. This mirrors tsnet's `canonMapKey` (`net/tsdial/dnsmap.go`) for MagicDNS-name parity.
fn canon_name(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

/// A database that stores a map of peers by [`PeerId`] and multiple indices.
///
/// Assumes that _all indexed fields_ are unique per-node, with a few notable exceptions:
///
/// - Hostname may be duplicated, though the fqdn (including the tailnet component) may not
///   be.
/// - Accepted routes may overlap.
#[derive(Default, Clone)]
pub struct PeerDb {
    peers: HashMap<PeerId, Node>,
    index_state: IndexState,
    next_id: u32,
    /// How many upserts changed a stored node or its inactive disco key.
    changes: u64,
    /// See [`snapshot`](Self::snapshot).
    snapshot: u64,
}

impl Debug for PeerDb {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        self.peers.fmt(f)
    }
}

#[derive(Default, Clone)]
struct IndexState {
    /// Index on the node's [`NodePublicKey`]: every row that holds the key. A lookup resolves to
    /// the row the dataplane gives the key to (`dataplane::contested_rows`).
    nk_idx: HashMap<NodePublicKey, smallvec::SmallVec<[PeerId; 1]>>,
    /// Index on the [`DiscoPublicKey`], assuming it's known.
    ///
    /// This carries the peer's **effective** (active) key only — the one we would send disco to.
    /// The peer's other known key, if it has one, lives in
    /// [`inactive_disco_idx`](Self::inactive_disco_idx).
    disco_idx: Index<DiscoPublicKey>,
    /// Index on the peer's known-but-**inactive** disco key — the other slot of Go's
    /// `endpointDisco` (`wgengine/magicsock/endpoint.go`), the one we are not currently sending to.
    ///
    /// Ingress attribution only. A peer mid-rotation keeps sending disco under the key it has not
    /// yet switched away from, so a frame arriving under this key still has to resolve to the peer
    /// ([`peer_by_known_disco_key`](PeerDb::peer_by_known_disco_key)); the send path never reads it.
    /// Maintained out of band by the peer tracker ([`PeerDb::set_inactive_disco_key`]), because a
    /// control [`Node`] carries only one disco key.
    inactive_disco_idx: Index<DiscoPublicKey>,
    /// Reverse of [`inactive_disco_idx`](Self::inactive_disco_idx), so the entry can be retracted
    /// when the peer's inactive key changes or the peer leaves the db.
    inactive_disco: HashMap<PeerId, DiscoPublicKey>,
    /// Index on the peer [`StableNodeId`]: every row that holds it, as two control IDs can share
    /// one. A lookup resolves to the row with the highest control node ID.
    stableid_idx: HashMap<StableNodeId, smallvec::SmallVec<[PeerId; 1]>>,
    /// Index for the [`ts_control::NodeId`], with the node key control sent: a row's identity.
    ///
    /// This is a numeric ID assigned by control which could overlap across different
    /// control regions (by contrast to [`StableNodeId`], which should not). We need this
    /// field because control indicates node patches and deletions by this id rather than
    /// the stable id.
    control_idx: HashMap<ts_control::NodeId, (PeerId, NodePublicKey)>,
    /// Index on the peer name and FQDN.
    name_idx: Index<PeerName>,
    /// Index on the node's tailnet IPv4 and IPv6.
    ip_idx: ts_bart::Table<Holders>,
    /// Index on the node's accepted routes.
    ///
    /// These may overlap between nodes, hence this stores a vec of matching node ids for
    /// each route.
    route_idx: ts_bart::Table<smallvec::SmallVec<[PeerId; 2]>>,
}

/// A row control sent. Its control ID and the node key control sent identify it, whatever this
/// node does to the view it installs: the expiry pass breaks or restores the view's node key.
#[derive(Clone)]
pub(crate) struct ControlRow<'n> {
    key: NodePublicKey,
    view: View<'n>,
}

/// A row's view: control's own, or this node's edit of it. Boxed, unlike a `Cow`, which holds an
/// edited `Node` inline, so each move of a row on the whole-map path is a pointer, not a node.
#[derive(Clone)]
enum View<'n> {
    Wire(&'n Node),
    Edited(Box<Node>),
}

impl std::ops::Deref for View<'_> {
    type Target = Node;

    fn deref(&self) -> &Node {
        match self {
            View::Wire(view) => view,
            View::Edited(view) => view,
        }
    }
}

impl View<'_> {
    fn to_mut(&mut self) -> &mut Node {
        if let View::Wire(view) = *self {
            *self = View::Edited(Box::new(view.clone()));
        }
        match self {
            View::Edited(view) => view,
            View::Wire(_) => unreachable!("made owned above"),
        }
    }
}

impl<'n> ControlRow<'n> {
    /// The row as control sent it.
    pub(crate) fn wire(row: &'n Node) -> Self {
        let (key, view) = (row.node_key, View::Wire(row));
        Self { key, view }
    }

    pub(crate) fn view(&self) -> &Node {
        &self.view
    }

    pub(crate) fn set_disco_key(&mut self, key: Option<DiscoPublicKey>) {
        self.view.to_mut().disco_key = key;
    }

    /// Replace the view, as the expiry pass does; the control ID stays.
    pub(crate) fn with_view(self, mut view: Node) -> Self {
        view.id = self.view.id;
        let view = View::Edited(Box::new(view));
        Self { view, ..self }
    }
}

/// What [`PeerDb::upsert_admitted`] did: the row's `PeerId`, whether its view changed, and the row
/// it retired, stored under its control ID with another key.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Upsert {
    pub(crate) id: PeerId,
    pub(crate) changed: bool,
    pub(crate) retired: Option<PeerId>,
}

/// What [`PeerDb::update_view`] did: whether the view changed, and whether its node key did, which
/// makes it a new endpoint.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ViewEdit {
    #[cfg_attr(not(test), expect(dead_code, reason = "no production caller reads it"))]
    pub(crate) changed: bool,
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no production caller reads it since the disco hook"
        )
    )]
    pub(crate) new_endpoint: bool,
}

impl PeerDb {
    /// How many upserts have changed a stored node or its inactive disco key, so a caller can tell
    /// whether one did.
    pub fn changes(&self) -> u64 {
        self.changes
    }

    /// The number of the [`PeerState`](super::PeerState) that these peers are from: a later one has a
    /// higher number. 0 in the db of the tracker itself.
    pub(crate) fn snapshot(&self) -> u64 {
        self.snapshot
    }

    /// These peers as the snapshot with that number.
    pub(crate) fn as_snapshot(&self, snapshot: u64) -> Self {
        Self {
            snapshot,
            ..self.clone()
        }
    }

    /// Upsert a row as control sent it: `new.node_key` is the key control sent.
    ///
    /// A row is its control [`NodeId`](ts_control::NodeId) and the node key control sent for it:
    /// an upsert of the ID and key of a stored row updates that row and keeps its [`PeerId`]. Any
    /// other upsert gets a fresh `PeerId`, one this db has never used, and replaces the row stored
    /// under the same control ID, if there is one: a new key, a new control ID, or a row removed
    /// and added again. The [`StableNodeId`] is indexed for lookup only.
    pub fn upsert(&mut self, new: &Node) -> PeerId {
        self.upsert_admitted(&ControlRow::wire(new)).id
    }

    /// The one replacement operation: `row` keeps the stored row's [`PeerId`] exactly while its
    /// control ID and the key control sent are the stored row's; otherwise it retires the stored
    /// row and gets a `PeerId` never used before.
    pub(crate) fn upsert_admitted(&mut self, row: &ControlRow<'_>) -> Upsert {
        let stored = self.index_state.control_idx.get(&row.view.id).copied();
        let (id, retired) = match stored {
            Some((id, key)) if key == row.key => (id, None),
            _ => {
                let retired = stored.and_then(|(id, _)| self.remove_peer(id));
                let id = PeerId(self.next_id);
                self.next_id += 1;
                self.index_state
                    .control_idx
                    .insert(row.view.id, (id, row.key));
                (id, retired)
            }
        };
        let changed = self.write(id, Cow::Borrowed(&row.view));
        Upsert {
            id,
            changed,
            retired,
        }
    }

    /// Install a whole map's admitted rows, each by `install` through
    /// [`upsert_admitted`](Self::upsert_admitted), after removing, and returning, every stored row
    /// whose control ID is not among them.
    pub(crate) fn reconcile_full<'n>(
        &mut self,
        rows: Vec<ControlRow<'n>>,
        mut install: impl FnMut(&mut Self, ControlRow<'n>) -> Upsert,
    ) -> (Vec<Upsert>, Vec<PeerId>) {
        let admitted = rows.iter().map(|row| row.view.id).collect::<HashSet<_>>();
        let absent = (self.index_state.control_idx.iter())
            .filter_map(|(id, &(peer, _))| (!admitted.contains(id)).then_some(peer))
            .collect::<Vec<_>>();
        for &id in &absent {
            self.remove_peer(id);
        }
        let upserts = rows.into_iter().map(|row| install(self, row)).collect();
        (upserts, absent)
    }

    /// The stored row `row` continues as the same endpoint, which alone keeps its disco state: the
    /// row [`upsert_admitted`](Self::upsert_admitted) keeps, still installed with `row`'s node key.
    pub(crate) fn endpoint(&self, row: &ControlRow<'_>) -> Option<PeerId> {
        let &(id, key) = self.index_state.control_idx.get(&row.view.id)?;
        (key == row.key && self.peers.get(&id)?.node_key == row.view.node_key).then_some(id)
    }

    /// The node key control sent for the stored row `id`.
    pub(crate) fn sent_key(&self, id: PeerId) -> Option<NodePublicKey> {
        let control_id = self.peers.get(&id)?.id;
        let &(peer, key) = self.index_state.control_idx.get(&control_id)?;
        (peer == id).then_some(key)
    }

    /// The stored row under control ID `id`.
    pub(crate) fn control_row(
        &self,
        id: ts_control::NodeId,
    ) -> Option<(PeerId, ControlRow<'static>)> {
        let &(peer, key) = self.index_state.control_idx.get(&id)?;
        let view = View::Edited(Box::new(self.peers.get(&peer)?.clone()));
        Some((peer, ControlRow { key, view }))
    }

    /// Edit the stored row `id`'s view, never its identity, so it keeps its [`PeerId`]. A new node
    /// key in it is a new endpoint, whose inactive disco key goes.
    pub(crate) fn update_view(
        &mut self,
        id: PeerId,
        edit: impl FnOnce(&mut Node),
    ) -> Option<ViewEdit> {
        let mut view = self.peers.get(&id)?.clone();
        let (control_id, key) = (view.id, view.node_key);
        edit(&mut view);
        view.id = control_id;
        let new_endpoint = view.node_key != key;
        if new_endpoint {
            self.set_inactive_disco_key(id, None);
        }
        let changed = self.write(id, Cow::Owned(view));
        Some(ViewEdit {
            changed,
            new_endpoint,
        })
    }

    /// Remove the stored row `id`, which a pass over the stored rows selected.
    pub(crate) fn remove_peer(&mut self, id: PeerId) -> Option<PeerId> {
        self.remove(&id).map(|(id, _)| id)
    }

    /// Store `new_view` as row `id`'s view, maintaining the indexes; whether it changed.
    fn write(&mut self, id: PeerId, new_view: Cow<'_, Node>) -> bool {
        let old = self.peers.get(&id);

        // no update: same node
        if old.is_some_and(|x| *x == *new_view) {
            return false;
        }
        self.changes += 1;
        let new = &*new_view;

        maybe_update(
            new,
            old,
            |x| &x.node_key,
            &mut self.index_state.nk_idx,
            |old, idx| delete_holder(idx, &old.node_key, id),
            |new, idx| idx.entry(new.node_key).or_default().push(id),
        );
        maybe_update(
            new,
            old,
            |x| &x.stable_id,
            &mut self.index_state.stableid_idx,
            |old, idx| delete_holder(idx, &old.stable_id, id),
            |new, idx| idx.entry(new.stable_id.clone()).or_default().push(id),
        );

        maybe_update(
            new,
            old,
            |x| &x.disco_key,
            &mut self.index_state.disco_idx,
            |old, idx| {
                if let Some(key) = &old.disco_key {
                    delete_holder(idx, key, id);
                }
            },
            |new, idx| {
                if let Some(key) = new.disco_key {
                    add_holder(idx, key, id);
                }
            },
        );

        // Store both `hostname` and fqdn (no trailing dot) in the `name_idx` index. This _does not_
        // preserve uniqueness for `hostname`; as documented on external API such as
        // `tailscale::Device::peer_by_name`, there may be collisions in this field (typically when
        // nodes are shared into the tailnet with the same name as an existing tailnet device).
        //
        // We don't resolve this conflict here and make it the caller's problem to include the fqdn
        // if there is ambiguity; the index just stores the most recently updated node with a given
        // hostname.
        //
        // Also, this index is overloaded to store both the fqdn and the hostname, but this is
        // fine since the fqdn always includes `.`, while the hostname never does, so they're always
        // distinguishable.
        maybe_update(
            new,
            old,
            |x| (&x.hostname, &x.tailnet),
            &mut self.index_state.name_idx,
            |old, idx| {
                delete_holder(idx, &canon_name(&old.hostname), id);

                if let Some(fqdn) = old.fqdn_opt(false) {
                    delete_holder(idx, &canon_name(&fqdn), id);
                }
            },
            |new, idx| {
                add_holder(idx, canon_name(&new.hostname), id);

                if let Some(fqdn) = new.fqdn_opt(false) {
                    add_holder(idx, canon_name(&fqdn), id);
                }
            },
        );

        maybe_update(
            new,
            old,
            |x| &x.tailnet_address,
            &mut self.index_state.ip_idx,
            |old, idx| {
                delete_ip_holder(idx, old.tailnet_address.ipv4.into(), id);
                delete_ip_holder(idx, old.tailnet_address.ipv6.into(), id);
            },
            |new, idx| {
                add_ip_holder(idx, new.tailnet_address.ipv4.into(), id);
                add_ip_holder(idx, new.tailnet_address.ipv6.into(), id);
            },
        );

        maybe_update(
            new,
            old,
            |x| &x.accepted_routes,
            &mut self.index_state,
            |old, idx| idx.remove_routes(&old.accepted_routes, id),
            |new, idx| idx.insert_routes(&new.accepted_routes, id),
        );

        self.peers.insert(id, new_view.into_owned());

        true
    }

    /// Remove a peer by a given indexed field.
    pub fn remove(&mut self, field: &dyn IndexedField) -> Option<(PeerId, Node)> {
        let id = field.lookup(self)?;

        let node = self.peers.remove(&id)?;
        self.index_state.remove(id, &node);

        Some((id, node))
    }

    /// Get the node with the given field.
    pub fn get(&self, field: &dyn IndexedField) -> Option<(PeerId, &Node)> {
        let id = field.lookup(self)?;
        let peer = self.peers.get(&id)?;

        Some((id, peer))
    }

    /// Get the nodes with the closest matching route.
    pub fn get_route(&self, route: ipnet::IpNet) -> impl Iterator<Item = (PeerId, &Node)> {
        // this doesn't use IndexedField because more than one result can be returned

        self.index_state
            .route_idx
            .lookup_prefix(route)
            .into_iter()
            .flat_map(|x| x.iter())
            .map(|&id| (id, self.peers.get(&id).unwrap()))
    }

    /// Check whether there is a peer with the given field in the db.
    pub fn has(&self, field: &dyn IndexedField) -> Option<PeerId> {
        field.lookup(self)
    }

    /// Resolve an inbound disco frame's sender key to the peer that owns it, accepting **either**
    /// of that peer's two known disco keys — Go [`endpoint.checkAndUpdateDiscoKey`].
    ///
    /// The active key is tried first, so a key that is one peer's active key and another peer's
    /// stale inactive one resolves to the peer that is actually using it. A key belonging to
    /// neither slot of any peer returns `None` and must be refused by the caller: that refusal is
    /// what stops an unknown disco key from opening a path or being attributed to a peer.
    ///
    /// Two peers can transiently claim the same key under netmap churn (see
    /// `disco_key_reassigned_across_peers_no_panic`); like every other index here the answer is the
    /// last writer's, never a panic. An active key two peers sharing a node key both hold resolves
    /// as a shared tailnet IP does: to the peer the dataplane gives the key to, so a
    /// peer whose key expired locally does not take the frames of the live peer beside it.
    ///
    /// [`endpoint.checkAndUpdateDiscoKey`]: https://github.com/tailscale/tailscale/blob/9ea7cba44591e0cd840c6c94d23274dd222059bf/wgengine/magicsock/endpoint.go
    pub fn peer_by_known_disco_key(
        &self,
        key: &DiscoPublicKey,
    ) -> Option<(PeerId, &Node, DiscoKeyMatch)> {
        let active = self.index_state.disco_idx.get(key);
        let (id, matched) = match active.and_then(|holders| elect(self, holders)) {
            Some(id) => (id, DiscoKeyMatch::Active),
            None => (
                latest(&self.index_state.inactive_disco_idx, key)?,
                DiscoKeyMatch::Inactive,
            ),
        };

        Some((id, self.peers.get(&id)?, matched))
    }

    /// Register (or clear) the peer's known-but-inactive disco key, so ingress under it still
    /// resolves to the peer.
    ///
    /// A control [`Node`] carries a single disco key, so the second slot of Go's `endpointDisco`
    /// cannot come in through [`upsert`](Self::upsert); the peer tracker — which owns that state —
    /// writes it here immediately after each upsert. Passing `None` retracts the entry, which is
    /// what a peer that has only ever had one key needs.
    ///
    /// A change of the mapping counts in [`changes`](Self::changes), as a changed row does: the
    /// direct path reads this index from the published peer state, so a change here must be
    /// published even when the stored row is the same.
    ///
    /// Restating the peer's claim unchanged claims nothing new: a key another peer registered
    /// later stays that peer's. The claim lasts until the peer retracts it or leaves the db, so
    /// when the latest claimant goes, the key resolves to the peer that claimed it before.
    pub fn set_inactive_disco_key(&mut self, id: PeerId, key: Option<DiscoPublicKey>) {
        let idx = &mut self.index_state;
        if idx.inactive_disco.get(&id).copied() == key {
            return;
        }

        if let Some(previous) = idx.inactive_disco.remove(&id) {
            delete_holder(&mut idx.inactive_disco_idx, &previous, id);
        }

        if let Some(key) = key {
            idx.inactive_disco.insert(id, key);
            add_holder(&mut idx.inactive_disco_idx, key, id);
        }
        self.changes += 1;
    }

    /// Get a reference to the peer map.
    pub const fn peers(&self) -> &HashMap<PeerId, Node> {
        &self.peers
    }

    /// Remove the nodes in the db that don't satisfy the predicate function.
    pub fn retain(&mut self, mut predicate: impl FnMut(PeerId, &Node) -> bool) {
        self.peers.retain(|&id, node| {
            let retain = predicate(id, node);

            if !retain {
                self.index_state.remove(id, node);
            }

            retain
        });
    }
}

impl IndexState {
    /// Retract every index entry a departing (or replaced) peer holds.
    ///
    /// Every retraction drops only `id`'s own claim ([`delete_holder`]), never another row's.
    /// Control can hand a churning peer's tailnet IP, MagicDNS name, node key or disco key to a
    /// NEWER peer, and a whole map installs the new peer's row before the old one leaves when the
    /// old one is replaced under its control ID. An unconditional delete here would wipe the
    /// live owner's entry, leaving a peer that is present and handshaking unresolvable by IP
    /// (whois, peerapi source checks) or by disco key until the next full netmap.
    fn remove(&mut self, id: PeerId, node: &Node) {
        delete_holder(&mut self.nk_idx, &node.node_key, id);
        delete_holder(&mut self.stableid_idx, &node.stable_id, id);
        if self
            .control_idx
            .get(&node.id)
            .is_some_and(|row| row.0 == id)
        {
            self.control_idx.remove(&node.id);
        }

        delete_ip_holder(&mut self.ip_idx, node.tailnet_address.ipv4.into(), id);
        delete_ip_holder(&mut self.ip_idx, node.tailnet_address.ipv6.into(), id);

        delete_holder(&mut self.name_idx, &canon_name(&node.hostname), id);

        if let Some(fqdn) = node.fqdn_opt(false) {
            delete_holder(&mut self.name_idx, &canon_name(&fqdn), id);
        }

        self.remove_routes(&node.accepted_routes, id);

        if let Some(disco) = &node.disco_key {
            delete_holder(&mut self.disco_idx, disco, id);
        }

        if let Some(key) = self.inactive_disco.remove(&id) {
            delete_holder(&mut self.inactive_disco_idx, &key, id);
        }
    }

    /// Index `id` under each of `routes`, once per route however often the row lists it.
    fn insert_routes(&mut self, routes: &[ipnet::IpNet], id: PeerId) {
        for &route in routes {
            self.route_idx.modify(route, |val| {
                if let Some(val) = val {
                    if !val.contains(&id) {
                        val.push(id);
                    }
                    return RouteModification::Noop;
                }

                RouteModification::Insert(smallvec::smallvec![id])
            });
        }
    }

    /// Remove `id` from each of `routes`. The index masks host bits, so routes the row lists
    /// twice, or with different host bits, share one entry and are removed once.
    fn remove_routes(&mut self, routes: &[ipnet::IpNet], id: PeerId) {
        let mut seen = HashSet::with_capacity(routes.len());
        for route in routes {
            let prefix = route.trunc();
            if seen.insert(prefix) {
                self.remove_route(prefix, id);
            }
        }
    }

    /// Remove `route` from the `route_idx`.
    fn remove_route(&mut self, route: ipnet::IpNet, id: PeerId) {
        self.route_idx.modify(route, |val| match val {
            Some(val) => {
                let mut some_matched = false;

                val.retain(|&mut x| {
                    let ids_match = x == id;
                    if ids_match {
                        some_matched = true;
                    }

                    !ids_match
                });

                assert!(some_matched);

                if val.is_empty() {
                    RouteModification::Remove
                } else {
                    RouteModification::Noop
                }
            }
            None => RouteModification::Noop,
        });
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.nk_idx.is_empty()
            && self.stableid_idx.is_empty()
            && self.control_idx.is_empty()
            && self.ip_idx.size() == 0
            && self.name_idx.is_empty()
            && self.route_idx.size() == 0
            && self.disco_idx.is_empty()
            && self.inactive_disco_idx.is_empty()
            && self.inactive_disco.is_empty()
    }
}

/// Drop `id` from the rows that hold `key`.
fn delete_holder<T: Eq + Hash>(
    idx: &mut HashMap<T, smallvec::SmallVec<[PeerId; 1]>>,
    key: &T,
    id: PeerId,
) {
    if let Some(holders) = idx.get_mut(key) {
        holders.retain(|holder| *holder != id);
        if holders.is_empty() {
            idx.remove(key);
        }
    }
}

/// Record `id`'s claim on `key` as the latest one.
///
/// Every single-owner index here keeps all its claimants, which is Go's `deleteIfOwned`
/// (`ipn/ipnlocal/node_backend.go`) and one step more. Under netmap churn a value a row holds
/// can also be claimed by another row, and the later claim resolves. A row that drops its claim
/// retracts only its own: it never evicts the other row, and when the latest claimant goes, the
/// value resolves to the row that still claims it rather than to nothing. A shorter-lived claim
/// would leave a row that is present and handshaking unresolvable by IP (whois, peerapi source
/// checks), by name or by disco key until it is written again. (An earlier version asserted
/// ownership instead and panicked the actor under concurrent joins.)
fn add_holder<T: Eq + Hash>(idx: &mut Index<T>, key: T, id: PeerId) {
    let holders = idx.entry(key).or_default();
    holders.retain(|holder| *holder != id);
    holders.push(id);
}

/// The row with the latest claim on `key`.
fn latest<T: Eq + Hash>(idx: &Index<T>, key: &T) -> Option<PeerId> {
    idx.get(key)?.last().copied()
}

/// [`add_holder`] for the prefix-keyed IP index, which is a routing table rather than a map.
///
/// The unspecified address is not indexed. `TailnetAddress` puts `0.0.0.0/32` or `::/128` in
/// place of a family the node has no address in, so every row of a single-family tailnet would
/// otherwise claim the same entry, and a lookup of the placeholder would name one of them.
fn add_ip_holder(idx: &mut ts_bart::Table<Holders>, prefix: ipnet::IpNet, id: PeerId) {
    if prefix.addr().is_unspecified() {
        return;
    }
    idx.modify(prefix, |holders| match holders {
        Some(holders) => {
            holders.retain(|holder| *holder != id);
            holders.push(id);
            RouteModification::Noop
        }
        None => RouteModification::Insert(smallvec::smallvec![id]),
    });
}

/// [`delete_holder`] for the IP index. It edits the EXACT prefix, never a longest-prefix match: a
/// peer claims the entry for its own address, not whatever covering route answers a lookup.
fn delete_ip_holder(idx: &mut ts_bart::Table<Holders>, prefix: ipnet::IpNet, id: PeerId) {
    if prefix.addr().is_unspecified() {
        return;
    }
    idx.modify(prefix, |holders| match holders {
        Some(holders) => {
            holders.retain(|holder| *holder != id);
            if holders.is_empty() {
                RouteModification::Remove
            } else {
                RouteModification::Noop
            }
        }
        None => RouteModification::Noop,
    });
}

/// Attempt to update the `idx` with the `new` node.
///
/// The `accessor` selects a set of fields to check (by `PartialEq`) for whether the `new`
/// node has changed compared to the `old` one:
///
/// - If the value returned by `accessor` is the same between `new` and `old`, nothing
///   happens.
/// - If the value has changed and `old` is `Some`, `remove(old, idx)` is called.
/// - If the value has changed, `insert(new, idx)` is called.
fn maybe_update<'n, T, Idx>(
    new: &'n Node,
    old: Option<&'n Node>,
    accessor: impl Fn(&'n Node) -> T,
    idx: &mut Idx,
    mut remove: impl FnMut(&'n Node, &mut Idx),
    mut insert: impl FnMut(&'n Node, &mut Idx),
) where
    T: PartialEq + 'n,
{
    match old {
        Some(old) if accessor(old) == accessor(new) => {
            return;
        }
        Some(x) => {
            remove(x, idx);
        }
        None => {}
    }

    insert(new, idx)
}

impl IndexedField for PeerId {
    fn lookup(&self, db: &PeerDb) -> Option<PeerId> {
        if db.peers.contains_key(self) {
            Some(*self)
        } else {
            None
        }
    }
}

/// A node key resolves as the dataplane elects its holder: the live row with the highest control
/// node ID, as Go fills `nodeByKey` over peers sorted by node ID. A key only expired rows hold
/// resolves to none, as no tunnel peer holds it.
impl IndexedField for NodePublicKey {
    fn lookup(&self, db: &PeerDb) -> Option<PeerId> {
        let holders = db.index_state.nk_idx.get(self)?;
        let live = holders.iter().filter_map(|&id| {
            let node = db.peers.get(&id).filter(|node| !node.expired)?;
            Some((node.id, id))
        });
        live.max().map(|(_, id)| id)
    }
}

/// An active disco key resolves as [`PeerDb::peer_by_known_disco_key`] resolves it.
impl IndexedField for DiscoPublicKey {
    fn lookup(&self, db: &PeerDb) -> Option<PeerId> {
        elect(db, db.index_state.disco_idx.get(self)?)
    }
}

/// A stable ID two rows share resolves to the one with the highest control node ID, the same rule
/// as a shared node key, so the lookup does not depend on which row was written last.
impl IndexedField for StableNodeId {
    fn lookup(&self, db: &PeerDb) -> Option<PeerId> {
        let holders = db.index_state.stableid_idx.get(self)?;
        let rows = holders
            .iter()
            .filter_map(|&id| Some((db.peers.get(&id)?.id, id)));
        rows.max().map(|(_, id)| id)
    }
}

impl IndexedField for ts_control::NodeId {
    fn lookup(&self, db: &PeerDb) -> Option<PeerId> {
        db.index_state.control_idx.get(self).map(|row| row.0)
    }
}

impl IndexedField for PeerName {
    fn lookup(&self, db: &PeerDb) -> Option<PeerId> {
        latest(&db.index_state.name_idx, &canon_name(self))
    }
}

impl IndexedField for &str {
    fn lookup(&self, db: &PeerDb) -> Option<PeerId> {
        latest(&db.index_state.name_idx, &canon_name(self))
    }
}

/// A tailnet IP resolves to the row that the tunnel gives it to: of the rows that claim it and have a
/// route to it ([`peer_routes`](crate::src_filter::peer_routes)), the one with the highest control node
/// ID. If no such row has a route, a live row comes before an expired one. WhoIs also looks at the
/// routes of the peers that do not claim the address ([`peer_at`](crate::src_filter::peer_at)).
impl IndexedField for IpAddr {
    fn lookup(&self, db: &PeerDb) -> Option<PeerId> {
        let holders = db.index_state.ip_idx.lookup(*self)?;
        if let [only] = holders.as_slice() {
            return Some(*only);
        }
        let routed = crate::src_filter::peer_routes(db, false, None);
        let routed: Vec<_> = routed
            .filter_map(|(id, route)| route.contains(self).then_some(id))
            .collect();
        let rows = holders.iter().filter_map(|&id| {
            let node = db.peers.get(&id)?;
            Some((routed.contains(&id), !node.expired, node.id, id))
        });
        rows.max().map(|(.., id)| id)
    }
}

/// The row a value several rows claim resolves to: the row that claimed it last, unless the node
/// key control sent for that row is given by the dataplane to another live row that claims the
/// value too. The key is the one control sent, not the row's view, so a latest claimant whose key
/// expired locally (and is broken in its view) still finds the live row that shares it.
fn elect(db: &PeerDb, holders: &[PeerId]) -> Option<PeerId> {
    let latest = *holders.last()?;
    let elected = db.sent_key(latest).and_then(|key| key.lookup(db));
    match elected {
        Some(elected) if holders.contains(&elected) => Some(elected),
        _ => Some(latest),
    }
}

#[cfg(test)]
mod test {
    use std::{
        collections::{HashMap, HashSet},
        net::{Ipv4Addr, Ipv6Addr, SocketAddr},
        num::NonZeroU32,
    };

    use proptest::{
        collection::{hash_set, vec},
        prelude::any,
        strategy::Strategy,
    };
    use rand::{
        RngExt,
        distr::{Alphanumeric, SampleString},
    };
    use ts_control::TailnetAddress;

    use super::*;

    fn rand_string(rng: &mut dyn rand::Rng, max_len: usize) -> String {
        let len = rng.random_range(1..max_len);
        Alphanumeric.sample_string(rng, len)
    }

    /// The RFC 5737 documentation networks, each a /24.
    const DOC_V4_NETS: [[u8; 3]; 3] = [[192, 0, 2], [198, 51, 100], [203, 0, 113]];

    /// A route inside the documentation ranges (RFC 5737, RFC 3849), so no prefix shorter than the
    /// range itself. The property tests below cover the shorter prefixes.
    fn rand_route(rng: &mut dyn rand::Rng) -> ipnet::IpNet {
        if rng.random::<bool>() {
            let ip = rand_ipv4(rng);
            ipnet::Ipv4Net::new(ip, rand::random_range(24..=32))
                .unwrap()
                .trunc()
                .into()
        } else {
            let ip = rand_ipv6(rng);
            ipnet::Ipv6Net::new(ip, rand::random_range(32..=128))
                .unwrap()
                .trunc()
                .into()
        }
    }

    /// A random address in one of the RFC 5737 documentation networks.
    fn rand_ipv4(rng: &mut dyn rand::Rng) -> Ipv4Addr {
        let [a, b, c] = DOC_V4_NETS[rng.random_range(0..DOC_V4_NETS.len())];
        Ipv4Addr::new(a, b, c, rng.random())
    }

    /// A random address in the RFC 3849 documentation network, `2001:db8::/32`.
    fn rand_ipv6(rng: &mut dyn rand::Rng) -> Ipv6Addr {
        let [_, _, rest @ ..] = rng.random::<[u16; 8]>();
        let [c, d, e, f, g, h] = rest;
        Ipv6Addr::new(0x2001, 0xdb8, c, d, e, f, g, h)
    }

    /// A tailnet IPv4 address in the RFC 5737 documentation networks that no other call in this
    /// test binary returns, until all 768 are used. Random addresses from those 768 would collide
    /// between two nodes often enough to fail the index checks; the whole IPv4 space did not.
    fn unique_doc_ipv4() -> Ipv4Addr {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % (256 * DOC_V4_NETS.len());
        let [a, b, c] = DOC_V4_NETS[n / 256];
        Ipv4Addr::new(a, b, c, (n % 256) as u8)
    }

    fn rand_node() -> Node {
        let mut rng = rand::rng();
        let tailnet_address = TailnetAddress {
            ipv4: unique_doc_ipv4().into(),
            ipv6: rand_ipv6(&mut rng).into(),
        };

        Node {
            // Of one length, so that no two nodes get the same one.
            stable_id: StableNodeId(Alphanumeric.sample_string(&mut rng, 32)),
            addresses: vec![tailnet_address.ipv4.into(), tailnet_address.ipv6.into()],
            tailnet_address,
            node_key: rng.random::<[u8; 32]>().into(),
            key_signature: vec![],
            disco_key: rng
                .random::<bool>()
                .then_some(rng.random::<[u8; 32]>().into()),
            machine_key: rng
                .random::<bool>()
                .then_some(rng.random::<[u8; 32]>().into()),
            id: rng.random(),
            accepted_routes: (0..rng.random_range(0..32))
                .map(|_| rand_route(&mut rng))
                .collect(),

            hostname: rand_string(&mut rng, 32),
            user_id: rng.random(),
            tailnet: rng.random::<bool>().then_some(rand_string(&mut rng, 32)),

            node_key_expiry: None,
            expired: false,
            online: None,
            last_seen: None,
            underlay_addresses: vec![],
            derp_region: rng
                .random::<bool>()
                .then_some(ts_derp::RegionId(rng.random())),

            tags: (0..rng.random_range(0..8))
                .map(|_| rand_string(&mut rng, 32))
                .collect(),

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
            unsigned_peer_api_only: false,
            extra: Default::default(),
        }
    }

    fn validate_indices(db: &PeerDb, node: &Node, id: PeerId) {
        let ipv4 = IpAddr::from(node.tailnet_address.ipv4.addr());
        let ipv6 = IpAddr::from(node.tailnet_address.ipv6.addr());
        let fqdn = node.fqdn_opt(false);

        let mut keys: Vec<&dyn IndexedField> = vec![&id, &node.node_key, &node.stable_id, &node.id];
        // The unspecified address is the placeholder for a family the node has no address in,
        // and is not indexed.
        for ip in [&ipv4, &ipv6] {
            if ip.is_unspecified() {
                assert_eq!(ip.lookup(db), None, "the placeholder {ip} is not indexed");
            } else {
                keys.push(ip);
            }
        }

        if let Some(disco) = &node.disco_key {
            keys.push(disco);
        }

        if let Some(fqdn) = &fqdn {
            keys.push(fqdn);
        }

        for k in keys {
            let lookup_id = k.lookup(db).unwrap();
            assert_eq!(lookup_id, id, "wrong id for key {k:?}");

            let (lookup_id, lookup_node) = db.get(k).unwrap();
            assert_eq!(lookup_id, id, "wrong id for key {k:?}");
            assert_eq!(lookup_node, node, "wrong node for key {k:?}");
        }

        // We don't know if the hostname collides, but it should resolve to something
        node.hostname.lookup(db).unwrap();

        for &route in &node.accepted_routes {
            assert_owns_route(db, route, id);

            // Generically we don't actually know if this node has the most specific match for this
            // route, but there should at least be one match, and all matches should have at least
            // one route that (inclusively) subsets our route.

            let routes = db.get_route(route).collect::<Vec<_>>();
            assert!(!routes.is_empty());

            for (found_id, found_node) in routes {
                if found_id == id {
                    assert_eq!(found_node, node);
                    break;
                }

                let has_subset = found_node
                    .accepted_routes
                    .iter()
                    .any(|found_route| route.contains(found_route));

                assert!(has_subset);
            }
        }
    }

    /// Assert that `id` is among the owners of exactly `route` in the route index. A covering
    /// lookup alone would also pass when another node, or a shorter route of the same node, holds
    /// the prefix and this entry is missing; the documentation ranges make such overlaps common.
    fn assert_owns_route(db: &PeerDb, route: ipnet::IpNet, id: PeerId) {
        let owners = db.index_state.route_idx.lookup_prefix_exact(route);
        assert!(
            owners.is_some_and(|owners| owners.contains(&id)),
            "{route} is not indexed for {id:?}: {owners:?}"
        );
    }

    /// Assert that the node's routes are all present as the most specific routes in the
    /// db.
    fn assert_has_routes_exact(db: &PeerDb, node: &Node, id: PeerId) {
        for &route in &node.accepted_routes {
            assert_owns_route(db, route, id);
            let match_exists = db
                .get_route(route)
                .any(|(found_id, found_node)| found_id == id && found_node == node);

            assert!(match_exists);
        }
    }

    #[test]
    fn test_indices() {
        let mut db = PeerDb::default();
        let node = rand_node();
        let id = db.upsert(&node);

        validate_indices(&db, &node, id);
        assert_has_routes_exact(&db, &node, id);
    }

    /// Two nodes that accept the same exact route both own it in the route index, and removing
    /// one leaves the other. Random nodes share an exact route only by chance, so this checks the
    /// shared-owner path every run.
    #[test]
    fn test_shared_exact_route() {
        let route: ipnet::IpNet = "198.51.100.0/24".parse().unwrap();
        let mut db = PeerDb::default();
        let first = Node {
            accepted_routes: vec![route],
            ..rand_node()
        };
        let second = Node {
            accepted_routes: vec![route],
            ..rand_node()
        };
        let first_id = db.upsert(&first);
        let second_id = db.upsert(&second);

        assert_owns_route(&db, route, first_id);
        assert_owns_route(&db, route, second_id);

        db.remove(&first_id).unwrap();
        assert_owns_route(&db, route, second_id);
        let owners = db.index_state.route_idx.lookup_prefix_exact(route);
        assert!(
            owners.is_some_and(|owners| !owners.contains(&first_id)),
            "{route} still lists the removed node: {owners:?}"
        );
    }

    #[test]
    fn test_names() {
        let mut db = PeerDb::default();

        let node1 = Node {
            hostname: "test".to_string(),
            tailnet: Some("ts.net".to_string()),
            ..rand_node()
        };
        let node2 = Node {
            hostname: "test".to_string(),
            tailnet: Some("ts2.net".to_string()),
            ..rand_node()
        };
        let node3 = Node {
            hostname: "test".to_string(),
            tailnet: None,
            ..rand_node()
        };

        let id1 = db.upsert(&node1);
        let id2 = db.upsert(&node2);
        let id3 = db.upsert(&node3);

        let nodes = [(id1, &node1), (id2, &node2), (id3, &node3)];

        for (id, node) in &nodes {
            validate_indices(&db, node, *id);
        }

        let (id, node) = db.get(&"test").unwrap();
        assert!(nodes.iter().any(|(x, _node)| *x == id));

        for &(x, curnode) in &nodes {
            if x == id {
                assert_eq!(node, curnode);
            } else {
                assert_ne!(node, curnode);
            }
        }

        let (id, node) = db.get(&"test.ts.net").unwrap();
        assert_eq!(id, id1);
        assert_eq!(node, &node1);

        let (id, node) = db.get(&"test.ts2.net").unwrap();
        assert_eq!(id, id2);
        assert_eq!(node, &node2);
    }

    #[test]
    fn test_name_lookup_is_canonicalized() {
        // MagicDNS names are case-insensitive and may carry a trailing dot; lookups must match
        // regardless of the caller's casing or trailing dot (tsnet `canonMapKey` parity).
        let mut db = PeerDb::default();

        let node = Node {
            hostname: "MixedCase".to_string(),
            tailnet: Some("Tail-Scale.ts.net".to_string()),
            ..rand_node()
        };
        let id = db.upsert(&node);

        // bare hostname: any case, no tailnet component
        assert_eq!(db.get(&"mixedcase").unwrap().0, id);
        assert_eq!(db.get(&"MIXEDCASE").unwrap().0, id);

        // fqdn: any case, with and without trailing dot
        assert_eq!(db.get(&"mixedcase.tail-scale.ts.net").unwrap().0, id);
        assert_eq!(db.get(&"MixedCase.Tail-Scale.TS.NET").unwrap().0, id);
        assert_eq!(db.get(&"mixedcase.tail-scale.ts.net.").unwrap().0, id);

        // removal must also canonicalize, leaving no dangling index entries
        db.remove(&id);
        assert!(db.get(&"mixedcase").is_none());
        assert!(db.get(&"mixedcase.tail-scale.ts.net").is_none());
        assert!(db.index_state.is_empty());
    }

    #[test]
    fn disco_key_reassigned_across_peers_no_panic() {
        // Under netmap churn, control can transiently move a disco_key from one peer to another
        // and then update the original peer. Before the fix, the old-value removal asserted the
        // disco entry still mapped back to the original peer and panicked the actor (tsr-gxq).
        let mut db = PeerDb::default();

        let disco: DiscoPublicKey = [7u8; 32].into();

        let node_a = Node {
            disco_key: Some(disco),
            ..rand_node()
        };
        let id_a = db.upsert(&node_a);

        // B claims the same disco_key (churn / transient reuse). The disco index now points at B.
        let node_b = Node {
            disco_key: Some(disco),
            ..rand_node()
        };
        let id_b = db.upsert(&node_b);
        assert_ne!(id_a, id_b);

        // Re-upsert A with no disco_key. The old-value removal must not panic even though the
        // disco entry now belongs to B.
        let node_a2 = Node {
            disco_key: None,
            ..node_a.clone()
        };
        let id_a2 = db.upsert(&node_a2);
        assert_eq!(id_a, id_a2);

        // The disco index should still resolve to the last writer (B), unharmed.
        assert_eq!(disco.lookup(&db), Some(id_b));
    }

    /// Ingress resolves either of a peer's two known disco keys, and refuses everything else.
    ///
    /// This is the `PeerDb` half of Go `endpoint.checkAndUpdateDiscoKey`: a peer mid-rotation is
    /// still sending under the key it has not switched away from, so that key has to attribute to
    /// it — while a key nobody registered must not resolve to anything.
    #[test]
    fn either_known_disco_key_resolves_on_ingress() {
        let mut db = PeerDb::default();

        let active: DiscoPublicKey = [1u8; 32].into();
        let inactive: DiscoPublicKey = [2u8; 32].into();
        let stranger: DiscoPublicKey = [3u8; 32].into();

        let node = Node {
            disco_key: Some(active),
            ..rand_node()
        };
        let id = db.upsert(&node);

        assert!(
            db.peer_by_known_disco_key(&inactive).is_none(),
            "a peer with one key resolves only that key"
        );

        db.set_inactive_disco_key(id, Some(inactive));

        let (got, _, matched) = db
            .peer_by_known_disco_key(&active)
            .expect("active resolves");
        assert_eq!((got, matched), (id, DiscoKeyMatch::Active));

        let (got, _, matched) = db
            .peer_by_known_disco_key(&inactive)
            .expect("the other known key resolves too");
        assert_eq!((got, matched), (id, DiscoKeyMatch::Inactive));

        assert!(
            db.peer_by_known_disco_key(&stranger).is_none(),
            "a key in neither slot is refused — the whole security value of the check"
        );
        assert_eq!(
            inactive.lookup(&db),
            None,
            "and the send-side disco index still carries only the active key"
        );

        // Retracting it (the peer's two slots collapsed to one) removes it from ingress too.
        db.set_inactive_disco_key(id, None);
        assert!(db.peer_by_known_disco_key(&inactive).is_none());

        // Removing the peer leaves no dangling entry in either index.
        db.set_inactive_disco_key(id, Some(inactive));
        db.remove(&id);
        assert!(db.peer_by_known_disco_key(&inactive).is_none());
        assert!(db.index_state.is_empty());
    }

    /// CodeRabbit on #740: B registered the inactive key both peers hold after A did, so B owns
    /// it. A map that restates both rows unchanged, in either order, leaves B the owner and is
    /// no change to publish: the direct path would otherwise bind B's pings to A. Once B retracts
    /// its claim, the key resolves to A, which still holds it.
    #[test]
    fn an_unchanged_inactive_key_keeps_its_owner() {
        let mut db = PeerDb::default();
        let shared: DiscoPublicKey = [9u8; 32].into();
        let id_a = db.upsert(&Node {
            disco_key: Some([1u8; 32].into()),
            ..rand_node()
        });
        let id_b = db.upsert(&Node {
            disco_key: Some([2u8; 32].into()),
            ..rand_node()
        });
        db.set_inactive_disco_key(id_a, Some(shared));
        db.set_inactive_disco_key(id_b, Some(shared));
        let owner = |db: &PeerDb| db.peer_by_known_disco_key(&shared).map(|(id, ..)| id);
        assert_eq!(owner(&db), Some(id_b));

        let changes = db.changes();
        for (first, second) in [(id_b, id_a), (id_a, id_b)] {
            db.set_inactive_disco_key(first, Some(shared));
            db.set_inactive_disco_key(second, Some(shared));
            assert_eq!(owner(&db), Some(id_b), "B keeps the key");
        }
        assert_eq!(db.changes(), changes, "nothing to publish");

        db.set_inactive_disco_key(id_b, None);
        assert_eq!(
            owner(&db),
            Some(id_a),
            "B retracted it, and A still holds it"
        );
        assert!(db.changes() > changes);
    }

    /// Two peers transiently claiming the same key, the ingress case of
    /// `disco_key_reassigned_across_peers_no_panic`.
    ///
    /// A key that is one peer's ACTIVE key and another's stale inactive one resolves to the peer
    /// actually using it — the active index is consulted first. Between two peers holding it
    /// inactive, the answer is the last writer's, exactly like every other index here, and
    /// retracting the loser's entry must not clobber the winner's.
    #[test]
    fn a_key_claimed_by_two_peers_resolves_to_the_one_using_it() {
        let mut db = PeerDb::default();

        let shared: DiscoPublicKey = [9u8; 32].into();

        let node_a = Node {
            disco_key: Some([1u8; 32].into()),
            ..rand_node()
        };
        let id_a = db.upsert(&node_a);
        db.set_inactive_disco_key(id_a, Some(shared));

        // B holds it inactive too — the later writer wins the inactive index.
        let node_b = Node {
            disco_key: Some([2u8; 32].into()),
            ..rand_node()
        };
        let id_b = db.upsert(&node_b);
        db.set_inactive_disco_key(id_b, Some(shared));
        assert_eq!(
            db.peer_by_known_disco_key(&shared)
                .map(|(id, _, m)| (id, m)),
            Some((id_b, DiscoKeyMatch::Inactive))
        );

        // A retracts its claim. The guarded remove must leave B's mapping alone.
        db.set_inactive_disco_key(id_a, None);
        assert_eq!(
            db.peer_by_known_disco_key(&shared)
                .map(|(id, _, m)| (id, m)),
            Some((id_b, DiscoKeyMatch::Inactive)),
            "retracting another peer's stale claim must not clobber the live one"
        );

        // C is actively using it. An active claim outranks any inactive one.
        let node_c = Node {
            disco_key: Some(shared),
            ..rand_node()
        };
        let id_c = db.upsert(&node_c);
        assert_eq!(
            db.peer_by_known_disco_key(&shared)
                .map(|(id, _, m)| (id, m)),
            Some((id_c, DiscoKeyMatch::Active)),
            "the peer sending under the key beats one that merely still knows it"
        );
    }

    #[test]
    fn ip_reassigned_across_peers_no_panic() {
        // Two peers transiently share a tailnet IP during churn, then the original changes IPs.
        // Before the fix, the ip_idx old-value removal asserted ownership and panicked (tsr-gxq).
        let mut db = PeerDb::default();

        let shared = TailnetAddress {
            ipv4: Ipv4Addr::new(100, 64, 0, 1).into(),
            ipv6: Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, 1).into(),
        };

        let node_a = Node {
            addresses: vec![shared.ipv4.into(), shared.ipv6.into()],
            tailnet_address: shared.clone(),
            ..rand_node()
        };
        let id_a = db.upsert(&node_a);

        // B claims the same tailnet IPs (churn). The ip index now points at B.
        let node_b = Node {
            addresses: vec![shared.ipv4.into(), shared.ipv6.into()],
            tailnet_address: shared.clone(),
            ..rand_node()
        };
        let id_b = db.upsert(&node_b);
        assert_ne!(id_a, id_b);

        // Re-upsert A with different IPs. The old-value removal must not panic even though the
        // shared IP entries now belong to B.
        let renumbered = TailnetAddress {
            ipv4: Ipv4Addr::new(100, 64, 0, 2).into(),
            ipv6: Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, 2).into(),
        };
        let node_a2 = Node {
            addresses: vec![renumbered.ipv4.into(), renumbered.ipv6.into()],
            tailnet_address: renumbered,
            ..node_a.clone()
        };
        let id_a2 = db.upsert(&node_a2);
        assert_eq!(id_a, id_a2);

        // The shared IPs still resolve to the last writer (B), unharmed.
        assert_eq!(
            IpAddr::from(Ipv4Addr::new(100, 64, 0, 1)).lookup(&db),
            Some(id_b)
        );
        // A's new IP resolves to A.
        assert_eq!(
            IpAddr::from(Ipv4Addr::new(100, 64, 0, 2)).lookup(&db),
            Some(id_a)
        );
    }

    /// The removal path's half of the guard: a peer that LEAVES must not evict the entries a
    /// successor already took over.
    ///
    /// Control can hand a churning peer's tailnet IP, MagicDNS name, disco key or node key to a
    /// newer peer and deliver the newer peer's row first (in an earlier map, or ahead of the old
    /// peer's departure within one install). An unconditional retraction in `IndexState::remove` then wipes the live owner's
    /// rows, and a peer that is present and handshaking stops resolving by IP (whois, peerAPI
    /// source checks) or by disco key until the next full netmap.
    #[test]
    fn a_departing_peer_does_not_evict_its_successors_index_rows() {
        let mut db = PeerDb::default();

        let shared_ips = TailnetAddress {
            ipv4: Ipv4Addr::new(100, 64, 0, 7).into(),
            ipv6: Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, 7).into(),
        };
        let shared_disco: DiscoPublicKey = [4u8; 32].into();
        let shared_node_key: NodePublicKey = [5u8; 32].into();
        let shared_control_id = 4242;

        let departing = Node {
            stable_id: StableNodeId("departing".to_string()),
            id: shared_control_id,
            hostname: "churny".to_string(),
            tailnet: Some("ts.net".to_string()),
            addresses: vec![shared_ips.ipv4.into(), shared_ips.ipv6.into()],
            tailnet_address: shared_ips.clone(),
            node_key: shared_node_key,
            disco_key: Some(shared_disco),
            accepted_routes: Vec::new(),
            ..rand_node()
        };
        let departing_id = db.upsert(&departing);

        // The successor inherits every one of those, and — the ordering that matters — is upserted
        // BEFORE the departing peer's removal arrives.
        // Not the control node id: a row under a stored control id with another identity replaces
        // the stored row (see `upsert`), and one with the same identity is the same peer.
        let successor = Node {
            stable_id: StableNodeId("successor".to_string()),
            id: shared_control_id + 1,
            ..departing.clone()
        };
        let successor_id = db.upsert(&successor);
        assert_ne!(departing_id, successor_id);

        let (removed_id, _node) = db
            .remove(&departing.stable_id)
            .expect("the departing peer is still in the db under its own stable id");
        assert_eq!(removed_id, departing_id);

        assert_eq!(db.peers().len(), 1, "only the departing peer is gone");
        assert_eq!(
            departing.stable_id.lookup(&db),
            None,
            "and its own stable id no longer resolves"
        );

        for (what, got) in [
            (
                "tailnet ipv4",
                IpAddr::from(Ipv4Addr::new(100, 64, 0, 7)).lookup(&db),
            ),
            (
                "tailnet ipv6",
                IpAddr::from(Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, 7)).lookup(&db),
            ),
            ("hostname", "churny".lookup(&db)),
            ("fqdn", "churny.ts.net".lookup(&db)),
            ("disco key", shared_disco.lookup(&db)),
            ("node key", shared_node_key.lookup(&db)),
            ("control node id", (shared_control_id + 1).lookup(&db)),
            ("stable id", successor.stable_id.lookup(&db)),
        ] {
            assert_eq!(
                got,
                Some(successor_id),
                "the departing peer evicted the successor's {what}"
            );
        }
    }

    /// The successor's claim can also arrive in an EARLIER batch than the removal (Go's
    /// `MapResponse` reordering); the removal still must not evict it. Same guard, the ordering
    /// that reaches the db across two updates rather than inside one.
    #[test]
    fn a_departing_peers_inactive_disco_claim_does_not_evict_the_successors() {
        let mut db = PeerDb::default();

        let shared: DiscoPublicKey = [6u8; 32].into();

        let departing = Node {
            stable_id: StableNodeId("departing".to_string()),
            disco_key: Some([1u8; 32].into()),
            accepted_routes: Vec::new(),
            ..rand_node()
        };
        let departing_id = db.upsert(&departing);
        db.set_inactive_disco_key(departing_id, Some(shared));

        // The successor is now the one actually sending under that key.
        let successor = Node {
            stable_id: StableNodeId("successor".to_string()),
            disco_key: Some(shared),
            accepted_routes: Vec::new(),
            ..rand_node()
        };
        let successor_id = db.upsert(&successor);

        db.remove(&departing_id).expect("departing peer removed");

        assert_eq!(
            db.peer_by_known_disco_key(&shared)
                .map(|(id, _, m)| (id, m)),
            Some((successor_id, DiscoKeyMatch::Active)),
            "the departing peer's stale inactive claim must not take the live path with it"
        );
    }

    /// The other direction, so the guard cannot pass by simply never evicting anything: a peer
    /// removed while it still OWNS its rows must leave the indexes empty.
    #[test]
    fn a_peer_removed_while_it_owns_its_rows_leaves_no_index_entries() {
        let mut db = PeerDb::default();

        let node = Node {
            hostname: "solo".to_string(),
            tailnet: Some("ts.net".to_string()),
            disco_key: Some([3u8; 32].into()),
            accepted_routes: vec!["192.0.2.0/24".parse().unwrap()],
            ..rand_node()
        };
        let id = db.upsert(&node);
        db.set_inactive_disco_key(id, Some([4u8; 32].into()));
        validate_indices(&db, &node, id);

        db.remove(&id).expect("the peer is in the db");

        assert!(db.peers().is_empty());
        assert_eq!(node.node_key.lookup(&db), None);
        assert_eq!(node.stable_id.lookup(&db), None);
        assert_eq!(node.id.lookup(&db), None);
        assert_eq!(
            IpAddr::from(node.tailnet_address.ipv4.addr()).lookup(&db),
            None
        );
        assert_eq!(
            IpAddr::from(node.tailnet_address.ipv6.addr()).lookup(&db),
            None
        );
        assert_eq!("solo".lookup(&db), None);
        assert_eq!("solo.ts.net".lookup(&db), None);
        assert_eq!(node.disco_key.unwrap().lookup(&db), None);
        assert!(db.peer_by_known_disco_key(&[4u8; 32].into()).is_none());
        assert_eq!(db.get_route("192.0.2.0/24".parse().unwrap()).count(), 0);
        assert!(
            db.index_state.is_empty(),
            "an owned row must still be retracted — the guard is conditional, not a no-op"
        );
    }

    /// A row that lists a route twice, or once more with other host bits, holds it once, so
    /// removing or updating the row leaves the route to the other rows that hold it, rather than
    /// panicking on the second removal.
    #[test]
    fn a_route_listed_twice_is_held_once() {
        let route: ipnet::IpNet = "192.0.2.0/24".parse().unwrap();
        let host_bits: ipnet::IpNet = "192.0.2.1/24".parse().unwrap();
        let other: ipnet::IpNet = "198.51.100.0/24".parse().unwrap();
        let mut db = PeerDb::default();
        let a = Node {
            accepted_routes: vec![route, host_bits, route],
            ..rand_node()
        };
        let b = Node {
            accepted_routes: vec![route],
            ..rand_node()
        };
        let id_a = db.upsert(&a);
        let id_b = db.upsert(&b);
        let owners = |db: &PeerDb, route| {
            let mut ids = db.get_route(route).map(|(id, _)| id).collect::<Vec<_>>();
            ids.sort();
            ids
        };
        let mut both = vec![id_a, id_b];
        both.sort();
        assert_eq!(owners(&db, route), both);

        // An update of the routes removes the row's old routes, then indexes its new ones.
        let id_a = db.upsert(&Node {
            accepted_routes: vec![host_bits, other, route],
            ..a.clone()
        });
        let mut both = vec![id_a, id_b];
        both.sort();
        assert_eq!(owners(&db, route), both);
        assert_eq!(owners(&db, other), vec![id_a]);

        db.remove(&id_a).unwrap();
        assert_eq!(owners(&db, route), vec![id_b]);
        assert_eq!(owners(&db, other), vec![]);
        db.remove(&id_b).unwrap();
        assert!(db.index_state.is_empty());
    }

    /// Two live rows under different control IDs can share a stable ID. A lookup by stable ID
    /// returns the one with the higher control ID, and the other once that one leaves, whichever
    /// order they were written in.
    #[test]
    fn a_stable_id_two_rows_share_resolves_while_either_lives() {
        let stable = StableNodeId("shared".to_string());
        for order in [[1, 2], [2, 1]] {
            let mut db = PeerDb::default();
            let mut ids = HashMap::new();
            for control_id in order {
                let node = Node {
                    id: control_id,
                    stable_id: stable.clone(),
                    ..rand_node()
                };
                ids.insert(control_id, db.upsert(&node));
            }
            assert_eq!(db.get(&stable).map(|(id, _)| id), Some(ids[&2]));

            db.remove(&ids[&2]).unwrap();
            assert_eq!(
                db.get(&stable).map(|(id, _)| id),
                Some(ids[&1]),
                "the surviving row still resolves by stable ID"
            );
            db.remove(&ids[&1]).unwrap();
            assert!(db.get(&stable).is_none());
            assert!(db.index_state.is_empty());
        }
    }

    /// A row whose stable ID changes under the same control ID and node key keeps its `PeerId`
    /// and leaves the old stable ID's index entry: the old ID stops resolving, the new one resolves.
    #[test]
    fn a_changed_stable_id_leaves_the_old_entry() {
        let mut db = PeerDb::default();
        let node = Node {
            stable_id: StableNodeId("old".to_string()),
            ..rand_node()
        };
        let id = db.upsert(&node);
        let renamed = Node {
            stable_id: StableNodeId("new".to_string()),
            ..node.clone()
        };
        assert_eq!(db.upsert(&renamed), id);
        assert!(db.get(&node.stable_id).is_none());
        assert_eq!(db.get(&renamed.stable_id).map(|(id, _)| id), Some(id));
        db.remove_peer(id).unwrap();
        assert!(db.index_state.is_empty());
    }

    #[test]
    fn node_key_or_stableid_churn_no_panic() {
        // Exercises the generic `maybe_update` path (node_key / stable_id / control_idx). A
        // peer re-registering with a node_key that another peer transiently claimed must not panic
        // the actor on the old-value removal (tsr-gxq).
        let mut db = PeerDb::default();

        let key: NodePublicKey = [9u8; 32].into();

        let node_a = Node {
            node_key: key,
            ..rand_node()
        };
        let id_a = db.upsert(&node_a);

        // B claims the same node_key (churn). The nk index now points at B.
        let node_b = Node {
            node_key: key,
            ..rand_node()
        };
        let id_b = db.upsert(&node_b);
        assert_ne!(id_a, id_b);

        // Re-upsert A with a fresh node_key: a new peer that replaces A's row. The old row's
        // removal must not panic even though the old node_key entry now belongs to B.
        let node_a2 = Node {
            node_key: [10u8; 32].into(),
            ..node_a.clone()
        };
        let id_a2 = db.upsert(&node_a2);
        assert_ne!(id_a, id_a2);
        assert!(db.get(&id_a).is_none());

        // The churned node_key still resolves to B; A's fresh key resolves to A.
        assert_eq!(key.lookup(&db), Some(id_b));
        assert_eq!(NodePublicKey::from([10u8; 32]).lookup(&db), Some(id_a2));
    }

    /// The upsert takes a row as control sent it, even when its key has the bytes of the stored
    /// row's view: a row stored for N with the key K that control sent, whose view
    /// holds K broken for expiry as M, and a fresh row for N with key M from control, are two
    /// rows. Only a view edit keeps the `PeerId` while the view's key is not control's.
    #[test]
    fn a_wire_key_with_the_bytes_of_a_stored_view_key_is_a_new_row() {
        let mut db = PeerDb::default();
        let tailnet_address = TailnetAddress {
            ipv4: "192.0.2.1/32".parse().unwrap(),
            ipv6: "2001:db8::1/128".parse().unwrap(),
        };
        let raw = Node {
            addresses: vec![tailnet_address.ipv4.into(), tailnet_address.ipv6.into()],
            tailnet_address,
            accepted_routes: vec![],
            ..rand_node()
        };
        let marked = ts_keys::node_public_with_bad_old_prefix(raw.node_key);
        let id = db.upsert(&raw);

        let expire = |view: &mut Node| (view.node_key, view.expired) = (marked, true);
        let edit = db
            .update_view(id, expire)
            .map(|e| (e.changed, e.new_endpoint));
        assert_eq!(edit, Some((true, true)));
        let flip = |view: &mut Node| view.online = Some(view.online != Some(true));
        let edit = db
            .update_view(id, flip)
            .map(|e| (e.changed, e.new_endpoint));
        assert_eq!(edit, Some((true, false)));
        assert_eq!(
            db.get(&raw.id).map(|(id, _)| id),
            Some(id),
            "view edits keep the row"
        );

        let fresh = Node {
            node_key: marked,
            ..raw.clone()
        };
        let new = db.upsert(&fresh);
        assert_ne!(new, id);
        assert!(db.get(&id).is_none(), "the stored row is retired");
        assert_eq!(marked.lookup(&db), Some(new));
        let restated = db.upsert_admitted(&ControlRow::wire(&fresh));
        assert_eq!((restated.id, restated.retired), (new, None));

        // Control's K again is another row still: a `PeerId` is never used twice.
        let again = db.upsert(&raw);
        assert!(again != id && again != new);
    }

    /// A view edit that changes the node key makes the row a new endpoint, which holds no inactive
    /// disco key any more; an edit that keeps the key bytes keeps it.
    #[test]
    fn a_view_edit_to_a_new_key_drops_the_inactive_disco_key() {
        let tailnet_address = TailnetAddress {
            ipv4: "192.0.2.1/32".parse().unwrap(),
            ipv6: "2001:db8::1/128".parse().unwrap(),
        };
        let row = Node {
            addresses: vec![tailnet_address.ipv4.into(), tailnet_address.ipv6.into()],
            tailnet_address,
            accepted_routes: vec![],
            ..rand_node()
        };
        let mut db = PeerDb::default();
        let id = db.upsert(&row);
        let inactive = DiscoPublicKey::from([0x55; 32]);
        db.set_inactive_disco_key(id, Some(inactive));
        let held = |db: &PeerDb| {
            db.peer_by_known_disco_key(&inactive)
                .map(|(id, _, m)| (id, m))
        };

        let flip = |view: &mut Node| view.online = Some(view.online != Some(true));
        db.update_view(id, flip);
        assert_eq!(held(&db), Some((id, DiscoKeyMatch::Inactive)));

        let marked = ts_keys::node_public_with_bad_old_prefix(row.node_key);
        db.update_view(id, |view| (view.node_key, view.expired) = (marked, true));
        assert_eq!(held(&db), None);
    }

    /// A row with no address in one family carries the unspecified placeholder for it
    /// (`TailnetAddress`). The IP index leaves the placeholder out, so rows of an IPv4-only (or
    /// IPv6-only) tailnet do not all claim `::/128` (or `0.0.0.0/32`), and the placeholder
    /// resolves to no row.
    #[test]
    fn the_unspecified_placeholder_address_is_not_indexed() {
        let row = |n: u8, v4: bool| {
            let tailnet_address = TailnetAddress {
                ipv4: if v4 {
                    format!("192.0.2.{n}/32").parse().unwrap()
                } else {
                    "0.0.0.0/32".parse().unwrap()
                },
                ipv6: if v4 {
                    "::/128".parse().unwrap()
                } else {
                    format!("2001:db8::{n}/128").parse().unwrap()
                },
            };
            Node {
                addresses: vec![if v4 {
                    tailnet_address.ipv4.into()
                } else {
                    tailnet_address.ipv6.into()
                }],
                tailnet_address,
                ..rand_node()
            }
        };
        let mut db = PeerDb::default();
        let ids = [
            db.upsert(&row(1, true)),
            db.upsert(&row(2, true)),
            db.upsert(&row(3, false)),
        ];
        for placeholder in ["::", "0.0.0.0"] {
            let placeholder: IpAddr = placeholder.parse().unwrap();
            assert_eq!(db.has(&placeholder), None, "{placeholder}");
        }
        assert_eq!(db.index_state.ip_idx.size(), 3);
        for (ip, id) in ["192.0.2.1", "192.0.2.2", "2001:db8::3"]
            .into_iter()
            .zip(ids)
        {
            assert_eq!(db.has(&ip.parse::<IpAddr>().unwrap()), Some(id), "{ip}");
        }
        for id in ids {
            db.remove_peer(id).unwrap();
        }
        assert!(db.index_state.is_empty());
    }

    /// A node key two live rows hold resolves to the row the dataplane gives it to: the live row
    /// with the highest control node ID, whichever was written first. An expired row never wins,
    /// and resolves no key; once the winner leaves, the other row holds the key alone.
    #[test]
    fn a_shared_node_key_resolves_to_the_row_the_dataplane_elects() {
        let key = NodePublicKey::from([7; 32]);
        let row = |id: ts_control::NodeId| {
            let tailnet_address = TailnetAddress {
                ipv4: format!("192.0.2.{id}/32").parse().unwrap(),
                ipv6: format!("2001:db8::{id}/128").parse().unwrap(),
            };
            Node {
                id,
                stable_id: ts_control::StableNodeId(format!("n{id}")),
                node_key: key,
                addresses: vec![tailnet_address.ipv4.into(), tailnet_address.ipv6.into()],
                tailnet_address,
                accepted_routes: vec![],
                ..rand_node()
            }
        };
        for low_first in [true, false] {
            let mut db = PeerDb::default();
            let (low, high) = if low_first {
                let low = db.upsert(&row(1));
                (low, db.upsert(&row(2)))
            } else {
                let high = db.upsert(&row(2));
                (db.upsert(&row(1)), high)
            };
            assert_eq!(key.lookup(&db), Some(high));

            db.update_view(high, |view| view.expired = true);
            assert_eq!(key.lookup(&db), Some(low), "an expired row never wins");
            db.update_view(high, |view| view.expired = false);
            assert_eq!(key.lookup(&db), Some(high));

            db.update_view(low, |view| view.expired = true);
            assert_eq!(key.lookup(&db), Some(high));
            db.remove_peer(high);
            assert_eq!(
                key.lookup(&db),
                None,
                "no tunnel peer holds a key only expired rows hold"
            );
            db.update_view(low, |view| view.expired = false);
            assert_eq!(key.lookup(&db), Some(low));
            db.remove_peer(low);
            assert_eq!(key.lookup(&db), None);
            assert!(db.index_state.is_empty());
        }
    }

    proptest::prop_compose! {
        fn ipv4net()(
            addr: Ipv4Addr,
            pfx in 0u8..=32,
        ) -> ipnet::Ipv4Net {
            ipnet::Ipv4Net::new(addr, pfx).unwrap().trunc()
        }
    }

    proptest::prop_compose! {
        fn ipv6net()(
            addr: Ipv6Addr,
            pfx in 0u8..=32,
        ) -> ipnet::Ipv6Net {
            ipnet::Ipv6Net::new(addr, pfx).unwrap().trunc()
        }
    }

    fn ipnet() -> impl Strategy<Value = ipnet::IpNet> {
        proptest::prop_oneof![
            ipv4net().prop_map(ipnet::IpNet::from),
            ipv6net().prop_map(ipnet::IpNet::from)
        ]
    }

    proptest::prop_compose! {
        // Lowercase only: names are canonicalized (case-insensitively) by `canon_name`, so the
        // `hash_set` uniqueness the node generators rely on must hold in canonical form too.
        // Mixed-case segments could collide after canonicalization and break index assertions.
        fn domain_segment()(
            seg in "[a-z][a-z0-9]*"
        ) -> String {
            seg
        }
    }

    proptest::prop_compose! {
        fn domain(max_count: usize)(
            segs in proptest::collection::vec(domain_segment(), 0..max_count)
        ) -> String {
            segs.join(".")
        }
    }

    type Key = [u8; 32];

    proptest::prop_compose! {
        // This is set up this way to ensure uniqueness among all the required-unique keys in a
        // node. The `hash_set`s ensure that all ids AND stable ids AND node keys etc. are unique.
        fn nodes(n: usize)(
            id in hash_set(any::<i64>(), n),
            stable_id in hash_set(".+", n),
            tags in vec(hash_set(".+", 0..32), n),
            accepted_routes in vec(hash_set(ipnet(), 0..32), n),
            node_key in hash_set(any::<Key>(), n),
            machine_key in vec(any::<Option<Key>>(), n),
            disco_key in vec(any::<Option<Key>>(), n),
            ipv4 in hash_set(any::<Ipv4Addr>(), n),
            ipv6 in hash_set(any::<Ipv6Addr>(), n),
            name in hash_set(domain_segment(), n),
            tailnet in vec(domain(5), n),
            has_tailnet in vec(any::<bool>(), n),
            derp_region in vec(any::<Option<NonZeroU32>>(), n),
            underlay_addrs in vec(any::<HashSet<SocketAddr>>(), n),
        ) -> Vec<Node> {
            itertools::izip![
                id,
                stable_id,
                tags,
                accepted_routes,
                node_key,
                machine_key,
                disco_key,
                ipv4,
                ipv6,
                name,
                tailnet,
                has_tailnet,
                derp_region,
                underlay_addrs,
            ].map(|(
                id,
                stable_id,
                tags,
                mut accepted_routes,
                node_key,
                machine_key,
                disco_key,
                ipv4,
                ipv6,
                name,
                tailnet,
                has_tailnet,
                derp_region,
                underlay_addrs,
            )| {
                accepted_routes.insert(ipnet::Ipv4Net::from(ipv4).into());
                accepted_routes.insert(ipnet::Ipv6Net::from(ipv6).into());

                Node {
                    id,
                    stable_id: StableNodeId(stable_id),

                    hostname: name,
                    user_id: 0,
                    tailnet: has_tailnet.then_some(tailnet),

                    node_key: node_key.into(),
                    key_signature: vec![],
                    disco_key: disco_key.map(Into::into),
                    machine_key: machine_key.map(Into::into),

                    node_key_expiry: None,
                    expired: false,
            online: None,
            last_seen: None,

                    addresses: vec![
                        ipnet::IpNet::V4(ipv4.into()),
                        ipnet::IpNet::V6(ipv6.into()),
                    ],
                    tailnet_address: TailnetAddress {
                        ipv4: ipv4.into(),
                        ipv6: ipv6.into(),
                    },
                    tags: tags.into_iter().collect(),

                    derp_region: derp_region.map(ts_derp::RegionId),

                    accepted_routes: accepted_routes.into_iter().collect(),
                    underlay_addresses: underlay_addrs.into_iter().collect(),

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
                    unsigned_peer_api_only: false,
                    extra: Default::default(),
                }
            })
            .collect()
        }
    }

    proptest::proptest! {
        #[test]
        fn prop_one_node_indices(mut nodes in nodes(1)) {
            let node = nodes.pop().unwrap();

            let mut db = PeerDb::default();
            let id = db.upsert(&node);

            validate_indices(&db, &node, id);
            assert_has_routes_exact(&db, &node, id);
        }

        #[test]
        fn prop_many_nodes_indexed(nodes in nodes(16)) {
            let mut db = PeerDb::default();

            let mut nodes_by_id = HashMap::new();

            for node in &nodes {
                let id = db.upsert(node);
                nodes_by_id.insert(id, node.clone());
            }

            for (id, node) in &nodes_by_id {
                validate_indices(&db, node, *id);
            }
        }

        #[test]
        fn prop_remove(nodes in nodes(16)) {
            let mut db = PeerDb::default();

            let mut ids = vec![];

            for node in &nodes {
                ids.push((db.upsert(node), node));
            }

            for (id, node) in ids {
                let (removed_id, removed_node) = db.remove(&id).unwrap();

                proptest::prop_assert_eq!(removed_id, id);
                proptest::prop_assert_eq!(&removed_node, node);
            }

            proptest::prop_assert!(db.peers.is_empty());
            proptest::prop_assert!(db.index_state.is_empty());
        }
    }
}

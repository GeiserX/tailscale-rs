//! Persistent netmap cache (`nodecap.CacheNetworkMaps`, capability version 135).
//!
//! Control can ask a node to keep the last network map it received on disk and use it on the next
//! cold start, so the node can begin re-establishing peer connectivity before control has answered
//! its first map poll. Upstream Go carries this in `ipn/ipnlocal/netmapcache` (the store) and
//! `ipn/ipnlocal/diskcache.go` + `local.go` (the policy); the two node attributes are
//! `tailcfg/nodecap/nodecap.go` `CacheNetworkMaps` / `DisableCacheNetworkMaps` (upstream
//! `72780705eda81790e839a0793a90bdea4164d3ca`).
//!
//! **Caching is off unless control asks for it.** Go's contract, verbatim from `nodecap.go`: "When
//! this attribute is absent (or removed), a node that supports netmap caching will ignore and
//! discard existing cached maps, and will not store any." `DisableCacheNetworkMaps` exists so a
//! policy document can override the grant and "takes precedence over `CacheNetworkMaps`". Both are
//! honoured here — see [`netmap_caching_enabled`].
//!
//! **What is persisted, and when.** Go stores the assembled `netmap.NetworkMap`
//! (`netmapcache.Cache.Store` writes the self node, DNS config, DERP map, packet filter, SSH
//! policy, TKA state and misc fields, then the peers), and it writes only after the netmap is
//! installed (`setNetMapLocked`, `UpdateNetmapDelta`). Here the
//! [`NetmapCacheWriter`](super::NetmapCacheWriter) folds every map-poll frame into a
//! `NetmapAggregate` (`netmap_aggregate.rs`) and writes the aggregate's self-contained
//! `MapResponse`, with the peers the runtime kept, once the runtime's peer tracker acknowledges that
//! it installed the update, so peer deltas, patches and self-only updates reach the cache, and a
//! frame or peer the runtime never installed does not. The cached frame replays through the same
//! decoder the live poll uses.
//!
//! Go writes the self node with this node's own home DERP region on it, and so does this cache;
//! a cold start reads it back ([`NetmapCache::load_home_derp`]).
//!
//! **The persisted material is sensitive.** A `MapResponse` carries the tailnet's peer list with
//! their node/disco public keys and endpoints, the DNS configuration, and the compiled packet
//! filter. The cache directory is created `0700` and the file is written `0600` (Go writes its
//! cache entries `0600` in `netmapcache.FileStore.Store`); on Windows both get an access list for
//! this user and Administrators only. Nothing is written at all unless the embedder configured
//! [`Config::netmap_cache_dir`](crate::Config::netmap_cache_dir) *and* control granted the
//! attribute.
//!
//! **A private directory is required, not assumed.** Creating a directory `0700` says nothing
//! about a directory that already existed — `DirBuilder` leaves an existing directory's mode and
//! owner exactly as they are — so both ends of the cache *check* rather than assume. The netmap is
//! written only into a directory this user owns with no group/other permission bits, and only
//! through a freshly created `0600` file; it is read back only from such a directory, through an
//! `O_NOFOLLOW` open of a regular `0600` file this user owns. Anything that fails the check is
//! refused: nothing is cached, and nothing is replayed. The alternative is handing the tailnet's
//! peer keys to every local user, or letting one of them choose the netmap this node starts from.
//! Only the cache directory itself is vetted, not its ancestors — the embedder picks the root, and
//! a state directory reachable through a world-writable parent is the embedder's to fix.
//!
//! **Peers cached while Tailnet Lock was on are replayed only if the caller vouches for them** —
//! see [`NetmapCache::load_state_update_vouched`]. The directory also holds a second, opaque entry
//! ([`TKA_CHAIN_CACHE_FILE`]): the runtime's per-profile Tailnet-Lock chain (Go's
//! `tka-profiles/<id>`), stored here for its directory vetting and private-file write. It is a
//! store of its own: written whenever the runtime verifies a newer chain, whatever the netmap
//! grant says, and never removed by a netmap discard. This module never decodes that entry — it
//! stores and vets bytes.

use std::{
    borrow::Cow,
    path::{Path, PathBuf},
};

use serde_json::value::RawValue;

use super::map_stream::{PeerUpdate, StateUpdate, state_update_from_frame};
use crate::NodeCapMap;

/// The node attribute by which control asks this node to persist network maps and use them on the
/// next start (Go `tailcfg.NodeAttrCacheNetworkMaps` / `nodecap.CacheNetworkMaps`).
pub const NODE_ATTR_CACHE_NETWORK_MAPS: &str = "cache-network-maps";

/// The node attribute that suppresses netmap persistence even when
/// [`NODE_ATTR_CACHE_NETWORK_MAPS`] is also granted (Go `nodecap.DisableCacheNetworkMaps`,
/// tailscale/tailscale#19947). It exists so a policy document can override the grant, and Go
/// documents it as taking precedence — so it is checked first and wins.
///
/// **A deliberate deviation from the shipped Go.** Upstream declares this attribute and aliases it
/// as `tailcfg.NodeAttrDisableCacheNetworkMaps`, but as of v1.106.0 (`959d056b4`, capability
/// version 152) no client code reads it: every cache decision site in `ipn/ipnlocal/local.go`
/// (`setNetMapLocked`, `UpdateNetmapDelta`, `onHomeDERPUpdateLocked`) gates on
/// `SelfHasCap(nodecap.CacheNetworkMaps)` and the `TS_USE_CACHED_NETMAP` envknob alone, so a Go node
/// granted both attributes still caches. This port implements the contract the attribute documents
/// rather than the one the current tree happens to enforce, because the attribute exists to let a
/// tailnet's policy say "do not write this node's peer keys, DNS config and packet filter to disk",
/// and a client that ignores it writes them anyway. The divergence only ever *withholds* a cache,
/// so its whole cost is cold-start latency on a node whose policy asked for exactly that.
pub const NODE_ATTR_DISABLE_CACHE_NETWORK_MAPS: &str = "disable-cache-network-maps";

/// File name of the cached netmap frame under [`NetmapCache`]'s directory.
pub const NETMAP_CACHE_FILE: &str = "netmap.json";

/// Name of the temporary file the cache writes before renaming it over [`NETMAP_CACHE_FILE`], so a
/// crash mid-write cannot leave a half-written netmap behind for the next cold start to read.
const NETMAP_CACHE_TMP_FILE: &str = "netmap.json.tmp";

/// File name, under [`NetmapCache`]'s directory, of the profile's Tailnet-Lock chain.
///
/// Written only by the runtime (`ts_runtime`), which owns the persisted chain and the authority,
/// under the exclusive lease it holds on the directory; this crate does not interpret the chain,
/// treats the entry as **opaque bytes** and only reads it, with the netmap cache's directory
/// vetting. It does not
/// share the cache's lifetime: as Go keeps a profile's authority apart from its netmap cache
/// (`tka-profiles/<id>`, `tailnet-lock.go:532`), the chain is written whatever the netmap grant
/// says, and [`NetmapCache::discard`] leaves it.
pub const TKA_CHAIN_CACHE_FILE: &str = "tka-chain";

/// The lock entry of a configured chain store: `<dir>/tka-chain.lock`, an empty private file that
/// the runtime (`ts_runtime`) creates once and never removes or replaces, so every start contends on
/// the same file.
pub const TKA_CHAIN_LOCK_FILE: &str = "tka-chain.lock";

/// Temporary file for the test fixture that stores a chain, renamed into place like the netmap's.
#[cfg(test)]
const TKA_CHAIN_CACHE_TMP_FILE: &str = "tka-chain.tmp";

/// Whether control's node attributes ask this node to persist network maps.
///
/// Fail-closed and disable-wins, mirroring Go: the grant
/// ([`NODE_ATTR_CACHE_NETWORK_MAPS`]) must be present, and
/// [`NODE_ATTR_DISABLE_CACHE_NETWORK_MAPS`] must not be — a node holding both does **not** cache,
/// because Go documents the disabling attribute as taking precedence over the enabling one. A node
/// holding neither does not cache either, which is the conformant default: a client that never
/// caches is a valid client, and the cost is cold-start latency only.
pub fn netmap_caching_enabled(cap_map: &NodeCapMap) -> bool {
    !cap_map.contains_key(NODE_ATTR_DISABLE_CACHE_NETWORK_MAPS)
        && cap_map.contains_key(NODE_ATTR_CACHE_NETWORK_MAPS)
}

/// An on-disk cache of the installed network map, rooted at one directory.
///
/// Constructed from [`Config::netmap_cache_dir`](crate::Config::netmap_cache_dir). Cheap to clone
/// (it is a path); all I/O errors are logged and swallowed — a cache is an optimization, and losing
/// it must never take the netmap stream or the node's start-up down with it.
#[derive(Debug, Clone)]
pub struct NetmapCache {
    dir: PathBuf,
}

impl NetmapCache {
    /// A cache rooted at `dir`. The directory is created (mode `0700` on Unix) on the first write,
    /// not here, so constructing a cache for a node control never grants the attribute to touches
    /// the filesystem exactly zero times.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// The file the cached netmap frame lives in.
    pub fn path(&self) -> PathBuf {
        self.dir.join(NETMAP_CACHE_FILE)
    }

    /// The file the [Tailnet-Lock chain][TKA_CHAIN_CACHE_FILE] lives in.
    pub fn tka_chain_path(&self) -> PathBuf {
        self.dir.join(TKA_CHAIN_CACHE_FILE)
    }

    /// Persist `frame`, a self-contained `MapResponse` such as
    /// `NetmapAggregate::to_frame` emits, as the cached netmap, saying whether it was written.
    /// Errors are logged. The netmap cache writer calls this once the runtime has
    /// installed the netmap and the self node grants the cache; see
    /// [`NetmapCacheWriter`](super::NetmapCacheWriter).
    pub(crate) async fn store_netmap(&self, frame: &[u8]) -> bool {
        self.store(frame)
            .await
            .inspect_err(|e| {
                tracing::warn!(error = %e, path = %self.path().display(), "writing netmap cache");
            })
            .is_ok()
    }

    /// Persist `frame` (the raw decompressed `MapResponse` JSON) as the cached netmap.
    ///
    /// Written to a temporary file and renamed into place so a torn write is never observable, with
    /// the directory `0700` and the file `0600` on Unix — the frame carries peer keys, endpoints,
    /// DNS configuration and the packet filter. A directory that is not private to this user is
    /// refused ([`create_dir_private`]) and nothing is written; the caller logs and carries on
    /// without a cache, which is always a safe outcome.
    ///
    /// The self node's log-upload bearer token is removed first ([`strip_log_upload_auth`]): Go
    /// strips it before a netmap reaches its disk cache. A frame without it is written byte for
    /// byte, and one that cannot be checked (see [`strip_log_upload_auth`]) is not written at all.
    async fn store(&self, frame: &[u8]) -> std::io::Result<()> {
        let stripped = strip_log_upload_auth(frame).map_err(not_a_netmap)?;
        let bytes = stripped.as_deref().unwrap_or(frame);
        self.store_entry(NETMAP_CACHE_FILE, NETMAP_CACHE_TMP_FILE, bytes)
            .await
    }

    /// Persist `bytes` as the cache entry `name`, staged through `tmp_name` and renamed into place.
    ///
    /// The one write path both cache entries take, so the netmap and the Tailnet-Lock chain get the
    /// same directory vetting, the same freshly-created `0600` file, and the same torn-write-proof
    /// rename. Anything the vetting refuses is an error the caller logs and carries on without.
    async fn store_entry(&self, name: &str, tmp_name: &str, bytes: &[u8]) -> std::io::Result<()> {
        create_dir_private(&self.dir).await?;

        let tmp = self.dir.join(tmp_name);
        write_private(&tmp, bytes).await?;
        tokio::fs::rename(&tmp, self.dir.join(name)).await
    }

    /// Store `chain` as the stored Tailnet-Lock chain, as an earlier run left it: a test fixture.
    /// The runtime commits its chain itself, under its lease; nothing outside it may write one.
    #[cfg(test)]
    pub(crate) async fn store_tka_chain(&self, chain: &[u8]) {
        if let Err(e) = self
            .store_entry(TKA_CHAIN_CACHE_FILE, TKA_CHAIN_CACHE_TMP_FILE, chain)
            .await
        {
            tracing::warn!(error = %e, path = %self.tka_chain_path().display(), "writing tailnet-lock chain cache");
        }
    }

    /// The persisted Tailnet-Lock chain: `Ok(None)` when there is none, and an error when one may be
    /// there but cannot be read or fails the vetting below (another owner, group or other mode
    /// bits, not a regular file). The runtime keeps the two apart: no chain is no lock, while a
    /// chain it cannot read is a lock it cannot verify.
    pub async fn read_tka_chain(&self) -> std::io::Result<Option<Vec<u8>>> {
        match self.read_cached(&self.tka_chain_path()).await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// [`read_tka_chain`](Self::read_tka_chain), with a refusal logged and read as no chain.
    pub async fn load_tka_chain(&self) -> Option<Vec<u8>> {
        self.load_entry(TKA_CHAIN_CACHE_FILE).await
    }

    /// Remove the stored Tailnet-Lock chain, if any: a test fixture. Nothing removes a chain
    /// outside tests: a netmap discard never does, and only a verified disablement could, a check
    /// that is not ported.
    #[cfg(test)]
    pub(crate) async fn discard_tka_chain(&self) {
        remove_entry(&self.tka_chain_path()).await;
    }

    /// The cached netmap frame, or `None` when nothing has been cached (or it could not be read).
    ///
    /// A refusal — an unreadable file, a directory or file that is not private to this user, a
    /// symlink where the cache file should be — is `None` here and therefore a cold start with no
    /// cache, which is exactly the behaviour of a node that never cached anything.
    ///
    /// Loading never writes. Every frame is stripped of the log-upload token before it is stored
    /// (`store`), and the replay builds the self node with `Node::from_self`, which drops it too.
    async fn load(&self) -> Option<Vec<u8>> {
        self.load_entry(NETMAP_CACHE_FILE).await
    }

    /// Read the cache entry `name`, or `None` when it is absent or fails the vetting below.
    async fn load_entry(&self, name: &str) -> Option<Vec<u8>> {
        let path = self.dir.join(name);
        match self.read_cached(&path).await {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                tracing::warn!(error = %e, path = %path.display(), "reading netmap cache");
                None
            }
        }
    }

    /// Read the cached frame, refusing anything a local attacker could have chosen.
    ///
    /// The directory is vetted before the file because the file's own mode is worth nothing inside a
    /// directory other users can write: they cannot open our `0600` file, but they can replace it,
    /// and a replayed netmap installs peers, a DERP map, a DNS configuration and a packet filter.
    /// That is the whole cold-start state of the node, so this path fails closed on anything it
    /// cannot vouch for.
    async fn read_cached(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        let dir = tokio::fs::symlink_metadata(&self.dir).await?;
        ensure_private(&self.dir, &dir, Entry::Dir)?;
        read_private(path).await
    }

    /// Remove the cached netmap, if any. Errors are logged, never propagated: the cache is being
    /// thrown away, so failing to throw it away is not something a caller can act on.
    ///
    /// The Tailnet-Lock chain stays. It is the profile's authority, not part of the netmap (Go keeps
    /// it in `tka-profiles/<id>`, apart from the netmap cache), and only a disablement the runtime
    /// verified removes it: a node that clears its netmap still enforces the lock on its next start.
    pub async fn discard(&self) {
        self.remove_netmap().await;
    }

    /// Remove the cached netmap only, saying whether it is now gone: removed, or absent already.
    /// `false` when the removal failed, so the [`NetmapCacheWriter`](super::NetmapCacheWriter) tries
    /// again rather than taking the cache for gone. The Tailnet-Lock chain stays (see
    /// [`discard`](Self::discard)).
    pub(crate) async fn remove_netmap(&self) -> bool {
        remove_entry(&self.path()).await
    }

    /// The cached netmap, decoded into a [`StateUpdate`] ready to publish on a cold start.
    ///
    /// Decoded by the crate-private frame decoder, kept for this replay until the typed cache
    /// store; the live map poll folds every substantive frame instead (`MapSessionFold`), and the
    /// writer discards the cache when the two disagree after a frame. Three fields
    /// of the live frame are deliberately dropped, because they describe the *session* the frame
    /// arrived on rather than the netmap it carried, and that session is long gone:
    ///
    /// * `session_handle` / `seq` — the resume cursor for a map session this process never opened.
    ///   Replaying them would offer control a cursor into someone else's stream.
    /// * `ping` — control's request to probe something, answered at the time it was asked. Firing a
    ///   stale probe at start-up is at best noise.
    ///
    /// Loading is *not* gated on the node attributes: nothing is ever written without the grant, so
    /// (as Go puts it) the presence of a cache is itself the record that the node was told to keep
    /// one. If the grant has since been withdrawn, the first netmap of this session says so and
    /// the [`NetmapCacheWriter`](super::NetmapCacheWriter) discards the cache once it is installed.
    ///
    /// **Peers cached under an active Tailnet Lock are replayed only if a caller vouches for them**
    /// — this method has no vouching caller, so it withholds them. Use
    /// [`load_state_update_vouched`](Self::load_state_update_vouched) to supply the verdict.
    pub async fn load_state_update(&self) -> Option<StateUpdate> {
        self.load_state_update_vouched(|_, _| Vec::new()).await
    }

    /// [`load_state_update`](Self::load_state_update), with `vouch` deciding which peers a netmap
    /// cached under an **active** Tailnet Lock replays.
    ///
    /// Go replays its cached map through the same `setNetMapLocked` a live one takes, so
    /// `tkaFilterNetmapLocked` (`ipn/ipnlocal/tailnet-lock.go`) runs over it and drops only the peers
    /// that fail it — an unsigned peer, one whose `NodeKeyAuthorized` check errors, or one a newer
    /// rotation obsoletes. The peers holding a valid signature survive and are dialed before control
    /// answers, which is the entire point of the cache. Go can run that filter at cold start because
    /// its TKA authority is persisted on disk and already loaded by then.
    ///
    /// This crate cannot run it: the authority lives in the runtime, above it, so it can decode
    /// `MapResponse.TKAInfo` but cannot verify a `key_signature`. So it asks. `vouch`
    /// receives the lock the peers were cached under and the cached peers, and returns the ones to
    /// replay — the runtime answers it with the authority it persisted next to this netmap
    /// ([`TKA_CHAIN_CACHE_FILE`]), running the same filter the live netmap path runs. A caller with
    /// no authority to answer with returns nothing and the peers are withheld, which is where
    /// [`load_state_update`](Self::load_state_update) lands: safe, because the rest of the netmap
    /// (self node, DERP map, DNS, packet filter) carries no peer identity, and magicsock admits no
    /// traffic from a key the peer set does not contain.
    ///
    /// `vouch` is **not** consulted when the cached frame says the lock was off — there is nothing to
    /// enforce then and every peer replays, exactly as Go's filter returns early on `b.tka == nil`.
    /// Reading the lock state from the cached frame is sound for the frames this cache holds: the
    /// cache holds the netmap a map session assembled, whose `TKAInfo` is the one its opening netmap
    /// stated or a later frame replaced, and `tailcfg` documents `TKAInfo` on a non-delta
    /// `MapResponse` as authoritative in both directions — populated means control believes the
    /// lock is on for this node, absent means it believes it is off.
    ///
    /// Go writes only the peers that passed its filter (`setNetMapLocked` receives a netmap
    /// `tkaFilterNetmapLocked` has filtered), and so does this cache: the writer keeps the peers the
    /// runtime's peer tracker installed. This load-time filter is a second check, against the
    /// authority persisted for that very lock head, as Go's cold start runs its filter again.
    ///
    /// Peer *patches* (`MapResponse.PeersChangedPatch`) are always dropped under an active lock: a
    /// patch carries no `key_signature`, so there is nothing for `vouch` to judge, and Go's filter
    /// likewise only ever sees whole peers.
    pub async fn load_state_update_vouched<F>(&self, vouch: F) -> Option<StateUpdate>
    where
        F: FnOnce(&crate::TkaStatus, Vec<crate::Node>) -> Vec<crate::Node>,
    {
        let frame = self.load().await?;
        let mut update = state_update_from_frame(&frame)?;

        update.session_handle = None;
        update.seq = 0;
        update.ping = None;

        let Some(tka) = update.tka.as_ref().filter(|t| t.is_enabled()).cloned() else {
            return Some(update);
        };

        let cached = match update.peer_update.take() {
            Some(PeerUpdate::Full(peers)) => peers,
            // The cache holds an assembled netmap, and one without peers carries no peer set to
            // vouch for, so there is nothing to replay.
            _ => Vec::new(),
        };
        let cached_count = cached.len();
        let vouched = vouch(&tka, cached);
        tracing::info!(
            cached = cached_count,
            replayed = vouched.len(),
            "cached netmap was taken under Tailnet Lock; replaying only the peers vouched for"
        );

        // An empty verdict replays no peer update at all rather than an empty *complete* peer list.
        // At cold start the two install identically (the peer db starts empty), and this keeps a
        // caller that can vouch for nothing on exactly the path a node with no cached peers takes.
        update.peer_update = (!vouched.is_empty()).then_some(PeerUpdate::Full(vouched));
        update.peer_patches.clear();

        Some(update)
    }

    /// The home DERP region the cached self node records (Go `SelfNode.HomeDERP()` on a netmap
    /// loaded from the cache, `local.go:2172`), or `None` when nothing is cached, none is recorded,
    /// or the cached DERP map has no such region: the relay could not connect to it, and Go's
    /// `onHomeDERPUpdateLocked` would not record it as the home region either.
    ///
    /// A cold start makes it the home region before control answers, so peers that last saw this
    /// node there can still reach it (Go `ForceSetNearestDERP(cachedHome)`). Read separately from
    /// [`load_state_update_vouched`](Self::load_state_update_vouched) because only the cache's own
    /// `HomeDERP` field is this node's record of its home; the decoder's fallbacks (a legacy `DERP`
    /// string, the Hostinfo's preferred region) are not.
    pub async fn load_home_derp(&self) -> Option<ts_derp::RegionId> {
        let frame = self.load().await?;
        let cached = super::netmap_aggregate::NetmapAggregate::from_frame(
            &frame,
            chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
        )
        .ok()?;
        let home = cached.self_home_derp();
        if !cached.has_derp_region(home) {
            return None;
        }
        core::num::NonZeroU32::new(home).map(ts_derp::RegionId)
    }

    /// The cached netmap's DERP map with every field control sent, the region scores included (Go
    /// `NetworkMap.DERPMap` as `netmapcache` loads it). `None` when nothing is cached or the cached
    /// netmap has no DERP map.
    pub async fn load_derp_map(&self) -> Option<alloc::sync::Arc<super::FoldedDerpMap>> {
        #[derive(serde::Deserialize)]
        struct Cached<'a> {
            #[serde(borrow, default, rename = "DERPMap")]
            derp_map: Option<ts_control_serde::DerpMap<'a>>,
        }

        let frame = self.load().await?;
        let cached: Cached<'_> = serde_json::from_slice(&frame).ok()?;
        Some(alloc::sync::Arc::new(super::fold::fold_derp_map(
            None,
            &cached.derp_map?,
        )))
    }
}

/// A JSON object as its members in document order, duplicates included, each value as its raw
/// text. Re-serializing it changes nothing but the members a caller replaced, so a value this
/// module does not touch keeps its exact bytes (large integers, precise decimals, unknown fields).
pub(super) struct RawObject<'a>(pub(super) Vec<(String, Cow<'a, RawValue>)>);

impl<'de> serde::Deserialize<'de> for RawObject<'de> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Members;

        impl<'de> serde::de::Visitor<'de> for Members {
            type Value = RawObject<'de>;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut members = Vec::new();
                while let Some((key, value)) = map.next_entry::<String, &'de RawValue>()? {
                    members.push((key, Cow::Borrowed(value)));
                }
                Ok(RawObject(members))
            }
        }

        deserializer.deserialize_map(Members)
    }
}

impl serde::Serialize for RawObject<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;

        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (key, value) in &self.0 {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

/// Whether the JSON member name `key` selects the struct field `field` under Go's `encoding/json`
/// rules: an exact match, or a case-insensitive one under Unicode simple case folding. For the
/// ASCII names used here that is ASCII case-insensitivity plus `ſ` (U+017F) for `s` and the Kelvin
/// sign (U+212A) for `k`.
fn go_field_name_matches(key: &str, field: &str) -> bool {
    let mut key = key.chars();
    for want in field.chars() {
        let got = match key.next() {
            Some('\u{017F}') => 's',
            Some('\u{212A}') => 'k',
            Some(c) => c.to_ascii_lowercase(),
            None => return false,
        };
        if got != want.to_ascii_lowercase() {
            return false;
        }
    }
    key.next().is_none()
}

/// `frame`, a decompressed `MapResponse`, without
/// [`NODE_ATTR_LOG_UPLOAD_AUTH`](crate::NODE_ATTR_LOG_UPLOAD_AUTH) in the self node's `CapMap` and
/// `Capabilities`: the frame the cache may hold (Go strips the attribute before a netmap reaches its
/// disk cache, `stripLogUploadAuth` in `ipn/ipnlocal/logauth.go`).
///
/// `Ok(None)` when there is nothing to strip, so the frame is cached as it is; `Ok(Some(_))` is the
/// frame with every other value's raw text unchanged. `Err` when `frame`, or an object this has to
/// look inside, does not parse as one (see [`raw_object`]); the caller then neither writes nor keeps
/// the frame.
///
/// The decoder ignores member names it does not know, while Go's `encoding/json` also accepts a
/// case-insensitive match (`node`, `capmap`, ...). An ignored member is still in the raw frame, so
/// this checks every member Go would read as the self node, its `CapMap` or its `Capabilities`, and
/// strips them all. Capability names match exactly, as in Go; JSON escapes in names are decoded
/// first. Peers are not touched.
pub(super) fn strip_log_upload_auth(frame: &[u8]) -> Result<Option<Vec<u8>>, serde_json::Error> {
    let mut response: RawObject = serde_json::from_slice(frame)?;
    let mut changed = false;
    for (name, node) in &mut response.0 {
        if !go_field_name_matches(name, "Node") {
            continue;
        }
        let stripped = {
            let Some(mut fields) = raw_object(node)? else {
                continue;
            };
            let mut node_changed = false;
            for (field, value) in &mut fields.0 {
                let stripped = if go_field_name_matches(field, "CapMap") {
                    strip_cap_map(value)?
                } else if go_field_name_matches(field, "Capabilities") {
                    strip_capabilities(value)?
                } else {
                    None
                };
                if let Some(stripped) = stripped {
                    *value = Cow::Owned(stripped);
                    node_changed = true;
                }
            }
            if !node_changed {
                continue;
            }
            serde_json::value::to_raw_value(&fields)?
        };
        *node = Cow::Owned(stripped);
        changed = true;
    }
    if !changed {
        return Ok(None);
    }
    serde_json::to_vec(&response).map(Some)
}

/// `raw` as an object's members, or `None` when it is not an object (`null`, an array, ...).
///
/// An object whose members do not parse is an error, not "no object": a member name with an
/// unpaired surrogate escape (`"\ud800"`) fails here, while Go's `encoding/json` reads the object
/// anyway (with U+FFFD in that name) and would see a `log-upload-auth` next to it. The caller then
/// refuses the frame rather than writing it unchecked.
pub(super) fn raw_object(raw: &RawValue) -> Result<Option<RawObject<'_>>, serde_json::Error> {
    if !raw.get().starts_with('{') {
        return Ok(None);
    }
    serde_json::from_str(raw.get()).map(Some)
}

/// A self node's raw `CapMap` without [`NODE_ATTR_LOG_UPLOAD_AUTH`](crate::NODE_ATTR_LOG_UPLOAD_AUTH)
/// (every copy, if the key is repeated), or `None` when it has none (or is `null` or not an object).
fn strip_cap_map(raw: &RawValue) -> Result<Option<Box<RawValue>>, serde_json::Error> {
    let Some(mut caps) = raw_object(raw)? else {
        return Ok(None);
    };
    let before = caps.0.len();
    caps.0
        .retain(|(name, _)| name != crate::NODE_ATTR_LOG_UPLOAD_AUTH);
    if caps.0.len() == before {
        return Ok(None);
    }
    serde_json::value::to_raw_value(&caps).map(Some)
}

/// A self node's raw `Capabilities` list without
/// [`NODE_ATTR_LOG_UPLOAD_AUTH`](crate::NODE_ATTR_LOG_UPLOAD_AUTH), or `None` when it has none (or
/// is `null` or not an array).
fn strip_capabilities(raw: &RawValue) -> Result<Option<Box<RawValue>>, serde_json::Error> {
    if !raw.get().starts_with('[') {
        return Ok(None);
    }
    let mut caps: Vec<&RawValue> = serde_json::from_str(raw.get())?;
    let before = caps.len();
    caps.retain(|cap| {
        serde_json::from_str::<String>(cap.get()).ok().as_deref()
            != Some(crate::NODE_ATTR_LOG_UPLOAD_AUTH)
    });
    if caps.len() == before {
        return Ok(None);
    }
    serde_json::value::to_raw_value(&caps).map(Some)
}

/// The error for a cache entry that is not a JSON object, carrying the parser's category and
/// position only: a `serde_json` message quotes the value it rejected, which could be the token.
fn not_a_netmap(e: serde_json::Error) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        alloc::format!(
            "netmap frame is not a JSON object ({:?} at line {}, column {})",
            e.classify(),
            e.line(),
            e.column()
        ),
    )
}

/// Remove one cache entry, logging (never propagating) anything but its absence, and return whether
/// the entry is gone: removed, or absent already.
async fn remove_entry(path: &Path) -> bool {
    match tokio::fs::remove_file(path).await {
        Ok(()) => {
            tracing::debug!(path = %path.display(), "discarded netmap cache entry");
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            tracing::warn!(error = %e, path = %path.display(), "discarding netmap cache entry");
            false
        }
    }
}

/// Create `dir` (and its parents) private to this user — `0700` on Unix, a private access list on
/// Windows — and **require** that a directory that already exists is private too.
///
/// `DirBuilder::recursive` succeeds on an existing directory and leaves its mode and owner exactly
/// as they are, so "created `0700`" says nothing about the directory the cache actually writes
/// into. A `0755` directory left by an older writer, one another user made first, or one the
/// embedder pointed at deliberately would take the netmap all the same — and the netmap is the
/// tailnet's peer keys, endpoints, DNS names and packet filter. So the directory is checked, and a
/// directory that fails the check fails the write: the cache is an optimization, and not having one
/// is always safe.
///
/// The check is re-run after a successful create because `recursive(true)` also succeeds when the
/// directory already exists — including one that appeared between the check above and the create.
async fn create_dir_private(dir: &Path) -> std::io::Result<()> {
    match tokio::fs::symlink_metadata(dir).await {
        Ok(meta) => return ensure_private(dir, &meta, Entry::Dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    #[cfg(windows)]
    crate::windows_acl::create_dir_all(dir)?;
    #[cfg(not(windows))]
    {
        let mut builder = tokio::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            builder.mode(0o700);
        }
        builder.create(dir).await?;
    }

    let meta = tokio::fs::symlink_metadata(dir).await?;
    ensure_private(dir, &meta, Entry::Dir)
}

/// Write `bytes` to a file this call creates at `path`, `0600` on Unix (Go's
/// `netmapcache.FileStore` writes its cache entries with the same mode).
///
/// Exclusive creation, not truncation: `OpenOptions::mode` applies only to a file the open
/// *creates*, so opening something already at `path` would write the netmap into a file whose mode
/// somebody else chose — a stale temporary file from a write that crashed, or a symlink another
/// user planted. Unlink first and then refuse to open anything but a file we made, so the `0600` is
/// a fact about the file the netmap lands in rather than a hope.
async fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt as _;

    if let Err(e) = tokio::fs::remove_file(path).await
        && e.kind() != std::io::ErrorKind::NotFound
    {
        return Err(e);
    }

    #[cfg(windows)]
    let mut file = tokio::fs::File::from_std(crate::windows_acl::create_new_file(path)?);
    #[cfg(not(windows))]
    let mut file = {
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            opts.mode(0o600);
        }
        opts.open(path).await?
    };
    file.write_all(bytes).await?;
    file.flush().await
}

/// Read `path`, refusing to read anything but a regular file private to this user.
///
/// `O_NOFOLLOW` so a symlink at the cache path is an error rather than a redirect, and the vetting
/// runs on the *open handle* (`fstat`) rather than on the path, so what is checked is exactly what
/// is then read.
async fn read_private(path: &Path) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt as _;

    let mut opts = tokio::fs::OpenOptions::new();
    opts.read(true);
    // No link, and no wait: a FIFO planted at the path would otherwise block the open until a
    // writer came, holding up the start-up that reads it. A regular file reads as usual with
    // `O_NONBLOCK`, and anything else is refused below on the opened handle.
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        opts.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let mut file = opts.open(path).await?;
    ensure_private(path, &file.metadata().await?, Entry::File)?;
    #[cfg(windows)]
    crate::windows_acl::ensure_private(&file).map_err(|e| refused(path, &alloc::format!("{e}")))?;

    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).await?;
    Ok(bytes)
}

/// What [`ensure_private`] was asked to vet.
#[derive(Clone, Copy)]
enum Entry {
    /// The cache directory.
    Dir,
    /// A file inside it.
    File,
}

/// Fail unless `meta` describes an entry of `kind` that no other local user can reach: the right
/// type, owned by the effective uid, and carrying no group or other permission bits.
///
/// `meta` must come from a `symlink_metadata` or from an already-open handle, never from a
/// path-following `metadata` — `is_dir`/`is_file` are then false for a symlink, so a symlink can
/// never pass. On Windows a directory is private if its owner and its access list let in nobody but this
/// user, SYSTEM and Administrators. The runtime makes one private at the start
/// (`windows_cache_dir`), and here it is only checked.
fn ensure_private(path: &Path, meta: &std::fs::Metadata, kind: Entry) -> std::io::Result<()> {
    let (ok, want) = match kind {
        Entry::Dir => (meta.is_dir(), "a directory"),
        Entry::File => (meta.is_file(), "a regular file"),
    };
    if !ok {
        return Err(refused(path, &alloc::format!("not {want}")));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        // SAFETY: `geteuid` cannot fail, takes no arguments and touches no memory.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(refused(path, "owned by another user"));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(refused(path, "readable or writable by other users"));
        }
    }
    // A file is checked on its open handle instead, by `read_private`.
    #[cfg(windows)]
    if matches!(kind, Entry::Dir) {
        crate::windows_cache_dir::ensure_private(path)?;
    }

    Ok(())
}

/// The error a failed [`ensure_private`] returns. `PermissionDenied` because that is what it is:
/// the cache declines to use a location it cannot keep to itself.
fn refused(path: &Path, why: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        alloc::format!("refusing the netmap cache at {}: {why}", path.display()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A unique, empty scratch directory. No `tempfile` dev-dependency is added for this (the crate
    /// has none, and `cargo deny`/`machete` see every one we add); a pid- and label-keyed directory
    /// under the system temp dir is enough for a test that cleans up after itself.
    fn scratch_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("ts-rs-netmap-cache-{}-{label}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        dir
    }

    /// A cache over `dir` — the cold-start shape (a fresh `NetmapCache`, nothing in memory). Only
    /// the Unix permission tests use it, so it is Unix-only too.
    #[cfg(unix)]
    fn cache_at(dir: &Path) -> NetmapCache {
        NetmapCache::new(dir)
    }

    /// A full netmap: a self node carrying `cap_map`, one peer, and a DERP map. `cap_map` is
    /// spliced in verbatim so a test can grant, withhold, or contradict the caching attributes.
    fn full_netmap(cap_map: &str) -> String {
        full_netmap_with(cap_map, "")
    }

    /// [`full_netmap`] plus `extra_fields` — a JSON fragment spliced in ahead of the rest, each
    /// field comma-terminated — so a test can state `TKAInfo` (or anything else) on the frame
    /// without rebuilding the whole netmap.
    fn full_netmap_with(cap_map: &str, extra_fields: &str) -> String {
        full_netmap_with_peers(
            cap_map,
            extra_fields,
            r#"{
                "ID": 2,
                "StableID": "peer-2",
                "Name": "peer.example.ts.net.",
                "Addresses": ["100.64.0.2/32"],
                "Endpoints": ["192.0.2.7:41641"],
                "HomeDERP": 3
            }"#,
        )
    }

    /// [`full_netmap_with`] with the `Peers` array spelled out, so a test can cache more than one
    /// peer and check *which* of them a vouching cold start replays.
    fn full_netmap_with_peers(cap_map: &str, extra_fields: &str, peers: &str) -> String {
        format!(
            r#"{{
                {extra_fields}
                "MapSessionHandle": "sess-1",
                "Seq": 9,
                "Node": {{
                    "ID": 1,
                    "StableID": "self-1",
                    "Name": "self.example.ts.net.",
                    "Addresses": ["100.64.0.1/32"],
                    "CapMap": {cap_map}
                }},
                "Peers": [{peers}],
                "DERPMap": {{ "Regions": {{ "3": {{
                    "RegionID": 3,
                    "RegionCode": "tst",
                    "RegionName": "Test",
                    "Nodes": []
                }} }} }},
                "PingRequest": {{
                    "URL": "https://control.example/ping/abc",
                    "URLIsNoise": false,
                    "Types": "disco"
                }}
            }}"#
        )
    }

    /// Control's opening netmap for a node that sees **no peers**: a self node carrying `cap_map`, an
    /// explicitly empty peer list, a DERP map and a DNS config. This is the whole netmap such a node
    /// ever receives, and the DERP map and DNS config in it are exactly what a cold start wants.
    fn peerless_netmap(cap_map: &str) -> String {
        format!(
            r#"{{
                "MapSessionHandle": "sess-1",
                "Seq": 1,
                "Node": {{
                    "ID": 1,
                    "StableID": "self-1",
                    "Name": "self.example.ts.net.",
                    "Addresses": ["100.64.0.1/32"],
                    "CapMap": {cap_map}
                }},
                "Peers": [],
                "DERPMap": {{ "Regions": {{ "3": {{
                    "RegionID": 3,
                    "RegionCode": "tst",
                    "RegionName": "Test",
                    "Nodes": []
                }} }} }},
                "DNSConfig": {{
                    "Resolvers": [{{ "Addr": "192.0.2.53" }}],
                    "Domains": ["example.ts.net"]
                }}
            }}"#
        )
    }

    /// Fold netmaps into `writer` as the client's run loop does, one map poll, and acknowledge each
    /// update as the runtime does once it has installed it.
    async fn poll_installed(
        bodies: &[&str],
        writer: &super::super::NetmapCacheWriter,
    ) -> Vec<StateUpdate> {
        let mut updates = Vec::new();
        for body in bodies {
            let Some(update) = state_update_from_frame(body.as_bytes()) else {
                continue;
            };
            if let Some(ack) = writer.fold(body.as_bytes(), chrono::DateTime::UNIX_EPOCH) {
                ack.installed().await;
            }
            updates.push(update);
        }
        assert_eq!(updates.len(), bodies.len(), "every frame decodes");
        updates
    }

    /// Fold one netmap into a fresh writer, as a fresh process's first map poll, and install it.
    async fn poll_one(body: &str, cache: &NetmapCache) {
        let writer = super::super::NetmapCacheWriter::new(cache.clone());
        poll_installed(&[body], &writer).await;
    }

    /// The headline behaviour: with `cache-network-maps` granted, a full netmap is persisted, and a
    /// *fresh* cache over the same directory — the cold-start case, a new process that has not
    /// spoken to control — decodes it back into the netmap the node had.
    #[tokio::test]
    async fn cached_netmap_is_used_on_cold_start() {
        let dir = scratch_dir("cold-start");
        let cache = NetmapCache::new(&dir);

        poll_one(&full_netmap(r#"{"cache-network-maps": null}"#), &cache).await;

        // Cold start: nothing in memory, only what is on disk.
        let replayed = NetmapCache::new(&dir)
            .load_state_update()
            .await
            .expect("a cached netmap must be replayable on cold start");

        let node = replayed.node.as_ref().expect("self node");
        assert_eq!(node.stable_id.0, "self-1");
        assert!(
            netmap_caching_enabled(&node.cap_map),
            "the replayed self node must carry the attribute that made it cacheable"
        );

        let Some(PeerUpdate::Full(peers)) = replayed.peer_update.as_ref() else {
            panic!(
                "the cached netmap must replay a full peer set, got {:?}",
                replayed.peer_update
            );
        };
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].stable_id.0, "peer-2");
        assert_eq!(
            peers[0].underlay_addresses,
            vec!["192.0.2.7:41641".parse().unwrap()],
            "the peer's endpoints are the point of the cache: they are what a cold start dials"
        );
        assert!(
            replayed.derp.is_some(),
            "the DERP map must survive the round trip; without it a cold start has no relay"
        );

        // Session-scoped fields belong to the poll the frame arrived on, not to the netmap, and
        // that session is gone.
        assert_eq!(replayed.session_handle, None);
        assert_eq!(replayed.seq, 0);
        assert!(replayed.ping.is_none(), "a stale ping must not be replayed");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// `disable-cache-network-maps` takes precedence over `cache-network-maps` (Go
    /// `nodecap.DisableCacheNetworkMaps`: "When set, it takes precedence"). A node granted both
    /// must not persist anything, so a cold start finds nothing to replay.
    #[tokio::test]
    async fn disable_cache_network_maps_suppresses_the_cache() {
        let dir = scratch_dir("disable-attr");
        let cache = NetmapCache::new(&dir);

        poll_one(
            &full_netmap(r#"{"cache-network-maps": null, "disable-cache-network-maps": null}"#),
            &cache,
        )
        .await;

        assert!(
            !cache.path().exists(),
            "disable-cache-network-maps must suppress the write even when the enabling \
             attribute is also granted"
        );
        assert!(
            NetmapCache::new(&dir).load_state_update().await.is_none(),
            "a suppressed cache must leave a cold start with nothing to replay"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A netmap that withdraws the grant must delete what was cached under it — Go: "When this
    /// attribute is absent (or removed), a node that supports netmap caching will ignore and
    /// discard existing cached maps". Covers both ways to withdraw it: dropping the attribute, and
    /// overriding it with the disabling one.
    #[tokio::test]
    async fn withdrawing_the_attribute_discards_an_existing_cache() {
        for (label, cap_map) in [
            ("dropped", "{}"),
            (
                "overridden",
                r#"{"cache-network-maps": null, "disable-cache-network-maps": null}"#,
            ),
        ] {
            let dir = scratch_dir(&format!("withdraw-{label}"));
            let cache = NetmapCache::new(&dir);

            poll_one(&full_netmap(r#"{"cache-network-maps": null}"#), &cache).await;
            assert!(cache.path().exists(), "{label}: the grant must cache first");

            poll_one(&full_netmap(cap_map), &cache).await;
            assert!(
                !cache.path().exists(),
                "{label}: withdrawing the grant must discard the cached netmap"
            );

            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// A node control never granted the attribute writes nothing at all — not even the directory.
    /// A client that does not cache is conformant, and this is the default.
    #[tokio::test]
    async fn no_attribute_never_caches() {
        let dir = scratch_dir("no-attr");
        let cache = NetmapCache::new(&dir);

        poll_one(&full_netmap("{}"), &cache).await;

        assert!(
            !dir.exists(),
            "an ungranted node must not so much as create the cache directory"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A delta frame folds into the cached netmap: the cache follows the netmap the runtime
    /// installed, not the last full frame (Go `UpdateNetmapDelta` → `writePeerDeltaToDiskLocked`).
    /// Before, the cache kept the full frame and a cold start replayed a peer list missing every
    /// peer added since.
    #[tokio::test]
    async fn delta_frames_are_folded_into_the_cached_netmap() {
        let dir = scratch_dir("delta");
        let cache = NetmapCache::new(&dir);
        let writer = super::super::NetmapCacheWriter::new(cache.clone());

        poll_installed(
            &[
                &full_netmap(r#"{"cache-network-maps": null}"#),
                r#"{
                    "Seq": 10,
                    "PeersChanged": [{ "ID": 3, "StableID": "peer-3", "Name": "late.example.ts.net." }]
                }"#,
            ],
            &writer,
        )
        .await;

        let replayed = NetmapCache::new(&dir)
            .load_state_update()
            .await
            .expect("cached");
        let Some(PeerUpdate::Full(peers)) = replayed.peer_update.as_ref() else {
            panic!("a full peer set, got {:?}", replayed.peer_update);
        };
        let ids: Vec<&str> = peers.iter().map(|p| p.stable_id.0.as_str()).collect();
        assert_eq!(ids, ["peer-2", "peer-3"], "the delta's peer is cached too");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Go's zero `KeyExpiry` means "never expires" through the cache too: a node that does not
    /// expire must not come back expired on a cold start, whether the zero time arrived on the full
    /// node or in a later `PeersChangedPatch` (Go `ipn/ipnlocal/expiry.go:104`).
    #[tokio::test]
    async fn a_go_zero_key_expiry_replays_as_no_expiry() {
        let dir = scratch_dir("zero-expiry");
        let cache = NetmapCache::new(&dir);
        let writer = super::super::NetmapCacheWriter::new(cache.clone());
        let peer = |id: u8, expiry: &str| {
            format!(
                r#"{{"ID": {id}, "StableID": "peer-{id}", "Name": "p{id}.example.ts.net.",
                    "Addresses": ["100.64.0.{id}/32"], "KeyExpiry": "{expiry}"}}"#
            )
        };
        let peers = [
            peer(2, "0001-01-01T00:00:00Z"),
            peer(3, "2099-01-01T00:00:00Z"),
        ]
        .join(",");

        poll_installed(
            &[
                &full_netmap_with_peers(r#"{"cache-network-maps": null}"#, "", &peers),
                r#"{"Seq": 10, "PeersChangedPatch": [
                    {"NodeID": 3, "KeyExpiry": "0001-01-01T00:00:00Z"}]}"#,
            ],
            &writer,
        )
        .await;

        let replayed = NetmapCache::new(&dir)
            .load_state_update()
            .await
            .expect("cached");
        let Some(PeerUpdate::Full(peers)) = replayed.peer_update.as_ref() else {
            panic!("a full peer set, got {:?}", replayed.peer_update);
        };
        let now = chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        for p in peers {
            assert_eq!(p.node_key_expiry, None, "{}", p.stable_id.0);
            assert!(!p.key_expired(now), "{}", p.stable_id.0);
        }
        assert_eq!(peers.len(), 2);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A netmap with no peers in it is still a netmap, and Go caches it: `netmapcache.Cache.Store`
    /// writes the self node, DNS config, DERP map and packet filter whatever the peer count. A node
    /// that sees no peers — a solo tailnet, or one whose ACLs show it nobody — gets no other kind of
    /// netmap, so gating the write on a non-empty peer list left exactly that node with no cache at
    /// all and no DERP map or DNS config to start from.
    #[tokio::test]
    async fn a_peerless_netmap_is_cached() {
        let dir = scratch_dir("peerless");
        let cache = NetmapCache::new(&dir);

        poll_one(&peerless_netmap(r#"{"cache-network-maps": null}"#), &cache).await;

        let replayed = NetmapCache::new(&dir)
            .load_state_update()
            .await
            .expect("a node with no peers must still cache its netmap");

        assert_eq!(
            replayed.node.as_ref().expect("self node").stable_id.0,
            "self-1"
        );
        assert!(
            replayed.derp.is_some(),
            "the DERP map is the head start a peerless node gets from the cache"
        );
        assert!(
            replayed.dns_config.is_some(),
            "so is the DNS configuration; Go stores both for a zero-peer netmap"
        );
        assert!(
            replayed.peer_update.is_none(),
            "there were no peers to replay, and an empty peer list is not a full reset"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A map session's opening netmap defines the whole netmap, so one with no peers leaves a
    /// cache with no peers (Go starts every map poll with a new `mapSession`, and `Cache.Store`
    /// writes the netmap it assembles). The old frame cache refused to let a peerless frame
    /// replace a peer list, because it could not tell an opening netmap from a frame that only
    /// re-stated the netmap head.
    #[tokio::test]
    async fn a_new_session_without_peers_replaces_the_cached_peers() {
        let dir = scratch_dir("peerless-session");
        let cache = NetmapCache::new(&dir);

        // One writer across the reconnect, as the client keeps it (GeiserX #727): the second poll
        // offers to resume `sess-1`, control opens `sess-2` instead, with no peers.
        let writer = super::super::NetmapCacheWriter::new(cache.clone());
        poll_installed(&[&full_netmap(r#"{"cache-network-maps": null}"#)], &writer).await;
        assert!(
            matches!(
                NetmapCache::new(&dir).load_state_update().await.and_then(|u| u.peer_update),
                Some(crate::PeerUpdate::Full(peers)) if !peers.is_empty()
            ),
            "the first session's peers are cached"
        );
        writer.begin_stream("sess-1");
        let reopened =
            peerless_netmap(r#"{"cache-network-maps": null}"#).replacen("sess-1", "sess-2", 1);
        poll_installed(&[&reopened], &writer).await;

        let replayed = NetmapCache::new(&dir)
            .load_state_update()
            .await
            .expect("the cached netmap survives");
        assert!(
            replayed.peer_update.is_none(),
            "the new session's netmap has no peers, got {:?}",
            replayed.peer_update
        );
        assert!(
            replayed.dns_config.is_some(),
            "the new session's DNS config"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A mid-session self-node update (here a `CapMap` change) is folded into the cached netmap
    /// with the peers kept, so a cold start reads the node attributes the node last had. The old
    /// frame cache refused such a frame, and a cold start replayed the attributes of the last full
    /// netmap (Go `setNetMapLocked` stores every installed netmap, self-only ones included).
    #[tokio::test]
    async fn a_self_only_update_is_cached_with_the_netmap() {
        let dir = scratch_dir("self-only");
        let cache = NetmapCache::new(&dir);
        let writer = super::super::NetmapCacheWriter::new(cache.clone());

        poll_installed(
            &[
                &full_netmap(r#"{"cache-network-maps": null}"#),
                r#"{
                    "Seq": 4,
                    "Node": {
                        "ID": 1,
                        "StableID": "self-1",
                        "Name": "self.example.ts.net.",
                        "Addresses": ["100.64.0.1/32"],
                        "CapMap": {"cache-network-maps": null, "debug-always-stun": null}
                    }
                }"#,
            ],
            &writer,
        )
        .await;

        let replayed = NetmapCache::new(&dir)
            .load_state_update()
            .await
            .expect("cached");
        let node = replayed.node.as_ref().expect("self node");
        assert!(
            node.force_background_stun(),
            "the self-only update's attribute is cached"
        );
        assert!(
            matches!(replayed.peer_update, Some(PeerUpdate::Full(ref p)) if p.len() == 1),
            "and the peers are kept, got {:?}",
            replayed.peer_update
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A self cap map granting the cache and carrying the log-upload bearer token (capability
    /// version 151) next to another capability.
    const CAPS_WITH_LOG_UPLOAD_TOKEN: &str = r#"{"cache-network-maps": null,
        "log-upload-auth": ["super-secret-log-token"], "debug": ["keep-me"]}"#;

    /// A Rust-only disk-cache regression test: Go has no test of `netmapcache` for this attribute
    /// (its `setNetMapLocked` strips the token before the netmap is installed, so the cache never
    /// sees it), while this cache stores the raw frame. Through the live map poll, neither a full
    /// netmap nor a peerless one leaves the token in `netmap.json`, while the rest of the self cap
    /// map is kept and a cold start replays it. A frame without the token is still cached byte for
    /// byte.
    #[tokio::test]
    async fn the_cached_netmap_never_holds_the_log_upload_token() {
        for (label, body) in [
            ("full", full_netmap(CAPS_WITH_LOG_UPLOAD_TOKEN)),
            ("peerless", peerless_netmap(CAPS_WITH_LOG_UPLOAD_TOKEN)),
        ] {
            let dir = scratch_dir(&format!("log-upload-auth-{label}"));
            let cache = NetmapCache::new(&dir);

            poll_one(&body, &cache).await;

            let cached = std::fs::read_to_string(cache.path())
                .unwrap_or_else(|e| panic!("{label}: no cached netmap: {e}"));
            assert!(!cached.contains("super-secret-log-token"), "{label}");
            assert!(
                !cached.contains(crate::NODE_ATTR_LOG_UPLOAD_AUTH),
                "{label}"
            );
            assert!(cached.contains("keep-me"), "{label}: other caps are kept");

            let replayed = NetmapCache::new(&dir)
                .load_state_update()
                .await
                .unwrap_or_else(|| panic!("{label}: not replayable"));
            let node = replayed.node.as_ref().expect("self node");
            assert!(!node.cap_map.contains_key(crate::NODE_ATTR_LOG_UPLOAD_AUTH));
            assert!(netmap_caching_enabled(&node.cap_map), "{label}");
            assert_eq!(
                node.cap_map.get("debug"),
                Some(&vec![r#""keep-me""#.to_string()])
            );

            std::fs::remove_dir_all(&dir).ok();
        }

        let dir = scratch_dir("log-upload-auth-absent");
        let cache = NetmapCache::new(&dir);
        let body = full_netmap(r#"{"cache-network-maps": null}"#);
        poll_one(&body, &cache).await;
        let assembled = super::super::netmap_aggregate::NetmapAggregate::from_frame(
            body.as_bytes(),
            chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
        )
        .expect("a netmap")
        .to_frame_with_home_derp(0)
        .expect("a frame");
        assert_eq!(
            std::fs::read(cache.path()).expect("a cached netmap"),
            assembled,
            "a netmap without the token is stored as the aggregate assembled it"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Loading the cache never writes it. A frame is stripped of the log-upload token when it is
    /// stored, and the replay builds the self node with `Node::from_self`; so even a file holding
    /// the token, which no released client wrote, replays without it and stays as it is.
    #[tokio::test]
    async fn loading_the_cache_never_writes_it() {
        let dir = scratch_dir("log-upload-auth-load");
        let cache = NetmapCache::new(&dir);
        let frame = full_netmap(CAPS_WITH_LOG_UPLOAD_TOKEN);
        cache
            .store_entry(NETMAP_CACHE_FILE, NETMAP_CACHE_TMP_FILE, frame.as_bytes())
            .await
            .expect("store");

        let replayed = NetmapCache::new(&dir)
            .load_state_update()
            .await
            .expect("replayable");
        let node = replayed.node.as_ref().expect("self node");
        assert!(!node.cap_map.contains_key(crate::NODE_ATTR_LOG_UPLOAD_AUTH));
        assert!(matches!(replayed.peer_update, Some(PeerUpdate::Full(ref p)) if p.len() == 1));
        assert_eq!(
            std::fs::read(cache.path()).expect("still cached"),
            frame.as_bytes(),
            "a cold start does not write the cache"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Members Go's `encoding/json` reads as the self node or its capability fields under another
    /// spelling (`encoding/json` matches field names case-insensitively; this decoder ignores them)
    /// still reach the raw frame, so the cache strips them too: through the live map poll, a
    /// lower-case `capmap` next to the canonical grant, and a top-level `node` next to `Node`.
    #[tokio::test]
    async fn case_variant_self_fields_never_reach_the_cache() {
        let token = r#""log-upload-auth": ["super-secret-log-token"]"#;
        for (label, body) in [
            (
                "capmap",
                full_netmap(&format!(
                    r#"{{"cache-network-maps": null}}, "capmap": {{{token}, "debug": ["keep-me"]}}"#
                )),
            ),
            (
                "node",
                full_netmap_with(
                    r#"{"cache-network-maps": null, "debug": ["keep-me"]}"#,
                    &format!(r#""node": {{"ID": 1, "CAPMAP": {{{token}}}}},"#),
                ),
            ),
        ] {
            let dir = scratch_dir(&format!("log-upload-auth-variant-{label}"));
            let cache = NetmapCache::new(&dir);

            poll_one(&body, &cache).await;
            let cached = std::fs::read_to_string(cache.path())
                .unwrap_or_else(|e| panic!("{label}: no cached netmap: {e}"));
            assert!(!cached.contains("super-secret-log-token"), "{label}");
            assert!(cached.contains("keep-me"), "{label}: other caps are kept");

            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// Stripping the token re-encodes only the members it changes: a value elsewhere in the frame
    /// keeps its exact text, so a cold start replays the capability values the live update had,
    /// down to integers beyond `u64` and decimals beyond `f64`.
    #[tokio::test]
    async fn stripping_the_token_keeps_other_values_exactly() {
        let dir = scratch_dir("log-upload-auth-exact");
        let cache = NetmapCache::new(&dir);
        let body = full_netmap(
            r#"{"cache-network-maps": null, "log-upload-auth": ["super-secret-log-token"],
                "debug": [18446744073709551617, 0.1234567890123456789, 1e400]}"#,
        );
        let live = state_update_from_frame(body.as_bytes()).expect("a decodable frame");

        poll_one(&body, &cache).await;
        let cached = std::fs::read_to_string(cache.path()).expect("a cached netmap");
        assert!(!cached.contains("super-secret-log-token"));
        assert!(cached.contains("[18446744073709551617, 0.1234567890123456789, 1e400]"));

        let replayed = NetmapCache::new(&dir)
            .load_state_update()
            .await
            .expect("replayable");
        let debug = |update: &StateUpdate| update.node.as_ref().unwrap().cap_map["debug"].clone();
        assert_eq!(debug(&replayed), debug(&live));
        assert_eq!(
            debug(&live),
            ["18446744073709551617", "0.1234567890123456789", "1e400"]
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// [`strip_log_upload_auth`] case by case: what it removes, what it keeps, and when it leaves a
    /// frame alone.
    #[test]
    fn strip_log_upload_auth_removes_only_the_self_attribute() {
        let strip = |frame: &str| {
            strip_log_upload_auth(frame.as_bytes())
                .unwrap_or_else(|e| panic!("{frame}: {e}"))
                .map(|bytes| String::from_utf8(bytes).unwrap())
        };
        let value = |json: &str| serde_json::from_str::<serde_json::Value>(json).unwrap();

        // `CapMap` and `Capabilities` of the self node lose it; `debug` stays in both, and a
        // peer's own attribute stays (Go strips the self node only).
        let frame = r#"{"Node": {"ID": 7, "Capabilities": ["log-upload-auth", "debug"],
            "CapMap": {"log-upload-auth": ["tok"], "debug": ["keep-me"]}},
            "Peers": [{"ID": 8, "CapMap": {"log-upload-auth": ["peer-own"]}}]}"#;
        let stripped = value(&strip(frame).expect("stripped"));
        assert_eq!(
            stripped["Node"]["CapMap"],
            serde_json::json!({"debug": ["keep-me"]})
        );
        assert_eq!(
            stripped["Node"]["Capabilities"],
            serde_json::json!(["debug"])
        );
        assert_eq!(
            stripped["Peers"][0]["CapMap"],
            serde_json::json!({"log-upload-auth": ["peer-own"]})
        );

        // Left alone: no attribute, only a peer's, no self node, a `null` self node or fields, and
        // members whose names are not Go's spellings of the fields.
        for frame in [
            r#"{"Node": {"ID": 7, "CapMap": {"debug": ["keep-me"]}}}"#,
            r#"{"Peers": [{"ID": 8, "CapMap": {"log-upload-auth": ["x"]}}]}"#,
            r#"{"Seq": 1}"#,
            r#"{"Node": null}"#,
            r#"{"Node": {"CapMap": null, "Capabilities": null}}"#,
            r#"{"Nodes": {"CapMap": {"log-upload-auth": ["x"]}}}"#,
            r#"{"Node": {"CapMaps": {"log-upload-auth": ["x"]}, "Caps": ["log-upload-auth"]}}"#,
            r#"{"Node": {"CapMap": {"LOG-UPLOAD-AUTH": ["x"]}}}"#,
        ] {
            assert_eq!(strip(frame), None, "{frame}");
        }

        // Every spelling Go's decoder reads as the field, every duplicate, and escaped names.
        for frame in [
            r#"{"node": {"capmap": {"log-upload-auth": ["tok"]}}}"#,
            r#"{"NODE": {"Capabilitieſ": ["log-upload-auth"]}}"#,
            r#"{"NODE": {"Capabilitie\u017f": ["log-upload-auth"]}}"#,
            r#"{"Node": {"ID": 7}, "node": {"CapMap": {"log-upload-auth": ["tok"]}}}"#,
            r#"{"node": {"CapMap": {"log-upload-auth": ["tok"]}}, "node": {"ID": 7}}"#,
            r#"{"Node": {"CapMap": {"log-upload-auth": ["a"], "log-upload-auth": ["b"]}}}"#,
            r#"{"\u004eode": {"C\u0061pMap": {"log\u002dupload-auth": ["tok"]}}}"#,
            r#"{"Node": {"Capabilities": ["log\u002dupload-auth"]}}"#,
        ] {
            let stripped = strip(frame).unwrap_or_else(|| panic!("{frame}: not stripped"));
            assert!(
                !stripped.contains("tok") && !stripped.contains(r#"["a"]"#),
                "{stripped}"
            );
            assert!(
                !stripped.contains("log-upload-auth") && !stripped.contains("upload-auth"),
                "{stripped}"
            );
        }

        // Not a JSON object: an error that does not quote the input.
        let err = strip_log_upload_auth(br#""super-secret-log-token""#).unwrap_err();
        assert!(!not_a_netmap(err).to_string().contains("super-secret"));

        // A self node or `CapMap` object this cannot read (a member name with an unpaired
        // surrogate escape, which Go reads as U+FFFD) is an error, not "nothing to strip".
        for frame in UNREADABLE_SELF_MEMBERS {
            assert!(strip_log_upload_auth(frame.as_bytes()).is_err(), "{frame}");
        }
    }

    /// Self-node members Go's decoder reads next to a member name with an unpaired surrogate
    /// escape, which this module cannot parse: a case-variant `node` and a case-variant `capmap`,
    /// each holding the token beside the canonical grant.
    const UNREADABLE_SELF_MEMBERS: [&str; 2] = [
        r#"{"Node": {"ID": 7, "CapMap": {"cache-network-maps": null}},
            "node": {"\ud800": null, "CapMap": {"log-upload-auth": ["super-secret-log-token"]}}}"#,
        r#"{"Node": {"ID": 7, "CapMap": {"cache-network-maps": null},
            "capmap": {"\ud800": null, "log-upload-auth": ["super-secret-log-token"]}}}"#,
    ];

    /// A frame with such a member is never written by the live poll, so the token cannot reach the
    /// disk unchecked.
    #[tokio::test]
    async fn unreadable_self_members_are_never_cached() {
        let peers = r#", "Peers": [{"ID": 2, "StableID": "peer-2"}]}"#;
        for (i, frame) in UNREADABLE_SELF_MEMBERS.iter().enumerate() {
            let body = format!("{}{peers}", frame.trim_end().strip_suffix('}').unwrap());
            assert!(
                state_update_from_frame(body.as_bytes()).is_some(),
                "{i}: the live decode accepts it"
            );
            let dir = scratch_dir(&format!("log-upload-auth-unreadable-{i}"));
            let cache = NetmapCache::new(&dir);

            poll_one(&body, &cache).await;
            assert!(!cache.path().exists(), "{i}: written");

            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// The cached frame is the tailnet's peer list, keys, DNS config and packet filter, so it is
    /// written private to this user (Go writes its cache entries `0600`).
    #[cfg(unix)]
    #[tokio::test]
    async fn cached_netmap_is_written_private() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = scratch_dir("perms");
        let cache = NetmapCache::new(&dir);

        poll_one(&full_netmap(r#"{"cache-network-maps": null}"#), &cache).await;

        let file = std::fs::metadata(cache.path()).expect("cached netmap");
        assert_eq!(
            file.permissions().mode() & 0o777,
            0o600,
            "the cached netmap must be readable only by this user"
        );

        let parent = std::fs::metadata(&dir).expect("cache dir");
        assert_eq!(
            parent.permissions().mode() & 0o777,
            0o700,
            "the cache directory must be private too"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// [`NetmapCache::load_state_update`] — the load with **no** voucher — replays everything of a
    /// netmap cached under an active lock **except** its peers.
    ///
    /// Go's cached replay goes through `tkaFilterNetmapLocked` against the authority it persisted on
    /// disk. A caller that brings no authority cannot run that filter, so it can vouch for nothing
    /// and the peers wait for control's first netmap — while the relay/DNS half of the head start is
    /// kept. [`NetmapCache::load_state_update_vouched`] is the load that can do better.
    #[tokio::test]
    async fn peers_cached_under_tailnet_lock_are_not_replayed() {
        let dir = scratch_dir("tka-locked");
        let cache = NetmapCache::new(&dir);

        poll_one(
            &full_netmap_with(
                r#"{"cache-network-maps": null}"#,
                r#""TKAInfo": { "Head": "s7ovkkqcbxlaqedbmdyrhqzhqu", "Disabled": false },"#,
            ),
            &cache,
        )
        .await;

        let replayed = NetmapCache::new(&dir)
            .load_state_update()
            .await
            .expect("a locked tailnet still replays the netmap");

        assert!(
            replayed.peer_update.is_none(),
            "peers cached under Tailnet Lock must not be replayed unverified, got {:?}",
            replayed.peer_update
        );
        assert!(replayed.peer_patches.is_empty());
        assert!(
            replayed.node.is_some() && replayed.derp.is_some(),
            "the rest of the netmap carries no peer identity and must still replay"
        );
    }

    /// Control saying the lock is *disabled* is not the lock being on: those peers replay. Both the
    /// "no `TKAInfo` at all" case (the fixture used by every other test) and this explicit
    /// `Disabled: true` one are the netmap of an unlocked tailnet.
    #[tokio::test]
    async fn peers_cached_with_the_lock_disabled_still_replay() {
        let dir = scratch_dir("tka-disabled");
        let cache = NetmapCache::new(&dir);

        poll_one(
            &full_netmap_with(
                r#"{"cache-network-maps": null}"#,
                r#""TKAInfo": { "Head": "s7ovkkqcbxlaqedbmdyrhqzhqu", "Disabled": true },"#,
            ),
            &cache,
        )
        .await;

        let replayed = NetmapCache::new(&dir)
            .load_state_update()
            .await
            .expect("a cached netmap");

        assert!(
            matches!(replayed.peer_update, Some(PeerUpdate::Full(ref p)) if p.len() == 1),
            "a disabled lock enforces nothing, so its peers replay: {:?}",
            replayed.peer_update
        );
    }

    /// The headline of the vouched load: a netmap cached under an active lock replays **exactly** the
    /// peers the caller vouches for — not all of them, and not none of them.
    ///
    /// This is what Go does with its cached map: it runs `tkaFilterNetmapLocked` over it and keeps
    /// the peers the authority authorizes, which is the whole point of the cache (peer connectivity
    /// before control answers). The voucher also sees the lock the peers were cached under, so it can
    /// check that the authority it holds is the one this netmap was taken with.
    #[tokio::test]
    async fn a_vouched_load_replays_exactly_the_peers_the_caller_keeps() {
        let dir = scratch_dir("tka-vouched");
        let cache = NetmapCache::new(&dir);

        poll_one(
            &full_netmap_with_peers(
                r#"{"cache-network-maps": null}"#,
                r#""TKAInfo": { "Head": "s7ovkkqcbxlaqedbmdyrhqzhqu", "Disabled": false },"#,
                r#"{
                    "ID": 2,
                    "StableID": "signed-peer",
                    "Name": "signed.example.ts.net.",
                    "Addresses": ["100.64.0.2/32"],
                    "Endpoints": ["192.0.2.7:41641"],
                    "HomeDERP": 3
                }, {
                    "ID": 3,
                    "StableID": "revoked-peer",
                    "Name": "revoked.example.ts.net.",
                    "Addresses": ["100.64.0.3/32"],
                    "Endpoints": ["192.0.2.8:41641"],
                    "HomeDERP": 3
                }"#,
            ),
            &cache,
        )
        .await;

        let mut saw_head = String::new();
        let replayed = NetmapCache::new(&dir)
            .load_state_update_vouched(|tka, peers| {
                saw_head = tka.head.clone();
                assert_eq!(peers.len(), 2, "the voucher is handed every cached peer");
                peers
                    .into_iter()
                    .filter(|p| p.stable_id.0 == "signed-peer")
                    .collect()
            })
            .await
            .expect("a locked tailnet still replays the netmap");

        assert_eq!(
            saw_head, "s7ovkkqcbxlaqedbmdyrhqzhqu",
            "the voucher must be told which lock these peers were cached under"
        );
        let Some(PeerUpdate::Full(peers)) = replayed.peer_update.as_ref() else {
            panic!(
                "the vouched peers must replay as a full peer set, got {:?}",
                replayed.peer_update
            );
        };
        assert_eq!(
            peers
                .iter()
                .map(|p| p.stable_id.0.as_str())
                .collect::<Vec<_>>(),
            vec!["signed-peer"],
            "only the vouched peer replays"
        );
        assert_eq!(
            peers[0].underlay_addresses,
            vec!["192.0.2.7:41641".parse().unwrap()],
            "with its endpoints, which are what a cold start dials"
        );
        assert!(
            replayed.node.is_some() && replayed.derp.is_some(),
            "the rest of the netmap replays as before"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A voucher that keeps nothing lands on the same replay as no voucher at all: no peer update.
    #[tokio::test]
    async fn a_voucher_that_keeps_nothing_replays_no_peers() {
        let dir = scratch_dir("tka-vouched-none");
        let cache = NetmapCache::new(&dir);

        poll_one(
            &full_netmap_with(
                r#"{"cache-network-maps": null}"#,
                r#""TKAInfo": { "Head": "s7ovkkqcbxlaqedbmdyrhqzhqu", "Disabled": false },"#,
            ),
            &cache,
        )
        .await;

        let replayed = NetmapCache::new(&dir)
            .load_state_update_vouched(|_, _| Vec::new())
            .await
            .expect("a cached netmap");

        assert!(
            replayed.peer_update.is_none(),
            "a peer nobody vouches for must not be replayed, got {:?}",
            replayed.peer_update
        );
        assert!(replayed.peer_patches.is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The voucher is not consulted at all when the cached frame says the lock was off — there is
    /// nothing to enforce, so every peer replays (Go's filter returns early on `b.tka == nil`).
    #[tokio::test]
    async fn an_unlocked_netmap_never_asks_the_voucher() {
        let dir = scratch_dir("tka-vouched-unlocked");
        let cache = NetmapCache::new(&dir);

        poll_one(&full_netmap(r#"{"cache-network-maps": null}"#), &cache).await;

        let replayed = NetmapCache::new(&dir)
            .load_state_update_vouched(|_, _| panic!("the voucher must not be consulted"))
            .await
            .expect("a cached netmap");

        assert!(
            matches!(replayed.peer_update, Some(PeerUpdate::Full(ref p)) if p.len() == 1),
            "an unlocked netmap replays its peers untouched: {:?}",
            replayed.peer_update
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The Tailnet-Lock chain the runtime persists beside the netmap round-trips through the same
    /// vetted directory, and [`NetmapCache::discard`] leaves it: the chain is the profile's
    /// authority, which only a verified disablement removes (design §2d.5, netmap-only discard).
    #[tokio::test]
    async fn the_tka_chain_round_trips_and_survives_a_netmap_discard() {
        let dir = scratch_dir("tka-chain");
        let cache = NetmapCache::new(&dir);

        poll_one(&full_netmap(r#"{"cache-network-maps": null}"#), &cache).await;
        cache.store_tka_chain(b"an opaque chain blob").await;

        assert_eq!(
            NetmapCache::new(&dir).load_tka_chain().await.as_deref(),
            Some(&b"an opaque chain blob"[..]),
            "a cold start must read back the chain the last session persisted"
        );

        cache.discard().await;
        assert!(NetmapCache::new(&dir).load_state_update().await.is_none());
        assert_eq!(
            NetmapCache::new(&dir)
                .read_tka_chain()
                .await
                .unwrap()
                .as_deref(),
            Some(&b"an opaque chain blob"[..]),
            "a netmap discard leaves the profile's chain"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// `discard_tka_chain` drops the chain and **only** the chain: the netmap it described stays, and
    /// is then replayed without its peers (the no-authority case).
    #[tokio::test]
    async fn discarding_the_chain_leaves_the_cached_netmap() {
        let dir = scratch_dir("tka-chain-only");
        let cache = NetmapCache::new(&dir);

        poll_one(
            &full_netmap_with(
                r#"{"cache-network-maps": null}"#,
                r#""TKAInfo": { "Head": "s7ovkkqcbxlaqedbmdyrhqzhqu", "Disabled": false },"#,
            ),
            &cache,
        )
        .await;
        cache.store_tka_chain(b"an opaque chain blob").await;
        cache.discard_tka_chain().await;

        assert!(NetmapCache::new(&dir).load_tka_chain().await.is_none());
        let replayed = NetmapCache::new(&dir)
            .load_state_update()
            .await
            .expect("the netmap survives its chain");
        assert!(replayed.node.is_some());
        assert!(replayed.peer_update.is_none());

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A cache directory that already exists and is reachable by other users takes no netmap. The
    /// frame is the tailnet's peer keys, endpoints, DNS config and packet filter; `0700` on create
    /// says nothing about a directory that was already there, so it is checked on every write.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_shared_cache_directory_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = scratch_dir("shared-dir");
        std::fs::create_dir_all(&dir).expect("scratch dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");

        poll_one(
            &full_netmap(r#"{"cache-network-maps": null}"#),
            &cache_at(&dir),
        )
        .await;

        assert!(
            !cache_at(&dir).path().exists(),
            "a netmap must not be written into a directory other users can read"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The read end refuses the same way: a cached netmap sitting in a directory other users can
    /// write is a netmap any of them can replace, and a replayed netmap is the whole cold-start
    /// state of the node (peers, DERP map, DNS, packet filter). A `0600` file does not redeem it.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_cache_in_a_shared_directory_is_not_replayed() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = scratch_dir("shared-dir-load");
        std::fs::create_dir_all(&dir).expect("scratch dir");
        std::fs::write(
            dir.join(NETMAP_CACHE_FILE),
            full_netmap(r#"{"cache-network-maps": null}"#),
        )
        .expect("plant a netmap");
        std::fs::set_permissions(
            dir.join(NETMAP_CACHE_FILE),
            std::fs::Permissions::from_mode(0o600),
        )
        .expect("chmod");

        // Private directory: the planted netmap is ours, and it replays.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        assert!(
            cache_at(&dir).load_state_update().await.is_some(),
            "control: a private cache replays"
        );

        // Same file, group/other-writable directory: refused.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).expect("chmod");
        assert!(
            cache_at(&dir).load_state_update().await.is_none(),
            "a netmap another local user could have swapped must not be replayed"
        );

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A world-readable cache file is not replayed either, and neither is a symlink standing in for
    /// one — the read opens `O_NOFOLLOW` and vets the open handle, so the file that is checked is
    /// the file that is read.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_shared_or_symlinked_cache_file_is_not_replayed() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = scratch_dir("shared-file");
        std::fs::create_dir_all(&dir).expect("scratch dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");

        let body = full_netmap(r#"{"cache-network-maps": null}"#);
        std::fs::write(dir.join(NETMAP_CACHE_FILE), &body).expect("plant a netmap");
        std::fs::set_permissions(
            dir.join(NETMAP_CACHE_FILE),
            std::fs::Permissions::from_mode(0o644),
        )
        .expect("chmod");

        assert!(
            cache_at(&dir).load_state_update().await.is_none(),
            "a world-readable cache file is not one this node wrote; it must not be replayed"
        );

        // A symlink where the cache file belongs, pointing at a perfectly valid netmap.
        let elsewhere = dir.join("planted.json");
        std::fs::write(&elsewhere, &body).expect("plant a netmap");
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o600))
            .expect("chmod");
        std::fs::remove_file(dir.join(NETMAP_CACHE_FILE)).expect("clear");
        std::os::unix::fs::symlink(&elsewhere, dir.join(NETMAP_CACHE_FILE)).expect("symlink");

        assert!(
            cache_at(&dir).load_state_update().await.is_none(),
            "the cache path must be a regular file, never a redirect to one"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The temporary file the write goes through is created, never reused: `mode` applies only to a
    /// file the open creates, so writing through one that was already there — a crashed write's
    /// leftovers, or something another user planted — would give the netmap somebody else's mode.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_stale_temporary_file_never_lends_the_netmap_its_mode() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = scratch_dir("stale-tmp");
        std::fs::create_dir_all(&dir).expect("scratch dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");

        let tmp = dir.join(NETMAP_CACHE_TMP_FILE);
        std::fs::write(&tmp, b"half a netmap").expect("stale temporary file");
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o666)).expect("chmod");

        poll_one(
            &full_netmap(r#"{"cache-network-maps": null}"#),
            &cache_at(&dir),
        )
        .await;

        let cached = cache_at(&dir).path();
        assert_eq!(
            std::fs::metadata(&cached)
                .expect("cached netmap")
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "the netmap must land in a file this write created, at this write's mode"
        );
        assert!(
            cache_at(&dir).load_state_update().await.is_some(),
            "and it must still be the netmap"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The attribute test itself, both ways round and with neither attribute present.
    #[test]
    fn caching_is_granted_only_by_the_enabling_attribute_alone() {
        let cap = |caps: &[&str]| -> NodeCapMap {
            caps.iter().map(|c| ((*c).to_owned(), Vec::new())).collect()
        };

        assert!(netmap_caching_enabled(&cap(&[
            NODE_ATTR_CACHE_NETWORK_MAPS
        ])));
        assert!(!netmap_caching_enabled(&cap(&[])));
        assert!(!netmap_caching_enabled(&cap(&[
            NODE_ATTR_DISABLE_CACHE_NETWORK_MAPS
        ])));
        assert!(!netmap_caching_enabled(&cap(&[
            NODE_ATTR_CACHE_NETWORK_MAPS,
            NODE_ATTR_DISABLE_CACHE_NETWORK_MAPS
        ])));
    }

    /// Go `netmapcache_test.go` `TestRoundTrip/FileStore`: the frame a netmap aggregate emits
    /// survives this cache's file store byte for byte and loads back into the same aggregate.
    #[tokio::test]
    async fn aggregate_round_trips_through_the_file_store() {
        use super::super::netmap_aggregate::{NetmapAggregate, tests};

        let dir = scratch_dir("aggregate-round-trip");
        let mut aggregate = NetmapAggregate::new();
        aggregate
            .apply(tests::test_map().as_bytes(), tests::t0())
            .unwrap();
        let frame = aggregate.to_frame().unwrap();

        let cache = NetmapCache::new(&dir);
        cache.store(&frame).await.expect("stores");
        let stored = NetmapCache::new(&dir).load().await.expect("loads");
        assert_eq!(stored, frame);
        let loaded = NetmapAggregate::from_frame(&stored, tests::t0()).unwrap();
        assert_eq!(loaded.to_frame().unwrap(), frame);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Go `netmapcache_test.go` `TestOpenStore/non_exist`: a cache whose directory does not exist
    /// loads nothing and does not create it. (`TestOpenStore/exist` is
    /// [`cached_netmap_is_used_on_cold_start`]: a cache written by one `NetmapCache` is opened by a
    /// fresh one.)
    #[tokio::test]
    async fn a_missing_cache_directory_loads_nothing_and_is_not_created() {
        let dir = scratch_dir("open-non-exist").join("not").join("here");
        let cache = NetmapCache::new(&dir);
        assert!(cache.load_state_update().await.is_none());
        assert!(cache.load_tka_chain().await.is_none());
        assert!(
            !dir.exists() && !dir.parent().unwrap().exists(),
            "opening must not create the directory"
        );
    }
}

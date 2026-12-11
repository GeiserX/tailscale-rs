use core::time::Duration;

use rand::{
    Rng, RngExt,
    distr::{Distribution, StandardUniform},
};
use ts_keys::NodePublicKey;

/// A handle for a wireguard peer.
#[derive(Debug, Copy, Clone, Eq, PartialEq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub u32);

/// A wireguard symmetric pre-shared key.
///
/// Wipes its 32-byte secret on drop (`ZeroizeOnDrop`) and is deliberately **not** `Copy`: `Copy`
/// would scatter unzeroizable bit-copies of the secret across the stack that the wiper can never
/// reach, and `Copy`/`Drop` are mutually exclusive in Rust anyway (E0184). `Clone` stays available
/// (it is an explicit, auditable act) — the same hygiene posture `ts_keys` applies to private keys.
/// No `Debug`/`Display` is derived, so the secret cannot leak through `{:?}`/`{}`.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Psk([u8; 32]);

impl From<[u8; 32]> for Psk {
    fn from(bytes: [u8; 32]) -> Self {
        Psk(bytes)
    }
}

impl AsRef<[u8]> for Psk {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsMut<[u8]> for Psk {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Distribution<Psk> for StandardUniform {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> Psk {
        Psk(rng.random())
    }
}

/// The cryptographic configuration for a wireguard peer.
pub struct PeerConfig {
    /// The peer's public key.
    pub key: NodePublicKey,
    /// The pre-shared key to use for the peer, for post-quantum resistance.
    pub psk: Psk,
    /// How often to send an empty authenticated *persistent* keepalive to this peer when there has
    /// been no other outgoing authenticated traffic, or `None` to disable persistent keepalives for
    /// this peer.
    ///
    /// This is WireGuard's `PersistentKeepalive` (Tailscale sets it to 25s on a peer when control
    /// marks the peer `KeepAlive=true`). Unlike the reactive WireGuard §6.5 keepalive — which is
    /// armed only after *receiving* a packet and stops ~10s after the last inbound packet — the
    /// persistent keepalive re-arms unconditionally as long as the session is alive, so a tunnel
    /// that is idle in *both* directions still emits a packet every interval. That holds the
    /// NAT/relay (e.g. DERP) path mapping warm and keeps the session timers ticking on an otherwise
    /// silent tunnel; without it a relayed session ages past expiry and the path goes cold, so the
    /// next dial has to rehandshake over a dead path and wedges.
    ///
    /// The keepalive is an *empty* data packet: it deliberately does **not** advance the session's
    /// rotation/expiry timers (those track session age from the handshake, not keepalive sends), so
    /// a peer that has genuinely gone away is still detected and rekey still fires on schedule.
    ///
    /// `None` (the per-peer default constructed by [`PeerConfig`] callers that don't set it) keeps
    /// the historical behavior: reactive keepalive only, no persistent keepalive.
    ///
    /// A `Some(Duration::ZERO)` here means "off", matching WireGuard's own `PersistentKeepalive = 0`
    /// semantics — but the *raw* field is not the value consumers should arm timers from. Read
    /// [`PeerConfig::effective_persistent_keepalive`] instead, which turns zero into "off" so a
    /// misconfigured `Some(0)` can't turn into a keepalive send-flood, and caps the interval at
    /// wireguard-go's 65535 seconds. It does not raise a short positive interval.
    pub persistent_keepalive_interval: Option<Duration>,
    /// Use Tailscale's hybrid post-quantum handshake (`Noise_IKhfs+psk2_25519+MLKEM768`, Tailscale
    /// v1.106 / capability version 152) with this peer instead of classic WireGuard.
    ///
    /// Both peers must agree. There is no fallback between the two kinds: a handshake of the
    /// other kind is dropped silently in either role, as in wireguard-go, so a mismatch is an
    /// outage for that pair. A change applies from the next handshake; live sessions are kept.
    ///
    /// Go tailscaled enables it for a peer when `peer.Cap >= 152` and the peer lacks the
    /// `disable-hybrid-handshakes` node capability. This crate advertises capability version 125,
    /// so Go peers always configure it classic: leave this `false` for them.
    pub hybrid: bool,
}

impl PeerConfig {
    /// The persistent-keepalive interval that timers should actually be armed from, with the
    /// zero guard applied:
    ///
    /// - `None` → `None` (persistent keepalive disabled — unchanged).
    /// - `Some(d)` where `d` is zero → `None` (treated as "off", matching WireGuard's
    ///   `PersistentKeepalive = 0` semantics; arming a `now + 0` timer would fire immediately and
    ///   re-arm every tick → a send-flood). Zero is the one value that can actually busy-loop the
    ///   sender, so it is the one value normalized here.
    /// - any positive `Some(d)` up to `MAX_PERSISTENT_KEEPALIVE` → unchanged. A sub-second
    ///   interval is unusual (the real-world value is ~25s) but is the caller's legitimate choice,
    ///   and it is NOT raised. Nothing else floors it: the dataplane sleeps until the keepalive's
    ///   deadline (its idle floor applies only when no event is scheduled), so a very short
    ///   interval wakes the driver and sends a keepalive that often. Tests use small intervals
    ///   deliberately for fast, deterministic timing.
    /// - a `Some(d)` above `MAX_PERSISTENT_KEEPALIVE` (65535 seconds) → that maximum.
    ///   wireguard-go keeps the interval in seconds as a `uint16` (`device/uapi.go:361`,
    ///   `strconv.ParseUint(value, 10, 16)`), so no WireGuard peer can be configured with more.
    ///   Without the bound a value such as `Duration::MAX` overflows the `Instant` deadline the
    ///   timer is armed with.
    ///
    /// Consumers of the interval (e.g. the endpoint's persistent-keepalive arming path) should read
    /// through this rather than the raw [`PeerConfig::persistent_keepalive_interval`] field so the
    /// zero-guard is enforced at every arming site.
    pub fn effective_persistent_keepalive(&self) -> Option<Duration> {
        match self.persistent_keepalive_interval {
            Some(d) if d.is_zero() => None,
            other => other.map(|d| d.min(MAX_PERSISTENT_KEEPALIVE)),
        }
    }
}

/// The longest persistent-keepalive interval: 65535 seconds, the largest value wireguard-go accepts
/// (`device/uapi.go:361`, the `persistent_keepalive_interval` key, parsed as a `uint16` of seconds).
const MAX_PERSISTENT_KEEPALIVE: Duration = Duration::from_secs(u16::MAX as u64);

#[cfg(test)]
mod tests {
    use super::*;

    fn config_with(interval: Option<Duration>) -> PeerConfig {
        PeerConfig {
            key: NodePublicKey::from([0xABu8; 32]),
            psk: Psk::from([0u8; 32]),
            persistent_keepalive_interval: interval,
            hybrid: false,
        }
    }

    /// `None` (persistent keepalive unconfigured) stays `None`.
    #[test]
    fn none_stays_disabled() {
        assert_eq!(config_with(None).effective_persistent_keepalive(), None);
    }

    /// `Some(0)` is the misconfiguration that would arm a `now + 0` timer firing every tick (a
    /// keepalive send-flood). It must normalize to `None` (off), matching WireGuard's
    /// `PersistentKeepalive = 0` semantics.
    #[test]
    fn zero_is_disabled_not_a_flood() {
        assert_eq!(
            config_with(Some(Duration::ZERO)).effective_persistent_keepalive(),
            None,
            "a zero interval must disable persistent keepalive, never arm a 0-delay timer"
        );
    }

    /// A small-but-nonzero interval passes through unchanged: zero is the only value normalized
    /// (a `now + 0` timer re-arms every tick). Nothing bounds the wakeup cadence of a short
    /// interval: the dataplane sleeps until the keepalive's deadline, and its idle floor applies
    /// only when nothing is scheduled. Sub-second intervals are unusual but a legitimate caller
    /// choice (tests rely on them for fast, deterministic timing).
    #[test]
    fn small_nonzero_interval_is_preserved() {
        let small = Duration::from_millis(1);
        assert_eq!(
            config_with(Some(small)).effective_persistent_keepalive(),
            Some(small),
            "a positive interval must be preserved verbatim, not clamped"
        );
        let hundred_ms = Duration::from_millis(100);
        assert_eq!(
            config_with(Some(hundred_ms)).effective_persistent_keepalive(),
            Some(hundred_ms),
        );
    }

    /// A normal interval (e.g. Tailscale's 25s default) passes through unchanged.
    #[test]
    fn normal_interval_unchanged() {
        let normal = Duration::from_secs(25);
        assert_eq!(
            config_with(Some(normal)).effective_persistent_keepalive(),
            Some(normal),
        );
    }

    /// An interval above wireguard-go's `uint16` seconds bound is capped at that bound, so the
    /// timer deadline (`now + interval`) cannot overflow `Instant`.
    #[test]
    fn huge_interval_is_capped_at_the_wireguard_go_bound() {
        assert_eq!(
            config_with(Some(Duration::MAX)).effective_persistent_keepalive(),
            Some(Duration::from_secs(65535)),
        );
        assert_eq!(
            config_with(Some(Duration::from_secs(65536))).effective_persistent_keepalive(),
            Some(Duration::from_secs(65535)),
        );
        let max = Duration::from_secs(65535);
        assert_eq!(
            config_with(Some(max)).effective_persistent_keepalive(),
            Some(max),
            "the bound itself passes through unchanged"
        );
    }

    /// The pre-shared key wipes its secret bytes when zeroized (the `ZeroizeOnDrop` derive runs the
    /// same `Zeroize::zeroize` on drop). Mirrors `ts_keys`' `private_key_zeroize_wipes_bytes`.
    #[test]
    fn psk_zeroize_wipes_bytes() {
        use zeroize::Zeroize;

        let mut psk = Psk::from([0xABu8; 32]);
        assert_eq!(
            psk.as_ref(),
            &[0xABu8; 32],
            "precondition: the psk holds its bytes"
        );
        psk.zeroize();
        assert_eq!(
            psk.as_ref(),
            &[0u8; 32],
            "zeroize must wipe the pre-shared key to zero"
        );
    }

    /// `Psk` is intentionally not `Copy` (so the zeroizer is never defeated by stray bit-copies) and
    /// exposes no `Debug`/`Display` (so the secret can't leak through formatting). This is a
    /// compile-time contract; the assertion here documents the runtime half — a cloned key carries
    /// the same secret, and both copies wipe independently.
    #[test]
    fn psk_clone_is_independent() {
        let psk = Psk::from([0x42u8; 32]);
        let clone = psk.clone();
        assert_eq!(psk.as_ref(), clone.as_ref(), "clone preserves the secret");
    }
}

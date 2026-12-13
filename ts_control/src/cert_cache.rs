//! Per-domain TLS certificate cache, background renewal loop, and dynamic handshake resolver.
//!
//! Mirrors upstream Go's certificate caching and renewal behaviour:
//!
//! - **Renewal threshold**: renew when more than 2/3 of the certificate's lifetime has elapsed
//!   (`not_before + (not_after - not_before) * 2 / 3`), matching Go `domainRenewalTimeByExpiry`
//!   (`feature/acme/cert.go:234-252`). When an explicit `min_validity` is requested (e.g.
//!   `Device::cert_pair`), renew synchronously if `not_after - now < min_validity`
//!   (`feature/acme/cert.go:175-181`).
//! - **ACME Renewal Information (ARI)**: Go checks ARI first (`feature/acme/cert.go:188-196`,
//!   `:307-341`) and falls back to the 2/3 lifetime rule when ARI is unavailable. Our ACME engine
//!   ([`crate::acme`]) does not yet implement ARI (`FetchRenewalInfo`), so renewal currently uses
//!   Go's expiry-based rule directly.
//! - **Background refresh**: a background task wakes at the earliest renewal or retry time (at
//!   most [`CERT_REFRESH_INTERVAL`] = 1 hour, matching Go `feature/acme/refresh.go:24`) only while
//!   at least one listener is watching a domain (no idle timer on nodes without TLS listeners,
//!   matching Go `feature/acme/refresh.go:33-35`).
//! - **Dynamic serving without restart**: [`DomainCertResolver`] implements
//!   [`ResolvesServerCert`] and reads the current [`CertifiedKey`] from [`CertCache`] on every TLS
//!   handshake (matching Go `tsnet/tsnet.go:1515` `GetCertificate`), so renewed certificates take
//!   effect immediately for new handshakes without restarting the listener.
//! - **Failure retention and backoff**: if background renewal fails, the existing cached
//!   certificate stays in place and continues serving handshakes (`feature/acme/cert.go:147-152`),
//!   while retries back off exponentially from [`INITIAL_RETRY_BACKOFF`] (60 s) up to
//!   [`MAX_RETRY_BACKOFF`] (1 hour) so a failing CA or control plane cannot trigger a rate-limit
//!   storm.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use chrono::{DateTime, TimeDelta, TimeZone as _, Utc};
use tokio::sync::Notify;
use tokio_rustls::rustls::{
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};

use crate::cert::{CertError, is_tailnet_name};

/// Maximum interval between background certificate refresh checks (1 hour).
///
/// Mirrors Go `certRefreshInterval` (`feature/acme/refresh.go:24`).
pub const CERT_REFRESH_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Initial retry delay after a background renewal failure (60 seconds).
///
/// Doubles on each consecutive failure up to [`MAX_RETRY_BACKOFF`].
pub const INITIAL_RETRY_BACKOFF: Duration = Duration::from_secs(60);

/// Maximum retry delay after repeated background renewal failures (1 hour, matching
/// [`CERT_REFRESH_INTERVAL`]).
pub const MAX_RETRY_BACKOFF: Duration = CERT_REFRESH_INTERVAL;

/// Compute the exponential retry backoff for `consecutive_failures` (1-indexed).
///
/// `0` returns [`Duration::ZERO`]; `1` returns [`INITIAL_RETRY_BACKOFF`] (60 s), doubling on each
/// subsequent failure and capping at [`MAX_RETRY_BACKOFF`] (1 hour).
pub fn retry_backoff_delay(consecutive_failures: u32) -> Duration {
    if consecutive_failures == 0 {
        return Duration::ZERO;
    }
    let shift = consecutive_failures.saturating_sub(1).min(10);
    let secs = INITIAL_RETRY_BACKOFF
        .as_secs()
        .saturating_mul(1u64 << shift);
    Duration::from_secs(secs).min(MAX_RETRY_BACKOFF)
}

/// Wall-clock source for certificate expiry and renewal decisions.
///
/// Mirrors Go's `b.Clock().Now()` (`feature/acme/cert.go:108`, `feature/acme/c2n.go:56`).
/// Production code uses [`SystemClock`]; tests inject a deterministic fake clock so renewal
/// timing, expiry, and retry backoff are tested without sleeping.
pub trait CertClock: Send + Sync + core::fmt::Debug {
    /// Current UTC wall-clock time.
    fn now(&self) -> DateTime<Utc>;
}

/// Production [`CertClock`] backed by [`Utc::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl CertClock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        let dur = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        DateTime::from_timestamp(dur.as_secs() as i64, dur.subsec_nanos()).unwrap_or_default()
    }
}

/// Validity window parsed from an X.509 leaf certificate's `TBSCertificate.validity` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertValidity {
    /// `notBefore` timestamp (inclusive).
    pub not_before: DateTime<Utc>,
    /// `notAfter` timestamp (inclusive).
    pub not_after: DateTime<Utc>,
}

impl CertValidity {
    /// Returns `true` if `now` is strictly after `not_after`.
    ///
    /// Matches Go `validCertPEM` (`feature/acme/certstore.go:442`: `now.After(leaf.NotAfter)`).
    pub fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        now > self.not_after
    }

    /// Returns `true` if `now` falls within `[not_before, not_after]`.
    pub fn is_valid_at(&self, now: DateTime<Utc>) -> bool {
        now >= self.not_before && now <= self.not_after
    }

    /// Compute the expiry-based renewal timestamp: 2/3 of the way through the certificate's
    /// lifetime (`not_before + (not_after - not_before) * 2 / 3`).
    ///
    /// Matches Go `domainRenewalTimeByExpiry` (`feature/acme/cert.go:234-252`).
    pub fn renewal_time(&self) -> Result<DateTime<Utc>, CertError> {
        let lifetime = self.not_after.signed_duration_since(self.not_before);
        if lifetime < TimeDelta::zero() {
            return Err(CertError::Acme(format!(
                "negative certificate lifetime ({lifetime})"
            )));
        }
        let renewal_offset = (lifetime * 2) / 3;
        Ok(self.not_before + renewal_offset)
    }

    /// Decide whether this certificate should be renewed at `now`.
    ///
    /// Matches Go `shouldStartDomainRenewal` (`feature/acme/cert.go:174-200`):
    /// - When `min_validity` is `Some(d)` with `d > 0`, returns `not_after - now < d`.
    /// - Otherwise, returns `now > renewal_time()` (more than 2/3 of lifetime elapsed).
    pub fn should_renew_at(
        &self,
        now: DateTime<Utc>,
        min_validity: Option<Duration>,
    ) -> Result<bool, CertError> {
        if let Some(min_val) = min_validity
            && !min_val.is_zero()
        {
            let Ok(min_delta) = TimeDelta::from_std(min_val) else {
                return Ok(true);
            };
            return Ok(self.not_after.signed_duration_since(now) < min_delta);
        }
        Ok(now > self.renewal_time()?)
    }
}

/// Parse the X.509 `Validity` (`notBefore` and `notAfter`) from a DER-encoded certificate.
///
/// Implements the minimal ASN.1 DER walk for RFC 5280 §4.1 (`Certificate -> TBSCertificate ->
/// [version] -> serialNumber -> signature -> issuer -> validity`) with zero external X.509
/// dependencies. Supports both `UTCTime` (`0x17`, RFC 5280 §4.1.2.5.1) and `GeneralizedTime`
/// (`0x18`, RFC 5280 §4.1.2.5.2).
pub fn parse_cert_validity(der: &[u8]) -> Result<CertValidity, CertError> {
    let (cert_tag, cert_body, _) = read_tlv(der)?;
    if cert_tag != 0x30 {
        return Err(CertError::Acme(
            "invalid X.509 certificate: outer element is not SEQUENCE".into(),
        ));
    }
    let (tbs_tag, tbs_body, _) = read_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return Err(CertError::Acme(
            "invalid X.509 certificate: TBSCertificate is not SEQUENCE".into(),
        ));
    }

    let mut rest = tbs_body;
    // Optional explicit [0] version (tag 0xA0).
    let (tag, _, after) = read_tlv(rest)?;
    if tag == 0xA0 {
        rest = after;
    }
    // serialNumber (INTEGER, 0x02)
    let (tag, _, after) = read_tlv(rest)?;
    if tag != 0x02 {
        return Err(CertError::Acme(
            "invalid X.509 certificate: serialNumber is not INTEGER".into(),
        ));
    }
    // signature (AlgorithmIdentifier SEQUENCE, 0x30)
    let (tag, _, after) = read_tlv(after)?;
    if tag != 0x30 {
        return Err(CertError::Acme(
            "invalid X.509 certificate: signature is not SEQUENCE".into(),
        ));
    }
    // issuer (Name SEQUENCE, 0x30)
    let (tag, _, after) = read_tlv(after)?;
    if tag != 0x30 {
        return Err(CertError::Acme(
            "invalid X.509 certificate: issuer is not SEQUENCE".into(),
        ));
    }
    // validity (Validity SEQUENCE, 0x30)
    let (tag, validity_body, _) = read_tlv(after)?;
    if tag != 0x30 {
        return Err(CertError::Acme(
            "invalid X.509 certificate: validity is not SEQUENCE".into(),
        ));
    }

    let (nb_tag, nb_bytes, after_nb) = read_tlv(validity_body)?;
    let (na_tag, na_bytes, _) = read_tlv(after_nb)?;
    let not_before = parse_asn1_time(nb_tag, nb_bytes)?;
    let not_after = parse_asn1_time(na_tag, na_bytes)?;
    Ok(CertValidity {
        not_before,
        not_after,
    })
}

/// Read one DER Tag-Length-Value triplet, returning `(tag, value_slice, remainder)`.
fn read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), CertError> {
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| CertError::Acme("truncated ASN.1 DER element".into()))?;
    let (&len_byte, rest) = rest
        .split_first()
        .ok_or_else(|| CertError::Acme("truncated ASN.1 DER length".into()))?;

    let (len, rest) = if len_byte & 0x80 == 0 {
        (len_byte as usize, rest)
    } else {
        let num_bytes = (len_byte & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || rest.len() < num_bytes {
            return Err(CertError::Acme("invalid ASN.1 DER length encoding".into()));
        }
        let mut len = 0usize;
        for &b in &rest[..num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (len, &rest[num_bytes..])
    };

    if rest.len() < len {
        return Err(CertError::Acme("truncated ASN.1 DER value".into()));
    }
    Ok((tag, &rest[..len], &rest[len..]))
}

/// Parse a DER `UTCTime` (`0x17`) or `GeneralizedTime` (`0x18`) into `DateTime<Utc>`.
fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Result<DateTime<Utc>, CertError> {
    // Only ASCII digits and the trailing `Z` are legal (RFC 5280 §4.1.2.5). Checking the bytes first
    // keeps the fixed-offset slicing below on char boundaries and rejects a `+`/`-` sign that
    // `str::parse` would otherwise accept.
    let Some((&b'Z', digits)) = bytes.split_last() else {
        return Err(CertError::Acme("ASN.1 time does not end in Z".into()));
    };
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err(CertError::Acme("ASN.1 time holds a non-digit".into()));
    }
    let s = core::str::from_utf8(bytes)
        .map_err(|_| CertError::Acme("non-UTF-8 ASN.1 time value".into()))?;
    let (year, rest) = match tag {
        // UTCTime: YYMMDDHHMMSSZ (RFC 5280 §4.1.2.5.1)
        0x17 => {
            if s.len() != 13 || !s.ends_with('Z') {
                return Err(CertError::Acme(format!("invalid UTCTime {s:?}")));
            }
            let yy: i32 = s[0..2]
                .parse()
                .map_err(|_| CertError::Acme(format!("invalid UTCTime year in {s:?}")))?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &s[2..12])
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ (RFC 5280 §4.1.2.5.2)
        0x18 => {
            if s.len() != 15 || !s.ends_with('Z') {
                return Err(CertError::Acme(format!("invalid GeneralizedTime {s:?}")));
            }
            let year: i32 = s[0..4]
                .parse()
                .map_err(|_| CertError::Acme(format!("invalid GeneralizedTime year in {s:?}")))?;
            (year, &s[4..14])
        }
        other => {
            return Err(CertError::Acme(format!(
                "unexpected ASN.1 time tag 0x{other:02x}"
            )));
        }
    };

    let month: u32 = rest[0..2]
        .parse()
        .map_err(|_| CertError::Acme(format!("invalid month in ASN.1 time {s:?}")))?;
    let day: u32 = rest[2..4]
        .parse()
        .map_err(|_| CertError::Acme(format!("invalid day in ASN.1 time {s:?}")))?;
    let hour: u32 = rest[4..6]
        .parse()
        .map_err(|_| CertError::Acme(format!("invalid hour in ASN.1 time {s:?}")))?;
    let minute: u32 = rest[6..8]
        .parse()
        .map_err(|_| CertError::Acme(format!("invalid minute in ASN.1 time {s:?}")))?;
    let second: u32 = rest[8..10]
        .parse()
        .map_err(|_| CertError::Acme(format!("invalid second in ASN.1 time {s:?}")))?;

    Utc.with_ymd_and_hms(year, month, day, hour, minute, second)
        .single()
        .ok_or_else(|| CertError::Acme(format!("out-of-range ASN.1 time {s:?}")))
}

/// Complete certificate material stored per domain in [`CertCache`]: both the ready-to-serve
/// [`CertifiedKey`] and the raw PEM pair for callers such as `Device::cert_pair`.
///
/// [`Debug`] redacts `key_pem` so private key material is never logged.
#[derive(Clone)]
pub struct CertBundle {
    /// Assembled `rustls` key + chain for TLS handshakes.
    pub certified: Arc<CertifiedKey>,
    /// PEM-encoded leaf + intermediate certificate chain.
    pub cert_chain_pem: String,
    /// PEM-encoded leaf private key. Secret — never logged.
    pub key_pem: String,
}

impl core::fmt::Debug for CertBundle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CertBundle")
            .field("chain_len", &self.certified.cert.len())
            .field("cert_chain_pem_len", &self.cert_chain_pem.len())
            .field("key_pem", &"<redacted>")
            .finish()
    }
}

#[cfg(feature = "acme")]
impl From<crate::acme::IssuedCert> for CertBundle {
    fn from(issued: crate::acme::IssuedCert) -> Self {
        Self {
            certified: Arc::new(issued.certified),
            cert_chain_pem: issued.cert_chain_pem,
            key_pem: issued.key_pem,
        }
    }
}

/// Issuance seam backing [`CertCache`].
///
/// Production code implements this over the ACME DNS-01 engine; tests supply a deterministic fake
/// issuer that mints ephemeral certs with controlled validity windows and failure modes.
pub trait CertIssuer: Send + Sync {
    /// Issue a fresh certificate bundle for `domain`.
    fn issue(
        &self,
        domain: &str,
    ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>>;
}

/// Read-only status of a domain in [`CertCache`], used by c2n `GET /tls-cert-status`
/// (`feature/acme/c2n.go:49-83`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CachedCertStatus {
    /// No certificate has been cached for this domain.
    Missing,
    /// A certificate is cached, but `now > not_after`.
    Expired,
    /// A certificate is cached and unexpired at `now`.
    Valid {
        /// Leaf certificate `notBefore` (UTC).
        not_before: DateTime<Utc>,
        /// Leaf certificate `notAfter` (UTC).
        not_after: DateTime<Utc>,
    },
}

struct DomainEntry {
    bundle: CertBundle,
    validity: CertValidity,
    renew_at: DateTime<Utc>,
    consecutive_failures: u32,
    next_retry_at: Option<DateTime<Utc>>,
}

#[derive(Default)]
struct CacheState {
    entries: BTreeMap<String, DomainEntry>,
    /// Domains currently running an async renewal (Go `e.renewingCertDomains`,
    /// `feature/acme/cert.go:213-232`).
    renewing: BTreeSet<String>,
    /// Active watcher refcounts per domain (one per live [`DomainCertResolver`]).
    watched: BTreeMap<String, usize>,
    /// Domains a lookup found past their renewal time with no listener watching them, so the
    /// background loop renews them once (Go starts an async renewal on any such lookup,
    /// `feature/acme/cert.go:139-153`). Cleared when a new certificate is stored.
    requested: BTreeSet<String>,
}

impl CacheState {
    /// Domains the background loop looks after: those with a live listener and those a lookup
    /// asked to renew.
    fn tracked(&self) -> impl Iterator<Item = &String> {
        self.watched.keys().chain(
            self.requested
                .iter()
                .filter(|d| !self.watched.contains_key(*d)),
        )
    }
}

/// Normalize a domain key by trimming any trailing dot (RFC 6066 §3 / Go `feature/acme/cert.go:97`).
fn normalize_domain(domain: &str) -> &str {
    domain.trim_end_matches('.')
}

/// Per-domain TLS certificate cache with Go-parity renewal scheduling and dynamic handshake
/// resolution.
pub struct CertCache {
    clock: Arc<dyn CertClock>,
    state: RwLock<CacheState>,
    /// Per-domain async locks to deduplicate concurrent issuances (Go `e.lockDomain`,
    /// `feature/acme/cert.go:347-349`).
    domain_locks: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Wakes the background renewal loop when a domain is registered or a handshake observes a
    /// certificate past its renewal threshold.
    wake: Notify,
}

impl core::fmt::Debug for CertCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let count = self
            .state
            .read()
            .map(|s| s.entries.len())
            .unwrap_or_default();
        f.debug_struct("CertCache")
            .field("clock", &self.clock)
            .field("cached_domains", &count)
            .finish()
    }
}

impl Default for CertCache {
    fn default() -> Self {
        Self::new()
    }
}

impl CertCache {
    /// Create a new cache using [`SystemClock`].
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }

    /// Create a new cache using an explicit [`CertClock`] (for deterministic tests).
    pub fn with_clock(clock: Arc<dyn CertClock>) -> Self {
        Self {
            clock,
            state: RwLock::new(CacheState::default()),
            domain_locks: Mutex::new(BTreeMap::new()),
            wake: Notify::new(),
        }
    }

    /// Read-only status of the cached certificate for `domain` at the current clock time.
    ///
    /// Never contacts the CA or triggers issuance (mirrors Go `certStatus`,
    /// `feature/acme/c2n.go:49-83`).
    pub fn status(&self, domain: &str) -> CachedCertStatus {
        let domain = normalize_domain(domain);
        let now = self.clock.now();
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = state.entries.get(domain) else {
            return CachedCertStatus::Missing;
        };
        if entry.validity.is_expired_at(now) {
            CachedCertStatus::Expired
        } else {
            CachedCertStatus::Valid {
                not_before: entry.validity.not_before,
                not_after: entry.validity.not_after,
            }
        }
    }

    /// Return a cached valid certificate for `domain`, or issue a fresh one via `issuer`.
    ///
    /// Mirrors Go `getCertPEMWithValidity` (`feature/acme/cert.go:82-169`):
    /// - Rejects non-tailnet names before touching the cache or issuer.
    /// - When a valid cached certificate exists and does not need renewal, returns it without
    ///   calling `issuer`.
    /// - When `min_validity` is `None` (or zero) and the cached certificate is past its 2/3
    ///   renewal threshold, wakes the background renewal loop and returns the still-valid cached
    ///   certificate immediately (`feature/acme/cert.go:139-153`).
    /// - When `min_validity` is non-zero and remaining validity is less than `min_validity`, or
    ///   when no valid unexpired certificate is cached, renews synchronously under the per-domain
    ///   lock (`feature/acme/cert.go:154-168`, `:347-363`).
    pub async fn get_or_issue(
        &self,
        domain: &str,
        min_validity: Option<Duration>,
        issuer: &dyn CertIssuer,
    ) -> Result<CertBundle, CertError> {
        let domain = normalize_domain(domain);
        if !is_tailnet_name(domain) {
            return Err(CertError::NotTailnetName(domain.to_string()));
        }

        let now = self.clock.now();
        if let Some((bundle, wake_bg)) = self.lookup_usable(domain, now, min_validity)? {
            if wake_bg {
                self.request_renewal(domain);
            }
            return Ok(bundle);
        }

        // Acquire the per-domain lock and re-check in case another concurrent caller just issued
        // or renewed the certificate (Go `feature/acme/cert.go:347-363`).
        let lock = self.domain_lock(domain);
        let _guard = lock.lock().await;

        let now = self.clock.now();
        if let Some((bundle, wake_bg)) = self.lookup_usable(domain, now, min_validity)? {
            if wake_bg {
                self.request_renewal(domain);
            }
            return Ok(bundle);
        }

        let bundle = issuer.issue(domain).await?;
        self.store_bundle(domain, bundle.clone())?;
        Ok(bundle)
    }

    /// Ask the background loop to renew `domain`, even when no listener watches it.
    fn request_renewal(&self, domain: &str) {
        self.state
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .requested
            .insert(domain.to_string());
        self.wake.notify_one();
    }

    /// Create a dynamic [`DomainCertResolver`] for `domain` that reads the latest certificate from
    /// this cache on every TLS handshake and registers `domain` for background renewal while the
    /// resolver is alive.
    pub fn resolver_for(self: &Arc<Self>, domain: &str) -> Arc<DomainCertResolver> {
        let domain = normalize_domain(domain).to_string();
        {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            *state.watched.entry(domain.clone()).or_insert(0) += 1;
        }
        self.wake.notify_one();
        Arc::new(DomainCertResolver {
            domain,
            cache: Arc::clone(self),
        })
    }

    /// Run one renewal sweep over all watched domains that are due for renewal at the current
    /// clock time and not in retry backoff.
    ///
    /// On success, atomically replaces the cached certificate and resets retry backoff.
    /// On failure, **keeps the existing cached certificate intact**, increments the failure count,
    /// and schedules exponential retry backoff via [`retry_backoff_delay`].
    pub async fn renew_due_domains(
        &self,
        issuer: &dyn CertIssuer,
    ) -> Vec<(String, Result<(), CertError>)> {
        let due = self.collect_due_domains();
        let mut results = Vec::with_capacity(due.len());

        for domain in due {
            if !self.begin_async_renewal(&domain) {
                continue;
            }
            let res = self.renew_one_domain(&domain, issuer).await;
            self.end_async_renewal(&domain);
            results.push((domain, res));
        }

        results
    }

    /// Time until the background loop should next wake up, capped at [`CERT_REFRESH_INTERVAL`].
    ///
    /// Returns `None` when no domain is watched or waiting on a requested renewal (so no idle timer
    /// runs on nodes without TLS listeners, matching Go `feature/acme/refresh.go:33-35`).
    pub fn next_wakeup_delay(&self) -> Option<Duration> {
        let now = self.clock.now();
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        if state.watched.is_empty() && state.requested.is_empty() {
            return None;
        }

        let mut earliest: Option<DateTime<Utc>> = None;
        for domain in state.tracked() {
            if state.renewing.contains(domain) {
                continue;
            }
            let target = match state.entries.get(domain) {
                None => now,
                Some(entry) => {
                    if let Some(retry_at) = entry.next_retry_at {
                        retry_at
                    } else if entry.validity.is_expired_at(now) || now > entry.renew_at {
                        now
                    } else {
                        // Wake just after `renew_at` (Go checks `now.After(renewAt)`).
                        entry.renew_at + TimeDelta::seconds(1)
                    }
                }
            };
            earliest = Some(match earliest {
                Some(prev) => prev.min(target),
                None => target,
            });
        }

        let Some(target) = earliest else {
            return Some(CERT_REFRESH_INTERVAL);
        };
        let delta = target.signed_duration_since(now);
        if delta <= TimeDelta::zero() {
            Some(Duration::ZERO)
        } else {
            let std_dur = delta.to_std().unwrap_or(CERT_REFRESH_INTERVAL);
            Some(std_dur.min(CERT_REFRESH_INTERVAL))
        }
    }

    /// Spawn the background certificate renewal task for this cache.
    ///
    /// The task sleeps only while at least one [`DomainCertResolver`] is active, wakes immediately
    /// on registration or handshake-detected renewal need, and exits cleanly when the returned
    /// [`CertRenewalHandle`] is cancelled or dropped.
    pub fn spawn_renewal_loop(self: &Arc<Self>, issuer: Arc<dyn CertIssuer>) -> CertRenewalHandle {
        let cache = Arc::clone(self);
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel_flag = Arc::clone(&cancelled);
        let cancel_notify = Arc::new(Notify::new());
        let cancel_wait = Arc::clone(&cancel_notify);

        let task = tokio::spawn(async move {
            loop {
                if cancel_flag.load(Ordering::Acquire) {
                    break;
                }
                cache.renew_due_domains(issuer.as_ref()).await;
                if cancel_flag.load(Ordering::Acquire) {
                    break;
                }

                match cache.next_wakeup_delay() {
                    Some(delay) => {
                        tokio::select! {
                            _ = cancel_wait.notified() => break,
                            _ = cache.wake.notified() => {}
                            _ = tokio::time::sleep(delay) => {}
                        }
                    }
                    None => {
                        tokio::select! {
                            _ = cancel_wait.notified() => break,
                            _ = cache.wake.notified() => {}
                        }
                    }
                }
            }
        });

        CertRenewalHandle {
            cancelled,
            cancel_notify,
            task: Some(task),
        }
    }

    /// Insert an already-issued bundle into the cache (useful for pre-populating or testing).
    pub fn insert(&self, domain: &str, bundle: CertBundle) -> Result<(), CertError> {
        let domain = normalize_domain(domain);
        if !is_tailnet_name(domain) {
            return Err(CertError::NotTailnetName(domain.to_string()));
        }
        self.store_bundle(domain, bundle)
    }

    /// Number of consecutive renewal failures recorded for `domain` (0 if healthy or absent).
    pub fn consecutive_failures(&self, domain: &str) -> u32 {
        let domain = normalize_domain(domain);
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .get(domain)
            .map_or(0, |e| e.consecutive_failures)
    }

    /// Resolve the current [`CertifiedKey`] for a TLS handshake on `domain`, waking the background
    /// renewal loop if the certificate has crossed its renewal threshold and is not in backoff.
    fn resolve_for_handshake(&self, domain: &str) -> Option<Arc<CertifiedKey>> {
        let now = self.clock.now();
        let (cert, should_wake) = {
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            let entry = state.entries.get(domain)?;
            let needs_renewal = entry.validity.is_expired_at(now) || now > entry.renew_at;
            let retry_ready = entry.next_retry_at.is_none_or(|t| now >= t);
            let not_renewing = !state.renewing.contains(domain);
            (
                Arc::clone(&entry.bundle.certified),
                needs_renewal && retry_ready && not_renewing,
            )
        };
        if should_wake {
            self.wake.notify_one();
        }
        Some(cert)
    }

    /// Look up a usable cached bundle at `now`.
    ///
    /// Returns `Ok(Some((bundle, wake_bg)))` if a valid cached cert can be returned immediately
    /// (with `wake_bg = true` when an async background renewal should be triggered), or `Ok(None)`
    /// when a synchronous issuance is required.
    fn lookup_usable(
        &self,
        domain: &str,
        now: DateTime<Utc>,
        min_validity: Option<Duration>,
    ) -> Result<Option<(CertBundle, bool)>, CertError> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = state.entries.get(domain) else {
            return Ok(None);
        };
        if !entry.validity.is_valid_at(now) {
            return Ok(None);
        }
        let should_renew = entry.validity.should_renew_at(now, min_validity)?;
        if !should_renew {
            return Ok(Some((entry.bundle.clone(), false)));
        }
        // Go `feature/acme/cert.go:139-156`: if minValidity == 0, return the still-valid cert and
        // renew in the background; if minValidity > 0, renew synchronously.
        if min_validity.is_none_or(|d| d.is_zero()) {
            let retry_ready = entry.next_retry_at.is_none_or(|t| now >= t);
            let wake_bg = retry_ready && !state.renewing.contains(domain);
            return Ok(Some((entry.bundle.clone(), wake_bg)));
        }
        Ok(None)
    }

    fn collect_due_domains(&self) -> Vec<String> {
        let now = self.clock.now();
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let mut due = Vec::new();
        for domain in state.tracked() {
            if state.renewing.contains(domain) {
                continue;
            }
            let is_due = match state.entries.get(domain) {
                None => true,
                Some(entry) => {
                    let past_threshold = entry.validity.is_expired_at(now) || now > entry.renew_at;
                    let retry_ready = entry.next_retry_at.is_none_or(|t| now >= t);
                    past_threshold && retry_ready
                }
            };
            if is_due {
                due.push(domain.clone());
            }
        }
        due
    }

    async fn renew_one_domain(
        &self,
        domain: &str,
        issuer: &dyn CertIssuer,
    ) -> Result<(), CertError> {
        let lock = self.domain_lock(domain);
        let _guard = lock.lock().await;

        // Re-check under the domain lock in case a concurrent synchronous call already renewed it.
        let now = self.clock.now();
        {
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = state.entries.get(domain) {
                let past_threshold = entry.validity.is_expired_at(now) || now > entry.renew_at;
                let retry_ready = entry.next_retry_at.is_none_or(|t| now >= t);
                if !past_threshold || !retry_ready {
                    return Ok(());
                }
            }
        }

        match issuer.issue(domain).await {
            Ok(bundle) => {
                self.store_bundle(domain, bundle)?;
                tracing::info!(domain = %domain, "renewed TLS certificate");
                Ok(())
            }
            Err(err) => {
                let (failures, backoff) = self.record_renewal_failure(domain);
                tracing::warn!(
                    domain = %domain,
                    error = %err,
                    consecutive_failures = failures,
                    retry_in_secs = backoff.as_secs(),
                    "TLS certificate renewal failed; keeping existing certificate and backing off"
                );
                Err(err)
            }
        }
    }

    fn store_bundle(&self, domain: &str, bundle: CertBundle) -> Result<(), CertError> {
        let leaf = bundle
            .certified
            .cert
            .first()
            .ok_or_else(|| CertError::Acme("certificate chain is empty".into()))?;
        let validity = parse_cert_validity(leaf.as_ref())?;
        let renew_at = validity.renewal_time()?;

        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        state.entries.insert(
            domain.to_string(),
            DomainEntry {
                bundle,
                validity,
                renew_at,
                consecutive_failures: 0,
                next_retry_at: None,
            },
        );
        state.requested.remove(domain);
        Ok(())
    }

    fn record_renewal_failure(&self, domain: &str) -> (u32, Duration) {
        let now = self.clock.now();
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = state.entries.get_mut(domain) {
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            let backoff = retry_backoff_delay(entry.consecutive_failures);
            let delta = TimeDelta::from_std(backoff).unwrap_or_else(|_| TimeDelta::hours(1));
            entry.next_retry_at = Some(now + delta);
            (entry.consecutive_failures, backoff)
        } else {
            (1, INITIAL_RETRY_BACKOFF)
        }
    }

    /// Mark `domain` as having an async renewal in flight.
    ///
    /// Mirrors Go `beginAsyncRenewal` (`feature/acme/cert.go:213-222`).
    fn begin_async_renewal(&self, domain: &str) -> bool {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        state.renewing.insert(domain.to_string())
    }

    /// Clear the in-flight renewal marker for `domain`.
    ///
    /// Mirrors Go `endAsyncRenewal` (`feature/acme/cert.go:228-232`).
    fn end_async_renewal(&self, domain: &str) {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        state.renewing.remove(domain);
    }

    fn domain_lock(&self, domain: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.domain_locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            locks
                .entry(domain.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    fn unwatch(&self, domain: &str) {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = state.watched.get_mut(domain) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.watched.remove(domain);
            }
        }
    }
}

/// A [`ResolvesServerCert`] backed by [`CertCache`] for one MagicDNS domain.
///
/// Every TLS handshake resolves the latest cached [`CertifiedKey`] for `domain`, so a background
/// renewal takes effect immediately for new connections without restarting the listener (matching
/// Go `tsnet/tsnet.go:1515` `GetCertificate`). Dropping the last resolver for a domain stops
/// watching it in the background loop.
#[derive(Debug)]
pub struct DomainCertResolver {
    domain: String,
    cache: Arc<CertCache>,
}

impl ResolvesServerCert for DomainCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.cache.resolve_for_handshake(&self.domain)
    }
}

impl Drop for DomainCertResolver {
    fn drop(&mut self) {
        self.cache.unwatch(&self.domain);
    }
}

/// Handle to the background certificate renewal task spawned by [`CertCache::spawn_renewal_loop`].
///
/// Cancels the background task cleanly on [`cancel`](Self::cancel) or [`Drop`].
#[derive(Debug)]
pub struct CertRenewalHandle {
    cancelled: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl CertRenewalHandle {
    /// Signal the background renewal loop to stop.
    pub fn cancel(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.cancel_notify.notify_waiters();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for CertRenewalHandle {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio_rustls::{
        TlsConnector,
        rustls::{
            ClientConfig, DigitallySignedStruct, SignatureScheme,
            client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            crypto::ring::default_provider,
            pki_types::{CertificateDer, ServerName, UnixTime},
        },
    };

    use super::*;
    use crate::{cert::certified_key_from_pem, serve::tls_acceptor_with_resolver};

    #[derive(Debug)]
    struct FakeClock(RwLock<DateTime<Utc>>);

    impl FakeClock {
        fn new(t: DateTime<Utc>) -> Self {
            Self(RwLock::new(t))
        }

        fn advance(&self, delta: TimeDelta) {
            let mut guard = self.0.write().unwrap();
            *guard += delta;
        }
    }

    impl CertClock for FakeClock {
        fn now(&self) -> DateTime<Utc> {
            *self.0.read().unwrap()
        }
    }

    /// Generate a real self-signed ECDSA cert with an explicit `[not_before, not_after]` window
    /// and a distinct serial number so tests can verify which cert a handshake served.
    fn make_bundle(
        domain: &str,
        not_before: DateTime<Utc>,
        not_after: DateTime<Utc>,
        serial: u64,
    ) -> CertBundle {
        let mut params = rcgen::CertificateParams::new(vec![domain.to_string()]).unwrap();
        let epoch = rcgen::date_time_ymd(1970, 1, 1);
        params.not_before = epoch + Duration::from_secs(not_before.timestamp() as u64);
        params.not_after = epoch + Duration::from_secs(not_after.timestamp() as u64);
        params.serial_number = Some(rcgen::SerialNumber::from(serial));

        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_chain_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();
        let certified = Arc::new(
            certified_key_from_pem(cert_chain_pem.as_bytes(), key_pem.as_bytes()).unwrap(),
        );
        CertBundle {
            certified,
            cert_chain_pem,
            key_pem,
        }
    }

    struct FakeIssuer {
        clock: Arc<FakeClock>,
        lifetime: TimeDelta,
        calls: AtomicUsize,
        fail: AtomicBool,
        gate: Option<Arc<tokio::sync::Notify>>,
    }

    impl FakeIssuer {
        fn new(clock: Arc<FakeClock>, lifetime: TimeDelta) -> Self {
            Self {
                clock,
                lifetime,
                calls: AtomicUsize::new(0),
                fail: AtomicBool::new(false),
                gate: None,
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        fn set_fail(&self, fail: bool) {
            self.fail.store(fail, Ordering::SeqCst);
        }
    }

    impl CertIssuer for FakeIssuer {
        fn issue(
            &self,
            domain: &str,
        ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>> {
            let domain = domain.to_string();
            Box::pin(async move {
                let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                if let Some(gate) = &self.gate {
                    gate.notified().await;
                }
                if self.fail.load(Ordering::SeqCst) {
                    return Err(CertError::Acme(format!("simulated CA failure #{n}")));
                }
                let nb = self.clock.now();
                let na = nb + self.lifetime;
                Ok(make_bundle(&domain, nb, na, n as u64))
            })
        }
    }

    /// Test-only verifier that accepts any server cert so we can inspect the leaf DER received on
    /// an in-memory TLS handshake.
    #[derive(Debug)]
    struct AcceptAnyCert;

    impl ServerCertVerifier for AcceptAnyCert {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, tokio_rustls::rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// Perform one real TLS handshake over an in-memory `tokio::io::duplex` against `acceptor`
    /// and return the leaf certificate DER the server presented.
    async fn handshake_leaf_der(acceptor: &tokio_rustls::TlsAcceptor, domain: &str) -> Vec<u8> {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let server_name = ServerName::try_from(domain.to_string()).unwrap();

        let acceptor = acceptor.clone();
        let server_task = tokio::spawn(async move {
            let mut tls = acceptor.accept(server_io).await.unwrap();
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            tls.write_all(b"pong").await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let mut client_tls = connector.connect(server_name, client_io).await.unwrap();
        let leaf_der = client_tls
            .get_ref()
            .1
            .peer_certificates()
            .unwrap()
            .first()
            .unwrap()
            .as_ref()
            .to_vec();
        client_tls.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        client_tls.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        server_task.await.unwrap();
        leaf_der
    }

    #[test]
    fn parse_cert_validity_extracts_utc_and_generalized_time() {
        let utc_nb = Utc.with_ymd_and_hms(2026, 1, 15, 10, 30, 0).unwrap();
        let utc_na = utc_nb + TimeDelta::days(90);
        let utc_bundle = make_bundle("host.tail.ts.net", utc_nb, utc_na, 1);
        let parsed = parse_cert_validity(utc_bundle.certified.cert[0].as_ref()).unwrap();
        assert_eq!(parsed.not_before, utc_nb);
        assert_eq!(parsed.not_after, utc_na);

        // RFC 5280 §4.1.2.5: dates in 2050 and later are encoded as GeneralizedTime (0x18).
        let gen_nb = Utc.with_ymd_and_hms(2055, 6, 1, 0, 0, 0).unwrap();
        let gen_na = gen_nb + TimeDelta::days(90);
        let gen_bundle = make_bundle("host.tail.ts.net", gen_nb, gen_na, 2);
        let parsed_gen = parse_cert_validity(gen_bundle.certified.cert[0].as_ref()).unwrap();
        assert_eq!(parsed_gen.not_before, gen_nb);
        assert_eq!(parsed_gen.not_after, gen_na);
    }

    #[test]
    fn parse_asn1_time_rejects_hostile_input_without_panicking() {
        // UTCTime pivot (RFC 5280 §4.1.2.5.1): 49 -> 2049, 50 -> 1950.
        assert_eq!(
            parse_asn1_time(0x17, b"491231235959Z").unwrap(),
            Utc.with_ymd_and_hms(2049, 12, 31, 23, 59, 59).unwrap()
        );
        assert_eq!(
            parse_asn1_time(0x17, b"500101000000Z").unwrap(),
            Utc.with_ymd_and_hms(1950, 1, 1, 0, 0, 0).unwrap()
        );
        let bad: &[(u8, &[u8])] = &[
            // A multi-byte character puts the fixed offsets inside a char.
            (0x17, "2\u{e9}010100000Z".as_bytes()),
            (0x18, "202\u{e9}010100000Z".as_bytes()),
            // Signs `str::parse` would accept.
            (0x17, b"+60101000000Z"),
            (0x17, b"26-101000000Z"),
            // Wrong length, missing Z, fractional seconds, offsets, out-of-range fields.
            (0x17, b"2601010000Z"),
            (0x17, b"2601010000000"),
            (0x18, b"20260101000000.5Z"),
            (0x18, b"20260101000000+0100"),
            (0x17, b"261301000000Z"),
            (0x17, b"260101000060Z"),
            (0x17, b""),
            (0x02, b"260101000000Z"),
        ];
        for (tag, bytes) in bad {
            assert!(parse_asn1_time(*tag, bytes).is_err(), "{bytes:?}");
        }
    }

    #[test]
    fn parse_cert_validity_rejects_truncated_and_oversized_der() {
        let nb = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let bundle = make_bundle("host.tail.ts.net", nb, nb + TimeDelta::days(90), 1);
        let der = bundle.certified.cert[0].as_ref();
        // Every truncation is an error, never a panic.
        for len in 0..der.len() {
            assert!(parse_cert_validity(&der[..len]).is_err(), "len {len}");
        }
        // A length that claims more bytes than exist, and a five-byte length.
        assert!(parse_cert_validity(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00]).is_err());
        assert!(parse_cert_validity(&[0x30, 0x85, 0, 0, 0, 0, 1, 0]).is_err());
        assert!(parse_cert_validity(&[0x30, 0x80]).is_err());
    }

    /// A lookup without a listener (Go `CertPair`, `tnet cert`) that finds the certificate past
    /// 2/3 of its lifetime gets the old certificate back and starts one background renewal, as
    /// Go's `getCertPEMWithValidity` does (`feature/acme/cert.go:139-153`).
    #[tokio::test]
    async fn unwatched_lookup_past_threshold_renews_in_background() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let issuer = FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));

        let c1 = cache.get_or_issue(domain, None, &issuer).await.unwrap();
        assert_eq!(cache.next_wakeup_delay(), None);

        // Before the threshold a lookup asks for nothing.
        clock.advance(TimeDelta::days(60));
        cache.get_or_issue(domain, None, &issuer).await.unwrap();
        assert_eq!(cache.next_wakeup_delay(), None);

        clock.advance(TimeDelta::seconds(1));
        let c_old = cache.get_or_issue(domain, None, &issuer).await.unwrap();
        assert_eq!(c_old.cert_chain_pem, c1.cert_chain_pem);
        assert_eq!(issuer.calls(), 1);
        assert_eq!(cache.next_wakeup_delay(), Some(Duration::ZERO));

        let sweep = cache.renew_due_domains(&issuer).await;
        assert_eq!(sweep.len(), 1);
        assert!(sweep[0].1.is_ok());
        assert_eq!(issuer.calls(), 2);
        // The request is done: no timer is left for a domain nobody listens on.
        assert_eq!(cache.next_wakeup_delay(), None);
        let c2 = cache.get_or_issue(domain, None, &issuer).await.unwrap();
        assert_ne!(c2.cert_chain_pem, c1.cert_chain_pem);
    }

    #[test]
    fn renewal_threshold_matches_go_two_thirds_rule() {
        let nb = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let na = nb + TimeDelta::days(90);
        let v = CertValidity {
            not_before: nb,
            not_after: na,
        };
        let renew_at = v.renewal_time().unwrap();
        // 2/3 of 90 days = 60 days (Go feature/acme/cert.go:249).
        assert_eq!(renew_at, nb + TimeDelta::days(60));
        // Go checks `now.After(renewAt)` (strict inequality, feature/acme/cert.go:185,199).
        assert!(!v.should_renew_at(renew_at, None).unwrap());
        assert!(
            v.should_renew_at(renew_at + TimeDelta::seconds(1), None)
                .unwrap()
        );

        // Negative lifetime is rejected (Go feature/acme/cert.go:241-243).
        let bad = CertValidity {
            not_before: na,
            not_after: nb,
        };
        assert!(bad.renewal_time().is_err());
    }

    #[test]
    fn retry_backoff_caps_at_one_hour() {
        assert_eq!(retry_backoff_delay(0), Duration::ZERO);
        assert_eq!(retry_backoff_delay(1), Duration::from_secs(60));
        assert_eq!(retry_backoff_delay(2), Duration::from_secs(120));
        assert_eq!(retry_backoff_delay(3), Duration::from_secs(240));
        assert_eq!(retry_backoff_delay(4), Duration::from_secs(480));
        assert_eq!(retry_backoff_delay(5), Duration::from_secs(960));
        assert_eq!(retry_backoff_delay(6), Duration::from_secs(1920));
        assert_eq!(retry_backoff_delay(7), Duration::from_secs(3600));
        assert_eq!(retry_backoff_delay(20), Duration::from_secs(3600));
    }

    #[test]
    fn debug_redacts_private_key_pem() {
        let nb = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let bundle = make_bundle("host.tail.ts.net", nb, nb + TimeDelta::days(90), 1);
        let rendered = format!("{bundle:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("BEGIN PRIVATE KEY"));
        assert!(!rendered.contains(&bundle.key_pem));
    }

    #[tokio::test]
    async fn tls_acceptor_serves_renewed_cert_without_restarting_listener() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let issuer = FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));

        let initial = cache.get_or_issue(domain, None, &issuer).await.unwrap();
        assert_eq!(issuer.calls(), 1);
        let cert1_der = initial.certified.cert[0].as_ref().to_vec();

        // Build ONE acceptor backed by the dynamic resolver; never rebuild it.
        let resolver = cache.resolver_for(domain);
        let acceptor = tls_acceptor_with_resolver(resolver).unwrap();

        // Handshake 1 serves cert #1.
        assert_eq!(handshake_leaf_der(&acceptor, domain).await, cert1_der);

        // At day 59 (< 2/3 of 90 days): no renewal triggered.
        clock.advance(TimeDelta::days(59));
        let sweep = cache.renew_due_domains(&issuer).await;
        assert!(sweep.is_empty());
        assert_eq!(issuer.calls(), 1);
        assert_eq!(handshake_leaf_der(&acceptor, domain).await, cert1_der);

        // At day 60 + 1 s (> 2/3 of 90 days): background renewal issues cert #2.
        clock.advance(TimeDelta::days(1) + TimeDelta::seconds(1));
        let sweep = cache.renew_due_domains(&issuer).await;
        assert_eq!(sweep.len(), 1);
        assert!(sweep[0].1.is_ok());
        assert_eq!(issuer.calls(), 2);

        // Handshake on the SAME acceptor immediately serves cert #2 without restarting.
        let served_after = handshake_leaf_der(&acceptor, domain).await;
        assert_ne!(served_after, cert1_der);
    }

    #[tokio::test]
    async fn renewal_failure_keeps_old_cert_and_applies_exponential_backoff() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let issuer = FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));

        let initial = cache.get_or_issue(domain, None, &issuer).await.unwrap();
        let cert1_der = initial.certified.cert[0].as_ref().to_vec();
        let resolver = cache.resolver_for(domain);
        let acceptor = tls_acceptor_with_resolver(resolver).unwrap();

        // Cross the 2/3 lifetime threshold with a failing CA.
        clock.advance(TimeDelta::days(60) + TimeDelta::seconds(1));
        issuer.set_fail(true);

        // Failure #1: old cert stays served; backoff = 60 s.
        let res = cache.renew_due_domains(&issuer).await;
        assert_eq!(res.len(), 1);
        assert!(res[0].1.is_err());
        assert_eq!(issuer.calls(), 2);
        assert_eq!(cache.consecutive_failures(domain), 1);
        assert_eq!(cache.next_wakeup_delay(), Some(Duration::from_secs(60)));
        assert_eq!(handshake_leaf_der(&acceptor, domain).await, cert1_der);

        // During backoff (59 s later): no retry attempt.
        clock.advance(TimeDelta::seconds(59));
        assert!(cache.renew_due_domains(&issuer).await.is_empty());
        assert_eq!(issuer.calls(), 2);

        // At 60 s: retry #2 runs and fails; backoff doubles to 120 s.
        clock.advance(TimeDelta::seconds(1));
        let res = cache.renew_due_domains(&issuer).await;
        assert_eq!(res.len(), 1);
        assert!(res[0].1.is_err());
        assert_eq!(issuer.calls(), 3);
        assert_eq!(cache.consecutive_failures(domain), 2);
        assert_eq!(cache.next_wakeup_delay(), Some(Duration::from_secs(120)));
        assert_eq!(handshake_leaf_der(&acceptor, domain).await, cert1_der);

        // CA recovers; after 120 s retry succeeds, backoff resets, and new cert is served.
        issuer.set_fail(false);
        clock.advance(TimeDelta::seconds(120));
        let res = cache.renew_due_domains(&issuer).await;
        assert_eq!(res.len(), 1);
        assert!(res[0].1.is_ok());
        assert_eq!(issuer.calls(), 4);
        assert_eq!(cache.consecutive_failures(domain), 0);
        let cert2_der = handshake_leaf_der(&acceptor, domain).await;
        assert_ne!(cert2_der, cert1_der);
    }

    #[tokio::test]
    async fn min_validity_triggers_sync_renewal_only_when_below_threshold() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let issuer = FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));

        let c1 = cache.get_or_issue(domain, None, &issuer).await.unwrap();
        assert_eq!(issuer.calls(), 1);

        // 50 days elapsed -> 40 days remaining. Requesting min_validity = 30 days hits cache.
        clock.advance(TimeDelta::days(50));
        let c_cached = cache
            .get_or_issue(domain, Some(Duration::from_secs(30 * 86_400)), &issuer)
            .await
            .unwrap();
        assert_eq!(issuer.calls(), 1);
        assert_eq!(c_cached.cert_chain_pem, c1.cert_chain_pem);

        // Requesting min_validity = 45 days (> 40 days remaining) forces synchronous renewal.
        let c2 = cache
            .get_or_issue(domain, Some(Duration::from_secs(45 * 86_400)), &issuer)
            .await
            .unwrap();
        assert_eq!(issuer.calls(), 2);
        assert_ne!(c2.cert_chain_pem, c1.cert_chain_pem);
    }

    #[tokio::test]
    async fn concurrent_get_or_issue_deduplicates_singleflight() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let gate = Arc::new(tokio::sync::Notify::new());
        let issuer = Arc::new(FakeIssuer {
            clock: Arc::clone(&clock),
            lifetime: TimeDelta::days(90),
            calls: AtomicUsize::new(0),
            fail: AtomicBool::new(false),
            gate: Some(Arc::clone(&gate)),
        });
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));

        let c1 = Arc::clone(&cache);
        let i1 = Arc::clone(&issuer);
        let t1 = tokio::spawn(async move { c1.get_or_issue(domain, None, i1.as_ref()).await });

        let c2 = Arc::clone(&cache);
        let i2 = Arc::clone(&issuer);
        let t2 = tokio::spawn(async move { c2.get_or_issue(domain, None, i2.as_ref()).await });

        // Wait until the first caller enters the issuer, then release it.
        while issuer.calls() == 0 {
            tokio::task::yield_now().await;
        }
        gate.notify_waiters();

        let b1 = t1.await.unwrap().unwrap();
        let b2 = t2.await.unwrap().unwrap();
        assert_eq!(issuer.calls(), 1);
        assert_eq!(b1.cert_chain_pem, b2.cert_chain_pem);
    }

    #[tokio::test]
    async fn dropping_last_resolver_stops_watching_domain() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let issuer = FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));

        assert_eq!(cache.next_wakeup_delay(), None);
        cache.get_or_issue(domain, None, &issuer).await.unwrap();

        let r1 = cache.resolver_for(domain);
        let r2 = cache.resolver_for(domain);
        assert_eq!(cache.next_wakeup_delay(), Some(CERT_REFRESH_INTERVAL));

        drop(r1);
        assert_eq!(cache.next_wakeup_delay(), Some(CERT_REFRESH_INTERVAL));

        drop(r2);
        assert_eq!(cache.next_wakeup_delay(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn background_renewal_loop_renews_and_cancels_cleanly() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let issuer = Arc::new(FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90)));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));

        let initial = cache
            .get_or_issue(domain, None, issuer.as_ref())
            .await
            .unwrap();
        let cert1_der = initial.certified.cert[0].as_ref().to_vec();
        let resolver = cache.resolver_for(domain);
        let acceptor = tls_acceptor_with_resolver(resolver).unwrap();

        let mut handle = cache.spawn_renewal_loop(Arc::clone(&issuer) as Arc<dyn CertIssuer>);
        // Let the background loop finish its initial check at t=0 and park in `select!`.
        tokio::task::yield_now().await;
        assert_eq!(issuer.calls(), 1);

        // Advance fake wall clock past 2/3 lifetime and let a handshake wake the background loop.
        clock.advance(TimeDelta::days(60) + TimeDelta::seconds(1));
        assert_eq!(handshake_leaf_der(&acceptor, domain).await, cert1_der);

        // Yield until the background task completes the renewal (no real sleep).
        for _ in 0..32 {
            if issuer.calls() >= 2 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(issuer.calls(), 2);

        // Next handshake on the same acceptor serves the renewed cert.
        let cert2_der = handshake_leaf_der(&acceptor, domain).await;
        assert_ne!(cert2_der, cert1_der);

        handle.cancel();
    }
}

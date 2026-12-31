//! Per-domain TLS certificate cache, background renewal loop, and dynamic handshake resolver.
//!
//! Mirrors upstream Go's certificate caching and renewal behaviour:
//!
//! - **Renewal time**: the CA names a window for each certificate (ACME Renewal Information, ARI,
//!   [RFC 9773](https://www.rfc-editor.org/rfc/rfc9773.txt)), and the renewal is at a random time in
//!   it (Go `domainRenewalTimeByARI`, `feature/acme/cert.go:307-341`). Without an answer, it is when
//!   more than 2/3 of the lifetime has elapsed (`not_before + (not_after - not_before) * 2 / 3`), as in
//!   Go `domainRenewalTimeByExpiry` (`feature/acme/cert.go:234-252`). When an explicit `min_validity` is
//!   requested (e.g. `Device::cert_pair`), renew synchronously if `not_after - now < min_validity`
//!   (`feature/acme/cert.go:175-181`).
//! - **Asking the CA for that window**: only the background loop asks, so no handshake and no call
//!   waits for the answer. It asks as soon as it has a certificate, and again after the time that the CA
//!   names, between 1 hour and 1 day later (RFC 9773 section 4.3.2). So a node that runs for
//!   weeks hears of a revocation. Go asks once per certificate and process. The chosen place in the
//!   window stays the same for one certificate. After an error, the last good answer stays.
//! - **A limit for early renewals**: a time from the CA that is before 2/3 of the lifetime counts only
//!   when the certificate is 24 hours old, or 1/10 of its lifetime if that is shorter. Go has no such
//!   limit. The orders for these renewals have no rate limit at Let's Encrypt, so a CA that asks for the
//!   renewal of each new certificate would otherwise make the node order without end. The price is that
//!   a certificate that is revoked on its first day is replaced up to a day later.
//! - **A limit for late renewals**: a window can end at the same time as the certificate. The renewal is
//!   at least 24 hours before that end, or 1/10 of the lifetime if that is shorter, so there is time to
//!   try again after an error. Go has no such limit.
//! - **Background refresh**: a background task wakes at the earliest renewal or retry time (at
//!   most [`CERT_REFRESH_INTERVAL`] = 1 hour, matching Go `feature/acme/refresh.go:24`) only while
//!   at least one listener is watching a domain (no idle timer on nodes without TLS listeners,
//!   matching Go `feature/acme/refresh.go:33-35`).
//! - **Dynamic serving without restart**: [`DomainCertResolver`] implements
//!   [`ResolvesServerCert`] and reads the current [`CertifiedKey`] from [`CertCache`] on every TLS
//!   handshake (matching Go `tsnet/tsnet.go:1515` `GetCertificate`), so renewed certificates take
//!   effect immediately for new handshakes without restarting the listener.
//! - **Permission of the name**: control can withdraw a name at any time. [`CertIssuer::owns`] is
//!   asked before an order, again before its certificate is stored, and on every TLS handshake. Go asks
//!   on each request for a certificate (`resolveCertDomain`, `feature/acme/cert.go:103-106`), but not
//!   again before it stores one.
//! - **Failure retention and backoff**: if background renewal fails, the existing cached
//!   certificate stays in place and continues serving handshakes (`feature/acme/cert.go:147-152`),
//!   while retries back off exponentially from [`INITIAL_RETRY_BACKOFF`] (60 s) up to
//!   [`MAX_RETRY_BACKOFF`] (1 hour) so a failing CA or control plane cannot trigger a rate-limit
//!   storm.
//! - **A clock that is behind**: a certificate that is not valid yet by the clock of this host is used, with
//!   one warning. The CA dates each one by its own clock, so the clock of the host is wrong, and the
//!   peers check the dates with their clocks. Go orders a new one each time
//!   (`validCertPEM`, `feature/acme/certstore.go`).
//! - **Rate limits**: when the CA refuses an order with [`CertError::RateLimited`], the domain is left
//!   alone until the time that the CA named is over ([`INITIAL_RETRY_BACKOFF`] if it named none).
//!   Callers that need a new certificate get the same error with the time that is left, and the
//!   background loop waits too. Go has no such memory: there, each caller asks the CA again.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use chrono::{DateTime, TimeDelta, TimeZone as _, Utc};
use futures_util::stream::{self, StreamExt as _};
use tokio::{
    sync::{Notify, watch},
    task::JoinSet,
};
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

/// Maximum number of domains renewed concurrently by the background loop or a sweep.
pub const MAX_CONCURRENT_RENEWALS: usize = 4;

/// How long a background renewal attempt waits for the per-domain lock (5 minutes).
///
/// A synchronous issuance can hold the lock through a long ACME order, and a renewal slot parked
/// on that lock must not stall other domains. Issuance itself has no overall deadline here, as in
/// Go v1.106.8 (`issuanceTimeout` came later): each ACME request has its own timeout, polling stops
/// after a fixed number of tries, a request is sent again only a fixed number of times or for a fixed
/// time, and each `Retry-After` wait is capped.
pub const RENEWAL_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// How long one question for the renewal information of a certificate may take. Go gives it 5 seconds too
/// (`feature/acme/cert.go:307-341`).
const RENEWAL_INFO_TIMEOUT: Duration = Duration::from_secs(5);

/// The shortest and the longest wait before the CA is asked for the renewal information again. RFC 9773
/// section 4.3.2 leaves the limits to the client.
const RENEWAL_INFO_WAIT: (Duration, Duration) = (
    Duration::from_secs(60 * 60),
    Duration::from_secs(24 * 60 * 60),
);

/// The wait before the next question if the CA names none, and after [`RENEWAL_INFO_TRIES`] errors in a
/// row (RFC 9773 section 4.3.3).
const RENEWAL_INFO_PAUSE: Duration = Duration::from_secs(6 * 60 * 60);

/// How many errors in a row are followed by a short wait, [`retry_backoff_delay`].
const RENEWAL_INFO_TRIES: u32 = 3;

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

    /// A clock that nobody can set. It limits waits that would last too long after the wall clock
    /// was set back.
    fn monotonic(&self) -> Instant {
        Instant::now()
    }
}

/// Production [`CertClock`] backed by [`std::time::SystemTime::now`].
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

    /// 24 hours, or 1/10 of the lifetime if that is shorter. The CA cannot choose a renewal so near to the
    /// start or the end of the certificate. See the two limits in the module docs.
    fn margin(&self) -> TimeDelta {
        let tenth = self.not_after.signed_duration_since(self.not_before) / 10;
        tenth.min(TimeDelta::hours(24))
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
    let validity_body = tbs_fields(der)?.validity;
    let (nb_tag, nb_bytes, after_nb) = read_tlv(validity_body)?;
    let (na_tag, na_bytes, _) = read_tlv(after_nb)?;
    let not_before = parse_asn1_time(nb_tag, nb_bytes)?;
    let not_after = parse_asn1_time(na_tag, na_bytes)?;
    Ok(CertValidity {
        not_before,
        not_after,
    })
}

/// The parts of a certificate that are used here.
#[cfg_attr(not(feature = "acme"), expect(dead_code, reason = "only for the ID"))]
struct TbsFields<'a> {
    /// The value of `serialNumber`.
    serial: &'a [u8],
    /// The value of `validity`.
    validity: &'a [u8],
    /// What comes after `validity`.
    rest: &'a [u8],
}

/// Walk the DER of a certificate up to its `validity`.
fn tbs_fields(der: &[u8]) -> Result<TbsFields<'_>, CertError> {
    /// The value of the element at the start of `input`, which must have `tag`, and what follows it.
    fn field<'a>(input: &'a [u8], tag: u8, what: &str) -> Result<(&'a [u8], &'a [u8]), CertError> {
        match read_tlv(input)? {
            (found, value, rest) if found == tag => Ok((value, rest)),
            _ => Err(CertError::Acme(format!(
                "invalid X.509 certificate: {what}"
            ))),
        }
    }
    let (cert, _) = field(der, 0x30, "outer element is not SEQUENCE")?;
    let (mut rest, _) = field(cert, 0x30, "TBSCertificate is not SEQUENCE")?;
    // Optional explicit [0] version (tag 0xA0).
    let (tag, _, after) = read_tlv(rest)?;
    if tag == 0xA0 {
        rest = after;
    }
    let (serial, rest) = field(rest, 0x02, "serialNumber is not INTEGER")?;
    let (_, rest) = field(rest, 0x30, "signature is not SEQUENCE")?;
    let (_, rest) = field(rest, 0x30, "issuer is not SEQUENCE")?;
    let (validity, rest) = field(rest, 0x30, "validity is not SEQUENCE")?;
    Ok(TbsFields {
        serial,
        validity,
        rest,
    })
}

/// The ID of the certificate `der` for ACME Renewal Information: the key ID of its issuer and its serial
/// number, each in base64url, with a dot between (RFC 9773 section 4.1). `None` if the certificate does not
/// name the key of its issuer.
///
/// The serial number has all bytes of its DER value, as the RFC says. Go drops a zero byte at the start.
#[cfg(feature = "acme")]
pub fn cert_renewal_id(der: &[u8]) -> Option<String> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    /// `id-ce-authorityKeyIdentifier`, 2.5.29.35.
    const AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1D, 0x23];

    let fields = tbs_fields(der).ok()?;
    // subject, subjectPublicKeyInfo, the optional unique IDs [1] and [2], and extensions [3].
    let mut rest = fields.rest;
    let mut extensions = loop {
        let (tag, value, after) = read_tlv(rest).ok()?;
        if tag == 0xA3 {
            break read_tlv(value).ok()?.1;
        }
        rest = after;
    };
    while !extensions.is_empty() {
        let (_, extension, after) = read_tlv(extensions).ok()?;
        extensions = after;
        let (_, oid, value) = read_tlv(extension).ok()?;
        if oid != AUTHORITY_KEY_ID {
            continue;
        }
        // `critical` can come before the OCTET STRING.
        let (mut tag, mut value, after) = read_tlv(value).ok()?;
        if tag == 0x01 {
            (tag, value, _) = read_tlv(after).ok()?;
        }
        if tag != 0x04 {
            return None;
        }
        let (_, authority, _) = read_tlv(value).ok()?;
        let (tag, key_id, _) = read_tlv(authority).ok()?;
        if tag != 0x80 || key_id.is_empty() {
            return None;
        }
        let encode = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        return Some(format!("{}.{}", encode(key_id), encode(fields.serial)));
    }
    None
}

/// Without the ACME engine there is no CA to ask.
#[cfg(not(feature = "acme"))]
fn cert_renewal_id(_: &[u8]) -> Option<String> {
    None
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

/// When the CA wants a certificate to be renewed (RFC 9773 section 4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewalInfo {
    /// The start of the window in which to renew. A window in the past means now.
    pub start: DateTime<Utc>,
    /// The end of the window.
    pub end: DateTime<Utc>,
    /// A page that can tell the operator why the window is what it is.
    pub explanation_url: Option<String>,
    /// When to ask again.
    pub retry_after: Option<Duration>,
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

    /// Like [`issue`](Self::issue), for a domain whose certificate has not expired. `replaces` is the ID of
    /// that certificate (`cert_renewal_id`), so that the CA can count the order as a renewal. The default
    /// is an order without it.
    fn renew(
        &self,
        domain: &str,
        replaces: &str,
    ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>> {
        let _ = replaces;
        self.issue(domain)
    }

    /// Ask the CA when to renew the certificate with the ID `cert_id`. `None` if the CA does not say,
    /// which is the default. The cache gives up after 5 seconds.
    fn renewal_info(
        &self,
        cert_id: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<RenewalInfo>, CertError>> + Send + '_>> {
        let _ = cert_id;
        Box::pin(async { Ok(None) })
    }

    /// Whether the node of this issuer may hold a certificate for `domain` now. The answer can change,
    /// and it is asked for on every TLS handshake, so it must not block. A renewal loop renews only the
    /// domains its issuer owns, so two runtimes that share one [`CertCache`] each renew their own
    /// domains with their own keys. Go keeps one certificate store per backend, so the question never
    /// arises there (`feature/acme/cert.go`). The default owns every domain.
    fn owns(&self, domain: &str) -> bool {
        let _ = domain;
        true
    }
}

/// Read-only status of a domain in [`CertCache`], used by c2n `GET /tls-cert-status`
/// (`feature/acme/c2n.go:49-83`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CachedCertStatus {
    /// No certificate has been cached for this domain.
    Missing,
    /// A certificate is cached, but `now > not_after`.
    Expired,
    /// A certificate is cached, but `now < not_before`.
    NotYetValid,
    /// A certificate is cached and currently valid (`not_before <= now <= not_after`).
    Valid {
        /// Leaf certificate `notBefore` (UTC).
        not_before: DateTime<Utc>,
        /// Leaf certificate `notAfter` (UTC).
        not_after: DateTime<Utc>,
    },
}

/// A wait that began at a known moment. It is over when either clock says so. The monotonic clock ends
/// it on time if the wall clock is set back. The wall clock ends it if the host slept, as the
/// monotonic clock can stop then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Hold {
    /// `None` if the time is past the range of [`DateTime`].
    until: Option<DateTime<Utc>>,
    /// `None` if the time is past the range of [`Instant`].
    until_monotonic: Option<Instant>,
}

impl Hold {
    fn new(clock: &dyn CertClock, wait: Duration) -> Self {
        Self {
            until: TimeDelta::from_std(wait)
                .ok()
                .and_then(|wait| clock.now().checked_add_signed(wait)),
            until_monotonic: clock.monotonic().checked_add(wait),
        }
    }

    /// How long it still lasts, zero when it is over.
    fn left(&self, clock: &dyn CertClock) -> Duration {
        let wall = self.until.map_or(Duration::MAX, |until| {
            (until - clock.now()).to_std().unwrap_or_default()
        });
        let monotonic = self.until_monotonic.map_or(Duration::MAX, |until| {
            until.saturating_duration_since(clock.monotonic())
        });
        wall.min(monotonic)
    }
}

/// Where a certificate that goes into the cache comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// [`CertCache::insert`].
    Inserted,
    /// A new order.
    Ordered,
    /// The folder of the cache.
    #[cfg(feature = "acme")]
    Stored,
}

/// Per-domain retry backoff state, stored independently of cached certificates so a watched domain
/// whose first issuance fails still backs off.
#[derive(Debug, Clone, Copy)]
struct RetryState {
    consecutive_failures: u32,
    backoff: Hold,
}

/// A rate limit of the CA for one domain.
struct RateLimit {
    hold: Hold,
    detail: String,
}

/// What is known about the time at which the CA wants a certificate renewed.
struct Advice {
    /// The ID of the certificate at the CA.
    cert_id: String,
    /// Where in the window the renewal is, from 0 to 1. It stays the same for one certificate, so a new
    /// answer with the same window moves nothing.
    place: f64,
    /// The wait before the next question. `None` before the first one.
    wait: Option<Hold>,
    /// Errors since the last good answer.
    failures: u32,
}

impl Advice {
    /// `None` if the CA cannot be asked about this certificate.
    fn new(leaf: &[u8]) -> Option<Self> {
        Some(Self {
            cert_id: cert_renewal_id(leaf)?,
            place: rand::random(),
            wait: None,
            failures: 0,
        })
    }

    /// The time in the window of `info`, or `None` if the window is of no use: it is empty or reversed (RFC
    /// 9773 section 4.2), or ends after the certificate.
    fn time_in(&self, info: &RenewalInfo, validity: &CertValidity) -> Option<DateTime<Utc>> {
        if info.end <= info.start || info.end > validity.not_after {
            return None;
        }
        let length = (info.end - info.start).num_milliseconds();
        let offset = TimeDelta::try_milliseconds((length as f64 * self.place) as i64)?;
        info.start.checked_add_signed(offset)
    }
}

struct DomainEntry {
    bundle: CertBundle,
    validity: CertValidity,
    /// From the CA, or else 2/3 of the lifetime.
    renew_at: DateTime<Utc>,
    /// `None` if the CA cannot be asked about this certificate.
    advice: Option<Advice>,
    /// Monotonic generation bumped on every replacement so a lookup that saw an older entry cannot
    /// re-queue renewal after the entry was already replaced.
    generation: u64,
}

impl DomainEntry {
    /// Whether it is time to renew it.
    fn is_due(&self, now: DateTime<Utc>) -> bool {
        self.validity.is_expired_at(now) || now > self.renew_at
    }

    /// How long until the CA is asked for the renewal time, zero if now. `None` if it is not asked. A
    /// certificate that is due needs no answer, and one that has expired must not be asked for (RFC
    /// 9773 section 4.3).
    fn ask_in(&self, clock: &dyn CertClock) -> Option<Duration> {
        let advice = self.advice.as_ref().filter(|_| !self.is_due(clock.now()))?;
        Some(advice.wait.map_or(Duration::ZERO, |wait| wait.left(clock)))
    }
}

#[derive(Default)]
struct CacheState {
    entries: BTreeMap<String, DomainEntry>,
    /// Exponential retry backoff state per domain, independent of `entries`.
    retries: BTreeMap<String, RetryState>,
    /// Rate limits of the CA per domain. No order starts for the domain while one is active.
    rate_limits: BTreeMap<String, RateLimit>,
    /// Domains currently running an async renewal (Go `e.renewingCertDomains`,
    /// `feature/acme/cert.go:213-232`).
    renewing: BTreeSet<String>,
    /// Active watcher refcounts per domain (one per live [`DomainCertResolver`]).
    watched: BTreeMap<String, usize>,
    /// Domains a lookup found past their renewal time with no listener watching them, so the
    /// background loop renews them once (Go starts an async renewal on any such lookup,
    /// `feature/acme/cert.go:139-153`). Cleared when a new certificate is stored.
    requested: BTreeSet<String>,
    /// Domains without a listener that a lookup found while it was time to ask the CA when to renew
    /// them. The background loop asks once.
    lookups: BTreeSet<String>,
    /// Monotonic counter for [`DomainEntry::generation`].
    next_generation: u64,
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

    /// Domains for which the background loop asks the CA when to renew them.
    fn asking(&self) -> impl Iterator<Item = &String> {
        self.tracked().chain(self.lookups.iter())
    }

    /// How long no renewal of `domain` may start, zero if one may start now.
    fn held(&self, domain: &str, clock: &dyn CertClock) -> Duration {
        let backoff = self.retries.get(domain).map(|r| r.backoff.left(clock));
        let limit = self.rate_limits.get(domain).map(|l| l.hold.left(clock));
        backoff.max(limit).unwrap_or_default()
    }
}

/// The held lock of a domain. Work that goes on without its caller keeps a copy.
pub(crate) type DomainGuard = Arc<tokio::sync::OwnedMutexGuard<()>>;

/// Normalize a domain key by trimming any trailing dot (RFC 6066 §3 / Go `feature/acme/cert.go:97`)
/// and lowercasing ASCII, since DNS names are case-insensitive. Cache, watcher, retry and lock keys
/// all use this form, so case-only variants share one entry.
fn normalize_domain(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

/// Per-domain TLS certificate cache with Go-parity renewal scheduling and dynamic handshake
/// resolution.
pub struct CertCache {
    clock: Arc<dyn CertClock>,
    state: RwLock<CacheState>,
    /// Per-domain async locks to deduplicate concurrent issuances (Go `e.lockDomain`,
    /// `feature/acme/cert.go:347-349`).
    domain_locks: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Wakes every background renewal loop when a domain is registered or a handshake observes a
    /// certificate past its renewal threshold. A version counter rather than a `Notify`: several
    /// loops (one per node) can share one cache and each renews only its own domains, so a wake
    /// must reach all of them. Each loop subscribes before it starts, so no wake is lost.
    wake: watch::Sender<u64>,
    /// Maximum number of concurrent background renewals.
    max_concurrent_renewals: usize,
    /// How long a background renewal attempt waits for the per-domain lock.
    renewal_timeout: Duration,
    /// Where certificates and the ACME account key stay after a restart, if anywhere.
    #[cfg(feature = "acme")]
    store: Option<Arc<crate::cert_store::CertStore>>,
    /// The ACME account key (PKCS#8 DER) of a cache without a store, made for its first order.
    #[cfg(feature = "acme")]
    account: tokio::sync::Mutex<Option<zeroize::Zeroizing<Vec<u8>>>>,
    /// Whether the log has said that a certificate of this cache does not survive a restart.
    #[cfg(feature = "acme")]
    warned_no_store: AtomicBool,
    /// Whether the log has said that the clock of this host is behind.
    warned_clock: AtomicBool,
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
            .field("max_concurrent_renewals", &self.max_concurrent_renewals)
            .field("renewal_timeout", &self.renewal_timeout)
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
            wake: watch::Sender::new(0),
            max_concurrent_renewals: MAX_CONCURRENT_RENEWALS,
            renewal_timeout: RENEWAL_ATTEMPT_TIMEOUT,
            #[cfg(feature = "acme")]
            store: None,
            #[cfg(feature = "acme")]
            account: tokio::sync::Mutex::new(None),
            #[cfg(feature = "acme")]
            warned_no_store: AtomicBool::new(false),
            warned_clock: AtomicBool::new(false),
        }
    }

    /// Keep the certificates and the ACME account key in `dir` too, so that a restart orders no new
    /// certificate. [`Config::cert_dir`](crate::Config::cert_dir) tells what is in the folder. Nothing is
    /// read before the first certificate is needed, and nothing is made before the first order.
    ///
    /// Two caches of one process with the same folder place one order for a name. Two processes can each
    /// place one if they start at the same time.
    #[cfg(feature = "acme")]
    pub fn with_dir(mut self, dir: &std::path::Path) -> Self {
        self.store = Some(crate::cert_store::CertStore::open(dir));
        self
    }

    /// The ACME account key of this cache, a new one at the first call. It stays in the folder of
    /// [`with_dir`](Self::with_dir), or in memory without one.
    ///
    /// An error means that the folder cannot be used. No order must follow then: the node could not
    /// store the certificate, and each start would use up a part of the limits of the CA.
    #[cfg(feature = "acme")]
    pub async fn account_key(&self) -> Result<crate::acme::AcmeAccountKey, CertError> {
        if let Some(store) = &self.store {
            return store.account_key().await;
        }
        let mut account = self.account.lock().await;
        if let Some(der) = account.as_ref() {
            return crate::acme::AcmeAccountKey::from_pkcs8(der);
        }
        let (key, der) = crate::acme::AcmeAccountKey::generate()?;
        *account = Some(zeroize::Zeroizing::new(der));
        Ok(key)
    }

    /// Override the maximum number of concurrent background renewals (clamped to at least 1).
    pub fn with_max_concurrent_renewals(mut self, max: usize) -> Self {
        self.max_concurrent_renewals = max.max(1);
        self
    }

    /// Override how long a background renewal attempt waits for the per-domain lock (see
    /// `RENEWAL_ATTEMPT_TIMEOUT`). Issuance after the lock is taken is not bounded by it.
    pub fn with_renewal_timeout(mut self, timeout: Duration) -> Self {
        self.renewal_timeout = timeout;
        self
    }

    /// Read-only status of the cached certificate for `domain` at the current clock time.
    ///
    /// Never contacts the CA or triggers issuance (mirrors Go `certStatus`,
    /// `feature/acme/c2n.go:49-83`).
    pub fn status(&self, domain: &str) -> CachedCertStatus {
        let domain = &normalize_domain(domain);
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = state.entries.get(domain) else {
            return CachedCertStatus::Missing;
        };
        // Sample the clock after reading the entry, so a certificate installed just before the
        // read is judged at a time no earlier than its install.
        let now = self.clock.now();
        if entry.validity.is_expired_at(now) {
            CachedCertStatus::Expired
        } else if now < entry.validity.not_before {
            CachedCertStatus::NotYetValid
        } else {
            CachedCertStatus::Valid {
                not_before: entry.validity.not_before,
                not_after: entry.validity.not_after,
            }
        }
    }

    /// What is cached for `domain`, in Go's `tailcfg.C2NTLSCertInfo` shape: the answer of LocalAPI
    /// `cert-status` (`ipn/localapi/cert.go:29-46`) and c2n `/tls-cert-status`. Like
    /// [`status`](Self::status) it never contacts the CA; an invalid-looking domain is reported
    /// in [`TlsCertInfo::error`](crate::TlsCertInfo::error), as Go's `certStatus` reports it
    /// (`feature/acme/c2n.go:49-83`).
    #[cfg(feature = "acme")]
    pub fn cert_info(&self, domain: &str) -> crate::TlsCertInfo {
        crate::tokio::tls_cert_info(Some(self), domain.as_bytes())
    }

    /// Return a cached valid certificate for `domain`, or issue a fresh one via `issuer`.
    ///
    /// Mirrors Go `getCertPEMWithValidity` (`feature/acme/cert.go:82-169`):
    /// - Rejects non-tailnet names before touching the cache or issuer, and a name `issuer` does
    ///   not [own](CertIssuer::owns) with [`CertError::NotCertDomain`] (Go `resolveCertDomain`
    ///   runs before the store is read, `feature/acme/cert.go:82-100`).
    /// - When a valid cached certificate exists and does not need renewal, returns it without
    ///   calling `issuer`.
    /// - When `min_validity` is `None` (or zero) and the cached certificate is past its 2/3
    ///   renewal threshold, wakes the background renewal loop and returns the still-valid cached
    ///   certificate immediately (`feature/acme/cert.go:139-153`).
    /// - When `min_validity` is non-zero and remaining validity is less than `min_validity`, or
    ///   when no valid unexpired certificate is cached, renews synchronously under the per-domain
    ///   lock (`feature/acme/cert.go:154-168`, `:347-363`).
    /// - After the CA refused `domain` because of a rate limit, does not call `issuer` until it is
    ///   over. A call that needs a new certificate returns [`CertError::RateLimited`] with the time
    ///   that is left. A cached certificate that is good enough for the call is still returned.
    pub async fn get_or_issue(
        &self,
        domain: &str,
        min_validity: Option<Duration>,
        issuer: &dyn CertIssuer,
    ) -> Result<CertBundle, CertError> {
        let domain = &normalize_domain(domain);
        if !is_tailnet_name(domain) {
            return Err(CertError::NotTailnetName(domain.to_string()));
        }
        if !issuer.owns(domain) {
            return Err(CertError::NotCertDomain(domain.to_string()));
        }

        if let Some(bundle) = self.usable(domain, min_validity)? {
            return Ok(bundle);
        }

        // Acquire the per-domain lock and re-check in case another concurrent caller just issued
        // or renewed the certificate (Go `feature/acme/cert.go:347-363`).
        let lock = self.domain_lock(domain);
        let guard: DomainGuard = Arc::new(lock.lock_owned().await);

        // Ownership can change while the lock is awaited (control revokes a capability): check it
        // again before the cache too, which another caller may have filled meanwhile.
        if !issuer.owns(domain) {
            return Err(CertError::NotCertDomain(domain.to_string()));
        }
        if let Some(bundle) = self.usable(domain, min_validity)? {
            return Ok(bundle);
        }

        // Another node or an earlier run can have a certificate that this one does not know yet.
        let loaded = self.load_stored(domain).await?;
        // Control can withdraw the name while the file is read.
        if !issuer.owns(domain) {
            return Err(CertError::NotCertDomain(domain.to_string()));
        }
        if loaded && let Some(bundle) = self.usable(domain, min_validity)? {
            return Ok(bundle);
        }

        self.check_rate_limit(domain)?;
        let bundle = self.issue(domain, issuer, &guard).await?;
        // An order takes a while. Control can withdraw the name before it ends.
        if !issuer.owns(domain) {
            return Err(CertError::NotCertDomain(domain.to_string()));
        }
        self.store_bundle(domain, bundle.clone(), Origin::Ordered)?;
        Ok(bundle)
    }

    /// The cached certificate of `domain`, if it is good enough for a call. The background loop gets what
    /// there is to do for it.
    fn usable(
        &self,
        domain: &str,
        min_validity: Option<Duration>,
    ) -> Result<Option<CertBundle>, CertError> {
        let Some((bundle, renewal_gen)) =
            self.lookup_usable(domain, self.clock.now(), min_validity)?
        else {
            return Ok(None);
        };
        if let Some(generation) = renewal_gen {
            self.request_renewal_if_generation(domain, generation);
        }
        self.request_question(domain);
        Ok(Some(bundle))
    }

    /// Let the background loop ask the CA once when to renew `domain`, if it is time for that and no
    /// listener makes the loop do so anyway.
    fn request_question(&self, domain: &str) {
        let needed = |state: &CacheState| {
            !state.watched.contains_key(domain)
                && state
                    .entries
                    .get(domain)
                    .is_some_and(|e| e.ask_in(&*self.clock) == Some(Duration::ZERO))
        };
        if !needed(&self.state.read().unwrap_or_else(|e| e.into_inner())) {
            return;
        }
        self.state
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .lookups
            .insert(domain.to_string());
        self.wake_loops();
    }

    /// Take the domains for which it is time to ask the CA, each with the generation and the ID of its
    /// certificate. Each counts as an error until its answer is there, so nobody asks twice.
    fn take_questions(&self, owns: &dyn Fn(&str) -> bool) -> Vec<(String, u64, String)> {
        let domains: BTreeSet<_> = {
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            let due = |d: &str| {
                state.lookups.contains(d)
                    || state
                        .entries
                        .get(d)
                        .is_some_and(|e| e.ask_in(&*self.clock) == Some(Duration::ZERO))
            };
            state
                .asking()
                .filter(|d| due(d) && owns(d))
                .cloned()
                .collect()
        };
        if domains.is_empty() {
            return Vec::new();
        }
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        let mut questions = Vec::new();
        for domain in domains {
            state.lookups.remove(&domain);
            if state.renewing.contains(&domain) {
                continue;
            }
            let Some(entry) = state.entries.get_mut(&domain) else {
                continue;
            };
            if entry.ask_in(&*self.clock) != Some(Duration::ZERO) {
                continue;
            }
            let generation = entry.generation;
            if let Some(advice) = &mut entry.advice {
                advice.failures = advice.failures.saturating_add(1);
                let wait = if advice.failures <= RENEWAL_INFO_TRIES {
                    retry_backoff_delay(advice.failures)
                } else {
                    RENEWAL_INFO_PAUSE
                };
                advice.wait = Some(Hold::new(&*self.clock, wait));
                questions.push((domain, generation, advice.cert_id.clone()));
            }
        }
        questions
    }

    /// Ask the CA when to renew the certificate `cert_id` of `domain`, and keep the answer if that one is
    /// still cached.
    async fn ask_renewal_time(
        &self,
        (domain, generation, cert_id): (String, u64, String),
        issuer: &dyn CertIssuer,
    ) {
        let question = issuer.renewal_info(&cert_id);
        let answer = match tokio::time::timeout(RENEWAL_INFO_TIMEOUT, question).await {
            Ok(answer) => answer,
            Err(_) => Err(CertError::Acme("the CA did not answer in time".into())),
        };
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        let entry = state.entries.get_mut(&domain);
        let Some(entry) = entry.filter(|e| e.generation == generation) else {
            return;
        };
        let Some(advice) = &mut entry.advice else {
            return;
        };
        let clamp = |wait: Duration| wait.clamp(RENEWAL_INFO_WAIT.0, RENEWAL_INFO_WAIT.1);
        let info = match answer {
            Ok(Some(info)) => info,
            Ok(None) => {
                advice.failures = 0;
                advice.wait = Some(Hold::new(&*self.clock, RENEWAL_INFO_WAIT.1));
                return;
            }
            Err(err) => {
                // The wait after an error is set already. A CA that is too busy can ask for a longer one.
                if let CertError::RateLimited {
                    retry_after: Some(wait),
                    ..
                } = err
                    && advice
                        .wait
                        .is_some_and(|w| w.left(&*self.clock) < clamp(wait))
                {
                    advice.wait = Some(Hold::new(&*self.clock, clamp(wait)));
                }
                tracing::debug!(domain, error = %err, "the CA did not say when to renew a TLS certificate");
                return;
            }
        };
        let (Some(time), Ok(by_age)) = (
            advice.time_in(&info, &entry.validity),
            entry.validity.renewal_time(),
        ) else {
            tracing::debug!(
                domain,
                "the CA named a time to renew a TLS certificate that is of no use"
            );
            return;
        };
        advice.failures = 0;
        let wait = info.retry_after.unwrap_or(RENEWAL_INFO_PAUSE);
        advice.wait = Some(Hold::new(&*self.clock, clamp(wait)));
        // `by_age` exists, so the lifetime is not negative and the limits are in order.
        let (validity, margin) = (entry.validity, entry.validity.margin());
        let renew_at = time.clamp(validity.not_before + margin, validity.not_after - margin);
        if renew_at < entry.renew_at.min(by_age) {
            tracing::info!(
                domain,
                %renew_at,
                explanation = explanation(&info).as_deref(),
                "the CA asks for an earlier renewal of the TLS certificate"
            );
        }
        entry.renew_at = renew_at;
    }

    /// Call `issuer` for `domain`, and remember a rate limit that it reports. The caller holds the
    /// lock of the domain, so whoever waits for it sees the limit.
    async fn issue(
        &self,
        domain: &str,
        issuer: &dyn CertIssuer,
        guard: &DomainGuard,
    ) -> Result<CertBundle, CertError> {
        // Both callers checked that an earlier limit is over. Without this, a wall clock that is set
        // back could make it active again.
        self.state
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .rate_limits
            .remove(domain);
        // The CA counts the order as a renewal if it names the old certificate. Go does not name one that
        // has expired either (`feature/acme/cert.go:395-420`).
        let replaces = {
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            let now = self.clock.now();
            let entry = state.entries.get(domain);
            entry
                .filter(|e| !e.validity.is_expired_at(now))
                .and_then(|e| Some(e.advice.as_ref()?.cert_id.clone()))
        };
        let result = match &replaces {
            Some(replaces) => issuer.renew(domain, replaces).await,
            None => issuer.issue(domain).await,
        };
        #[cfg(feature = "acme")]
        if self.store.is_none()
            // There was no order: control has not answered yet.
            && !matches!(result, Err(CertError::NoNetmap))
            && !self.warned_no_store.swap(true, Ordering::Relaxed)
        {
            tracing::warn!(
                "no folder for certificates is set, so each new start orders a new one; Let's Encrypt \
                 gives 5 per 7 days for the same names"
            );
        }
        // Whatever happens to it next: the order counts for the limits of the CA.
        #[cfg(feature = "acme")]
        if let (Ok(bundle), Some(store)) = (&result, &self.store)
            && let Err(e) = store.save(domain, bundle, guard).await
        {
            tracing::warn!(
                domain = %domain,
                error = %e,
                "cannot store the new TLS certificate; it is used until this node stops"
            );
        }
        #[cfg(not(feature = "acme"))]
        let _ = guard;
        if let Err(CertError::RateLimited {
            retry_after,
            detail,
        }) = &result
        {
            let wait = retry_after.unwrap_or(INITIAL_RETRY_BACKOFF);
            let limit = RateLimit {
                hold: Hold::new(&*self.clock, wait),
                detail: detail.clone(),
            };
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            state.rate_limits.insert(domain.to_string(), limit);
        }
        result
    }

    /// Take the stored certificate of `domain` into the cache if it is newer than the one there, and
    /// report whether it was. The caller holds the lock of the domain and is about to order.
    ///
    /// An error means that no order may follow, because the file cannot be read.
    async fn load_stored(&self, domain: &str) -> Result<bool, CertError> {
        #[cfg(feature = "acme")]
        if let Some(store) = &self.store {
            use crate::cert_store::Stored;

            match store.load(domain, self.clock.now()).await? {
                Stored::Missing => {}
                Stored::Unusable(why) => tracing::warn!(
                    domain = %domain,
                    why,
                    "the stored TLS certificate cannot be used"
                ),
                Stored::Usable(bundle) => {
                    let leaf = &bundle.certified.cert[0];
                    let not_after = parse_cert_validity(leaf.as_ref())?.not_after;
                    let newer = {
                        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
                        let entry = state.entries.get(domain);
                        entry.is_none_or(|entry| entry.validity.not_after < not_after)
                    };
                    if newer {
                        self.store_bundle(domain, bundle, Origin::Stored)?;
                    }
                    return Ok(newer);
                }
            }
        }
        let _ = domain;
        Ok(false)
    }

    /// The rate limit of the CA for `domain` as an error, if it is still active.
    fn check_rate_limit(&self, domain: &str) -> Result<(), CertError> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let Some(limit) = state.rate_limits.get(domain) else {
            return Ok(());
        };
        let left = limit.hold.left(&*self.clock);
        if left.is_zero() {
            return Ok(());
        }
        Err(CertError::RateLimited {
            retry_after: Some(left),
            detail: limit.detail.clone(),
        })
    }

    /// Ask the background loop to renew `domain` if the cached entry is still at `expected_gen`.
    ///
    /// Checking the generation under the write lock prevents a lookup that observed a stale
    /// certificate from re-queuing renewal after a concurrent background renewal already replaced
    /// it. Recording demand even during backoff or while an attempt is in flight ensures the demand
    /// survives if the last listener closes or the in-flight attempt fails.
    fn request_renewal_if_generation(&self, domain: &str, expected_gen: u64) {
        let inserted = {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            if state
                .entries
                .get(domain)
                .is_some_and(|e| e.generation == expected_gen)
            {
                state.requested.insert(domain.to_string());
                true
            } else {
                false
            }
        };
        if inserted {
            self.wake_loops();
        }
    }

    /// Create a dynamic [`DomainCertResolver`] for `domain` that reads the latest certificate from
    /// this cache on every TLS handshake and registers `domain` for background renewal while the
    /// resolver is alive.
    ///
    /// A handshake gets no certificate while `issuer` does not [own](CertIssuer::owns) `domain`.
    ///
    /// Rejects non-tailnet names with [`CertError::NotTailnetName`] before registering a watcher.
    pub fn resolver_for(
        self: &Arc<Self>,
        domain: &str,
        issuer: Arc<dyn CertIssuer>,
    ) -> Result<Arc<DomainCertResolver>, CertError> {
        let domain = &normalize_domain(domain);
        if !is_tailnet_name(domain) {
            return Err(CertError::NotTailnetName(domain.to_string()));
        }
        let domain = domain.to_string();
        {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            *state.watched.entry(domain.clone()).or_insert(0) += 1;
        }
        self.wake_loops();
        Ok(Arc::new(DomainCertResolver {
            domain,
            cache: Arc::clone(self),
            issuer,
        }))
    }

    /// Run one renewal sweep over all watched or requested domains that are due for renewal at the
    /// current clock time and not in retry backoff, and that `issuer` [owns](CertIssuer::owns).
    ///
    /// Renewals run concurrently up to `max_concurrent_renewals`, and a wait for another caller's
    /// per-domain lock gives up after `renewal_timeout`, so a slow issuance cannot block other
    /// domains.
    ///
    /// On success, atomically replaces the cached certificate and resets retry backoff.
    /// On failure, **keeps the existing cached certificate intact**, increments the failure count,
    /// and schedules exponential retry backoff via [`retry_backoff_delay`].
    pub async fn renew_due_domains(
        &self,
        issuer: &dyn CertIssuer,
    ) -> Vec<(String, Result<(), CertError>)> {
        let due = self.collect_due_domains(&|d| issuer.owns(d));
        stream::iter(due)
            .map(async |domain| {
                let _guard = self.begin_async_renewal(&domain)?;
                let res = self.renew_one_domain(&domain, issuer).await;
                Some((domain, res))
            })
            .buffer_unordered(self.max_concurrent_renewals)
            .filter_map(async |item| item)
            .collect()
            .await
    }

    /// Time until the background loop should next wake up, capped at [`CERT_REFRESH_INTERVAL`].
    ///
    /// Returns `None` when no domain is watched, waiting on a requested renewal or waiting for a question
    /// to the CA (so no idle timer runs on nodes without TLS listeners, matching Go
    /// `feature/acme/refresh.go:33-35`).
    pub fn next_wakeup_delay(&self) -> Option<Duration> {
        self.next_wakeup_delay_for(&|_| true)
    }

    /// [`Self::next_wakeup_delay`] over the domains `owns` accepts. A domain another loop owns
    /// never wakes this one early; with a listener but none of its own, the loop checks again at
    /// [`CERT_REFRESH_INTERVAL`]. A domain without a listener that `owns` does not accept gives no timer:
    /// [`Self::wake_loops`] or the next lookup of the name wakes the loop.
    fn next_wakeup_delay_for(&self, owns: &dyn Fn(&str) -> bool) -> Option<Duration> {
        let now = self.clock.now();
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        if state.watched.is_empty() && !state.asking().any(|domain| owns(domain)) {
            return None;
        }

        let mut earliest: Option<Duration> = None;
        for domain in state.asking() {
            let question = state.entries.get(domain).filter(|_| owns(domain));
            if !state.renewing.contains(domain)
                && let Some(left) = question.and_then(|e| e.ask_in(&*self.clock))
            {
                earliest = Some(earliest.map_or(left, |prev| prev.min(left)));
            }
        }
        for domain in state.tracked() {
            if state.renewing.contains(domain) || !owns(domain) {
                continue;
            }
            let due_in = match state.entries.get(domain) {
                Some(entry) if !entry.validity.is_expired_at(now) && now <= entry.renew_at => {
                    // Wake just after `renew_at` (Go checks `now.After(renewAt)`).
                    (entry.renew_at - now)
                        .to_std()
                        .unwrap_or_default()
                        .saturating_add(Duration::from_secs(1))
                }
                _ => Duration::ZERO,
            };
            let domain_delay = due_in
                .max(state.held(domain, &*self.clock))
                .min(CERT_REFRESH_INTERVAL);
            earliest = Some(match earliest {
                Some(prev) => prev.min(domain_delay),
                None => domain_delay,
            });
        }

        Some(earliest.map_or(CERT_REFRESH_INTERVAL, |e| e.min(CERT_REFRESH_INTERVAL)))
    }

    /// Spawn the background certificate renewal task for this cache.
    ///
    /// The task sleeps only while at least one [`DomainCertResolver`] is active (or a lookup
    /// requested a listener-free renewal), wakes immediately on registration or handshake-detected
    /// renewal need, runs due renewals independently with bounded concurrency so a slow issuance
    /// cannot block other domains, and exits cleanly when the returned [`CertRenewalHandle`] is
    /// cancelled or dropped.
    ///
    /// # Panics
    ///
    /// Panics when called outside a Tokio runtime. Use [`Self::try_spawn_renewal_loop`] to get an
    /// error instead.
    pub fn spawn_renewal_loop(self: &Arc<Self>, issuer: Arc<dyn CertIssuer>) -> CertRenewalHandle {
        self.try_spawn_renewal_loop(issuer)
            .expect("CertCache::spawn_renewal_loop must be called within a Tokio runtime")
    }

    /// Like [`Self::spawn_renewal_loop`], but returns an error instead of panicking when called
    /// outside a Tokio runtime.
    ///
    /// The runtime must also have its time driver enabled: the task sleeps between renewals.
    pub fn try_spawn_renewal_loop(
        self: &Arc<Self>,
        issuer: Arc<dyn CertIssuer>,
    ) -> Result<CertRenewalHandle, tokio::runtime::TryCurrentError> {
        let runtime = tokio::runtime::Handle::try_current()?;
        let cache = Arc::clone(self);
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel_flag = Arc::clone(&cancelled);
        let cancel_notify = Arc::new(Notify::new());
        let cancel_wait = Arc::clone(&cancel_notify);
        // Subscribe before the task starts so a wake sent before its first wait is not lost.
        let mut wake = self.wake.subscribe();

        let task = runtime.spawn(async move {
            let mut in_flight: JoinSet<()> = JoinSet::new();
            let mut questions: JoinSet<()> = JoinSet::new();
            loop {
                if cancel_flag.load(Ordering::Acquire) {
                    in_flight.abort_all();
                    break;
                }

                // Start any due domains up to the concurrency cap without blocking on slow ones.
                if in_flight.len() < cache.max_concurrent_renewals {
                    for domain in cache.collect_due_domains(&|d| issuer.owns(d)) {
                        if in_flight.len() >= cache.max_concurrent_renewals {
                            break;
                        }
                        let Some(guard) = cache.begin_owned_async_renewal(&domain) else {
                            continue;
                        };
                        let task_cache = Arc::clone(&cache);
                        let task_issuer = Arc::clone(&issuer);
                        in_flight.spawn(async move {
                            let _guard = guard;
                            drop(
                                task_cache
                                    .renew_one_domain(&domain, task_issuer.as_ref())
                                    .await,
                            );
                        });
                    }
                }

                // A slow answer holds up nothing else.
                let due = cache.take_questions(&|d| issuer.owns(d));
                if !due.is_empty() {
                    let (cache, issuer) = (Arc::clone(&cache), Arc::clone(&issuer));
                    questions.spawn(async move {
                        stream::iter(due)
                            .for_each_concurrent(cache.max_concurrent_renewals, |question| {
                                cache.ask_renewal_time(question, issuer.as_ref())
                            })
                            .await;
                    });
                }

                if cancel_flag.load(Ordering::Acquire) {
                    in_flight.abort_all();
                    break;
                }

                // At concurrency capacity, wait for a running renewal to finish or for cancellation.
                if in_flight.len() >= cache.max_concurrent_renewals {
                    tokio::select! {
                        _ = cancel_wait.notified() => {
                            in_flight.abort_all();
                            break;
                        }
                        _ = in_flight.join_next() => {}
                        Some(_) = questions.join_next(), if !questions.is_empty() => {}
                    }
                    continue;
                }

                match cache.next_wakeup_delay_for(&|d| issuer.owns(d)) {
                    Some(delay) => {
                        tokio::select! {
                            _ = cancel_wait.notified() => {
                                in_flight.abort_all();
                                break;
                            }
                            Some(_) = in_flight.join_next(), if !in_flight.is_empty() => {}
                            Some(_) = questions.join_next(), if !questions.is_empty() => {}
                            _ = wake.changed() => {}
                            _ = tokio::time::sleep(delay) => {}
                        }
                    }
                    None => {
                        tokio::select! {
                            _ = cancel_wait.notified() => {
                                in_flight.abort_all();
                                break;
                            }
                            Some(_) = in_flight.join_next(), if !in_flight.is_empty() => {}
                            Some(_) = questions.join_next(), if !questions.is_empty() => {}
                            _ = wake.changed() => {}
                        }
                    }
                }
            }
        });

        Ok(CertRenewalHandle {
            cancelled,
            cancel_notify,
            task: Some(task),
        })
    }

    /// Insert an already-issued bundle into the cache (useful for pre-populating or testing).
    pub fn insert(&self, domain: &str, bundle: CertBundle) -> Result<(), CertError> {
        let domain = &normalize_domain(domain);
        if !is_tailnet_name(domain) {
            return Err(CertError::NotTailnetName(domain.to_string()));
        }
        self.store_bundle(domain, bundle, Origin::Inserted)
    }

    /// Number of consecutive renewal failures recorded for `domain` (0 if healthy or absent).
    pub fn consecutive_failures(&self, domain: &str) -> u32 {
        let domain = &normalize_domain(domain);
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .retries
            .get(domain)
            .map_or(0, |r| r.consecutive_failures)
    }

    /// Resolve the current [`CertifiedKey`] for a TLS handshake on `domain`, waking the background
    /// renewal loop if there is no certificate, or it has crossed its renewal threshold, and the
    /// domain is not in backoff.
    fn resolve_for_handshake(&self, domain: &str) -> Option<Arc<CertifiedKey>> {
        let (cert, should_wake) = {
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            let entry = state.entries.get(domain);
            // Sample the clock after reading the entry (see `status`).
            let now = self.clock.now();
            // No entry: the first order failed, or control withdrew the name during it.
            let needs_renewal =
                entry.is_none_or(|e| e.validity.is_expired_at(now) || now > e.renew_at);
            let retry_ready = state.held(domain, &*self.clock).is_zero();
            let not_renewing = !state.renewing.contains(domain);
            (
                entry
                    .filter(|e| !e.validity.is_expired_at(now))
                    .map(|e| Arc::clone(&e.bundle.certified)),
                needs_renewal && retry_ready && not_renewing,
            )
        };
        if should_wake {
            self.wake_loops();
        }
        cert
    }

    /// Look up a usable cached bundle at `now`.
    ///
    /// Returns `Ok(Some((bundle, renewal_gen)))` if a valid cached cert can be returned immediately
    /// (with `renewal_gen = Some(generation)` when renewal demand should be recorded for that entry
    /// generation), or `Ok(None)` when a synchronous issuance is required.
    fn lookup_usable(
        &self,
        domain: &str,
        now: DateTime<Utc>,
        min_validity: Option<Duration>,
    ) -> Result<Option<(CertBundle, Option<u64>)>, CertError> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = state.entries.get(domain) else {
            return Ok(None);
        };
        if entry.validity.is_expired_at(now) {
            return Ok(None);
        }
        let should_renew = match min_validity.filter(|d| !d.is_zero()) {
            Some(_) => entry.validity.should_renew_at(now, min_validity)?,
            None => entry.is_due(now),
        };
        if !should_renew {
            return Ok(Some((entry.bundle.clone(), None)));
        }
        // Go `feature/acme/cert.go:139-156`: if minValidity == 0, return the still-valid cert and
        // record background renewal demand even if the domain is currently in backoff or renewing.
        if min_validity.is_none_or(|d| d.is_zero()) {
            return Ok(Some((entry.bundle.clone(), Some(entry.generation))));
        }
        Ok(None)
    }

    fn collect_due_domains(&self, owns: &dyn Fn(&str) -> bool) -> Vec<String> {
        let now = self.clock.now();
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let mut due = Vec::new();
        for domain in state.tracked() {
            if state.renewing.contains(domain) || !owns(domain) {
                continue;
            }
            let retry_ready = state.held(domain, &*self.clock).is_zero();
            if !retry_ready {
                continue;
            }
            let is_due = match state.entries.get(domain) {
                None => true,
                Some(entry) => entry.is_due(now),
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
        // The deadline bounds only the wait for the per-domain lock: a synchronous `get_or_issue`
        // can hold the lock through a long ACME order, and a slot parked on that lock must not
        // stall other domains past `renewal_timeout`. Issuance below has no overall deadline: each
        // ACME request has its own timeout and polling is capped, so a long `Retry-After` does not
        // drop the order.
        // Use `checked_add` so an unrepresentable timeout (e.g. `Duration::MAX`) waits without a
        // deadline instead of panicking.
        let deadline = tokio::time::Instant::now().checked_add(self.renewal_timeout);
        // The entry generation (or absence) before the wait. If another caller replaces the
        // certificate meanwhile, a lock timeout must not record a failure against it.
        let seen_gen = self.entry_generation(domain);
        let lock = self.domain_lock(domain);
        let Some(guard) = (match deadline {
            Some(d) => tokio::time::timeout_at(d, lock.lock_owned()).await.ok(),
            None => Some(lock.lock_owned().await),
        }) else {
            let err = CertError::Acme(format!(
                "certificate renewal timed out after {}s waiting for the domain lock",
                self.renewal_timeout.as_secs()
            ));
            self.log_renewal_failure_if_generation(domain, seen_gen, &err);
            return Err(err);
        };
        let guard: DomainGuard = Arc::new(guard);

        // Re-check under the domain lock in case demand disappeared, the issuer no longer owns the
        // domain (control revoked it during the wait), or a concurrent synchronous call already
        // renewed the certificate or recorded a backoff.
        if !issuer.owns(domain) {
            return Ok(());
        }
        let now = self.clock.now();
        {
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            let has_demand = state.watched.contains_key(domain) || state.requested.contains(domain);
            if !has_demand {
                return Ok(());
            }
            let retry_ready = state.held(domain, &*self.clock).is_zero();
            if !retry_ready {
                return Ok(());
            }
            if state.entries.get(domain).is_some_and(|e| !e.is_due(now)) {
                return Ok(());
            }
        }
        match self.load_stored(domain).await {
            Ok(true) if self.has_fresh(domain) => return Ok(()),
            // Control withdrew the name while the file was read.
            Ok(_) if !issuer.owns(domain) => return Ok(()),
            Ok(_) => {}
            Err(err) => {
                self.log_renewal_failure(domain, &err);
                return Err(err);
            }
        }

        let result = match self.issue(domain, issuer, &guard).await {
            // Control withdrew the name during the order. That is no failure to back off from.
            Ok(_) if !issuer.owns(domain) => return Ok(()),
            Ok(bundle) => self.store_bundle(domain, bundle, Origin::Ordered),
            Err(err) => Err(err),
        };
        match result {
            Ok(()) => {
                tracing::info!(domain = %domain, "renewed TLS certificate");
                Ok(())
            }
            Err(err) => {
                self.log_renewal_failure(domain, &err);
                Err(err)
            }
        }
    }

    /// Whether the cache has a certificate for `domain` that needs no renewal yet.
    fn has_fresh(&self, domain: &str) -> bool {
        let now = self.clock.now();
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        state.entries.get(domain).is_some_and(|e| !e.is_due(now))
    }

    /// Generation of the cached entry for `domain`, or `None` when no certificate is cached.
    fn entry_generation(&self, domain: &str) -> Option<u64> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        state.entries.get(domain).map(|e| e.generation)
    }

    /// Record a failed renewal attempt for `domain` only if its entry is still at `expected_gen`
    /// (or still missing when `None`), checked under the same state write lock as the record.
    fn log_renewal_failure_if_generation(
        &self,
        domain: &str,
        expected_gen: Option<u64>,
        err: &CertError,
    ) {
        let recorded = {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            let current = state.entries.get(domain).map(|e| e.generation);
            (current == expected_gen)
                .then(|| self.record_renewal_failure_locked(&mut state, domain))
        };
        match recorded {
            Some((failures, backoff)) => Self::warn_renewal_failure(domain, err, failures, backoff),
            None => tracing::debug!(
                domain = %domain,
                error = %err,
                "TLS certificate renewal timed out, but the certificate was replaced meanwhile"
            ),
        }
    }

    /// Record a failed renewal attempt for `domain` and log it with the new backoff.
    fn log_renewal_failure(&self, domain: &str, err: &CertError) {
        let (failures, backoff) = self.record_renewal_failure(domain);
        Self::warn_renewal_failure(domain, err, failures, backoff);
    }

    fn warn_renewal_failure(domain: &str, err: &CertError, failures: u32, backoff: Duration) {
        tracing::warn!(
            domain = %domain,
            error = %err,
            consecutive_failures = failures,
            retry_in_secs = backoff.as_secs(),
            "TLS certificate renewal failed; keeping existing certificate and backing off"
        );
    }

    fn store_bundle(
        &self,
        domain: &str,
        bundle: CertBundle,
        origin: Origin,
    ) -> Result<(), CertError> {
        let leaf = bundle
            .certified
            .cert
            .first()
            .ok_or_else(|| CertError::Acme("certificate chain is empty".into()))?;
        let validity = parse_cert_validity(leaf.as_ref())?;
        let renew_at = validity.renewal_time()?;
        let advice = Advice::new(leaf.as_ref());
        let now = self.clock.now();
        if origin != Origin::Inserted && validity.is_expired_at(now) {
            return Err(CertError::Acme(format!(
                "issued certificate for {domain} is already expired (notAfter {})",
                validity.not_after
            )));
        }
        if now < validity.not_before && !self.warned_clock.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                domain = %domain,
                not_before = %validity.not_before,
                "the TLS certificate is not valid yet, so the clock of this host is behind; using it"
            );
        }

        let should_wake = {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            state.next_generation = state.next_generation.wrapping_add(1);
            let entry = DomainEntry {
                bundle,
                validity,
                renew_at,
                advice,
                generation: state.next_generation,
            };
            // A stored one says nothing about the CA, so a rate limit stays. If it is due, the renewal
            // is still needed, and so is the wait after one that failed.
            #[cfg(feature = "acme")]
            let (limit_over, renewed) = (
                origin != Origin::Stored,
                origin != Origin::Stored || !entry.is_due(now),
            );
            #[cfg(not(feature = "acme"))]
            let (limit_over, renewed) = (true, true);
            state.entries.insert(domain.to_string(), entry);
            if limit_over {
                state.rate_limits.remove(domain);
            }
            if renewed {
                state.retries.remove(domain);
                state.requested.remove(domain);
            }
            state.watched.contains_key(domain)
        };
        if should_wake {
            self.wake_loops();
        }
        Ok(())
    }

    fn record_renewal_failure(&self, domain: &str) -> (u32, Duration) {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        self.record_renewal_failure_locked(&mut state, domain)
    }

    fn record_renewal_failure_locked(
        &self,
        state: &mut CacheState,
        domain: &str,
    ) -> (u32, Duration) {
        let failures = state
            .retries
            .get(domain)
            .map_or(0, |r| r.consecutive_failures)
            .saturating_add(1);
        let backoff = retry_backoff_delay(failures);
        state.retries.insert(
            domain.to_string(),
            RetryState {
                consecutive_failures: failures,
                backoff: Hold::new(&*self.clock, backoff),
            },
        );
        (failures, backoff)
    }

    /// Mark `domain` as having an async renewal in flight, returning an RAII guard that clears the
    /// marker on completion or cancellation.
    ///
    /// Mirrors Go `beginAsyncRenewal` / `endAsyncRenewal` (`feature/acme/cert.go:213-232`).
    fn begin_async_renewal(&self, domain: &str) -> Option<AsyncRenewalGuard<'_>> {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        if state.renewing.insert(domain.to_string()) {
            Some(AsyncRenewalGuard {
                cache: self,
                domain: domain.to_string(),
            })
        } else {
            None
        }
    }

    /// Owned variant of [`Self::begin_async_renewal`] for spawned renewal tasks.
    fn begin_owned_async_renewal(self: &Arc<Self>, domain: &str) -> Option<OwnedAsyncRenewalGuard> {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        if state.renewing.insert(domain.to_string()) {
            Some(OwnedAsyncRenewalGuard {
                cache: Arc::clone(self),
                domain: domain.to_string(),
            })
        } else {
            None
        }
    }

    /// Clear the in-flight renewal marker for `domain`.
    ///
    /// Mirrors Go `endAsyncRenewal` (`feature/acme/cert.go:228-232`).
    ///
    /// Wakes the background loop: a loop that skipped `domain` while the marker was set (for
    /// example a replacement loop started before an aborted task dropped its guard) would
    /// otherwise sleep up to [`CERT_REFRESH_INTERVAL`] before renewing it.
    fn end_async_renewal(&self, domain: &str) {
        {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            state.renewing.remove(domain);
        }
        self.wake_loops();
    }

    /// Wake every renewal loop sharing this cache (Go `refresh.go` re-checks all domains). Call it when
    /// an issuer begins to [own](CertIssuer::owns) a name, as a loop does not notice that by itself.
    pub fn wake_loops(&self) {
        self.wake.send_modify(|v| *v = v.wrapping_add(1));
    }

    fn domain_lock(&self, domain: &str) -> Arc<tokio::sync::Mutex<()>> {
        let locks = &self.domain_locks;
        // Shared with the other nodes of this process that use the same folder.
        #[cfg(feature = "acme")]
        let locks = self.store.as_ref().map_or(locks, |s| &s.domain_locks);
        let mut locks = locks.lock().unwrap_or_else(|e| e.into_inner());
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

/// The page of `info` for the operator, in a form that is safe in a log. A URL that is parsed has only ASCII
/// characters and no line break.
fn explanation(info: &RenewalInfo) -> Option<String> {
    let url = info.explanation_url.as_deref()?;
    let url = url::Url::parse(url).ok()?;
    (matches!(url.scheme(), "http" | "https") && url.as_str().len() <= 2048)
        .then(|| url.to_string())
}

/// RAII guard clearing [`CacheState::renewing`] when a sweep renewal finishes or is cancelled.
struct AsyncRenewalGuard<'a> {
    cache: &'a CertCache,
    domain: String,
}

impl Drop for AsyncRenewalGuard<'_> {
    fn drop(&mut self) {
        self.cache.end_async_renewal(&self.domain);
    }
}

/// Owned RAII guard clearing [`CacheState::renewing`] when a spawned renewal task finishes or is
/// aborted.
struct OwnedAsyncRenewalGuard {
    cache: Arc<CertCache>,
    domain: String,
}

impl Drop for OwnedAsyncRenewalGuard {
    fn drop(&mut self) {
        self.cache.end_async_renewal(&self.domain);
    }
}

/// A [`ResolvesServerCert`] backed by [`CertCache`] for one MagicDNS domain.
///
/// Every TLS handshake resolves the latest cached [`CertifiedKey`] for `domain`, so a background
/// renewal takes effect immediately for new connections without restarting the listener (matching
/// Go `tsnet/tsnet.go:1515` `GetCertificate`). While the issuer does not [own](CertIssuer::owns) the
/// domain, handshakes fail. Dropping the last resolver for a domain stops watching it in the
/// background loop.
pub struct DomainCertResolver {
    domain: String,
    cache: Arc<CertCache>,
    /// Says whether the node may still hold the certificate. It is not in the cache, because two nodes
    /// can share one.
    issuer: Arc<dyn CertIssuer>,
}

impl core::fmt::Debug for DomainCertResolver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DomainCertResolver")
            .field("domain", &self.domain)
            .field("cache", &self.cache)
            .finish_non_exhaustive()
    }
}

impl ResolvesServerCert for DomainCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if !self.issuer.owns(&self.domain) {
            tracing::debug!(
                domain = %self.domain,
                "refusing a TLS handshake: control does not let this node hold the certificate"
            );
            return None;
        }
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

    /// The wall clock and the monotonic clock.
    #[derive(Debug)]
    struct FakeClock(RwLock<(DateTime<Utc>, Instant)>);

    impl FakeClock {
        fn new(t: DateTime<Utc>) -> Self {
            Self(RwLock::new((t, Instant::now())))
        }

        fn advance(&self, delta: TimeDelta) {
            self.set_wall(delta);
            self.0.write().unwrap().1 += delta.to_std().expect("time goes forward");
        }

        /// Move only the wall clock, as someone who sets it does.
        fn set_wall(&self, delta: TimeDelta) {
            self.0.write().unwrap().0 += delta;
        }
    }

    impl CertClock for FakeClock {
        fn now(&self) -> DateTime<Utc> {
            self.0.read().unwrap().0
        }

        fn monotonic(&self) -> Instant {
            self.0.read().unwrap().1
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
        make_bundle_with(domain, not_before, not_after, serial, false)
    }

    /// [`make_bundle`]. With `key_id`, the certificate names the key of its issuer, so the CA can be asked
    /// when to renew it.
    fn make_bundle_with(
        domain: &str,
        not_before: DateTime<Utc>,
        not_after: DateTime<Utc>,
        serial: u64,
        key_id: bool,
    ) -> CertBundle {
        // A wildcard is ordered with the name below it.
        let names = [Some(domain), domain.strip_prefix("*.")];
        let names: Vec<_> = names.into_iter().flatten().map(str::to_owned).collect();
        let mut params = rcgen::CertificateParams::new(names).unwrap();
        let epoch = rcgen::date_time_ymd(1970, 1, 1);
        params.not_before = epoch + Duration::from_secs(not_before.timestamp() as u64);
        params.not_after = epoch + Duration::from_secs(not_after.timestamp() as u64);
        params.serial_number = Some(rcgen::SerialNumber::from(serial));
        params.use_authority_key_identifier_extension = key_id;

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

    /// An issuer that may hold a certificate for every name, for a listener.
    fn any_name() -> Arc<dyn CertIssuer> {
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        Arc::new(FakeIssuer::new(clock, TimeDelta::days(90)))
    }

    /// An issuer for a name that control can withdraw.
    struct Withdrawable {
        inner: FakeIssuer,
        allowed: AtomicBool,
    }

    impl Withdrawable {
        fn new(inner: FakeIssuer) -> Arc<Self> {
            let allowed = AtomicBool::new(true);
            Arc::new(Self { inner, allowed })
        }

        fn allow(&self, allowed: bool) {
            self.allowed.store(allowed, Ordering::SeqCst);
        }
    }

    impl CertIssuer for Withdrawable {
        fn issue(
            &self,
            domain: &str,
        ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>> {
            self.inner.issue(domain)
        }

        fn owns(&self, _domain: &str) -> bool {
            self.allowed.load(Ordering::SeqCst)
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
        let resolver = cache.resolver_for(domain, any_name()).unwrap();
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

    /// Whether a TLS handshake for `domain` gets a certificate from `acceptor`.
    async fn serves(acceptor: &tokio_rustls::TlsAcceptor, domain: &str) -> bool {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let name = ServerName::try_from(domain.to_string()).unwrap();
        let (server, client) = tokio::join!(
            acceptor.accept(server_io),
            connector.connect(name, client_io)
        );
        assert_eq!(server.is_ok(), client.is_ok(), "both ends agree");
        server.is_ok()
    }

    /// Control can withdraw a name while a listener runs. The next handshake then gets no
    /// certificate, as in Go, which asks `resolveCertDomain` on each one. A listener of another node
    /// on the same cache goes on, and so does this one when the name comes back.
    #[tokio::test]
    async fn a_listener_stops_serving_a_name_that_control_withdraws() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));
        let node = || Withdrawable::new(FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90)));
        let (this, other) = (node(), node());
        cache.get_or_issue(domain, None, &*this).await.unwrap();
        let listen = |issuer: &Arc<Withdrawable>| {
            let issuer = Arc::clone(issuer) as Arc<dyn CertIssuer>;
            tls_acceptor_with_resolver(cache.resolver_for(domain, issuer).unwrap()).unwrap()
        };
        let (listener, other_listener) = (listen(&this), listen(&other));
        assert!(serves(&listener, domain).await);

        this.allow(false);
        assert!(!serves(&listener, domain).await, "the name is withdrawn");
        assert!(serves(&other_listener, domain).await, "the other node may");

        this.allow(true);
        assert!(serves(&listener, domain).await, "the name is back");
        assert_eq!(this.inner.calls(), 1, "with the certificate from before");
    }

    /// Control can withdraw a name while an order for it runs. The new certificate is then not kept,
    /// neither for a caller nor by a renewal. A renewal counts that as no failure.
    #[tokio::test]
    async fn a_certificate_for_a_name_withdrawn_during_the_order_is_not_stored() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        for withdrawn in [true, false] {
            let cache = Arc::new(CertCache::with_clock(
                Arc::clone(&clock) as Arc<dyn CertClock>
            ));
            let gate = Arc::new(tokio::sync::Notify::new());
            let mut inner = FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90));
            inner.gate = Some(Arc::clone(&gate));
            let issuer = Withdrawable::new(inner);
            // The order waits at the gate until the answer of control has changed.
            let withdraw = async |orders| {
                while issuer.inner.calls() < orders {
                    tokio::task::yield_now().await;
                }
                issuer.allow(!withdrawn);
                gate.notify_one();
            };

            let (got, ()) = tokio::join!(cache.get_or_issue(domain, None, &*issuer), withdraw(1));
            let stored = cache.state.read().unwrap().entries.contains_key(domain);
            assert_eq!(stored, !withdrawn);
            if withdrawn {
                assert!(matches!(got, Err(CertError::NotCertDomain(_))), "{got:?}");
            } else {
                got.unwrap();
            }

            issuer.allow(true);
            let _watched = cache
                .resolver_for(domain, Arc::clone(&issuer) as Arc<dyn CertIssuer>)
                .unwrap();
            clock.advance(TimeDelta::days(61));
            let before = cache.entry_generation(domain);
            let (swept, ()) = tokio::join!(cache.renew_due_domains(&*issuer), withdraw(2));
            assert_eq!(swept.len(), 1);
            assert!(swept[0].1.is_ok());
            assert_eq!(cache.entry_generation(domain) == before, withdrawn);
            assert_eq!(cache.consecutive_failures(domain), 0);
        }
    }

    /// A name that control withdraws during its first order has no certificate. When control gives
    /// it back, the next handshake wakes the renewal loop, which sleeps for up to an hour.
    #[tokio::test]
    async fn a_handshake_without_a_certificate_wakes_the_renewal_loop() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));
        let gate = Arc::new(tokio::sync::Notify::new());
        let mut inner = FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90));
        inner.gate = Some(Arc::clone(&gate));
        let issuer = Withdrawable::new(inner);
        let settle = async || {
            for _ in 0..64 {
                tokio::task::yield_now().await;
            }
        };

        let resolver = cache
            .resolver_for(domain, Arc::clone(&issuer) as Arc<dyn CertIssuer>)
            .unwrap();
        let acceptor = tls_acceptor_with_resolver(resolver).unwrap();
        let mut handle = cache.spawn_renewal_loop(Arc::clone(&issuer) as Arc<dyn CertIssuer>);
        settle().await;
        assert_eq!(issuer.inner.calls(), 1, "the first order");
        issuer.allow(false);
        gate.notify_one();
        settle().await;
        assert_eq!(cache.entry_generation(domain), None);

        assert!(!serves(&acceptor, domain).await);
        settle().await;
        assert_eq!(issuer.inner.calls(), 1, "no order for a withdrawn name");

        issuer.allow(true);
        assert!(!serves(&acceptor, domain).await);
        settle().await;
        assert_eq!(issuer.inner.calls(), 2, "the handshake wakes the loop");
        gate.notify_one();
        settle().await;
        assert!(serves(&acceptor, domain).await);
        handle.cancel();
    }

    /// Handshakes without a certificate do not wake the loop while the order runs, or during the
    /// backoff after it failed, so they never add an order.
    #[tokio::test]
    async fn handshakes_without_a_certificate_do_not_repeat_a_pending_or_failed_order() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));
        let gate = Arc::new(tokio::sync::Notify::new());
        let mut issuer = FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90));
        issuer.gate = Some(Arc::clone(&gate));
        issuer.set_fail(true);
        let issuer = Arc::new(issuer);
        let settle = async || {
            for _ in 0..64 {
                tokio::task::yield_now().await;
            }
        };

        let resolver = cache.resolver_for(domain, any_name()).unwrap();
        let acceptor = tls_acceptor_with_resolver(resolver).unwrap();
        let mut handle = cache.spawn_renewal_loop(Arc::clone(&issuer) as Arc<dyn CertIssuer>);
        settle().await;
        assert_eq!(issuer.calls(), 1, "the first order");

        for (failures, when) in [(0, "pending"), (1, "failed")] {
            assert_eq!(cache.consecutive_failures(domain), failures);
            let wakes = *cache.wake.borrow();
            for _ in 0..8 {
                assert!(!serves(&acceptor, domain).await);
            }
            settle().await;
            assert_eq!(*cache.wake.borrow(), wakes, "{when}");
            assert_eq!(issuer.calls(), 1, "{when}");
            gate.notify_one();
            settle().await;
        }

        // The backoff has run out: the next handshake starts the second order.
        clock.advance(TimeDelta::seconds(61));
        assert!(!serves(&acceptor, domain).await);
        settle().await;
        assert_eq!(issuer.calls(), 2);
        handle.cancel();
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
        let resolver = cache.resolver_for(domain, any_name()).unwrap();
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

        let r1 = cache.resolver_for(domain, any_name()).unwrap();
        let r2 = cache.resolver_for(domain, any_name()).unwrap();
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
        let resolver = cache.resolver_for(domain, any_name()).unwrap();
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

    /// Two runtimes can share one cache (a cloned `Config` with an explicit cache). Each renewal
    /// loop renews only the domains its issuer owns, so neither renews the other's domain with its
    /// own keys. Go keeps one store per backend, so a domain is only ever renewed by its node.
    #[tokio::test(start_paused = true)]
    async fn a_renewal_loop_renews_only_the_domains_its_issuer_owns() {
        struct Owner {
            inner: FakeIssuer,
            domain: &'static str,
            issued: std::sync::Mutex<Vec<String>>,
        }
        impl CertIssuer for Owner {
            fn issue(
                &self,
                domain: &str,
            ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>>
            {
                self.issued.lock().unwrap().push(domain.to_string());
                self.inner.issue(domain)
            }
            fn owns(&self, domain: &str) -> bool {
                domain == self.domain
            }
        }
        let (a, b) = ("a.tail.ts.net", "b.tail.ts.net");
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));
        let owner = |domain| {
            Arc::new(Owner {
                inner: FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90)),
                domain,
                issued: std::sync::Mutex::new(Vec::new()),
            })
        };
        let (owner_a, owner_b) = (owner(a), owner(b));
        cache.get_or_issue(a, None, owner_a.as_ref()).await.unwrap();
        cache.get_or_issue(b, None, owner_b.as_ref()).await.unwrap();
        let _resolvers = (
            cache.resolver_for(a, any_name()).unwrap(),
            cache.resolver_for(b, any_name()).unwrap(),
        );

        let mut loop_a = cache.spawn_renewal_loop(Arc::clone(&owner_a) as Arc<dyn CertIssuer>);
        let mut loop_b = cache.spawn_renewal_loop(Arc::clone(&owner_b) as Arc<dyn CertIssuer>);
        tokio::task::yield_now().await;

        // Both certificates are due; each loop wakes at its next refresh.
        clock.advance(TimeDelta::days(61));
        tokio::time::advance(CERT_REFRESH_INTERVAL + Duration::from_secs(1)).await;
        for _ in 0..64 {
            if owner_a.issued.lock().unwrap().len() + owner_b.issued.lock().unwrap().len() >= 4 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(*owner_a.issued.lock().unwrap(), [a, a]);
        assert_eq!(*owner_b.issued.lock().unwrap(), [b, b]);

        loop_a.cancel();
        loop_b.cancel();
    }

    /// A registration wakes every idle loop on a shared cache, not just one: with a single-waiter
    /// wake the non-owning loop could take it and the owner would sleep until its next refresh.
    #[tokio::test(start_paused = true)]
    async fn a_registration_wakes_the_owning_loop_when_two_are_idle() {
        struct Owner {
            inner: FakeIssuer,
            domain: &'static str,
            issued: std::sync::Mutex<Vec<String>>,
        }
        impl CertIssuer for Owner {
            fn issue(
                &self,
                domain: &str,
            ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>>
            {
                self.issued.lock().unwrap().push(domain.to_string());
                self.inner.issue(domain)
            }
            fn owns(&self, domain: &str) -> bool {
                domain == self.domain
            }
        }
        let (a, b) = ("a.tail.ts.net", "b.tail.ts.net");
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));
        let owner = |domain| {
            Arc::new(Owner {
                inner: FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90)),
                domain,
                issued: std::sync::Mutex::new(Vec::new()),
            })
        };
        let (owner_a, owner_b) = (owner(a), owner(b));
        cache.get_or_issue(b, None, owner_b.as_ref()).await.unwrap();

        // Nothing is watched yet, so both loops park waiting for a wake (A first).
        let mut loop_a = cache.spawn_renewal_loop(Arc::clone(&owner_a) as Arc<dyn CertIssuer>);
        tokio::task::yield_now().await;
        let mut loop_b = cache.spawn_renewal_loop(Arc::clone(&owner_b) as Arc<dyn CertIssuer>);
        tokio::task::yield_now().await;

        // B's certificate is due; registering its resolver must reach B's loop.
        clock.advance(TimeDelta::days(61));
        let _resolver = cache.resolver_for(b, any_name()).unwrap();
        for _ in 0..64 {
            if owner_b.issued.lock().unwrap().len() >= 2 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(*owner_b.issued.lock().unwrap(), [b, b]);
        assert!(owner_a.issued.lock().unwrap().is_empty());

        loop_a.cancel();
        loop_b.cancel();
    }
    #[test]
    fn status_reports_not_yet_valid_when_clock_is_before_not_before() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let cache = CertCache::with_clock(Arc::clone(&clock) as Arc<dyn CertClock>);

        let bundle = make_bundle(domain, start, start + TimeDelta::days(90), 1);
        cache.insert(domain, bundle).unwrap();
        assert!(matches!(
            cache.status(domain),
            CachedCertStatus::Valid { .. }
        ));

        // Clock moves back before `not_before`: must report NotYetValid, not Valid or Expired.
        clock.set_wall(TimeDelta::hours(-1));
        assert_eq!(cache.status(domain), CachedCertStatus::NotYetValid);
    }

    #[tokio::test]
    async fn stale_lookup_does_not_requeue_renewal_after_replacement() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let issuer = FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90));
        let cache = CertCache::with_clock(Arc::clone(&clock) as Arc<dyn CertClock>);

        cache.get_or_issue(domain, None, &issuer).await.unwrap();
        clock.advance(TimeDelta::days(60) + TimeDelta::seconds(1));

        // Simulate lookup observing the due entry's generation before a concurrent replacement.
        let (_, seen_gen) = cache
            .lookup_usable(domain, clock.now(), None)
            .unwrap()
            .unwrap();
        let seen_gen = seen_gen.expect("due cert should return generation");

        // Background renewal replaces the cert and clears `requested`.
        let replacement = make_bundle(domain, clock.now(), clock.now() + TimeDelta::days(90), 2);
        cache
            .store_bundle(domain, replacement, Origin::Ordered)
            .unwrap();
        assert_eq!(cache.next_wakeup_delay(), None);

        // Delayed request from the stale lookup must not re-queue renewal.
        cache.request_renewal_if_generation(domain, seen_gen);
        assert_eq!(cache.next_wakeup_delay(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_issuance_does_not_block_other_domains_in_background_loop() {
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));

        struct PerDomainGateIssuer {
            clock: Arc<FakeClock>,
            slow_domain: String,
            slow_entered: Arc<tokio::sync::Notify>,
            slow_release: Arc<tokio::sync::Notify>,
            fast_calls: AtomicUsize,
        }

        impl CertIssuer for PerDomainGateIssuer {
            fn issue(
                &self,
                domain: &str,
            ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>>
            {
                let domain = domain.to_string();
                Box::pin(async move {
                    if domain == self.slow_domain {
                        self.slow_entered.notify_one();
                        self.slow_release.notified().await;
                    } else {
                        self.fast_calls.fetch_add(1, Ordering::SeqCst);
                    }
                    let nb = self.clock.now();
                    Ok(make_bundle(&domain, nb, nb + TimeDelta::days(90), 10))
                })
            }
        }

        let slow_entered = Arc::new(tokio::sync::Notify::new());
        let slow_release = Arc::new(tokio::sync::Notify::new());
        let issuer = Arc::new(PerDomainGateIssuer {
            clock: Arc::clone(&clock),
            slow_domain: "slow.tail.ts.net".into(),
            slow_entered: Arc::clone(&slow_entered),
            slow_release: Arc::clone(&slow_release),
            fast_calls: AtomicUsize::new(0),
        });
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));

        let _r_slow = cache.resolver_for("slow.tail.ts.net", any_name()).unwrap();
        let mut handle = cache.spawn_renewal_loop(Arc::clone(&issuer) as Arc<dyn CertIssuer>);

        // Wait until `slow` is actively blocked inside the issuer.
        slow_entered.notified().await;

        // Now watch `fast`; it must renew immediately even though `slow` is still blocked.
        let _r_fast = cache.resolver_for("fast.tail.ts.net", any_name()).unwrap();
        for _ in 0..32 {
            if matches!(
                cache.status("fast.tail.ts.net"),
                CachedCertStatus::Valid { .. }
            ) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(matches!(
            cache.status("fast.tail.ts.net"),
            CachedCertStatus::Valid { .. }
        ));
        assert_eq!(issuer.fast_calls.load(Ordering::SeqCst), 1);

        slow_release.notify_waiters();
        handle.cancel();
    }

    /// An issuance that outlasts `renewal_timeout` (an ACME order with a long `Retry-After`) must
    /// still complete and store its certificate. Issuance is bounded by the per-request ACME
    /// timeout and the poll cap, as in Go (`feature/acme/cert.go:142-151`, `:571-595`), not by
    /// the lock-wait deadline.
    #[tokio::test(start_paused = true)]
    async fn slow_issuance_beyond_renewal_timeout_still_stores_bundle() {
        struct SlowIssuer(FakeIssuer);
        impl CertIssuer for SlowIssuer {
            fn issue(
                &self,
                domain: &str,
            ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>>
            {
                let domain = domain.to_string();
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_secs(360)).await;
                    self.0.issue(&domain).await
                })
            }
        }

        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let issuer = SlowIssuer(FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90)));
        let cache = Arc::new(
            CertCache::with_clock(Arc::clone(&clock) as Arc<dyn CertClock>)
                .with_renewal_timeout(Duration::from_secs(5 * 60)),
        );
        let _r = cache.resolver_for(domain, any_name()).unwrap();

        let sweep = cache.renew_due_domains(&issuer).await;
        assert_eq!(sweep.len(), 1);
        assert!(sweep[0].1.is_ok(), "got {:?}", sweep[0].1);
        assert!(matches!(
            cache.status(domain),
            CachedCertStatus::Valid { .. }
        ));
        assert_eq!(cache.consecutive_failures(domain), 0);
    }

    #[tokio::test]
    async fn cancelling_renewal_clears_in_flight_marker() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let gate = Arc::new(tokio::sync::Notify::new());
        let gated_issuer = Arc::new(FakeIssuer {
            clock: Arc::clone(&clock),
            lifetime: TimeDelta::days(90),
            calls: AtomicUsize::new(0),
            fail: AtomicBool::new(false),
            gate: Some(Arc::clone(&gate)),
        });
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));
        let _r = cache.resolver_for(domain, any_name()).unwrap();

        let mut handle = cache.spawn_renewal_loop(Arc::clone(&gated_issuer) as Arc<dyn CertIssuer>);
        while gated_issuer.calls() == 0 {
            tokio::task::yield_now().await;
        }

        // Cancel while renewal is pending; yield so aborted task drops its RAII guard.
        handle.cancel();
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }

        // A replacement sweep using the same cache must be able to renew the domain immediately.
        let fast_issuer = FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90));
        let sweep = cache.renew_due_domains(&fast_issuer).await;
        assert_eq!(sweep.len(), 1);
        assert!(sweep[0].1.is_ok());
        assert_eq!(fast_issuer.calls(), 1);
    }

    #[tokio::test]
    async fn backward_clock_jump_does_not_schedule_retry_before_renew_at() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let issuer = FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));

        cache.get_or_issue(domain, None, &issuer).await.unwrap();
        let _r = cache.resolver_for(domain, any_name()).unwrap();

        // Move just past renew_at (60 days + 1s), then fail once (retry_at = +60s).
        clock.advance(TimeDelta::days(60) + TimeDelta::seconds(1));
        issuer.set_fail(true);
        let sweep = cache.renew_due_domains(&issuer).await;
        assert_eq!(sweep.len(), 1);
        assert!(sweep[0].1.is_err());

        // Now move the wall clock back by 2 hours, then fail isn't re-run; even if retry_at were
        // earlier than renew_at (e.g. clock moved back during the attempt), simulate a retry_at
        // before renew_at by moving clock back 1h, failing, then advancing 2 minutes.
        // Here we directly test the exact scenario: clock jumps back 1h before record_renewal_failure.
        clock.set_wall(TimeDelta::hours(-1));
        cache.record_renewal_failure(domain); // retry at (renew_at - 1h + 1s) + 120s < renew_at
        clock.advance(TimeDelta::minutes(5)); // now > retry time, but now < renew_at!

        // Sweep must not renew yet, AND next_wakeup_delay must be positive (waiting for renew_at),
        // not Duration::ZERO (which would busy-spin).
        assert!(cache.renew_due_domains(&issuer).await.is_empty());
        let delay = cache.next_wakeup_delay().unwrap();
        assert!(
            delay > Duration::from_secs(30 * 60),
            "expected wait until renew_at, got {delay:?}"
        );
    }

    #[tokio::test]
    async fn listener_free_lookup_records_demand_during_backoff() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let issuer = FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));

        let c1 = cache.get_or_issue(domain, None, &issuer).await.unwrap();
        let resolver = cache.resolver_for(domain, any_name()).unwrap();

        // Cross threshold and fail once (60s backoff).
        clock.advance(TimeDelta::days(60) + TimeDelta::seconds(1));
        issuer.set_fail(true);
        assert!(cache.renew_due_domains(&issuer).await[0].1.is_err());
        assert_eq!(cache.consecutive_failures(domain), 1);

        // Last listener closes.
        drop(resolver);
        assert_eq!(cache.next_wakeup_delay(), None);

        // 30s into backoff, a listener-free lookup returns the old cert AND records demand.
        clock.advance(TimeDelta::seconds(30));
        let c_old = cache.get_or_issue(domain, None, &issuer).await.unwrap();
        assert_eq!(c_old.cert_chain_pem, c1.cert_chain_pem);
        assert_eq!(cache.next_wakeup_delay(), Some(Duration::from_secs(30)));

        // Once backoff expires and CA recovers, the sweep renews the domain.
        issuer.set_fail(false);
        clock.advance(TimeDelta::seconds(30));
        let sweep = cache.renew_due_domains(&issuer).await;
        assert_eq!(sweep.len(), 1);
        assert!(sweep[0].1.is_ok());
        assert_eq!(cache.next_wakeup_delay(), None);
    }

    #[tokio::test]
    async fn empty_chain_from_issuer_applies_backoff_and_keeps_old_cert() {
        struct EmptyChainIssuer;
        impl CertIssuer for EmptyChainIssuer {
            fn issue(
                &self,
                _domain: &str,
            ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>>
            {
                Box::pin(async move {
                    let key_pair = rcgen::KeyPair::generate().unwrap();
                    let key_pem = key_pair.serialize_pem();
                    let der = rustls_pemfile::private_key(&mut key_pem.as_bytes())
                        .unwrap()
                        .unwrap();
                    let signing_key =
                        tokio_rustls::rustls::crypto::ring::sign::any_supported_type(&der).unwrap();
                    Ok(CertBundle {
                        certified: Arc::new(CertifiedKey::new(Vec::new(), signing_key)),
                        cert_chain_pem: String::new(),
                        key_pem,
                    })
                })
            }
        }

        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let good_issuer = FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));

        let initial = cache
            .get_or_issue(domain, None, &good_issuer)
            .await
            .unwrap();
        let _r = cache.resolver_for(domain, any_name()).unwrap();
        clock.advance(TimeDelta::days(60) + TimeDelta::seconds(1));

        let sweep = cache.renew_due_domains(&EmptyChainIssuer).await;
        assert_eq!(sweep.len(), 1);
        assert!(sweep[0].1.is_err());
        assert_eq!(cache.consecutive_failures(domain), 1);
        assert_eq!(cache.next_wakeup_delay(), Some(INITIAL_RETRY_BACKOFF));
        assert!(cache.renew_due_domains(&EmptyChainIssuer).await.is_empty());
        // Old cert is still served.
        assert_eq!(
            cache.resolve_for_handshake(domain).unwrap().cert[0],
            initial.certified.cert[0]
        );
    }

    #[tokio::test]
    async fn a_certificate_that_is_not_valid_yet_is_used() {
        struct FutureIssuer {
            clock: Arc<FakeClock>,
        }
        impl CertIssuer for FutureIssuer {
            fn issue(
                &self,
                domain: &str,
            ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>>
            {
                let domain = domain.to_string();
                Box::pin(async move {
                    let nb = self.clock.now() + TimeDelta::hours(1);
                    Ok(make_bundle(&domain, nb, nb + TimeDelta::days(90), 99))
                })
            }
        }

        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let future_issuer = FutureIssuer {
            clock: Arc::clone(&clock),
        };
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));

        // The clock of the host is behind that of the CA. The first certificate is used.
        let first = cache
            .get_or_issue(domain, None, &future_issuer)
            .await
            .unwrap();
        assert_eq!(cache.status(domain), CachedCertStatus::NotYetValid);
        assert_eq!(
            cache.resolve_for_handshake(domain).unwrap().cert[0],
            first.certified.cert[0]
        );

        // And so is a renewed one.
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));
        let good_issuer = FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90));
        let initial = cache
            .get_or_issue(domain, None, &good_issuer)
            .await
            .unwrap();
        let _r = cache.resolver_for(domain, any_name()).unwrap();
        clock.advance(TimeDelta::days(60) + TimeDelta::seconds(1));

        let sweep = cache.renew_due_domains(&future_issuer).await;
        assert_eq!(sweep.len(), 1);
        assert!(sweep[0].1.is_ok());
        assert_eq!(cache.consecutive_failures(domain), 0);
        assert_ne!(
            cache.resolve_for_handshake(domain).unwrap().cert[0],
            initial.certified.cert[0]
        );
    }

    #[tokio::test]
    async fn max_utc_clock_failure_does_not_panic_or_mark_immediately_due() {
        let domain = "node.tail.ts.net";
        let clock = Arc::new(FakeClock::new(DateTime::<Utc>::MAX_UTC));
        let issuer = FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90));
        issuer.set_fail(true);
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));
        let _r = cache.resolver_for(domain, any_name()).unwrap();

        let sweep = cache.renew_due_domains(&issuer).await;
        assert_eq!(sweep.len(), 1);
        assert!(sweep[0].1.is_err());
        assert_eq!(cache.consecutive_failures(domain), 1);
        assert_eq!(cache.next_wakeup_delay(), Some(INITIAL_RETRY_BACKOFF));
        assert!(cache.renew_due_domains(&issuer).await.is_empty());
    }

    /// The backoff ends on time after the wall clock was set back, and also after the monotonic clock
    /// stood still while the host slept.
    #[tokio::test]
    async fn a_set_clock_does_not_make_the_retry_backoff_longer() {
        let domain = "node.tail.ts.net";
        for (set, pass) in [(TimeDelta::days(-30), 60), (TimeDelta::seconds(60), 0)] {
            let clock = Arc::new(FakeClock::new(
                Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap(),
            ));
            let issuer = FakeIssuer::new(clock.clone(), TimeDelta::days(90));
            issuer.set_fail(true);
            let cache = Arc::new(CertCache::with_clock(clock.clone()));
            let _r = cache.resolver_for(domain, any_name()).unwrap();
            assert!(cache.renew_due_domains(&issuer).await[0].1.is_err());
            assert!(cache.renew_due_domains(&issuer).await.is_empty());

            clock.set_wall(set);
            assert_eq!(cache.next_wakeup_delay(), Some(Duration::from_secs(pass)));
            clock.advance(TimeDelta::seconds(pass as i64));
            issuer.set_fail(false);
            assert!(cache.renew_due_domains(&issuer).await[0].1.is_ok());
        }
    }

    #[tokio::test]
    async fn watched_domain_without_cert_persists_retry_backoff() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let issuer = FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90));
        issuer.set_fail(true);
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));

        // Watch a domain that has no cached certificate yet.
        let _r = cache.resolver_for(domain, any_name()).unwrap();
        let sweep = cache.renew_due_domains(&issuer).await;
        assert_eq!(sweep.len(), 1);
        assert!(sweep[0].1.is_err());
        assert_eq!(issuer.calls(), 1);
        assert_eq!(cache.consecutive_failures(domain), 1);
        assert_eq!(cache.next_wakeup_delay(), Some(INITIAL_RETRY_BACKOFF));

        // Must not retry before backoff elapses.
        clock.advance(TimeDelta::seconds(59));
        assert!(cache.renew_due_domains(&issuer).await.is_empty());
        assert_eq!(issuer.calls(), 1);

        // At 60s, retries and succeeds when CA recovers.
        issuer.set_fail(false);
        clock.advance(TimeDelta::seconds(1));
        let sweep = cache.renew_due_domains(&issuer).await;
        assert_eq!(sweep.len(), 1);
        assert!(sweep[0].1.is_ok());
        assert_eq!(issuer.calls(), 2);
        assert_eq!(cache.consecutive_failures(domain), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_waiting_on_domain_lock_times_out_and_frees_its_slot() {
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let issuer = Arc::new(FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90)));
        let cache = Arc::new(
            CertCache::with_clock(Arc::clone(&clock) as Arc<dyn CertClock>)
                .with_max_concurrent_renewals(1)
                .with_renewal_timeout(Duration::from_secs(5)),
        );

        // A synchronous issuance for `a` holds its domain lock, as it does through a long ACME
        // `Retry-After` wait. The only background slot picks `a` first and waits on that lock.
        let a_lock = cache.domain_lock("a.tail.ts.net");
        let _held = a_lock.lock().await;
        let _ra = cache.resolver_for("a.tail.ts.net", any_name()).unwrap();
        let _rb = cache.resolver_for("b.tail.ts.net", any_name()).unwrap();
        let mut handle = cache.spawn_renewal_loop(Arc::clone(&issuer) as Arc<dyn CertIssuer>);

        // The lock wait counts against the attempt deadline, so the slot frees and `b` renews.
        for _ in 0..60 {
            if matches!(
                cache.status("b.tail.ts.net"),
                CachedCertStatus::Valid { .. }
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(matches!(
            cache.status("b.tail.ts.net"),
            CachedCertStatus::Valid { .. }
        ));
        assert_eq!(cache.consecutive_failures("a.tail.ts.net"), 1);
        assert_eq!(issuer.calls(), 1);

        handle.cancel();
    }

    #[tokio::test]
    async fn clearing_in_flight_marker_wakes_a_loop_that_skipped_the_domain() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let issuer = Arc::new(FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90)));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));

        // An aborted renewal task that has not dropped its guard yet still marks the domain.
        let stale_guard = cache.begin_owned_async_renewal(domain).unwrap();
        let _r = cache.resolver_for(domain, any_name()).unwrap();
        let mut handle = cache.spawn_renewal_loop(Arc::clone(&issuer) as Arc<dyn CertIssuer>);
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            issuer.calls(),
            0,
            "the loop skips a domain marked in flight"
        );

        // The replacement loop already skipped the domain and went to sleep. Dropping the guard
        // must wake it now, not after `CERT_REFRESH_INTERVAL`.
        drop(stale_guard);
        for _ in 0..64 {
            if issuer.calls() == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(issuer.calls(), 1);

        handle.cancel();
    }

    #[test]
    fn a_handshake_gets_no_expired_certificate() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));
        let bundle = make_bundle(domain, start, start + TimeDelta::days(90), 1);
        cache.insert(domain, bundle).unwrap();

        // Valid inside window.
        assert!(cache.resolve_for_handshake(domain).is_some());

        // Past not_after -> must return None (fail closed).
        clock.advance(TimeDelta::days(91));
        assert!(
            cache.resolve_for_handshake(domain).is_none(),
            "expired certificate must not be returned for handshake"
        );

        // Before not_before, the clock of the host is wrong, and the peer checks with its own.
        let before_clock = Arc::new(FakeClock::new(start - TimeDelta::hours(1)));
        let before_cache = Arc::new(CertCache::with_clock(
            Arc::clone(&before_clock) as Arc<dyn CertClock>
        ));
        let future_bundle = make_bundle(domain, start, start + TimeDelta::days(90), 2);
        before_cache.insert(domain, future_bundle).unwrap();
        assert!(
            before_cache.resolve_for_handshake(domain).is_some(),
            "the clock of the host is behind"
        );
    }

    #[tokio::test]
    async fn renew_due_domains_handles_duration_max_timeout_without_panicking() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let issuer = Arc::new(FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90)));
        let cache = Arc::new(
            CertCache::with_clock(Arc::clone(&clock) as Arc<dyn CertClock>)
                .with_renewal_timeout(Duration::MAX),
        );
        let _r = cache.resolver_for(domain, any_name()).unwrap();
        let results = cache.renew_due_domains(issuer.as_ref()).await;
        assert_eq!(results.len(), 1);
        assert!(results[0].1.is_ok());
    }

    /// A [`FakeIssuer`] whose ownership can be revoked, as control revokes a wildcard capability.
    struct Revocable {
        inner: FakeIssuer,
        owned: AtomicBool,
    }

    impl CertIssuer for Revocable {
        fn issue(
            &self,
            domain: &str,
        ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>> {
            self.inner.issue(domain)
        }
        fn owns(&self, _domain: &str) -> bool {
            self.owned.load(Ordering::SeqCst)
        }
    }

    fn revocable(clock: &Arc<FakeClock>) -> Arc<Revocable> {
        Arc::new(Revocable {
            inner: FakeIssuer::new(Arc::clone(clock), TimeDelta::days(90)),
            owned: AtomicBool::new(true),
        })
    }

    /// `get_or_issue` refuses a name its issuer does not own before it reads the cache or issues
    /// (Go `resolveCertDomain` runs first, `feature/acme/cert.go:82-100`).
    #[tokio::test]
    async fn get_or_issue_refuses_a_name_its_issuer_does_not_own() {
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let cache = CertCache::with_clock(Arc::clone(&clock) as Arc<dyn CertClock>);
        let issuer = revocable(&clock);
        issuer.owned.store(false, Ordering::SeqCst);

        let wildcard = "*.node.tail.ts.net";
        let err = cache.get_or_issue(wildcard, None, issuer.as_ref()).await;
        assert!(matches!(err, Err(CertError::NotCertDomain(ref d)) if d == wildcard));
        assert_eq!(issuer.inner.calls(), 0, "nothing issued");

        let domain = "node.tail.ts.net";
        let bundle = make_bundle(domain, start, start + TimeDelta::days(90), 1);
        cache.insert(domain, bundle).unwrap();
        let err = cache.get_or_issue(domain, None, issuer.as_ref()).await;
        assert!(
            matches!(err, Err(CertError::NotCertDomain(_))),
            "a cached certificate is not served either"
        );
    }

    /// Ownership revoked while `get_or_issue` waits for the domain lock stops the issuance, and the
    /// caller does not get the certificate another caller stored during the wait either.
    #[tokio::test]
    async fn get_or_issue_rechecks_ownership_after_the_lock_wait() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));
        let issuer = revocable(&clock);
        let lock = cache.domain_lock(domain);
        let held = lock.lock().await;

        let (c, i) = (Arc::clone(&cache), Arc::clone(&issuer));
        let call = tokio::spawn(async move { c.get_or_issue(domain, None, i.as_ref()).await });
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        issuer.owned.store(false, Ordering::SeqCst);
        let filled = make_bundle(domain, start, start + TimeDelta::days(90), 1);
        cache.insert(domain, filled).unwrap();
        drop(held);

        assert!(matches!(
            call.await.unwrap(),
            Err(CertError::NotCertDomain(_))
        ));
        assert_eq!(issuer.inner.calls(), 0);
    }

    /// Ownership revoked while a renewal waits for the domain lock stops the renewal.
    #[tokio::test]
    async fn a_renewal_rechecks_ownership_after_the_lock_wait() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));
        let issuer = revocable(&clock);
        let due_bundle = make_bundle(
            domain,
            start - TimeDelta::days(80),
            start + TimeDelta::days(10),
            1,
        );
        cache.insert(domain, due_bundle).unwrap();
        let _resolver = cache.resolver_for(domain, any_name()).unwrap();
        let lock = cache.domain_lock(domain);
        let held = lock.lock().await;

        let (c, i) = (Arc::clone(&cache), Arc::clone(&issuer));
        let sweep = tokio::spawn(async move { c.renew_due_domains(i.as_ref()).await });
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        issuer.owned.store(false, Ordering::SeqCst);
        drop(held);

        drop(sweep.await.unwrap());
        assert_eq!(issuer.inner.calls(), 0, "no certificate for a revoked name");
    }

    #[tokio::test]
    async fn queued_renewal_skips_issuance_after_last_resolver_drops() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let issuer = Arc::new(FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90)));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));
        let due_bundle = make_bundle(
            domain,
            start - TimeDelta::days(80),
            start + TimeDelta::days(10),
            1,
        );
        cache.insert(domain, due_bundle).unwrap();

        let resolver = cache.resolver_for(domain, any_name()).unwrap();
        let lock = cache.domain_lock(domain);
        let held = lock.lock().await;

        let c = Arc::clone(&cache);
        let i = Arc::clone(&issuer);
        let sweep = tokio::spawn(async move { c.renew_due_domains(i.as_ref()).await });
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        // Demand disappears while the queued renewal is waiting on the domain lock.
        drop(resolver);
        drop(held);

        drop(sweep.await.unwrap());
        assert_eq!(
            issuer.calls(),
            0,
            "queued renewal must not call issuer after last resolver drops"
        );
    }

    #[test]
    fn resolver_for_rejects_off_tailnet_name() {
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));
        let err = cache
            .resolver_for("example.org", any_name())
            .expect_err("off-tailnet name must be rejected");
        assert!(matches!(err, CertError::NotTailnetName(ref name) if name == "example.org"));
        assert!(
            cache.collect_due_domains(&|_| true).is_empty(),
            "rejected name must not be registered as a watcher"
        );
    }

    #[tokio::test]
    async fn insert_due_cert_wakes_sleeping_renewal_worker() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let issuer = Arc::new(FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90)));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));
        let fresh = make_bundle(domain, start, start + TimeDelta::days(90), 1);
        cache.insert(domain, fresh).unwrap();
        let _r = cache.resolver_for(domain, any_name()).unwrap();

        let mut handle = cache.spawn_renewal_loop(Arc::clone(&issuer) as Arc<dyn CertIssuer>);
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert_eq!(issuer.calls(), 0);

        // Replacing the fresh cert with an already-due cert must wake the sleeping worker.
        let due = make_bundle(
            domain,
            start - TimeDelta::days(80),
            start + TimeDelta::days(10),
            2,
        );
        cache.insert(domain, due).unwrap();
        for _ in 0..64 {
            if issuer.calls() == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            issuer.calls(),
            1,
            "insert of a due cert must wake the sleeping renewal worker"
        );
        handle.cancel();
    }

    /// DNS names are case-insensitive: case-only and trailing-dot variants share one cache entry,
    /// one watcher and one retry state.
    #[tokio::test]
    async fn domain_keys_ignore_ascii_case_and_trailing_dot() {
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let issuer = FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90));
        let cache = Arc::new(CertCache::with_clock(
            Arc::clone(&clock) as Arc<dyn CertClock>
        ));

        let bundle = make_bundle("node.tail.ts.net", start, start + TimeDelta::days(90), 1);
        cache.insert("node.tail.ts.net", bundle).unwrap();
        assert!(matches!(
            cache.status("Node.Tail.TS.net."),
            CachedCertStatus::Valid { .. }
        ));
        cache
            .get_or_issue("NODE.tail.ts.net", None, &issuer)
            .await
            .unwrap();
        assert_eq!(issuer.calls(), 0, "case variant must hit the cache");

        // A watcher registered with another case is the same domain for the renewal loop.
        let _r = cache.resolver_for("NODE.TAIL.TS.NET", any_name()).unwrap();
        assert!(
            cache
                .state
                .read()
                .unwrap()
                .watched
                .contains_key("node.tail.ts.net")
        );
    }

    /// A clock that, on its first call, installs a certificate starting one hour later and moves
    /// the clock to that time, unless the cache state lock is held (then it only reads the time).
    /// This models a renewal that lands between a reader's clock sample and its state read.
    #[derive(Debug)]
    struct RenewOnFirstNowClock {
        inner: FakeClock,
        cache: std::sync::OnceLock<std::sync::Weak<CertCache>>,
        fired: AtomicBool,
    }

    impl CertClock for RenewOnFirstNowClock {
        fn now(&self) -> DateTime<Utc> {
            let t = self.inner.now();
            let Some(cache) = self.cache.get().and_then(std::sync::Weak::upgrade) else {
                return t;
            };
            let lock_free = cache.state.try_write().is_ok();
            if lock_free && !self.fired.swap(true, Ordering::SeqCst) {
                let later = t + TimeDelta::hours(1);
                let bundle = make_bundle("node.tail.ts.net", later, later + TimeDelta::days(90), 2);
                cache.insert("node.tail.ts.net", bundle).unwrap();
                self.inner.advance(TimeDelta::hours(1));
            }
            t
        }
    }

    /// Readers judge validity with a clock sample taken after they read the entry, so a
    /// certificate installed just before the read is not reported as not yet valid.
    #[test]
    fn readers_sample_clock_after_reading_entry() {
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        for check_status in [true, false] {
            let clock = Arc::new(RenewOnFirstNowClock {
                inner: FakeClock::new(start),
                cache: std::sync::OnceLock::new(),
                fired: AtomicBool::new(true),
            });
            let cache = Arc::new(CertCache::with_clock(
                Arc::clone(&clock) as Arc<dyn CertClock>
            ));
            let old = make_bundle(
                "node.tail.ts.net",
                start - TimeDelta::days(1),
                start + TimeDelta::days(89),
                1,
            );
            cache.insert("node.tail.ts.net", old).unwrap();
            clock.cache.set(Arc::downgrade(&cache)).unwrap();
            clock.fired.store(false, Ordering::SeqCst);

            if check_status {
                assert!(matches!(
                    cache.status("node.tail.ts.net"),
                    CachedCertStatus::Valid { .. }
                ));
            } else {
                assert!(cache.resolve_for_handshake("node.tail.ts.net").is_some());
            }
        }
    }

    /// A background attempt that timed out waiting on the domain lock must not record a failure
    /// against a certificate another caller installed meanwhile; it still returns the timeout.
    #[tokio::test(start_paused = true)]
    async fn lock_timeout_does_not_mark_a_replacement_certificate_failed() {
        let domain = "node.tail.ts.net";
        let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let issuer = FakeIssuer::new(Arc::clone(&clock), TimeDelta::days(90));
        let cache = Arc::new(
            CertCache::with_clock(Arc::clone(&clock) as Arc<dyn CertClock>)
                .with_renewal_timeout(Duration::from_secs(5)),
        );
        let _r = cache.resolver_for(domain, any_name()).unwrap();

        // A foreground issuance holds the lock and installs a new certificate while the
        // background attempt waits on it.
        let lock = cache.domain_lock(domain);
        let held = lock.lock().await;
        let (sweep, ()) = tokio::join!(cache.renew_due_domains(&issuer), async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let fresh = make_bundle(domain, start, start + TimeDelta::days(90), 7);
            cache.insert(domain, fresh).unwrap();
        });
        drop(held);

        assert_eq!(sweep.len(), 1);
        assert!(sweep[0].1.is_err(), "the timeout is still reported");
        assert_eq!(cache.consecutive_failures(domain), 0);
        assert_eq!(issuer.calls(), 0);
    }

    /// Spawning the renewal loop without a Tokio runtime is an error, not a panic.
    #[test]
    fn try_spawn_renewal_loop_without_runtime_errors() {
        let cache = Arc::new(CertCache::new());
        let clock = Arc::new(FakeClock::new(
            Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        ));
        let issuer = Arc::new(FakeIssuer::new(clock, TimeDelta::days(90)));
        assert!(
            cache
                .try_spawn_renewal_loop(issuer as Arc<dyn CertIssuer>)
                .is_err()
        );
    }

    /// Restarts of a node with a folder for its certificates. Each cache here is a new start.
    #[cfg(feature = "acme")]
    mod stored {
        use std::path::{Path, PathBuf};

        use super::*;

        const NAME: &str = "stored.tail1234.ts.net";

        struct Rig {
            dir: PathBuf,
            clock: Arc<FakeClock>,
            ca: FakeIssuer,
        }

        impl Rig {
            fn new(name: &str) -> Self {
                let dir = std::env::temp_dir()
                    .join(format!("ts-cert-restart-{name}-{}", std::process::id()));
                drop(std::fs::remove_dir_all(&dir));
                drop(std::fs::remove_file(&dir));
                let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
                let clock = Arc::new(FakeClock::new(start));
                let ca = FakeIssuer::new(clock.clone(), TimeDelta::days(90));
                Self { dir, clock, ca }
            }

            fn start(&self) -> CertCache {
                CertCache::with_clock(self.clock.clone()).with_dir(&self.dir)
            }

            fn file(&self) -> PathBuf {
                self.dir.join(format!("{NAME}.pem"))
            }

            async fn get(&self, cache: &CertCache) -> Result<CertBundle, CertError> {
                cache.get_or_issue(NAME, None, &self.ca).await
            }
        }

        impl Drop for Rig {
            fn drop(&mut self) {
                drop(std::fs::remove_dir_all(&self.dir));
                drop(std::fs::remove_file(&self.dir));
            }
        }

        fn text(path: &Path) -> String {
            std::fs::read_to_string(path).unwrap()
        }

        #[tokio::test]
        async fn a_restart_orders_no_new_certificate() {
            let rig = Rig::new("restart");
            let first = rig.get(&rig.start()).await.unwrap();
            for _ in 0..6 {
                let again = rig.get(&rig.start()).await.unwrap();
                assert_eq!(again.cert_chain_pem, first.cert_chain_pem);
                assert_eq!(again.key_pem.trim(), first.key_pem.trim());
                assert_eq!(again.certified.cert, first.certified.cert);
            }
            assert_eq!(rig.ca.calls(), 1);

            // Other names have their own file.
            let wildcard = format!("*.{NAME}");
            for _ in 0..2 {
                let cache = rig.start();
                cache.get_or_issue(&wildcard, None, &rig.ca).await.unwrap();
                assert_eq!(rig.ca.calls(), 2);
            }
            rig.get(&rig.start()).await.unwrap();
            assert_eq!(rig.ca.calls(), 2);
        }

        /// A name that control does not list is refused, whatever is stored.
        #[tokio::test]
        async fn a_stored_certificate_of_a_withdrawn_name_is_not_used() {
            struct Withdrawn;
            impl CertIssuer for Withdrawn {
                fn issue(
                    &self,
                    _: &str,
                ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>>
                {
                    panic!("no order for a name that is not ours")
                }
                fn owns(&self, _: &str) -> bool {
                    false
                }
            }
            let rig = Rig::new("withdrawn");
            rig.get(&rig.start()).await.unwrap();
            let err = rig
                .start()
                .get_or_issue(NAME, None, &Withdrawn)
                .await
                .unwrap_err();
            assert!(matches!(err, CertError::NotCertDomain(_)), "{err}");
            assert!(rig.file().exists());
        }

        /// A certificate that is due but still valid is used at once, and renewed in the background.
        #[tokio::test]
        async fn a_stored_certificate_that_is_due_is_used_and_renewed() {
            let rig = Rig::new("due");
            let old = rig.get(&rig.start()).await.unwrap();
            rig.clock.advance(TimeDelta::days(61));
            let cache = rig.start();
            let used = rig.get(&cache).await.unwrap();
            assert_eq!(used.cert_chain_pem, old.cert_chain_pem);
            assert_eq!(rig.ca.calls(), 1);

            let renewed = cache.renew_due_domains(&rig.ca).await;
            assert!(matches!(&renewed[..], [(_, Ok(()))]), "{renewed:?}");
            assert_eq!(rig.ca.calls(), 2);
            let after = rig.get(&rig.start()).await.unwrap();
            assert_ne!(after.cert_chain_pem, old.cert_chain_pem);
            assert_eq!(rig.ca.calls(), 2);
        }

        /// A file that is of no use costs one order. It stays until the new certificate is there.
        #[tokio::test]
        async fn a_useless_file_costs_one_order_and_stays_until_it_succeeds() {
            for what in ["expired", "damaged", "other-name"] {
                let rig = Rig::new(what);
                rig.get(&rig.start()).await.unwrap();
                match what {
                    "expired" => rig.clock.advance(TimeDelta::days(91)),
                    "damaged" => std::fs::write(rig.file(), &text(&rig.file())[..300]).unwrap(),
                    _ => {
                        let now = rig.clock.now();
                        let end = now + TimeDelta::days(90);
                        let other = make_bundle("b.tail1234.ts.net", now, end, 7);
                        let pem = format!("{}{}", other.key_pem, other.cert_chain_pem);
                        std::fs::write(rig.file(), pem).unwrap();
                    }
                }
                let old = text(&rig.file());

                rig.ca.set_fail(true);
                rig.get(&rig.start()).await.unwrap_err();
                assert_eq!(rig.ca.calls(), 2, "{what}");
                assert_eq!(
                    text(&rig.file()),
                    old,
                    "{what}: a failed order leaves the file"
                );

                rig.ca.set_fail(false);
                rig.get(&rig.start()).await.unwrap();
                rig.get(&rig.start()).await.unwrap();
                assert_eq!(
                    rig.ca.calls(),
                    3,
                    "{what}: one order that succeeds is enough"
                );
            }
        }

        /// The background loop waits after a failed order, also with a useless file on disk.
        #[tokio::test]
        async fn the_wait_after_a_failed_renewal_holds() {
            let rig = Rig::new("backoff");
            rig.get(&rig.start()).await.unwrap();
            let cache = Arc::new(rig.start());
            let listener: Arc<dyn CertIssuer> =
                Arc::new(FakeIssuer::new(rig.clock.clone(), TimeDelta::days(90)));
            let _watched = cache.resolver_for(NAME, listener).unwrap();
            rig.clock.advance(TimeDelta::days(91));
            rig.ca.set_fail(true);
            for _ in 0..5 {
                cache.renew_due_domains(&rig.ca).await;
            }
            assert_eq!(rig.ca.calls(), 2, "the first one and one that failed");
            assert_eq!(cache.consecutive_failures(NAME), 1);
        }

        /// A host without a battery for its clock starts in the past. It uses its stored certificate, asks the
        /// CA nothing and warns once. When the clock is right, there is still no order, and the renewal
        /// comes on time.
        #[tokio::test]
        #[tracing_test::traced_test]
        async fn a_clock_that_is_behind_costs_no_order_and_delays_no_renewal() {
            let rig = Rig::new("clock");
            let stored = rig.get(&rig.start()).await.unwrap();
            // A second name must not bring a second warning.
            let wildcard = format!("*.{NAME}");
            let first = rig.start();
            first.get_or_issue(&wildcard, None, &rig.ca).await.unwrap();
            let right = rig.clock.now();
            rig.clock.set_wall(TimeDelta::days(-20_000));

            let cache = Arc::new(rig.start());
            let ours: Arc<dyn CertIssuer> =
                Arc::new(FakeIssuer::new(rig.clock.clone(), TimeDelta::days(90)));
            let listener = cache.resolver_for(NAME, ours).unwrap();
            for _ in 0..3 {
                let used = rig.get(&cache).await.unwrap();
                assert_eq!(used.cert_chain_pem, stored.cert_chain_pem);
                cache.get_or_issue(&wildcard, None, &rig.ca).await.unwrap();
                assert!(cache.resolve_for_handshake(NAME).is_some());
                assert!(cache.renew_due_domains(&rig.ca).await.is_empty());
            }
            assert!(cache.next_wakeup_delay().unwrap() <= CERT_REFRESH_INTERVAL);
            logs_assert(|lines| {
                let warned = |l: &&&str| l.contains("the clock of this host is behind");
                match lines.iter().filter(warned).count() {
                    1 => Ok(()),
                    n => Err(format!("{n} warnings")),
                }
            });

            rig.clock.set_wall(right - rig.clock.now());
            rig.get(&cache).await.unwrap();
            assert_eq!(rig.ca.calls(), 2);

            rig.clock
                .advance(TimeDelta::days(60) + TimeDelta::seconds(1));
            let renewed = cache.renew_due_domains(&rig.ca).await;
            assert!(matches!(&renewed[..], [(_, Ok(()))]), "{renewed:?}");
            assert_eq!(rig.ca.calls(), 3);
            drop(listener);
        }

        /// A first certificate that is ordered while the clock is behind is used and stored: one order.
        #[tokio::test]
        async fn a_first_order_with_a_clock_that_is_behind_is_the_only_one() {
            let rig = Rig::new("clock-first");
            struct RealTime<'a>(&'a FakeIssuer, DateTime<Utc>);
            impl CertIssuer for RealTime<'_> {
                fn issue(
                    &self,
                    domain: &str,
                ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>>
                {
                    self.0.calls.fetch_add(1, Ordering::SeqCst);
                    let bundle = make_bundle(domain, self.1, self.1 + TimeDelta::days(90), 1);
                    Box::pin(async move { Ok(bundle) })
                }
            }
            let ca = RealTime(&rig.ca, rig.clock.now() + TimeDelta::days(30));
            for _ in 0..3 {
                let cache = rig.start();
                cache.get_or_issue(NAME, None, &ca).await.unwrap();
                cache.get_or_issue(NAME, None, &ca).await.unwrap();
            }
            rig.clock.advance(TimeDelta::days(31));
            rig.start().get_or_issue(NAME, None, &ca).await.unwrap();
            assert_eq!(rig.ca.calls(), 1);
        }

        /// No order while the file cannot be used safely.
        #[cfg(unix)]
        #[tokio::test]
        async fn a_file_that_cannot_be_read_stops_the_order() {
            let rig = Rig::new("link");
            rig.get(&rig.start()).await.unwrap();
            let elsewhere = rig.dir.join("elsewhere");
            std::fs::rename(rig.file(), &elsewhere).unwrap();
            std::os::unix::fs::symlink(&elsewhere, rig.file()).unwrap();
            for _ in 0..3 {
                let err = rig.get(&rig.start()).await.unwrap_err();
                assert!(matches!(err, CertError::Io(_)), "{err}");
            }
            assert_eq!(rig.ca.calls(), 1);
        }

        /// The background renewal takes a certificate that another node has stored meanwhile.
        #[tokio::test]
        async fn a_renewal_takes_a_newer_stored_certificate() {
            let rig = Rig::new("renewal-stored");
            let cache = rig.start();
            rig.get(&cache).await.unwrap();
            rig.clock.advance(TimeDelta::days(61));
            rig.get(&cache).await.unwrap();

            let other = rig.start();
            rig.get(&other).await.unwrap();
            assert!(other.renew_due_domains(&rig.ca).await[0].1.is_ok());
            let newer = rig.get(&other).await.unwrap();
            assert_eq!(rig.ca.calls(), 2);

            let renewed = cache.renew_due_domains(&rig.ca).await;
            assert!(matches!(&renewed[..], [(_, Ok(()))]), "{renewed:?}");
            assert_eq!(rig.ca.calls(), 2, "no order of its own");
            let used = rig.get(&cache).await.unwrap();
            assert_eq!(used.cert_chain_pem, newer.cert_chain_pem);
        }

        /// The background renewal orders nothing while the file cannot be used safely, and waits before it tries
        /// again. The certificate in memory stays.
        #[cfg(unix)]
        #[tokio::test]
        async fn a_file_that_cannot_be_read_stops_the_renewal() {
            let rig = Rig::new("renewal-link");
            let cache = rig.start();
            let first = rig.get(&cache).await.unwrap();
            let elsewhere = rig.dir.join("elsewhere");
            std::fs::rename(rig.file(), &elsewhere).unwrap();
            std::os::unix::fs::symlink(&elsewhere, rig.file()).unwrap();
            rig.clock.advance(TimeDelta::days(61));
            rig.get(&cache).await.unwrap();

            let renewed = cache.renew_due_domains(&rig.ca).await;
            assert!(
                matches!(&renewed[..], [(_, Err(CertError::Io(_)))]),
                "{renewed:?}"
            );
            assert_eq!(rig.ca.calls(), 1);
            assert_eq!(cache.consecutive_failures(NAME), 1);
            let used = rig.get(&cache).await.unwrap();
            assert_eq!(used.cert_chain_pem, first.cert_chain_pem);
        }

        /// A stored certificate that is older than the one in memory, for example from a backup, does not
        /// replace it.
        #[tokio::test]
        async fn an_older_stored_certificate_does_not_replace_a_newer_one() {
            let rig = Rig::new("older");
            let cache = rig.start();
            rig.get(&cache).await.unwrap();
            let old = text(&rig.file());
            rig.clock.advance(TimeDelta::days(61));
            rig.get(&cache).await.unwrap();
            assert!(cache.renew_due_domains(&rig.ca).await[0].1.is_ok());
            let newer = rig.get(&cache).await.unwrap();
            std::fs::write(rig.file(), old).unwrap();

            // The caller wants more than is left, so the file is read and an order follows, which fails.
            rig.clock.advance(TimeDelta::days(1));
            rig.ca.set_fail(true);
            let long = Duration::from_secs(90 * 24 * 60 * 60);
            let err = cache.get_or_issue(NAME, Some(long), &rig.ca).await;
            assert!(matches!(err, Err(CertError::Acme(_))), "{err:?}");
            let used = rig.get(&cache).await.unwrap();
            assert_eq!(used.cert_chain_pem, newer.cert_chain_pem);
        }

        /// Control withdraws the name during the order, and gives it back later. The certificate counts for
        /// the limits of the CA, so it is stored, and nothing is ordered again.
        #[tokio::test]
        async fn a_certificate_is_stored_when_the_name_is_withdrawn_during_the_order() {
            struct Withdraws<'a>(&'a FakeIssuer, AtomicBool);
            impl CertIssuer for Withdraws<'_> {
                fn issue(
                    &self,
                    domain: &str,
                ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>>
                {
                    self.1.store(false, Ordering::SeqCst);
                    self.0.issue(domain)
                }
                fn owns(&self, _: &str) -> bool {
                    self.1.load(Ordering::SeqCst)
                }
            }
            let rig = Rig::new("withdrawn-late");
            let ca = Withdraws(&rig.ca, AtomicBool::new(true));
            let refused = rig.start().get_or_issue(NAME, None, &ca).await;
            assert!(
                matches!(refused, Err(CertError::NotCertDomain(_))),
                "{refused:?}"
            );
            rig.get(&rig.start()).await.unwrap();
            assert_eq!(rig.ca.calls(), 1, "the stored one");
        }

        /// Control withdraws the name while the stored certificate is read. The caller does not get it, and the
        /// background loop orders no other one.
        #[tokio::test]
        async fn a_name_withdrawn_while_the_file_is_read_gets_no_certificate() {
            /// The name is gone as soon as the cache has something for it.
            struct Withdrawn<'a>(&'a Rig, &'a CertCache);
            impl CertIssuer for Withdrawn<'_> {
                fn issue(
                    &self,
                    domain: &str,
                ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>>
                {
                    self.0.ca.issue(domain)
                }
                fn owns(&self, _: &str) -> bool {
                    self.1.status(NAME) == CachedCertStatus::Missing
                }
            }
            let rig = Rig::new("withdrawn-read");
            rig.get(&rig.start()).await.unwrap();

            let cache = rig.start();
            let got = cache
                .get_or_issue(NAME, None, &Withdrawn(&rig, &cache))
                .await;
            assert!(matches!(got, Err(CertError::NotCertDomain(_))), "{got:?}");

            // The stored one is due, so an order would follow.
            rig.clock.advance(TimeDelta::days(61));
            let cache = Arc::new(rig.start());
            let _watched = cache.resolver_for(NAME, any_name()).unwrap();
            let renewed = cache.renew_due_domains(&Withdrawn(&rig, &cache)).await;
            assert!(matches!(&renewed[..], [(_, Ok(()))]), "{renewed:?}");
            assert_eq!(rig.ca.calls(), 1, "only the first one");
        }

        /// A stored certificate says nothing about the CA. When one that is too short for the caller comes from
        /// the folder, a rate limit goes on.
        #[tokio::test]
        async fn a_stored_certificate_does_not_end_a_rate_limit() {
            let rig = Rig::new("limit-stored");
            let day = 24 * 60 * 60;
            let ca = LimitedOnce {
                inner: FakeIssuer::new(rig.clock.clone(), TimeDelta::days(90)),
                retry_after: Some(Duration::from_secs(day)),
            };
            let cache = rig.start();
            cache.get_or_issue(NAME, None, &ca).await.unwrap_err();

            // Another node with this folder gets one.
            rig.get(&rig.start()).await.unwrap();
            let long = Some(Duration::from_secs(100 * day));
            match cache.get_or_issue(NAME, long, &ca).await {
                Err(CertError::RateLimited { retry_after, .. }) => {
                    assert_eq!(retry_after, Some(Duration::from_secs(day)));
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(ca.inner.calls(), 1, "the CA was left alone");
            cache.get_or_issue(NAME, None, &ca).await.unwrap();
        }

        /// The wait after a failed renewal goes on when a certificate that is due itself comes from the folder.
        /// One that is not due ends it.
        #[tokio::test]
        async fn a_stored_certificate_ends_the_wait_only_if_it_is_not_due() {
            for (age, failures) in [(70, 1), (10, 0)] {
                let rig = Rig::new(&format!("wait-{age}"));
                let cache = Arc::new(rig.start());
                let _watched = cache.resolver_for(NAME, any_name()).unwrap();
                rig.ca.set_fail(true);
                assert!(cache.renew_due_domains(&rig.ca).await[0].1.is_err());

                let from = rig.clock.now() - TimeDelta::days(age);
                let other = make_bundle(NAME, from, from + TimeDelta::days(90), 7);
                let pem = format!("{}{}", other.key_pem, other.cert_chain_pem);
                std::fs::create_dir_all(&rig.dir).unwrap();
                std::fs::write(rig.file(), pem).unwrap();
                let got = rig.get(&cache).await.unwrap();
                assert_eq!(got.certified.cert, other.certified.cert);
                assert_eq!(cache.consecutive_failures(NAME), failures, "{age} days old");
                assert!(cache.renew_due_domains(&rig.ca).await.is_empty());
                assert_eq!(rig.ca.calls(), 1);
            }
        }

        /// A caller that leaves while its certificate is written does not let the next one start: that one would
        /// read the old file and order again.
        #[test]
        fn the_lock_of_a_name_lasts_until_the_file_is_written() {
            use futures_util::FutureExt as _;

            // The one thread for files is busy from the order on, so the write has to wait.
            let runtime = tokio::runtime::Builder::new_current_thread()
                .max_blocking_threads(1)
                .build()
                .unwrap();
            struct Busy<'a>(&'a Rig, Mutex<Option<std::sync::mpsc::Receiver<()>>>);
            impl CertIssuer for Busy<'_> {
                fn issue(
                    &self,
                    domain: &str,
                ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>>
                {
                    let busy = self.1.lock().unwrap().take().unwrap();
                    drop(tokio::task::spawn_blocking(move || busy.recv()));
                    self.0.ca.issue(domain)
                }
            }
            runtime.block_on(async {
                let rig = Rig::new("write");
                let (release, busy) = std::sync::mpsc::channel();
                let ca = Busy(&rig, Mutex::new(Some(busy)));
                let cache = rig.start();
                let mut call = Box::pin(cache.get_or_issue(NAME, None, &ca));
                while rig.ca.calls() == 0 {
                    assert!((&mut call).now_or_never().is_none());
                    tokio::task::yield_now().await;
                }
                drop(call);
                let lock = cache.domain_lock(NAME);
                assert!(!rig.file().exists());
                assert!(lock.try_lock().is_err(), "the write is still to come");

                release.send(()).unwrap();
                rig.get(&cache).await.unwrap();
                assert_eq!(rig.ca.calls(), 1, "the next caller finds the file");
            });
        }

        /// Two nodes of one process with the same folder, and two callers of each, place one order.
        #[tokio::test]
        async fn callers_at_once_place_one_order() {
            let rig = Rig::new("at-once");
            let (a, b) = (rig.start(), rig.start());
            let got = tokio::join!(rig.get(&a), rig.get(&a), rig.get(&b), rig.get(&b));
            let chain = got.0.unwrap().cert_chain_pem;
            for other in [got.1, got.2, got.3] {
                assert_eq!(other.unwrap().cert_chain_pem, chain);
            }
            assert_eq!(rig.ca.calls(), 1);
        }

        /// A certificate that cannot be stored is used all the same.
        #[tokio::test]
        async fn a_certificate_that_cannot_be_stored_is_used() {
            let rig = Rig::new("full");
            std::fs::create_dir_all(rig.dir.parent().unwrap()).unwrap();
            let cache = rig.start();
            // The folder can be read when the order starts, and is a file when it ends.
            struct Breaks<'a>(&'a Rig);
            impl CertIssuer for Breaks<'_> {
                fn issue(
                    &self,
                    domain: &str,
                ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>>
                {
                    std::fs::write(&self.0.dir, "not a folder").unwrap();
                    self.0.ca.issue(domain)
                }
            }
            let ca = Breaks(&rig);
            let first = cache.get_or_issue(NAME, None, &ca).await.unwrap();
            let again = cache.get_or_issue(NAME, None, &ca).await.unwrap();
            assert_eq!(again.cert_chain_pem, first.cert_chain_pem);
            assert_eq!(rig.ca.calls(), 1);
        }

        /// Without a folder there is one warning, with the first order. A call that stops before the order, because
        /// control has not answered yet, gives none, and neither does a cache with a folder.
        #[tokio::test]
        #[tracing_test::traced_test]
        async fn a_missing_folder_gives_one_warning_with_the_first_order() {
            struct NoControl;
            impl CertIssuer for NoControl {
                fn issue(
                    &self,
                    _: &str,
                ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>>
                {
                    Box::pin(async { Err(CertError::NoNetmap) })
                }
            }
            let rig = Rig::new("warning");
            rig.get(&rig.start()).await.unwrap();
            let cache = CertCache::with_clock(rig.clock.clone());
            let err = cache.get_or_issue(NAME, None, &NoControl).await;
            assert!(matches!(err, Err(CertError::NoNetmap)));
            assert!(!logs_contain("no folder for certificates"));

            rig.get(&cache).await.unwrap();
            let wildcard = format!("*.{NAME}");
            cache.get_or_issue(&wildcard, None, &rig.ca).await.unwrap();
            logs_assert(|lines| {
                let warned = |l: &&&str| l.contains("no folder for certificates");
                match lines.iter().filter(warned).count() {
                    1 => Ok(()),
                    n => Err(format!("{n} warnings")),
                }
            });
        }

        /// A cache without a folder has one account key for all its orders too.
        #[tokio::test]
        async fn a_cache_without_a_folder_keeps_one_account_key() {
            let cache = CertCache::new();
            let first = cache.account_key().await.unwrap().public_xy();
            assert_eq!(cache.account_key().await.unwrap().public_xy(), first);
        }

        /// A key never gets into an error or a log line.
        #[tokio::test]
        #[tracing_test::traced_test]
        async fn no_error_or_log_line_has_a_part_of_a_key() {
            let rig = Rig::new("secret");
            let bundle = rig.get(&rig.start()).await.unwrap();
            // A header in the middle of the base64 is what a parser likes to quote.
            let secret = bundle.key_pem.lines().nth(1).unwrap().to_owned();
            let account = rig.dir.join("acme-account.key.pem");
            let broken = format!(
                "-----BEGIN PRIVATE KEY----{secret}\n{}",
                bundle.cert_chain_pem
            );
            std::fs::write(rig.file(), &broken).unwrap();
            std::fs::write(&account, &broken).unwrap();
            rig.ca.set_fail(true);
            let cache = rig.start();
            let err = rig.get(&cache).await.unwrap_err();
            cache.account_key().await.unwrap();
            assert!(!format!("{err} {err:?} {cache:?}").contains(&secret));
            assert!(logs_contain("cannot be used"), "the stored certificate");
            assert!(logs_contain("is damaged"), "the account key");
            assert!(!logs_contain(&secret));
        }
    }

    /// An issuer whose CA refuses the first order with a rate limit.
    struct LimitedOnce {
        inner: FakeIssuer,
        retry_after: Option<Duration>,
    }

    impl CertIssuer for LimitedOnce {
        fn issue(
            &self,
            domain: &str,
        ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>> {
            let issue = self.inner.issue(domain);
            Box::pin(async move {
                let bundle = issue.await;
                if self.inner.calls() == 1 {
                    return Err(CertError::RateLimited {
                        retry_after: self.retry_after,
                        detail: "too many".into(),
                    });
                }
                bundle
            })
        }
    }

    /// A clock that is set back does not make a rate limit longer than the CA asked for, neither for
    /// callers nor for the background loop. A clock that is set forward ends it.
    #[tokio::test]
    async fn a_set_clock_does_not_make_a_rate_limit_longer() {
        let domain = "node.tailnet.ts.net";
        let wait = Duration::from_secs(7200);
        for (set, left) in [
            (TimeDelta::days(-30), wait),
            (TimeDelta::hours(2), Duration::ZERO),
        ] {
            for background in [false, true] {
                let start = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
                let clock = Arc::new(FakeClock::new(start));
                let cache = Arc::new(CertCache::with_clock(clock.clone()));
                let issuer = LimitedOnce {
                    inner: FakeIssuer::new(clock.clone(), TimeDelta::days(90)),
                    retry_after: Some(wait),
                };
                let _watched = cache.resolver_for(domain, any_name()).unwrap();
                assert!(cache.renew_due_domains(&issuer).await[0].1.is_err());

                clock.set_wall(set);
                assert_eq!(
                    cache.next_wakeup_delay(),
                    Some(left.min(CERT_REFRESH_INTERVAL))
                );
                if !left.is_zero() {
                    match cache.get_or_issue(domain, None, &issuer).await {
                        Err(CertError::RateLimited { retry_after, .. }) => {
                            assert_eq!(retry_after, Some(left));
                        }
                        other => panic!("{other:?}"),
                    }
                    clock.advance(TimeDelta::from_std(left).unwrap());
                }
                assert_eq!(issuer.inner.calls(), 1);
                if background {
                    assert!(cache.renew_due_domains(&issuer).await[0].1.is_ok());
                } else {
                    cache.get_or_issue(domain, None, &issuer).await.unwrap();
                }
            }
        }
    }

    /// An issuer whose CA refuses the first order with a rate limit, and then fails each time.
    #[derive(Default)]
    struct LimitedThenBroken(AtomicUsize);

    impl CertIssuer for LimitedThenBroken {
        fn issue(
            &self,
            _domain: &str,
        ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>> {
            let first = self.0.fetch_add(1, Ordering::SeqCst) == 0;
            Box::pin(async move {
                Err(if first {
                    CertError::RateLimited {
                        retry_after: Some(Duration::from_secs(7200)),
                        detail: "too many".into(),
                    }
                } else {
                    CertError::Acme("broken".into())
                })
            })
        }
    }

    /// A rate limit that ended because the clock was set forward stays over when the clock is set
    /// back, also if the order after it failed.
    #[tokio::test]
    async fn a_rate_limit_that_is_over_does_not_come_back() {
        let domain = "node.tailnet.ts.net";
        for background in [false, true] {
            let start = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
            let clock = Arc::new(FakeClock::new(start));
            let cache = Arc::new(CertCache::with_clock(clock.clone()));
            let issuer = LimitedThenBroken::default();
            let _watched = cache.resolver_for(domain, any_name()).unwrap();
            cache.get_or_issue(domain, None, &issuer).await.unwrap_err();

            clock.set_wall(TimeDelta::hours(2));
            if background {
                assert!(cache.renew_due_domains(&issuer).await[0].1.is_err());
            } else {
                cache.get_or_issue(domain, None, &issuer).await.unwrap_err();
            }
            assert_eq!(issuer.0.load(Ordering::SeqCst), 2);

            clock.set_wall(TimeDelta::hours(-2));
            match cache.get_or_issue(domain, None, &issuer).await {
                Err(CertError::Acme(_)) => {}
                other => panic!("background {background}: {other:?}"),
            }
            assert_eq!(issuer.0.load(Ordering::SeqCst), 3);
        }
    }

    /// Neither a caller nor the background loop orders again before a rate limit is over, also if
    /// the limit is longer than the backoff of the loop.
    #[tokio::test]
    async fn a_rate_limit_holds_back_callers_and_the_renewal_loop() {
        let domain = "node.tailnet.ts.net";
        for (retry_after, wait) in [(Some(7200), 7200), (None, INITIAL_RETRY_BACKOFF.as_secs())] {
            for background_first in [false, true] {
                let what = format!("{retry_after:?} {background_first}");
                let start = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
                let clock = Arc::new(FakeClock::new(start));
                let cache = Arc::new(CertCache::with_clock(clock.clone()));
                let issuer = LimitedOnce {
                    inner: FakeIssuer::new(clock.clone(), TimeDelta::days(90)),
                    retry_after: retry_after.map(Duration::from_secs),
                };
                let _watched = cache.resolver_for(domain, any_name()).unwrap();
                if background_first {
                    assert!(cache.renew_due_domains(&issuer).await[0].1.is_err());
                } else {
                    cache.get_or_issue(domain, None, &issuer).await.unwrap_err();
                }
                assert_eq!(issuer.inner.calls(), 1);

                clock.advance(TimeDelta::seconds(wait as i64 - 1));
                match cache.get_or_issue(domain, None, &issuer).await {
                    Err(CertError::RateLimited { retry_after, .. }) => {
                        assert_eq!(retry_after, Some(Duration::from_secs(1)), "{what}");
                    }
                    other => panic!("{what}: {other:?}"),
                }
                assert!(cache.renew_due_domains(&issuer).await.is_empty(), "{what}");
                assert_eq!(cache.next_wakeup_delay(), Some(Duration::from_secs(1)));
                assert_eq!(issuer.inner.calls(), 1, "{what}: the CA was left alone");

                clock.advance(TimeDelta::seconds(1));
                if background_first {
                    assert!(cache.renew_due_domains(&issuer).await[0].1.is_ok());
                } else {
                    cache.get_or_issue(domain, None, &issuer).await.unwrap();
                }
                assert_eq!(issuer.inner.calls(), 2, "{what}");
            }
        }
    }
    /// The time that the CA names for a renewal.
    #[cfg(feature = "acme")]
    mod renewal_info {
        use super::*;

        const NAME: &str = "advised.tail1234.ts.net";
        const HOUR: Duration = Duration::from_secs(60 * 60);

        type Answer = Result<Option<RenewalInfo>, CertError>;

        /// A CA with renewal information. Its certificates last 90 days.
        struct Ca {
            clock: Arc<FakeClock>,
            answer: Mutex<Box<dyn Fn(DateTime<Utc>) -> Answer + Send>>,
            /// The IDs that it was asked for.
            asked: Mutex<Vec<String>>,
            /// What each order replaces.
            orders: Mutex<Vec<Option<String>>>,
            allowed: AtomicBool,
            silent: AtomicBool,
        }

        impl Ca {
            fn answers(&self, answer: impl Fn(DateTime<Utc>) -> Answer + Send + 'static) {
                *self.answer.lock().unwrap() = Box::new(answer);
            }

            fn asked(&self) -> usize {
                self.asked.lock().unwrap().len()
            }

            fn orders(&self) -> Vec<Option<String>> {
                self.orders.lock().unwrap().clone()
            }

            fn order(&self, domain: &str, replaces: Option<&str>) -> CertBundle {
                let mut orders = self.orders.lock().unwrap();
                orders.push(replaces.map(str::to_owned));
                bundle(domain, self.clock.now(), orders.len() as u64)
            }
        }

        impl CertIssuer for Ca {
            fn issue(
                &self,
                domain: &str,
            ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>>
            {
                let bundle = self.order(domain, None);
                Box::pin(async { Ok(bundle) })
            }

            fn renew(
                &self,
                domain: &str,
                replaces: &str,
            ) -> Pin<Box<dyn Future<Output = Result<CertBundle, CertError>> + Send + '_>>
            {
                let bundle = self.order(domain, Some(replaces));
                Box::pin(async { Ok(bundle) })
            }

            fn renewal_info(
                &self,
                cert_id: &str,
            ) -> Pin<Box<dyn Future<Output = Answer> + Send + '_>> {
                self.asked.lock().unwrap().push(cert_id.to_owned());
                let answer = self.answer.lock().unwrap()(self.clock.now());
                Box::pin(async move {
                    if self.silent.load(Ordering::SeqCst) {
                        std::future::pending::<()>().await;
                    }
                    answer
                })
            }

            fn owns(&self, _: &str) -> bool {
                self.allowed.load(Ordering::SeqCst)
            }
        }

        fn bundle(domain: &str, from: DateTime<Utc>, serial: u64) -> CertBundle {
            make_bundle_with(domain, from, from + TimeDelta::days(90), serial, true)
        }

        fn window(start: DateTime<Utc>, end: DateTime<Utc>) -> Answer {
            Ok(Some(RenewalInfo {
                start,
                end,
                explanation_url: None,
                retry_after: None,
            }))
        }

        fn refused(retry_after: Option<Duration>) -> Answer {
            Err(CertError::RateLimited {
                retry_after,
                detail: "too many".into(),
            })
        }

        /// The start of the certificate in each [`rig`].
        fn start() -> DateTime<Utc> {
            Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap()
        }

        fn day(n: i64) -> DateTime<Utc> {
            start() + TimeDelta::days(n)
        }

        fn id(bundle: &CertBundle) -> String {
            cert_renewal_id(&bundle.certified.cert[0]).unwrap()
        }

        /// A cache with a new certificate for [`NAME`], and a CA that says nothing about it.
        fn rig() -> (Arc<FakeClock>, Arc<CertCache>, Arc<Ca>) {
            let clock = Arc::new(FakeClock::new(start()));
            let cache = Arc::new(CertCache::with_clock(clock.clone()));
            cache.insert(NAME, bundle(NAME, start(), 1000)).unwrap();
            let ca = Arc::new(Ca {
                clock: clock.clone(),
                answer: Mutex::new(Box::new(|_| Ok(None))),
                asked: Mutex::default(),
                orders: Mutex::default(),
                allowed: AtomicBool::new(true),
                silent: AtomicBool::new(false),
            });
            (clock, cache, ca)
        }

        /// Do what the loop does when it is time to ask, and report how often it asked.
        async fn ask(cache: &CertCache, ca: &Ca) -> usize {
            let questions = cache.take_questions(&|d| ca.owns(d));
            let count = questions.len();
            for question in questions {
                cache.ask_renewal_time(question, ca).await;
            }
            count
        }

        fn renew_at(cache: &CertCache) -> DateTime<Utc> {
            cache.state.read().unwrap().entries[NAME].renew_at
        }

        /// The renewal is at a random place in the window. A new answer with the same window moves nothing, and
        /// one with another window keeps the place. Lookups and the loop both go by it, also if it is later
        /// than 2/3 of the lifetime.
        #[tokio::test]
        async fn the_renewal_is_at_one_place_in_the_window_of_the_ca() {
            let mut places = BTreeSet::new();
            for _ in 0..8 {
                let (clock, cache, ca) = rig();
                let _watched = cache.resolver_for(NAME, ca.clone()).unwrap();
                assert_eq!(renew_at(&cache), day(60), "before the first answer");
                ca.answers(|_| window(day(70), day(72)));
                assert_eq!(ask(&cache, &ca).await, 1);
                let first = renew_at(&cache);
                assert!((day(70)..day(72)).contains(&first), "{first}");
                places.insert(first);

                clock.advance(TimeDelta::hours(7));
                assert_eq!(ask(&cache, &ca).await, 1);
                assert_eq!(renew_at(&cache), first, "the same window");

                ca.answers(|_| window(day(74), day(76)));
                clock.advance(TimeDelta::hours(7));
                assert_eq!(ask(&cache, &ca).await, 1);
                let moved = renew_at(&cache);
                assert_eq!(moved, first + TimeDelta::days(4));

                clock.advance(day(73) - clock.now());
                cache.get_or_issue(NAME, None, ca.as_ref()).await.unwrap();
                assert!(cache.renew_due_domains(ca.as_ref()).await.is_empty());
                clock.advance(moved - clock.now() + TimeDelta::seconds(1));
                assert!(cache.renew_due_domains(ca.as_ref()).await[0].1.is_ok());
                assert_eq!(ca.orders().len(), 1);
                assert!(renew_at(&cache) > clock.now() + TimeDelta::days(59));
            }
            assert!(places.len() > 1, "each node has its own place");
        }

        /// The CA revokes a certificate. The window in the past means now, and the order names that certificate.
        /// A call without a listener gets the old one at once and starts the renewal.
        #[tokio::test]
        async fn a_window_in_the_past_means_now() {
            let (clock, cache, ca) = rig();
            let old = cache.get_or_issue(NAME, None, ca.as_ref()).await.unwrap();
            clock.advance(TimeDelta::days(10));
            ca.answers(|now| window(now - TimeDelta::hours(2), now - TimeDelta::hours(1)));
            assert_eq!(ask(&cache, &ca).await, 1);
            assert!(cache.renew_due_domains(ca.as_ref()).await.is_empty());
            let used = cache.get_or_issue(NAME, None, ca.as_ref()).await.unwrap();
            assert_eq!(used.cert_chain_pem, old.cert_chain_pem);
            assert!(cache.renew_due_domains(ca.as_ref()).await[0].1.is_ok());
            assert_eq!(ca.orders(), [Some(id(&old))]);
        }

        /// An answer that is of no use changes nothing: 2/3 of the lifetime before a good answer, and that answer
        /// after it.
        #[tokio::test]
        async fn a_useless_answer_changes_nothing() {
            type Useless = fn(DateTime<Utc>) -> Answer;
            let useless: [(&str, Useless); 6] = [
                ("empty", |_| window(day(10), day(10))),
                ("reversed", |_| window(day(11), day(10))),
                ("after the end", |_| window(day(10), day(91))),
                ("huge", |_| {
                    window(DateTime::<Utc>::MIN_UTC, DateTime::<Utc>::MAX_UTC)
                }),
                ("error", |_| Err(CertError::Acme("broken".into()))),
                ("rate limit", |_| refused(None)),
            ];
            for (what, answer) in useless {
                let (clock, cache, ca) = rig();
                let _watched = cache.resolver_for(NAME, ca.clone()).unwrap();
                ca.answers(answer);
                assert_eq!(ask(&cache, &ca).await, 1);
                assert_eq!(renew_at(&cache), day(60), "{what}");

                ca.answers(|_| window(day(20), day(21)));
                clock.advance(TimeDelta::minutes(1));
                assert_eq!(ask(&cache, &ca).await, 1, "{what}: a try soon after");
                let good = renew_at(&cache);
                assert!((day(20)..day(21)).contains(&good), "{what}: {good}");

                ca.answers(answer);
                clock.advance(TimeDelta::hours(6));
                assert_eq!(ask(&cache, &ca).await, 1);
                assert_eq!(renew_at(&cache), good, "{what}");
            }
        }

        /// The CA is asked again when it says so, but within one hour and one day. After errors there are three tries
        /// soon, and then one each six hours. The loop sleeps that long too.
        #[tokio::test]
        async fn the_ca_is_asked_again_within_limits() {
            let good = |retry_after: Option<Duration>| -> Answer {
                Ok(Some(RenewalInfo {
                    start: day(50),
                    end: day(51),
                    explanation_url: None,
                    retry_after,
                }))
            };
            let minutes = |n: u64| Duration::from_secs(n * 60);
            let broken = |_| Err(CertError::Acme("broken".into()));
            type Ask = Box<dyn Fn(DateTime<Utc>) -> Answer + Send>;
            let cases: Vec<(&str, Ask, Vec<Duration>)> = vec![
                ("none", Box::new(move |_| good(None)), vec![HOUR * 6; 2]),
                (
                    "tiny",
                    Box::new(move |_| good(Some(Duration::ZERO))),
                    vec![HOUR; 2],
                ),
                (
                    "given",
                    Box::new(move |_| good(Some(HOUR * 5))),
                    vec![HOUR * 5; 2],
                ),
                (
                    "huge",
                    Box::new(move |_| good(Some(Duration::MAX))),
                    vec![HOUR * 24; 2],
                ),
                (
                    "no renewal information",
                    Box::new(|_| Ok(None)),
                    vec![HOUR * 24; 2],
                ),
                (
                    "errors",
                    Box::new(broken),
                    vec![minutes(1), minutes(2), minutes(4), HOUR * 6, HOUR * 6],
                ),
                (
                    "limit",
                    Box::new(|_| refused(Some(HOUR * 3))),
                    vec![HOUR * 3, HOUR * 3, HOUR * 3, HOUR * 6],
                ),
                (
                    "short limit",
                    Box::new(|_| refused(Some(Duration::from_secs(1)))),
                    vec![HOUR; 3],
                ),
            ];
            for (what, answer, waits) in cases {
                let (clock, cache, ca) = rig();
                let _watched = cache.resolver_for(NAME, ca.clone()).unwrap();
                ca.answers(answer);
                assert_eq!(cache.next_wakeup_delay(), Some(Duration::ZERO), "{what}");
                assert_eq!(ask(&cache, &ca).await, 1);
                for wait in waits {
                    assert_eq!(
                        cache.next_wakeup_delay(),
                        Some(wait.min(CERT_REFRESH_INTERVAL)),
                        "{what}"
                    );
                    clock.advance(TimeDelta::from_std(wait).unwrap() - TimeDelta::seconds(1));
                    assert_eq!(ask(&cache, &ca).await, 0, "{what}: before {wait:?}");
                    clock.advance(TimeDelta::seconds(1));
                    assert_eq!(ask(&cache, &ca).await, 1, "{what}: after {wait:?}");
                }
            }
        }

        /// A CA that wants each certificate renewed at once gets one order a day at most, each for the certificate
        /// before it.
        #[tokio::test]
        async fn a_ca_that_always_says_now_gets_one_order_a_day() {
            let (clock, cache, ca) = rig();
            let _watched = cache.resolver_for(NAME, ca.clone()).unwrap();
            ca.answers(|now| window(now - TimeDelta::hours(2), now - TimeDelta::hours(1)));
            for _ in 0..10 * 24 * 4 {
                ask(&cache, &ca).await;
                cache.renew_due_domains(ca.as_ref()).await;
                clock.advance(TimeDelta::minutes(15));
            }
            let orders = ca.orders();
            assert!((9..=10).contains(&orders.len()), "{}", orders.len());
            assert!(orders.iter().all(Option::is_some));
            assert_eq!(orders.iter().collect::<BTreeSet<_>>().len(), orders.len());
        }

        /// The limits for early and late renewals of a short certificate are a tenth of its life.
        #[test]
        fn the_limits_for_renewals_fit_the_lifetime() {
            for (lifetime, limit) in [(24 * 90, 24), (24 * 6, 14), (10, 1)] {
                let validity = CertValidity {
                    not_before: start(),
                    not_after: start() + TimeDelta::hours(lifetime),
                };
                assert_eq!(validity.margin().num_hours(), limit, "{lifetime} hours");
            }
        }

        /// The window ends with the certificate. The renewal is early enough to try again after an error, and the
        /// order still names the old certificate.
        #[tokio::test]
        async fn a_window_at_the_very_end_leaves_time_for_the_renewal() {
            // The lifetime, and how long before its end the renewal is.
            for (lifetime, margin) in [
                (TimeDelta::days(90), TimeDelta::hours(24)),
                (TimeDelta::hours(160), TimeDelta::hours(16)),
            ] {
                let end = start() + lifetime;
                for length in [TimeDelta::milliseconds(500), margin] {
                    let (clock, cache, ca) = rig();
                    let old = make_bundle_with(NAME, start(), end, 7, true);
                    cache.insert(NAME, old.clone()).unwrap();
                    let _watched = cache.resolver_for(NAME, ca.clone()).unwrap();
                    ca.answers(move |_| window(end - length, end));
                    while ca.orders().is_empty() && clock.now() <= end {
                        clock.advance(TimeDelta::minutes(30));
                        ask(&cache, &ca).await;
                        cache.renew_due_domains(ca.as_ref()).await;
                    }
                    let left = end - clock.now();
                    let want = margin - TimeDelta::minutes(30);
                    assert_eq!(left, want, "{lifetime}, a window of {length}");
                    assert_eq!(ca.orders(), [Some(id(&old))]);
                }
            }
        }

        /// A clock that counts how often it is read, as each pass of the loop does.
        #[derive(Debug)]
        struct Counting(Arc<FakeClock>, AtomicUsize);

        impl CertClock for Counting {
            fn now(&self) -> DateTime<Utc> {
                self.1.fetch_add(1, Ordering::SeqCst);
                self.0.now()
            }

            fn monotonic(&self) -> Instant {
                self.0.monotonic()
            }
        }

        /// Let the tasks of a test run until they wait.
        async fn settle() {
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
        }

        /// The CA says now, and the certificate is too young. The loop sleeps until it is old enough, and then
        /// renews once.
        #[tokio::test(start_paused = true)]
        async fn the_loop_sleeps_until_an_early_renewal_may_start() {
            let (clock, _, ca) = rig();
            let counting = Arc::new(Counting(clock.clone(), AtomicUsize::new(0)));
            let cache = Arc::new(CertCache::with_clock(counting.clone()));
            let first = bundle(NAME, start(), 1000);
            cache.insert(NAME, first.clone()).unwrap();
            ca.answers(|now| window(now - TimeDelta::hours(2), now - TimeDelta::hours(1)));
            let _watched = cache.resolver_for(NAME, ca.clone()).unwrap();
            let _loop = cache.spawn_renewal_loop(ca.clone());
            settle().await;
            assert_eq!(ca.asked(), 1);

            for hour in 1..=24 {
                clock.advance(TimeDelta::hours(1));
                counting.1.store(0, Ordering::SeqCst);
                tokio::time::sleep(HOUR).await;
                settle().await;
                let reads = counting.1.load(Ordering::SeqCst);
                assert!(reads < 60, "hour {hour}: the loop spins, {reads} reads");
                assert_eq!(ca.orders().len(), 0, "hour {hour}");
            }
            clock.advance(TimeDelta::seconds(1));
            counting.1.store(0, Ordering::SeqCst);
            tokio::time::sleep(HOUR).await;
            settle().await;
            assert_eq!(ca.orders(), [Some(id(&first))]);
            let reads = counting.1.load(Ordering::SeqCst);
            assert!(reads < 150, "the loop spins, {reads} reads");
        }

        /// An answer that does not come holds up no call, no handshake and no other renewal, and ends after 5
        /// seconds.
        #[tokio::test(start_paused = true)]
        async fn a_slow_answer_holds_up_nothing() {
            let (clock, cache, ca) = rig();
            let due = "due.tail1234.ts.net";
            let old = bundle(due, start() - TimeDelta::days(61), 7);
            cache.insert(due, old).unwrap();
            ca.silent.store(true, Ordering::SeqCst);
            let _watched = cache.resolver_for(NAME, ca.clone()).unwrap();
            let _due = cache.resolver_for(due, ca.clone()).unwrap();
            let _loop = cache.spawn_renewal_loop(ca.clone());
            let begin = tokio::time::Instant::now();
            settle().await;
            // The first certificate and the renewed one.
            assert_eq!(ca.asked(), 2);
            assert_eq!(ca.orders().len(), 1);
            cache.get_or_issue(NAME, None, ca.as_ref()).await.unwrap();
            assert!(cache.resolve_for_handshake(NAME).is_some());
            assert_eq!(begin.elapsed(), Duration::ZERO, "nothing waited");

            // It counts as an error, and the next try gets an answer.
            ca.silent.store(false, Ordering::SeqCst);
            ca.answers(|_| window(day(20), day(21)));
            clock.advance(TimeDelta::minutes(1));
            tokio::time::sleep(Duration::from_secs(61)).await;
            settle().await;
            assert_eq!(ca.asked(), 4);
            assert!(renew_at(&cache) < day(21));
        }

        /// Silence alone is an error after 5 seconds.
        #[tokio::test(start_paused = true)]
        async fn a_question_ends_after_five_seconds() {
            let (_, cache, ca) = rig();
            let _watched = cache.resolver_for(NAME, ca.clone()).unwrap();
            ca.silent.store(true, Ordering::SeqCst);
            let begin = tokio::time::Instant::now();
            assert_eq!(ask(&cache, &ca).await, 1);
            assert_eq!(begin.elapsed(), Duration::from_secs(5));
        }

        /// Nothing is asked for a name that is not ours, for example before control has answered. The loop asks as
        /// soon as it is.
        #[tokio::test(start_paused = true)]
        async fn nothing_is_asked_for_a_name_that_is_not_ours() {
            let (clock, cache, ca) = rig();
            ca.allowed.store(false, Ordering::SeqCst);
            let _watched = cache.resolver_for(NAME, ca.clone()).unwrap();
            let _loop = cache.spawn_renewal_loop(ca.clone());
            for _ in 0..3 {
                settle().await;
                clock.advance(TimeDelta::hours(1));
                tokio::time::sleep(HOUR).await;
            }
            assert_eq!(ca.asked(), 0);
            ca.allowed.store(true, Ordering::SeqCst);
            cache.wake_loops();
            settle().await;
            assert_eq!(ca.asked(), 1);
        }

        /// A name without a listener: a lookup makes the loop ask once, and not again before it is time.
        #[tokio::test(start_paused = true)]
        async fn a_lookup_without_a_listener_asks_once() {
            let (clock, cache, ca) = rig();
            ca.answers(|_| window(day(20), day(21)));
            let _loop = cache.spawn_renewal_loop(ca.clone());
            settle().await;
            assert_eq!(ca.asked(), 0, "nobody uses the name");
            for asked in [1, 1, 2] {
                cache.get_or_issue(NAME, None, ca.as_ref()).await.unwrap();
                settle().await;
                assert_eq!(ca.asked(), asked);
                assert_eq!(cache.next_wakeup_delay(), None, "no idle timer");
                clock.advance(TimeDelta::hours(4));
            }
            assert!(renew_at(&cache) < day(21));
        }

        /// A lookup before control has answered can leave a question or a renewal for a name without a listener.
        /// If control does not give the node that name, no timer runs for it. If control does, the loop goes on
        /// with it at once, and also after a later lookup.
        #[tokio::test(start_paused = true)]
        async fn a_name_that_is_not_ours_gives_no_timer() {
            for (what, age) in [("question", 1), ("renewal", 61)] {
                for later in [false, true] {
                    let (clock, cache, ca) = rig();
                    clock.advance(TimeDelta::days(age));
                    let live = Arc::new(Ca {
                        clock: clock.clone(),
                        answer: Mutex::new(Box::new(|_| Ok(None))),
                        asked: Mutex::default(),
                        orders: Mutex::default(),
                        allowed: AtomicBool::new(false),
                        silent: AtomicBool::new(false),
                    });
                    let done = || live.asked() + live.orders().len();
                    let _loop = cache.spawn_renewal_loop(live.clone());
                    settle().await;
                    // `ca` goes by the cached netmap, and `live` by the one of control.
                    cache.get_or_issue(NAME, None, ca.as_ref()).await.unwrap();
                    settle().await;
                    let delay = cache.next_wakeup_delay_for(&|d| live.owns(d));
                    assert_eq!(delay, None, "{what}");
                    assert_eq!(done(), 0, "{what}: not ours");

                    live.allowed.store(true, Ordering::SeqCst);
                    if later {
                        cache.get_or_issue(NAME, None, ca.as_ref()).await.unwrap();
                    } else {
                        cache.wake_loops();
                    }
                    settle().await;
                    assert!(done() > 0, "{what}: ours now, later {later}");
                    assert_eq!(cache.next_wakeup_delay(), None, "{what}: done");
                }
            }
        }

        /// The CA is not asked for a certificate that is due, has expired or was replaced, and a late answer for a
        /// replaced one is dropped.
        #[tokio::test]
        async fn the_ca_is_asked_only_for_the_certificate_in_use() {
            for age in [61, 91] {
                let (clock, cache, ca) = rig();
                let _watched = cache.resolver_for(NAME, ca.clone()).unwrap();
                clock.advance(TimeDelta::days(age));
                assert_eq!(ask(&cache, &ca).await, 0, "{age} days");
            }

            let (clock, cache, ca) = rig();
            let _watched = cache.resolver_for(NAME, ca.clone()).unwrap();
            ca.answers(|_| window(day(20), day(21)));
            let question = cache.take_questions(&|_| true).pop().unwrap();
            let new = bundle(NAME, start(), 2000);
            cache.insert(NAME, new.clone()).unwrap();
            cache.ask_renewal_time(question, ca.as_ref()).await;
            assert_eq!(renew_at(&cache), day(60), "not for this one");
            clock.advance(TimeDelta::hours(1));
            assert_eq!(ask(&cache, &ca).await, 1);
            assert_eq!(ca.asked.lock().unwrap().last(), Some(&id(&new)));
        }

        /// An order names the certificate before it, also one that `min_validity` starts. The first order and one after
        /// the end of the old certificate name none.
        #[tokio::test]
        async fn an_order_names_the_certificate_before_it() {
            let (clock, _, ca) = rig();
            let cache = CertCache::with_clock(clock.clone());
            let first = cache.get_or_issue(NAME, None, ca.as_ref()).await.unwrap();
            let long = Some(Duration::from_secs(90 * 24 * 60 * 60));
            clock.advance(TimeDelta::days(1));
            let second = cache.get_or_issue(NAME, long, ca.as_ref()).await.unwrap();
            assert_ne!(id(&first), id(&second));
            clock.advance(TimeDelta::days(91));
            cache.get_or_issue(NAME, None, ca.as_ref()).await.unwrap();
            assert_eq!(ca.orders(), [None, Some(id(&first)), None]);
        }

        /// The operator gets one line with the page of the CA when a renewal moves forward. Nothing in that URL can
        /// add a line, and only a web page is shown.
        #[tokio::test]
        #[tracing_test::traced_test]
        async fn an_earlier_renewal_is_logged_with_its_reason() {
            for (url, shown) in [
                (
                    "https://ca.example/why\n2026 WARN fake \u{202e}line",
                    Some("https://ca.example/why2026%20WARN%20fake%20%E2%80%AEline"),
                ),
                ("javascript:alert(1)", None),
                ("no url", None),
            ] {
                let (clock, cache, ca) = rig();
                let _watched = cache.resolver_for(NAME, ca.clone()).unwrap();
                ca.answers(move |_| {
                    Ok(Some(RenewalInfo {
                        start: day(20),
                        end: day(21),
                        explanation_url: Some(url.to_owned()),
                        retry_after: None,
                    }))
                });
                for _ in 0..3 {
                    assert_eq!(ask(&cache, &ca).await, 1);
                    clock.advance(TimeDelta::hours(6));
                }
                if let Some(shown) = shown {
                    assert!(logs_contain(shown));
                }
            }
            logs_assert(|lines| {
                let lines: Vec<_> = lines
                    .iter()
                    .filter(|l| l.contains("earlier renewal"))
                    .collect();
                assert_eq!(lines.len(), 3, "one for each certificate: {lines:?}");
                assert!(!lines.iter().any(|l| l.contains("javascript")));
                Ok(())
            });
        }

        /// The example of RFC 9773 section 4.1 and appendix A. The serial number begins with a zero byte.
        #[test]
        fn the_id_of_a_certificate_is_that_of_the_rfc() {
            let pem = "-----BEGIN CERTIFICATE-----
MIIBQzCB66ADAgECAgUAh2VDITAKBggqhkjOPQQDAjAVMRMwEQYDVQQDEwpFeGFt
cGxlIENBMCIYDzAwMDEwMTAxMDAwMDAwWhgPMDAwMTAxMDEwMDAwMDBaMBYxFDAS
BgNVBAMTC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEeBZu
7cbpAYNXZLbbh8rNIzuOoqOOtmxA1v7cRm//AwyMwWxyHz4zfwmBhcSrf47NUAFf
qzLQ2PPQxdTXREYEnKMjMCEwHwYDVR0jBBgwFoAUaYhba4dGQEHhs3uEe6CuLN4B
yNQwCgYIKoZIzj0EAwIDRwAwRAIge09+S5TZAlw5tgtiVvuERV6cT4mfutXIlwTb
+FYN/8oCIClDsqBklhB9KAelFiYt9+6FDj3z4KGVelYM5MdsO3pK
-----END CERTIFICATE-----
";
            let der = rustls_pemfile::certs(&mut pem.as_bytes())
                .next()
                .unwrap()
                .unwrap();
            let id = cert_renewal_id(&der);
            assert_eq!(id.as_deref(), Some("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"));

            // No part of it makes the parser panic.
            for len in 0..der.len() {
                cert_renewal_id(&der[..len]);
                for flip in [1, 0x80, 0xFF] {
                    let mut bad = der.to_vec();
                    bad[len] ^= flip;
                    cert_renewal_id(&bad);
                }
            }

            // Without the key of the issuer there is no ID, and the CA is not asked.
            let plain = make_bundle(NAME, start(), day(90), 1);
            assert_eq!(cert_renewal_id(&plain.certified.cert[0]), None);
        }
    }
}

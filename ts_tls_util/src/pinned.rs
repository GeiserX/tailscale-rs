//! TLS connections to a server whose leaf certificate is pinned by SHA-256 of
//! its DER encoding.
//!
//! This is how a self-hosted / self-signed DERP server (e.g. one embedded in a
//! self-hosted control plane) is trusted without a public CA: the control plane distributes a
//! `sha256-raw:<hex>` pin in the DERP map, and we accept exactly the cert whose
//! DER hashes to that pin. Unlike [`crate::connect_insecure`], this still proves
//! the peer holds the certificate's private key (the handshake signature is
//! verified against the pinned cert's public key), so a MITM that cannot present
//! the exact pinned cert is rejected — fail-closed.

use std::sync::Arc;

use ring::digest::{SHA256, digest};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{
        self, CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        crypto::{
            CryptoProvider, ring::default_provider, verify_tls12_signature, verify_tls13_signature,
        },
        pki_types::{CertificateDer, ServerName, UnixTime},
    },
};
use webpki::EndEntityCert;

/// Prefix of the Subject CommonName on DERP server metadata certificates
/// (Go `derp/derpconst/derpconst.go:11`, `MetaCertCommonNamePrefix`).
const META_CERT_COMMON_NAME_PREFIX: &str = "derpkey";

/// OID `2.5.4.3` (`id-at-commonName`) in DER value encoding.
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// Establish a TLS stream to a server, accepting a leaf certificate whose DER
/// encoding matches `pin_sha256`.
///
/// Mirrors Go's `tlsdial.SetConfigExpectedCertHash`: chain validation against
/// public CAs is replaced by the SHA-256 pin, while expiry (`notBefore` /
/// `notAfter`), DNS hostname (when `server_name` is a DNS name rather than an IP
/// literal), single-certificate enforcement (ignoring DERP MetaCerts whose CN
/// starts with `derpkey`), and handshake-signature verification are all still
/// enforced.
pub async fn connect_pinned<Io>(
    server_name: ServerName<'static>,
    pin_sha256: [u8; 32],
    io: Io,
) -> tokio::io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    let provider = Arc::new(default_provider());
    let verifier = Arc::new(PinnedCertVerifier::with_provider(
        pin_sha256,
        provider.clone(),
    ));

    // Pin the provider to ring explicitly via `builder_with_provider` rather than
    // `ClientConfig::builder()`. The latter auto-detects the process-default
    // provider and PANICS when feature unification enables both ring and
    // aws-lc-rs (which happens whenever any other dependency in the final binary
    // pulls aws-lc-rs). Being explicit keeps this path ring-only and panic-free
    // regardless of the surrounding crate graph.
    let rustls_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("rustls provider/protocol setup failed: {e}"),
            )
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(rustls_config));
    connector.connect(server_name, io).await
}

/// A rustls certificate verifier that accepts a server iff its leaf certificate's
/// DER encoding matches a pinned SHA-256 digest, is within its validity window,
/// matches the requested DNS hostname (when dialed by DNS name), and is not
/// accompanied by extra non-metadata certificates. Handshake-signature verification
/// is delegated to the crypto provider so the peer must still prove possession of
/// the cert's key.
#[derive(Debug)]
struct PinnedCertVerifier {
    pin_sha256: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl PinnedCertVerifier {
    fn with_provider(pin_sha256: [u8; 32], provider: Arc<CryptoProvider>) -> Self {
        Self {
            pin_sha256,
            provider,
        }
    }

    #[cfg(test)]
    fn new(pin_sha256: [u8; 32]) -> Self {
        Self::with_provider(pin_sha256, Arc::new(default_provider()))
    }

    /// Constant-time check that `end_entity`'s DER hashes to the pin.
    fn pin_matches(&self, end_entity: &CertificateDer<'_>) -> bool {
        let got = digest(&SHA256, end_entity.as_ref());
        got.as_ref().ct_eq(&self.pin_sha256).into()
    }
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !self.pin_matches(end_entity) {
            return Err(rustls::Error::General(
                "self-signed DERP cert does not match the configured SHA-256 pin".into(),
            ));
        }

        let leaf = parse_cert_fields(end_entity.as_ref())
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if leaf
            .common_name
            .is_some_and(|cn| cn.starts_with(META_CERT_COMMON_NAME_PREFIX))
        {
            return Err(rustls::Error::General("expected cert not presented".into()));
        }

        // Skip hostname verification when dialing by IP (`ServerName::IpAddress`).
        if matches!(server_name, ServerName::DnsName(_)) {
            let ee = EndEntityCert::try_from(end_entity)
                .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
            ee.verify_is_valid_for_subject_name(server_name)
                .map_err(|_| {
                    rustls::Error::InvalidCertificate(CertificateError::NotValidForName)
                })?;
        }

        let now_secs = now.as_secs();
        if now_secs > leaf.not_after {
            return Err(rustls::Error::InvalidCertificate(CertificateError::Expired));
        }
        if now_secs < leaf.not_before {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidYet,
            ));
        }

        // Any extra certificate must be a DERP metadata certificate.
        for cert in intermediates {
            let parsed = parse_cert_fields(cert.as_ref())
                .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
            if !parsed
                .common_name
                .is_some_and(|cn| cn.starts_with(META_CERT_COMMON_NAME_PREFIX))
            {
                return Err(rustls::Error::General(
                    "unexpected multiple certs presented".into(),
                ));
            }
        }

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct ParsedCertFields<'a> {
    not_before: u64,
    not_after: u64,
    common_name: Option<&'a str>,
}

/// Parse `Validity` (`notBefore`, `notAfter`) and `Subject` CommonName from a DER-encoded X.509
/// certificate (RFC 5280 §4.1).
fn parse_cert_fields(der: &[u8]) -> Result<ParsedCertFields<'_>, ()> {
    let (cert_tag, cert_body, _) = read_tlv(der)?;
    if cert_tag != 0x30 {
        return Err(());
    }
    let (tbs_tag, tbs_body, _) = read_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return Err(());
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
        return Err(());
    }
    // signature (AlgorithmIdentifier SEQUENCE, 0x30)
    let (tag, _, after) = read_tlv(after)?;
    if tag != 0x30 {
        return Err(());
    }
    // issuer (Name SEQUENCE, 0x30)
    let (tag, _, after) = read_tlv(after)?;
    if tag != 0x30 {
        return Err(());
    }
    // validity (Validity SEQUENCE, 0x30)
    let (tag, validity_body, after_validity) = read_tlv(after)?;
    if tag != 0x30 {
        return Err(());
    }
    let (nb_tag, nb_bytes, after_nb) = read_tlv(validity_body)?;
    let (na_tag, na_bytes, _) = read_tlv(after_nb)?;
    let not_before = parse_asn1_time_unix(nb_tag, nb_bytes)?;
    let not_after = parse_asn1_time_unix(na_tag, na_bytes)?;

    // subject (Name SEQUENCE, 0x30)
    let (tag, subject_body, _) = read_tlv(after_validity)?;
    if tag != 0x30 {
        return Err(());
    }
    let common_name = parse_subject_common_name(subject_body)?;

    Ok(ParsedCertFields {
        not_before,
        not_after,
        common_name,
    })
}

/// Extract the first `id-at-commonName` (OID 2.5.4.3) string from a DER `Name` (`RDNSequence`).
fn parse_subject_common_name(mut rdn_seq: &[u8]) -> Result<Option<&str>, ()> {
    while !rdn_seq.is_empty() {
        let (set_tag, mut set_body, next_rdn) = read_tlv(rdn_seq)?;
        if set_tag != 0x31 {
            return Err(());
        }
        rdn_seq = next_rdn;
        while !set_body.is_empty() {
            let (atv_tag, atv_body, next_atv) = read_tlv(set_body)?;
            if atv_tag != 0x30 {
                return Err(());
            }
            set_body = next_atv;
            let (oid_tag, oid_bytes, after_oid) = read_tlv(atv_body)?;
            if oid_tag != 0x06 {
                return Err(());
            }
            if oid_bytes == OID_COMMON_NAME {
                let (val_tag, val_bytes, _) = read_tlv(after_oid)?;
                // UTF8String (0x0C), PrintableString (0x13), IA5String (0x16), TeletexString (0x14).
                if matches!(val_tag, 0x0C | 0x13 | 0x14 | 0x16)
                    && let Ok(s) = std::str::from_utf8(val_bytes)
                {
                    return Ok(Some(s));
                }
            }
        }
    }
    Ok(None)
}

/// Read one DER Tag-Length-Value triplet, returning `(tag, value_slice, remainder)`.
fn read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), ()> {
    let (&tag, rest) = input.split_first().ok_or(())?;
    let (&len_byte, rest) = rest.split_first().ok_or(())?;
    let (len, rest) = if len_byte & 0x80 == 0 {
        (len_byte as usize, rest)
    } else {
        let num_bytes = (len_byte & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || rest.len() < num_bytes {
            return Err(());
        }
        let mut len = 0usize;
        for &b in &rest[..num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (len, &rest[num_bytes..])
    };
    if rest.len() < len {
        return Err(());
    }
    Ok((tag, &rest[..len], &rest[len..]))
}

/// Parse an ASN.1 `UTCTime` (0x17) or `GeneralizedTime` (0x18) into seconds since the Unix epoch.
fn parse_asn1_time_unix(tag: u8, bytes: &[u8]) -> Result<u64, ()> {
    // Only digits and the final `Z`, so that the fixed slices below cannot split a character.
    if !matches!(bytes, [digits @ .., b'Z'] if digits.iter().all(u8::is_ascii_digit)) {
        return Err(());
    }
    let s = std::str::from_utf8(bytes).map_err(|_| ())?;
    let (year, rest): (i64, &str) = match tag {
        // RFC 5280 §4.1.2.5.1: YYMMDDHHMMSSZ (50..=99 -> 1950..=1999, 00..=49 -> 2000..=2049)
        0x17 => {
            if s.len() != 13 {
                return Err(());
            }
            let yy: i64 = s[0..2].parse().map_err(|_| ())?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &s[2..12])
        }
        // RFC 5280 §4.1.2.5.2: YYYYMMDDHHMMSSZ
        0x18 => {
            if s.len() != 15 {
                return Err(());
            }
            let year: i64 = s[0..4].parse().map_err(|_| ())?;
            (year, &s[4..14])
        }
        _ => return Err(()),
    };
    let month: u32 = rest[0..2].parse().map_err(|_| ())?;
    let day: u32 = rest[2..4].parse().map_err(|_| ())?;
    let hour: u32 = rest[4..6].parse().map_err(|_| ())?;
    let min: u32 = rest[6..8].parse().map_err(|_| ())?;
    let sec: u32 = rest[8..10].parse().map_err(|_| ())?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return Err(());
    }
    // The conversion below carries a day that the month does not have into the next month.
    if day > days_in_month(year, month) {
        return Err(());
    }
    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)
        .and_then(|d| d.checked_add(i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec)))
        .ok_or(())?;
    // Clamp timestamps before 1970-01-01 to 0 rather than failing with BadEncoding;
    // Go's x509 accepts pre-epoch notBefore values.
    Ok(u64::try_from(secs).unwrap_or(0))
}

/// The number of days in `month` (1 to 12) of the proleptic Gregorian `year`.
fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Howard Hinnant's civil-to-days algorithm: days since 1970-01-01 (proleptic Gregorian).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    fn self_signed() -> (rcgen::Certificate, rcgen::KeyPair, [u8; 32]) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["derp.test".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let der = cert.der();
        let pin: [u8; 32] = digest(&SHA256, der.as_ref()).as_ref().try_into().unwrap();
        (cert, key, pin)
    }

    #[test]
    fn pin_matches_exact_cert() {
        let (cert, _key, pin) = self_signed();
        let verifier = PinnedCertVerifier::new(pin);
        assert!(verifier.pin_matches(cert.der()));
    }

    #[test]
    fn pin_rejects_different_cert() {
        let (cert_a, _ka, _pin_a) = self_signed();
        let (_cert_b, _kb, pin_b) = self_signed();
        // Verifier pinned to cert B must reject cert A.
        let verifier = PinnedCertVerifier::new(pin_b);
        assert!(!verifier.pin_matches(cert_a.der()));
    }

    #[test]
    fn pin_rejects_truncated_or_zero_pin() {
        let (cert, _key, _pin) = self_signed();
        let verifier = PinnedCertVerifier::new([0u8; 32]);
        assert!(!verifier.pin_matches(cert.der()));
    }

    #[test]
    fn verify_server_cert_errors_on_mismatch() {
        let (cert, _key, _pin) = self_signed();
        let verifier = PinnedCertVerifier::new([0u8; 32]);
        let now = UnixTime::now();
        let res = verifier.verify_server_cert(
            cert.der(),
            &[],
            &ServerName::try_from("derp.test").unwrap(),
            &[],
            now,
        );
        assert!(res.is_err());
    }

    #[test]
    fn verify_server_cert_accepts_pinned() {
        let (cert, _key, pin) = self_signed();
        let verifier = PinnedCertVerifier::new(pin);
        let now = UnixTime::now();
        let res = verifier.verify_server_cert(
            cert.der(),
            &[],
            &ServerName::try_from("derp.test").unwrap(),
            &[],
            now,
        );
        assert!(res.is_ok());
    }

    #[test]
    fn verify_server_cert_rejects_expired_pinned_cert() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["derp.test".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let cert = params.self_signed(&key).unwrap();
        let pin: [u8; 32] = digest(&SHA256, cert.der().as_ref())
            .as_ref()
            .try_into()
            .unwrap();
        let verifier = PinnedCertVerifier::new(pin);
        let res = verifier.verify_server_cert(
            cert.der(),
            &[],
            &ServerName::try_from("derp.test").unwrap(),
            &[],
            UnixTime::now(),
        );
        assert!(
            matches!(
                res,
                Err(rustls::Error::InvalidCertificate(CertificateError::Expired))
            ),
            "expired pinned cert must be rejected, got {res:?}"
        );
    }

    #[test]
    fn verify_server_cert_rejects_not_yet_valid_pinned_cert() {
        let (cert, _key, pin) = self_signed();
        let verifier = PinnedCertVerifier::new(pin);
        // Unix epoch (1970) is before any freshly generated cert's notBefore.
        let past = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1));
        let res = verifier.verify_server_cert(
            cert.der(),
            &[],
            &ServerName::try_from("derp.test").unwrap(),
            &[],
            past,
        );
        assert!(res.is_err(), "not-yet-valid pinned cert must be rejected");
    }

    #[test]
    fn verify_server_cert_rejects_wrong_hostname_for_pinned_cert() {
        let (cert, _key, pin) = self_signed();
        let verifier = PinnedCertVerifier::new(pin);
        let now = UnixTime::now();
        let res = verifier.verify_server_cert(
            cert.der(),
            &[],
            &ServerName::try_from("other.test").unwrap(),
            &[],
            now,
        );
        assert!(
            res.is_err(),
            "wrong hostname for pinned cert must be rejected"
        );
    }

    #[test]
    fn verify_server_cert_rejects_extra_non_metacert() {
        let (cert, _key, pin) = self_signed();
        let verifier = PinnedCertVerifier::new(pin);
        let now = UnixTime::now();
        // Pass the pinned cert twice so a pin mismatch cannot mask the extra-cert check.
        let res = verifier.verify_server_cert(
            cert.der(),
            std::slice::from_ref(cert.der()),
            &ServerName::try_from("derp.test").unwrap(),
            &[],
            now,
        );
        assert!(res.is_err(), "unexpected extra cert must be rejected");
    }

    #[test]
    fn verify_server_cert_accepts_ip_literal_without_ip_san() {
        let (cert, _key, pin) = self_signed();
        let verifier = PinnedCertVerifier::new(pin);
        let now = UnixTime::now();
        // Cert only has DNS SAN "derp.test", not 127.0.0.1; dialing by IP skips hostname check
        // just like Go `net/tlsdial/tlsdial.go:340`.
        let res = verifier.verify_server_cert(
            cert.der(),
            &[],
            &ServerName::try_from("127.0.0.1").unwrap(),
            &[],
            now,
        );
        assert!(
            res.is_ok(),
            "IP literal dial with matching pin must succeed: {res:?}"
        );
    }

    #[test]
    fn verify_server_cert_allows_metacert_alongside_pinned_cert() {
        let (cert, _key, pin) = self_signed();
        let meta_key = rcgen::KeyPair::generate().unwrap();
        let mut meta_params = rcgen::CertificateParams::new(vec![]).unwrap();
        meta_params.distinguished_name.push(
            rcgen::DnType::CommonName,
            format!("{META_CERT_COMMON_NAME_PREFIX}0123456789abcdef"),
        );
        let meta_cert = meta_params.self_signed(&meta_key).unwrap();

        let verifier = PinnedCertVerifier::new(pin);
        let now = UnixTime::now();
        let res = verifier.verify_server_cert(
            cert.der(),
            std::slice::from_ref(meta_cert.der()),
            &ServerName::try_from("derp.test").unwrap(),
            &[],
            now,
        );
        assert!(
            res.is_ok(),
            "MetaCert alongside pinned cert must be ignored: {res:?}"
        );

        // Presenting only a MetaCert must be rejected. The pin is that of the MetaCert and the name is
        // an address, so that neither the pin nor the hostname check can refuse it first.
        let meta_pin: [u8; 32] = digest(&SHA256, meta_cert.der().as_ref())
            .as_ref()
            .try_into()
            .unwrap();
        let only_meta = PinnedCertVerifier::new(meta_pin).verify_server_cert(
            meta_cert.der(),
            &[],
            &ServerName::try_from("127.0.0.1").unwrap(),
            &[],
            now,
        );
        assert!(
            matches!(
                &only_meta,
                Err(rustls::Error::General(text)) if text == "expected cert not presented"
            ),
            "MetaCert alone must be rejected, got {only_meta:?}"
        );
    }

    /// A server can send any bytes as an extra certificate. Reading them never panics.
    #[test]
    fn parse_cert_fields_survives_changed_and_cut_certificates() {
        let (cert, _key, _pin) = self_signed();
        let der = cert.der().to_vec();
        assert!(parse_cert_fields(&der).is_ok());
        for at in 0..der.len() {
            let _cut = parse_cert_fields(&der[..at]);
            let mut changed = der.clone();
            for byte in 0..=u8::MAX {
                changed[at] = byte;
                let _one = parse_cert_fields(&changed);
            }
            // A character of two bytes, across every place where the times are cut.
            changed[at] = 0xC3;
            if let Some(next) = changed.get_mut(at + 1) {
                *next = 0xA9;
            }
            let _two = parse_cert_fields(&changed);
        }
    }

    #[test]
    fn parse_asn1_time_handles_utc_and_generalized() {
        assert_eq!(parse_asn1_time_unix(0x17, b"700101000000Z"), Ok(0));
        assert_eq!(
            parse_asn1_time_unix(0x17, b"240229123045Z"),
            Ok(1_709_209_845)
        );
        assert_eq!(
            parse_asn1_time_unix(0x18, b"20500101000000Z"),
            Ok(2_524_608_000)
        );
        // Pre-1970 timestamps clamp to 0 instead of returning a parse error.
        assert_eq!(parse_asn1_time_unix(0x17, b"691231235959Z"), Ok(0));
        assert_eq!(parse_asn1_time_unix(0x18, b"19600101000000Z"), Ok(0));
        assert!(parse_asn1_time_unix(0x17, b"bad").is_err());
        // The server sends these bytes: text that is not ASCII digits is an error, never a panic.
        assert!(parse_asn1_time_unix(0x17, "7é0101000000Z".as_bytes()).is_err());
        assert!(parse_asn1_time_unix(0x18, "205é101000000Z".as_bytes()).is_err());
        assert!(parse_asn1_time_unix(0x17, b"+10101000000Z").is_err());
    }

    #[test]
    fn parse_asn1_time_refuses_a_day_that_the_month_does_not_have() {
        for good in [
            "20260131000000Z",
            "20260228000000Z",
            "20240229000000Z",
            "20000229000000Z",
            "20260430000000Z",
            "20261231000000Z",
        ] {
            assert!(
                parse_asn1_time_unix(0x18, good.as_bytes()).is_ok(),
                "{good}"
            );
        }
        for bad in [
            "20260100000000Z",
            "20260132000000Z",
            "20260229000000Z",
            "20260231000000Z",
            "20240230000000Z",
            "21000229000000Z",
            "20260431000000Z",
            "20261131000000Z",
        ] {
            assert!(parse_asn1_time_unix(0x18, bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(parse_asn1_time_unix(0x17, b"260231000000Z").is_err());
    }
}

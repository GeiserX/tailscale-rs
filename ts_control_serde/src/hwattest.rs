//! The wire forms of the hardware-attestation fields of a [`MapRequest`](crate::MapRequest)
//! (capability version 130): Go `key.HardwareAttestationPublic`, a `[]byte` signature and a
//! `time.Time`, as Go's `encoding/json` writes them.

use alloc::{string::String, vec::Vec};
use core::fmt::{self, Write as _};

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Datelike, Timelike, Utc};
use serde::{Deserialize, Deserializer, Serializer, de::Error as _, ser::Error as _};

/// The public half of a node's hardware attestation key: an uncompressed P-256 point (Go
/// `key.HardwareAttestationPublic`, `types/key/hardware_attestation.go`).
///
/// On the wire it is the text `hwattestpub:` followed by the point's 65 bytes in hex. The zero
/// value means "no key", and a [`MapRequest`](crate::MapRequest) omits it (Go `omitzero`).
///
/// Decoding takes what Go's `UnmarshalText` takes: the empty string is the zero value; otherwise
/// the prefix (case-sensitive), exactly 130 hex digits of either case, and the uncompressed-point
/// tag `0x04`. Go also checks that the point lies on P-256 (`ecdsa.ParseUncompressedPublicKey`);
/// this decoder does not, because this client never receives the field (it is a request field,
/// which control decodes and verifies).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HardwareAttestationPublic([u8; Self::LEN]);

impl HardwareAttestationPublic {
    /// The length of an uncompressed P-256 point (Go `pubkeyLength`).
    pub const LEN: usize = 65;

    /// The text prefix (Go `hardwareAttestPublicHexPrefix`).
    pub const PREFIX: &'static str = "hwattestpub:";

    /// A key from the 65 bytes of an uncompressed P-256 point (`0x04 || X || Y`).
    pub const fn from_uncompressed(point: [u8; Self::LEN]) -> Self {
        Self(point)
    }

    /// The 65 bytes of the point.
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// Whether this is the zero value, "no key" (Go `IsZero`).
    pub fn is_zero(&self) -> bool {
        self.0 == [0; Self::LEN]
    }
}

impl Default for HardwareAttestationPublic {
    fn default() -> Self {
        Self([0; Self::LEN])
    }
}

impl fmt::Display for HardwareAttestationPublic {
    /// Go `MarshalText`: empty for the zero value, else the prefix and lowercase hex.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_zero() {
            return Ok(());
        }
        f.write_str(Self::PREFIX)?;
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for HardwareAttestationPublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HardwareAttestationPublic({self})")
    }
}

impl serde::Serialize for HardwareAttestationPublic {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for HardwareAttestationPublic {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <alloc::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        if text.is_empty() {
            return Ok(Self::default());
        }
        let Some(hex) = text.strip_prefix(Self::PREFIX) else {
            return Err(D::Error::custom(
                "key hex string doesn't have expected type prefix hwattestpub:",
            ));
        };
        if hex.len() != 2 * Self::LEN {
            return Err(D::Error::custom(format_args!(
                "key hex has the wrong size, got {} want {}",
                hex.len(),
                2 * Self::LEN
            )));
        }
        let mut point = [0u8; Self::LEN];
        for (byte, pair) in point.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
            let digit = |c: u8| (c as char).to_digit(16);
            let (Some(hi), Some(lo)) = (digit(pair[0]), digit(pair[1])) else {
                return Err(D::Error::custom("key hex is not hex"));
            };
            *byte = ((hi << 4) | lo) as u8;
        }
        if point[0] != 0x04 {
            return Err(D::Error::custom("not an uncompressed P-256 point"));
        }
        Ok(Self(point))
    }
}

/// Serde for a Go `[]byte` with `omitempty`: standard base64 with padding. An absent or `null`
/// value decodes to the empty `Vec`.
pub(crate) mod go_bytes {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error> {
        match Option::<alloc::borrow::Cow<'de, str>>::deserialize(deserializer)? {
            None => Ok(Vec::new()),
            Some(text) => STANDARD.decode(text.as_bytes()).map_err(D::Error::custom),
        }
    }
}

/// Serde for a Go `time.Time` with `omitzero`, held as `Option<DateTime<Utc>>` (`None` is Go's zero
/// time).
///
/// Encoding is Go's `Time.MarshalJSON` for a UTC time: RFC 3339 with `Z` and the nanoseconds with
/// trailing zeros removed (`time.RFC3339Nano`), and an error outside years 0 to 9999. Decoding takes
/// any RFC 3339 offset, and reads Go's zero time `0001-01-01T00:00:00Z` as `None`.
pub(crate) mod go_time {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        time: &Option<DateTime<Utc>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let Some(time) = time else {
            return serializer.serialize_none();
        };
        serializer.serialize_str(&rfc3339_nano(time).map_err(S::Error::custom)?)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<DateTime<Utc>>, D::Error> {
        let time = Option::<DateTime<Utc>>::deserialize(deserializer)?;
        Ok(time.filter(|t| t.timestamp() != GO_ZERO_TIME_UNIX || t.timestamp_subsec_nanos() != 0))
    }

    /// Go's zero `time.Time` (`0001-01-01T00:00:00Z`) as Unix seconds.
    const GO_ZERO_TIME_UNIX: i64 = -62_135_596_800;

    /// `time` as Go's `time.RFC3339Nano` writes a UTC time.
    pub(crate) fn rfc3339_nano(time: &DateTime<Utc>) -> Result<String, &'static str> {
        if !(0..=9999).contains(&time.year()) {
            return Err("Time.MarshalJSON: year outside of range [0,9999]");
        }
        let mut out = String::new();
        let _ = write!(
            out,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            time.year(),
            time.month(),
            time.day(),
            time.hour(),
            time.minute(),
            time.second()
        );
        // A leap second is held as nanoseconds past 1e9; Go has no leap seconds.
        let nanos = time.nanosecond() % 1_000_000_000;
        if nanos != 0 {
            let mut fraction = String::new();
            let _ = write!(fraction, "{nanos:09}");
            out.push('.');
            out.push_str(fraction.trim_end_matches('0'));
        }
        out.push('Z');
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::ToString, vec};

    use super::*;
    use crate::MapRequest;

    /// The P-256 generator as an uncompressed point: a fixed, valid public key.
    const P256_G: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

    fn p256_g() -> HardwareAttestationPublic {
        let mut point = [0u8; HardwareAttestationPublic::LEN];
        for (byte, pair) in point.iter_mut().zip(P256_G.as_bytes().chunks_exact(2)) {
            *byte = u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap();
        }
        HardwareAttestationPublic::from_uncompressed(point)
    }

    const FIELDS: [&str; 3] = [
        "HardwareAttestationKey",
        "HardwareAttestationKeySignature",
        "HardwareAttestationKeySignatureTimestamp",
    ];

    /// Go `ipn/ipnlocal/local_test.go:TestHardwareAttested` ("default false") and
    /// `profiles_test.go:TestProfileBadAttestationKey` (a key that cannot be loaded leaves the node
    /// without one): a node without a hardware attestation key sends none of the three fields.
    /// Go's own `json.Marshal(tailcfg.MapRequest{})` at v1.106.0 has none of them
    /// (`Version`, `NodeKey`, `DiscoKey` and `Hostinfo` only). The zero key, the empty signature and
    /// no timestamp are each omitted on their own too.
    #[test]
    fn hardware_attestation_fields_are_omitted_when_unset() {
        let unset = serde_json::to_value(MapRequest::default()).unwrap();
        for field in FIELDS {
            assert!(unset.get(field).is_none(), "{field} in {unset}");
        }

        let key_only = MapRequest {
            hardware_attestation_key: p256_g(),
            ..Default::default()
        };
        let json = serde_json::to_value(&key_only).unwrap();
        assert!(json.get(FIELDS[0]).is_some());
        assert!(
            json.get(FIELDS[1]).is_none(),
            "an empty signature is omitted"
        );
        assert!(json.get(FIELDS[2]).is_none(), "no timestamp is omitted");

        let signature_only = MapRequest {
            hardware_attestation_key_signature: vec![1],
            ..Default::default()
        };
        let json = serde_json::to_value(&signature_only).unwrap();
        assert!(json.get(FIELDS[0]).is_none(), "the zero key is omitted");
        assert!(json.get(FIELDS[1]).is_some());
    }

    /// The three fields set, compared byte for byte with Go v1.106.0's `json.Marshal` of a
    /// `tailcfg.MapRequest` holding the same key (the P-256 generator), signature and UTC
    /// timestamps (whole seconds, and nanoseconds whose trailing zeros Go drops).
    #[test]
    fn hardware_attestation_fields_match_go() {
        for (nanos, go_time) in [
            (0, "2026-12-04T16:30:21Z"),
            (123_400_000, "2026-12-04T16:30:21.1234Z"),
            (123_456_789, "2026-12-04T16:30:21.123456789Z"),
            (120_000_000, "2026-12-04T16:30:21.12Z"),
        ] {
            let timestamp = DateTime::from_timestamp(1_796_401_821, nanos).unwrap();
            let request = MapRequest {
                hardware_attestation_key: p256_g(),
                hardware_attestation_key_signature: vec![0x30, 0x45, 0x02, 0x20, 0xff, 0xfe, 0xfd],
                hardware_attestation_key_signature_timestamp: Some(timestamp),
                ..Default::default()
            };
            let go = format!(
                r#""HardwareAttestationKey":"hwattestpub:{P256_G}","HardwareAttestationKeySignature":"MEUCIP/+/Q==","HardwareAttestationKeySignatureTimestamp":"{go_time}""#
            );
            let ours = serde_json::to_string(&request).unwrap();
            assert!(ours.contains(&go), "{ours}\nwant {go}");

            let with_endpoints = ours.replacen('{', r#"{"Endpoints":[],"EndpointTypes":[],"#, 1);
            let back: MapRequest = serde_json::from_str(&with_endpoints).unwrap();
            assert_eq!(back.hardware_attestation_key, p256_g());
            assert_eq!(
                back.hardware_attestation_key_signature,
                request.hardware_attestation_key_signature
            );
            assert_eq!(
                back.hardware_attestation_key_signature_timestamp,
                Some(timestamp)
            );
        }
        assert_eq!(
            p256_g().to_string(),
            format!("hwattestpub:{P256_G}"),
            "Go String"
        );
        assert_eq!(HardwareAttestationPublic::default().to_string(), "");
    }

    /// Decoding, against what Go v1.106.0's `json.Unmarshal` into a `tailcfg.MapRequest` does with
    /// the same input: the empty key is the zero key; a wrong or upper-case prefix and a wrong
    /// length fail; upper-case hex is accepted; a `null` signature is empty; Go's zero time is no
    /// timestamp; another offset is the same instant; bad base64 fails.
    #[test]
    fn hardware_attestation_fields_decode_as_go_does() {
        /// A `MapRequest`'s three hardware-attestation fields.
        type Fields = (HardwareAttestationPublic, Vec<u8>, Option<DateTime<Utc>>);

        /// The three fields of a `MapRequest` decoded from `json` plus the `Endpoints` this decoder
        /// requires (Go's does not).
        fn decode(json: &str) -> Result<Fields, serde_json::Error> {
            let json = format!(r#"{{"Endpoints":[],"EndpointTypes":[],{}"#, &json[1..]);
            let request: MapRequest = serde_json::from_str(&json)?;
            Ok((
                request.hardware_attestation_key,
                request.hardware_attestation_key_signature,
                request.hardware_attestation_key_signature_timestamp,
            ))
        }
        let key = |json: &str| decode(json).map(|r| r.0);

        assert_eq!(
            key(r#"{"HardwareAttestationKey":""}"#).unwrap(),
            HardwareAttestationPublic::default()
        );
        for bad in [
            r#"{"HardwareAttestationKey":"nodekey:00"}"#.to_string(),
            format!(
                r#"{{"HardwareAttestationKey":"hwattestpub:{}"}}"#,
                &P256_G[..128]
            ),
            format!(r#"{{"HardwareAttestationKey":"hwattestpub:{P256_G}00"}}"#),
            format!(r#"{{"HardwareAttestationKey":"HWATTESTPUB:{P256_G}"}}"#),
            format!(
                r#"{{"HardwareAttestationKey":"hwattestpub:{}zz"}}"#,
                &P256_G[..128]
            ),
        ] {
            assert!(key(&bad).is_err(), "{bad}");
        }
        assert_eq!(
            key(&format!(
                r#"{{"HardwareAttestationKey":"hwattestpub:{}"}}"#,
                P256_G.to_uppercase()
            ))
            .unwrap(),
            p256_g()
        );
        // Not checked here, where Go fails with "P256 point not on curve": `0x04 || 0 || 1` is
        // accepted. Only control decodes this request field.
        assert!(
            key(&format!(
                r#"{{"HardwareAttestationKey":"hwattestpub:04{:0128x}"}}"#,
                1
            ))
            .is_ok()
        );
        assert!(
            key(&format!(
                r#"{{"HardwareAttestationKey":"hwattestpub:02{}"}}"#,
                &P256_G[2..]
            ))
            .is_err(),
            "not an uncompressed point"
        );

        let zero = decode(
            r#"{"HardwareAttestationKeySignature":null,"HardwareAttestationKeySignatureTimestamp":"0001-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        assert!(zero.1.is_empty());
        assert_eq!(zero.2, None);

        let offset =
            decode(r#"{"HardwareAttestationKeySignatureTimestamp":"2026-12-04T17:30:21.5+01:00"}"#)
                .unwrap();
        assert_eq!(
            offset.2,
            DateTime::from_timestamp(1_796_401_821, 500_000_000)
        );
        assert!(decode(r#"{"HardwareAttestationKeySignature":"!!"}"#).is_err());
    }

    /// Go's `Time.MarshalJSON` refuses a year outside 0 to 9999 rather than writing it.
    #[test]
    fn a_timestamp_go_cannot_write_is_an_error() {
        let request = MapRequest {
            hardware_attestation_key_signature_timestamp: DateTime::from_timestamp(
                253_402_300_800, // 10000-01-01T00:00:00Z
                0,
            ),
            ..Default::default()
        };
        assert!(serde_json::to_string(&request).is_err());
    }
}

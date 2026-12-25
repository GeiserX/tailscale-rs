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
/// Decoding takes what Go's `encoding/json` and `UnmarshalText` take: `null` and the empty string
/// are the zero value; otherwise the prefix (case-sensitive), exactly 130 hex digits of either case,
/// and the uncompressed-point tag `0x04`. Go also checks that the point lies on P-256 (`ecdsa.ParseUncompressedPublicKey`);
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
    ///
    /// This checks nothing: not the `0x04` tag, and not that the point lies on P-256. It is not
    /// validation, so code that verifies attestations must not rely on it.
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
        // `null` leaves Go's field at its zero value without calling `UnmarshalText`.
        let Some(text) = Option::<alloc::borrow::Cow<'de, str>>::deserialize(deserializer)? else {
            return Ok(Self::default());
        };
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

/// Serde for a Go `[]byte` with `omitempty`, such as this signature or a node's `KeySignature`.
///
/// Encoding is standard base64 with padding. Decoding is Go's `encoding/json` into a `[]byte`:
/// `null` (or an absent field) is empty; a string is `base64.StdEncoding` (padding required,
/// `\r` and `\n` ignored, nonzero trailing bits accepted); an array is one number from 0 to 255 per
/// byte, a `null` element being 0.
pub(crate) mod go_bytes {
    use base64::engine::{GeneralPurpose, GeneralPurposeConfig};

    use super::*;

    /// Go's `base64.StdEncoding` for decoding: it does not require the unused bits of the last
    /// character to be zero.
    const GO_STD_DECODING: GeneralPurpose = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    );

    pub(crate) fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error> {
        deserializer.deserialize_any(GoBytes)
    }

    /// [`deserialize`], keeping Go's nil apart from an empty slice: `null` (or an absent field,
    /// with `#[serde(default)]`) is `None`; every other value, `""` and `[]` included, is `Some`.
    pub(crate) fn deserialize_option<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        deserializer.deserialize_option(GoBytesOption)
    }

    struct GoBytesOption;

    impl<'de> serde::de::Visitor<'de> for GoBytesOption {
        type Value = Option<Vec<u8>>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a base64 string, an array of bytes or null")
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            deserialize(deserializer).map(Some)
        }
    }

    struct GoBytes;

    impl<'de> serde::de::Visitor<'de> for GoBytes {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a base64 string, an array of bytes or null")
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Vec<u8>, E> {
            Ok(Vec::new())
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Vec<u8>, E> {
            Ok(Vec::new())
        }

        fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Vec<u8>, E> {
            let text: String = text.chars().filter(|c| !matches!(c, '\r' | '\n')).collect();
            GO_STD_DECODING.decode(text).map_err(E::custom)
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
            let mut bytes = Vec::new();
            // Go leaves a `null` element at its zero value.
            while let Some(byte) = seq.next_element::<Option<u8>>()? {
                bytes.push(byte.unwrap_or_default());
            }
            Ok(bytes)
        }
    }
}

/// Serde for a Go `time.Time` with `omitzero`, held as `Option<DateTime<Utc>>` (`None` and Go's
/// zero time `0001-01-01T00:00:00Z` are both "unset").
///
/// Encoding is Go's `Time.MarshalJSON` for a UTC time: RFC 3339 with `Z` and the nanoseconds with
/// trailing zeros removed (`time.RFC3339Nano`). Like Go, it fails outside years 0 to 9999, and on a
/// leap second, which a Go time cannot hold.
///
/// Decoding is Go's RFC 3339 parser (`time.parseRFC3339`, which `Time.UnmarshalJSON` tries first):
/// `YYYY-MM-DDTHH:MM:SS`, an optional `.` and digits (beyond nine, truncated), then `Z` or
/// `±HH:MM` with the hour below 24, all upper case and at fixed positions. Go's zero time decodes
/// to `None`. Every input that only Go's fallback parser (`time.Parse(time.RFC3339, …)`) takes is
/// refused, among them a `,` before the fraction, a one-digit hour, and an offset hour of 24 or more
/// or minute of 60 or more.
pub(crate) mod go_time {
    use chrono::{NaiveDate, TimeDelta};

    use super::*;

    pub(crate) fn serialize<S: Serializer>(
        time: &Option<DateTime<Utc>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match time {
            Some(time) => serializer.serialize_str(&rfc3339_nano(time).map_err(S::Error::custom)?),
            None => serializer.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<DateTime<Utc>>, D::Error> {
        deserialize_pointer(deserializer).map(|time| time.filter(|t| !is_go_zero(t)))
    }

    /// [`deserialize`] for a Go `*time.Time`, which tells no time (`null`, an absent field: `None`)
    /// from Go's zero time. An SSH rule without an expiry never expires, and one that expires at
    /// the zero time has expired.
    pub(crate) fn deserialize_pointer<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<DateTime<Utc>>, D::Error> {
        let Some(text) = Option::<ts_packetfilter_serde::CowStr<'de>>::deserialize(deserializer)?
        else {
            return Ok(None);
        };
        let time = parse_rfc3339(&text).ok_or_else(|| {
            D::Error::custom(format_args!("parsing time {:?} as RFC 3339 failed", &*text))
        })?;
        Ok(Some(time))
    }

    /// [`deserialize`] for a Go `time.Time` that is always there: `null` is the default.
    pub(crate) fn deserialize_value<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<DateTime<Utc>, D::Error> {
        deserialize_pointer(deserializer).map(Option::unwrap_or_default)
    }

    /// Whether the field is omitted: `None`, or Go's zero time (Go `omitzero`).
    pub(crate) fn is_unset(time: &Option<DateTime<Utc>>) -> bool {
        time.as_ref().is_none_or(is_go_zero)
    }

    /// Go's zero `time.Time` (`0001-01-01T00:00:00Z`) as Unix seconds.
    const GO_ZERO_TIME_UNIX: i64 = -62_135_596_800;

    fn is_go_zero(time: &DateTime<Utc>) -> bool {
        time.timestamp() == GO_ZERO_TIME_UNIX && time.timestamp_subsec_nanos() == 0
    }

    /// `text` read as Go's `time.parseRFC3339` reads it.
    fn parse_rfc3339(text: &str) -> Option<DateTime<Utc>> {
        let b = text.as_bytes();
        if b.len() < 19
            || [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')]
                .iter()
                .any(|&(i, c)| b[i] != c)
        {
            return None;
        }
        let date = NaiveDate::from_ymd_opt(
            i32::try_from(decimal(&b[0..4], 9999)?).ok()?,
            decimal(&b[5..7], 12)?,
            decimal(&b[8..10], 31)?,
        )?;
        let (hour, minute, second) = (
            decimal(&b[11..13], 23)?,
            decimal(&b[14..16], 59)?,
            decimal(&b[17..19], 59)?,
        );

        let mut rest = &b[19..];
        let mut nanos = 0u32;
        if rest.len() >= 2 && rest[0] == b'.' && rest[1].is_ascii_digit() {
            let digits = rest[1..].iter().take_while(|d| d.is_ascii_digit()).count();
            for i in 0..9 {
                let digit = if i < digits { rest[1 + i] - b'0' } else { 0 };
                nanos = nanos * 10 + u32::from(digit);
            }
            rest = &rest[1 + digits..];
        }

        let offset_seconds = match rest {
            b"Z" => 0,
            [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
                let hours = i64::from(decimal(&[*h1, *h2], 23)?);
                let minutes = i64::from(decimal(&[*m1, *m2], 59)?);
                let seconds = (hours * 60 + minutes) * 60;
                if *sign == b'-' { -seconds } else { seconds }
            }
            _ => return None,
        };
        let local = date.and_hms_nano_opt(hour, minute, second, nanos)?;
        Some(local.and_utc() - TimeDelta::seconds(offset_seconds))
    }

    /// `digits` as a decimal number, if they are all ASCII digits and the number is at most `max`.
    fn decimal(digits: &[u8], max: u32) -> Option<u32> {
        let mut value = 0u32;
        for &d in digits {
            if !d.is_ascii_digit() {
                return None;
            }
            value = value * 10 + u32::from(d - b'0');
        }
        (value <= max).then_some(value)
    }

    /// `time` as Go's `time.RFC3339Nano` writes a UTC time.
    pub(crate) fn rfc3339_nano(time: &DateTime<Utc>) -> Result<String, &'static str> {
        if !(0..=9999).contains(&time.year()) {
            return Err("Time.MarshalJSON: year outside of range [0,9999]");
        }
        // chrono holds a leap second as a nanosecond count past one second; Go has none.
        if time.nanosecond() >= 1_000_000_000 {
            return Err("Time.MarshalJSON: a leap second cannot be written");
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
        let nanos = time.nanosecond();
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

    /// The decoding edges of the three fields, each against Go v1.106.0's `json.Unmarshal` of the
    /// same input (`go-hwattest-vector.txt`): a `null` key, the forms Go's `[]byte` decoding
    /// takes (a number array, `\r\n` inside base64, nonzero trailing bits) and refuses, and Go's
    /// RFC 3339 parser (leap seconds, case, separators, years, days, digits, offsets).
    #[test]
    fn hardware_attestation_edges_decode_as_go_does() {
        assert_eq!(
            decode(r#"{"HardwareAttestationKey":null}"#).unwrap().0,
            HardwareAttestationPublic::default()
        );

        let signature = |json: &str| decode(json).map(|f| f.1);
        for (json, want) in [
            (
                r#"{"HardwareAttestationKeySignature":[48,69,255]}"#,
                Some(vec![0x30, 0x45, 0xff]),
            ),
            (r#"{"HardwareAttestationKeySignature":[256]}"#, None),
            (
                r#"{"HardwareAttestationKeySignature":[null]}"#,
                Some(vec![0]),
            ),
            (
                r#"{"HardwareAttestationKeySignature":[0,null,255]}"#,
                Some(vec![0, 0, 255]),
            ),
            (
                r#"{"HardwareAttestationKeySignature":"AQ==\r\n"}"#,
                Some(vec![1]),
            ),
            (
                r#"{"HardwareAttestationKeySignature":"Af=="}"#,
                Some(vec![1]),
            ),
            (r#"{"HardwareAttestationKeySignature":"AQ"}"#, None),
            (r#"{"HardwareAttestationKeySignature":"A Q=="}"#, None),
        ] {
            assert_eq!(signature(json).ok(), want, "{json}");
        }

        let timestamp = |text: &str| {
            decode(&format!(
                r#"{{"HardwareAttestationKeySignatureTimestamp":{text}}}"#
            ))
            .map(|f| f.2)
        };
        let at = |secs: i64, nanos: u32| Some(DateTime::from_timestamp(secs, nanos).unwrap());
        assert_eq!(timestamp("null").unwrap(), None);
        for (text, want) in [
            (r#""2016-12-31T23:59:60Z""#, None),
            (r#""2026-12-04t16:30:21z""#, None),
            (r#""2026-12-04 16:30:21Z""#, None),
            (r#""+10000-01-01T00:00:00Z""#, None),
            (r#""2026-02-29T00:00:00Z""#, None),
            (r#""2024-02-29T00:00:00Z""#, Some(at(1_709_164_800, 0))),
            (
                r#""2026-12-04T16:30:21.1234567891Z""#,
                Some(at(1_796_401_821, 123_456_789)),
            ),
            (r#""2026-12-04T16:30:21.Z""#, None),
            (
                r#""2026-12-04T16:30:21-23:59""#,
                Some(at(1_796_401_821 + 86_340, 0)),
            ),
            (r#""2026-12-04T16:30:21+0100""#, None),
            (r#""0000-01-01T00:00:00Z""#, Some(at(-62_167_219_200, 0))),
        ] {
            assert_eq!(timestamp(text).ok(), want, "{text}");
        }
        // Go takes these through its fallback parser (`time.Parse`); this decoder, which implements
        // Go's RFC 3339 fast path only, refuses them, and every other fallback-only form.
        for go_fallback_only in [
            r#""2026-12-04T16:30:21,5Z""#,
            r#""2026-12-04T16:30:21+24:00""#,
            r#""2026-12-04T6:30:21Z""#,
            r#""2026-12-04T16:30:21+01:60""#,
        ] {
            assert!(timestamp(go_fallback_only).is_err(), "{go_fallback_only}");
        }
    }

    /// Go omits a zero `time.Time` however it got there (`omitzero`), and cannot hold a leap
    /// second, so writing one is an error rather than the second before it.
    #[test]
    fn an_explicit_go_zero_time_is_omitted_and_a_leap_second_refused() {
        let zero = MapRequest {
            hardware_attestation_key_signature_timestamp: DateTime::from_timestamp(
                -62_135_596_800, // 0001-01-01T00:00:00Z
                0,
            ),
            ..Default::default()
        };
        let json = serde_json::to_value(&zero).unwrap();
        assert!(json.get(FIELDS[2]).is_none(), "{json}");

        let leap = MapRequest {
            hardware_attestation_key_signature_timestamp: DateTime::from_timestamp(
                1_483_228_799, // 2016-12-31T23:59:59Z, plus a leap second below
                1_000_000_000,
            ),
            ..Default::default()
        };
        assert!(serde_json::to_string(&leap).is_err());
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

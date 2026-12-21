//! STUN Binding Request/Response codec for IPv4 and IPv6 netcheck probes.
//!
//! Byte-faithful to Go v1.106.0 `net/stun/stun.go`:
//! - `Request` (`net/stun/stun.go:50-71`): 20-byte RFC 5389 header + `SOFTWARE("tailnode")`
//!   (`0x8022`) + `FINGERPRINT` (`0x8028`, CRC-32 IEEE XOR `0x5354554e`).
//! - `Response` (`net/stun/stun.go:155-191`): 20-byte header + `XOR-MAPPED-ADDRESS` for
//!   IPv4 (family `1`) or IPv6 (family `2`).
//! - `ParseResponse` (`net/stun/stun.go:195-250`): walks all attributes, preferring
//!   `XOR-MAPPED-ADDRESS` (`0x0020` or `0x8020`) and falling back to `MAPPED-ADDRESS`
//!   (`0x0001`), unmapping IPv4-mapped IPv6 addresses.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The RFC 5389 STUN magic cookie (`net/stun/stun.go:31`).
pub const MAGIC_COOKIE: u32 = 0x2112_A442;
const MAGIC_COOKIE_BYTES: [u8; 4] = MAGIC_COOKIE.to_be_bytes();

/// STUN message type: Binding Request (`net/stun/stun.go:30`).
const BINDING_REQUEST: u16 = 0x0001;

/// STUN message type: Binding Success Response (`net/stun/stun.go:170`).
const BINDING_SUCCESS: u16 = 0x0101;

/// Fixed 20-byte STUN header length (`net/stun/stun.go:33`).
const HEADER_LEN: usize = 20;

/// Attribute types (`net/stun/stun.go:18-27`).
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const ATTR_XOR_MAPPED_ADDRESS_ALT: u16 = 0x8020;
const ATTR_SOFTWARE: u16 = 0x8022;
const ATTR_FINGERPRINT: u16 = 0x8028;

/// Address family bytes inside MAPPED-ADDRESS / XOR-MAPPED-ADDRESS.
const FAMILY_IPV4: u8 = 0x01;
const FAMILY_IPV6: u8 = 0x02;

/// SOFTWARE value Go sends (`net/stun/stun.go:29`). 8 bytes, no padding needed.
const SOFTWARE: &[u8] = b"tailnode";

/// FINGERPRINT XOR constant (RFC 5389 §15.5, `net/stun/stun.go:73`).
const FINGERPRINT_XOR: u32 = 0x5354_554E;

/// A 12-byte STUN transaction ID (`net/stun/stun.go:37`).
pub type TxId = [u8; 12];

/// Generate a random 12-byte transaction ID (`net/stun/stun.go:40-46`).
pub fn new_tx_id() -> TxId {
    let mut tx = [0u8; 12];
    rand::fill(&mut tx);
    tx
}

/// CRC-32 IEEE 802.3 (`crc32.ChecksumIEEE` in `net/stun/stun.go:73`).
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Report whether `buf` looks like a STUN message (`net/stun/stun.go:252-270` `Is`).
pub fn is_stun(buf: &[u8]) -> bool {
    if buf.len() < HEADER_LEN {
        return false;
    }
    // Top two bits of a STUN packet must be zero (RFC 5389 §6).
    if buf[0] & 0xc0 != 0 {
        return false;
    }
    if buf[4..8] != MAGIC_COOKIE_BYTES {
        return false;
    }
    let attrs_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    attrs_len.is_multiple_of(4) && HEADER_LEN + attrs_len <= buf.len()
}

/// Encode a 40-byte STUN Binding Request carrying `tx_id` (`net/stun/stun.go:50-71`).
pub fn encode_binding_request(tx_id: TxId) -> [u8; 40] {
    const TRAILER_LEN: u16 = (4 + 8) + (4 + 4);
    let mut buf = [0u8; 40];
    buf[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    buf[2..4].copy_from_slice(&TRAILER_LEN.to_be_bytes());
    buf[4..8].copy_from_slice(&MAGIC_COOKIE_BYTES);
    buf[8..20].copy_from_slice(&tx_id);

    // SOFTWARE attribute (`0x8022`, len 8, "tailnode").
    buf[20..22].copy_from_slice(&ATTR_SOFTWARE.to_be_bytes());
    buf[22..24].copy_from_slice(&(SOFTWARE.len() as u16).to_be_bytes());
    buf[24..32].copy_from_slice(SOFTWARE);

    // FINGERPRINT attribute (`0x8028`, len 4, crc32(buf[..32]) ^ 0x5354554e).
    let fp = crc32_ieee(&buf[..32]) ^ FINGERPRINT_XOR;
    buf[32..34].copy_from_slice(&ATTR_FINGERPRINT.to_be_bytes());
    buf[34..36].copy_from_slice(&4u16.to_be_bytes());
    buf[36..40].copy_from_slice(&fp.to_be_bytes());
    buf
}

/// Encode a STUN Binding Success Response for IPv4 or IPv6 (`net/stun/stun.go:155-191`).
pub fn encode_binding_response(tx_id: TxId, addr: SocketAddr) -> Vec<u8> {
    let (fam, ip_bytes): (u8, Vec<u8>) = match addr.ip() {
        IpAddr::V4(v4) => (FAMILY_IPV4, v4.octets().to_vec()),
        IpAddr::V6(v6) => (FAMILY_IPV6, v6.octets().to_vec()),
    };
    let attr_val_len = 4 + ip_bytes.len();
    let attrs_len = 4 + attr_val_len;
    let mut buf = Vec::with_capacity(HEADER_LEN + attrs_len);

    buf.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    buf.extend_from_slice(&(attrs_len as u16).to_be_bytes());
    buf.extend_from_slice(&MAGIC_COOKIE_BYTES);
    buf.extend_from_slice(&tx_id);

    buf.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    buf.extend_from_slice(&(attr_val_len as u16).to_be_bytes());
    buf.push(0);
    buf.push(fam);
    let xport = addr.port() ^ ((MAGIC_COOKIE >> 16) as u16);
    buf.extend_from_slice(&xport.to_be_bytes());
    for (i, b) in ip_bytes.into_iter().enumerate() {
        let mask = if i < 4 {
            MAGIC_COOKIE_BYTES[i]
        } else {
            tx_id[i - 4]
        };
        buf.push(b ^ mask);
    }
    buf
}

/// Parse a STUN Binding Request and return its `TxId` if valid (`net/stun/stun.go:87-122`).
pub fn parse_binding_request(buf: &[u8]) -> Option<TxId> {
    if !is_stun(buf) || buf[0..2] != BINDING_REQUEST.to_be_bytes() {
        return None;
    }
    let tx_id: TxId = buf[8..20].try_into().ok()?;
    let attrs_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    let mut rest = &buf[HEADER_LEN..HEADER_LEN + attrs_len];
    let mut software_ok = false;
    let mut last_attr = 0u16;
    let mut got_fp = 0u32;

    while !rest.is_empty() {
        if rest.len() < 4 {
            return None;
        }
        let attr_type = u16::from_be_bytes([rest[0], rest[1]]);
        let attr_len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        let padded = (attr_len + 3) & !3;
        rest = &rest[4..];
        if padded > rest.len() {
            return None;
        }
        let val = &rest[..attr_len];
        last_attr = attr_type;
        if attr_type == ATTR_SOFTWARE && val == SOFTWARE {
            software_ok = true;
        }
        if attr_type == ATTR_FINGERPRINT && val.len() == 4 {
            got_fp = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
        }
        rest = &rest[padded..];
    }

    if !software_ok || last_attr != ATTR_FINGERPRINT {
        return None;
    }
    let msg_len = HEADER_LEN + attrs_len;
    let want_fp = crc32_ieee(&buf[..msg_len - 8]) ^ FINGERPRINT_XOR;
    if got_fp != want_fp {
        return None;
    }
    Some(tx_id)
}

/// Parse a STUN Binding Success Response, returning `(tx_id, mapped_addr)` for IPv4 or IPv6
/// (`net/stun/stun.go:195-250`).
pub fn parse_binding_response(buf: &[u8]) -> Option<(TxId, SocketAddr)> {
    if !is_stun(buf) {
        return None;
    }
    if buf[0..2] != BINDING_SUCCESS.to_be_bytes() {
        return None;
    }
    let tx_id: TxId = buf[8..20].try_into().ok()?;
    let attrs_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    let mut rest = &buf[HEADER_LEN..HEADER_LEN + attrs_len];

    let mut xor_addr: Option<SocketAddr> = None;
    let mut fallback_addr: Option<SocketAddr> = None;

    while !rest.is_empty() {
        if rest.len() < 4 {
            return None;
        }
        let attr_type = u16::from_be_bytes([rest[0], rest[1]]);
        let attr_len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        let padded = (attr_len + 3) & !3;
        rest = &rest[4..];
        if padded > rest.len() {
            return None;
        }
        let val = &rest[..attr_len];
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS | ATTR_XOR_MAPPED_ADDRESS_ALT => {
                xor_addr = Some(decode_xor_mapped_addr(tx_id, val)?);
            }
            ATTR_MAPPED_ADDRESS => {
                fallback_addr = Some(decode_mapped_addr(val)?);
            }
            _ => {}
        }
        rest = &rest[padded..];
    }

    let addr = xor_addr.or(fallback_addr)?;
    Some((tx_id, unmap_socket_addr(addr)))
}

fn decode_xor_mapped_addr(tx_id: TxId, val: &[u8]) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let fam = val[1];
    let port = u16::from_be_bytes([val[2], val[3]]) ^ ((MAGIC_COOKIE >> 16) as u16);
    match fam {
        FAMILY_IPV4 => {
            if val.len() != 8 {
                return None;
            }
            let mut octets = [0u8; 4];
            for i in 0..4 {
                octets[i] = val[4 + i] ^ MAGIC_COOKIE_BYTES[i];
            }
            Some(SocketAddr::from((Ipv4Addr::from(octets), port)))
        }
        FAMILY_IPV6 => {
            if val.len() != 20 {
                return None;
            }
            let mut octets = [0u8; 16];
            for i in 0..4 {
                octets[i] = val[4 + i] ^ MAGIC_COOKIE_BYTES[i];
            }
            for i in 4..16 {
                octets[i] = val[4 + i] ^ tx_id[i - 4];
            }
            Some(SocketAddr::from((Ipv6Addr::from(octets), port)))
        }
        _ => None,
    }
}

fn decode_mapped_addr(val: &[u8]) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let fam = val[1];
    let port = u16::from_be_bytes([val[2], val[3]]);
    match fam {
        FAMILY_IPV4 => {
            if val.len() != 8 {
                return None;
            }
            let octets: [u8; 4] = val[4..8].try_into().ok()?;
            Some(SocketAddr::from((Ipv4Addr::from(octets), port)))
        }
        FAMILY_IPV6 => {
            if val.len() != 20 {
                return None;
            }
            let octets: [u8; 16] = val[4..20].try_into().ok()?;
            Some(SocketAddr::from((Ipv6Addr::from(octets), port)))
        }
        _ => None,
    }
}

/// Unmap IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d` -> `a.b.c.d`), matching Go's `ip.Unmap()`
/// (`net/stun/stun.go:226,234`).
fn unmap_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => addr,
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::from((v4, v6.port())),
            None => addr,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trip_matches_go_layout() {
        let tx: TxId = *b"0123456789ab";
        let pkt = encode_binding_request(tx);
        assert_eq!(pkt.len(), 40);
        assert!(is_stun(&pkt));
        assert_eq!(parse_binding_request(&pkt), Some(tx));
        // Mutating a byte invalidates the FINGERPRINT.
        let mut bad = pkt;
        bad[25] ^= 0x01;
        assert_eq!(parse_binding_request(&bad), None);
    }

    #[test]
    fn response_round_trip_ipv4_and_ipv6() {
        let tx: TxId = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

        let v4: SocketAddr = "198.51.100.7:54321".parse().unwrap();
        let pkt4 = encode_binding_response(tx, v4);
        assert!(is_stun(&pkt4));
        assert_eq!(parse_binding_response(&pkt4), Some((tx, v4)));

        let v6: SocketAddr = "[2001:db8::cafe:1234]:41641".parse().unwrap();
        let pkt6 = encode_binding_response(tx, v6);
        assert!(is_stun(&pkt6));
        assert_eq!(parse_binding_response(&pkt6), Some((tx, v6)));
    }

    #[test]
    fn response_unmaps_ipv4_mapped_ipv6() {
        let tx: TxId = [9; 12];
        let mapped: SocketAddr = "[::ffff:203.0.113.5]:3478".parse().unwrap();
        let pkt = encode_binding_response(tx, mapped);
        let expected: SocketAddr = "203.0.113.5:3478".parse().unwrap();
        assert_eq!(parse_binding_response(&pkt), Some((tx, expected)));
    }

    #[test]
    fn response_accepts_alt_xor_mapped_and_mapped_fallback() {
        let tx: TxId = [7; 12];
        let v4: SocketAddr = "192.0.2.99:9999".parse().unwrap();
        let mut pkt = encode_binding_response(tx, v4);
        // Rewrite attribute type 0x0020 -> 0x8020 (ATTR_XOR_MAPPED_ADDRESS_ALT).
        pkt[20..22].copy_from_slice(&ATTR_XOR_MAPPED_ADDRESS_ALT.to_be_bytes());
        assert_eq!(parse_binding_response(&pkt), Some((tx, v4)));

        // Build a MAPPED-ADDRESS (0x0001) only response.
        let mut mapped = Vec::new();
        mapped.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
        mapped.extend_from_slice(&12u16.to_be_bytes());
        mapped.extend_from_slice(&MAGIC_COOKIE_BYTES);
        mapped.extend_from_slice(&tx);
        mapped.extend_from_slice(&ATTR_MAPPED_ADDRESS.to_be_bytes());
        mapped.extend_from_slice(&8u16.to_be_bytes());
        mapped.extend_from_slice(&[0, FAMILY_IPV4]);
        mapped.extend_from_slice(&9999u16.to_be_bytes());
        mapped.extend_from_slice(&[192, 0, 2, 99]);
        assert_eq!(parse_binding_response(&mapped), Some((tx, v4)));
    }
}

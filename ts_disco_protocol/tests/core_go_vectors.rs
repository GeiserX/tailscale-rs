//! Byte-for-byte vectors for the core disco messages (Ping, Pong, CallMeMaybe) and for the
//! peer-relay messages' VNI and generation fields.
//!
//! Every vector is the output of Go v1.106.0 `disco.Message.AppendMarshal`, or the verdict of
//! `disco.Parse`, run against Go's own `disco` package (`disco/disco.go:134-284` for the core
//! messages, `:342-537` for the relay ones). Addresses are in the RFC 5737 and RFC 3849
//! documentation ranges. Each vector is checked in both directions: this crate's encoder must
//! produce Go's bytes, and this crate's parser must read Go's bytes back the way Go does.

use core::net::SocketAddr;

use ts_disco_protocol::{
    AllocateUdpRelayEndpointsRequest, BindUdpRelayEndpoint, BindUdpRelayEndpointAnswer,
    BindUdpRelayEndpointChallenge, BindUdpRelayEndpointCommon, CallMeMaybe, CallMeMaybeVia,
    Endpoint, Message, MessageType, Packet, Ping, Pong, UdpRelayEndpoint,
};
use ts_keys::{DiscoPublicKey, NodePublicKey};
use zerocopy::IntoBytes;

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// A 32-byte value whose bytes are `start, start + 1, ...`, like the Go generator's keys.
fn counting(start: u8) -> [u8; 32] {
    core::array::from_fn(|i| start.wrapping_add(i as u8))
}

const TX_ID: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

/// Build a plaintext packet holding `Msg`, and return the disco message bytes (type, version,
/// body): what Go's `AppendMarshal` returns.
fn marshal<Msg>(body_len: usize, init: impl FnOnce(&mut Msg)) -> Vec<u8>
where
    Msg: ?Sized
        + Message
        + zerocopy::Immutable
        + zerocopy::TryFromBytes
        + zerocopy::IntoBytes
        + zerocopy::KnownLayout,
{
    let mut buf = vec![0u8; Packet::size_for_message(body_len)];
    let pkt = Packet::init_from_bytes::<Msg>(&mut buf, init).expect("init packet");
    let bytes = pkt.as_bytes();
    bytes[bytes.len() - (2 + body_len)..].to_vec()
}

/// Wrap disco message bytes in a plaintext packet so the parsers can read them.
fn packet_for(message: &[u8]) -> Vec<u8> {
    let body_len = message.len().saturating_sub(2);
    let mut buf = vec![0u8; Packet::size_for_message(body_len)];
    let at = buf.len() - message.len();
    buf[at..].copy_from_slice(message);
    buf
}

/// Go `(&disco.Ping{TxID, NodeKey: 0xa0..0xbf}).AppendMarshal(nil)`.
const PING: &str = concat!(
    "01000102030405060708090a0b0c",
    "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
);
/// The same with `Padding: 5`.
const PING_PADDED: &str = concat!(
    "01000102030405060708090a0b0c",
    "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
    "0000000000"
);
/// Go `disco.Ping{TxID}` with no node key: Go writes the 12-byte tx id and nothing else.
const PING_NO_KEY: &str = "01000102030405060708090a0b0c";
/// Go `disco.Pong{TxID, Src: 203.0.113.7:41641}`: the address is written v4-mapped.
const PONG4: &str = "02000102030405060708090a0b0c00000000000000000000ffffcb007107a2a9";
/// Go `disco.Pong{TxID, Src: [2001:db8::1]:443}`.
const PONG6: &str = "02000102030405060708090a0b0c20010db800000000000000000000000101bb";
/// Go `disco.CallMeMaybe{MyNumber: [203.0.113.7:41641, [2001:db8::1]:443]}`.
const CMM: &str = concat!(
    "0300",
    "00000000000000000000ffffcb007107a2a9",
    "20010db800000000000000000000000101bb"
);

#[test]
fn ping_matches_go_bytes() {
    let node_key = NodePublicKey::from(counting(0xa0));
    for (padding, want) in [(0, PING), (5, PING_PADDED)] {
        let got = marshal::<Ping>(Ping::size_with_padding(padding), |ping| {
            ping.tx_id = TX_ID;
            ping.node_key = node_key;
        });
        assert_eq!(got, hex(want), "padding {padding}");

        let buf = packet_for(&hex(want));
        let pkt = Packet::from_bytes_unvalidated(&buf).expect("plaintext packet");
        assert_eq!(pkt.ping_lax(), Some((TX_ID, Some(node_key))));
    }

    // Go's keyless Ping parses with no key.
    let buf = packet_for(&hex(PING_NO_KEY));
    let pkt = Packet::from_bytes_unvalidated(&buf).expect("plaintext packet");
    assert_eq!(pkt.ping_lax(), Some((TX_ID, None)));

    // Go: an 11-byte body is `errShort`.
    let buf = packet_for(&hex("01000102030405060708090a0b"));
    let pkt = Packet::from_bytes_unvalidated(&buf).expect("plaintext packet");
    assert_eq!(pkt.ping_lax(), None);
}

/// Go `parsePing` keeps an all-zero node key as "no key" (`if !nk.IsZero()`), counting its 32
/// bytes as padding: `disco.Parse` returns `NodeKey: zero, Padding: 32` for this body.
#[test]
fn ping_with_an_all_zero_node_key_has_no_node_key() {
    let mut message = hex("01000102030405060708090a0b0c");
    message.extend_from_slice(&[0u8; 32]);
    let buf = packet_for(&message);
    let pkt = Packet::from_bytes_unvalidated(&buf).expect("plaintext packet");
    assert_eq!(pkt.ping_lax(), Some((TX_ID, None)));
}

#[test]
fn pong_matches_go_bytes() {
    for (src, want) in [("203.0.113.7:41641", PONG4), ("[2001:db8::1]:443", PONG6)] {
        let src: SocketAddr = src.parse().unwrap();
        let got = marshal::<Pong>(Pong::size(), |pong| {
            pong.tx_id = TX_ID;
            pong.src = Endpoint::from(src);
        });
        assert_eq!(got, hex(want));

        let buf = packet_for(&hex(want));
        let pkt = Packet::from_bytes_unvalidated(&buf).expect("plaintext packet");
        let pong = pkt.as_msg_lax::<Pong>().expect("Go's pong parses");
        assert_eq!(pong.tx_id, TX_ID);
        assert_eq!(
            pong.src.socket_addr(),
            src,
            "v4-mapped address is unmapped, as Go does"
        );
    }

    // Go: a 29-byte body is `errShort`; a future version is ignored.
    let buf = packet_for(&hex(&format!("0200{}", "00".repeat(29))));
    let pkt = Packet::from_bytes_unvalidated(&buf).expect("plaintext packet");
    assert!(pkt.as_msg_lax::<Pong>().is_none());
    let buf = packet_for(&hex(&format!("0207{}", &PONG4[4..])));
    let pkt = Packet::from_bytes_unvalidated(&buf).expect("plaintext packet");
    assert!(
        pkt.as_msg_lax::<Pong>().is_some(),
        "Go `parsePong` ignores the version"
    );
}

#[test]
fn call_me_maybe_matches_go_bytes() {
    let eps: [SocketAddr; 2] = [
        "203.0.113.7:41641".parse().unwrap(),
        "[2001:db8::1]:443".parse().unwrap(),
    ];
    let got = marshal::<CallMeMaybe>(CallMeMaybe::size_for_endpoint_count(2), |cmm| {
        for (slot, ep) in cmm.endpoints.iter_mut().zip(eps) {
            *slot = Endpoint::from(ep);
        }
    });
    assert_eq!(got, hex(CMM));
    assert_eq!(
        marshal::<CallMeMaybe>(0, |_| {}),
        hex("0300"),
        "Go's empty CallMeMaybe"
    );

    let buf = packet_for(&hex(CMM));
    let pkt = Packet::from_bytes_unvalidated(&buf).expect("plaintext packet");
    let parsed: Vec<SocketAddr> = pkt
        .call_me_maybe_endpoints()
        .expect("type matches")
        .map(Endpoint::socket_addr)
        .collect();
    assert_eq!(parsed, eps.to_vec());
}

/// Go `parseCallMeMaybe` returns an empty message, not the leading whole endpoints, when the body
/// is not a whole multiple of 18 bytes: `disco.Parse` of Go's two-endpoint vector plus five bytes
/// gives `MyNumber: nil`. The same for a non-zero version.
#[test]
fn call_me_maybe_with_a_ragged_tail_or_future_version_is_empty_like_go() {
    let ragged = hex(&format!("{CMM}0102030405"));
    let buf = packet_for(&ragged);
    let pkt = Packet::from_bytes_unvalidated(&buf).expect("plaintext packet");
    assert_eq!(
        pkt.call_me_maybe_endpoints().expect("type matches").count(),
        0
    );

    let future = hex(&format!("0301{}", &CMM[4..]));
    let buf = packet_for(&future);
    let pkt = Packet::from_bytes_unvalidated(&buf).expect("plaintext packet");
    assert_eq!(
        pkt.call_me_maybe_endpoints().expect("type matches").count(),
        0
    );
}

/// A small deterministic generator, so the property tests need no extra dependency.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Property: for every body length 0..=200 and random contents, `call_me_maybe_endpoints` yields
/// exactly what Go `parseCallMeMaybe` yields: every 18-byte chunk, unmapped, when the length is a
/// non-zero multiple of 18, and nothing otherwise.
#[test]
fn call_me_maybe_endpoints_follow_go_for_every_length() {
    let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);
    for len in 0..=200usize {
        let mut message = vec![3u8, 0];
        message.extend((0..len).map(|_| rng.next() as u8));
        let buf = packet_for(&message);
        let pkt = Packet::from_bytes_unvalidated(&buf).expect("plaintext packet");
        let got: Vec<SocketAddr> = pkt
            .call_me_maybe_endpoints()
            .expect("type matches")
            .map(Endpoint::socket_addr)
            .collect();
        let want: Vec<SocketAddr> = if len > 0 && len % 18 == 0 {
            message[2..]
                .chunks_exact(18)
                .map(|c| {
                    let ip = core::net::Ipv6Addr::from(<[u8; 16]>::try_from(&c[..16]).unwrap());
                    let ip = ip
                        .to_ipv4_mapped()
                        .map_or(core::net::IpAddr::V6(ip), core::net::IpAddr::V4);
                    SocketAddr::new(ip, u16::from_be_bytes([c[16], c[17]]))
                })
                .collect()
        } else {
            Vec::new()
        };
        assert_eq!(got, want, "body length {len}");
    }
}

/// Property: for every body length 0..=60, `ping_lax` follows Go `parsePing`: short of 12 bytes
/// is an error, the node key is read only when 32 bytes follow the tx id, and a zero key is none.
#[test]
fn ping_lax_follows_go_for_every_length() {
    let mut rng = XorShift(0x2545_f491_4f6c_dd1d);
    for len in 0..=60usize {
        for zero_key in [false, true] {
            let mut message = vec![1u8, 0];
            message.extend((0..len).map(|_| rng.next() as u8 | 1));
            if zero_key && len >= 44 {
                message[14..46].fill(0);
            }
            let buf = packet_for(&message);
            let pkt = Packet::from_bytes_unvalidated(&buf).expect("plaintext packet");
            let got = pkt.ping_lax();
            if len < 12 {
                assert_eq!(got, None, "len {len}");
                continue;
            }
            let (tx, key) = got.expect("at least 12 bytes parse");
            assert_eq!(&tx[..], &message[2..14]);
            let want = (len >= 44 && !zero_key)
                .then(|| NodePublicKey::from(<[u8; 32]>::try_from(&message[14..46]).unwrap()));
            assert_eq!(key, want, "len {len} zero_key {zero_key}");
        }
    }
}

/// The three bind-handshake messages with a VNI and a generation whose four bytes all differ, so
/// a byte-order slip in either field shows up. Go `BindUDPRelayEndpointCommon.encode`
/// (`disco/disco.go:374-382`) writes both big-endian.
#[test]
fn bind_handshake_vni_and_generation_match_go_byte_order() {
    let tail = concat!(
        "00abcdeffedcba98",
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
        "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
    );
    let common = BindUdpRelayEndpointCommon {
        vni: 0x00ab_cdef.into(),
        generation: 0xfedc_ba98.into(),
        remote_key: DiscoPublicKey::from(counting(0x40)),
        challenge: counting(0xc0),
    };

    let bind = marshal::<BindUdpRelayEndpoint>(BindUdpRelayEndpoint::size(), |m| m.common = common);
    assert_eq!(bind, hex(&format!("0400{tail}")));
    let challenge =
        marshal::<BindUdpRelayEndpointChallenge>(BindUdpRelayEndpointChallenge::size(), |m| {
            m.common = common
        });
    assert_eq!(challenge, hex(&format!("0500{tail}")));
    let answer = marshal::<BindUdpRelayEndpointAnswer>(BindUdpRelayEndpointAnswer::size(), |m| {
        m.common = common
    });
    assert_eq!(answer, hex(&format!("0600{tail}")));

    let buf = packet_for(&answer);
    let pkt = Packet::from_bytes_unvalidated(&buf).expect("plaintext packet");
    assert_eq!(pkt.ty(), Some(MessageType::BindUdpRelayEndpointAnswer));
    let parsed = pkt
        .as_msg_lax::<BindUdpRelayEndpointAnswer>()
        .expect("parses");
    assert_eq!(parsed.common.vni.get(), 0x00ab_cdef);
    assert_eq!(parsed.common.generation.get(), 0xfedc_ba98);
}

/// Go `AllocateUDPRelayEndpointRequest{Generation: 0x89abcdef}`.
const ALLOC_REQ: &str = concat!(
    "0800",
    "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    "89abcdef"
);
/// Go `UDPRelayEndpoint` fields after the server key and client keys: LamportID
/// 0x0102030405060708, VNI 0x00abcdef, BindLifetime 5s, SteadyStateLifetime 5min, then
/// `192.0.2.4:7777` and `[2001:db8::7]:7777`.
const ENDPOINT_TAIL: &str = concat!(
    "0102030405060708",
    "00abcdef",
    "000000012a05f200",
    "00000045d964b800",
    "00000000000000000000ffffc00002041e61",
    "20010db80000000000000000000000071e61"
);
const KEYS: &str = concat!(
    "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
    "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
);

fn init_endpoint(ep: &mut UdpRelayEndpoint) {
    ep.server_disco = DiscoPublicKey::from(counting(0x40));
    ep.client_disco = [
        DiscoPublicKey::from(counting(0x60)),
        DiscoPublicKey::from(counting(0x80)),
    ];
    ep.lamport_id = 0x0102_0304_0506_0708.into();
    ep.vni = 0x00ab_cdef.into();
    ep.bind_lifetime_nanos = 5_000_000_000u64.into();
    ep.steady_state_lifetime_nanos = 300_000_000_000u64.into();
    let addrs: [SocketAddr; 2] = [
        "192.0.2.4:7777".parse().unwrap(),
        "[2001:db8::7]:7777".parse().unwrap(),
    ];
    for (slot, addr) in ep.addr_ports.iter_mut().zip(addrs) {
        *slot = Endpoint::from(addr);
    }
}

#[test]
fn allocation_generation_and_endpoint_fields_match_go_byte_order() {
    let req = marshal::<AllocateUdpRelayEndpointsRequest>(
        AllocateUdpRelayEndpointsRequest::size(),
        |m| {
            m.client_disco = [
                DiscoPublicKey::from(counting(0x60)),
                DiscoPublicKey::from(counting(0x80)),
            ];
            m.generation = 0x89ab_cdef.into();
        },
    );
    assert_eq!(req, hex(ALLOC_REQ));
    let buf = packet_for(&req);
    let pkt = Packet::from_bytes_unvalidated(&buf).expect("plaintext packet");
    let parsed = pkt
        .allocate_udp_relay_endpoints_request()
        .expect("type matches")
        .expect("parses");
    assert_eq!(parsed.generation.get(), 0x89ab_cdef);

    let resp_len =
        ts_disco_protocol::AllocateUdpRelayEndpointsResponse::size_for_addr_port_count(2);
    let resp = marshal::<ts_disco_protocol::AllocateUdpRelayEndpointsResponse>(resp_len, |m| {
        m.generation = 0x89ab_cdef.into();
        init_endpoint(&mut m.endpoint);
    });
    assert_eq!(resp, hex(&format!("090089abcdef{KEYS}{ENDPOINT_TAIL}")));
    let buf = packet_for(&resp);
    let pkt = Packet::from_bytes_unvalidated(&buf).expect("plaintext packet");
    let parsed = pkt
        .allocate_udp_relay_endpoints_response()
        .expect("type matches")
        .expect("parses");
    assert_eq!(parsed.generation(), 0x89ab_cdef);
    assert_eq!(parsed.endpoint.lamport_id(), 0x0102_0304_0506_0708);
    assert_eq!(parsed.endpoint.vni(), 0x00ab_cdef);

    let via = marshal::<CallMeMaybeVia>(CallMeMaybeVia::size_for_addr_port_count(2), |m| {
        init_endpoint(&mut m.endpoint)
    });
    assert_eq!(via, hex(&format!("0700{KEYS}{ENDPOINT_TAIL}")));
}

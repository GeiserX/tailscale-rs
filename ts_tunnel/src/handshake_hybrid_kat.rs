//! Hybrid handshake (`Noise_IKhfs+psk2_25519+MLKEM768`) known-answer tests against
//! tailscale/wireguard-go a8c4fbf, plus negative tests.
//!
//! The vectors come from wireguard-go's own handshake code, made deterministic with
//! `cryptotest.SetGlobalRandom` and a `synctest` clock (`tests/vectors/gen/wg_hybrid`). Each
//! case drives the production code through the `initiate_with` / `respond_with` seams with the
//! recorded ephemerals, and must reproduce Go's messages byte for byte, MACs included.

use ts_keys::{NodeKeyPair, NodePrivateKey, NodePublicKey};
use ts_packet::PacketMut;
use ts_time::Scheduler;
use zerocopy::{FromBytes, IntoBytes};

use super::{
    HYBRID_CONSTRUCTION, Handshake, HandshakeState, ReceivedHandshake, SentHandshake,
    initiate_with,
    tests::{as_init, as_resp},
};
use crate::{
    config::Psk,
    kem::{self, DecapKey},
    macs::{MACReceiver, MACSender},
    messages::{
        HandshakeInitiationHybrid, HandshakeResponseHybrid, KEM_EK_SEALED_LEN, Message, SessionId,
        is_retry, set_retry,
    },
    session::ReceiveSession,
    time::TAI64N,
};

const VECTORS: &str = include_str!("../../tests/vectors/wireguard_hybrid_handshake.json");

struct Case {
    name: String,
    hybrid: bool,
    retry: bool,
    init_static: NodeKeyPair,
    resp_static: NodeKeyPair,
    psk: [u8; 32],
    init_ephemeral: [u8; 32],
    kem_seed: Option<[u8; 64]>,
    timestamp: TAI64N,
    init_index: SessionId,
    resp_index: SessionId,
    resp_ephemeral: [u8; 32],
    initiation: Vec<u8>,
    response: Vec<u8>,
    key_i2r: [u8; 32],
    key_r2i: [u8; 32],
    payload: Vec<u8>,
    transport_i2r: Vec<u8>,
    transport_r2i: Vec<u8>,
}

fn unhex(v: &serde_json::Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("valid hex")
}

fn unhex_n<const N: usize>(v: &serde_json::Value) -> [u8; N] {
    unhex(v).try_into().expect("hex field of the wrong length")
}

fn keypair(v: &serde_json::Value) -> NodeKeyPair {
    NodeKeyPair::from(NodePrivateKey::from(unhex_n::<32>(v)))
}

fn index(v: &serde_json::Value) -> SessionId {
    SessionId::from(u32::try_from(v.as_u64().expect("index")).expect("u32 index"))
}

fn vectors() -> (serde_json::Value, Vec<Case>) {
    let v: serde_json::Value = serde_json::from_str(VECTORS).expect("valid vector JSON");
    let cases = v["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .map(|c| Case {
            name: c["name"].as_str().unwrap().to_owned(),
            hybrid: c["hybrid"].as_bool().unwrap(),
            retry: c["retry"].as_bool().unwrap(),
            init_static: keypair(&c["initiator_static_private"]),
            resp_static: keypair(&c["responder_static_private"]),
            psk: unhex_n(&c["psk"]),
            init_ephemeral: unhex_n(&c["initiator_ephemeral_private"]),
            kem_seed: (!unhex(&c["kem_seed"]).is_empty()).then(|| unhex_n(&c["kem_seed"])),
            timestamp: TAI64N::read_from_bytes(&unhex(&c["timestamp"])).unwrap(),
            init_index: index(&c["initiator_index"]),
            resp_index: index(&c["responder_index"]),
            resp_ephemeral: unhex_n(&c["responder_ephemeral_private"]),
            initiation: unhex(&c["initiation"]),
            response: unhex(&c["response"]),
            key_i2r: unhex_n(&c["key_initiator_to_responder"]),
            key_r2i: unhex_n(&c["key_responder_to_initiator"]),
            payload: unhex(&c["payload"]),
            transport_i2r: unhex(&c["transport_initiator_to_responder"]),
            transport_r2i: unhex(&c["transport_responder_to_initiator"]),
        })
        .collect();
    (v, cases)
}

/// The initiation the production initiator builds from the case's recorded inputs, with MACs.
fn rust_initiation(c: &Case) -> (SentHandshake, PacketMut) {
    let (sent, mut pkt) = initiate_with(
        c.init_static.private.clone(),
        c.resp_static.public,
        c.init_index,
        c.timestamp,
        x25519_dalek::StaticSecret::from(c.init_ephemeral),
        c.kem_seed.as_ref().map(DecapKey::from_seed),
    );
    if c.retry {
        set_retry(pkt.as_mut());
    }
    MACSender::new(&c.resp_static.public).write_macs(pkt.as_mut());
    (sent, pkt)
}

fn received(c: &Case, init: &PacketMut) -> Option<ReceivedHandshake> {
    ReceivedHandshake::new(
        as_init(init),
        &c.resp_static,
        &MACReceiver::new(&c.resp_static.public),
    )
}

/// The KEM ciphertext and secret inside Go's response, recovered on the initiator side: open the
/// sealed ciphertext under the `ee` key and decapsulate with the recorded seed.
fn go_kem(c: &Case, rx: &ReceivedHandshake) -> kem::Encapsulated {
    let resp = PacketMut::from(&c.response[..]);
    let resp = as_resp(&resp);
    let e_r = x25519_dalek::StaticSecret::from(c.resp_ephemeral);
    let e_r_pub = x25519_dalek::PublicKey::from(&e_r).to_bytes();
    let mut ct = Box::new([0; kem::CT_LEN]);
    rx.handshake
        .clone()
        .mix_hash(&e_r_pub)
        .mix_key(&e_r_pub)
        .mix_key(e_r.diffie_hellman(&rx.peer_ephemeral).as_bytes())
        .decrypt(resp.kem_ct_sealed().expect("hybrid response"), &mut ct[..])
        .expect("Go's sealed KEM ciphertext opens");
    let ss = DecapKey::from_seed(&c.kem_seed.unwrap()).decapsulate(&ct);
    (ct, ss)
}

fn decrypts(key: [u8; 32], id: SessionId, frame: &[u8], payload: &[u8]) {
    let mut recv = ReceiveSession::new(key.into(), id, std::time::Instant::now());
    let out = recv.decrypt(vec![PacketMut::from(frame)]);
    assert_eq!(out, vec![PacketMut::from(payload)], "Go transport frame");
}

#[test]
fn hybrid_initial_state_matches_go() {
    let (v, _) = vectors();
    let ck0 = HandshakeState::new(NodePublicKey::from([0; 32]), true).chaining_key;
    assert_eq!(ck0.as_slice(), unhex(&v["hybrid_initial_chain_key"]));
    let h0 = blake2::Blake2s256::digest([&ck0[..], b"WireGuard v1 zx2c4 Jason@zx2c4.com"].concat());
    assert_eq!(h0.as_slice(), unhex(&v["hybrid_initial_hash"]));
    assert_eq!(
        blake2::Blake2s256::digest(HYBRID_CONSTRUCTION).as_slice(),
        ck0.as_slice()
    );
}

use blake2::Digest as _;

/// B1: the initiator reproduces Go's initiation byte for byte, and B2: consumes Go's response to
/// Go's session keys, then opens Go's transport frame.
#[test]
fn initiator_matches_go() {
    let (_, cases) = vectors();
    assert_eq!(cases.len(), 4);
    for c in &cases {
        let (sent, init) = rust_initiation(c);
        assert_eq!(
            init.as_ref(),
            &c.initiation[..],
            "{}: initiation bytes",
            c.name
        );
        assert_eq!(
            init.as_ref().len(),
            if c.hybrid { 1348 } else { 148 },
            "{}",
            c.name
        );
        assert_eq!(is_retry(&c.initiation), c.retry, "{}", c.name);

        let resp = PacketMut::from(&c.response[..]);
        let keys = sent
            .consume_response(as_resp(&resp), &Psk::from(c.psk))
            .unwrap_or_else(|| panic!("{}: Go response rejected", c.name));
        assert_eq!(
            keys.initiator_to_responder.as_slice(),
            c.key_i2r,
            "{}",
            c.name
        );
        assert_eq!(
            keys.responder_to_initiator.as_slice(),
            c.key_r2i,
            "{}",
            c.name
        );

        // The same through `Handshake::finish`, MAC check and mode check included.
        let mut scheduler = Scheduler::default();
        let timeout = scheduler.add(
            ts_time::TimeRange::new_around(
                std::time::Instant::now(),
                std::time::Duration::from_secs(1),
            ),
            crate::Event::HandshakeTimeout(crate::config::PeerId(0)),
        );
        let mut hs = Handshake {
            initiated: Some((sent, timeout, [0; 16])),
            responded: None,
        };
        let mut sessions = hs
            .finish(
                as_resp(&resp),
                &Psk::from(c.psk),
                &MACReceiver::new(&c.init_static.public),
                c.hybrid,
                std::time::Instant::now(),
            )
            .unwrap_or_else(|| panic!("{}: finish", c.name));
        let out = sessions
            .recv
            .decrypt(vec![PacketMut::from(&c.transport_r2i[..])]);
        assert_eq!(out, vec![PacketMut::from(&c.payload[..])], "{}", c.name);
    }
}

/// B3: the responder consumes Go's initiation, and B4: reproduces Go's response byte for byte
/// from the recorded ephemeral and the KEM ciphertext and secret inside Go's response.
#[test]
fn responder_matches_go() {
    let (_, cases) = vectors();
    for c in &cases {
        let init = PacketMut::from(&c.initiation[..]);
        let rx = received(c, &init).unwrap_or_else(|| panic!("{}: Go initiation", c.name));
        assert_eq!(rx.peer_static(), c.init_static.public, "{}", c.name);
        assert_eq!(rx.timestamp, c.timestamp, "{}", c.name);
        assert_eq!(rx.is_hybrid(), c.hybrid, "{}", c.name);
        assert_eq!(rx.retry, c.retry, "{}", c.name);

        let kem = c.hybrid.then(|| go_kem(c, &rx));
        let (keys, resp) = rx.respond_with(
            &x25519_dalek::StaticSecret::from(c.resp_ephemeral),
            kem,
            c.resp_index,
            &Psk::from(c.psk),
            &MACSender::new(&c.init_static.public),
        );
        assert_eq!(resp.as_ref(), &c.response[..], "{}: response bytes", c.name);
        assert_eq!(
            resp.as_ref().len(),
            if c.hybrid { 1196 } else { 92 },
            "{}",
            c.name
        );
        assert_eq!(is_retry(&c.response), c.retry, "{}", c.name);
        assert_eq!(
            keys.initiator_to_responder.as_slice(),
            c.key_i2r,
            "{}",
            c.name
        );
        assert_eq!(
            keys.responder_to_initiator.as_slice(),
            c.key_r2i,
            "{}",
            c.name
        );
        decrypts(c.key_i2r, c.resp_index, &c.transport_i2r, &c.payload);
    }
}

fn hybrid_case() -> Case {
    vectors()
        .1
        .into_iter()
        .find(|c| c.name == "hybrid_zero_psk")
        .unwrap()
}

/// Flip one byte of a handshake message and re-MAC it, so that only the AEAD can reject it.
fn tamper(pkt: &[u8], at: usize, mac_key: &NodePublicKey) -> PacketMut {
    let mut pkt = PacketMut::from(pkt);
    pkt.as_mut()[at] ^= 1;
    MACSender::new(mac_key).write_macs(pkt.as_mut());
    pkt
}

#[test]
fn tampered_hybrid_initiation_is_rejected() {
    let c = hybrid_case();
    // Sealed KEM key, its tag, sealed static, sealed timestamp.
    for at in [40, 40 + 1183, 40 + 1199, 1240, 1288] {
        let pkt = tamper(&c.initiation, at, &c.resp_static.public);
        assert!(received(&c, &pkt).is_none(), "byte {at}");
    }
    // A flip without re-MACing fails mac1.
    let mut pkt = PacketMut::from(&c.initiation[..]);
    pkt.as_mut()[100] ^= 1;
    assert!(received(&c, &pkt).is_none());
}

#[test]
fn tampered_hybrid_response_is_rejected() {
    let c = hybrid_case();
    // Sealed KEM ciphertext, its tag, the empty payload's tag.
    for at in [44, 44 + 1087, 44 + 1103, 1148] {
        let (sent, _) = rust_initiation(&c);
        let pkt = tamper(&c.response, at, &c.init_static.public);
        assert!(
            sent.consume_response(as_resp(&pkt), &Psk::from(c.psk))
                .is_none(),
            "byte {at}"
        );
    }
}

/// A well-formed ciphertext that was not made for the initiator's key decapsulates to an
/// unrelated secret (implicit rejection), so the response's auth tag fails.
#[test]
fn foreign_kem_ciphertext_is_rejected() {
    let c = hybrid_case();
    let init = PacketMut::from(&c.initiation[..]);
    let rx = received(&c, &init).unwrap();
    let (_, resp) = rx.respond_with(
        &x25519_dalek::StaticSecret::from(c.resp_ephemeral),
        Some((
            Box::new([0x5a; kem::CT_LEN]),
            zeroize::Zeroizing::new([7; 32]),
        )),
        c.resp_index,
        &Psk::from(c.psk),
        &MACSender::new(&c.init_static.public),
    );
    assert_eq!(resp.as_ref().len(), 1196);
    let (sent, _) = rust_initiation(&c);
    assert!(
        sent.consume_response(as_resp(&resp), &Psk::from(c.psk))
            .is_none()
    );
}

/// An encapsulation key that fails the FIPS 203 modulus check is dropped even though it is
/// sealed correctly (wireguard-go `mlkem.NewEncapsulationKey768`).
#[test]
fn invalid_kem_key_is_rejected() {
    let c = hybrid_case();
    let seal = |ek: &[u8; kem::EK_LEN]| -> PacketMut {
        let e = x25519_dalek::StaticSecret::from(c.init_ephemeral);
        let e_pub = x25519_dalek::PublicKey::from(&e).to_bytes();
        let mut msg = HandshakeInitiationHybrid {
            sender_id: c.init_index,
            ephemeral_pub: e_pub,
            ..Default::default()
        };
        let mut ek_sealed = [0; KEM_EK_SEALED_LEN];
        let hs = HandshakeState::new(c.resp_static.public, true)
            .mix_hash(&e_pub)
            .mix_key(&e_pub)
            .mix_key(e.diffie_hellman(&c.resp_static.public.into()).as_bytes())
            .encrypt(ek, &mut ek_sealed)
            .encrypt(c.init_static.public.as_bytes(), &mut msg.static_pub_sealed)
            .mix_key(
                x25519_dalek::StaticSecret::from(&c.init_static.private)
                    .diffie_hellman(&c.resp_static.public.into())
                    .as_bytes(),
            );
        hs.encrypt(c.timestamp.as_bytes(), &mut msg.timestamp_sealed);
        msg.kem_ek_sealed = ek_sealed;
        let mut pkt = PacketMut::from(msg.as_bytes());
        MACSender::new(&c.resp_static.public).write_macs(pkt.as_mut());
        pkt
    };

    let mut ek = DecapKey::from_seed(&c.kem_seed.unwrap()).ek_bytes();
    // The helper itself is sound: the valid key reproduces Go's initiation.
    assert_eq!(seal(&ek).as_ref(), &c.initiation[..]);
    // First coefficient = 0xfff >= q = 3329.
    ek[0] = 0xff;
    ek[1] |= 0x0f;
    assert!(received(&c, &seal(&ek)).is_none());
}

/// A response is accepted only if it is of the kind we sent and of the peer's current kind.
#[test]
fn response_of_the_other_kind_is_rejected() {
    let (_, cases) = vectors();
    let hybrid = cases.iter().find(|c| c.name == "hybrid_zero_psk").unwrap();
    let classic = cases.iter().find(|c| c.name == "classic_zero_psk").unwrap();
    // Same statics and PSK, so only the kind differs.
    let classic_resp = PacketMut::from(&classic.response[..]);
    let (sent, _) = rust_initiation(hybrid);
    assert!(
        sent.consume_response(as_resp(&classic_resp), &Psk::from(hybrid.psk))
            .is_none()
    );
    let hybrid_resp = PacketMut::from(&hybrid.response[..]);
    let (sent, _) = rust_initiation(classic);
    assert!(
        sent.consume_response(as_resp(&hybrid_resp), &Psk::from(classic.psk))
            .is_none()
    );

    // A matching hybrid response is still dropped once the peer has been switched to classic.
    let (sent, _) = rust_initiation(hybrid);
    let mut scheduler = Scheduler::default();
    let timeout = scheduler.add(
        ts_time::TimeRange::new_around(
            std::time::Instant::now(),
            std::time::Duration::from_secs(1),
        ),
        crate::Event::HandshakeTimeout(crate::config::PeerId(0)),
    );
    let mut hs = Handshake {
        initiated: Some((sent, timeout, [0; 16])),
        responded: None,
    };
    let finish = |hs: &mut Handshake, mode| {
        hs.finish(
            as_resp(&hybrid_resp),
            &Psk::from(hybrid.psk),
            &MACReceiver::new(&hybrid.init_static.public),
            mode,
            std::time::Instant::now(),
        )
    };
    assert!(finish(&mut hs, false).is_none());
    assert!(finish(&mut hs, true).is_some());
}

/// `consume_response` checks the kind itself, not only through the AEAD. A response that skips
/// the KEM step has a valid auth tag over the transcript without it: a classic response to a
/// hybrid initiation, or a hybrid-length response to a classic one whose KEM field is never read.
/// Only the genuine responder can build one, but it must still be dropped.
#[test]
fn authentic_response_of_the_other_kind_is_rejected() {
    let (_, cases) = vectors();
    for c in &cases {
        let (sent, init) = rust_initiation(c);
        let rx = received(c, &init).unwrap_or_else(|| panic!("{}: Rust initiation", c.name));
        let psk = Psk::from(c.psk);
        let macs = MACSender::new(&c.init_static.public);
        let e_r = x25519_dalek::StaticSecret::from(c.resp_ephemeral);
        // Answer without the KEM step: a classic response over this initiation's transcript.
        let (_, classic) = rx.respond_with(&e_r, None, c.resp_index, &psk, &macs);
        let resp = if c.hybrid {
            classic
        } else {
            // Positive control: the classic response completes the classic handshake.
            assert!(
                sent.consume_response(as_resp(&classic), &psk).is_some(),
                "{}",
                c.name
            );
            // The same fields and auth tag in the hybrid layout, with a zero KEM field.
            let r = as_resp(&classic);
            let mut pkt = PacketMut::from(
                HandshakeResponseHybrid {
                    sender_id: r.sender_id(),
                    receiver_id: r.receiver_id(),
                    ephemeral_pub: *r.ephemeral_pub(),
                    auth_tag: *r.auth_tag(),
                    ..Default::default()
                }
                .as_bytes(),
            );
            macs.write_macs(pkt.as_mut());
            pkt
        };
        assert_eq!(as_resp(&resp).is_hybrid(), !c.hybrid, "{}", c.name);
        assert!(
            sent.consume_response(as_resp(&resp), &psk).is_none(),
            "{}: response of the other kind accepted",
            c.name
        );
    }
}

/// Only 148/1348-byte initiations and 92/1196-byte responses parse, with or without the retry
/// bit. Cookie replies and transport messages are unchanged.
#[test]
fn handshake_messages_parse_by_exact_length() {
    let mut buf = vec![0u8; 1400];
    for ty in [1u8, 2] {
        for retry in [false, true] {
            for len in 0..=1400 {
                buf.fill(0);
                buf[0] = ty;
                if retry {
                    set_retry(&mut buf);
                }
                let parsed = Message::try_from(&buf[..len]);
                let ok = match (ty, &parsed) {
                    (1, Ok(Message::HandshakeInitiation(m))) => {
                        assert_eq!(m.is_hybrid(), len == 1348);
                        true
                    }
                    (2, Ok(Message::HandshakeResponse(m))) => {
                        assert_eq!(m.is_hybrid(), len == 1196);
                        true
                    }
                    (_, Err(())) => false,
                    _ => panic!("type {ty} len {len} parsed as another type"),
                };
                let want = if ty == 1 {
                    len == 148 || len == 1348
                } else {
                    len == 92 || len == 1196
                };
                assert_eq!(ok, want, "type {ty} len {len} retry {retry}");
            }
        }
    }
    buf.fill(0);
    buf[0] = 3;
    assert!(matches!(
        Message::try_from(&buf[..64]),
        Ok(Message::CookieReply(_))
    ));
    assert!(Message::try_from(&buf[..65]).is_err());
}

/// Go's hybrid messages with a reserved type-word bit set, and re-MACed so that only the type
/// check can reject them, are dropped at parse time (wireguard-go `parseTypeField`). The retry
/// bit alone still parses, and the untouched message still completes.
#[test]
fn hybrid_message_with_reserved_type_bits_is_dropped() {
    let c = hybrid_case();
    for (msg, mac_key) in [
        (&c.initiation, &c.resp_static.public),
        (&c.response, &c.init_static.public),
    ] {
        for (at, bits) in [(1, 0x01), (2, 0x80), (3, 0x01), (3, 0x40)] {
            let mut pkt = PacketMut::from(&msg[..]);
            pkt.as_mut()[at] |= bits;
            MACSender::new(mac_key).write_macs(pkt.as_mut());
            assert!(
                Message::try_from(pkt.as_ref()).is_err(),
                "{} bytes, byte {at} |= {bits:#04x}",
                msg.len()
            );
        }
        let mut pkt = PacketMut::from(&msg[..]);
        set_retry(pkt.as_mut());
        MACSender::new(mac_key).write_macs(pkt.as_mut());
        assert!(Message::try_from(pkt.as_ref()).is_ok());
    }
    let init = PacketMut::from(&c.initiation[..]);
    assert!(received(&c, &init).is_some());
}

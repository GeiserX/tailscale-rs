//! Byte-level parity with Go v1.106.0's MagicDNS wire format.
//!
//! Every `*_R` vector below is the output of Go's `net/dns/resolver/tsdns.go` `marshalResponse`
//! (with `marshalIP`, `marshalPTRRecord` and `marshalSOA`, the SOA serial fixed at `0x01020304`)
//! for the `*_Q` query beside it, run through x/net v0.62.0 `dns/dnsmessage`. The parse vectors
//! are that package's `Parser.Start` + `Parser.Question` verdict on each input. Go builds the
//! response header from the parsed query header (`parseQuery`, tsdns.go:1050-1063), so the
//! vectors encode with `encode_response_with_query_flags(query[2..4], ...)`.

use ts_dns_wire::{
    DecodeError, Name, QType, RData, Rcode, SoaZone, decode_query, encode_query, encode_response,
    encode_response_with_query_flags,
};

fn hex(s: &str) -> Vec<u8> {
    assert!(
        s.len().is_multiple_of(2),
        "hex string must have even length"
    );
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn name(dotted: &str) -> Name {
    Name(dotted.split('.').map(String::from).collect())
}

fn zone(dotted: &str) -> SoaZone {
    SoaZone {
        zone: name(dotted),
        serial: 0x0102_0304,
    }
}

fn flags(msg: &[u8]) -> u16 {
    u16::from_be_bytes([msg[2], msg[3]])
}

/// fd7a:115c:a1e0::1, the AAAA vector's address.
const FD7A_1: [u8; 16] = [
    0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
];

/// Go `a-rd` query.
const A_RD_Q: &str = "12340100000100000000000004486f53540455736572025453034e45540000010001";
/// Go `marshalResponse` for `A_RD_Q`.
const A_RD_R: &str = concat!(
    "12348580000100010000000004486f53540455736572025453034e4554000001000104486f535404",
    "55736572025453034e4554000001000100000005000464400001",
);

/// Go `a-nord` query.
const A_NO_RD_Q: &str = "4242000000010000000000000168027473036e65740000010001";
/// Go `marshalResponse` for `A_NO_RD_Q`.
const A_NO_RD_R: &str = concat!(
    "4242840000010001000000000168027473036e657400000100010168027473036e65740000010001",
    "00000005000464400001",
);

/// Go `a-dig-ad` query.
const A_DIG_AD_Q: &str = "beef0120000100000000000004686f7374027473036e65740000010001";
/// Go `marshalResponse` for `A_DIG_AD_Q`.
const A_DIG_AD_R: &str = concat!(
    "beef85a0000100010000000004686f7374027473036e6574000001000104686f7374027473036e65",
    "74000001000100000005000464400001",
);

/// Go `a-allbits` query.
const A_ALL_BITS_Q: &str = "000113d0000100000000000004686f7374027473036e65740000010001";
/// Go `marshalResponse` for `A_ALL_BITS_Q`.
const A_ALL_BITS_R: &str = concat!(
    "00019790000100010000000004686f7374027473036e6574000001000104686f7374027473036e65",
    "74000001000100000005000464400001",
);

/// Go `aaaa` query.
const AAAA_Q: &str = "00020100000100000000000004686f7374027473036e657400001c0001";
/// Go `marshalResponse` for `AAAA_Q`.
const AAAA_R: &str = concat!(
    "00028580000100010000000004686f7374027473036e657400001c000104686f7374027473036e65",
    "7400001c0001000000050010fd7a115ca1e000000000000000000001",
);

/// Go `a-two` query.
const A_TWO_Q: &str = "5555010000010000000000000168027473036e65740000010001";
/// Go `marshalResponse` for `A_TWO_Q`.
const A_TWO_R: &str = concat!(
    "5555858000010002000000000168027473036e65740000010001c00c000100010000000500046440",
    "0001c00c0001000100000005000464400002",
);

/// Go `ptr` query.
const PTR_Q: &str = concat!(
    "000301000001000000000000013101300236340331303007696e2d61646472046172706100000c00",
    "01",
);
/// Go `marshalResponse` for `PTR_Q`.
const PTR_R: &str = concat!(
    "000385800001000100000000013101300236340331303007696e2d61646472046172706100000c00",
    "01013101300236340331303007696e2d61646472046172706100000c000100000005001204686f73",
    "740475736572027473036e657400",
);

/// Go `nx-soa` query.
const NX_SOA_Q: &str = "0f0f01000001000000000000046e6f70650475736572027473036e65740000010001";
/// Go `marshalResponse` for `NX_SOA_Q`.
const NX_SOA_R: &str = concat!(
    "0f0f85830001000000010000046e6f70650475736572027473036e65740000010001047573657202",
    "7473036e657400000600010000000a002e0475736572027473036e6574000475736572027473036e",
    "657400010203040000000a0000000a0000000a0000000a",
);

/// Go `nodata-soa` query.
const NODATA_SOA_Q: &str = "22220100000100000000000004686f73740475736572027473036e657400001c0001";
/// Go `marshalResponse` for `NODATA_SOA_Q`.
const NODATA_SOA_R: &str = concat!(
    "22228580000100000001000004686f73740475736572027473036e657400001c0001047573657202",
    "7473036e657400000600010000000a002e0475736572027473036e6574000475736572027473036e",
    "657400010203040000000a0000000a0000000a0000000a",
);

/// Go `servfail` query.
const SERVFAIL_Q: &str = "0f0f01000001000000000000046e6f7065076578616d706c6503636f6d0000010001";
/// Go `marshalResponse` for `SERVFAIL_Q`.
const SERVFAIL_R: &str = "0f0f85820001000000000000046e6f7065076578616d706c6503636f6d0000010001";

/// Go `refused` query.
const REFUSED_Q: &str = "0f1001000001000000000000046e6f7065076578616d706c6503636f6d0000010001";
/// Go `marshalResponse` for `REFUSED_Q`.
const REFUSED_R: &str = "0f1085850001000000000000046e6f7065076578616d706c6503636f6d0000010001";

/// Go `qtype0-nx` query.
const QTYPE0_NX_Q: &str = "0f1101000001000000000000046e6f70650475736572027473036e65740000000001";
/// Go `marshalResponse` for `QTYPE0_NX_Q`.
const QTYPE0_NX_R: &str = concat!(
    "0f11858300000000000100000475736572027473036e657400000600010000000a002e0475736572",
    "027473036e6574000475736572027473036e657400010203040000000a0000000a0000000a000000",
    "0a",
);

/// Go `qtype0-ok` query.
const QTYPE0_OK_Q: &str = "0f120100000100000000000004686f73740475736572027473036e65740000000001";
/// Go `marshalResponse` for `QTYPE0_OK_Q`.
const QTYPE0_OK_R: &str = "0f128580000100000000000004686f73740475736572027473036e65740000000001";

/// Go `long-a` query.
const LONG_A_Q: &str = concat!(
    "3333010000010000000000003f616161616161616161616161616161616161616161616161616161",
    "6161616161616161616161616161616161616161616161616161616161616161616161613f616161",
    "61616161616161616161616161616161616161616161616161616161616161616161616161616161",
    "61616161616161616161616161616161616161613f61616161616161616161616161616161616161",
    "61616161616161616161616161616161616161616161616161616161616161616161616161616161",
    "616161613d6262626262626262626262626262626262626262626262626262626262626262626262",
    "62626262626262626262626262626262626262626262626262620000010001",
);
/// Go `marshalResponse` for `LONG_A_Q`.
const LONG_A_R: &str = concat!(
    "3333858000010001000000003f616161616161616161616161616161616161616161616161616161",
    "6161616161616161616161616161616161616161616161616161616161616161616161613f616161",
    "61616161616161616161616161616161616161616161616161616161616161616161616161616161",
    "61616161616161616161616161616161616161613f61616161616161616161616161616161616161",
    "61616161616161616161616161616161616161616161616161616161616161616161616161616161",
    "616161613d6262626262626262626262626262626262626262626262626262626262626262626262",
    "626262626262626262626262626262626262626262626262626200000100013f6161616161616161",
    "61616161616161616161616161616161616161616161616161616161616161616161616161616161",
    "6161616161616161616161616161613f616161616161616161616161616161616161616161616161",
    "6161616161616161616161616161616161616161616161616161616161616161616161616161613f",
    "61616161616161616161616161616161616161616161616161616161616161616161616161616161",
    "61616161616161616161616161616161616161616161613d62626262626262626262626262626262",
    "62626262626262626262626262626262626262626262626262626262626262626262626262626262",
    "6262626262000001000100000005000464400001",
);

/// Decode the Go query, encode the reply from its flags word, and compare with Go's bytes.
fn assert_go_reply(
    query_hex: &str,
    want_hex: &str,
    rcode: Rcode,
    answers: &[RData],
    soa: Option<&SoaZone>,
) -> Vec<u8> {
    let query = hex(query_hex);
    let q = decode_query(&query).expect("Go's query decodes");
    let got =
        encode_response_with_query_flags(flags(&query), q.id, &q.question, rcode, answers, soa);
    assert_eq!(
        got,
        hex(want_hex),
        "reply to {query_hex} must be Go's bytes"
    );
    got
}

#[test]
fn responses_match_go_marshal_response() {
    let a1 = [RData::A([100, 64, 0, 1])];
    assert_go_reply(A_RD_Q, A_RD_R, Rcode::NoError, &a1, None);
    assert_go_reply(A_NO_RD_Q, A_NO_RD_R, Rcode::NoError, &a1, None);
    assert_go_reply(A_DIG_AD_Q, A_DIG_AD_R, Rcode::NoError, &a1, None);
    assert_go_reply(A_ALL_BITS_Q, A_ALL_BITS_R, Rcode::NoError, &a1, None);
    assert_go_reply(AAAA_Q, AAAA_R, Rcode::NoError, &[RData::Aaaa(FD7A_1)], None);
    assert_go_reply(
        A_TWO_Q,
        A_TWO_R,
        Rcode::NoError,
        &[RData::A([100, 64, 0, 1]), RData::A([100, 64, 0, 2])],
        None,
    );
    assert_go_reply(
        PTR_Q,
        PTR_R,
        Rcode::NoError,
        &[RData::Ptr(name("host.user.ts.net"))],
        None,
    );
    assert_go_reply(
        NX_SOA_Q,
        NX_SOA_R,
        Rcode::NxDomain,
        &[],
        Some(&zone("user.ts.net")),
    );
    assert_go_reply(
        NODATA_SOA_Q,
        NODATA_SOA_R,
        Rcode::NoError,
        &[],
        Some(&zone("user.ts.net")),
    );
    assert_go_reply(SERVFAIL_Q, SERVFAIL_R, Rcode::ServFail, &[], None);
    assert_go_reply(REFUSED_Q, REFUSED_R, Rcode::Refused, &[], None);
    assert_go_reply(QTYPE0_OK_Q, QTYPE0_OK_R, Rcode::NoError, &[], None);
}

/// Go writes the question only `if resp.Question.Type != 0 || isSuccess`: a negative answer to a
/// QTYPE 0 question has QDCOUNT 0 and no question section. Both encoders follow that.
#[test]
fn qtype_zero_negative_answer_has_no_question_section() {
    let got = assert_go_reply(
        QTYPE0_NX_Q,
        QTYPE0_NX_R,
        Rcode::NxDomain,
        &[],
        Some(&zone("user.ts.net")),
    );
    assert_eq!(&got[4..6], &[0, 0], "QDCOUNT 0");

    let query = hex(QTYPE0_NX_Q);
    let q = decode_query(&query).expect("decodes");
    let legacy = encode_response(
        q.id,
        &q.question,
        q.recursion_desired,
        Rcode::NxDomain,
        &[],
        Some(&zone("user.ts.net")),
    );
    assert_eq!(legacy, got, "RD-only query: both encoders write Go's bytes");
}

/// For a query whose only header bit is RD, the legacy `encode_response` already writes Go's
/// bytes. It differs only where the query carries OPCODE, TC, AD or CD (or RA without RD): `dig`
/// sets AD by default, and Go echoes it.
#[test]
fn legacy_encoder_matches_go_for_rd_only_queries_and_clears_ad() {
    let a1 = [RData::A([100, 64, 0, 1])];
    for (q_hex, r_hex) in [(A_RD_Q, A_RD_R), (A_NO_RD_Q, A_NO_RD_R)] {
        let query = hex(q_hex);
        let q = decode_query(&query).expect("decodes");
        let got = encode_response(
            q.id,
            &q.question,
            q.recursion_desired,
            Rcode::NoError,
            &a1,
            None,
        );
        assert_eq!(got, hex(r_hex));
    }

    let query = hex(A_DIG_AD_Q);
    let q = decode_query(&query).expect("decodes");
    let legacy = encode_response(
        q.id,
        &q.question,
        q.recursion_desired,
        Rcode::NoError,
        &a1,
        None,
    );
    let go = hex(A_DIG_AD_R);
    assert_eq!(flags(&go) & 0x0020, 0x0020, "Go echoes AD");
    assert_eq!(flags(&legacy) & 0x0020, 0, "the legacy encoder clears it");
    assert_eq!(
        legacy[4..],
        go[4..],
        "everything after the flags word agrees"
    );
}

/// Go does not drop an answer to fit 512 bytes: the 540-byte reply to a 255-byte name keeps its
/// record, and the caller only sets TC on it for a UDP client without EDNS. The legacy encoder
/// keeps its 512-byte cap: it drops the record and sets TC.
#[test]
fn near_maximal_name_answer_is_not_truncated_like_go() {
    let got = assert_go_reply(
        LONG_A_Q,
        LONG_A_R,
        Rcode::NoError,
        &[RData::A([100, 64, 0, 1])],
        None,
    );
    assert_eq!(got.len(), 540);
    assert_eq!(flags(&got) & 0x0200, 0, "Go leaves TC to the transport");

    let query = hex(LONG_A_Q);
    let q = decode_query(&query).expect("a 255-byte name decodes");
    let capped = encode_response(
        q.id,
        &q.question,
        q.recursion_desired,
        Rcode::NoError,
        &[RData::A([100, 64, 0, 1])],
        None,
    );
    assert!(capped.len() <= 512);
    assert_eq!(
        &capped[6..8],
        &[0, 0],
        "the capped encoder drops the record"
    );
    assert_eq!(flags(&capped) & 0x0200, 0x0200, "and sets TC");
}

/// FNV-1a 64 over the big-endian response flags word Go writes, for every query flags word with
/// QR clear (0x0000..0x8000), answering NOERROR with one A record. Go v1.106.0
/// `marshalResponse` over x/net v0.62.0 `dnsmessage.Header`.
const GO_FLAGS_FNV_NOERROR: u64 = 0x2612_e337_c4f9_0325;
/// The same, answering NXDOMAIN with no records.
const GO_FLAGS_FNV_NXDOMAIN: u64 = 0x36bc_842c_cd91_2325;

fn fnv_flags(rcode: fn() -> Rcode, labels: &str, answers: &[RData]) -> u64 {
    let mut fnv: u64 = 0xcbf2_9ce4_8422_2325;
    for f in 0u16..0x8000 {
        let query = {
            let mut b = encode_query(7, &name(labels), &QType::A, 1);
            b[2..4].copy_from_slice(&f.to_be_bytes());
            b
        };
        let q = decode_query(&query).expect("any non-response flags word decodes");
        let out = encode_response_with_query_flags(f, q.id, &q.question, rcode(), answers, None);
        for c in &out[2..4] {
            fnv ^= u64::from(*c);
            fnv = fnv.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    fnv
}

/// Every one of the 32768 query flags words gets Go's response flags word, not a sample.
#[test]
fn every_query_flags_word_gets_gos_response_flags() {
    assert_eq!(
        fnv_flags(|| Rcode::NoError, "h.ts.net", &[RData::A([100, 64, 0, 1])]),
        GO_FLAGS_FNV_NOERROR
    );
    assert_eq!(
        fnv_flags(|| Rcode::NxDomain, "nope.ts.net", &[]),
        GO_FLAGS_FNV_NXDOMAIN
    );
}

/// x/net v0.62.0 `dnsmessage` `Name.unpack` limits, from Go's own verdicts on these inputs.
#[test]
fn question_names_parse_like_go() {
    let a63 = "a".repeat(63);
    let label = |n: usize| "b".repeat(n);

    // A 255-byte wire name parses; Go: ok.
    let len255 = encode_query(
        1,
        &name(&[&a63[..], &a63, &a63, &label(61)].join(".")),
        &QType::A,
        1,
    );
    assert_eq!(len255.len() - 12 - 4, 255);
    assert!(decode_query(&len255).is_ok());
    // One byte longer; Go: "name too long".
    let len256 = encode_query(
        1,
        &name(&[&a63[..], &a63, &a63, &label(62)].join(".")),
        &QType::A,
        1,
    );
    assert_eq!(decode_query(&len256).err(), Some(DecodeError::BadName));

    // A forward compression pointer; Go: ok, name "host.ts.", QTYPE/QCLASS read after the pointer.
    let q = decode_query(&hex(
        "00010100000100000000000004686f7374c0170001000102747300",
    ))
    .expect("Go follows a pointer in a question");
    assert_eq!(q.question.name.to_canon(), "host.ts");
    assert!(matches!(q.question.qtype, QType::A));
    assert_eq!(q.question.qclass, 1);
    // Ten chained pointers; Go: ok, name "x.".
    let q = decode_query(&hex(
        "000101000001000000000000c01200010001c014c016c018c01ac01cc01ec020c022c024017800",
    ))
    .expect("ten pointers are allowed");
    assert_eq!(q.question.name.to_canon(), "x");
    // The root name; Go: ok, ".".
    let q = decode_query(&hex("0001010000010000000000000000020001")).expect("root parses");
    assert!(q.question.name.0.is_empty());

    for (input, want, go_error) in [
        (
            "00010100000100000000000004686f7374c00c00010001",
            DecodeError::BadName,
            "too many pointers (>10)",
        ),
        (
            "000101000001000000000000c01200010001c014c016c018c01ac01cc01ec020c022c024c026017800",
            DecodeError::BadName,
            "too many pointers (>10)",
        ),
        (
            "00010100000100000000000004686f7374c0",
            DecodeError::BadName,
            "invalid pointer",
        ),
        (
            "00010100000100000000000004686f7374c0ff00010001",
            DecodeError::Truncated,
            "insufficient data for base length type",
        ),
        (
            "000101000001000000000000400000010001",
            DecodeError::BadName,
            "segment prefix is reserved",
        ),
        (
            "000101000001000000000000800000010001",
            DecodeError::BadName,
            "segment prefix is reserved",
        ),
        (
            "000101000000000000000000",
            DecodeError::NoQuestion,
            "parsing/packing of this section has completed",
        ),
        (
            "00010100000100000000000000000100",
            DecodeError::Truncated,
            "insufficient data for base length type",
        ),
    ] {
        assert_eq!(
            decode_query(&hex(input)).err(),
            Some(want),
            "Go: {go_error}"
        );
    }
}

/// Two deliberate differences from Go's parser, pinned so they stay deliberate. Go rejects a `.`
/// byte inside a label ("invalid dns name"); we keep it so the MagicDNS responder can answer it
/// with its own FORMERR. Go accepts a non-ASCII byte; we reject it because labels are `String`s.
#[test]
fn deliberate_parser_differences_from_go() {
    let dotted = hex("00010100000100000000000003612e62027473036e65740000010001");
    let q = decode_query(&dotted).expect("a dotted label is kept");
    assert_eq!(q.question.name.0[0], "a.b");

    let non_ascii = hex("0001010000010000000000000468c37374027473036e65740000010001");
    assert_eq!(decode_query(&non_ascii).err(), Some(DecodeError::BadName));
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

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Property: any query `encode_query` builds from a legal name decodes back to the same id, name,
/// type and class, and re-encodes to the same bytes.
#[test]
fn encode_query_round_trips_for_random_names() {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
    let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);
    for _ in 0..2000 {
        let mut labels = Vec::new();
        let mut wire = 1; // root label
        loop {
            let len = 1 + rng.below(63) as usize;
            if wire + 1 + len > 255 || (!labels.is_empty() && rng.below(4) == 0) {
                break;
            }
            wire += 1 + len;
            labels.push(
                (0..len)
                    .map(|_| ALPHABET[rng.below(ALPHABET.len() as u64) as usize] as char)
                    .collect::<String>(),
            );
        }
        let id = rng.next() as u16;
        let qtype = rng.next() as u16;
        let qclass = rng.next() as u16;
        let n = Name(labels.clone());
        let buf = encode_query(id, &n, &QType::Other(qtype), qclass);
        let q = decode_query(&buf).expect("a legal name decodes");
        assert_eq!(q.id, id);
        assert_eq!(q.question.name.0, labels);
        assert_eq!(q.question.qclass, qclass);
        let qt = match q.question.qtype {
            QType::A => 1,
            QType::Aaaa => 28,
            QType::Ptr => 12,
            QType::Other(v) => v,
        };
        assert_eq!(qt, qtype);
        assert_eq!(
            encode_query(id, &q.question.name, &q.question.qtype, qclass),
            buf
        );
    }
}

/// Property: decoding never panics on corrupted input, and anything it accepts is a name of at
/// most 255 wire bytes whose reply encodes without panicking.
#[test]
fn decode_query_survives_corrupted_input() {
    let seeds = [
        hex(A_RD_Q),
        hex(PTR_Q),
        hex(LONG_A_Q),
        hex("000101000001000000000000c01200010001c014c016c018c01ac01cc01ec020c022c024017800"),
    ];
    let mut rng = XorShift(0x2545_f491_4f6c_dd1d);
    for round in 0..20_000 {
        let mut buf = seeds[round % seeds.len()].clone();
        for _ in 0..=rng.below(4) {
            match rng.below(3) {
                0 if !buf.is_empty() => {
                    let i = rng.below(buf.len() as u64) as usize;
                    buf[i] = rng.next() as u8;
                }
                1 if !buf.is_empty() => {
                    let keep = rng.below(buf.len() as u64) as usize;
                    buf.truncate(keep);
                }
                _ => buf.push(rng.next() as u8),
            }
        }
        if let Ok(q) = decode_query(&buf) {
            let wire: usize = q.question.name.0.iter().map(|l| l.len() + 1).sum::<usize>() + 1;
            assert!(wire <= 255, "accepted a {wire}-byte name");
            let reply = encode_response_with_query_flags(
                flags(&buf),
                q.id,
                &q.question,
                Rcode::NoError,
                &[RData::A([100, 64, 0, 1])],
                None,
            );
            assert_eq!(reply[0..2], buf[0..2], "id echoed");
        }
    }
}

/// Go v1.106.0 tsdns.go:1264-1275 returns before writing any answers on an error,
/// even when the caller supplied IPs. A QTYPE 0 error has no question to point to.
#[test]
fn error_responses_ignore_supplied_answers() {
    let answers = [RData::A([100, 64, 0, 1]), RData::A([100, 64, 0, 2])];
    let want = assert_go_reply(
        QTYPE0_NX_Q,
        "0f1185830000000000000000",
        Rcode::NxDomain,
        &answers,
        None,
    );
    let q = decode_query(&hex(QTYPE0_NX_Q)).unwrap();
    let legacy = encode_response(q.id, &q.question, true, Rcode::NxDomain, &answers, None);
    assert_eq!(legacy, want);
    assert_go_reply(SERVFAIL_Q, SERVFAIL_R, Rcode::ServFail, &answers, None);
}

/// x/net v0.62.0 dnsmessage/message.go:1979-1982 writes the root as one zero
/// even when compression is enabled for multiple IP addresses.
#[test]
fn root_answers_use_the_single_byte_root() {
    assert_go_reply(
        "5555010000010000000000000000010001",
        concat!(
            "5555858000010002000000000000010001",
            "000001000100000005000464400001",
            "000001000100000005000464400002",
        ),
        Rcode::NoError,
        &[RData::A([100, 64, 0, 1]), RData::A([100, 64, 0, 2])],
        None,
    );
}

/// Unlike Go's fallible Builder, this API signals excess answers with TC.
#[test]
fn answer_count_cannot_wrap() {
    let q = decode_query(&hex(A_RD_Q)).unwrap();
    let max = usize::from(u16::MAX);
    let answers: Vec<_> = (0..=max).map(|_| RData::A([100, 64, 0, 1])).collect();
    for n in [max, max + 1] {
        let out = encode_response_with_query_flags(
            0,
            q.id,
            &q.question,
            Rcode::NoError,
            &answers[..n],
            None,
        );
        assert_eq!(&out[6..8], &u16::MAX.to_be_bytes());
        assert_eq!(flags(&out) & 0x0200 != 0, n > max);
        assert_eq!(out.len(), hex(A_RD_Q).len() + 16 * max);
    }
}

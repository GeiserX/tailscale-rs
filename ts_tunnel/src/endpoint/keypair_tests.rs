//! Keypair slot transitions: each test drives one row of the transition table in the
//! [`keypairs`](super::keypairs) module doc through the endpoint's public packet interface and
//! checks frames accepted or refused and session id counts.
//!
//! Go references are wireguard-go a8c4fbf: `BeginSymmetricSession` and `ReceivedWithKeypair`
//! (`device/noise-protocol.go:851-966`), `expiredRetransmitHandshake` (`device/timers.go:87-116`),
//! `SendStagedPackets` (`device/send.go:549-624`). Test seams that reach into a keypair (to age it
//! or spend its nonces) are in [`seam`] at the end.

use super::*;
use crate::{
    handshake::tests::as_resp,
    macs::MACSender,
    messages::{Message, SessionId},
    session::TransmitSession,
};

pub(super) const ID: PeerId = PeerId(1);

pub(super) fn pad16(payload: &[u8]) -> PacketMut {
    let mut v = payload.to_vec();
    v.resize(payload.len().next_multiple_of(16), 0);
    PacketMut::from(v.as_slice())
}

/// Two endpoints that know each other as [`ID`], with no session.
pub(super) fn pair() -> (Endpoint, Endpoint) {
    let (a_key, b_key) = (NodeKeyPair::new(), NodeKeyPair::new());
    let psk = rand::random::<crate::config::Psk>();
    let (a_pub, b_pub) = (a_key.public, b_key.public);
    let (mut a, mut b) = (Endpoint::new(a_key), Endpoint::new(b_key));
    for (ep, key) in [(&mut a, b_pub), (&mut b, a_pub)] {
        ep.upsert_peer(
            ID,
            PeerConfig {
                key,
                psk: psk.clone(),
                persistent_keepalive_interval: None,
                hybrid: false,
            },
        );
    }
    (a, b)
}

/// A session that A initiated and B has confirmed with `payload`.
///
/// B takes A's initiation as if it had arrived a little earlier, so that a later initiation from
/// A, delivered now, is clear of B's per-peer initiation rate (wireguard-go
/// `HandshakeInitationRate`).
pub(super) fn established(payload: &[u8]) -> (Endpoint, Endpoint) {
    let (mut a, mut b) = pair();
    let init = send(&mut a, payload);
    let earlier = Instant::now() - 2 * HANDSHAKE_INITIATION_RATE;
    let response = peer_out(b.recv_from_at(None, init, earlier));
    let data = peer_out(a.recv(response));
    assert_eq!(local(&b.recv(data)), [pad16(payload)]);
    seam::check(&a);
    seam::check(&b);
    (a, b)
}

pub(super) fn send(ep: &mut Endpoint, payload: &[u8]) -> Vec<PacketMut> {
    ep.send([(ID, vec![PacketMut::from(payload)])])
        .to_peers
        .remove(&ID)
        .unwrap_or_default()
}

pub(super) fn peer_out(mut result: RecvResult) -> Vec<PacketMut> {
    result.to_peers.remove(&ID).unwrap_or_default()
}

pub(super) fn local(result: &RecvResult) -> Vec<PacketMut> {
    result.to_local.get(&ID).cloned().unwrap_or_default()
}

/// The packets `ep` emits when its timers run `secs` seconds from now.
pub(super) fn fire(ep: &mut Endpoint, secs: u64) -> Vec<PacketMut> {
    ep.dispatch_events(Instant::now() + Duration::from_secs(secs))
        .to_peers
        .remove(&ID)
        .unwrap_or_default()
}

pub(super) fn is_initiation(packet: &PacketMut) -> bool {
    matches!(
        Message::try_from(packet.as_ref()),
        Ok(Message::HandshakeInitiation(_))
    )
}

pub(super) fn is_transport(packet: &PacketMut) -> bool {
    matches!(
        Message::try_from(packet.as_ref()),
        Ok(Message::TransportDataHeader(_))
    )
}

pub(super) fn initiations(packets: &[PacketMut]) -> Vec<PacketMut> {
    packets
        .iter()
        .filter(|p| is_initiation(p))
        .cloned()
        .collect()
}

pub(super) fn transports(packets: &[PacketMut]) -> Vec<PacketMut> {
    packets
        .iter()
        .filter(|p| is_transport(p))
        .cloned()
        .collect()
}

pub(super) fn only(mut packets: Vec<PacketMut>) -> PacketMut {
    assert_eq!(packets.len(), 1, "exactly one packet");
    packets.remove(0)
}

/// The index a message is addressed to.
pub(super) fn receiver(packet: &PacketMut) -> u32 {
    Message::try_from(packet.as_ref())
        .ok()
        .and_then(|m| m.receiver_id())
        .map(u32::from)
        .expect("a message with a receiver")
}

/// The index a handshake response's sender receives on.
pub(super) fn response_sender(packet: &PacketMut) -> SessionId {
    as_resp(packet).sender_id()
}

/// Row 6b (receive-side rekey) and row 1 (admission guard). Go's receive-side
/// rekey (`keepKeyFreshReceiving`, `device/receive.go:63-72`) goes through
/// `SendHandshakeInitiation`, which refuses a second initiation (`device/send.go:173-190`). A
/// packet on an initiator keypair past `REKEY_AFTER_TIME_RECEIVING`, arriving while the rekey our
/// own send started is in flight, is delivered and leaves that initiation, its id and its
/// retransmit timer as they are.
#[test]
fn an_aged_receive_leaves_the_initiation_in_flight_alone() {
    let (mut a, mut b) = established(b"warm-up");
    let delayed = send(&mut b, b"aged receive");
    // Past 165 s (`REKEY_AFTER_TIME_RECEIVING`), short of 180 s (`REJECT_AFTER_TIME`).
    seam::backdate_current(&mut a, Duration::from_secs(170));
    let out = send(&mut a, b"outbound");
    assert_eq!(
        transports(&out).len(),
        1,
        "still sends on the stale keypair"
    );
    assert_eq!(initiations(&out).len(), 1, "and starts a rekey");
    let pending = a.peers[&ID].handshake.initiated_session_id();
    assert!(pending.is_some());
    seam::check(&a);

    let received = a.recv(delayed);
    assert_eq!(local(&received), [pad16(b"aged receive")]);
    assert!(received.to_peers.is_empty(), "no second initiation");
    assert_eq!(a.peers[&ID].handshake.initiated_session_id(), pending);
    assert_eq!(a.session_id_count(), 2, "the keypair and the initiation");
    assert!(a.peers[&ID].timers.is_pending(TimerKind::Retransmit));
    seam::check(&a);
}

/// Row 7 (retry). Go's retry only sends a new initiation; `keypairs.next` stays
/// (`device/timers.go:107-115`). A responder keypair derived while our own initiation was
/// unanswered takes its confirming packet after the retransmit timer retried, and the packet we
/// staged then goes out on it. The retry was sent after we answered, so, as in Go, promotion
/// leaves it in flight (with its retransmit, D3) and its response still completes.
#[test]
fn a_retry_keeps_the_responder_keypair_receivable() {
    let (mut a, mut b) = pair();
    assert!(is_initiation(&only(send(&mut a, b"staged on a")))); // lost
    let init = send(&mut b, b"confirming data");
    let response = peer_out(a.recv(init));
    let confirm = peer_out(b.recv(response));
    assert_eq!(a.session_id_count(), 2, "the initiation and next");

    let retry = only(fire(&mut a, 6));
    assert!(is_initiation(&retry), "retried");
    assert_eq!(a.session_id_count(), 2, "the new initiation and next");
    seam::check(&a);

    let received = a.recv(confirm);
    assert_eq!(local(&received), [pad16(b"confirming data")]);
    assert_eq!(received.sessions_established, [ID]);
    assert_eq!(
        a.peers[&ID].handshake_attempts, 1,
        "the retry in flight keeps its count"
    );
    let flushed = only(peer_out(received));
    assert!(is_transport(&flushed));
    assert_eq!(local(&b.recv(vec![flushed])), [pad16(b"staged on a")]);
    assert!(
        a.peers[&ID].handshake.is_active(),
        "the retry is still in flight"
    );
    assert!(a.peers[&ID].timers.is_pending(TimerKind::Retransmit));
    seam::check(&a);

    let response = peer_out(b.recv(vec![retry]));
    assert_eq!(a.recv(response).sessions_established, [ID]);
    assert!(!a.peers[&ID].handshake.is_active());
    seam::check(&a);
}

/// Row 4 (D3). An initiation that promotion keeps in flight keeps its give-up count with its
/// retransmit, so the attempt still gives up after 19 retries in all
/// (`expiredRetransmitHandshake`, `device/timers.go:87-116`). Go's `timersHandshakeComplete`
/// resets the count because it also deletes the retransmit (`device/timers.go:205-212`).
#[test]
fn a_kept_retry_at_the_limit_still_gives_up() {
    let (mut a, mut b) = pair();
    assert!(is_initiation(&only(send(&mut a, b"staged on a")))); // lost
    let init = send(&mut b, b"confirming data");
    let confirm = peer_out(b.recv(peer_out(a.recv(init))));
    assert!(is_initiation(&only(fire(&mut a, 6))), "retried");
    a.peers.get_mut(&ID).unwrap().handshake_attempts = MAX_TIMER_HANDSHAKES + 1;

    assert_eq!(a.recv(confirm).sessions_established, [ID]);
    assert!(a.peers[&ID].handshake.is_active(), "the retry is kept");
    assert_eq!(a.peers[&ID].handshake_attempts, MAX_TIMER_HANDSHAKES + 1);

    assert!(fire(&mut a, 6).is_empty(), "gave up");
    assert!(!a.peers[&ID].handshake.is_active());
    assert!(!a.peers[&ID].timers.is_pending(TimerKind::Retransmit));
    assert_eq!(a.session_id_count(), 1, "the promoted keypair");
    assert!(is_transport(&only(send(&mut a, b"after give-up"))));
    seam::check(&a);
}

/// Row 4 (D3). Session ids are random and a freed one can be drawn again: a retry
/// that happens to reuse the id of the initiation we answered over is still an initiation sent
/// after that answer, so promotion keeps it (whether to drop does not depend on the id).
#[test]
fn a_retry_that_draws_the_superseded_initiations_id_is_kept() {
    let (mut a, mut b) = pair();
    assert!(is_initiation(&only(send(&mut a, b"staged on a")))); // lost
    let superseded = a.peers[&ID].handshake.initiated_session_id();
    let init = send(&mut b, b"confirming data");
    let confirm = peer_out(b.recv(peer_out(a.recv(init))));

    a.state.ids.forced_ids.extend(superseded);
    let retry = only(fire(&mut a, 6));
    assert!(is_initiation(&retry), "retried");
    assert_eq!(
        a.peers[&ID].handshake.initiated_session_id(),
        superseded,
        "the retry drew the freed id"
    );
    seam::check(&a);

    assert_eq!(a.recv(confirm).sessions_established, [ID]);
    assert!(
        a.peers[&ID].handshake.is_active(),
        "the retry is still in flight"
    );
    assert!(a.peers[&ID].timers.is_pending(TimerKind::Retransmit));
    seam::check(&a);

    let response = peer_out(b.recv(vec![retry]));
    assert_eq!(a.recv(response).sessions_established, [ID]);
    assert!(!a.peers[&ID].handshake.is_active());
    seam::check(&a);
}

/// Row 8 (give-up). Go's give-up flushes the staged packets and cancels the
/// reactive keepalive; it leaves the keypairs alone (`device/timers.go:88-106`). After an
/// unanswered rekey the young keypair still receives, and still sends.
#[test]
fn giving_up_keeps_young_keypairs() {
    let (mut a, mut b) = established(b"warm-up");
    let delayed = send(&mut b, b"still receivable");
    assert!(is_transport(&only(send(&mut a, b"unanswered"))));
    // Nothing authenticated came back: the new-handshake timer starts a handshake that is never
    // answered.
    assert!(is_initiation(&only(fire(&mut a, 16))));
    for _ in 0..=MAX_TIMER_HANDSHAKES {
        assert!(is_initiation(&only(fire(&mut a, 6))));
    }
    assert!(fire(&mut a, 6).is_empty(), "gave up");
    assert!(!a.peers[&ID].handshake.is_active());
    assert_eq!(a.session_id_count(), 1, "the young keypair");
    seam::check(&a);

    assert_eq!(local(&a.recv(delayed)), [pad16(b"still receivable")]);
    let after = only(send(&mut a, b"after give-up"));
    assert!(is_transport(&after));
    assert_eq!(local(&b.recv(vec![after])), [pad16(b"after give-up")]);
}

/// Row 2 (initiator install with `next` waiting) and row 4. Go moves `next` to
/// `previous` when our initiation completes (`device/noise-protocol.go:929-938`), so it can no
/// longer become current. Its delayed confirming packet is delivered, nothing is established, and
/// we keep sending on the keypair our initiation produced.
#[test]
fn a_late_confirmation_after_our_initiation_completed_is_not_promoted() {
    let (mut a, mut b) = pair();
    let init_b = send(&mut b, b"old confirmation");
    let response_b = peer_out(a.recv(init_b));
    let late = peer_out(b.recv(response_b));
    assert!(is_transport(&only(late.clone())));

    let init_a = only(send(&mut a, b"new"));
    assert!(is_initiation(&init_a));
    let response_a = peer_out(b.recv(vec![init_a]));
    let completed = a.recv(response_a);
    assert_eq!(completed.sessions_established, [ID]);
    let data = only(peer_out(completed));
    let new_receiver = receiver(&data);
    assert_eq!(local(&b.recv(vec![data])), [pad16(b"new")]);
    assert_eq!(a.session_id_count(), 2, "current and previous");
    seam::check(&a);

    let received = a.recv(late);
    assert_eq!(local(&received), [pad16(b"old confirmation")]);
    assert!(received.sessions_established.is_empty(), "not promoted");
    let after = only(send(&mut a, b"after"));
    assert_eq!(receiver(&after), new_receiver, "still the new send key");
    assert_eq!(local(&b.recv(vec![after])), [pad16(b"after")]);
    assert_eq!(a.session_id_count(), 2);
    seam::check(&a);
}

/// Row 2. When our initiation completes while `next` waits, Go deletes the old
/// `current` (`device/noise-protocol.go:930-933`): there are never three receive keypairs. A packet
/// on the old current is refused; one on the old `next`, now `previous`, is delivered.
#[test]
fn completing_our_initiation_retires_the_old_current_when_next_is_waiting() {
    let (mut a, mut b) = established(b"warm-up");
    let on_old_current = send(&mut b, b"from the old current");

    // B rekeys; A answers and holds the result as next.
    seam::backdate_current(&mut b, Duration::from_secs(130));
    let init_b = only(initiations(&send(&mut b, b"b rekeys")));
    let response_b = peer_out(a.recv(vec![init_b]));
    assert_eq!(a.session_id_count(), 2, "current and next");
    b.recv(response_b);
    let on_next = only(send(&mut b, b"on next"));

    // A rekeys too and completes while next waits.
    seam::backdate_current(&mut a, Duration::from_secs(130));
    let init_a = only(initiations(&send(&mut a, b"a rekeys")));
    let response_a = peer_out(b.recv(vec![init_a]));
    assert_eq!(a.recv(response_a).sessions_established, [ID]);
    assert_eq!(a.session_id_count(), 2, "new current and the old next");
    seam::check(&a);

    assert!(
        local(&a.recv(on_old_current)).is_empty(),
        "old current retired"
    );
    let received = a.recv(vec![on_next]);
    assert_eq!(local(&received), [pad16(b"on next")]);
    assert!(received.sessions_established.is_empty());
    seam::check(&a);
}

/// Row 2, in one receive batch, with `current`, `next` and our initiation all present. A packet on
/// the old current that arrives with the response retiring it is delivered: wireguard-go looks up a
/// transport packet's keypair as it reads the batch, and completes the handshake later, in its
/// handshake routine (`device/receive.go:136-213`). A packet on the keypair the response
/// establishes is delivered after the response. The batch is grouped by receiver id in a hash map,
/// so the scenario runs several times to cover both orders of the groups.
#[test]
fn a_response_does_not_retire_the_old_current_before_its_batch_is_read() {
    for _ in 0..16 {
        let (mut a, mut b) = established(b"warm-up");
        let on_old_current = only(send(&mut b, b"from the old current"));

        // B rekeys; A answers and holds the result as next.
        seam::backdate_current(&mut b, Duration::from_secs(130));
        let init_b = only(initiations(&send(&mut b, b"b rekeys")));
        let response_b = peer_out(a.recv(vec![init_b]));
        b.recv(response_b);

        // A rekeys too. Its initiation is in flight while current and next are occupied.
        seam::backdate_current(&mut a, Duration::from_secs(130));
        let init_a = only(initiations(&send(&mut a, b"a rekeys")));
        assert_eq!(a.session_id_count(), 3, "current, next and the initiation");
        let response_a = only(peer_out(b.recv(vec![init_a])));
        let on_new = seam::seal_on_next(&mut b, b"on the new keypair");

        let received = a.recv(vec![on_old_current, response_a, on_new]);
        assert_eq!(
            local(&received),
            [pad16(b"from the old current"), pad16(b"on the new keypair")]
        );
        assert_eq!(received.sessions_established, [ID]);
        assert_eq!(a.session_id_count(), 2, "new current and the old next");
        seam::check(&a);
    }
}

/// Row 2 with no `next`, in one receive batch. Completing our initiation moves `current` to
/// `previous` and retires the old `previous` (`device/noise-protocol.go:929-938`). A packet on the
/// old `previous` that arrives with the response is still delivered: wireguard-go looks up a
/// transport packet's keypair as it reads the batch (`device/receive.go:136-179`). The batch is
/// grouped by receiver id in a hash map, so the scenario runs several times to cover both orders
/// of the groups.
#[test]
fn a_response_does_not_retire_previous_before_its_batch_is_read() {
    for _ in 0..16 {
        let (mut a, mut b) = established(b"warm-up");
        let on_old_previous = only(send(&mut b, b"on the old previous"));

        // A rekeys and B confirms: the warm-up keypair is now `previous` on A.
        seam::backdate_current(&mut a, Duration::from_secs(130));
        let init = initiations(&send(&mut a, b"first rekey"));
        let response = peer_out(b.recv(init));
        let confirmation = peer_out(a.recv(response));
        assert_eq!(b.recv(confirmation).sessions_established, [ID]);
        assert_eq!(a.session_id_count(), 2, "current and previous");

        // A rekeys again. Its response retires the warm-up keypair. B takes the initiation a
        // little later, clear of its per-peer initiation rate.
        seam::backdate_current(&mut a, Duration::from_secs(130));
        let init = initiations(&send(&mut a, b"second rekey"));
        let later = Instant::now() + 2 * HANDSHAKE_INITIATION_RATE;
        let response = only(peer_out(b.recv_from_at(None, init, later)));

        let received = a.recv(vec![response, on_old_previous]);
        assert_eq!(local(&received), [pad16(b"on the old previous")]);
        assert_eq!(received.sessions_established, [ID]);
        assert_eq!(a.session_id_count(), 2, "new current and previous");
        seam::check(&a);
    }
}

/// The packets of a simultaneous rekey, seen from A. A holds `current` (from the handshake whose
/// response is `stale_response`), an initiation in flight that it sent before it answered B's (D2),
/// and B's keypair waiting in `next`.
struct CrossedRekey {
    /// A second copy of the response that established A's `current`: same receiver id.
    stale_response: PacketMut,
    /// Transport on A's `current`.
    on_current: PacketMut,
    /// B's response to A's initiation in flight.
    response: PacketMut,
    /// Transport on A's `next`, which would confirm it.
    confirmation: PacketMut,
    /// Transport on the keypair `response` establishes.
    on_new: PacketMut,
}

fn crossed_rekey() -> (Endpoint, CrossedRekey) {
    let (mut a, mut b) = pair();
    let init = send(&mut a, b"warm-up");
    let earlier = Instant::now() - 2 * HANDSHAKE_INITIATION_RATE;
    let first = peer_out(b.recv_from_at(None, init, earlier));
    let stale_response = only(first.clone());
    assert_eq!(local(&b.recv(peer_out(a.recv(first)))), [pad16(b"warm-up")]);
    let on_current = only(send(&mut b, b"on current"));
    assert_eq!(receiver(&on_current), receiver(&stale_response));

    seam::backdate_current(&mut a, Duration::from_secs(130));
    let init_a = initiations(&send(&mut a, b"a rekeys"));
    seam::backdate_current(&mut b, Duration::from_secs(130));
    let init_b = initiations(&send(&mut b, b"b rekeys"));
    let response_to_b = peer_out(a.recv(init_b));
    assert_eq!(a.session_id_count(), 3, "current, next and the initiation");
    let response = only(peer_out(b.recv(init_a)));
    let on_new = seam::seal_on_next(&mut b, b"on new");
    assert_eq!(b.recv(response_to_b).sessions_established, [ID]);
    let confirmation = only(send(&mut b, b"confirmation"));
    seam::check(&a);
    let packets = CrossedRekey {
        stale_response,
        on_current,
        response,
        confirmation,
        on_new,
    };
    (a, packets)
}

/// Rows 2 and 4 (D2), in one receive batch. wireguard-go binds each transport packet to its
/// keypair as it reads the batch and completes handshakes later, in its handshake routine
/// (`device/receive.go:121-215`). So in one batch:
///
/// - transport on `current` is delivered before the response that retires it, even when a stale
///   copy of an older response shares its receiver id;
/// - the response to our initiation completes before the confirmation on `next` can promote
///   `next` and drop that initiation, as when they arrive in separate batches; the confirmation
///   is then delivered on `previous`;
/// - transport on the keypair a response establishes is delivered after that response.
///
/// The batch is grouped by receiver id in a hash map, so each case runs several times to cover
/// the orders of the groups.
#[test]
fn a_batch_reads_transport_before_its_handshakes_change_the_slots() {
    type Pick = fn(CrossedRekey) -> Vec<PacketMut>;
    let cases: [(&str, Pick, &[&[u8]]); 5] = [
        (
            "transport on current, then the response that retires it",
            |p| vec![p.response, p.on_current],
            &[b"on current"],
        ),
        (
            "a stale response shares current's receiver id",
            |p| vec![p.response, p.stale_response, p.on_current],
            &[b"on current"],
        ),
        (
            "the response completes before the confirmation on next",
            |p| vec![p.confirmation, p.response],
            &[b"confirmation"],
        ),
        (
            "transport on the new keypair after its response",
            |p| vec![p.on_new, p.response],
            &[b"on new"],
        ),
        (
            "all of them",
            |p| {
                vec![
                    p.confirmation,
                    p.on_new,
                    p.stale_response,
                    p.response,
                    p.on_current,
                ]
            },
            &[b"confirmation", b"on current", b"on new"],
        ),
    ];
    for (name, pick, delivered) in cases {
        for _ in 0..16 {
            let (mut a, packets) = crossed_rekey();
            let pending = receiver(&packets.response);
            let received = a.recv(pick(packets));
            let mut got: Vec<_> = local(&received)
                .iter()
                .map(|p| p.as_ref().to_vec())
                .collect();
            got.sort();
            let want: Vec<_> = delivered
                .iter()
                .map(|p| pad16(p).as_ref().to_vec())
                .collect();
            assert_eq!(got, want, "{name}: delivered");
            assert_eq!(received.sessions_established, [ID], "{name}: established");
            assert!(!a.peers[&ID].handshake.is_active(), "{name}: completed");
            assert_eq!(
                u32::from(seam::current_recv_id(&a)),
                pending,
                "{name}: current is the keypair the response established"
            );
            assert_eq!(a.session_id_count(), 2, "{name}: current and previous");
            seam::check(&a);
        }
    }
}

/// Row 3. A new responder keypair deletes `previous` in Go
/// (`device/noise-protocol.go:939-944`). A packet on it is refused afterwards, and the current
/// keypair still carries traffic both ways.
#[test]
fn a_new_responder_keypair_retires_previous() {
    let (mut a, mut b) = established(b"warm-up");
    let on_previous = send(&mut b, b"from the previous");

    // A rekeys: the warm-up keypair becomes previous on both sides.
    seam::backdate_current(&mut a, Duration::from_secs(130));
    let init_a = only(initiations(&send(&mut a, b"a rekeys")));
    let response_a = peer_out(b.recv(vec![init_a]));
    let confirm = peer_out(a.recv(response_a));
    assert!(b.recv(confirm).sessions_established == [ID]);
    assert_eq!(a.session_id_count(), 2, "current and previous");

    // B rekeys; A answers.
    seam::backdate_current(&mut b, Duration::from_secs(130));
    let out_b = send(&mut b, b"b rekeys");
    let init_b = only(initiations(&out_b));
    assert_eq!(local(&a.recv(transports(&out_b))), [pad16(b"b rekeys")]);
    assert!(!peer_out(a.recv(vec![init_b])).is_empty(), "answered");
    assert_eq!(a.session_id_count(), 2, "current and the new next");
    seam::check(&a);

    assert!(local(&a.recv(on_previous)).is_empty(), "previous retired");
    let out = only(send(&mut a, b"current"));
    assert!(is_transport(&out));
    assert_eq!(local(&b.recv(vec![out])), [pad16(b"current")]);
    let back = transports(&send(&mut b, b"back"));
    assert_eq!(local(&a.recv(back)), [pad16(b"back")]);
    seam::check(&a);
}

/// Row 3, in one receive batch. A packet the peer sealed on `previous` just before its new
/// initiation is delivered even when both arrive together: wireguard-go looks up a transport
/// packet's keypair as it reads the batch and handles initiations after
/// (`device/receive.go:121-215`). A packet on `previous` in a later batch is still refused.
#[test]
fn a_packet_on_previous_in_the_initiations_batch_is_delivered() {
    let (mut a, mut b) = established(b"warm-up");
    let on_previous = send(&mut b, b"from the previous");
    let late = send(&mut b, b"late on the previous");

    // A rekeys: the warm-up keypair becomes previous on both sides.
    seam::backdate_current(&mut a, Duration::from_secs(130));
    let init_a = only(initiations(&send(&mut a, b"a rekeys")));
    let response_a = peer_out(b.recv(vec![init_a]));
    let confirm = peer_out(a.recv(response_a));
    assert!(b.recv(confirm).sessions_established == [ID]);

    // B rekeys. Its packet on previous and its initiation reach A in one batch.
    seam::backdate_current(&mut b, Duration::from_secs(130));
    let out_b = send(&mut b, b"b rekeys");
    let init_b = only(initiations(&out_b));
    let mut batch = on_previous;
    batch.push(init_b);
    let result = a.recv(batch);
    assert_eq!(local(&result), [pad16(b"from the previous")]);
    assert!(!peer_out(result).is_empty(), "answered");
    assert_eq!(a.session_id_count(), 2, "current and the new next");
    seam::check(&a);

    assert!(local(&a.recv(late)).is_empty(), "previous retired");
    seam::check(&a);
}

/// Rows 4 and 2. A keypair is boxed once: promoting `next` and moving it to `previous` move the
/// box, not the keys, so they are wiped where they live. Safe Rust cannot read freed memory, so
/// this pins the ownership property.
#[test]
fn a_keypair_stays_in_the_allocation_it_was_created_in() {
    let (mut a, mut b) = pair();
    let init = send(&mut b, b"x");
    let response = only(peer_out(a.recv(init)));
    let id = response_sender(&response);
    let stored = seam::recv_addr(&a, id).expect("next");

    let confirm = peer_out(b.recv(vec![response]));
    assert_eq!(a.recv(confirm).sessions_established, [ID]);
    assert_eq!(seam::recv_addr(&a, id), Some(stored), "promoted in place");

    // Our own initiation completes: the keypair moves to previous.
    seam::backdate_current(&mut a, Duration::from_secs(130));
    let init_a = only(initiations(&send(&mut a, b"y")));
    let response_a = peer_out(b.recv(vec![init_a]));
    assert_eq!(a.recv(response_a).sessions_established, [ID]);
    assert_eq!(
        seam::recv_addr(&a, id),
        Some(stored),
        "kept as previous in place"
    );
    seam::check(&a);
}

/// Row 5. A current keypair that may no longer send (here its nonces are
/// spent; a key change will do the same) does not take the receive keys with it: Go keeps the
/// packet staged and starts a handshake (`device/send.go:573-578`). A packet in flight on it is
/// delivered, and the staged packet goes out once the handshake completes.
#[test]
fn a_send_only_expiry_keeps_the_receive_key() {
    let (mut a, mut b) = established(b"warm-up");
    let delayed = send(&mut b, b"in flight");
    seam::exhaust_current_send(&mut a);

    let init = only(send(&mut a, b"staged"));
    assert!(is_initiation(&init));
    assert_eq!(seam::staged(&a), 1);
    assert_eq!(a.session_id_count(), 2, "the keypair and the initiation");
    seam::check(&a);

    assert_eq!(local(&a.recv(delayed)), [pad16(b"in flight")]);
    let response = peer_out(b.recv(vec![init]));
    let data = peer_out(a.recv(response));
    assert_eq!(local(&b.recv(data)), [pad16(b"staged")]);
    assert_eq!(seam::staged(&a), 0);
    seam::check(&a);
}

/// Row 4. Promoting `next` sends staged packets only through a key
/// that may send (Go `SendStagedPackets`, `device/send.go:573-578`). With the promoted keypair's
/// send key spent (as a key change would), the confirming packet is delivered and the
/// staged packet stays staged; no transport frame is sealed.
#[test]
fn a_promoted_keypair_that_cannot_send_leaves_staged_packets_staged() {
    let (mut a, mut b) = pair();
    assert!(is_initiation(&only(send(&mut a, b"staged")))); // lost
    let init = send(&mut b, b"confirming");
    let response = peer_out(a.recv(init));
    seam::exhaust_next_send(&mut a);
    let confirm = peer_out(b.recv(response));

    let received = a.recv(confirm);
    assert_eq!(local(&received), [pad16(b"confirming")]);
    assert!(
        received.sessions_established.is_empty(),
        "no session to report on a spent key (Go `SendPriorityMessage`, `device/send.go:113-126`)"
    );
    assert!(
        transports(&peer_out(received)).is_empty(),
        "nothing sealed under the spent key"
    );
    assert_eq!(seam::staged(&a), 1);
    seam::check(&a);
}

/// Row 10. Go consumes a response only if its receiver index is the pending handshake's
/// (`device/noise-protocol.go:717-721`, `:830`). A genuine response readdressed to the index of
/// our current keypair (mac1 recomputed, which needs only our public key) completes nothing; the
/// original then completes the handshake once.
#[test]
fn a_response_must_name_the_initiations_index() {
    let (mut a, mut b) = established(b"warm-up");
    seam::backdate_current(&mut a, Duration::from_secs(130));
    let out = send(&mut a, b"rekey");
    let response = only(peer_out(b.recv(initiations(&out))));

    let mut readdressed = response.clone();
    let current = seam::current_recv_id(&a);
    readdressed.as_mut()[8..12].copy_from_slice(&u32::from(current).to_le_bytes());
    MACSender::new(&a.my_key().public).write_macs(readdressed.as_mut());
    let ids = a.session_id_count();
    let refused = a.recv(vec![readdressed]);
    assert!(refused.sessions_established.is_empty() && refused.to_peers.is_empty());
    assert_eq!(a.session_id_count(), ids);
    assert!(a.peers[&ID].handshake.is_active(), "still pending");

    assert_eq!(a.recv(vec![response.clone()]).sessions_established, [ID]);
    assert!(a.recv(vec![response]).sessions_established.is_empty());
    seam::check(&a);
}

/// Row 3: wireguard-go `ConsumeMessageInitiation` refuses an initiation whose timestamp is not
/// newer than the last one answered (`device/noise-protocol.go:563`), independently of the 20 ms
/// flood check after it. A byte-identical copy delivered well past the rate window is still a
/// replay: no response, no new id, `next` unchanged, and neither record moves.
#[test]
fn a_replayed_initiation_past_the_rate_window_is_refused() {
    let (mut a, mut b) = pair();
    let init = send(&mut a, b"first");
    let t0 = Instant::now();
    assert_eq!(peer_out(b.recv_from_at(None, init.clone(), t0)).len(), 1);
    let next = b.peers[&ID].keypairs.recv_ids()[2];
    let floor = b.peers[&ID].handshake.last_timestamp();

    let replayed = b.recv_from_at(None, init, t0 + REKEY_TIMEOUT);
    assert!(replayed.to_peers.is_empty() && replayed.to_local.is_empty());
    assert_eq!(b.session_id_count(), 1, "next only");
    assert_eq!(b.peers[&ID].keypairs.recv_ids()[2], next);
    assert!(b.peers[&ID].handshake.last_timestamp() == floor);
    assert_eq!(b.peers[&ID].last_initiation_consumption, Some(t0));
    seam::check(&b);
}

/// Row 3 and row 4: wireguard-go `TestNoiseHandshake` (`device/noise_test.go:81-208`), adapted
/// to the packet interface. The responder installs its keypair as `next` and the initiator as
/// `current`; the responder cannot send on `next` before the initiator's first packet confirms it,
/// after which both directions work.
#[test]
fn the_responder_holds_its_keypair_as_next_until_the_initiator_sends() {
    let (mut a, mut b) = pair();
    let init = send(&mut a, b"first");
    let response = peer_out(b.recv(init));
    assert_eq!(b.session_id_count(), 1, "next");
    seam::check(&b);
    let before = send(&mut b, b"before confirmation");
    assert!(
        transports(&before).is_empty(),
        "nothing is sent on next before it is confirmed"
    );
    let confirm = peer_out(a.recv(response));

    let received = b.recv(confirm);
    assert_eq!(local(&received), [pad16(b"first")]);
    assert_eq!(received.sessions_established, [ID]);
    let staged = transports(&peer_out(received));
    assert_eq!(local(&a.recv(staged)), [pad16(b"before confirmation")]);
    let out = only(send(&mut a, b"a to b"));
    assert_eq!(local(&b.recv(vec![out])), [pad16(b"a to b")]);
    seam::check(&a);
    seam::check(&b);
}

/// Row 4, negative: only an authenticated packet promotes `next`. The handshake alone gives the
/// responder no key confirmation (Dowling and Paterson, IACR ePrint 2018/080); the initiator's
/// first AEAD-verified transport packet does. A forged frame addressed to its index is refused and
/// changes nothing; the genuine confirmation still promotes it.
#[test]
fn a_forged_packet_does_not_promote_next() {
    let (mut a, mut b) = pair();
    let init = send(&mut b, b"genuine");
    let response = only(peer_out(a.recv(init)));
    let id = response_sender(&response);
    let mut forged = vec![PacketMut::from(&[0u8; 64][..])];
    TransmitSession::new(rand::random::<[u8; 32]>().into(), id, Clocks::now())
        .encrypt(&mut forged, 0);

    let refused = a.recv(forged);
    assert!(local(&refused).is_empty() && refused.sessions_established.is_empty());
    let confirm = peer_out(b.recv(vec![response]));
    assert_eq!(a.recv(confirm).sessions_established, [ID]);
    seam::check(&a);
}

/// Rows 4 and 6c, negative: a `next` older than `REJECT_AFTER_TIME` is not promoted (Go refuses a
/// packet on any keypair past `RejectAfterTime`, `device/receive.go:155-159`). Its index stays
/// registered until a transition retires it.
#[test]
fn an_expired_next_is_not_promoted() {
    let (mut a, mut b) = pair();
    let init = send(&mut b, b"too late");
    let response = peer_out(a.recv(init));
    seam::backdate_next(&mut a, Duration::from_secs(200));
    let confirm = peer_out(b.recv(response));

    let refused = a.recv(confirm);
    assert!(local(&refused).is_empty() && refused.sessions_established.is_empty());
    assert_eq!(a.session_id_count(), 1);
    seam::check(&a);
}

/// Rows 5 and 8 (D4): keypairs that can no longer receive are retired when a send finds no
/// keypair that may send, and at give-up, before Go's `zeroKeyMaterial` timer
/// (`device/timers.go:135-146`) would drop them. A young `next` is kept.
#[test]
fn expired_keypairs_are_retired_when_nothing_can_send() {
    // An expired current with a young next.
    let (mut a, mut b) = established(b"warm-up");
    seam::backdate_current(&mut b, Duration::from_secs(130));
    let init_b = only(initiations(&send(&mut b, b"b rekeys")));
    let response_b = peer_out(a.recv(vec![init_b]));
    seam::backdate_current(&mut a, Duration::from_secs(200));
    assert!(is_initiation(&only(send(&mut a, b"staged"))));
    assert_eq!(a.session_id_count(), 2, "the young next and the initiation");
    seam::check(&a);
    // The young next still takes its confirmation.
    let confirm = peer_out(b.recv(response_b));
    assert_eq!(a.recv(confirm).sessions_established, [ID]);

    // An expired current and previous.
    let (mut a, mut b) = established(b"warm-up");
    seam::backdate_current(&mut a, Duration::from_secs(130));
    let init_a = only(initiations(&send(&mut a, b"rekey")));
    let response_a = peer_out(b.recv(vec![init_a]));
    a.recv(response_a);
    assert_eq!(a.session_id_count(), 2, "current and previous");
    seam::backdate_all(&mut a, Duration::from_secs(200));
    assert!(is_initiation(&only(send(&mut a, b"staged"))));
    assert_eq!(a.session_id_count(), 1, "the initiation");
    seam::check(&a);

    // Give-up: the unanswered initiation's id and the expired keypair go.
    let (mut a, _b) = established(b"warm-up");
    assert!(is_transport(&only(send(&mut a, b"unanswered"))));
    assert!(is_initiation(&only(fire(&mut a, 16))));
    seam::backdate_current(&mut a, Duration::from_secs(200));
    for _ in 0..=MAX_TIMER_HANDSHAKES {
        assert!(is_initiation(&only(fire(&mut a, 6))));
    }
    assert!(fire(&mut a, 6).is_empty(), "gave up");
    assert_eq!(a.session_id_count(), 0);
    seam::check(&a);
}

/// Row 4; wireguard-go `ReceivedWithKeypair` (`device/noise-protocol.go:949-966`): promoting
/// `next` moves the old `current` to `previous`, so a packet the initiator sealed on it before
/// the rekey completed is still delivered.
#[test]
fn a_packet_on_the_old_current_after_promotion_is_delivered() {
    let (mut a, mut b) = established(b"warm-up");
    let in_flight = send(&mut a, b"on the old current");

    // A rekeys; B answers, holds the result as next and promotes it on A's confirmation.
    seam::backdate_current(&mut a, Duration::from_secs(130));
    let response = peer_out(b.recv(initiations(&send(&mut a, b"a rekeys"))));
    let confirm = peer_out(a.recv(response));
    assert_eq!(b.recv(confirm).sessions_established, [ID]);
    assert_eq!(b.session_id_count(), 2, "current and previous");
    seam::check(&b);

    assert_eq!(local(&b.recv(in_flight)), [pad16(b"on the old current")]);
    seam::check(&b);
}

/// Row 4 (D3): the first packet on `next` completes a handshake, as Go's
/// `timersHandshakeComplete` after `ReceivedWithKeypair` (`device/receive.go:490-499`,
/// `device/timers.go:205-212`). The initiation that was in flight when we answered is dropped
/// with its id and its retransmit (Go's handshake state lost it then, `noise-protocol.go:589-601`):
/// its response completes nothing and no retry follows.
#[test]
fn promoting_next_drops_our_initiation_in_flight() {
    let (mut a, mut b) = pair();
    let init_a = send(&mut a, b"a staged"); // delayed
    let response_b = peer_out(a.recv(send(&mut b, b"b first")));
    let confirm = peer_out(b.recv(response_b));
    assert_eq!(a.session_id_count(), 2, "our initiation and next");

    let received = a.recv(confirm);
    assert_eq!(received.sessions_established, [ID]);
    assert!(!a.peers[&ID].handshake.is_active());
    assert!(!a.peers[&ID].timers.is_pending(TimerKind::Retransmit));
    assert_eq!(a.session_id_count(), 1, "current");
    let flushed = transports(&peer_out(received));
    assert_eq!(local(&b.recv(flushed)), [pad16(b"a staged")]);
    seam::check(&a);

    let late = a.recv(peer_out(b.recv(init_a)));
    assert!(late.sessions_established.is_empty() && late.to_peers.is_empty());
    assert!(initiations(&fire(&mut a, 6)).is_empty(), "no retry");
    assert_eq!(a.session_id_count(), 1);
    seam::check(&a);
}

/// Row 4 (D3). An initiation we sent after answering the peer's is not the one
/// Go's handshake state lost: promoting the earlier `next` leaves it in flight with its id and
/// retransmit, and its response then completes, as in Go.
#[test]
fn promoting_next_keeps_an_initiation_sent_after_we_answered() {
    let (mut a, mut b) = pair();
    let response_b = peer_out(a.recv(send(&mut b, b"b first")));
    let confirm = peer_out(b.recv(response_b));
    let init_a = only(send(&mut a, b"a staged"));
    assert!(is_initiation(&init_a), "no current: a fresh initiation");
    let response_a = peer_out(b.recv(vec![init_a]));

    assert_eq!(a.recv(confirm).sessions_established, [ID]);
    assert!(a.peers[&ID].handshake.is_active());
    assert!(a.peers[&ID].timers.is_pending(TimerKind::Retransmit));
    assert_eq!(a.session_id_count(), 2, "current and the initiation");
    seam::check(&a);

    assert_eq!(a.recv(response_a).sessions_established, [ID]);
    assert!(!a.peers[&ID].handshake.is_active());
    assert_eq!(a.session_id_count(), 2, "current and previous");
    seam::check(&a);
}

/// Row 4 (D3). Promotion drops the initiation that was in flight when we answered, with its
/// retransmit. The staged data it then sends is data sent, as in `send`: it arms the "stopped
/// hearing back" timer (Go `timersDataSent`), so if nothing comes back a fresh handshake starts.
#[test]
fn staged_data_sent_at_promotion_arms_the_new_handshake_timer() {
    let (mut a, mut b) = pair();
    assert!(is_initiation(&only(send(&mut a, b"a staged")))); // lost
    let response_b = peer_out(a.recv(send(&mut b, b"b first")));
    let confirm = peer_out(b.recv(response_b));

    let received = a.recv(confirm);
    assert_eq!(
        transports(&peer_out(received)).len(),
        1,
        "the staged packet"
    );
    assert!(!a.peers[&ID].timers.is_pending(TimerKind::Retransmit));
    assert!(a.peers[&ID].timers.is_pending(TimerKind::NewHandshake));
    assert!(initiations(&fire(&mut a, 6)).is_empty(), "no retry");
    assert_eq!(
        initiations(&fire(&mut a, 20)).len(),
        1,
        "nothing heard back: a fresh handshake"
    );
    seam::check(&a);
}

/// Row 4 (D3), in one receive batch. The staged data a promotion sends goes out when the caller
/// transmits the result, after the batch's initiations are handled. A newer initiation from the
/// peer in the same batch arrived before that data was sent, so it must not cancel the "stopped
/// hearing back" timer the data arms (wireguard-go `timersDataSent` runs in the send routine).
#[test]
fn an_initiation_in_the_promotions_batch_keeps_the_new_handshake_timer() {
    let (mut a, mut b) = pair();
    assert!(is_initiation(&only(send(&mut a, b"a staged")))); // lost
    let response_b = peer_out(a.recv(send(&mut b, b"b first")));
    let mut batch = peer_out(b.recv(response_b));
    seam::backdate_current(&mut b, Duration::from_secs(130));
    batch.extend(initiations(&send(&mut b, b"b rekeys")));
    assert_eq!(batch.len(), 2, "the confirmation and a newer initiation");

    // Clear of A's per-peer initiation rate.
    let later = Instant::now() + 2 * HANDSHAKE_INITIATION_RATE;
    let received = a.recv_from_at(None, batch, later);
    assert_eq!(received.sessions_established, [ID]);
    let out = peer_out(received);
    assert_eq!(transports(&out).len(), 1, "the staged packet");
    assert_eq!(out.len(), 2, "and the answer to the initiation");
    assert!(!a.peers[&ID].timers.is_pending(TimerKind::Retransmit));
    assert!(a.peers[&ID].timers.is_pending(TimerKind::NewHandshake));
    assert!(initiations(&fire(&mut a, 6)).is_empty(), "no retry");
    assert_eq!(
        initiations(&fire(&mut a, 20)).len(),
        1,
        "nothing heard back: a fresh handshake"
    );
    seam::check(&a);
}

/// Row 4. A promotion with nothing staged sends no data, so it arms no "stopped hearing back"
/// timer (wireguard-go `timersDataSent` runs only when data is sent).
#[test]
fn a_promotion_with_nothing_staged_arms_no_new_handshake_timer() {
    let (mut a, mut b) = pair();
    let response_b = peer_out(a.recv(send(&mut b, b"b first")));
    let confirm = peer_out(b.recv(response_b));

    let received = a.recv(confirm);
    assert_eq!(received.sessions_established, [ID]);
    assert!(transports(&peer_out(received)).is_empty(), "nothing staged");
    assert!(!a.peers[&ID].timers.is_pending(TimerKind::NewHandshake));
    seam::check(&a);
}

/// Row 4 (D4). A receive judges the keypair it promotes and the staged send that follows on one
/// clock reading. The packet is read at `read_at`, taken before `next` is made; backdated by
/// `REJECT_AFTER_TIME`, `next` is at most that old at `read_at` and past it at any later reading,
/// as if the thread stalled between the read and the code that follows it. The staged packet
/// still goes out on the promoted keypair, which stays current, so the session reported as
/// established can carry the priority message.
#[test]
fn a_promotion_and_its_staged_send_read_the_clock_once() {
    let read_at = Clocks::now();
    let (mut a, mut b) = pair();
    assert!(is_initiation(&only(send(&mut a, b"staged")))); // lost
    let response_b = peer_out(a.recv(send(&mut b, b"b first")));
    let confirm = only(peer_out(b.recv(response_b)));
    seam::backdate_next(&mut a, crate::session::REJECT_AFTER_TIME);
    let session_id = SessionId::from(receiver(&confirm));

    let mut received = RecvResult::default();
    let peer = a.peers.get_mut(&ID).unwrap();
    peer.recv_transport_data(
        &mut a.state,
        session_id,
        vec![confirm],
        read_at,
        &mut received,
    );
    assert_eq!(local(&received), [pad16(b"b first")]);
    assert_eq!(received.sessions_established, [ID]);
    assert_eq!(
        transports(&peer_out(received)).len(),
        1,
        "the staged packet"
    );
    assert_eq!(seam::staged(&a), 0);
    assert!(
        a.peers[&ID].keypairs.has_current(),
        "the promoted keypair stays"
    );
    seam::check(&a);
}

/// Rows 5 and 4 (D4). Sending staged packets after a promotion follows `send`:
/// when the promoted keypair cannot send, keypairs that can no longer receive are retired and a
/// handshake starts. Here the demoted current has aged past `REJECT_AFTER_TIME`.
#[test]
fn a_staged_send_retires_expired_keypairs() {
    let (mut a, mut b) = established(b"warm-up");
    seam::exhaust_current_send(&mut a);
    assert!(is_initiation(&only(send(&mut a, b"staged")))); // lost
    // B rekeys; A answers and holds the result as next, with its send key spent.
    seam::backdate_current(&mut b, Duration::from_secs(130));
    let response_b = peer_out(a.recv(initiations(&send(&mut b, b"b rekeys"))));
    let confirm = peer_out(b.recv(response_b));
    seam::exhaust_next_send(&mut a);
    seam::backdate_current(&mut a, Duration::from_secs(200));

    let received = a.recv(confirm);
    assert!(
        received.sessions_established.is_empty(),
        "the promoted key cannot send"
    );
    let out = peer_out(received);
    assert!(transports(&out).is_empty());
    assert_eq!(initiations(&out).len(), 1, "a fresh handshake");
    assert_eq!(seam::staged(&a), 1);
    assert_eq!(
        a.peers[&ID].keypairs.recv_ids()[1],
        None,
        "the expired previous is retired"
    );
    assert_eq!(a.session_id_count(), 2, "current and the initiation");
    assert!(a.peers[&ID].timers.is_pending(TimerKind::Retransmit));
    seam::check(&a);
}

/// Row 6b. A packet authenticated on a current keypair we initiated, older than
/// `REKEY_AFTER_TIME_RECEIVING`, with no initiation in flight, starts one rekey (Go
/// `keepKeyFreshReceiving`, `device/receive.go:63-72`), which the peer answers.
#[test]
fn an_aged_receive_starts_a_rekey() {
    let (mut a, mut b) = established(b"warm-up");
    seam::backdate_current(&mut a, Duration::from_secs(170));
    let received = a.recv(send(&mut b, b"aged"));
    assert_eq!(local(&received), [pad16(b"aged")]);
    let init = only(peer_out(received));
    assert!(is_initiation(&init));
    assert!(a.peers[&ID].timers.is_pending(TimerKind::Retransmit));
    assert_eq!(a.session_id_count(), 2, "current and the initiation");
    seam::check(&a);

    let response = peer_out(b.recv(vec![init]));
    assert_eq!(a.recv(response).sessions_established, [ID]);
    assert!(
        !a.peers[&ID].timers.is_pending(TimerKind::NewHandshake),
        "the empty confirmation is a keepalive, not data"
    );
    seam::check(&a);
}

/// wireguard-go a527837 (`Keypair.age`, `device/keypair.go`). The system sleeps past
/// `REJECT_AFTER_TIME`, which the monotonic clock does not count. The peer has dropped the keypair,
/// so the first send after the wake starts a handshake instead of sealing on it, and the packet
/// arrives on the new keypair.
#[test]
fn a_send_after_a_long_sleep_starts_a_handshake() {
    let (mut a, mut b) = established(b"warm-up");
    b.peers
        .get_mut(&ID)
        .unwrap()
        .keypairs
        .clear(&mut b.state.ids);
    seam::sleep(&mut a, Duration::from_secs(200));

    let init = only(send(&mut a, b"awake"));
    assert!(is_initiation(&init));
    assert_eq!(seam::staged(&a), 1);
    let data = peer_out(a.recv(peer_out(b.recv(vec![init]))));
    assert_eq!(local(&b.recv(data)), [pad16(b"awake")]);
    seam::check(&a);
}

/// wireguard-go a527837, the other places it judges a keypair's age: a receive
/// (`RoutineReceiveIncoming`), a priority message (`SendPriorityMessage`) and both rekeys
/// (`keepKeyFreshSending`, `keepKeyFreshReceiving`).
#[test]
fn time_asleep_counts_in_every_age_check() {
    let (mut a, mut b) = established(b"warm-up");
    let late = send(&mut b, b"late");
    seam::sleep(&mut a, Duration::from_secs(200));
    assert!(local(&a.recv(late)).is_empty(), "receive");
    let priority = a.send_priority_message(ID, b"priority");
    assert!(priority.to_peers.is_empty(), "priority message");

    let (mut a, _b) = established(b"warm-up");
    seam::sleep(&mut a, Duration::from_secs(130));
    let out = send(&mut a, b"stale");
    assert_eq!(transports(&out).len(), 1, "young enough to send on");
    assert_eq!(initiations(&out).len(), 1, "send-side rekey");

    let (mut a, mut b) = established(b"warm-up");
    seam::sleep(&mut a, Duration::from_secs(170));
    let received = a.recv(send(&mut b, b"aged"));
    assert_eq!(local(&received), [pad16(b"aged")]);
    assert_eq!(
        initiations(&peer_out(received)).len(),
        1,
        "receive-side rekey"
    );
}

/// Row 6b (D1). A receive-side rekey refused because an initiation is in flight does not use up
/// the keypair's one receive-side rekey. Go's refusal lasts `REKEY_TIMEOUT` after the last
/// initiation sent (`device/send.go:173-190`); ours lasts until that initiation completes or gives
/// up. If it gives up while the keypair can still receive, the next authenticated packet starts
/// the rekey.
#[test]
fn a_refused_receive_rekey_is_not_used_up() {
    let (mut a, mut b) = established(b"warm-up");
    seam::backdate_current(&mut a, Duration::from_secs(170));
    assert_eq!(initiations(&send(&mut a, b"outbound")).len(), 1);
    let received = a.recv(send(&mut b, b"while pending"));
    assert_eq!(local(&received), [pad16(b"while pending")]);
    assert!(initiations(&peer_out(received)).is_empty(), "refused");
    for _ in 0..=MAX_TIMER_HANDSHAKES {
        assert_eq!(initiations(&fire(&mut a, 6)).len(), 1);
    }
    assert!(initiations(&fire(&mut a, 6)).is_empty(), "gave up");
    assert!(!a.peers[&ID].handshake.is_active());

    let received = a.recv(send(&mut b, b"after give-up"));
    assert_eq!(local(&received), [pad16(b"after give-up")]);
    assert_eq!(
        initiations(&peer_out(received)).len(),
        1,
        "the rekey starts"
    );
    assert!(a.peers[&ID].handshake.is_active());
    seam::check(&a);
}

/// wireguard-go a8c4fbf2 gives the peer a final chance to answer after 18 retries
/// (`device/constants.go:18-20`, `device/timers.go:87-115`). Its response completes the
/// handshake and releases the original packet (`device/receive.go:424-427`, `device/send.go:85-107`).
#[test]
fn the_nineteenth_retry_can_still_deliver_the_staged_packet() {
    let (mut a, mut b) = pair();
    assert!(is_initiation(&only(send(&mut a, b"queued"))));
    for _ in 0..18 {
        assert!(is_initiation(&only(fire(&mut a, 6))));
    }

    // The path recovers just in time for Go's last retry.
    let retry = fire(&mut a, 6);
    assert_eq!(initiations(&retry).len(), 1, "missing final retry");
    let data = peer_out(a.recv(peer_out(b.recv(retry))));
    assert_eq!(local(&b.recv(data)), [pad16(b"queued")]);
    assert!(!a.peers[&ID].timers.is_pending(TimerKind::Retransmit));
}

/// Row 8: give-up drops the staged packets (Go `FlushStagedPackets`, `device/timers.go:96-98`).
/// A packet staged before the give-up is not sent once a later handshake completes.
#[test]
fn giving_up_drops_the_staged_packets() {
    let (mut a, mut b) = pair();
    assert!(is_initiation(&only(send(&mut a, b"dropped")))); // never answered
    for _ in 0..=MAX_TIMER_HANDSHAKES {
        assert!(is_initiation(&only(fire(&mut a, 6))));
    }
    assert!(fire(&mut a, 6).is_empty(), "gave up");
    assert_eq!(seam::staged(&a), 0);
    seam::check(&a);

    let init = only(send(&mut a, b"after give-up"));
    let data = peer_out(a.recv(peer_out(b.recv(vec![init]))));
    assert_eq!(local(&b.recv(data)), [pad16(b"after give-up")]);
}

/// Row 9: removing a peer retires every slot and the initiation in flight (Go `ZeroAndFlushAll`,
/// `device/peer.go:361-377`), here with `current`, `next` and a pending initiation all held.
#[test]
fn removing_a_peer_retires_every_slot_and_the_initiation() {
    let (mut a, mut b) = established(b"warm-up");
    seam::backdate_current(&mut b, Duration::from_secs(130));
    assert!(!peer_out(a.recv(initiations(&send(&mut b, b"b rekeys")))).is_empty());
    seam::backdate_current(&mut a, Duration::from_secs(130));
    assert_eq!(initiations(&send(&mut a, b"a rekeys")).len(), 1);
    assert_eq!(a.session_id_count(), 3, "current, next and the initiation");
    seam::check(&a);

    assert!(a.remove_peer(ID));
    assert_eq!(a.session_id_count(), 0);
    seam::check(&a);
}

/// Test seams: reach into a peer's keypairs to age them or spend their nonces, and check the
/// slot/index invariant.
pub(super) mod seam {
    use super::*;
    use crate::session::ReceiveSession;

    /// The slot/index invariant (see [`Keypairs`](super::super::keypairs::Keypairs)).
    pub(in crate::endpoint) fn check(ep: &Endpoint) {
        ep.assert_slot_index_invariant();
    }

    pub(in crate::endpoint) fn backdate_current(ep: &mut Endpoint, by: Duration) {
        let keypair = ep.peers.get_mut(&ID).unwrap().keypairs.current_mut();
        let keypair = keypair.expect("a current keypair");
        keypair.send.backdate(by);
        keypair.recv.backdate(by);
    }

    pub(in crate::endpoint) fn backdate_next(ep: &mut Endpoint, by: Duration) {
        let keypair = ep.peers.get_mut(&ID).unwrap().keypairs.next_mut();
        let keypair = keypair.expect("a next keypair");
        keypair.send.backdate(by);
        keypair.recv.backdate(by);
    }

    pub(in crate::endpoint) fn backdate_all(ep: &mut Endpoint, by: Duration) {
        for keypair in ep.peers.get_mut(&ID).unwrap().keypairs.all_mut() {
            keypair.send.backdate(by);
            keypair.recv.backdate(by);
        }
    }

    /// The system slept for `by`: only the wall clock counted it.
    pub(super) fn sleep(ep: &mut Endpoint, by: Duration) {
        for keypair in ep.peers.get_mut(&ID).unwrap().keypairs.all_mut() {
            keypair.sleep(by);
        }
    }

    pub(in crate::endpoint) fn exhaust_current_send(ep: &mut Endpoint) {
        let keypair = ep.peers.get_mut(&ID).unwrap().keypairs.current_mut();
        keypair.expect("a current keypair").send.expire();
    }

    pub(in crate::endpoint) fn exhaust_next_send(ep: &mut Endpoint) {
        let keypair = ep.peers.get_mut(&ID).unwrap().keypairs.next_mut();
        keypair.expect("a next keypair").send.expire();
    }

    /// A transport packet sealed on `next`'s send half. A responder does not send on `next`
    /// before it is confirmed; this stands in for a packet on that keypair.
    pub(super) fn seal_on_next(ep: &mut Endpoint, payload: &[u8]) -> PacketMut {
        let keypair = ep.peers.get_mut(&ID).unwrap().keypairs.next_mut();
        let mut packets = [PacketMut::from(payload)];
        keypair
            .expect("a next keypair")
            .send
            .encrypt(&mut packets, 0);
        let [packet] = packets;
        packet
    }

    pub(in crate::endpoint) fn current_recv_id(ep: &Endpoint) -> SessionId {
        ep.peers[&ID].keypairs.recv_ids()[0].expect("a current keypair")
    }

    /// Where the receive session for `id` is stored, in whichever slot holds it.
    pub(in crate::endpoint) fn recv_addr(
        ep: &Endpoint,
        id: SessionId,
    ) -> Option<*const ReceiveSession> {
        ep.peers[&ID]
            .keypairs
            .find(id)
            .map(|keypair| &keypair.recv as *const ReceiveSession)
    }

    pub(in crate::endpoint) fn staged(ep: &Endpoint) -> usize {
        ep.peers[&ID].staged.packets.len()
    }
}

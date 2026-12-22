//! magicsock client-metric counters, mirroring Go Tailscale's `magicsock_*` `clientmetric`s.
//!
//! These are process-global counters incremented on the direct (UDP) datapath hot loop. They are
//! exported (alongside every other registered metric) in Prometheus text format via
//! [`ts_metrics::write_prometheus`], surfaced to embedders through `Device::metrics()`. Naming
//! follows the Go convention `magicsock_<verb>_<transport>[_detail]`.

use ts_metrics::Metric;

/// Record only the successfully sent prefix. The per-packet fallback accounts for the suffix.
pub(crate) fn record_udp_batch<P: AsRef<[u8]>>(packets: &Metric, bytes: &Metric, sent: &[P]) {
    // Match Metric::add's wrapping arithmetic even in debug builds.
    let total = sent
        .iter()
        .fold(0_i64, |sum, p| sum.wrapping_add(p.as_ref().len() as i64));
    packets.add(sent.len() as i64);
    bytes.add(total);
}

/// The set of magicsock counters, lazily registered once into the global metric registry.
pub(crate) struct MagicsockMetrics {
    /// Direct-path (UDP) WireGuard datagrams sent (`magicsock_send_udp`).
    pub send_udp: &'static Metric,
    /// Bytes sent over the direct UDP path (`magicsock_send_udp_bytes`).
    pub send_udp_bytes: &'static Metric,
    /// Errors attempting a direct UDP send (`magicsock_send_udp_error`).
    pub send_udp_error: &'static Metric,
    /// WireGuard datagrams received on the direct UDP path (`magicsock_recv_data_udp`).
    pub recv_data_udp: &'static Metric,
    /// Bytes received on the direct UDP path (`magicsock_recv_data_bytes_udp`).
    pub recv_data_bytes_udp: &'static Metric,

    /// Inbound disco Pings that PASSED the disco<->node-key binding check and were acted on: on
    /// the UDP socket the source is learned as a candidate and a pong sent; over DERP a pong is
    /// sealed for the runtime to send back to the source node key, and nothing is learned
    /// (`magicsock_disco_ping_recv`).
    pub disco_ping_recv: &'static Metric,
    /// Inbound disco Pings DROPPED fail-closed by the binding check — either the node key (claimed
    /// by the ping, or for a ping over DERP the DERP source node key) was not bound to the sender's
    /// disco key in the netmap, or no binding verifier was installed.
    /// A nonzero value means peers are attempting direct paths we refuse to authenticate
    /// (`magicsock_disco_ping_recv_rejected`).
    pub disco_ping_recv_rejected: &'static Metric,
    /// Disco Pongs we sealed and sent over the UDP socket in reply to a ping that passed the
    /// binding check (`magicsock_disco_pong_sent`).
    pub disco_pong_sent: &'static Metric,
    /// All inbound disco Pongs received on the UDP socket, whether or not they matched an
    /// outstanding ping (`magicsock_disco_pong_recv`).
    pub disco_pong_recv: &'static Metric,
    /// Inbound disco Pongs that matched an outstanding ping we sent for this `(tx_id, src addr)`
    /// pair (`solicited`), confirming a direct path. The direct-vs-DERP ratio is derived from this
    /// versus DERP-relay counters (`magicsock_disco_pong_recv_solicited`).
    pub disco_pong_recv_solicited: &'static Metric,
    /// Inbound disco CallMeMaybe frames ACCEPTED: relayed over DERP by the node control binds the
    /// sealing disco key to, so we learned their advertised endpoints
    /// (`magicsock_disco_call_me_maybe_recv`).
    pub disco_call_me_maybe_recv: &'static Metric,
    /// Inbound disco CallMeMaybe frames DROPPED: received on the UDP socket rather than over DERP,
    /// sealed by a disco key control does not bind to the node that relayed it, or no verifier
    /// installed (`magicsock_disco_call_me_maybe_recv_rejected`).
    pub disco_call_me_maybe_recv_rejected: &'static Metric,
    /// Disco Pings sent by [`crate::sock::MagicSock::send_pings`], counted per ping actually
    /// emitted over the UDP socket (`magicsock_disco_ping_sent`).
    pub disco_ping_sent: &'static Metric,
    /// Disco CallMeMaybe frames SEALED by [`crate::sock::MagicSock::seal_call_me_maybe`]. Named for
    /// what magicsock actually does — the DERP SEND happens in `ts_runtime` (multiderp), not here,
    /// so this counts seals (the closest magicsock-owned signal), not confirmed transmissions
    /// (`magicsock_disco_call_me_maybe_sealed`).
    pub disco_call_me_maybe_sealed: &'static Metric,
    /// STUN Binding Success Responses matched to an outstanding transaction id and processed
    /// (`handle_stun_response` returned `true`, including responses consumed but unusable such as
    /// IPv6-mapped or malformed) (`magicsock_stun_recv`).
    pub stun_recv: &'static Metric,
    /// Admissions into the reflexive set by `note_reflexive`: a new address, or one admitted again
    /// after a sweep expired it or it was replaced; not a refresh of a stored address nor a
    /// rejected one (`magicsock_reflexive_learned`).
    pub reflexive_learned: &'static Metric,

    /// Inbound disco `CallMeMaybeVia` frames ACCEPTED: the relaying peer is relay capable and bound
    /// to the sealing disco key, the relay endpoint was allocated for this pair, and we started a
    /// bind handshake
    /// (`magicsock_disco_call_me_maybe_via_recv`).
    pub disco_call_me_maybe_via_recv: &'static Metric,
    /// Inbound disco `CallMeMaybeVia` frames DROPPED — a relaying peer not known to be relay
    /// capable, a sealing disco key not bound to the relaying peer, an endpoint allocated for some
    /// other pair, no acceptable relay address, or a stale Lamport id
    /// (`magicsock_disco_call_me_maybe_via_recv_rejected`).
    pub disco_call_me_maybe_via_recv_rejected: &'static Metric,
    /// Individual relay `addr:port`s advertised in a `CallMeMaybeVia` and refused by the
    /// relay-address class filter (`MagicSock::relay_addr_allowed`) before any bind message could
    /// be sent to them. This filter is this fork's own — upstream `relayManager.handshakeServerEndpoint`
    /// binds to every advertised address that is merely non-zero — so this counter is what makes
    /// the divergence visible in the field. A nonzero value with
    /// [`peer_relay_endpoint_all_addrs_refused`](Self::peer_relay_endpoint_all_addrs_refused) at
    /// zero means only *some* addresses were dropped and the endpoint is still usable
    /// (`magicsock_peer_relay_addr_refused`).
    pub peer_relay_addr_refused: &'static Metric,
    /// `CallMeMaybeVia` endpoints where **every** advertised relay address was refused by the class
    /// filter, so no bind message left the socket and the peer stays on DERP. This is the interop
    /// cost of the filter — the signature of a self-hosted `net/udprelay` server reachable only on
    /// a private, loopback or link-local address — and it is counted separately from the other
    /// `CallMeMaybeVia` rejections so it can be told apart from a non-member sender, an endpoint
    /// allocated for another pair, or a stale Lamport id
    /// (`magicsock_peer_relay_endpoint_all_addrs_refused`).
    pub peer_relay_endpoint_all_addrs_refused: &'static Metric,
    /// Peer-relay bind handshakes completed: a relayed pong confirmed a relay `addr:port`, so the
    /// peer has a usable peer-relay path instead of falling back to DERP
    /// (`magicsock_peer_relay_bound`).
    pub peer_relay_bound: &'static Metric,
    /// WireGuard datagrams sent over a confirmed peer-relay path (`magicsock_send_peer_relay`).
    pub send_peer_relay: &'static Metric,
    /// Bytes sent over a confirmed peer-relay path (`magicsock_send_peer_relay_bytes`).
    pub send_peer_relay_bytes: &'static Metric,
    /// WireGuard datagrams received over a peer-relay path (`magicsock_recv_data_peer_relay`).
    pub recv_data_peer_relay: &'static Metric,
    /// Bytes received over a peer-relay path (`magicsock_recv_data_peer_relay_bytes`).
    pub recv_data_peer_relay_bytes: &'static Metric,
    /// UDP path lifetime probing.
    pub udp_lifetime: UdpLifetimeMetrics,
    /// Padded pings sent to probe the path MTU (`magicsock_disco_sent_peer_mtu_probes`).
    pub peer_mtu_probes_sent: &'static Metric,
    /// The bytes of those, IP and UDP headers included
    /// (`magicsock_disco_sent_peer_mtu_probe_bytes`).
    pub peer_mtu_probe_bytes_sent: &'static Metric,
    /// The largest path MTU a peer has confirmed (`magicsock_max_peer_mtu_probed`).
    pub max_peer_mtu_probed: &'static Metric,
    /// Pongs to those pings, per size in [`WIRE_MTUS`](crate::peer_mtu::WIRE_MTUS)
    /// (`magicsock_recv_disco_peer_mtu_probes_by_mtu_<mtu>`).
    pub peer_mtu_probes_answered: [&'static Metric; 6],
}

/// The counters of [`crate::udp_lifetime`], Go's `metricUDPLifetime*`
/// (`wgengine/magicsock/magicsock.go:4584-4598`). Their names end in the probing configuration, as
/// Go's `newUDPLifetimeCounter` builds them.
pub(crate) struct UdpLifetimeMetrics {
    /// Probes scheduled at the end of a session or after an answered one.
    pub cliffs_scheduled: &'static Metric,
    /// Probes answered, timed out or not sent.
    pub cliffs_completed: &'static Metric,
    /// Probes whose time had passed when they came up.
    pub cliffs_missed: &'static Metric,
    /// Probes put off because the path was used meanwhile.
    pub cliffs_rescheduled: &'static Metric,
    /// Cycles that ended.
    pub cycles_completed: &'static Metric,
    /// Those cycles by the cliffs the path outlived: none, 10 s, 30 s, 60 s.
    pub cycle_complete_at: [&'static Metric; 4],
}

impl UdpLifetimeMetrics {
    fn new(new_counter: impl Fn(&'static str) -> &'static Metric) -> Self {
        Self {
            cliffs_scheduled: new_counter(
                "magicsock_udp_lifetime_cliffs_scheduled_10s30s60s_86400s",
            ),
            cliffs_completed: new_counter(
                "magicsock_udp_lifetime_cliffs_completed_10s30s60s_86400s",
            ),
            cliffs_missed: new_counter("magicsock_udp_lifetime_cliffs_missed_10s30s60s_86400s"),
            cliffs_rescheduled: new_counter(
                "magicsock_udp_lifetime_cliffs_rescheduled_10s30s60s_86400s",
            ),
            cycles_completed: new_counter(
                "magicsock_udp_lifetime_cycles_completed_10s30s60s_86400s",
            ),
            cycle_complete_at: [
                new_counter(
                    "magicsock_udp_lifetime_cycle_complete_no_cliff_reached_10s30s60s_86400s",
                ),
                new_counter("magicsock_udp_lifetime_cycle_complete_at_10s_cliff_10s30s60s_86400s"),
                new_counter("magicsock_udp_lifetime_cycle_complete_at_30s_cliff_10s30s60s_86400s"),
                new_counter("magicsock_udp_lifetime_cycle_complete_at_60s_cliff_10s30s60s_86400s"),
            ],
        }
    }
}

/// Access the global magicsock counter set, registering it on first use.
#[cfg(not(test))]
pub(crate) fn metrics() -> &'static MagicsockMetrics {
    static M: std::sync::OnceLock<MagicsockMetrics> = std::sync::OnceLock::new();
    M.get_or_init(|| new_metrics(Metric::new_counter, Metric::new_gauge))
}

/// This crate's tests compare counters before and after an operation while other tests run. Each
/// test has its own thread, so each thread gets its own set, registered under its own names.
#[cfg(test)]
pub(crate) fn metrics() -> &'static MagicsockMetrics {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SETS: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static M: &'static MagicsockMetrics = {
            let set = SETS.fetch_add(1, Ordering::Relaxed);
            let name = |name: &'static str| -> &'static str {
                &*Box::leak(format!("{name}_test{set}").into_boxed_str())
            };
            Box::leak(Box::new(new_metrics(
                |n: &'static str| Metric::new_counter(name(n)),
                |n: &'static str| Metric::new_gauge(name(n)),
            )))
        };
    }
    M.with(|m| *m)
}

fn new_metrics(
    new_counter: impl Fn(&'static str) -> &'static Metric,
    new_gauge: impl Fn(&'static str) -> &'static Metric,
) -> MagicsockMetrics {
    MagicsockMetrics {
        send_udp: new_counter("magicsock_send_udp"),
        send_udp_bytes: new_counter("magicsock_send_udp_bytes"),
        send_udp_error: new_counter("magicsock_send_udp_error"),
        recv_data_udp: new_counter("magicsock_recv_data_udp"),
        recv_data_bytes_udp: new_counter("magicsock_recv_data_bytes_udp"),
        disco_ping_recv: new_counter("magicsock_disco_ping_recv"),
        disco_ping_recv_rejected: new_counter("magicsock_disco_ping_recv_rejected"),
        disco_pong_sent: new_counter("magicsock_disco_pong_sent"),
        disco_pong_recv: new_counter("magicsock_disco_pong_recv"),
        disco_pong_recv_solicited: new_counter("magicsock_disco_pong_recv_solicited"),
        disco_call_me_maybe_recv: new_counter("magicsock_disco_call_me_maybe_recv"),
        disco_call_me_maybe_recv_rejected: new_counter(
            "magicsock_disco_call_me_maybe_recv_rejected",
        ),
        disco_ping_sent: new_counter("magicsock_disco_ping_sent"),
        disco_call_me_maybe_sealed: new_counter("magicsock_disco_call_me_maybe_sealed"),
        stun_recv: new_counter("magicsock_stun_recv"),
        reflexive_learned: new_counter("magicsock_reflexive_learned"),
        disco_call_me_maybe_via_recv: new_counter("magicsock_disco_call_me_maybe_via_recv"),
        disco_call_me_maybe_via_recv_rejected: new_counter(
            "magicsock_disco_call_me_maybe_via_recv_rejected",
        ),
        peer_relay_addr_refused: new_counter("magicsock_peer_relay_addr_refused"),
        peer_relay_endpoint_all_addrs_refused: new_counter(
            "magicsock_peer_relay_endpoint_all_addrs_refused",
        ),
        peer_relay_bound: new_counter("magicsock_peer_relay_bound"),
        send_peer_relay: new_counter("magicsock_send_peer_relay"),
        send_peer_relay_bytes: new_counter("magicsock_send_peer_relay_bytes"),
        recv_data_peer_relay: new_counter("magicsock_recv_data_peer_relay"),
        recv_data_peer_relay_bytes: new_counter("magicsock_recv_data_peer_relay_bytes"),
        udp_lifetime: UdpLifetimeMetrics::new(&new_counter),
        peer_mtu_probes_sent: new_counter("magicsock_disco_sent_peer_mtu_probes"),
        peer_mtu_probe_bytes_sent: new_counter("magicsock_disco_sent_peer_mtu_probe_bytes"),
        max_peer_mtu_probed: new_gauge("magicsock_max_peer_mtu_probed"),
        peer_mtu_probes_answered: [
            new_counter("magicsock_recv_disco_peer_mtu_probes_by_mtu_1280"),
            new_counter("magicsock_recv_disco_peer_mtu_probes_by_mtu_1360"),
            new_counter("magicsock_recv_disco_peer_mtu_probes_by_mtu_1400"),
            new_counter("magicsock_recv_disco_peer_mtu_probes_by_mtu_1500"),
            new_counter("magicsock_recv_disco_peer_mtu_probes_by_mtu_8000"),
            new_counter("magicsock_recv_disco_peer_mtu_probes_by_mtu_9000"),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_batch_collects_lengths_before_updating_counters() {
        // Observe the actual counters during the length pass, without timing the hot loop.
        struct Datagram {
            payload: &'static [u8],
            packets: &'static Metric,
            bytes: &'static Metric,
        }

        impl AsRef<[u8]> for Datagram {
            fn as_ref(&self) -> &[u8] {
                assert_eq!((self.packets.value(), self.bytes.value()), (0, 0));
                self.payload
            }
        }

        let packets = Metric::new_counter("test_batch_packets");
        let bytes = Metric::new_counter("test_batch_bytes");
        let payloads: [&[u8]; 4] = [b"abc", b"", b"de", b"retry"];
        let batch = payloads.map(|payload| Datagram {
            payload,
            packets,
            bytes,
        });
        record_udp_batch(packets, bytes, &batch[..0]);
        record_udp_batch(packets, bytes, &batch[..3]);
        assert_eq!((packets.value(), bytes.value()), (3, 5));
        record_udp_batch(packets, bytes, &payloads[3..]);
        assert_eq!((packets.value(), bytes.value()), (4, 10));
    }

    // Measure counter overhead only, with no socket I/O or timing threshold in CI.
    // cargo test --release -p geiserx_ts_magicsock --lib bench_udp_batch -- --ignored --nocapture
    #[test]
    #[ignore = "manual microbenchmark of UDP send accounting"]
    fn bench_udp_batch() {
        use std::{hint::black_box, time::Instant};

        let packets = Metric::new_counter("bench_udp_packets");
        let bytes = Metric::new_counter("bench_udp_bytes");
        println!("packets,original_median_ns_per_batch,aggregated_median_ns_per_batch");
        for size in [1, 2, 4, 8, 16, 32, 64] {
            let batch: Vec<_> = (0..size)
                .map(|i| vec![0_u8; 64 + (i * 113 % 1200)])
                .collect();
            let iterations = 1_000_000 / size;
            let total = batch.iter().map(Vec::len).sum::<usize>();
            let time = |batched: bool| {
                packets.set(0);
                bytes.set(0);
                let start = Instant::now();
                if batched {
                    for _ in 0..iterations {
                        record_udp_batch(packets, bytes, black_box(batch.as_slice()));
                    }
                } else {
                    for _ in 0..iterations {
                        for p in black_box(batch.as_slice()) {
                            packets.inc();
                            bytes.add(p.len() as i64);
                        }
                    }
                }
                let elapsed = start.elapsed();
                assert_eq!(packets.value(), (iterations * size) as i64);
                assert_eq!(bytes.value(), (iterations * total) as i64);
                elapsed.as_nanos() as f64 / iterations as f64
            };

            // Warm up both variants, then alternate which runs first in each pair.
            time(false);
            time(true);
            let mut samples = [Vec::with_capacity(11), Vec::with_capacity(11)];
            for i in 0..11 {
                for batched in [i % 2 == 0, i % 2 != 0] {
                    samples[usize::from(batched)].push(time(batched));
                }
            }
            for variant in &mut samples {
                variant.sort_unstable_by(f64::total_cmp);
            }
            println!("{size},{:.2},{:.2}", samples[0][5], samples[1][5]);
        }
    }
}

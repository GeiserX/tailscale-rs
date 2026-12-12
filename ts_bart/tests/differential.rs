//! Differential tests: [`ts_bart::Table`] against a naive reference routing table.
//!
//! The reference is a plain map of masked prefixes with a linear longest-prefix-match scan. It
//! encodes the semantics the Go tables this crate stands in for agree on:
//!
//! - Insert and delete canonicalise the prefix first (Go `net/art/table.go:131` `Insert` and
//!   `:318` `Delete`, both `pfx = pfx.Masked()`; wireguard-go `device/allowedips.go:335`
//!   `Insert` likewise keeps only the prefix bits).
//! - Insert of an existing prefix replaces its value (Go `art/table.go:130` "If pfx is already
//!   present in the table, its value is set to val").
//! - Lookup returns the value of the longest stored prefix containing the address, per address
//!   family (Go `art/table.go:54` `Get`; wireguard-go `allowedips.go:388` `Lookup`). There is no
//!   cross-family match: `0.0.0.0/0` never covers an IPv6 address.
//! - Exact and LPM lookups by prefix also canonicalise their argument, and the LPM prefix they
//!   report is masked (gaissmai/bart `Get`, `LookupPrefixLPM`, the table tailscale v1.106.0
//!   uses for its route sets).
//!
//! The generators cluster prefixes around a few base addresses per case so that nested,
//! sibling and identical prefixes are common, and weight prefix lengths towards the 8-bit stride
//! boundaries (`/7`, `/8`, `/9`, ...) and the 64-bit word boundary of IPv6 (`/63`, `/64`, `/65`),
//! plus `/0` and host routes.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use ipnet::IpNet;
use proptest::prelude::*;
use ts_bart::{RouteModification, RoutingTable, RoutingTableExt, Table};

/// Naive reference routing table.
#[derive(Debug, Default)]
struct Reference {
    routes: BTreeMap<IpNet, u32>,
}

impl Reference {
    fn insert(&mut self, pfx: IpNet, val: u32) -> Option<u32> {
        self.routes.insert(pfx.trunc(), val)
    }

    fn remove(&mut self, pfx: IpNet) -> Option<u32> {
        self.routes.remove(&pfx.trunc())
    }

    /// Every stored route covering `ip`, most specific first.
    fn covering(&self, ip: IpAddr) -> Vec<(IpNet, u32)> {
        let mut out = self
            .routes
            .iter()
            .filter(|(p, _)| p.contains(&ip))
            .map(|(p, v)| (*p, *v))
            .collect::<Vec<_>>();
        out.sort_by_key(|(p, _)| core::cmp::Reverse(p.prefix_len()));
        out
    }

    fn lookup(&self, ip: IpAddr) -> Option<u32> {
        self.covering(ip).first().map(|(_, v)| *v)
    }

    /// Longest stored prefix that covers all of `q` (no longer than `q`, containing its address).
    fn lookup_prefix_lpm(&self, q: IpNet) -> Option<(IpNet, u32)> {
        let q = q.trunc();
        self.covering(q.addr())
            .into_iter()
            .find(|(p, _)| p.prefix_len() <= q.prefix_len())
    }

    fn size_family(&self, v4: bool) -> usize {
        self.routes
            .keys()
            .filter(|p| matches!(p, IpNet::V4(_)) == v4)
            .count()
    }
}

/// A prefix described relative to a per-case pool of base addresses.
#[derive(Debug, Clone, Copy)]
struct Key {
    v6: bool,
    base: usize,
    /// Bit (counted from the most significant) to flip in the base address.
    flip: Option<u8>,
    len: u8,
    /// Keep host bits beyond `len` set, to exercise canonicalisation.
    dirty: bool,
}

#[derive(Debug, Clone, Copy)]
enum Op {
    Insert(Key, u32),
    Remove(Key),
    ModifyInsert(Key, u32),
    ModifyRemove(Key),
    /// Modify with `Noop`, mutating the stored value in place when present.
    ModifyBump(Key),
    Clear,
}

#[derive(Debug, Clone)]
struct Pool {
    v4: Vec<u32>,
    v6: Vec<u128>,
}

const POOL: usize = 3;

fn any_len(max: u8) -> impl Strategy<Value = u8> {
    let boundaries: Vec<u8> = [0u8, 1, 7, 8, 9, 15, 16, 17, 23, 24, 25, 31, 32]
        .into_iter()
        .chain(if max == 128 {
            vec![33, 56, 63, 64, 65, 71, 72, 120, 127, 128]
        } else {
            vec![]
        })
        .filter(|l| *l <= max)
        .collect();
    prop_oneof![
        1 => 0..=max,
        1 => proptest::sample::select(boundaries),
    ]
}

fn any_key() -> impl Strategy<Value = Key> {
    any::<bool>().prop_flat_map(|v6| {
        let max = if v6 { 128u8 } else { 32 };
        (
            0..POOL,
            proptest::option::weighted(0.4, 0..max),
            any_len(max),
            proptest::bool::weighted(0.25),
        )
            .prop_map(move |(base, flip, len, dirty)| Key {
                v6,
                base,
                flip,
                len,
                dirty,
            })
    })
}

fn any_op() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (any_key(), any::<u32>()).prop_map(|(k, v)| Op::Insert(k, v)),
        3 => any_key().prop_map(Op::Remove),
        2 => (any_key(), any::<u32>()).prop_map(|(k, v)| Op::ModifyInsert(k, v)),
        2 => any_key().prop_map(Op::ModifyRemove),
        1 => any_key().prop_map(Op::ModifyBump),
        1 => Just(Op::Clear),
    ]
}

fn any_pool() -> impl Strategy<Value = Pool> {
    (
        proptest::collection::vec(prop_oneof![Just(0u32), Just(u32::MAX), any::<u32>()], POOL),
        proptest::collection::vec(
            prop_oneof![Just(0u128), Just(u128::MAX), any::<u128>()],
            POOL,
        ),
    )
        .prop_map(|(v4, v6)| Pool { v4, v6 })
}

impl Key {
    fn resolve(self, pool: &Pool) -> IpNet {
        let net = if self.v6 {
            let mut a = pool.v6[self.base];
            if let Some(b) = self.flip {
                a ^= 1u128 << (127 - b);
            }
            IpNet::new_assert(Ipv6Addr::from(a).into(), self.len)
        } else {
            let mut a = pool.v4[self.base];
            if let Some(b) = self.flip {
                a ^= 1u32 << (31 - b);
            }
            IpNet::new_assert(Ipv4Addr::from(a).into(), self.len)
        };
        if self.dirty { net } else { net.trunc() }
    }
}

/// Addresses worth probing around a prefix: its first and last address, and the addresses one
/// bit outside it on either side of the prefix boundary.
fn probes_for(net: IpNet) -> Vec<IpAddr> {
    let mut out = vec![net.addr(), net.network(), net.broadcast()];
    let len = net.prefix_len();
    match net {
        IpNet::V4(n) => {
            let a = u32::from(n.network());
            for bit in [len.saturating_sub(1), len, len + 1] {
                if bit < 32 {
                    out.push(Ipv4Addr::from(a ^ (1 << (31 - bit))).into());
                }
            }
        }
        IpNet::V6(n) => {
            let a = u128::from(n.network());
            for bit in [len.saturating_sub(1), len, len + 1] {
                if bit < 128 {
                    out.push(Ipv6Addr::from(a ^ (1 << (127 - bit))).into());
                }
            }
        }
    }
    out
}

fn query_prefixes_for(net: IpNet) -> Vec<IpNet> {
    let max = net.max_prefix_len();
    let len = net.prefix_len();
    let mut out = vec![net, net.trunc()];
    for l in [0, len.saturating_sub(1), len + 1, max] {
        if l <= max {
            out.push(IpNet::new_assert(net.addr(), l));
        }
    }
    out
}

fn check(table: &Table<u32>, reference: &Reference, pool: &Pool, keys: &[Key]) {
    assert_eq!(reference.routes.len(), table.size(), "size");
    assert_eq!(reference.size_family(true), table.size4(), "size4");
    assert_eq!(reference.size_family(false), table.size6(), "size6");

    // Probe each distinct input once. Dirty (host bits set) and masked forms stay distinct, so
    // canonicalization is still exercised.
    let mut nets = keys.iter().map(|k| k.resolve(pool)).collect::<Vec<_>>();
    nets.extend(reference.routes.keys().copied());
    nets.sort_unstable();
    nets.dedup();

    for &net in &nets {
        for ip in probes_for(net) {
            let want = reference.lookup(ip);
            assert_eq!(want, table.lookup(ip).copied(), "lookup({ip})");
            assert_eq!(want.is_some(), table.contains(ip), "contains({ip})");
            let want_all = reference
                .covering(ip)
                .into_iter()
                .map(|(_, v)| v)
                .collect::<Vec<_>>();
            assert_eq!(
                want_all,
                table.lookup_all(ip).copied().collect::<Vec<_>>(),
                "lookup_all({ip})"
            );
        }

        for q in query_prefixes_for(net) {
            assert_eq!(
                reference.routes.get(&q.trunc()).copied(),
                table.lookup_prefix_exact(q).copied(),
                "lookup_prefix_exact({q})"
            );
            let want = reference.lookup_prefix_lpm(q);
            assert_eq!(
                want.map(|(_, v)| v),
                table.lookup_prefix(q).copied(),
                "lookup_prefix({q})"
            );
            assert_eq!(
                want,
                table.lookup_prefix_lpm(q).map(|(p, v)| (p, *v)),
                "lookup_prefix_lpm({q})"
            );
        }
    }
}

fn run(pool: &Pool, ops: &[Op]) {
    let mut table = Table::<u32>::default();
    let mut reference = Reference::default();
    let mut keys = Vec::new();

    for op in ops {
        match *op {
            Op::Insert(k, v) => {
                let p = k.resolve(pool);
                keys.push(k);
                assert_eq!(reference.insert(p, v), table.insert(p, v), "insert({p})");
            }
            Op::Remove(k) => {
                let p = k.resolve(pool);
                keys.push(k);
                assert_eq!(reference.remove(p), table.remove(p), "remove({p})");
            }
            Op::ModifyInsert(k, v) => {
                let p = k.resolve(pool);
                keys.push(k);
                let want_seen = reference.routes.get(&p.trunc()).copied();
                let mut seen = None;
                let got = table.modify(p, |old| {
                    seen = old.map(|v| *v);
                    RouteModification::Insert(v)
                });
                assert_eq!(want_seen, seen, "modify-insert({p}) saw");
                assert_eq!(reference.insert(p, v), got, "modify-insert({p})");
            }
            Op::ModifyRemove(k) => {
                let p = k.resolve(pool);
                keys.push(k);
                let got = table.modify(p, |_| RouteModification::Remove);
                assert_eq!(reference.remove(p), got, "modify-remove({p})");
            }
            Op::ModifyBump(k) => {
                let p = k.resolve(pool);
                keys.push(k);
                let got = table.modify(p, |old| {
                    if let Some(v) = old {
                        *v = v.wrapping_add(1);
                    }
                    RouteModification::Noop
                });
                if let Some(v) = reference.routes.get_mut(&p.trunc()) {
                    *v = v.wrapping_add(1);
                }
                assert_eq!(None, got, "modify-noop({p})");
            }
            Op::Clear => {
                table.clear();
                reference.routes.clear();
            }
        }
        check(&table, &reference, pool, &keys);
    }

    // Draining every route leaves an empty table that answers nothing.
    let stored = reference.routes.keys().copied().collect::<Vec<_>>();
    for p in stored {
        assert_eq!(reference.remove(p), table.remove(p), "drain remove({p})");
    }
    assert_eq!(0, table.size());
    check(&table, &reference, pool, &keys);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn table_matches_naive_reference(
        pool in any_pool(),
        ops in proptest::collection::vec(any_op(), 1..48),
    ) {
        run(&pool, &ops);
    }
}

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// Fixed cases at the edges the generators aim for, kept as plain tests so a regression names the
/// exact shape.
#[test]
fn edges_default_routes_and_host_routes() {
    let mut t = Table::<u32>::default();
    t.insert(net("0.0.0.0/0"), 1);
    t.insert(net("::/0"), 2);
    t.insert(net("10.0.0.1/32"), 3);
    t.insert(net("2001:db8::1/128"), 4);

    // No cross-family match through a default route.
    assert_eq!(Some(&1), t.lookup(ip("10.0.0.2")));
    assert_eq!(Some(&2), t.lookup(ip("2001:db8::2")));
    assert_eq!(Some(&3), t.lookup(ip("10.0.0.1")));
    assert_eq!(Some(&4), t.lookup(ip("2001:db8::1")));
    assert_eq!(Some(&2), t.lookup(ip("::ffff:10.0.0.1")));

    assert_eq!(Some(1), t.remove(net("0.0.0.0/0")));
    assert_eq!(None, t.lookup(ip("10.0.0.2")));
    assert_eq!(Some(&2), t.lookup(ip("2001:db8::2")));
}

/// A route reported by an LPM lookup is the stored, masked prefix, wherever in the trie it lives
/// (gaissmai/bart `LookupPrefixLPM` returns `ip.Prefix(bits)`, which masks).
#[test]
fn lpm_reports_masked_prefix_for_fringe_and_stride_routes() {
    let mut t = Table::<u32>::default();
    // Two /16s under one /8 octet: the second insert turns the first leaf into a fringe.
    t.insert(net("1.2.0.0/16"), 1);
    t.insert(net("1.3.0.0/16"), 2);
    // A /12 stored as a prefix inside the depth-1 node.
    t.insert(net("1.16.0.0/12"), 3);
    t.insert(net("1.17.0.0/16"), 4);

    assert_eq!(
        Some((net("1.2.0.0/16"), 1)),
        t.lookup_prefix_lpm(net("1.2.12.143/32"))
            .map(|(p, v)| (p, *v))
    );
    assert_eq!(
        Some((net("1.16.0.0/12"), 3)),
        t.lookup_prefix_lpm(net("1.18.1.1/32"))
            .map(|(p, v)| (p, *v))
    );
}

/// An exact lookup canonicalises its argument the same way insert and remove do.
#[test]
fn exact_lookup_masks_host_bits() {
    // A lone route is stored path-compressed as a leaf holding the masked prefix.
    let mut t = Table::<u32>::default();
    t.insert(net("10.1.2.3/12"), 7);
    assert_eq!(Some(&7), t.lookup_prefix_exact(net("10.0.0.0/12")));
    assert_eq!(Some(&7), t.lookup_prefix_exact(net("10.9.9.9/12")));
    assert_eq!(None, t.lookup_prefix_exact(net("10.9.9.9/13")));

    // The same in a stride node and as a fringe.
    t.insert(net("10.1.0.0/16"), 8);
    t.insert(net("10.2.0.0/16"), 9);
    assert_eq!(Some(&7), t.lookup_prefix_exact(net("10.9.9.9/12")));
    assert_eq!(Some(&8), t.lookup_prefix_exact(net("10.1.200.1/16")));
    assert_eq!(Some(7), t.remove(net("10.15.0.0/12")));
}

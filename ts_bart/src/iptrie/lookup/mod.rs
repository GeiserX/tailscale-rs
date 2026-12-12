use core::net::IpAddr;

use crate::{
    BaseIndex, PrefixReadOps, iptrie,
    iptrie::util,
    node::{Child, StrideOps},
};

mod iter;

pub use iter::LookupIter;

/// Lookup the route entry for `prefix` exactly (supernets do not match).
pub fn lookup_prefix_exact<N>(mut node: &N, prefix: ipnet::IpNet) -> Option<&N::T>
where
    N: StrideOps,
{
    // Canonicalise like insert and remove do (gaissmai/bart `Get` masks its argument): a leaf
    // stores the masked prefix, so an unmasked query would never compare equal to it.
    let prefix = prefix.trunc();
    let (last_octet_plus_one, last_bits) = util::stride_count_and_overflow(&prefix);

    for (depth, &octet) in util::ip_octets(&prefix.addr()).iter().enumerate() {
        if depth == last_octet_plus_one {
            return node.get_prefix_exact(BaseIndex::from_prefix(octet, last_bits));
        }

        match node.get_child(octet)? {
            Child::Path(child) => {
                node = child;
                continue;
            }
            Child::Leaf {
                prefix: leaf_prefix,
                value,
            } => {
                if prefix == leaf_prefix {
                    return Some(value);
                }
            }
            Child::Fringe(val) => {
                if util::is_fringe(depth, &prefix) {
                    return Some(val);
                }
            }
        }

        return None;
    }

    unreachable!()
}

/// Lookup the route entry (if any) that covers `addr`.
pub fn lookup_address<N>(mut node: &N, addr: IpAddr) -> Option<&N::T>
where
    N: StrideOps,
{
    // PERF(npry): semantically, this function is just `lookup_address_all(node, addr).next()`.
    // However, writing it like that compromises the benchmarks for this function by 30-40%.
    // Hunch on the cause is the direct returns from the Child::Leaf and Child::Fringe cases, as
    // compared to setting the child field on the iterator and having to check it on the first call
    // to `next`.

    let mut stack =
        heapless::Vec::<(&dyn PrefixReadOps<T = N::T>, u8), { iptrie::MAX_DEPTH }>::new();

    for &octet in util::ip_octets(&addr) {
        stack.push((node, octet)).ok().unwrap();

        let Some(child) = node.get_child(octet) else {
            break;
        };

        match child {
            Child::Path(n) => node = n,
            Child::Fringe(val) => return Some(val),
            Child::Leaf { prefix, value } => {
                if prefix.contains(&addr) {
                    return Some(value);
                }

                break;
            }
        }
    }

    let mut pfx_iter_state = None;
    iter::walk_stack(&mut stack, &mut pfx_iter_state)
}

/// Lookup all route entries (if any) that cover `addr`.
///
/// The iterator yields items in reverse prefix length order (most-specific to
/// least-specific).
///
/// # Examples
///
/// ```rust
/// # use ts_bart::{BaseIndex, PrefixOps, PrefixReadOps, PrefixOpsExt, StrideOpsExt};
/// let node = ts_bart::DefaultNode::EMPTY
///     .with_prefix(BaseIndex::from_prefix(0, 0), 3)
///     .with_prefix(BaseIndex::from_pfx_7(123), 2)
///     .with_child(123, ts_bart::DefaultNode::EMPTY.with_prefix(BaseIndex::from_prefix(4, 6), 1).into_child());
///
/// let matches = ts_bart::iptrie::lookup_address_all(&node, "123.4.0.0".parse().unwrap());
/// assert_eq!(vec![1, 2, 3], matches.copied().collect::<Vec<_>>());
/// ```
pub fn lookup_address_all<N>(mut node: &N, addr: IpAddr) -> LookupIter<'_, N::T>
where
    N: StrideOps,
{
    let mut iter = LookupIter::default();

    for &octet in util::ip_octets(&addr) {
        iter.stack.push((node, octet)).ok().unwrap();

        let Some(child) = node.get_child(octet) else {
            break;
        };

        match child {
            Child::Path(n) => node = n,
            Child::Fringe(val) => {
                iter.value = Some(val);
                break;
            }
            Child::Leaf { prefix, value } => {
                if prefix.contains(&addr) {
                    iter.value = Some(value);
                }
                break;
            }
        }
    }

    iter
}

/// Lookup the route that best matches `prefix`.
pub fn lookup_prefix_lpm<N>(mut node: &N, prefix: ipnet::IpNet) -> Option<(ipnet::IpNet, &N::T)>
where
    N: StrideOps,
{
    // PERF(npry): bart-go also has a flag as an argument to this function that
    // selects whether to return the matched prefix or not. I took that out as
    // the result of benchmarking: returning Option<Option<IpNet>, &T>, which
    // would be the natural Rust-y way to express the return type, impedes NRVO
    // -- the benchmark for the return-lpm variant ends up spending most of its
    // time in a stack-to-stack copy of the resulting prefix because the
    // inner Option<IpNet> can't be assigned into the resulting IpNet.
    // Unconditionally returning the matched prefix actually saves about ~15%
    // for the lpm-return case, and doesn't meaningfully affect timing for the
    // non-lpm-return case.

    let prefix = prefix.trunc();
    let mut stack = heapless::Vec::<(&N, u8, usize), { iptrie::MAX_DEPTH }>::new();

    let (last_octet_plus_one, last_bits) = util::stride_count_and_overflow(&prefix);

    for (depth, &octet) in util::ip_octets(&prefix.addr()).iter().enumerate() {
        if depth > last_octet_plus_one {
            break;
        }

        stack.push((node, octet, depth)).ok().unwrap();

        let Some(child) = node.get_child(octet) else {
            break;
        };

        match child {
            Child::Path(n) => node = n,
            Child::Leaf {
                prefix: leaf_prefix,
                value,
            } => {
                // The match arm binding `leaf_prefix` is the stored leaf's route; `prefix` is the
                // query. A path-compressed leaf is the LPM only when it actually covers the query: it
                // must be no more specific than the query (`leaf_prefix.len <= prefix.len`) AND
                // contain the query address. A leaf more specific than the query, or one that doesn't
                // contain it, is not a match — fall through to the ancestor stack-walk below (which
                // finds the longest covering prefix among the strided ancestors). This mirrors the
                // `Child::Fringe` arm just below, which likewise skips a fringe more specific than the
                // query. (Previously this binding shadowed `prefix`, making the comparison `leaf vs
                // leaf` — always a no-op — so any leaf reached in descent was returned unconditionally,
                // even when more specific than or not covering the query.)
                if leaf_prefix.prefix_len() > prefix.prefix_len()
                    || !leaf_prefix.contains(&prefix.addr())
                {
                    break;
                }

                return Some((leaf_prefix, value));
            }
            Child::Fringe(val) => {
                let fringe_prefix_len = (depth + 1) << 3;
                if fringe_prefix_len > prefix.prefix_len() as usize {
                    break;
                }

                // Masked like every reported LPM prefix (gaissmai/bart `LookupPrefixLPM` returns
                // `ip.Prefix(bits)`): the query's host bits below the route's length are not
                // part of the route.
                let fringe_prefix =
                    ipnet::IpNet::new_assert(prefix.addr(), fringe_prefix_len as _).trunc();
                return Some((fringe_prefix, val));
            }
        }
    }

    while let Some((node, octet, depth)) = stack.pop() {
        if node.prefix_count() == 0 {
            continue;
        }

        let idx = if depth == last_octet_plus_one {
            BaseIndex::from_prefix(octet, last_bits)
        } else {
            BaseIndex::from_pfx_7(octet)
        };

        let Some((top, val)) = node.lookup_index(idx) else {
            continue;
        };

        let lpm_prefix = ipnet::IpNet::new_assert(prefix.addr(), top.prefix_bits(depth)).trunc();
        return Some((lpm_prefix, val));
    }

    None
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::DefaultNode;

    #[test]
    fn lookup() {
        let mut node = DefaultNode::EMPTY;

        iptrie::insert(&mut node, crate::pfx!("0.0.0.0/0"), 2);

        let matches = lookup_address_all(&node, "1.2.3.4".parse().unwrap());
        assert_eq!(
            alloc::vec![2],
            matches.copied().collect::<alloc::vec::Vec<_>>()
        );

        iptrie::insert(&mut node, crate::pfx!("127.0.0.0/16"), 1);

        let matches = lookup_address_all(&node, "127.0.1.2".parse().unwrap());
        assert_eq!(
            alloc::vec![1, 2],
            matches.copied().collect::<alloc::vec::Vec<_>>()
        );
    }

    /// A path-compressed leaf MORE SPECIFIC than the query prefix must NOT be returned as the LPM:
    /// the query `10.20.0.0/16` is not covered by the stored `10.20.30.0/24`, so the lookup must
    /// yield `None`. This is the case the prior shadowing bug got wrong — it returned the first leaf
    /// reached in descent unconditionally (the self-comparison `leaf > leaf` never broke), so it
    /// would have answered `Some((10.20.30.0/24, _))` here.
    #[test]
    fn lpm_does_not_return_a_more_specific_leaf() {
        let mut node = DefaultNode::EMPTY;
        // A single multi-stride insert into an empty trie path-compresses into a `Child::Leaf` at the
        // root's child for the first octet, so the descent reaches it directly.
        iptrie::insert(&mut node, crate::pfx!("10.20.30.0/24"), 24u32);

        assert_eq!(None, lookup_prefix_lpm(&node, crate::pfx!("10.20.0.0/16")));
    }

    /// The positive direction (and the documented `lookup_prefix_lpm` contract): a leaf
    /// LESS-specific than the query DOES cover it and is the LPM. A `/24` query against a stored
    /// `/16` returns the `/16`; and an exact `/16` query against the stored `/16` returns it too
    /// (equal length, contains its own address). Both pass before and after the fix — they pin the
    /// behavior the fix must preserve while it removes the false positive above.
    #[test]
    fn lpm_returns_a_covering_less_specific_or_equal_leaf() {
        let mut node = DefaultNode::EMPTY;
        iptrie::insert(&mut node, crate::pfx!("10.20.0.0/16"), 16u32);

        assert_eq!(
            Some((crate::pfx!("10.20.0.0/16"), &16u32)),
            lookup_prefix_lpm(&node, crate::pfx!("10.20.30.0/24")),
            "a less-specific leaf must cover a more-specific query"
        );
        assert_eq!(
            Some((crate::pfx!("10.20.0.0/16"), &16u32)),
            lookup_prefix_lpm(&node, crate::pfx!("10.20.0.0/16")),
            "an equal-length leaf containing the query address is the LPM"
        );
    }
}

#![doc = include_str!("../README.md")]
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate std;

use alloc::{collections::BTreeMap, string::String};
use core::net::IpAddr;

#[cfg(feature = "checking-filter")]
mod checking_filter;
pub mod filter;
mod ip_proto;
mod l4;
mod rule;
mod state;

#[cfg(feature = "checking-filter")]
pub use checking_filter::CheckingFilter;
#[doc(inline)]
pub use filter::{Filter, FilterAndStorage, FilterExt, FilterStorage, FilterStorageExt};
#[doc(inline)]
pub use ip_proto::IpProto;
#[doc(inline)]
pub use l4::L4Header;
#[doc(inline)]
pub use rule::{DstMatch, Rule, Ruleset, SrcMatch, permits_unlocked_nodes};
#[doc(inline)]
pub use state::apply_update;

use crate::filter::CapIter;

/// The name of the default ruleset, i.e. the key the filter in
/// `MapResponse::packet_filter` should use.
pub const DEFAULT_RULESET_NAME: &str = "base";

/// The special ruleset name that clears the packet filter state if it's present
/// with a `null` value.
pub const CLEAR_MAP_KEY: &str = "*";

/// Metadata about an IP packet.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct PacketInfo {
    /// The address of the sender of the packet.
    pub src: IpAddr,
    /// The address of the receiver of the packet.
    pub dst: IpAddr,
    /// The IP protocol number.
    pub ip_proto: IpProto,
    /// The port number.
    pub port: u16,
    /// The L4 header bytes beyond the four-tuple — Go `packet.Parsed`'s `TCPFlags` and the ICMP
    /// type/code. No [`Rule`] reads these; they exist for the reply carve-outs Go's
    /// `wgengine/filter` `runIn4`/`runIn6` apply *ahead* of any rule, which the caller runs through
    /// [`Self::is_tcp_non_syn`], [`Self::is_icmp_echo_response`] and [`Self::is_icmp_error`].
    ///
    /// [`L4Header::Unknown`] — the [`Default`] — means "not decoded", and every one of those three
    /// predicates answers `false` for it, so a caller that cannot decode an L4 header gets the
    /// ordinary rule match and never a carve-out.
    pub l4: L4Header,
}

impl PacketInfo {
    /// Whether this is the inbound TCP segment Go's `runIn4`/`runIn6` accept before consulting any
    /// rule: a TCP segment that is **not** a SYN.
    ///
    /// ```text
    /// case ipproto.TCP:
    ///     // For TCP, we want to allow *outgoing* connections, which means we want to
    ///     // allow return packets on those connections. To make this restriction work,
    ///     // we need to allow non-SYN packets (continuation of an existing session) to
    ///     // arrive. This should be okay since a new incoming session can't be initiated
    ///     // without first sending a SYN.
    ///     if !q.IsTCPSyn() {
    ///         return Accept, "tcp non-syn"
    ///     }
    /// ```
    ///
    /// Go's `Parsed.IsTCPSyn` is `(q.TCPFlags & TCPSynAck) == TCPSyn` — SYN set *and* ACK clear —
    /// so the SYN-ACK answering this node's own outbound connection is a "non-SYN" and is admitted,
    /// which is the whole point of the carve-out.
    ///
    /// This is deliberately **not** the negation of a `is_tcp_syn`. Go reaches the TCP arm only
    /// after `decode4`/`decode6` has parsed the flags byte (a TCP header too short to hold it is
    /// demoted to `ipproto.Unknown` and dropped), so its zero-valued `TCPFlags` never reaches
    /// `IsTCPSyn`. Here a caller may legitimately not have decoded the header, and answering "not a
    /// SYN" for a packet whose flags were never read would turn the carve-out into an open door.
    /// So the carve-out demands a decoded [`L4Header::Tcp`], and the protocol number to agree with
    /// it — an IPv6 packet whose base header names an extension header carries protocol 43 or 60 to
    /// the filter even when a TCP header sits further down its chain, and must not be admitted as
    /// TCP.
    pub fn is_tcp_non_syn(&self) -> bool {
        match self.l4 {
            L4Header::Tcp { flags } => {
                self.ip_proto == IpProto::TCP && (flags & l4::TCP_SYN_ACK) != l4::TCP_SYN
            }
            _ => false,
        }
    }

    /// Whether this packet is ICMP of its own address family: ICMPv4 on IPv4, ICMPv6 on IPv6.
    ///
    /// Only those reach Go's ICMP arms (`case ipproto.ICMPv4` in `runIn4`, `case ipproto.ICMPv6`
    /// in `runIn6`, wgengine/filter/filter.go:511 and :573) and so its IPs-only rule match. The
    /// other family's ICMP number is an ordinary portless protocol there, falling through to the
    /// `default` arm.
    pub fn is_family_icmp(&self) -> bool {
        match self.dst {
            IpAddr::V4(_) => self.ip_proto == IpProto::ICMP,
            IpAddr::V6(_) => self.ip_proto == IpProto::ICMPV6,
        }
    }

    /// Go `packet.Parsed.IsEchoResponse`: an ICMPv4 Echo Reply or an ICMPv6 Echo Reply, in either
    /// case with a zero code. Together with [`Self::is_icmp_error`] this is the `q.IsEchoResponse()
    /// || q.IsError()` that opens Go's `case ipproto.ICMPv4` / `case ipproto.ICMPv6` arm with
    /// `return Accept, "icmp response ok"`.
    ///
    /// The reply to a ping this node sent arrives with no ACL rule naming it, so without this the
    /// ping simply times out under any policy that does not grant the peer inbound access back.
    pub fn is_icmp_echo_response(&self) -> bool {
        let L4Header::Icmp {
            icmp_type,
            icmp_code,
        } = self.l4
        else {
            return false;
        };
        icmp_code == l4::ICMP_NO_CODE
            && match self.ip_proto {
                IpProto::ICMP => icmp_type == l4::ICMP4_ECHO_REPLY,
                IpProto::ICMPV6 => icmp_type == l4::ICMP6_ECHO_REPLY,
                _ => false,
            }
    }

    /// Go `packet.Parsed.IsError`: an ICMP *error* message — the Destination Unreachable / Time
    /// Exceeded / Parameter Problem class, plus Packet Too Big on ICMPv6. Unlike an echo response
    /// the code is not tested, exactly as upstream does not test it: an error's code is what says
    /// *which* error it is.
    ///
    /// Path MTU discovery depends on this one: the Packet Too Big that shrinks a connection's MTU
    /// is unsolicited as far as any ACL is concerned.
    pub fn is_icmp_error(&self) -> bool {
        let L4Header::Icmp { icmp_type, .. } = self.l4 else {
            return false;
        };
        match self.ip_proto {
            IpProto::ICMP => matches!(
                icmp_type,
                l4::ICMP4_UNREACHABLE | l4::ICMP4_TIME_EXCEEDED | l4::ICMP4_PARAM_PROBLEM
            ),
            IpProto::ICMPV6 => matches!(
                icmp_type,
                l4::ICMP6_UNREACHABLE
                    | l4::ICMP6_PACKET_TOO_BIG
                    | l4::ICMP6_TIME_EXCEEDED
                    | l4::ICMP6_PARAM_PROBLEM
            ),
            _ => false,
        }
    }
}

/// Trivial filter that drops all traffic.
///
/// Can be used as an initial filter before the actual filter has been downloaded from
/// control.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct DropAllFilter;

impl Filter for DropAllFilter {
    fn match_for(&self, info: &PacketInfo, caps: CapIter) -> Option<&str> {
        tracing::trace!(?info, caps = ?caps.into_iter().collect::<alloc::vec::Vec<_>>(), "drop all: drop!");

        None
    }
}

/// The **shields-up** filter (`block_incoming`, Go `filter.NewShieldsUpFilter`,
/// `wgengine/filter/filter.go:208-216`): it refuses every packet that it is asked about, whatever its
/// destination. So no peer opens a connection to this node, to a subnet that the node routes, or to
/// the internet through it.
///
/// Answers to what this node opened never get here. `ts_dataplane` lets them in first, as Go's
/// `runIn4`/`runIn6` do: a TCP segment that is not a SYN, an ICMP echo response or error, and a
/// datagram of a flow that the node started.
#[derive(Debug, Clone)]
pub struct ShieldsUpFilter<F> {
    /// The filter that shields up takes the place of. It is never asked.
    pub inner: F,
    /// Not used: the destination does not matter.
    pub self_addrs: alloc::vec::Vec<IpAddr>,
}

impl<F: Filter> Filter for ShieldsUpFilter<F> {
    fn match_for(&self, info: &PacketInfo, _caps: CapIter) -> Option<&str> {
        tracing::trace!(?info, "shields-up: drop");
        None
    }

    /// Go `filter.Filter.ShieldsUp`. This *is* the shields-up filter, so a packet it denies was
    /// denied because shields are up — which is the reason a TSMP rejected-connection message must
    /// carry back to the peer.
    fn shields_up(&self) -> bool {
        true
    }
}

/// Alias representing a map from single-IP node address to the non-empty node capabilities held by
/// that node (Go `nodeBackend.nodeByAddr` + `Node.CapMap`, `ipn/ipnlocal/node_backend.go:749-771`,
/// `ipn/ipnlocal/local.go:9644-9660`).
pub type NodeCapTable = hashbrown::HashMap<IpAddr, alloc::sync::Arc<[String]>>;

/// A [`Filter`] wrapper that resolves each packet's source IP to the node capabilities held by
/// that node (Go `LocalBackend.srcIPHasCapForFilter`, `ipn/ipnlocal/local.go:9644-9660`),
/// chaining them onto any caller-supplied capabilities before delegating to `inner`.
///
/// Embedding the source-IP capability table inside the filter mirrors Go's
/// `filter.New(packetFilter, b.srcIPHasCapForFilter, ...)` (`ipn/ipnlocal/local.go:3724`): every
/// consumer of the published filter (the inbound dataplane and the peerAPI DoH gate) evaluates
/// `cap:`-sourced ACL rules against the same node capabilities without threading peer state
/// through each call site.
///
/// Empty capability names are never yielded, matching Go's explicit `if cap == "" { return false }`
/// guard (`ipn/ipnlocal/local.go:9645-9649`).
#[derive(Debug, Clone)]
pub struct NodeCapsFilter<F> {
    /// The underlying filter consulted with the resolved node capabilities.
    pub inner: F,
    /// Map from single-IP node address to the capabilities held by that node.
    /// `UnsignedPeerAPIOnly` peers must be omitted by the builder.
    pub src_caps: alloc::sync::Arc<NodeCapTable>,
}

impl<F> NodeCapsFilter<F> {
    /// Wrap `inner` so every lookup resolves `info.src` against `src_caps`.
    pub fn new(inner: F, src_caps: alloc::sync::Arc<NodeCapTable>) -> Self {
        Self { inner, src_caps }
    }
}

impl<F: Filter> Filter for NodeCapsFilter<F> {
    fn match_for(&self, info: &PacketInfo, caps: CapIter) -> Option<&str> {
        let extra = self
            .src_caps
            .get(&info.src)
            .map(alloc::sync::Arc::as_ref)
            .unwrap_or(&[]);
        let mut combined = core::iter::from_fn(|| caps.next())
            .chain(extra.iter().map(String::as_str))
            .filter(|c| !c.is_empty());
        self.inner.match_for(info, &mut combined)
    }

    fn matches(&self, info: &PacketInfo, caps: CapIter) -> bool {
        let extra = self
            .src_caps
            .get(&info.src)
            .map(alloc::sync::Arc::as_ref)
            .unwrap_or(&[]);
        let mut combined = core::iter::from_fn(|| caps.next())
            .chain(extra.iter().map(String::as_str))
            .filter(|c| !c.is_empty());
        self.inner.matches(info, &mut combined)
    }

    fn shields_up(&self) -> bool {
        self.inner.shields_up()
    }
}

/// Alias representing a BTreeMap-based filter.
pub type BTreeFilter = BTreeMap<String, Ruleset>;

/// Alias representing a [`hashbrown::HashMap`]-based filter.
pub type HashbrownFilter = hashbrown::HashMap<String, Ruleset>;

/// Alias representing a [`HashMap`][std::collections::HashMap]-based filter.
#[cfg(feature = "std")]
pub type HashMapFilter = std::collections::HashMap<String, Ruleset>;

static_assertions::assert_impl_all!(BTreeFilter: Filter, FilterStorage);
static_assertions::assert_impl_all!(HashbrownFilter: Filter, FilterStorage);
#[cfg(feature = "std")]
static_assertions::assert_impl_all!(HashMapFilter: Filter, FilterStorage);

#[cfg(test)]
mod reply_tests {
    use super::*;

    fn info(ip_proto: IpProto, l4: L4Header) -> PacketInfo {
        PacketInfo {
            src: "100.64.0.9".parse().unwrap(),
            dst: "100.64.0.1".parse().unwrap(),
            ip_proto,
            port: 41234,
            l4,
        }
    }

    /// Go `Parsed.IsTCPSyn` is `(q.TCPFlags & TCPSynAck) == TCPSyn`, so "not a SYN" covers the
    /// SYN-ACK that answers an outbound connection, every mid-session segment, and — because that
    /// is what the mask says — a segment with neither bit set.
    /// Go's TSMP reject guard is `q.TCPFlags & packet.TCPSyn != 0` — the SYN bit alone — which is a
    /// *different* test from `IsTCPSyn`'s "SYN set and ACK clear". A SYN-ACK satisfies this one and
    /// not that one, and both readings have to stay separate: the SYN-ACK answering our own dial is
    /// an admitted reply, but were it dropped Go would still answer it with a reject.
    #[test]
    fn tcp_syn_flag_set_masks_the_syn_bit_alone() {
        assert!(L4Header::Tcp { flags: 0x02 }.tcp_syn_flag_set(), "SYN");
        assert!(L4Header::Tcp { flags: 0x12 }.tcp_syn_flag_set(), "SYN-ACK");
        assert!(!L4Header::Tcp { flags: 0x10 }.tcp_syn_flag_set(), "ACK");
        assert!(!L4Header::Tcp { flags: 0x11 }.tcp_syn_flag_set(), "FIN-ACK");
        assert!(!L4Header::Tcp { flags: 0x04 }.tcp_syn_flag_set(), "RST");
        // An L4 header that was never decoded is not known to be a SYN, so it produces no reply.
        assert!(!L4Header::Unknown.tcp_syn_flag_set());
        assert!(
            !L4Header::Icmp {
                icmp_type: 8,
                icmp_code: 0
            }
            .tcp_syn_flag_set()
        );
    }

    #[test]
    fn is_tcp_non_syn_follows_gos_syn_ack_mask() {
        for flags in [0x12u8, 0x10, 0x11, 0x04, 0x18, 0x00] {
            assert!(
                info(IpProto::TCP, L4Header::Tcp { flags }).is_tcp_non_syn(),
                "flags {flags:#04x} is not a SYN"
            );
        }
        // SYN set, ACK clear — the one segment that opens an inbound session.
        for flags in [0x02u8, 0x03, 0x42, 0xc2] {
            assert!(
                !info(IpProto::TCP, L4Header::Tcp { flags }).is_tcp_non_syn(),
                "flags {flags:#04x} IS a SYN"
            );
        }
        // Fail-closed, both ways round: no decoded header is not "no flags set", and a decoded TCP
        // header does not make a packet TCP if the IP header said protocol 43.
        assert!(!info(IpProto::TCP, L4Header::Unknown).is_tcp_non_syn());
        assert!(!info(IpProto::new(43), L4Header::Tcp { flags: 0x10 }).is_tcp_non_syn());
        assert!(
            !info(
                IpProto::TCP,
                L4Header::Icmp {
                    icmp_type: 0,
                    icmp_code: 0
                }
            )
            .is_tcp_non_syn()
        );
    }

    /// Go `Parsed.IsEchoResponse` and `Parsed.IsError`, whose type numbers differ entirely between
    /// the two families and are read against whichever `q.IPProto` says.
    #[test]
    fn icmp_response_predicates_follow_gos_type_and_code_tests() {
        let icmp = |ip_proto, icmp_type, icmp_code| {
            info(
                ip_proto,
                L4Header::Icmp {
                    icmp_type,
                    icmp_code,
                },
            )
        };

        assert!(icmp(IpProto::ICMP, 0x00, 0).is_icmp_echo_response());
        assert!(icmp(IpProto::ICMPV6, 129, 0).is_icmp_echo_response());
        // The code is part of the test for an echo response, and only for an echo response.
        assert!(!icmp(IpProto::ICMP, 0x00, 1).is_icmp_echo_response());
        assert!(icmp(IpProto::ICMP, 0x03, 1).is_icmp_error());
        // Each family's numbers are read only against its own protocol: ICMPv4 type 3 is
        // Unreachable, ICMPv6 type 3 is Time Exceeded, and ICMPv6 129 is nothing at all on v4.
        assert!(icmp(IpProto::ICMPV6, 3, 0).is_icmp_error());
        assert!(!icmp(IpProto::ICMP, 129, 0).is_icmp_echo_response());
        assert!(!icmp(IpProto::ICMPV6, 0x00, 0).is_icmp_echo_response());
        assert!(!icmp(IpProto::ICMPV6, 0x0b, 0).is_icmp_error());
        // An echo request is neither, on either family — it is how an inbound session starts.
        assert!(!icmp(IpProto::ICMP, 0x08, 0).is_icmp_echo_response());
        assert!(!icmp(IpProto::ICMP, 0x08, 0).is_icmp_error());
        assert!(!icmp(IpProto::ICMPV6, 128, 0).is_icmp_echo_response());
        assert!(!icmp(IpProto::ICMPV6, 128, 0).is_icmp_error());
        // Fail-closed: an undecoded header is no response, and a TCP packet is never one however
        // its flags byte happens to read.
        assert!(!info(IpProto::ICMP, L4Header::Unknown).is_icmp_echo_response());
        assert!(!info(IpProto::ICMP, L4Header::Unknown).is_icmp_error());
        assert!(!icmp(IpProto::TCP, 0x00, 0).is_icmp_echo_response());
        assert!(!info(IpProto::ICMP, L4Header::Tcp { flags: 0 }).is_icmp_error());
    }
}

#[cfg(test)]
mod shields_tests {
    use super::*;

    /// An inner filter that accepts everything, so only the shields can refuse a packet.
    struct AllowAll;
    impl Filter for AllowAll {
        fn match_for(&self, _info: &PacketInfo, _caps: CapIter) -> Option<&str> {
            Some("allow-all")
        }
    }

    fn pkt(dst: &str) -> PacketInfo {
        PacketInfo {
            src: "100.64.0.9".parse().unwrap(),
            dst: dst.parse().unwrap(),
            ip_proto: IpProto::TCP,
            port: 22,
            l4: L4Header::Unknown,
        }
    }

    /// The node's own address, a subnet behind it and the internet, also when the filter knows no
    /// address of the node.
    #[test]
    fn shields_up_refuses_every_destination() {
        for self_addrs in [alloc::vec!["100.64.0.1".parse().unwrap()], alloc::vec![]] {
            let f = ShieldsUpFilter {
                inner: AllowAll,
                self_addrs,
            };
            for dst in ["100.64.0.1", "10.0.0.5", "203.0.113.1", "2001:db8::1"] {
                let got = f.match_for(&pkt(dst), &mut core::iter::empty());
                assert_eq!(got, None, "{dst}");
            }
        }
    }

    /// Go `filter.Filter.ShieldsUp`: only the shields-up wrapper answers `true`. A caller that drops a packet
    /// reads this to decide which reason a TSMP rejected-connection message carries, so a plain
    /// ruleset answering anything but `false` would mislabel every ACL deny as a shields-up deny.
    #[test]
    fn only_the_shields_up_wrapper_reports_shields_up() {
        assert!(
            ShieldsUpFilter {
                inner: AllowAll,
                self_addrs: alloc::vec![],
            }
            .shields_up()
        );
        assert!(!AllowAll.shields_up());
        assert!(!DropAllFilter.shields_up());
        assert!(!BTreeFilter::new().shields_up());
    }
}

#[cfg(test)]
mod node_caps_tests {
    use alloc::{sync::Arc, vec};

    use super::*;

    fn cap_rule(cap: &str) -> Rule {
        Rule {
            src: SrcMatch {
                pfxs: vec![],
                caps: vec![cap.into()],
            },
            protos: vec![IpProto::TCP],
            dst: vec![DstMatch {
                ports: 22..=22,
                ips: vec!["100.64.0.1/32".parse().unwrap()],
            }],
        }
    }

    fn pkt(src: &str) -> PacketInfo {
        PacketInfo {
            src: src.parse().unwrap(),
            dst: "100.64.0.1".parse().unwrap(),
            ip_proto: IpProto::TCP,
            port: 22,
            l4: L4Header::Unknown,
        }
    }

    #[test]
    fn resolves_source_ip_caps_and_denies_unknown_sources() {
        let mut inner = HashbrownFilter::new();
        inner.insert("base".into(), vec![cap_rule("tailscale.com/cap/ssh")]);

        let mut table = NodeCapTable::new();
        table.insert(
            "100.64.0.2".parse().unwrap(),
            Arc::from([String::from("tailscale.com/cap/ssh")]),
        );

        let filter = NodeCapsFilter::new(inner, Arc::new(table));
        assert!(filter.can_access(&pkt("100.64.0.2"), []));
        assert_eq!(
            filter.match_for(&pkt("100.64.0.2"), &mut core::iter::empty()),
            Some("base")
        );
        assert!(!filter.can_access(&pkt("100.64.0.3"), []));
        assert_eq!(
            filter.match_for(&pkt("100.64.0.3"), &mut core::iter::empty()),
            None
        );
    }

    #[test]
    fn chains_caller_supplied_caps_and_drops_empty_cap_names() {
        let mut inner = HashbrownFilter::new();
        inner.insert("empty".into(), vec![cap_rule("")]);
        inner.insert("named".into(), vec![cap_rule("cap-from-caller")]);

        let mut table = NodeCapTable::new();
        table.insert("100.64.0.2".parse().unwrap(), Arc::from([String::from("")]));

        let filter = NodeCapsFilter::new(inner, Arc::new(table));
        // Go `ipn/ipnlocal/local.go:9645-9649`: an empty cap name never matches.
        assert!(!filter.can_access(&pkt("100.64.0.2"), [""]));
        assert!(filter.can_access(&pkt("100.64.0.2"), ["cap-from-caller"]));
    }

    #[test]
    fn delegates_shields_up_to_inner_filter() {
        let table = Arc::new(NodeCapTable::new());
        let plain = NodeCapsFilter::new(HashbrownFilter::new(), Arc::clone(&table));
        assert!(!plain.shields_up());

        let shielded = NodeCapsFilter::new(
            ShieldsUpFilter {
                inner: HashbrownFilter::new(),
                self_addrs: vec![],
            },
            table,
        );
        assert!(shielded.shields_up());
    }
}

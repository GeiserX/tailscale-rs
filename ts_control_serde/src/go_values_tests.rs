//! What a value that Go decodes, and this client has no exact type for, becomes.
//!
//! Which values decode at all is checked against Go's decoder in `ts_control`
//! (`map_decode_tests.rs`). These tests are about their meaning.

use alloc::{format, string::ToString, vec, vec::Vec};
use core::time::Duration;

use crate::*;

fn map(json: &str) -> MapResponse<'_> {
    serde_json::from_str(json).unwrap_or_else(|e| panic!("{json}: {e}"))
}

fn node(json: &str) -> Node<'_> {
    serde_json::from_str(json).unwrap_or_else(|e| panic!("{json}: {e}"))
}

/// Go's `ServiceProto` and `LinkType` are strings, so a name this client does not know is kept.
#[test]
fn unknown_names_are_kept() {
    let host: HostInfo<'_> = serde_json::from_str(
        r#"{"Services": [{"Proto": "peerapi5", "Port": 1}, {"Proto": "tcp", "Port": 2}],
            "NetInfo": {"LinkType": "satellite"}}"#,
    )
    .unwrap();
    let services = host.services.as_deref().unwrap();
    assert_eq!(services[0].proto, ServiceProto::Other("peerapi5".into()));
    assert_eq!(services[1].proto, ServiceProto::Tcp);
    let link = host.net_info.as_ref().unwrap().link_type.clone();
    assert_eq!(link, Some(LinkType::Other("satellite".into())));

    let sent = serde_json::to_value(&host).unwrap();
    assert_eq!(sent["Services"][0]["Proto"], "peerapi5");
    assert_eq!(sent["Services"][1]["Proto"], "tcp");
    assert_eq!(sent["NetInfo"]["LinkType"], "satellite");
}

/// Go reads a record of type `""`, `A` or `AAAA` by its value, and skips one it cannot read
/// (`ipn/ipnlocal/node_backend.go`, `dnsConfigForNetmap`). A resolver address is text to Go.
#[test]
fn one_bad_dns_entry_costs_that_entry() {
    let map = map(r#"{"DNSConfig": {
            "Resolvers": [{"Addr": "example"}, {"Addr": "1.1.1.1"}],
            "ExtraRecords": [
                {"Name": "bad", "Type": "A", "Value": "not an address"},
                {"Name": "six", "Type": "A", "Value": "fd7a::1"},
                {"Name": "low", "Type": "a", "Value": "1.2.3.4"},
                {"Name": "good", "Value": "1.2.3.4"}
            ]}}"#);
    let dns = map.dns_config.unwrap();
    let addrs: Vec<_> = dns
        .resolvers
        .iter()
        .map(|resolver| &resolver.as_ref().unwrap().addr)
        .collect();
    assert!(
        matches!(
            addrs[..],
            [DnsResolverAddr::Other(_), DnsResolverAddr::Plaintext(_)]
        ),
        "{addrs:?}"
    );
    assert!(
        matches!(
            dns.extra_records[..],
            [
                DnsRecord::Other { .. },
                DnsRecord::AAAA { .. },
                DnsRecord::Other { .. },
                DnsRecord::A { .. },
            ]
        ),
        "{:?}",
        dns.extra_records
    );
}

/// Go decodes any text as the URL of a ping, and does nothing for one it cannot answer.
#[test]
fn a_ping_without_a_url_costs_the_ping() {
    for url in [r#""""#, r#""not a url""#, "null"] {
        let map = map_with_ping(url);
        assert!(
            serde_json::from_str::<MapResponse<'_>>(&map)
                .unwrap()
                .ping_request
                .is_none()
        );
    }
    let good = map_with_ping(r#""https://control.example/ping?a=1\u0026b=2""#);
    let ping = map(&good).ping_request.unwrap();
    assert_eq!(ping.url.query(), Some("a=1&b=2"));
}

fn map_with_ping(url: &str) -> alloc::string::String {
    format!(r#"{{"PingRequest": {{"URL": {url}, "Types": "disco"}}}}"#)
}

/// An SSH rule that expires at Go's zero time has expired, and one without an expiry never does.
#[test]
fn a_zero_rule_expiry_is_an_expiry() {
    let map = map(r#"{"SSHPolicy": {"rules": [
            {"ruleExpires": "0001-01-01T00:00:00Z"}, {"ruleExpires": null}, {}, null]}}"#);
    let rules = map.ssh_policy.unwrap().rules;
    let expires: Vec<_> = rules.iter().map(|rule| rule.rule_expires).collect();
    assert_eq!(expires.len(), 3);
    assert!(expires[0].unwrap() < chrono::DateTime::UNIX_EPOCH);
    assert_eq!(expires[1..], [None, None]);
}

/// A session that must be recorded never becomes one without a recorder, whatever the recorders'
/// addresses are.
#[test]
fn a_recorder_that_cannot_be_reached_is_still_one() {
    let action: SSHAction<'_> =
        serde_json::from_str(r#"{"recorders": [null, "", "[fe80::1%eth0]:80", "1.2.3.4:80"]}"#)
            .unwrap();
    let recorders: Vec<_> = action.recorders.iter().map(ToString::to_string).collect();
    assert_eq!(
        recorders,
        ["0.0.0.0:0", "0.0.0.0:0", "[fe80::1]:80", "1.2.3.4:80"]
    );
}

/// Go's integers are 64 bits wide.
#[test]
fn numbers_past_this_clients_types_decode() {
    let n = node(r#"{"HomeDERP": 5000000000, "Cap": 70000, "DERP": "127.3.3.40:70000"}"#);
    assert_eq!(n.home_derp, None);
    assert_eq!(u16::from(n.cap), u16::MAX);
    #[allow(deprecated)]
    let legacy = n.legacy_derp_string;
    assert_eq!(legacy.map(u32::from), Some(70000));
    assert_eq!(u16::from(node(r#"{"Cap": -1}"#).cap), 1);
    #[allow(deprecated)]
    let legacy = node(r#"{"DERP": "127.3.3.40:x"}"#).legacy_derp_string;
    assert_eq!(legacy, None);

    let map = map(r#"{"DERPMap": {
            "HomeParams": {"RegionScore": {"1": 2, "2": null, "-3": 4, "5000000000": 5}},
            "Regions": {"-1": {}, "0": {}, "1": {"RegionID": -1, "Nodes": [
                {"DERPPort": 70000}, {"DERPPort": -1}, {"STUNPort": 70000}, {"STUNPort": -1}, {"STUNPort": null}, null
            ]}, "5000000000": {}}}}"#);
    let derp = map.derp_map.unwrap();
    let scores = derp.home_params.unwrap().region_score.unwrap();
    assert_eq!(scores.values().copied().collect::<Vec<_>>(), [2.0, 0.0]);
    let regions = derp.regions.unwrap();
    assert_eq!(
        regions.keys().map(|id| u32::from(*id)).collect::<Vec<_>>(),
        [1]
    );
    let region = regions.values().next().unwrap();
    // An ID that is none is the key it was sent under. A server without a valid port is left out.
    assert_eq!(u32::from(region.id), 1);
    assert_eq!(u32::from(region.nodes[0].region_id), 1);
    let stun: Vec<_> = region.nodes.iter().map(|node| node.stun_port).collect();
    assert_eq!(
        stun,
        [
            DerpStunPort::Disabled,
            DerpStunPort::Disabled,
            DerpStunPort::Port(3478)
        ]
    );
}

/// A Go address can have an IPv6 zone or be the zero address. Neither is a place to send to.
#[test]
fn addresses_this_client_cannot_hold_are_left_out() {
    let n = node(
        r#"{"Endpoints": ["", null, "[fe80::1%eth0]:1", "192.0.2.1:1"],
            "Addresses": ["", null, "100.64.0.1/32"], "AllowedIPs": null,
            "SelfNodeV6MasqAddrForThisPeer": "fe80::1%eth0"}"#,
    );
    assert_eq!(n.endpoints, vec!["192.0.2.1:1".parse().unwrap()]);
    assert_eq!(n.addresses, vec!["100.64.0.1/32".parse().unwrap()]);
    assert_eq!(n.allowed_ips, None);
    assert_eq!(n.self_node_v6_masq_addr_for_this_peer, None);
    for bad in ["fe80::1%", "1.2.3.4%eth0", "%eth0", "x"] {
        let json = format!(r#"{{"SelfNodeV6MasqAddrForThisPeer": "{bad}"}}"#);
        assert!(serde_json::from_str::<Node<'_>>(&json).is_err(), "{bad}");
    }
}

/// Go turns seconds into a `time.Duration`, which holds about 292 years. Less than nothing is
/// nothing.
#[test]
fn delays_out_of_range_decode() {
    let map = map(r#"{"ControlDialPlan": {"Candidates": [
            {"DialStartDelaySec": -2.5, "DialTimeoutSec": 1e300}, {"DialTimeoutSec": 1.5}, null]}}"#);
    let candidates = map.control_dial_plan.unwrap().candidates;
    assert_eq!(candidates.len(), 3);
    assert_eq!(candidates[0].dial_start_delay_sec, Duration::ZERO);
    assert_eq!(
        candidates[0].dial_timeout_sec,
        Duration::from_nanos(i64::MAX as u64)
    );
    assert_eq!(candidates[1].dial_timeout_sec, Duration::from_millis(1500));
}

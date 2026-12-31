//! Which resolvers count while an exit node is selected, and which network carries a query.
//!
//! 127.0.0.0/8 stands for the local network: it is the one attached subnet that every host has.

use std::task::Poll;

use futures::poll;
use kameo::actor::Spawn as _;
use netstack::{HasChannel as _, netcore::NetstackControl as _};
use tokio::net::{TcpListener, UdpSocket};
use ts_control::{ExitNodeSelector, ResolverTransport, StableNodeId};

use super::*;
use crate::{
    dns_forward_encrypted::{
        Attempt, DialTarget, EncryptedScheme, LivePlan, ScheduledUpstream, Server, UpstreamTarget,
        forward_scheduled, select_dial_transport,
    },
    env::RuntimePrefCells,
    peer_tracker::tka_tests::peer_node,
};

const LAN: &str = "127.0.0.53";

fn node(name: &str, last: u8, routes: &[&str]) -> Node {
    let v4: ipnet::Ipv4Net = format!("100.64.0.{last}/32").parse().unwrap();
    let v6: ipnet::Ipv6Net = format!("fd7a::{last}/128").parse().unwrap();
    let routes = routes.iter().map(|route| route.parse().unwrap());
    Node {
        id: last.into(),
        accepted_routes: [v4.into(), v6.into()].into_iter().chain(routes).collect(),
        tailnet_address: ts_control::TailnetAddress { ipv4: v4, ipv6: v6 },
        derp_region: Some(ts_derp::RegionId(1.try_into().unwrap())),
        ..peer_node(name, [last; 32], Vec::new())
    }
}

/// An exit node that proxies DNS, on port 8080 of its address `100.64.0.2`.
fn proxy(routes: &[&str]) -> Node {
    Node {
        peerapi_port: Some(8080),
        peerapi_dns_proxy: true,
        ..node("exit", 2, routes)
    }
}

/// A WireGuard-only exit node with its own resolver.
fn wireguard(name: &str, last: u8, resolver: &str) -> Node {
    Node {
        is_wireguard_only: true,
        exit_node_dns_resolvers: vec![udp(resolver)],
        ..node(name, last, &["0.0.0.0/0"])
    }
}

fn udp(addr: &str) -> DnsResolver {
    DnsResolver {
        transport: ResolverTransport::Udp(addr.parse().unwrap()),
        use_with_exit_node: false,
    }
}

fn https(server: &str) -> DnsResolver {
    DnsResolver {
        transport: ResolverTransport::Doh {
            url: format!("https://{server}/dns-query"),
            bootstrap_resolution: vec![],
        },
        use_with_exit_node: false,
    }
}

fn selector(name: &str) -> Option<ExitNodeSelector> {
    Some(ExitNodeSelector::StableId(StableNodeId(name.into())))
}

fn state(peers: &[Node]) -> PeerState {
    let mut db = PeerDb::default();
    for peer in peers {
        db.upsert(peer);
    }
    PeerState {
        upserts: Default::default(),
        deletions: Default::default(),
        peers: Arc::new(db),
        silent_disco: false,
        withdrawn: false,
        map: None,
        self_key: None,
    }
}

/// A map that restates at most the DNS config.
fn map(dns_config: Option<DnsConfig>) -> Arc<ts_control::StateUpdate> {
    Arc::new(ts_control::StateUpdate {
        session_handle: None,
        seq: 0,
        keep_alive: false,
        derp: None,
        node: None,
        peer_update: None,
        peer_patches: Vec::new(),
        user_profiles: Vec::new(),
        ping: None,
        packetfilter: None,
        cap_grants: None,
        pop_browser_url: None,
        dial_plan: None,
        dns_config,
        ssh_policy: None,
        tka: None,
        online_change: Default::default(),
        peer_seen_change: Default::default(),
        control_time: None,
        netmap_cache: None,
    })
}

/// A node with accepted routes and access to the local network, and `exit` selected.
struct Rig {
    env: Env,
    prefs: RuntimePrefCells,
    cfg: DnsConfig,
    tun: bool,
    views: watch::Sender<Arc<DnsView>>,
    channel: OverlayDialer,
    _stack: Box<dyn std::any::Any>,
}

impl Rig {
    fn new(exit: Option<ExitNodeSelector>, resolvers: Vec<DnsResolver>) -> Self {
        let config = ts_control::Config {
            exit_node: exit,
            exit_node_allow_lan_access: true,
            accept_routes: true,
            ..Default::default()
        };
        let (env, prefs) = Env::new_with_runtime_txs(
            ts_keys::NodeState::generate(),
            watch::channel(false).1,
            crate::env::ForwarderConfig::from_control_config(&config),
        );
        // Nobody runs this netstack, so what goes to the overlay stays there.
        let stack = netstack::piped(netstack::netcore::Config::default());
        Self {
            env,
            prefs,
            cfg: DnsConfig {
                magic_dns: true,
                resolvers,
                ..Default::default()
            },
            tun: true,
            views: watch::Sender::new(Arc::default()),
            channel: stack.0.command_channel().into(),
            _stack: Box::new(stack),
        }
    }

    /// Make the view of `peers` the current one.
    fn publish(&self, peers: &[Node]) -> Arc<DnsView> {
        let mut view = DnsView::new(&self.env, self.tun);
        view.cfg = self.cfg.clone();
        view.update(&self.env, None, Some(&state(peers)));
        self.views.send_replace(Arc::new(view));
        self.views.borrow().clone()
    }

    /// Install the packet routes of `peers`, as the dataplane reports them.
    fn install(&self, peers: &[Node]) {
        let exit = match self.env.exit_node_rx.borrow().clone() {
            Some(ExitNodeSelector::StableId(id)) => Some(id),
            _ => None,
        };
        let (overlay_out_routes, _) =
            crate::route_updater::overlay_routes(&state(peers).peers, true, exit.as_ref());
        let routes = crate::route_updater::PeerRoutesInner {
            overlay_out_routes,
            ..Default::default()
        };
        (self.env.installed_routes).send_replace(Arc::new(routes));
    }

    fn select(&self, exit: Option<ExitNodeSelector>) {
        self.prefs.exit_node.send_replace(exit);
    }

    /// Send `query` to `scheduled` as planned with `view`. A failure is an empty answer.
    async fn send(
        &self,
        view: &Arc<DnsView>,
        scheduled: &[ScheduledUpstream],
        query: &[u8],
    ) -> Vec<u8> {
        let live = LivePlan::new(view.clone(), self.views.subscribe(), query.to_vec());
        let client = ClientTransport::Udp;
        forward_scheduled(&self.channel, scheduled, &[], query, vec![], client, &live)
            .await
            .0
    }
}

fn query(name: &str) -> Vec<u8> {
    let name = ts_dns_wire::Name(name.split('.').map(Into::into).collect());
    ts_dns_wire::encode_query(0x1337, &name, &ts_dns_wire::QType::A, 1)
}

/// What the node does with a query for `name`. An answer of its own must be SERVFAIL, and reads as
/// a plan without resolvers.
fn plan(view: &DnsView, name: &str) -> (RecursivePlan, Vec<ScheduledUpstream>) {
    match decide(view, &query(name)).unwrap() {
        Decision::Forward {
            upstreams,
            scheduled,
            recursive,
            ..
        } => forward_plan_with_encrypted(view, upstreams, scheduled, recursive),
        Decision::Reply(reply) => {
            assert_eq!(response_rcode(&reply), Some(RCODE_SERVFAIL));
            nothing()
        }
    }
}

fn nothing() -> (RecursivePlan, Vec<ScheduledUpstream>) {
    (RecursivePlan::Udp(vec![]), vec![])
}

fn transports(scheduled: &[ScheduledUpstream]) -> Vec<DialTransport> {
    let encrypted = scheduled.iter().filter_map(|entry| match &entry.target {
        UpstreamTarget::Encrypted(up) => Some(&up.dial_addrs),
        UpstreamTarget::Udp(_) => None,
    });
    encrypted.flatten().map(|to| to.transport).collect()
}

async fn in_time<A, B>(ask: impl Future<Output = A>, server: impl Future<Output = B>) -> (A, B) {
    timeout(Duration::from_secs(10), async { tokio::join!(ask, server) })
        .await
        .expect("the server is asked")
}

fn untouched_tcp(listener: TcpListener) -> bool {
    let accepted = listener.into_std().unwrap().accept();
    accepted.is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
}

fn untouched_udp(socket: &UdpSocket) -> bool {
    let received = socket.try_recv_from(&mut [0; 512]);
    received.is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
}

/// Go v1.106.0 `ipn/ipnlocal/node_backend.go:1453-1486,1674-1689` drops the resolvers that are not
/// marked when the exit node proxies DNS, and asks neither for its expiry nor for its endpoint
/// (`ipn/ipnlocal/local.go:8359-8372,8400-8416`).
#[tokio::test]
async fn an_exit_node_that_proxies_dns_out_of_reach_brings_no_other_resolver_back() {
    let everywhere = &["0.0.0.0/0"][..];
    let expired = Node {
        expired: true,
        ..proxy(everywhere)
    };
    let without_port = Node {
        peerapi_port: None,
        ..proxy(&[])
    };
    let mut over_ipv6 = Node {
        peerapi_port: None,
        ..proxy(everywhere)
    };
    over_ipv6.extra.peerapi6_port = Some(8086);
    let router = node("router", 3, &["198.51.100.0/24"]);

    for resolver in [https(LAN), udp("127.0.0.53:53"), https("198.51.100.53")] {
        let mut rig = Rig::new(selector("exit"), vec![resolver.clone()]);
        rig.cfg.routes = [("corp.example".into(), vec![resolver])].into();
        for exit in [&expired, &without_port, &over_ipv6] {
            let view = rig.publish(&[exit.clone(), router.clone()]);
            for name in ["example.com", "host.corp.example"] {
                assert_eq!(plan(&view, name), nothing(), "{name} {:?}", view.cfg);
            }
        }
    }
}

/// Go takes the IPv6 PeerAPI service when the IPv4 one is missing (v1.106.0
/// `ipn/ipnlocal/peerapi.go:1146-1154`).
#[tokio::test]
async fn the_dns_proxy_is_reached_over_its_ipv6_service_when_ipv6_is_on() {
    let mut exit = Node {
        peerapi_port: None,
        ..proxy(&["0.0.0.0/0", "::/0"])
    };
    exit.extra.peerapi6_port = Some(8086);
    let mut rig = Rig::new(selector("exit"), vec![]);
    let over_ipv6 = Some("[fd7a::2]:8086");
    // The host has its tailnet IPv6 address without `enable_ipv6` in TUN mode.
    for (enable_ipv6, tailnet_ipv6, expected) in [
        (false, false, None),
        (false, true, over_ipv6),
        (true, true, over_ipv6),
    ] {
        rig.env.enable_ipv6 = enable_ipv6;
        rig.env.tailnet_ipv6 = tailnet_ipv6;
        let mut view = (*rig.publish(std::slice::from_ref(&exit))).clone();
        view.self_node = Some(node("self", 1, &[]));
        view.refresh_exit();
        let endpoint = expected.map(|addr| RecursivePlan::Doh(addr.parse().unwrap()));
        let expected = endpoint.unwrap_or(RecursivePlan::Udp(vec![]));
        assert_eq!(plan(&view, "example.com"), (expected, vec![]));
    }
}

/// Go takes the marked resolvers before it asks whether one can be reached (v1.106.0
/// `ipn/ipnlocal/node_backend.go:1675-1688`).
#[tokio::test]
async fn marked_resolvers_out_of_reach_are_not_replaced_by_the_proxy() {
    let mut marked = https("192.0.2.53");
    marked.use_with_exit_node = true;
    let rig = Rig::new(selector("exit"), vec![marked]);
    let view = rig.publish(&[proxy(&[])]);
    assert!(view.exit_doh.is_some());
    assert_eq!(plan(&view, "example.com"), nothing());

    let view = rig.publish(&[proxy(&["0.0.0.0/0"])]);
    let (_, scheduled) = plan(&view, "example.com");
    assert_eq!(transports(&scheduled), [DialTransport::Overlay]);
}

/// The longest prefix decides, and the local one of two equal ones (Go v1.106.0
/// `net/tsdial/tsdial.go:199-210,656-661`). Without a TUN any peer route comes first
/// (`cmd/tailscaled/tailscaled.go:771-776`, `tsnet/tsnet.go:967-971`).
#[tokio::test]
async fn a_resolver_on_the_local_network_is_reached_by_the_longest_prefix() {
    use DialTransport::{Lan, Overlay};
    for (exit_routes, router_routes, tun, expected) in [
        (&["0.0.0.0/0"][..], &[][..], true, Lan),
        (&["0.0.0.0/0"], &["127.0.0.0/8"], true, Lan),
        (&["0.0.0.0/0"], &["127.0.0.0/24"], true, Overlay),
        (&["0.0.0.0/0"], &["127.0.0.53/32"], true, Overlay),
        (&[], &[], true, Lan),
        (&["0.0.0.0/0"], &[], false, Overlay),
        (&[], &["127.0.0.0/8"], false, Overlay),
        (&[], &[], false, Lan),
    ] {
        let mut rig = Rig::new(selector("exit"), vec![https(LAN)]);
        rig.tun = tun;
        let peers = [
            node("exit", 2, exit_routes),
            node("router", 3, router_routes),
        ];
        let (_, scheduled) = plan(&rig.publish(&peers), "example.com");
        let case = format!("{exit_routes:?} {router_routes:?} tun: {tun}");
        assert_eq!(transports(&scheduled), [expected], "{case}");
    }
}

/// Plain DNS takes the same decision as DoH, for the datagram and for the retry over TCP.
#[tokio::test]
async fn plain_dns_to_the_local_network_leaves_from_the_host_with_its_tcp_retry() {
    let (listener, socket) = ts_test_util::tcp_and_udp(Ipv4Addr::LOCALHOST).await;
    let addr = listener.local_addr().unwrap();
    let rig = Rig::new(selector("exit"), vec![udp(&addr.to_string())]);
    let ask = query("example.com");

    let view = rig.publish(&[node("exit", 2, &["0.0.0.0/0"])]);
    let (_, scheduled) = plan(&view, "example.com");
    let server = async {
        let mut buf = [0; 512];
        let (len, from) = socket.recv_from(&mut buf).await.unwrap();
        let mut truncated = buf[..len].to_vec();
        truncated[2] |= 0x82; // QR, TC
        socket.send_to(&truncated, from).await.unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut framed = vec![0; len + 2];
        stream.read_exact(&mut framed).await.unwrap();
        framed[4] |= 0x80; // QR
        framed[5] |= 0x80; // RA
        stream.write_all(&framed).await.unwrap();
    };
    let (answer, ()) = in_time(rig.send(&view, &scheduled, &ask), server).await;
    assert_eq!(answer.get(2..4), Some(&[ask[2] | 0x80, 0x80][..]));

    // A more specific route brings the same resolver back into the overlay, and ends the old plan.
    let router = node("router", 3, &["127.0.0.1/32"]);
    let outdated = view;
    let view = rig.publish(&[node("exit", 2, &["0.0.0.0/0"]), router]);
    assert_eq!(
        rig.send(&outdated, &scheduled, &ask).await,
        Vec::<u8>::new()
    );
    assert!(untouched_udp(&socket), "asked from the host");
    let (_, scheduled) = plan(&view, "example.com");
    let mut asking = std::pin::pin!(rig.send(&view, &scheduled, &ask));
    assert!(poll!(&mut asking).is_pending());
    assert!(untouched_udp(&socket), "asked from the host");
}

/// The routes are looked up again right before a connection and before the query goes out (Go
/// v1.106.0 `net/tsdial/tsdial.go:645-661,682-692`).
#[tokio::test]
async fn a_new_overlay_route_ends_a_query_planned_for_the_host() {
    let exit = node("exit", 2, &["0.0.0.0/0"]);
    let router = node("router", 3, &["127.0.0.1/32"]);
    let ask = query("example.com");
    for selected_before in [false, true] {
        for connected in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let resolver = https(&listener.local_addr().unwrap().to_string());
            let before = selector("exit").filter(|_| selected_before);
            let rig = Rig::new(before, vec![resolver]);
            let view = rig.publish(std::slice::from_ref(&exit));
            let (_, scheduled) = plan(&view, "example.com");
            let transport = match selected_before {
                true => DialTransport::Lan,
                false => DialTransport::Host,
            };
            assert_eq!(transports(&scheduled), [transport]);

            let mut asking = std::pin::pin!(rig.send(&view, &scheduled, &ask));
            let mut connection = None;
            if connected {
                connection = tokio::select! {
                    _ = &mut asking => panic!("nobody answered"),
                    accepted = listener.accept() => Some(accepted.unwrap()),
                };
            }
            if !selected_before {
                rig.select(selector("exit"));
            }
            rig.publish(&[exit.clone(), router.clone()]);
            assert_eq!(poll!(&mut asking), Poll::Ready(vec![]));
            assert!(connected || untouched_tcp(listener), "the host connected");
            drop(connection);
        }
    }
}

/// Until the view of the new selection is there, nothing is forwarded, and what was planned for the
/// previous exit node is not sent (Go looks the selected node up when it builds the resolver list,
/// v1.106.0 `ipn/ipnlocal/local.go:8363-8397`).
#[tokio::test(start_paused = true)]
async fn the_resolver_of_the_previous_exit_node_is_not_asked() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let peers = [
        wireguard("a", 2, &addr.to_string()),
        wireguard("b", 3, "192.0.2.53:53"),
    ];
    let ask = query("example.com");
    for next in [selector("b"), None] {
        for refreshed in [false, true] {
            let rig = Rig::new(selector("a"), vec![]);
            let view = rig.publish(&peers);
            let (_, mut scheduled) = plan(&view, "example.com");
            assert_eq!(scheduled.len(), 1, "the resolver of a");
            scheduled[0].start_delay = Duration::from_millis(500);
            let mut asking = std::pin::pin!(rig.send(&view, &scheduled, &ask));
            assert!(poll!(&mut asking).is_pending());

            rig.select(next.clone());
            assert_eq!(plan(&view, "example.com"), nothing(), "{next:?}");
            if refreshed {
                rig.publish(&peers);
            }
            assert_eq!(asking.await, Vec::<u8>::new());
            assert!(untouched_udp(&socket), "{next:?} refreshed: {refreshed}");
        }
    }

    // The same exit node with another resolver.
    let rig = Rig::new(selector("a"), vec![]);
    let view = rig.publish(&peers);
    let (_, mut scheduled) = plan(&view, "example.com");
    scheduled[0].start_delay = Duration::from_millis(500);
    let mut asking = std::pin::pin!(rig.send(&view, &scheduled, &ask));
    assert!(poll!(&mut asking).is_pending());
    rig.publish(&[wireguard("a", 2, "192.0.2.53:53")]);
    assert_eq!(asking.await, Vec::<u8>::new());
    assert!(untouched_udp(&socket), "the resolver changed");
}

/// Go installs the packet routes before the DNS configuration (v1.106.0
/// `wgengine/userspace.go:935-948`), so the previous exit node never carries a query for the
/// resolver of the next one. Here a query waits for the routes, whichever comes first.
#[tokio::test(start_paused = true)]
async fn a_query_waits_until_packets_go_where_its_plan_says() {
    let peers = [
        wireguard("a", 2, "192.0.2.2:53"),
        wireguard("b", 3, "192.0.2.3:53"),
        node("router", 4, &["198.51.100.0/24"]),
    ];
    let ask = query("example.com");
    // The selection and the peers of the installed routes, those of the view, and a tailnet resolver.
    for (case, installed, viewed, resolver) in [
        ("switched", ("a", &peers[..]), ("b", &peers[..]), None),
        ("selected", ("", &peers), ("b", &peers), None),
        ("restored", ("", &[]), ("b", &peers), None),
        ("nothing reported yet", ("", &[]), ("b", &peers), None),
        (
            "cleared",
            ("a", &peers),
            ("", &peers),
            Some("100.101.102.103"),
        ),
        (
            "new router",
            ("", &peers[..2]),
            ("", &peers),
            Some("198.51.100.53"),
        ),
    ] {
        // Routes that never come, or that come after or before a view that numbers the peers anew.
        for routes_come in [None, Some("last"), Some("first")] {
            let resolvers = resolver.map(|ip| udp(&format!("{ip}:53")));
            let rig = Rig::new(None, resolvers.into_iter().collect());
            let select = |name: &str| rig.select(selector(name).filter(|_| !name.is_empty()));
            select(installed.0);
            if case != "nothing reported yet" {
                rig.install(installed.1);
            }
            select(viewed.0);
            let view = rig.publish(viewed.1);
            let (_, scheduled) = plan(&view, "example.com");
            let [
                ScheduledUpstream {
                    target: UpstreamTarget::Udp(addr),
                    ..
                },
            ] = scheduled[..]
            else {
                panic!("{case}: {scheduled:?}");
            };
            let attempt = Attempt {
                server: Server::Plain,
                to: DialTarget {
                    addr,
                    transport: DialTransport::Overlay,
                },
            };

            let live = LivePlan::new(view.clone(), rig.views.subscribe(), ask.clone());
            let start = tokio::time::Instant::now();
            let mut asking = std::pin::pin!(live.run(attempt, async { "sent" }));
            assert!(poll!(&mut asking).is_pending(), "{case}");
            if let Some(order) = routes_come {
                let renumbered = [&[node("c", 5, &[])][..], viewed.1].concat();
                if order == "first" {
                    rig.install(&renumbered);
                    // No peer has a route there, and that needs no new view.
                    let done = poll!(&mut asking).is_ready();
                    assert_eq!(done, case == "cleared", "{case}");
                    if done {
                        continue;
                    }
                }
                rig.publish(&renumbered);
                if order == "last" {
                    assert!(poll!(&mut asking).is_pending(), "{case}");
                    rig.install(&renumbered);
                }
                let sent = Poll::Ready(Some("sent"));
                assert_eq!(poll!(&mut asking), sent, "{case} {order}");
            } else {
                assert_eq!(asking.await, None, "{case}");
                assert_eq!(start.elapsed().as_secs(), 5, "{case}");
            }
        }
    }
}

/// The routes of another selection can also arrive late, while the DNS view stays the same. A query
/// that waits for its socket is then not sent, and a truncated answer is not asked again over TCP.
#[tokio::test]
async fn a_query_ends_when_packets_go_to_another_peer_than_its_plan_says() {
    let peers = [
        wireguard("a", 2, "192.0.2.2:53"),
        wireguard("b", 3, "192.0.2.3:53"),
    ];
    let resolver: SocketAddr = "192.0.2.2:53".parse().unwrap();
    let ask = query("example.com");
    let no_wait = Duration::from_millis(100);
    for rerouted in ["never", "before the socket", "before the answer"] {
        let mut rig = Rig::new(selector("a"), vec![]);
        let (mut client_ns, mut server_ns) = netstack::piped_pair(Default::default());
        let (client, server) = (client_ns.command_channel(), server_ns.command_channel());
        rig.channel = client.clone().into();
        let mut netstacks = tokio::task::JoinSet::new();
        netstacks.spawn(async move { server_ns.run_tokio().await });
        server.set_ips([resolver.ip()]).await.unwrap();
        let udp = server.udp_bind(resolver).await.unwrap();
        let tcp = server.tcp_listen(resolver).await.unwrap();

        rig.install(&peers);
        let view = rig.publish(&peers);
        let (_, scheduled) = plan(&view, "example.com");
        let reroute = || {
            rig.select(selector("b"));
            rig.install(&peers);
            rig.select(selector("a"));
        };

        // The netstack of this node does not run yet, so the query waits for its socket.
        let own = IpAddr::from([100, 64, 0, 1]);
        let mut set_ips = std::pin::pin!(client.set_ips([own]));
        assert!(poll!(&mut set_ips).is_pending());
        let mut asking = std::pin::pin!(rig.send(&view, &scheduled, &ask));
        assert!(poll!(&mut asking).is_pending());
        if rerouted == "before the socket" {
            reroute();
        }
        netstacks.spawn(async move { client_ns.run_tokio().await });
        set_ips.await.unwrap();

        let serve = async {
            let Ok(received) = timeout(no_wait, udp.recv_from_bytes()).await else {
                return ["nothing"; 2];
            };
            let (from, question) = received.unwrap();
            if rerouted == "before the answer" {
                reroute();
            }
            let mut answer = question.to_vec();
            answer[2] |= 0x82; // QR, TC
            udp.send_to(from, &answer).await.unwrap();
            let Ok(accepted) = timeout(no_wait, tcp.accept()).await else {
                return ["a question", "nothing"];
            };
            let mut stream = accepted.unwrap();
            let mut framed = vec![0; question.len() + 2];
            stream.read_exact(&mut framed).await.unwrap();
            framed[4] |= 0x80; // QR
            stream.write_all(&framed).await.unwrap();
            ["a question", "a question"]
        };
        let (answer, received) = in_time(asking, serve).await;
        let expected = match rerouted {
            "never" => ["a question", "a question"],
            "before the socket" => ["nothing", "nothing"],
            _ => ["a question", "nothing"],
        };
        assert_eq!(received, expected, "{rerouted}");
        assert_eq!(answer.is_empty(), rerouted != "never", "{rerouted}");
    }
}

/// A query that this host or this node itself carries does not wait for the routes of the peers.
#[tokio::test]
async fn a_query_that_no_peer_carries_does_not_wait_for_routes() {
    for (ip, transport) in [
        ("127.0.0.53", DialTransport::Lan),
        ("100.64.0.1", DialTransport::Overlay),
    ] {
        let addr = format!("{ip}:53").parse().unwrap();
        let rig = Rig::new(selector("a"), vec![udp(&format!("{ip}:53"))]);
        let peers = ["a", "b"].map(|name| node(name, name.as_bytes()[0], &["0.0.0.0/0"]));
        rig.install(&peers);
        rig.select(selector("b"));
        let mut view = (*rig.publish(&peers)).clone();
        view.self_node = Some(node("self", 1, &[]));
        view.refresh_exit();
        let view = Arc::new(view);
        rig.views.send_replace(view.clone());

        let live = LivePlan::new(view, rig.views.subscribe(), query("example.com"));
        let to = DialTarget { addr, transport };
        let server = Server::Plain;
        let mut asking = std::pin::pin!(live.run(Attempt { server, to }, async { "sent" }));
        assert_eq!(poll!(&mut asking), Poll::Ready(Some("sent")), "{ip}");
    }
}

/// The same for the DNS proxy of the previous exit node.
#[tokio::test]
async fn the_proxy_of_the_previous_exit_node_is_not_asked() {
    let rig = Rig::new(selector("exit"), vec![]);
    let peers = [proxy(&["0.0.0.0/0"]), node("b", 3, &["0.0.0.0/0"])];
    let ask = query("example.com");
    for next in [selector("b"), None] {
        rig.select(selector("exit"));
        let view = rig.publish(&peers);
        let (RecursivePlan::Doh(proxy), _) = plan(&view, "example.com") else {
            panic!("the proxy answers");
        };
        let live = LivePlan::new(view.clone(), rig.views.subscribe(), ask.clone());
        let mut asking = std::pin::pin!(crate::peerapi_doh::forward_doh(
            &rig.channel,
            proxy,
            &ask,
            vec![],
            ClientTransport::Udp,
            &live,
        ));
        assert!(poll!(&mut asking).is_pending());
        rig.select(next);
        assert_eq!(plan(&view, "example.com"), nothing());
        assert_eq!(poll!(&mut asking), Poll::Ready(vec![]));
    }
}

/// A query to the local network is answered while the user allows it, and ends when they no longer
/// do.
#[tokio::test]
async fn access_to_the_local_network_is_asked_until_the_answer_is_there() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let resolver = https(&listener.local_addr().unwrap().to_string());
    let rig = Rig::new(selector("exit"), vec![resolver]);
    let view = rig.publish(&[node("exit", 2, &["0.0.0.0/0"])]);
    let (_, mut scheduled) = plan(&view, "example.com");
    // Only `https://` may use the host network, so the server's plain HTTP is set afterwards.
    for entry in &mut scheduled {
        if let UpstreamTarget::Encrypted(up) = &mut entry.target {
            up.scheme = EncryptedScheme::Http;
        }
    }
    let ask = query("example.com");

    let server = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(&ask) {
            assert_ne!(stream.read_buf(&mut request).await.unwrap(), 0);
        }
        let mut answer = ask.clone();
        answer[2] |= 0x80;
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
            answer.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&answer).await.unwrap();
        answer
    };
    let (got, answer) = in_time(rig.send(&view, &scheduled, &ask), server).await;
    assert_eq!(got, answer);

    let mut asking = std::pin::pin!(rig.send(&view, &scheduled, &ask));
    let _connection = tokio::select! {
        _ = &mut asking => panic!("nobody answered"),
        accepted = listener.accept() => accepted.unwrap(),
    };
    assert!(poll!(&mut asking).is_pending());
    rig.prefs.exit_node_allow_lan_access.send_replace(false);
    assert_eq!(poll!(&mut asking), Poll::Ready(vec![]));
}

/// Go sets an empty `dns.Config` on a withdrawal (v1.106.0 `ipn/ipnlocal/local.go:7194-7204`). The
/// peers stay in the snapshot for the status, so they must not bring the exit node's DNS back, and a
/// recovery with the same row must.
#[tokio::test]
async fn a_withdrawal_clears_what_dns_takes_from_the_exit_node_until_recovery() {
    let wireguard = wireguard("exit", 2, "10.0.0.53:53");
    for exit in [proxy(&["0.0.0.0/0"]), wireguard] {
        let rig = Rig::new(selector("exit"), vec![https(LAN)]);
        // The actor binds its socket on start, which fails at once on a netstack that is gone.
        let channel = netstack::piped(netstack::netcore::Config::default())
            .0
            .command_channel();
        let actor = spawn_actor(&rig, channel);
        let of_exit = |view: &DnsView| {
            let resolvers = view.exit_node_dns_resolvers.clone();
            (view.exit_node_id.clone(), view.exit_doh, resolvers)
        };
        let live = Arc::new(state(std::slice::from_ref(&exit)));
        let withdrawn = Arc::new(PeerState {
            withdrawn: true,
            map: Some(map(Some(rig.cfg.clone()))),
            ..(*live).clone()
        });

        actor.ask(live.clone()).await.unwrap();
        let before = of_exit(&actor.ask(GetView).await.unwrap());
        assert!(before.1.is_some() || !before.2.is_empty());

        actor.ask(withdrawn).await.unwrap();
        for late_map in [false, true] {
            if late_map {
                actor.ask(MapInstalled(map(None))).await.unwrap();
            }
            let view = actor.ask(GetView).await.unwrap();
            assert_eq!(of_exit(&view), (None, None, vec![]), "late: {late_map}");
            assert_eq!(plan(&view, "example.com"), nothing(), "late: {late_map}");
        }

        actor.ask(live).await.unwrap();
        assert_eq!(of_exit(&actor.ask(GetView).await.unwrap()), before);
    }
}

/// What the tailnet's DNS settings no longer send to a resolver is not sent to it, whether the
/// attempt waits for its turn or for its retry over TCP. Go gives the resolvers to the forwarder
/// with each netmap (v1.106.0 `ipn/ipnlocal/node_backend.go:1674-1689`); ending a query under way
/// goes beyond Go.
#[tokio::test]
async fn a_resolver_that_the_dns_settings_drop_is_not_asked() {
    let exit = proxy(&["0.0.0.0/0"]);
    let ask = query("host.corp.example");
    for dropped in ["unmarked", "removed", "replaced by a route", "not accepted"] {
        for sent in [false, true] {
            let (listener, socket) = ts_test_util::tcp_and_udp(Ipv4Addr::LOCALHOST).await;
            let addr = listener.local_addr().unwrap();
            let mut marked = udp(&addr.to_string());
            marked.use_with_exit_node = true;
            let mut rig = Rig::new(selector("exit"), vec![marked.clone()]);
            let view = rig.publish(std::slice::from_ref(&exit));
            let (_, mut scheduled) = plan(&view, "host.corp.example");
            assert_eq!(scheduled.len(), 1);
            if !sent {
                scheduled[0].start_delay = Duration::from_millis(10);
            }

            match dropped {
                "unmarked" => rig.cfg.resolvers[0].use_with_exit_node = false,
                "removed" => rig.cfg.resolvers.clear(),
                "replaced by a route" => {
                    let mut other = udp("192.0.2.53:53");
                    other.use_with_exit_node = true;
                    rig.cfg.routes = [("corp.example".into(), vec![other])].into();
                }
                _ => _ = rig.prefs.accept_dns.send_replace(false),
            }
            let server = async {
                if !sent {
                    rig.publish(std::slice::from_ref(&exit));
                    return;
                }
                let mut buf = [0; 512];
                let (len, from) = socket.recv_from(&mut buf).await.unwrap();
                rig.publish(std::slice::from_ref(&exit));
                buf[2] |= 0x82; // QR, TC
                socket.send_to(&buf[..len], from).await.unwrap();
            };
            let (answer, ()) = in_time(rig.send(&view, &scheduled, &ask), server).await;
            assert_eq!(answer, Vec::<u8>::new(), "{dropped} sent: {sent}");
            assert!(untouched_udp(&socket), "{dropped} sent: {sent}");
            assert!(untouched_tcp(listener), "{dropped} sent: {sent}");
        }
    }
}

/// A query in the overlay ends when its address goes to another peer, also to the exit node that was
/// selected all along, and not when another netmap leaves the route where it was.
#[tokio::test]
async fn a_query_ends_when_its_route_moves_to_another_peer() {
    let exit = node("exit", 2, &["0.0.0.0/0"]);
    let ask = query("example.com");
    for resolver in [udp("192.0.2.53:53"), https("192.0.2.53")] {
        for route in ["192.0.2.53/32", "192.0.2.0/24"] {
            let rig = Rig::new(selector("exit"), vec![resolver.clone()]);
            let view = rig.publish(&[exit.clone(), node("router", 3, &[route])]);
            let (_, scheduled) = plan(&view, "example.com");
            let mut asking = std::pin::pin!(rig.send(&view, &scheduled, &ask));
            assert!(poll!(&mut asking).is_pending());

            let bystander = node("b", 4, &["198.51.100.0/24"]);
            rig.publish(&[bystander, exit.clone(), node("router", 3, &[route])]);
            assert!(poll!(&mut asking).is_pending(), "the route stayed");

            rig.publish(std::slice::from_ref(&exit));
            assert_eq!(poll!(&mut asking), Poll::Ready(vec![]), "{route}");
        }
    }
}

/// Another DoH service on the same address is another resolver.
#[tokio::test]
async fn a_doh_service_that_the_dns_settings_replace_on_its_address_is_not_asked() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut rig = Rig::new(selector("gone"), vec![https(&addr.to_string())]);
    let view = rig.publish(&[]);
    let (_, scheduled) = plan(&view, "example.com");
    assert_eq!(transports(&scheduled), [DialTransport::Lan]);
    let ResolverTransport::Doh { url, .. } = &mut rig.cfg.resolvers[0].transport else {
        unreachable!("planned as DoH");
    };
    *url = format!("https://{addr}/other");
    rig.publish(&[]);
    let answer = rig.send(&view, &scheduled, &query("example.com")).await;
    assert_eq!(answer, Vec::<u8>::new());
    assert!(untouched_tcp(listener));
}

fn spawn_actor(rig: &Rig, channel: Channel) -> ActorRef<MagicDnsActor> {
    MagicDnsActor::spawn((
        rig.env.clone(),
        channel,
        watch::channel(None).1,
        watch::channel(Default::default()).1,
        None,
    ))
}

fn programmatic(name: &str) -> Query {
    Query {
        name: name.into(),
        qtype: 1,
        transport: ClientTransport::Udp,
    }
}

/// A query of this program waits beside the mailbox: a withdrawal that arrives meanwhile is seen at
/// once and ends it.
#[tokio::test]
async fn a_withdrawal_reaches_the_actor_while_a_programmatic_query_waits() {
    let (listener, socket) = ts_test_util::tcp_and_udp(Ipv4Addr::LOCALHOST).await;
    let addr = listener.local_addr().unwrap();
    let mut rig = Rig::new(selector("gone"), vec![udp(&addr.to_string())]);
    rig.tun = false;
    // The actor binds its socket on start, which fails at once on a netstack that is gone.
    let stack = netstack::piped(netstack::netcore::Config::default()).0;
    let actor = spawn_actor(&rig, stack.command_channel());
    drop(stack);
    let mut live = state(&[]);
    live.map = Some(map(Some(rig.cfg.clone())));
    let withdrawn = PeerState {
        withdrawn: true,
        map: None,
        ..live.clone()
    };
    actor.ask(Arc::new(live)).await.unwrap();

    let ask = async { actor.ask(programmatic("example.com")).await.unwrap() };
    let server = async {
        let mut buf = [0; 512];
        let (len, from) = socket.recv_from(&mut buf).await.unwrap();
        actor.ask(Arc::new(withdrawn)).await.unwrap();
        assert!(actor.ask(GetView).await.unwrap().withdrawn);
        buf[2] |= 0x82; // QR, TC
        socket.send_to(&buf[..len], from).await.unwrap();
    };
    let (answer, ()) = in_time(ask, server).await;
    assert_eq!(answer.rcode, RCODE_SERVFAIL);
    assert!(untouched_tcp(listener), "asked again over TCP");
}

/// The programmatic queries under way are bounded; one more fails at once.
#[tokio::test]
async fn one_programmatic_query_too_many_fails_at_once() {
    let rig = Rig::new(None, vec![udp("192.0.2.53:53")]);
    let (mut stack, _pipe) = netstack::piped(netstack::netcore::Config::default());
    let actor = spawn_actor(&rig, stack.command_channel());
    // The actor binds its socket on start. After that nobody runs the netstack, so nobody answers.
    tokio::select! {
        _ = stack.run_tokio() => panic!("the netstack ended"),
        () = actor.wait_for_startup() => {}
    }
    let mut live = state(&[]);
    live.map = Some(map(Some(rig.cfg.clone())));
    actor.ask(Arc::new(live)).await.unwrap();

    let mut asking = futures::stream::FuturesUnordered::new();
    for _ in 0..=MAX_INFLIGHT_FORWARDS {
        asking.push(async { actor.ask(programmatic("example.com")).await.unwrap() });
    }
    let first = timeout(
        Duration::from_secs(10),
        futures::StreamExt::next(&mut asking),
    )
    .await;
    let first = first.unwrap().unwrap();
    assert_eq!(first.rcode, RCODE_SERVFAIL);
    assert!(first.resolvers_consulted.is_empty(), "nobody was asked");
    assert!(poll!(futures::StreamExt::next(&mut asking)).is_pending());
}

/// The kept routes follow each of their inputs, in both modes, and are the ones a query uses.
#[tokio::test]
async fn the_kept_dial_routes_follow_every_input() {
    use DialTransport::{Host, Overlay};
    let own = |v6: &str| {
        let mut own = node("self", 1, &[]);
        own.tailnet_address.ipv6 = v6.parse().unwrap();
        Arc::new(ts_control::StateUpdate {
            node: Some(own),
            ..Arc::into_inner(map(None)).unwrap()
        })
    };
    let peers = state(&[
        node("exit", 2, &["0.0.0.0/0", "::/0"]),
        node("sub", 3, &["10.20.0.0/24"]),
    ]);
    for tun in [false, true] {
        for enable_ipv6 in [false, true] {
            let mut rig = Rig::new(None, vec![]);
            rig.env.enable_ipv6 = enable_ipv6;
            rig.env.tailnet_ipv6 = tun || enable_ipv6;
            let mut view = DnsView::new(&rig.env, tun);
            let reach = |view: &DnsView, ip: &str| {
                let ip = ip.parse().unwrap();
                let kept = select_dial_transport(Some(view), ip);
                let fresh = DnsView {
                    dial_routes: None,
                    ..view.clone()
                };
                assert_eq!(kept, select_dial_transport(Some(&fresh), ip), "{ip}");
                kept
            };

            // This node, and its IPv6 address, if it uses that one.
            let over_ipv6 = if tun || enable_ipv6 { Overlay } else { Host };
            view.update(&rig.env, Some(&own("fd7a::1/128")), None);
            assert_eq!(reach(&view, "100.64.0.1"), Some(Overlay));
            assert_eq!(reach(&view, "fd7a::1"), Some(over_ipv6));
            view.update(&rig.env, Some(&own("fd7a::11/128")), None);
            assert_eq!(reach(&view, "fd7a::1"), Some(Host), "the address is gone");
            assert_eq!(reach(&view, "fd7a::11"), Some(over_ipv6));

            // The peers and the subnet-route setting.
            assert_eq!(reach(&view, "10.20.0.53"), Some(Host));
            view.update(&rig.env, None, Some(&peers));
            assert_eq!(reach(&view, "10.20.0.53"), Some(Overlay));
            rig.prefs.accept_routes.send_replace(false);
            view.update(&rig.env, None, None);
            assert_eq!(reach(&view, "10.20.0.53"), Some(Host));

            // An IPv6 server in the tailnet: over the overlay, or not at all.
            let carried = (tun || enable_ipv6).then_some(Overlay);
            assert_eq!(reach(&view, "fd7a::3"), carried);

            // The exit node.
            assert_eq!(reach(&view, "192.0.2.53"), Some(Host));
            rig.select(selector("exit"));
            view.update(&rig.env, None, None);
            assert_eq!(reach(&view, "192.0.2.53"), Some(Overlay));
            let carried = enable_ipv6.then_some(Overlay);
            assert_eq!(reach(&view, "2001:db8::53"), carried);

            // A query asks the kept routes and not the peers.
            view.peers = None;
            assert_eq!(
                select_dial_transport(Some(&view), "192.0.2.53".parse().unwrap()),
                Some(Overlay)
            );
        }
    }
}

/// No query uses a DNS-over-HTTPS connection of the network that the host has left.
#[tokio::test]
async fn a_link_change_ends_the_kept_doh_connections() {
    let rig = Rig::new(None, vec![]);
    let (_filter_tx, filter_rx) = watch::channel(None);
    let (_grants_tx, grants_rx) = watch::channel(Default::default());
    let (mut stack, _pipe) = netstack::piped(netstack::netcore::Config::default());
    let channel = netstack::HasChannel::command_channel(&stack);
    let stack = tokio::spawn(async move { stack.run_tokio().await });
    let args = (rig.env.clone(), channel, filter_rx, grants_rx, None);
    let actor = <MagicDnsActor as kameo::actor::Spawn>::spawn(args);
    let view = actor.ask(GetView).await.unwrap();
    let told = view.doh_connections.until_network_changed();
    let change = async { rig.env.publish(crate::MajorLinkChange).await.unwrap() };
    let both = async { tokio::join!(told, change) };
    timeout(Duration::from_secs(5), both).await.unwrap();
    stack.abort();
}

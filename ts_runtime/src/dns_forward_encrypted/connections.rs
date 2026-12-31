//! The HTTP/2 connections to DNS-over-HTTPS servers, kept for the next query.
//!
//! Go has one `http.Client` for each server, which tries HTTP/2 and keeps one connection (v1.106.8
//! `net/dns/resolver/forwarder.go:611-645`). A server that chooses HTTP/1.1 gets a connection for each
//! query here.

use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{MutexGuard, Semaphore, watch},
    time::{Instant, sleep_until, timeout},
};
use ts_http_util::{
    BytesBody, Client as _, Http2, Request, ResponseExt as _, http2, http2::Settings,
};

use super::{
    DOH_MEDIA_TYPE, DialTarget, EncryptedAttemptError, EncryptedUpstream, MAX_DOH_HEADER_BYTES,
    MAX_DOH_RESPONSE, check_doh_status, overlay_peer,
};
use crate::magic_dns::DnsView;

/// How long a connection stays open without a query (Go `dohIdleConnTimeout`, `forwarder.go:87`).
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// The most queries under way on one connection. The others wait. Go's HTTP/2 client also starts
/// with 100, until the server names its limit, which counts here too.
const MAX_STREAMS: usize = 100;

/// How long a query waits for a connection that another query opens. Go does not wait: each request
/// dials, and takes the first connection that is ready.
const DIAL_SHARE: Duration = Duration::from_millis(300);

/// The most servers that are kept, besides those with a query under way. A tailnet names a few;
/// only names of many zones, each with a server of its own, get here.
pub(super) const MAX_SERVERS: usize = 32;

/// A connection that does not answer a PING while a query waits is dead: 2 seconds in all, which
/// leaves time for the retry within [`DOH_QUERY_TIMEOUT`](super::DOH_QUERY_TIMEOUT). A server that
/// only needs long for its answer does answer the PING. The windows bound what a server can make this
/// node hold: one whole answer for each query, and 16 on one connection.
fn settings() -> Settings {
    let mut settings = Settings::default();
    settings.keep_alive_interval = Duration::from_secs(1);
    settings.keep_alive_timeout = Duration::from_secs(1);
    settings.keep_alive_while_idle = false;
    settings.stream_window = Some(MAX_DOH_RESPONSE as u32);
    settings.connection_window = Some(16 * MAX_DOH_RESPONSE as u32);
    settings.max_header_list_size = MAX_DOH_HEADER_BYTES as u32;
    settings
}

/// How often a provider's plain DNS is reported.
const PLAIN_DNS_REPORT: Duration = Duration::from_secs(600);

/// All connections of one [`DnsView`] and the views made from it.
#[derive(Clone, Default)]
pub(crate) struct Connections(Arc<Inner>);

#[derive(Default)]
struct Inner {
    servers: Mutex<Vec<(Key, Arc<Server>)>>,
    /// When the plain DNS of a provider was last reported, by the URL of its DNS over HTTPS.
    plain_dns: Mutex<HashMap<String, Instant>>,
}

/// What a connection was opened for. A query uses it only if it would open the same one now: to the
/// same addresses, over the same network, and through the same peers.
#[derive(PartialEq)]
struct Key {
    url: String,
    to: Vec<(DialTarget, Option<ts_control::StableNodeId>)>,
}

/// No code that can panic runs under these locks.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Connections {
    pub(super) fn server(&self, view: &DnsView, up: &EncryptedUpstream) -> Arc<Server> {
        let peer = |to: &DialTarget| overlay_peer(view, to.addr.ip()).cloned();
        let key = Key {
            url: up.url.clone(),
            to: up.dial_addrs.iter().map(|to| (*to, peer(to))).collect(),
        };
        let mut servers = lock(&self.0.servers);
        if let Some((_, server)) = servers.iter().find(|(known, _)| *known == key) {
            *lock(&server.last_used) = Instant::now();
            return server.clone();
        }
        // Those of an earlier configuration go here.
        let in_use = |server: &Arc<Server>| Arc::strong_count(server) > 1;
        servers.retain(|(_, s)| in_use(s) || s.kept.borrow().is_some());
        // One with a query under way stays: the query has to hear of a change of network. MagicDNS
        // and the PeerAPI limit the queries under way, and so how many those are.
        while servers.len() >= MAX_SERVERS {
            let idle = (servers.iter().enumerate())
                .filter(|(_, (_, s))| !in_use(s))
                .min_by_key(|(_, (_, s))| *lock(&s.last_used));
            let Some((idle, _)) = idle else {
                break;
            };
            servers.remove(idle);
        }
        let server = Arc::new(Server::default());
        servers.push((key, server.clone()));
        server
    }

    /// The host is on another network: no query uses a connection of the old one any more. Those
    /// under way go out again, see [`Server::left`]. Go closes the connections that it dialed over the
    /// host's network (v1.106.8 `net/tsdial/tsdial.go:303-360`).
    pub(crate) fn network_changed(&self) {
        let servers = std::mem::take(&mut *lock(&self.0.servers));
        for (_, server) in servers {
            server.left.send_replace(true);
        }
    }

    /// Wait until a query that is under way now is told that the network changed.
    #[cfg(test)]
    pub(crate) async fn until_network_changed(&self) {
        let server = Arc::new(Server::default());
        let key = Key {
            url: "test".to_owned(),
            to: Vec::new(),
        };
        lock(&self.0.servers).push((key, server.clone()));
        server.left().await;
    }

    /// Whether to report that the plain DNS of the provider at `url` answered.
    pub(super) fn report_plain_dns(&self, url: &str) -> bool {
        let now = Instant::now();
        let mut reported = lock(&self.0.plain_dns);
        reported.retain(|_, at| now - *at < PLAIN_DNS_REPORT);
        let first = !reported.contains_key(url);
        if first {
            reported.insert(url.to_owned(), now);
        }
        first
    }
}

/// One DNS-over-HTTPS server, as reached over the present network.
pub(super) struct Server {
    /// Held by the query that opens a connection. The others wait for it [`DIAL_SHARE`] long.
    opening: tokio::sync::Mutex<()>,
    kept: watch::Sender<Option<Arc<Connection>>>,
    /// The server chose HTTP/1.1 the last time. Its queries cannot share a connection, so they do not
    /// wait for each other.
    http1: AtomicBool,
    /// Whether the host has left the network.
    left: watch::Sender<bool>,
    last_used: Mutex<Instant>,
}

impl Default for Server {
    fn default() -> Self {
        Self {
            opening: Default::default(),
            kept: watch::Sender::new(None),
            http1: AtomicBool::new(false),
            left: watch::Sender::new(false),
            last_used: Mutex::new(Instant::now()),
        }
    }
}

impl Server {
    pub(super) fn set_http1(&self) {
        self.http1.store(true, Ordering::Relaxed);
    }

    /// Returns once the host has left the network that this server was reached over.
    pub(super) async fn left(&self) {
        // The sender is in `self`, so this cannot fail.
        drop(self.left.subscribe().wait_for(|left| *left).await);
    }

    /// The turn to open a connection. Without one, after [`DIAL_SHARE`] or for an HTTP/1.1 server, the
    /// query opens its own next to those of others. The turn goes on at once when its query ends.
    pub(super) async fn turn(&self) -> Option<MutexGuard<'_, ()>> {
        let http1 = || self.http1.load(Ordering::Relaxed);
        if http1() {
            return None;
        }
        let turn = timeout(DIAL_SHARE, self.opening.lock()).await.ok()?;
        (!http1()).then_some(turn)
    }

    /// The kept connection, as soon as there is one.
    pub(super) async fn wait_kept(&self) -> Arc<Connection> {
        let mut changes = self.kept.subscribe();
        loop {
            if let Some(kept) = self.kept().await {
                return kept;
            }
            // The sender is in `self`, so this cannot fail.
            drop(changes.changed().await);
        }
    }

    /// The kept connection, unless it is known to be closed or closing.
    pub(super) async fn kept(&self) -> Option<Arc<Connection>> {
        let kept = self.kept.borrow().clone()?;
        if kept.client.is_closed().await {
            self.discard(&kept);
            return None;
        }
        Some(kept)
    }

    /// No new query uses `connection`. Those under way on it go on.
    pub(super) fn discard(&self, connection: &Arc<Connection>) {
        self.kept.send_if_modified(|kept| {
            let is_it = (kept.as_ref()).is_some_and(|kept| Arc::ptr_eq(kept, connection));
            if is_it {
                *kept = None;
            }
            is_it
        });
    }

    /// Keep the new connection `client` until it has been idle for [`IDLE_TIMEOUT`]. If another query
    /// was faster, `client` closes. Also whether the returned connection is the new one.
    pub(super) async fn keep(
        self: &Arc<Self>,
        client: Http2<BytesBody>,
        to: DialTarget,
    ) -> (Arc<Connection>, bool) {
        if let Some(kept) = self.kept().await {
            return (kept, false);
        }
        let connection = Arc::new(Connection {
            client,
            to,
            streams: Semaphore::new(MAX_STREAMS),
            last_used: Mutex::new(Instant::now()),
        });
        self.http1.store(false, Ordering::Relaxed);
        let mut faster = None;
        self.kept.send_if_modified(|kept| {
            faster = kept.clone();
            kept.get_or_insert_with(|| connection.clone());
            faster.is_none()
        });
        if let Some(kept) = faster {
            return (kept, false);
        }
        let (server, kept) = (Arc::downgrade(self), Arc::downgrade(&connection));
        tokio::spawn(async move {
            let mut check = Instant::now() + IDLE_TIMEOUT;
            loop {
                sleep_until(check).await;
                let (Some(server), Some(kept)) = (server.upgrade(), kept.upgrade()) else {
                    return;
                };
                let idle_at = *lock(&kept.last_used) + IDLE_TIMEOUT;
                // Besides this task and the server, only a query has it.
                let in_use = Arc::strong_count(&kept) > 2;
                let now = Instant::now();
                if !in_use && idle_at <= now {
                    return server.discard(&kept);
                }
                check = if in_use { now + IDLE_TIMEOUT } else { idle_at };
            }
        });
        (connection, true)
    }
}

/// An open HTTP/2 connection. It closes with the last reference.
pub(super) struct Connection {
    client: Http2<BytesBody>,
    pub(super) to: DialTarget,
    streams: Semaphore,
    last_used: Mutex<Instant>,
}

/// Notes when a query ended, also when it was cancelled.
struct InUse<'a>(&'a Mutex<Instant>);

impl Drop for InUse<'_> {
    fn drop(&mut self) {
        *lock(self.0) = Instant::now();
    }
}

/// Why a query on a [`Connection`] has no answer.
pub(super) enum Failed {
    /// The connection or the stream ended. The query can go out again: it changes nothing.
    Lost,
    Answered(EncryptedAttemptError),
}

/// Start HTTP/2 on `io`.
pub(super) async fn open(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
) -> io::Result<Http2<BytesBody>> {
    http2::connect_with(io, settings())
        .await
        .map_err(io::Error::other)
}

impl Connection {
    pub(super) async fn exchange(
        &self,
        up: &EncryptedUpstream,
        query: &[u8],
    ) -> Result<Vec<u8>, Failed> {
        let _stream = self.streams.acquire().await.map_err(|_| Failed::Lost)?;
        let _in_use = InUse(&self.last_used);
        self.exchange_now(up, query).await
    }

    async fn exchange_now(&self, up: &EncryptedUpstream, query: &[u8]) -> Result<Vec<u8>, Failed> {
        let bad = || Failed::Answered(EncryptedAttemptError::Other);
        let request = Request::post(format!("https://{}{}", up.host_header, up.path_and_query))
            .header("content-type", DOH_MEDIA_TYPE)
            .header("accept", DOH_MEDIA_TYPE)
            .body(BytesBody::from(query.to_vec()))
            .map_err(|_| bad())?;
        let response = self.client.send(request).await.map_err(|_| Failed::Lost)?;
        let content_type = response.headers().get("content-type");
        let content_type = content_type.and_then(|value| value.to_str().ok());
        check_doh_status(response.status().as_u16(), content_type).map_err(Failed::Answered)?;
        match response.collect_bytes_limited(MAX_DOH_RESPONSE).await {
            Ok(body) => Ok(body.to_vec()),
            Err(ts_http_util::Error::BodyTooLarge) => Err(bad()),
            Err(_) => Err(Failed::Lost),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The addresses of the server stay, but the peer that leads to them changes: the old
    /// connection went through the old peer.
    #[test]
    fn a_connection_belongs_to_the_peer_it_went_through() {
        let view_with = |stable: &str| {
            let node = super::super::tests::peer(9, stable, "100.64.0.9", &[], false);
            let mut peers = crate::peer_tracker::PeerDb::default();
            peers.upsert(&node);
            let mut view = DnsView {
                peers: Some(Arc::new(peers)),
                ..DnsView::default()
            };
            view.refresh_exit();
            view
        };
        let up = |view: &DnsView, url: &str| {
            let resolver = ts_control::DnsResolver {
                transport: ts_control::ResolverTransport::Doh {
                    url: url.to_owned(),
                    bootstrap_resolution: vec!["100.64.0.9".parse().unwrap()],
                },
                use_with_exit_node: false,
            };
            super::super::resolve_encrypted_upstream(Some(view), &resolver).unwrap()
        };
        let (one, two) = (view_with("one"), view_with("two"));
        let (a, b) = ("https://a.example/dns-query", "https://b.example/dns-query");
        assert!(overlay_peer(&one, "100.64.0.9".parse().unwrap()).is_some());
        let connections = Connections::default();
        let first = connections.server(&one, &up(&one, a));
        assert!(Arc::ptr_eq(&first, &connections.server(&one, &up(&one, a))));
        assert!(!Arc::ptr_eq(
            &first,
            &connections.server(&two, &up(&two, a))
        ));
        assert!(!Arc::ptr_eq(
            &first,
            &connections.server(&one, &up(&one, b))
        ));
        // What nobody uses any more does not pile up.
        drop(first);
        connections.server(&two, &up(&two, b));
        assert_eq!(lock(&connections.0.servers).len(), 1);
    }

    /// A connection that was opened without an exit node has the mark that leads around one. After the user
    /// selects one, with LAN access, no question uses it.
    #[test]
    fn a_connection_to_a_lan_server_ends_with_the_choice_of_an_exit_node() {
        let resolver = ts_control::DnsResolver {
            transport: ts_control::ResolverTransport::Doh {
                url: "https://192.0.2.53/dns-query".to_owned(),
                bootstrap_resolution: Vec::new(),
            },
            use_with_exit_node: false,
        };
        let (select, exit_node) = watch::channel(None);
        let view = DnsView {
            tun: true,
            live_exit_node: Some(exit_node),
            exit_node_allow_lan_access: true,
            attached_subnets: Some(Arc::new(Mutex::new(vec!["192.0.2.0/24".parse().unwrap()]))),
            ..DnsView::default()
        };
        let connections = Connections::default();
        let server = || {
            let up = super::super::resolve_encrypted_upstream(Some(&view), &resolver).unwrap();
            connections.server(&view, &up)
        };
        let before = server();
        assert!(Arc::ptr_eq(&before, &server()));
        let id = ts_control::StableNodeId("exit".into());
        select.send_replace(Some(ts_control::ExitNodeSelector::StableId(id)));
        assert!(!Arc::ptr_eq(&before, &server()));
    }

    /// Names can lead to any number of servers. The one that is idle for the longest makes room, and one
    /// with a query does not.
    #[tokio::test(start_paused = true)]
    async fn the_number_of_kept_servers_has_a_limit() {
        let connections = Connections::default();
        let view = DnsView::default();
        let server = |n: usize| {
            let resolver = ts_control::DnsResolver {
                transport: ts_control::ResolverTransport::Doh {
                    url: format!("https://192.0.2.{n}/dns-query"),
                    bootstrap_resolution: vec![],
                },
                use_with_exit_node: false,
            };
            let up = super::super::resolve_encrypted_upstream(None, &resolver).unwrap();
            (connections.server(&view, &up), up.dial_addrs[0])
        };
        let mut peers = Vec::new();
        let busy = server(0).0;
        for n in 1..MAX_SERVERS {
            tokio::time::advance(Duration::from_millis(1)).await;
            let (server, to) = server(n);
            let (io, peer) = tokio::io::duplex(4096);
            peers.push(peer);
            server.keep(open(io).await.unwrap(), to).await;
        }
        let has = |n: usize| {
            let url = format!("https://192.0.2.{n}/dns-query");
            lock(&connections.0.servers)
                .iter()
                .any(|(key, _)| key.url == url)
        };
        // Asked again, so 2 is idle for longer than 1.
        tokio::time::advance(Duration::from_millis(1)).await;
        server(1);
        assert!((0..MAX_SERVERS).all(has));
        let newer = server(100).0;
        assert_eq!(lock(&connections.0.servers).len(), MAX_SERVERS);
        assert!(!has(2) && (0..MAX_SERVERS).filter(|n| *n != 2).all(has) && has(100));
        // Those with a query under way all stay, and the limit counts again after that.
        let all: Vec<_> = (0..2 * MAX_SERVERS).map(server).collect();
        for (server, to) in &all {
            let (io, peer) = tokio::io::duplex(4096);
            peers.push(peer);
            server.keep(open(io).await.unwrap(), *to).await;
        }
        assert_eq!(lock(&connections.0.servers).len(), 2 * MAX_SERVERS + 1);
        drop((all, busy, newer));
        server(200);
        assert_eq!(lock(&connections.0.servers).len(), MAX_SERVERS);
    }

    /// Each query hears of a change of network, also when more servers than the limit have one.
    #[test]
    fn a_change_of_network_reaches_every_query_under_way() {
        let connections = Connections::default();
        let view = DnsView::default();
        let servers = (0..=MAX_SERVERS).map(|n| {
            let resolver = ts_control::DnsResolver {
                transport: ts_control::ResolverTransport::Doh {
                    url: format!("https://192.0.2.{n}/dns-query"),
                    bootstrap_resolution: vec![],
                },
                use_with_exit_node: false,
            };
            let up = super::super::resolve_encrypted_upstream(None, &resolver).unwrap();
            connections.server(&view, &up)
        });
        let servers: Vec<_> = servers.collect();
        connections.network_changed();
        let missed = servers.iter().filter(|s| !*s.left.borrow()).count();
        assert_eq!(missed, 0);
    }

    /// The time without a query starts at the end of the last one, however it ended.
    #[tokio::test(start_paused = true)]
    async fn a_cancelled_query_keeps_the_connection_open() {
        let resolver = ts_control::DnsResolver {
            transport: ts_control::ResolverTransport::Doh {
                url: "https://192.0.2.1/dns-query".to_owned(),
                bootstrap_resolution: vec![],
            },
            use_with_exit_node: false,
        };
        let up = super::super::resolve_encrypted_upstream(None, &resolver).unwrap();
        let server = Connections::default().server(&DnsView::default(), &up);
        let (io, _peer) = tokio::io::duplex(4096);
        drop(server.keep(open(io).await.unwrap(), up.dial_addrs[0]).await);

        tokio::time::sleep(IDLE_TIMEOUT - Duration::from_secs(1)).await;
        let kept = server.kept().await.unwrap();
        let cancelled = timeout(Duration::from_millis(1), kept.exchange(&up, b"query")).await;
        assert!(cancelled.is_err());
        drop(kept);
        tokio::time::sleep(IDLE_TIMEOUT - Duration::from_secs(1)).await;
        assert!(
            server.kept.borrow().is_some(),
            "the query was 9 seconds ago"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(server.kept.borrow().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn plain_dns_is_reported_once_in_a_while_for_each_provider() {
        let connections = Connections::default();
        assert!(connections.report_plain_dns("a"));
        assert!(!connections.report_plain_dns("a"));
        assert!(connections.report_plain_dns("b"));
        tokio::time::advance(PLAIN_DNS_REPORT).await;
        assert!(connections.report_plain_dns("a"));
    }
}

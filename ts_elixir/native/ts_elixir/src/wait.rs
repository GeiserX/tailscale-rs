//! Waits that hold no thread of the BEAM.
//!
//! A NIF that waits holds a dirty IO thread. The VM has ten by default, and file access needs them
//! too, so ten waiting processes stop it. A [`Wait`] runs on the runtime instead and wakes its caller
//! with the message `{ref, :ready}`. The caller then takes the result with a NIF that never waits.
//! `Tailscale.Wait` is the Elixir half.
//!
//! The message does not carry the result. So one that comes too late, or that goes to a process that
//! was killed, loses nothing: the result stays where the next caller finds it.
//!
//! A [`Subscription`] is for what comes again and again: events, connections, data. A [`Call`] is for
//! a call with one result.

use std::{
    pin::{Pin, pin},
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll, Waker},
};

use rustler::{Encoder, Env, ResourceArc, Term, env::OwnedEnv};
use tailscale::WatchError;
use tokio::{sync::watch, task::AbortHandle};

use crate::{Result as ErlResult, TOKIO_RUNTIME, atoms};

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// A wait on the runtime for one process. It ends when it is cancelled or dropped. The process holds
/// the only reference, so the BEAM drops it when the process is killed.
pub(crate) struct Wait {
    /// Whether the message is still to be sent. The task sends while it holds the lock, so no message
    /// comes after [`cancel`](Self::cancel) has returned.
    open: Arc<Mutex<bool>>,
    task: AbortHandle,
}

#[rustler::resource_impl]
impl rustler::Resource for Wait {}

impl Wait {
    /// Run `ready` on the runtime, then send `{reference, :ready}` to the calling process.
    pub(crate) fn start(
        env: Env<'_>,
        reference: Term<'_>,
        ready: impl Future<Output = ()> + Send + 'static,
    ) -> Self {
        let caller = env.pid();
        let mut message = OwnedEnv::new();
        let reference = message.save(reference);
        Self::waking(ready, move || {
            // An error means that the caller is gone.
            let _gone = message.send_and_clear(&caller, |env| {
                (reference.load(env), atoms::ready()).encode(env)
            });
        })
    }

    /// Run `ready` on the runtime, then call `wake`.
    fn waking(
        ready: impl Future<Output = ()> + Send + 'static,
        wake: impl FnOnce() + Send + 'static,
    ) -> Self {
        let open = Arc::new(Mutex::new(true));
        let signal = Signal {
            open: Arc::clone(&open),
            wake: Some(wake),
        };
        let task = TOKIO_RUNTIME.spawn(async move {
            // Dropped, and so wakes the caller, when `ready` panics too. It would wait forever otherwise.
            let _signal = signal;
            ready.await;
        });
        Self {
            open,
            task: task.abort_handle(),
        }
    }

    /// End the wait. Returns whether it had ended by itself.
    pub(crate) fn cancel(&self) -> bool {
        let ended = !std::mem::replace(&mut *lock(&self.open), false);
        self.task.abort();
        ended
    }
}

/// Wakes the caller of a [`Wait`] when it is dropped, unless the wait was cancelled.
struct Signal<F: FnOnce()> {
    open: Arc<Mutex<bool>>,
    wake: Option<F>,
}

impl<F: FnOnce()> Drop for Signal<F> {
    fn drop(&mut self) {
        let mut open = lock(&self.open);
        if std::mem::replace(&mut *open, false)
            && let Some(wake) = self.wake.take()
        {
            wake();
        }
    }
}

impl Drop for Wait {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[rustler::nif]
fn wait_cancel(wait: ResourceArc<Wait>) -> rustler::Atom {
    wait.cancel();
    atoms::ok()
}

/// Makes the result of a [`Call`] a term.
type Answer = Box<dyn for<'a> FnOnce(Env<'a>) -> Term<'a> + Send>;

/// A call with one result that may take long. The caller waits for the message and then calls
/// `call_finish`. When it is killed instead, the call is dropped where it is.
pub(crate) struct Call {
    wait: Wait,
    answer: Arc<Mutex<Option<Answer>>>,
}

#[rustler::resource_impl]
impl rustler::Resource for Call {}

impl Call {
    /// Run `call` on the runtime, then send `{reference, :ready}` to the calling process. The result
    /// is `{:ok, value}`, with the value that `to_erl` makes, or `{:error, reason}`.
    ///
    /// The NIF makes `call` on the stack of a scheduler, which has 1 MB: a future of 100 KB or more has
    /// to be in a `Box` inside of it.
    pub(crate) fn start<T: Send + 'static>(
        env: Env<'_>,
        reference: Term<'_>,
        call: impl Future<Output = ErlResult<T>> + Send + 'static,
        to_erl: impl for<'a> FnOnce(Env<'a>, T) -> Term<'a> + Send + 'static,
    ) -> ResourceArc<Self> {
        let answer = Arc::new(Mutex::new(None));
        let slot = Arc::clone(&answer);
        let wait = Wait::start(env, reference, async move {
            let result = call.await;
            let answer: Answer = Box::new(move |env| match result {
                Ok(value) => (atoms::ok(), to_erl(env, value)).encode(env),
                Err(e) => (atoms::error(), e.to_string()).encode(env),
            });
            *lock(&slot) = Some(answer);
        });
        ResourceArc::new(Self { wait, answer })
    }
}

/// The result of a call, or `:timeout` when there is none yet. The call is over then.
#[rustler::nif]
fn call_finish(env: Env<'_>, call: ResourceArc<Call>) -> Term<'_> {
    let ended = call.wait.cancel();
    let answer = lock(&call.answer).take();
    match answer {
        Some(answer) => answer(env),
        None if ended => (atoms::error(), "the call failed unexpectedly").encode(env),
        None => atoms::timeout().encode(env),
    }
}

/// Where a [`Subscription`] gets its events.
pub(crate) trait Events: Send + 'static {
    type Event: Send + 'static;

    /// Wait for the next event. Dropped at any point, it must lose none.
    fn recv(&mut self) -> impl Future<Output = Result<Self::Event, WatchError>> + Send;
}

/// The events of one watch, and the device `D` that it keeps running until it is closed.
pub(crate) struct Subscription<E: Events, D> {
    queue: Arc<Queue<E>>,
    device: Mutex<Option<D>>,
}

struct Queue<E: Events> {
    inner: tokio::sync::Mutex<Inner<E>>,
    closed: watch::Sender<bool>,
}

struct Inner<E: Events> {
    /// `None` once closed.
    events: Option<E>,
    /// An event that a wait received and no caller has taken yet.
    next: Option<Result<E::Event, WatchError>>,
}

impl<E: Events, D> Subscription<E, D> {
    pub(crate) fn new(events: E, device: D) -> Self {
        Self {
            queue: Arc::new(Queue {
                inner: tokio::sync::Mutex::new(Inner {
                    events: Some(events),
                    next: None,
                }),
                closed: watch::Sender::new(false),
            }),
            device: Mutex::new(Some(device)),
        }
    }

    /// Take the next event, or `None` when there is none yet or a wait holds the queue: then
    /// [`ready`](Self::ready) tells when to try again. Never waits.
    pub(crate) fn take(&self) -> Option<Result<E::Event, WatchError>> {
        if *self.queue.closed.borrow() {
            // A wait that was abandoned after the close left them.
            self.clear();
            return Some(Err(WatchError::Closed));
        }
        let mut inner = self.queue.inner.try_lock().ok()?;
        if let Some(next) = inner.next.take() {
            return Some(next);
        }
        let Some(events) = inner.events.as_mut() else {
            return Some(Err(WatchError::Closed));
        };
        // A read may need the runtime, and this is a thread of the BEAM.
        let _runtime = TOKIO_RUNTIME.enter();
        match pin!(events.recv()).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(event) => Some(event),
            Poll::Pending => None,
        }
    }

    /// Wait until [`take`](Self::take) has something to say. Several can wait at once: every one of
    /// them ends when an event comes, and one caller gets it. Does not keep the device running.
    pub(crate) fn ready(&self) -> impl Future<Output = ()> + Send + use<E, D> {
        let queue = Arc::clone(&self.queue);
        async move {
            let mut closed = queue.closed.subscribe();
            let receive = async {
                let mut inner = queue.inner.lock().await;
                if inner.next.is_some() {
                    return;
                }
                if let Some(events) = inner.events.as_mut() {
                    // No await after this one, so a received event always lands in `next`.
                    inner.next = Some(events.recv().await);
                }
            };
            tokio::select! {
                biased;
                _ = closed.wait_for(|closed| *closed) => {}
                () = receive => {}
            }
            if *queue.closed.borrow() {
                queue.inner.lock().await.clear();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn is_free(&self) -> bool {
        self.queue.inner.try_lock().is_ok()
    }

    /// End the watch and every wait on it, and let go of the device.
    pub(crate) fn close(&self) {
        self.queue.closed.send_replace(true);
        self.clear();
        drop(lock(&self.device).take());
    }

    /// Drop the events of a closed watch. A wait that holds the lock does it itself.
    fn clear(&self) {
        if let Ok(mut inner) = self.queue.inner.try_lock() {
            inner.clear();
        }
    }
}

impl<E: Events> Inner<E> {
    fn clear(&mut self) {
        self.events = None;
        self.next = None;
    }
}

type Read<T> = Pin<Box<dyn Future<Output = ErlResult<T>> + Send>>;

/// The reads of a socket, as events: of a stream, of a listener or of a datagram socket.
///
/// A read is never abandoned once it has started, because it can already hold something it took off
/// the socket. When the wait that drives it ends, the read stays here and the next one goes on with
/// it.
pub(crate) struct Reads<T> {
    start: Box<dyn Fn() -> Read<T> + Send>,
    unfinished: Option<Read<T>>,
}

/// The receiving side of a socket. The socket's own resource keeps the device, if it has to.
pub(crate) type Inbound<T> = Subscription<Reads<T>, ()>;

impl<T: Send + 'static> Inbound<T> {
    /// Call `start` for each read.
    pub(crate) fn reading<F>(start: impl Fn() -> F + Send + 'static) -> Self
    where
        F: Future<Output = ErlResult<T>> + Send + 'static,
    {
        let reads = Reads {
            start: Box::new(move || Box::pin(start())),
            unfinished: None,
        };
        Self::new(reads, ())
    }

    /// [`take`](Self::take) for a socket.
    pub(crate) fn receive(&self) -> Option<ErlResult<T>> {
        let event = self.take()?;
        Some(event.unwrap_or_else(|closed| Err(closed.into())))
    }
}

impl<T: Send + 'static> Events for Reads<T> {
    /// A failed read is an event too: the socket may still work.
    type Event = ErlResult<T>;

    async fn recv(&mut self) -> Result<ErlResult<T>, WatchError> {
        let read = self.unfinished.get_or_insert_with(&self.start);
        let result = read.await;
        // No await from here on: a finished read always gives its result.
        self.unfinished = None;
        Ok(result)
    }
}

impl<T> Drop for Reads<T> {
    /// Take what an unfinished read may already have been given, so that it is dropped as well. A
    /// connection closes that way. Left in the read, it would stay open with no owner.
    fn drop(&mut self) {
        if let Some(mut read) = self.unfinished.take() {
            let _runtime = TOKIO_RUNTIME.enter();
            drop(read.as_mut().poll(&mut Context::from_waker(Waker::noop())));
        }
    }
}

/// The answer of a NIF that takes from a socket: `:wait`, what `ok` makes of the received, or
/// `{:error, reason}`.
pub(crate) fn received_to_erl<'a, T>(
    env: Env<'a>,
    received: Option<ErlResult<T>>,
    ok: impl FnOnce(T) -> Term<'a>,
) -> Term<'a> {
    match received {
        None => atoms::wait().encode(env),
        Some(Ok(received)) => ok(received),
        Some(Err(e)) => (atoms::error(), e.to_string()).encode(env),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{net::Ipv4Addr, time::Duration};

    use tokio::sync::mpsc;
    use ts_netstack_smoltcp::{
        CreateSocket as _, HasChannel as _,
        netcore::{Channel, Config, NetstackControl as _},
    };

    use super::*;
    use crate::{tcp, udp};

    /// Events sent by the test. The sender going away is the end of the watch.
    impl Events for mpsc::UnboundedReceiver<Result<u32, WatchError>> {
        type Event = u32;

        async fn recv(&mut self) -> Result<u32, WatchError> {
            let event = mpsc::UnboundedReceiver::recv(self).await;
            event.unwrap_or(Err(WatchError::Closed))
        }
    }

    type Receiver = mpsc::UnboundedReceiver<Result<u32, WatchError>>;

    type Sender = mpsc::UnboundedSender<Result<u32, WatchError>>;

    fn subscription() -> (Sender, Subscription<Receiver, Arc<()>>, Arc<()>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let device = Arc::new(());
        (tx, Subscription::new(rx, Arc::clone(&device)), device)
    }

    fn is_pending(wait: std::pin::Pin<&mut impl Future>) -> bool {
        wait.poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    }

    #[tokio::test]
    async fn an_event_that_no_caller_took_goes_to_the_next_one() {
        let (tx, watch, _device) = subscription();
        assert_eq!(watch.take(), None);
        // A wait that is cancelled before an event comes.
        {
            let mut wait = Box::pin(watch.ready());
            assert!(is_pending(wait.as_mut()));
            assert_eq!(watch.take(), None, "the wait has the queue");
        }
        // Two callers are woken and go away. The second wait must not replace the event.
        tx.send(Ok(1)).unwrap();
        tx.send(Ok(2)).unwrap();
        watch.ready().await;
        watch.ready().await;
        assert_eq!(watch.take(), Some(Ok(1)));
        assert_eq!(watch.take(), Some(Ok(2)), "taken without a wait");
        assert_eq!(watch.take(), None);
    }

    #[tokio::test]
    async fn every_wait_ends_when_an_event_comes() {
        let (tx, watch, _device) = subscription();
        let (mut a, mut b) = (Box::pin(watch.ready()), Box::pin(watch.ready()));
        assert!(is_pending(a.as_mut()) && is_pending(b.as_mut()));
        tx.send(Ok(7)).unwrap();
        let both = async { tokio::join!(a, b) };
        let limit = std::time::Duration::from_secs(10);
        tokio::time::timeout(limit, both)
            .await
            .expect("both waits end");
        assert_eq!(watch.take(), Some(Ok(7)));
        assert_eq!(watch.take(), None);
    }

    #[tokio::test]
    async fn lag_and_the_end_are_told_apart() {
        let (tx, watch, _device) = subscription();
        tx.send(Err(WatchError::Lagged)).unwrap();
        drop(tx);
        watch.ready().await;
        assert_eq!(watch.take(), Some(Err(WatchError::Lagged)));
        assert_eq!(watch.take(), Some(Err(WatchError::Closed)));
    }

    #[tokio::test]
    async fn close_lets_go_of_the_device_at_once_and_ends_every_wait() {
        let (tx, watch, device) = subscription();
        let mut wait = Box::pin(watch.ready());
        assert!(is_pending(wait.as_mut()));
        assert_eq!(Arc::strong_count(&device), 2, "kept running");

        watch.close();
        assert_eq!(Arc::strong_count(&device), 1, "released during a wait");
        assert_eq!(watch.take(), Some(Err(WatchError::Closed)));
        wait.await;
        assert!(tx.is_closed(), "the wait dropped the source");
        watch.ready().await;
        watch.close();
        assert_eq!(watch.take(), Some(Err(WatchError::Closed)));

        // A wait that is abandoned before it sees the close.
        let (tx, watch, _device) = subscription();
        let mut wait = Box::pin(watch.ready());
        assert!(is_pending(wait.as_mut()));
        watch.close();
        drop(wait);
        assert_eq!(watch.take(), Some(Err(WatchError::Closed)));
        assert!(tx.is_closed(), "the next call dropped the source");
    }

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(100, 64, 0, last)
    }

    /// Two in-memory network stacks that are wired together, with the addresses `ip(1)` and `ip(2)`.
    async fn stacks() -> (Channel, Channel) {
        let config = Config {
            tcp_buffer_size: 4096,
            ..Default::default()
        };
        let (mut a, mut b) = ts_netstack_smoltcp::piped_pair(config);
        let channels = (a.command_channel(), b.command_channel());
        tokio::spawn(async move { a.run_tokio().await });
        tokio::spawn(async move { b.run_tokio().await });
        channels.0.set_ips([ip(1).into()]).await.unwrap();
        channels.1.set_ips([ip(2).into()]).await.unwrap();
        channels
    }

    /// The two ends of a TCP connection between the [`stacks`].
    pub(crate) async fn connection() -> (
        tailscale::netstack::TcpStream,
        tailscale::netstack::TcpStream,
    ) {
        let (client, server) = stacks().await;
        let at = (ip(2), 80).into();
        let listener = server.tcp_listen(at).await.unwrap();
        tokio::try_join!(client.tcp_connect((ip(1), 0).into(), at), listener.accept()).unwrap()
    }

    pub(crate) async fn soon<T>(what: impl Future<Output = T>) -> T {
        let limit = Duration::from_secs(10);
        tokio::time::timeout(limit, what).await.expect("it ends")
    }

    /// Call `send` `count` times, each during a wait that is dropped at a different point of the
    /// delivery. Nothing polls the wait in between, so it may already hold what was sent. Return all
    /// that was received, once it is `enough`.
    pub(crate) async fn abandoning<T: Send + 'static>(
        inbound: &Inbound<T>,
        count: usize,
        mut send: impl AsyncFnMut(usize),
        enough: impl Fn(&[T]) -> bool,
    ) -> Vec<T> {
        let mut got = vec![];
        let mut abandoned = 0;
        for n in 0..count {
            let mut wait = Box::pin(inbound.ready());
            abandoned += usize::from(is_pending(wait.as_mut()));
            send(n).await;
            for _ in 0..n % 25 {
                tokio::task::yield_now().await;
            }
            drop(wait);
            got.extend(inbound.receive().map(|item| item.unwrap()));
        }
        assert!(abandoned > 0, "every wait ended before it was abandoned");
        while !enough(&got) {
            soon(inbound.ready()).await;
            got.extend(inbound.receive().map(|item| item.unwrap()));
        }
        got
    }

    /// A wait on `ready`, and a receiver that gets the wake-up.
    fn waking(
        ready: impl Future<Output = ()> + Send + 'static,
    ) -> (Wait, tokio::sync::oneshot::Receiver<()>) {
        let (tx, woken) = tokio::sync::oneshot::channel();
        (Wait::waking(ready, move || tx.send(()).unwrap()), woken)
    }

    #[tokio::test]
    async fn a_call_that_panics_wakes_its_caller() {
        let (wait, woken) = waking(async { panic!("on purpose") });
        soon(woken).await.expect("a wake-up");
        assert!(wait.cancel(), "it ended by itself");
    }

    #[tokio::test]
    async fn a_cancelled_wait_wakes_nobody() {
        let (wait, woken) = waking(std::future::pending());
        assert!(!wait.cancel(), "it had not ended");
        assert!(soon(woken).await.is_err(), "no wake-up");
    }

    #[tokio::test]
    async fn abandoned_waits_lose_no_byte_of_a_stream() {
        let (client, server) = connection().await;
        let received = tcp::receiving(&Arc::new(server));
        let want: String = (0..300).map(|n| format!("{n};")).collect();
        let send = async |n| {
            let item = format!("{n};");
            assert_eq!(client.send(item.as_bytes()).await.unwrap(), item.len());
        };
        let len = |got: &[crate::Bytes]| got.iter().map(|chunk| chunk.0.len()).sum::<usize>();
        let got = abandoning(&received, 300, send, |got| len(got) >= want.len()).await;
        let got = got.into_iter().flat_map(|chunk| chunk.0).collect();
        assert_eq!(String::from_utf8(got).unwrap(), want);

        // The end of the stream is told to every call, not only to the first.
        drop(client);
        for _ in 0..2 {
            soon(received.ready()).await;
            assert_eq!(received.receive().unwrap().unwrap().0, b"");
        }
    }

    #[tokio::test]
    async fn abandoned_waits_lose_no_datagram() {
        let (a, b) = stacks().await;
        let sender = a.udp_bind((ip(1), 1001).into()).await.unwrap();
        let receiver = b.udp_bind((ip(2), 53).into()).await.unwrap();
        let received = udp::receiving(&Arc::new(receiver));
        let send = async |n: usize| {
            let msg = n.to_string();
            let sent = sender.send_to((ip(2), 53).into(), msg.as_bytes()).await;
            sent.unwrap();
        };
        // Few at a time, because a socket drops datagrams when it has too many.
        for _ in 0..10 {
            let got = abandoning(&received, 30, send, |got| got.len() == 30).await;
            for (n, (who, msg)) in got.into_iter().enumerate() {
                assert_eq!((who, msg.0), (sender.local_addr(), n.to_string().into()));
            }
        }
    }

    #[tokio::test]
    async fn abandoned_waits_lose_no_connection() {
        let (client, server) = stacks().await;
        let at = (ip(2), 80).into();
        let accepted = tcp::accepting(&Arc::new(server.tcp_listen(at).await.unwrap()));
        let mut clients = vec![];
        let connect = async |_| {
            let connection = client.tcp_connect((ip(1), 0).into(), at).await;
            clients.push(connection.unwrap());
        };
        let got = abandoning(&accepted, 100, connect, |got| got.len() == 100).await;
        for (client, server) in clients.iter().zip(&got) {
            assert_eq!(client.local_addr(), server.remote_addr());
        }
    }

    /// A connection that an abandoned wait was already given closes with the listener.
    #[tokio::test]
    async fn a_dropped_listener_closes_the_connection_it_was_given() {
        let (client, server) = stacks().await;
        let at = (ip(2), 80).into();
        let accepted = tcp::accepting(&Arc::new(server.tcp_listen(at).await.unwrap()));
        assert!(is_pending(Box::pin(accepted.ready()).as_mut()));

        let stream = client.tcp_connect((ip(1), 0).into(), at).await.unwrap();
        // Long enough for the network stack to answer the `accept`.
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(accepted);
        let end = soon(stream.recv_bytes()).await;
        assert!(end.is_err() || end.unwrap().is_empty());
    }

    /// A read that fails is the answer of one call. The next one reads again.
    #[tokio::test]
    async fn a_failed_read_does_not_end_the_socket() {
        let results = Mutex::new(vec![Ok(2), Err("broken".into()), Ok(1)]);
        let inbound = Inbound::reading(move || std::future::ready(lock(&results).pop().unwrap()));
        assert_eq!(inbound.receive().unwrap().unwrap(), 1);
        let error = inbound.receive().unwrap().unwrap_err();
        assert_eq!(error.to_string(), "broken");
        assert_eq!(inbound.receive().unwrap().unwrap(), 2);
    }
}

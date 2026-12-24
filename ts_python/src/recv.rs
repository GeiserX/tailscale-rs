//! Receiving so that a cancelled call loses nothing.

use std::{
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Waker},
};

use pyo3::{IntoPyObjectExt as _, prelude::*};
use pyo3_async_runtimes::tokio::get_runtime;

use crate::{awaitable::Source, py_value_err};

/// What one read gave: an item, or the text of the error.
type Outcome<T> = Result<T, String>;
type Read<T> = Pin<Box<dyn Future<Output = Outcome<T>> + Send>>;

/// The receiving side of a socket: of a stream, whose items are chunks of bytes, of a listener,
/// or of a datagram socket.
///
/// A read is never abandoned once it has started, because it can already hold an item it took off
/// the socket. When the call that waits for it is cancelled, the read stays here, and the next call
/// goes on with it.
pub(crate) struct Reader<T> {
    start: Box<dyn Fn() -> Read<T> + Send + Sync>,
    /// The read in progress. Locked by the one [`ready`](Source::ready) call that drives it.
    reading: tokio::sync::Mutex<Option<Read<T>>>,
    /// The result of the last read, until a call takes it. No read starts before that.
    next: Mutex<Option<Outcome<T>>>,
}

impl<T: Send + 'static> Reader<T> {
    /// A reader that calls `start` for each read.
    pub(crate) fn new<F>(start: impl Fn() -> F + Send + Sync + 'static) -> Arc<Self>
    where
        F: Future<Output = Outcome<T>> + Send + 'static,
    {
        Arc::new(Self {
            start: Box::new(move || Box::pin(start())),
            reading: Default::default(),
            next: Default::default(),
        })
    }

    fn next(&self) -> MutexGuard<'_, Option<Outcome<T>>> {
        self.next.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn read(&self) {
        let mut reading = self.reading.lock().await;
        if self.next().is_some() {
            return;
        }
        let outcome = reading.get_or_insert_with(&self.start).await;
        // No await from here on: a finished read always gets to `next`.
        *reading = None;
        *self.next() = Some(outcome);
    }
}

impl<T> Drop for Reader<T> {
    /// Take the item an unfinished read may already have been given, so that it is dropped as
    /// well. A connection closes that way. Left in the read, it would stay open with no owner.
    fn drop(&mut self) {
        if let Some(mut read) = self.reading.get_mut().take() {
            let _runtime = get_runtime().enter();
            drop(read.as_mut().poll(&mut Context::from_waker(Waker::noop())));
        }
    }
}

impl<T> Source for Reader<T>
where
    T: for<'py> IntoPyObject<'py> + Send + 'static,
{
    fn take(&self, py: Python<'_>) -> Option<PyResult<Py<PyAny>>> {
        let outcome = self.next().take()?;
        Some(match outcome {
            Ok(item) => item.into_py_any(py),
            Err(e) => Err(py_value_err(e)),
        })
    }

    fn ready(self: Arc<Self>) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move { self.read().await })
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, task::Poll};

    use tokio::sync::Semaphore;
    use ts_netstack_smoltcp::{
        CreateSocket as _, HasChannel as _,
        netcore::{Channel, Config, NetstackControl as _},
    };

    use super::*;
    use crate::{
        funnel::FunnelStream,
        tcp::{TcpListener, TcpStream},
        udp::UdpSocket,
    };

    /// A stream whose reads take their bytes at once and deliver them when `deliver` lets them.
    fn slow(chunks: &[&'static [u8]]) -> (Arc<Reader<Vec<u8>>>, Arc<Semaphore>) {
        let deliver = Arc::new(Semaphore::new(0));
        let stream: Mutex<VecDeque<_>> = Mutex::new(chunks.iter().copied().collect());
        let reader = Reader::new({
            let deliver = Arc::clone(&deliver);
            move || {
                let taken = stream.lock().unwrap().pop_front().unwrap_or_default();
                let deliver = Arc::clone(&deliver);
                async move {
                    deliver.acquire().await.unwrap().forget();
                    Ok(taken.to_vec())
                }
            }
        });
        (reader, deliver)
    }

    /// A wait dropped while its read already has bytes leaves them for the next one.
    #[tokio::test]
    async fn a_dropped_wait_keeps_the_read_it_started() {
        let (reader, deliver) = slow(&[b"one", b"two"]);
        for want in [b"one", b"two"] {
            for _ in 0..3 {
                let mut wait = Arc::clone(&reader).ready();
                assert_eq!(futures_poll(&mut wait).await, Poll::Pending);
            }
            deliver.add_permits(1);
            Arc::clone(&reader).ready().await;
            // Dropped after its read finished, before anyone took the bytes.
            assert_eq!(reader.next().clone(), Some(Ok(want.to_vec())));
            Arc::clone(&reader).ready().await;
            assert_eq!(reader.next().take(), Some(Ok(want.to_vec())));
        }
    }

    /// Two waits share one read: the second does not start another over a result nobody took.
    #[tokio::test]
    async fn two_waits_share_a_read() {
        let (reader, deliver) = slow(&[b"one", b"two"]);
        deliver.add_permits(2);
        tokio::join!(Arc::clone(&reader).ready(), Arc::clone(&reader).ready());
        assert_eq!(reader.next().take(), Some(Ok(b"one".to_vec())));
        Arc::clone(&reader).ready().await;
        assert_eq!(reader.next().take(), Some(Ok(b"two".to_vec())));
    }

    fn ip(last: u8) -> std::net::Ipv4Addr {
        std::net::Ipv4Addr::new(100, 64, 0, last)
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

    /// A node that connects to the listener next to it.
    #[pyclass]
    struct Dialer(Channel);

    #[pymethods]
    impl Dialer {
        fn connect(&self) -> TcpStream {
            let dial = self.0.tcp_connect((ip(1), 0).into(), (ip(2), 80).into());
            TcpStream::new(get_runtime().block_on(dial).unwrap())
        }
    }

    #[pyfunction]
    fn listen() -> (Dialer, TcpListener) {
        get_runtime().block_on(async {
            let (client, server) = stacks().await;
            let listener = server.tcp_listen((ip(2), 80).into()).await.unwrap();
            (Dialer(client), TcpListener::new(listener))
        })
    }

    /// Two sockets on one node to send from, and one on another to receive on.
    #[pyfunction]
    fn udp_sockets() -> (UdpSocket, UdpSocket, UdpSocket) {
        get_runtime().block_on(async {
            let (a, b) = stacks().await;
            let bind = async |on: &Channel, at| {
                UdpSocket::new(on.udp_bind(std::net::SocketAddr::from(at)).await.unwrap())
            };
            (
                bind(&a, (ip(1), 1001)).await,
                bind(&a, (ip(1), 1002)).await,
                bind(&b, (ip(2), 53)).await,
            )
        })
    }

    /// The two ends of a TCP connection.
    #[pyfunction]
    fn tcp_pair() -> (TcpStream, TcpStream) {
        get_runtime().block_on(async {
            let (client, server) = stacks().await;
            let at = (ip(2), 80).into();
            let listener = server.tcp_listen(at).await.unwrap();
            let (client, server) =
                tokio::try_join!(client.tcp_connect((ip(1), 0).into(), at), listener.accept())
                    .unwrap();
            (TcpStream::new(client), TcpStream::new(server))
        })
    }

    /// The two ends of a connection a Funnel listener accepted.
    #[pyfunction]
    fn funnel_pair() -> (FunnelStream, FunnelStream) {
        let (a, b) = tokio::io::duplex(1 << 16);
        let [a, b] = [a, b].map(|stream| {
            FunnelStream::new(ts_runtime::funnel::FunnelAccepted {
                target: "node.example.ts.net:443".into(),
                src: "192.0.2.1:1234".into(),
                stream: Box::new(stream),
            })
        });
        (a, b)
    }

    /// Run `main` of a Python program that has the functions above.
    fn run(program: &str) {
        Python::initialize();
        Python::attach(|py| {
            let globals = pyo3::types::PyDict::new(py);
            let functions = [
                pyo3::wrap_pyfunction!(listen, py),
                pyo3::wrap_pyfunction!(udp_sockets, py),
                pyo3::wrap_pyfunction!(tcp_pair, py),
                pyo3::wrap_pyfunction!(funnel_pair, py),
            ];
            for function in functions {
                let function = function.unwrap();
                let name = function.getattr("__name__").unwrap();
                globals.set_item(name, function).unwrap();
            }
            let program = std::ffi::CString::new(format!("{PRELUDE}{program}")).unwrap();
            if let Err(e) = py.run(&program, Some(&globals), None) {
                e.print(py);
                panic!("the program failed");
            }
        });
    }

    const PRELUDE: &str = r#"
import asyncio, gc

async def cancelling(count, receive, send, most=None):
    """Cancel each of `count` calls of `receive` around the moment `send` gives it something.
    Leave at most `most` things unreceived at a time. Return all that was received."""
    got, cancelled = [], 0
    for n in range(count):
        task = asyncio.ensure_future(receive())
        await asyncio.sleep(0)
        await send(n)
        # Spin, not sleep: cancel at a different point of the delivery each time.
        for _ in range(n % 25):
            await asyncio.sleep(0)
        task.cancel()
        try:
            got.append(await task)
        except asyncio.CancelledError:
            cancelled += 1
        while most is not None and n + 1 - len(got) > most:
            got.append(await asyncio.wait_for(receive(), 10))
    assert cancelled > 0, "nothing was cancelled"
    return got
"#;

    /// Every byte arrives once and in order.
    #[test]
    fn python_cancels_recv_without_losing_or_repeating_a_byte() {
        run(r#"
async def check(sender, receiver):
    async def send(n):
        assert await sender.send(b"%d;" % n) == len(b"%d;" % n)
    got = b"".join(await cancelling(500, receiver.recv, send))
    want = b"".join(b"%d;" % n for n in range(500))
    while len(got) < len(want):
        got += await asyncio.wait_for(receiver.recv(), 10)
    assert got == want, got

async def main():
    await check(*tcp_pair())
    await check(*funnel_pair())

asyncio.run(main())
"#);
    }

    /// Every connection arrives once and in order, and works.
    #[test]
    fn python_cancels_accept_without_losing_a_connection() {
        run(r#"
async def main():
    dialer, listener = listen()
    clients = []
    async def connect(n):
        clients.append(dialer.connect())
    accepted = await cancelling(200, listener.accept, connect)
    while len(accepted) < len(clients):
        accepted.append(await asyncio.wait_for(listener.accept(), 10))
    for n, (client, server) in enumerate(zip(clients, accepted, strict=True)):
        assert server.remote_addr() == client.local_addr(), n
        await client.send(b"%d" % n)
        assert await asyncio.wait_for(server.recv(), 10) == b"%d" % n

asyncio.run(main())
"#);
    }

    /// Every datagram arrives once, with the address of the socket that sent it, and in the order
    /// that socket sent them.
    #[test]
    fn python_cancels_recvfrom_without_losing_a_datagram_or_its_sender() {
        run(r#"
async def main():
    *senders, receiver = udp_sockets()
    async def send(n):
        await senders[n % 2].sendto(receiver.local_addr(), b"%d" % n)
    # The socket holds 32 datagrams and drops those that come after them.
    got = await cancelling(500, receiver.recvfrom, send, 16)
    while len(got) < 500:
        got.append(await asyncio.wait_for(receiver.recvfrom(), 10))
    for i, sender in enumerate(senders):
        want = [b"%d" % n for n in range(i, 500, 2)]
        assert [msg for msg, who in got if who == sender.local_addr()] == want, got

asyncio.run(main())
"#);
    }

    /// A running loop keeps a task that waits in `recv`, also when the program does not.
    #[test]
    fn a_running_loop_keeps_the_task_of_a_pending_recv() {
        run(r#"
async def main():
    peer, stream = tcp_pair()
    got = asyncio.get_running_loop().create_future()
    async def read(stream):
        got.set_result(await stream.recv())
    asyncio.ensure_future(read(stream))
    del stream
    await asyncio.sleep(0.01)
    gc.collect()
    await peer.send(b"hello")
    assert await asyncio.wait_for(got, 10) == b"hello"

asyncio.run(main())
"#);
    }

    /// A connection that a cancelled `accept` was already given closes with the listener.
    #[tokio::test]
    async fn a_dropped_listener_closes_the_connection_it_was_given() {
        let (client, server) = stacks().await;
        let at = (ip(2), 80).into();
        let listener = TcpListener::new(server.tcp_listen(at).await.unwrap());
        let mut wait = Arc::clone(&listener.accepted).ready();
        assert_eq!(futures_poll(&mut wait).await, Poll::Pending);
        drop(wait);

        let stream = client.tcp_connect((ip(1), 0).into(), at).await.unwrap();
        // Long enough for the network stack to answer the `accept`.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        drop(listener);
        let end = tokio::time::timeout(std::time::Duration::from_secs(10), stream.recv_bytes());
        let end = end.await.expect("the connection is still open");
        assert!(end.is_err() || end.unwrap().is_empty());
    }

    /// Poll `wait` once.
    async fn futures_poll<F: Future + Unpin>(wait: &mut F) -> Poll<F::Output> {
        std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut *wait).poll(cx))).await
    }
}

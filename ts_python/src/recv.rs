//! Reading a stream so that a cancelled `recv` loses no byte.

use std::{
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
};

use pyo3::{prelude::*, types::PyBytes};

use crate::{awaitable::Source, py_value_err};

/// What one read gave: the bytes, or the text of the error.
type Chunk = Result<Vec<u8>, String>;
type Read = Pin<Box<dyn Future<Output = Chunk> + Send>>;

/// The reading side of a stream.
///
/// A read is never abandoned once it has started, because it can already hold bytes it took off the
/// stream. When the `recv` that waits for it is cancelled, the read stays here, and the next `recv`
/// goes on with it.
pub(crate) struct Reader {
    start: Box<dyn Fn() -> Read + Send + Sync>,
    /// The read in progress. Locked by the one [`ready`](Source::ready) call that drives it.
    reading: tokio::sync::Mutex<Option<Read>>,
    /// The result of the last read, until a `recv` takes it. No read starts before that.
    next: Mutex<Option<Chunk>>,
}

impl Reader {
    /// A reader that calls `start` for each read.
    pub(crate) fn new<F>(start: impl Fn() -> F + Send + Sync + 'static) -> Arc<Self>
    where
        F: Future<Output = Chunk> + Send + 'static,
    {
        Arc::new(Self {
            start: Box::new(move || Box::pin(start())),
            reading: Default::default(),
            next: Default::default(),
        })
    }

    fn next(&self) -> MutexGuard<'_, Option<Chunk>> {
        self.next.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn read(&self) {
        let mut reading = self.reading.lock().await;
        if self.next().is_some() {
            return;
        }
        let chunk = reading.get_or_insert_with(&self.start).await;
        // No await from here on: a finished read always gets to `next`.
        *reading = None;
        *self.next() = Some(chunk);
    }
}

impl Source for Reader {
    fn take(&self, py: Python<'_>) -> Option<PyResult<Py<PyAny>>> {
        let chunk = self.next().take()?;
        Some(match chunk {
            Ok(bytes) => Ok(PyBytes::new(py, &bytes).into_any().unbind()),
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

    use pyo3_async_runtimes::tokio::get_runtime;
    use tokio::sync::Semaphore;
    use ts_netstack_smoltcp::{CreateSocket as _, HasChannel as _, netcore::NetstackControl as _};

    use super::*;
    use crate::{funnel::FunnelStream, tcp::TcpStream};

    /// A stream whose reads take their bytes at once and deliver them when `deliver` lets them.
    fn slow(chunks: &[&'static [u8]]) -> (Arc<Reader>, Arc<Semaphore>) {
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

    /// The two ends of a TCP connection between two in-memory network stacks.
    #[pyfunction]
    fn tcp_pair() -> (TcpStream, TcpStream) {
        get_runtime().block_on(async {
            let (mut a, mut b) = ts_netstack_smoltcp::piped_pair(Default::default());
            let (client, server) = (a.command_channel(), b.command_channel());
            tokio::spawn(async move { a.run_tokio().await });
            tokio::spawn(async move { b.run_tokio().await });
            let ip = |last| std::net::Ipv4Addr::new(100, 64, 0, last);
            client.set_ips([ip(1).into()]).await.unwrap();
            server.set_ips([ip(2).into()]).await.unwrap();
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

    /// What a Python program sees: it cancels a `recv` around the moment its bytes arrive, and
    /// still gets every byte once and in order.
    #[test]
    fn python_cancels_recv_without_losing_or_repeating_a_byte() {
        Python::initialize();
        Python::attach(|py| {
            let globals = pyo3::types::PyDict::new(py);
            let tcp = pyo3::wrap_pyfunction!(tcp_pair, py).unwrap();
            let funnel = pyo3::wrap_pyfunction!(funnel_pair, py).unwrap();
            globals.set_item("tcp_pair", tcp).unwrap();
            globals.set_item("funnel_pair", funnel).unwrap();
            let script = std::ffi::CString::new(SCRIPT).unwrap();
            if let Err(e) = py.run(&script, Some(&globals), None) {
                e.print(py);
                panic!("the script failed");
            }
        });
    }

    const SCRIPT: &str = r#"
import asyncio

async def check(name, sender, receiver):
    sent, got, cancelled = b"", b"", 0
    for n in range(500):
        task = asyncio.ensure_future(receiver.recv())
        await asyncio.sleep(0)
        msg = b"%d;" % n
        assert await sender.send(msg) == len(msg)
        sent += msg
        # Spin, not sleep: cancel at a different point of the delivery each time.
        for _ in range(n % 25):
            await asyncio.sleep(0)
        task.cancel()
        try:
            got += await task
        except asyncio.CancelledError:
            cancelled += 1
    while len(got) < len(sent):
        got += await asyncio.wait_for(receiver.recv(), 10)
    assert got == sent, (name, got)
    assert cancelled > 0, (name, "nothing was cancelled")

async def main():
    await check("tcp", *tcp_pair())
    await check("funnel", *funnel_pair())

asyncio.run(main())
"#;

    /// Poll `wait` once.
    async fn futures_poll<F: Future + Unpin>(wait: &mut F) -> Poll<F::Output> {
        std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut *wait).poll(cx))).await
    }
}

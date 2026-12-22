use std::sync::{Arc, Mutex, MutexGuard};

use pyo3::{exceptions::PyStopIteration, prelude::*};
use pyo3_async_runtimes::tokio::{future_into_py, get_runtime};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadHalf, WriteHalf},
    sync::{mpsc, watch},
};

use ts_runtime::{funnel::FunnelAccepted, serve::AsyncReadWrite};

use crate::{PyFut, py_value_err};

/// The most bytes one [`FunnelStream::recv`] returns.
const RECV_CHUNK: usize = 16 * 1024;

/// What an accepted connection waits in until Python takes it.
struct Queue<T> {
    /// Locked by the one [`ready`](Self::ready) call that waits for the next item.
    incoming: tokio::sync::Mutex<Option<mpsc::Receiver<T>>>,
    /// The next item, received but not taken. An item leaves only through [`take`](Self::take), so
    /// a cancelled wait loses nothing.
    next: Mutex<Option<T>>,
    closed: watch::Sender<bool>,
}

/// The answer of [`Queue::take`].
#[derive(Debug, PartialEq)]
enum Taken<T> {
    Item(T),
    /// Wait for [`Queue::ready`], then try again.
    Empty,
    Closed,
}

impl<T> Queue<T> {
    fn new(incoming: mpsc::Receiver<T>) -> Self {
        Self {
            incoming: tokio::sync::Mutex::new(Some(incoming)),
            next: Mutex::new(None),
            closed: watch::Sender::new(false),
        }
    }

    fn next(&self) -> MutexGuard<'_, Option<T>> {
        self.next.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn take(&self) -> Taken<T> {
        if *self.closed.borrow() {
            return Taken::Closed;
        }
        self.next().take().map_or(Taken::Empty, Taken::Item)
    }

    /// Wait until [`take`](Self::take) has something to say. Several calls may wait at once: all of
    /// them return, and those that find the item gone wait again.
    async fn ready(&self) {
        let mut closed = self.closed.subscribe();
        let receive = async {
            let mut incoming = self.incoming.lock().await;
            if self.next().is_some() {
                return;
            }
            let item = match incoming.as_mut() {
                Some(incoming) => incoming.recv().await,
                None => None,
            };
            // No await from here on: a received item always gets to `next`.
            match item {
                Some(item) => *self.next() = Some(item),
                None => {
                    self.closed.send_replace(true);
                }
            }
        };
        tokio::select! {
            biased;
            _ = closed.wait_for(|closed| *closed) => {}
            () = receive => {}
        }
    }

    /// End every wait, then drop the receiver, which is what stops a Funnel listener.
    async fn close(&self) {
        self.closed.send_replace(true);
        // Free as soon as a waiting `ready` has seen the line above.
        self.incoming.lock().await.take();
        self.next().take();
    }
}

/// A Tailscale Funnel listener.
///
/// It listens until `close` is called or this object is collected. A pending `accept` does not keep
/// it alive: hold on to the listener for as long as the program should listen.
#[pyclass(frozen, module = "_internal")]
pub struct FunnelListener {
    queue: Arc<Queue<FunnelAccepted>>,
}

impl FunnelListener {
    pub(crate) fn new(incoming: mpsc::Receiver<FunnelAccepted>) -> Self {
        Self {
            queue: Arc::new(Queue::new(incoming)),
        }
    }
}

impl Drop for FunnelListener {
    fn drop(&mut self) {
        // A pending `accept` still holds the queue, so letting go of it here is not enough.
        let queue = Arc::clone(&self.queue);
        get_runtime().spawn(async move { queue.close().await });
    }
}

#[pymethods]
impl FunnelListener {
    /// Accept a new incoming connection, as a `FunnelStream`.
    ///
    /// Blocks indefinitely until a connection is ready to be accepted. Raises `ValueError` once the
    /// listener is closed, or replaced by a new `listen_funnel` call. Cancelling it loses no
    /// connection: the next `accept` gets it.
    pub fn accept(&self) -> Accept {
        Accept {
            queue: Arc::clone(&self.queue),
            waiting: None,
        }
    }

    /// Stop listening. Accepted streams stay open; a connection that was not accepted yet is
    /// dropped.
    pub fn close<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let queue = Arc::clone(&self.queue);

        future_into_py(py, async move {
            queue.close().await;
            Ok(())
        })
    }
}

/// What `FunnelListener.accept` returns, to be awaited.
///
/// Not a future of [`future_into_py`]: when Python cancels one of those while its result is on the
/// way, the result is dropped. This takes the connection on the event loop, in the same step that
/// hands it to the caller.
#[pyclass(module = "_internal")]
pub struct Accept {
    queue: Arc<Queue<FunnelAccepted>>,
    /// The iterator of the Python future that waits for [`Queue::ready`].
    waiting: Option<Py<PyAny>>,
}

#[pymethods]
impl Accept {
    fn __await__(this: PyRef<'_, Self>) -> PyRef<'_, Self> {
        this
    }

    fn __iter__(this: PyRef<'_, Self>) -> PyRef<'_, Self> {
        this
    }

    /// One step of the await: the future to wait for, or `StopIteration` with the connection.
    fn __next__(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        loop {
            if let Some(waiting) = &self.waiting {
                match waiting.call_method0(py, "__next__") {
                    Err(e) if e.is_instance_of::<PyStopIteration>(py) => self.waiting = None,
                    step => return step,
                }
            }
            match self.queue.take() {
                Taken::Item(accepted) => {
                    let stream = Py::new(py, FunnelStream::new(accepted))?;
                    return Err(PyStopIteration::new_err((stream,)));
                }
                Taken::Closed => return Err(py_value_err("the funnel listener is closed")),
                Taken::Empty => {
                    let queue = Arc::clone(&self.queue);
                    let ready = future_into_py(py, async move {
                        queue.ready().await;
                        Ok(())
                    })?;
                    self.waiting = Some(ready.call_method0("__await__")?.unbind());
                }
            }
        }
    }
}

/// The two directions of a stream, so that a pending read does not hold up a write.
struct Stream<S> {
    read: tokio::sync::Mutex<ReadHalf<S>>,
    write: tokio::sync::Mutex<WriteHalf<S>>,
}

impl<S: AsyncRead + AsyncWrite> Stream<S> {
    fn new(stream: S) -> Self {
        let (read, write) = tokio::io::split(stream);
        Self {
            read: tokio::sync::Mutex::new(read),
            write: tokio::sync::Mutex::new(write),
        }
    }

    async fn send(&self, msg: &[u8]) -> std::io::Result<usize> {
        let mut write = self.write.lock().await;
        let n = write.write(msg).await?;
        // TLS may hold a record back until it is told to send it.
        write.flush().await?;
        Ok(n)
    }

    async fn recv(&self) -> std::io::Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(RECV_CHUNK);
        self.read.lock().await.read_buf(&mut buf).await?;
        Ok(buf)
    }

    async fn close(&self) -> std::io::Result<()> {
        self.write.lock().await.shutdown().await
    }
}

/// A connection a `FunnelListener` accepted. TLS is already terminated.
#[pyclass(frozen, module = "_internal")]
pub struct FunnelStream {
    /// The `host:port` the client connected to.
    #[pyo3(get)]
    target: String,
    /// The client's `ip:port`.
    #[pyo3(get)]
    src: String,
    stream: Arc<Stream<Box<dyn AsyncReadWrite>>>,
}

impl FunnelStream {
    fn new(accepted: FunnelAccepted) -> Self {
        Self {
            target: accepted.target,
            src: accepted.src,
            stream: Arc::new(Stream::new(accepted.stream)),
        }
    }
}

#[pymethods]
impl FunnelStream {
    /// Send bytes to the stream, returning the number of bytes transmitted.
    pub fn send<'p>(&self, py: Python<'p>, msg: &[u8]) -> PyFut<'p> {
        let stream = Arc::clone(&self.stream);
        let msg = msg.to_vec();

        future_into_py(
            py,
            async move { stream.send(&msg).await.map_err(py_value_err) },
        )
    }

    /// Receive bytes from the stream. Returns no bytes once the client has finished sending.
    pub fn recv<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let stream = Arc::clone(&self.stream);

        future_into_py(py, async move { stream.recv().await.map_err(py_value_err) })
    }

    /// Finish sending, so the client sees the end of the stream. `recv` still works.
    pub fn close<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let stream = Arc::clone(&self.stream);

        future_into_py(
            py,
            async move { stream.close().await.map_err(py_value_err) },
        )
    }

    fn __repr__(&self) -> String {
        format!("tailscale.FunnelStream({} -> {})", self.src, self.target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The queue keeps the receiver, so the listener behind it lives, until it is closed. Closing
    /// also ends a wait.
    #[tokio::test]
    async fn the_queue_stays_open_until_it_is_closed() {
        let (tx, rx) = mpsc::channel(1);
        let queue = Arc::new(Queue::new(rx));
        assert_eq!(queue.take(), Taken::Empty);
        tx.send(1).await.unwrap();
        queue.ready().await;
        assert_eq!(queue.take(), Taken::Item(1));
        assert!(!tx.is_closed(), "still listening after a connection");

        let waiting = tokio::spawn({
            let queue = Arc::clone(&queue);
            async move { queue.ready().await }
        });
        tokio::task::yield_now().await;
        queue.close().await;
        waiting.await.unwrap();
        assert!(tx.is_closed(), "closing stops the listener");
        assert_eq!(queue.take(), Taken::Closed);
    }

    /// The engine ends the queue when a new listener takes over. What it had delivered comes first.
    #[tokio::test]
    async fn the_queue_ends_after_its_last_item() {
        let (tx, rx) = mpsc::channel(1);
        let queue = Queue::new(rx);
        tx.send(1).await.unwrap();
        drop(tx);
        queue.ready().await;
        assert_eq!(queue.take(), Taken::Item(1));
        queue.ready().await;
        assert_eq!(queue.take(), Taken::Closed);
    }

    /// One item wakes both waits. One takes it, and the other can wait again.
    #[tokio::test]
    async fn two_waits_share_the_queue() {
        let (tx, rx) = mpsc::channel(1);
        let queue = Queue::new(rx);
        let send = async { tx.send(1).await.unwrap() };
        tokio::join!(queue.ready(), queue.ready(), send);
        assert_eq!(queue.take(), Taken::Item(1));
        assert_eq!(queue.take(), Taken::Empty);
        let send = async { tx.send(2).await.unwrap() };
        tokio::join!(queue.ready(), send);
        assert_eq!(queue.take(), Taken::Item(2));
    }

    /// The other end of a listener, for the script below.
    #[pyclass]
    struct Engine(Mutex<Option<mpsc::Sender<FunnelAccepted>>>);

    #[pymethods]
    impl Engine {
        /// Deliver a connection whose client sends its own name.
        fn connect(&self, src: &str) -> bool {
            let (ours, theirs) = tokio::io::duplex(64);
            let name = src.as_bytes().to_vec();
            get_runtime().spawn(async move {
                let mut theirs = theirs;
                theirs.write_all(&name).await.unwrap();
            });
            let accepted = FunnelAccepted {
                target: "node.example.ts.net:443".into(),
                src: src.into(),
                stream: Box::new(ours),
            };
            let engine = self.0.lock().unwrap();
            engine.as_ref().unwrap().try_send(accepted).is_ok()
        }

        /// Whether the listener is gone.
        fn stopped(&self) -> bool {
            self.0.lock().unwrap().as_ref().unwrap().is_closed()
        }
    }

    #[pyfunction]
    fn listen() -> (Engine, FunnelListener) {
        let (tx, rx) = mpsc::channel(4);
        (Engine(Mutex::new(Some(tx))), FunnelListener::new(rx))
    }

    /// What a Python program sees. `Device.listen_funnel` itself needs a registered node, so this
    /// starts at the listener it returns.
    #[test]
    fn python_accepts_until_the_listener_is_closed_or_collected() {
        Python::initialize();
        Python::attach(|py| {
            let globals = pyo3::types::PyDict::new(py);
            let listen = pyo3::wrap_pyfunction!(listen, py).unwrap();
            globals.set_item("listen", listen).unwrap();
            let script = std::ffi::CString::new(SCRIPT).unwrap();
            if let Err(e) = py.run(&script, Some(&globals), None) {
                e.print(py);
                panic!("the script failed");
            }
        });
    }

    const SCRIPT: &str = r#"
import asyncio, gc

async def until(what):
    async with asyncio.timeout(10):
        while not what():
            await asyncio.sleep(0.001)

async def main():
    engine, listener = listen()

    # It keeps listening between connections.
    for name in ("a", "b"):
        assert engine.connect(name)
        stream = await asyncio.wait_for(listener.accept(), 10)
        assert (stream.src, stream.target) == (name, "node.example.ts.net:443")
        assert await stream.recv() == name.encode()
        assert not engine.stopped()

    # A cancelled accept loses no connection, wherever the cancellation lands.
    got = []
    for n in range(300):
        task = asyncio.ensure_future(listener.accept())
        await asyncio.sleep(0)
        assert engine.connect(str(n))
        await asyncio.sleep(n % 10 * 0.0001)
        task.cancel()
        try:
            stream = await task
        except asyncio.CancelledError:
            stream = await asyncio.wait_for(listener.accept(), 10)
        got.append(stream.src)
    assert got == [str(n) for n in range(300)], got

    # Closing ends a pending accept.
    task = asyncio.ensure_future(listener.accept())
    await asyncio.sleep(0.01)
    await listener.close()
    assert engine.stopped()
    try:
        await asyncio.wait_for(task, 10)
        raise AssertionError("accepted on a closed listener")
    except ValueError:
        pass

    # So does losing the listener, which a pending accept does not keep alive.
    engine, listener = listen()
    task = asyncio.ensure_future(listener.accept())
    await asyncio.sleep(0.01)
    assert not engine.stopped()
    del listener
    gc.collect()
    await until(engine.stopped)
    try:
        await asyncio.wait_for(task, 10)
        raise AssertionError("accepted on a collected listener")
    except ValueError:
        pass

asyncio.run(main())
"#;

    #[tokio::test]
    async fn a_stream_sends_while_a_read_waits_and_reports_the_end() {
        let (ours, theirs) = tokio::io::duplex(64);
        let (ours, theirs) = (Arc::new(Stream::new(ours)), Stream::new(theirs));
        let reading = tokio::spawn({
            let ours = Arc::clone(&ours);
            async move { ours.recv().await.unwrap() }
        });
        tokio::task::yield_now().await;
        assert_eq!(ours.send(b"ping").await.unwrap(), 4);
        assert_eq!(theirs.recv().await.unwrap(), b"ping");
        theirs.send(b"pong").await.unwrap();
        assert_eq!(reading.await.unwrap(), b"pong");
        ours.close().await.unwrap();
        assert_eq!(theirs.recv().await.unwrap(), b"");
    }
}

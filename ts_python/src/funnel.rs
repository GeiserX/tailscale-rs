use std::sync::Arc;

use pyo3::{Python, pyclass, pymethods};
use pyo3_async_runtimes::tokio::future_into_py;
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadHalf, WriteHalf},
    sync::{Mutex, mpsc, watch},
};

use ts_runtime::{funnel::FunnelAccepted, serve::AsyncReadWrite};

use crate::{PyFut, py_value_err};

/// The most bytes one [`FunnelStream::recv`] returns.
const RECV_CHUNK: usize = 16 * 1024;

/// An open queue of `T` whose end drops the receiver, which is what stops a Funnel listener.
struct Queue<T> {
    incoming: Mutex<Option<mpsc::Receiver<T>>>,
    /// Ends a pending `next`, so that `close` can take the receiver.
    closed: watch::Sender<bool>,
}

impl<T> Queue<T> {
    fn new(incoming: mpsc::Receiver<T>) -> Self {
        Self {
            incoming: Mutex::new(Some(incoming)),
            closed: watch::Sender::new(false),
        }
    }

    /// The next item, or `None` once the queue is closed at either end.
    async fn next(&self) -> Option<T> {
        let mut closed = self.closed.subscribe();
        tokio::select! {
            biased;
            _ = closed.wait_for(|closed| *closed) => None,
            next = async { self.incoming.lock().await.as_mut()?.recv().await } => next,
        }
    }

    async fn close(&self) {
        self.closed.send_replace(true);
        self.incoming.lock().await.take();
    }
}

/// A Tailscale Funnel listener.
///
/// It listens for as long as this object is alive and `close` has not been called.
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

#[pymethods]
impl FunnelListener {
    /// Accept a new incoming connection, as a `FunnelStream`.
    ///
    /// Blocks indefinitely until a connection is ready to be accepted. Raises `ValueError` once the
    /// listener is closed, or replaced by a new `listen_funnel` call.
    pub fn accept<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let queue = Arc::clone(&self.queue);

        future_into_py(py, async move {
            let accepted = queue
                .next()
                .await
                .ok_or_else(|| py_value_err("the funnel listener is closed"))?;

            Ok(FunnelStream {
                target: accepted.target,
                src: accepted.src,
                stream: Arc::new(Stream::new(accepted.stream)),
            })
        })
    }

    /// Stop listening, on the public internet and on the tailnet. Accepted streams stay open.
    pub fn close<'p>(&self, py: Python<'p>) -> PyFut<'p> {
        let queue = Arc::clone(&self.queue);

        future_into_py(py, async move {
            queue.close().await;
            Ok(())
        })
    }
}

/// The two directions of a stream, so that a pending read does not hold up a write.
struct Stream<S> {
    read: Mutex<ReadHalf<S>>,
    write: Mutex<WriteHalf<S>>,
}

impl<S: AsyncRead + AsyncWrite> Stream<S> {
    fn new(stream: S) -> Self {
        let (read, write) = tokio::io::split(stream);
        Self {
            read: Mutex::new(read),
            write: Mutex::new(write),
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
    /// The client's `ip:port`: its public address, or a peer's tailnet address.
    #[pyo3(get)]
    src: String,
    stream: Arc<Stream<Box<dyn AsyncReadWrite>>>,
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
    /// also ends a call that is waiting.
    #[tokio::test]
    async fn the_queue_stays_open_until_it_is_closed() {
        let (tx, rx) = mpsc::channel(1);
        let queue = Arc::new(Queue::new(rx));
        tx.send(1).await.unwrap();
        assert_eq!(queue.next().await, Some(1));
        assert!(!tx.is_closed(), "still listening after a connection");

        let waiting = tokio::spawn({
            let queue = Arc::clone(&queue);
            async move { queue.next().await }
        });
        tokio::task::yield_now().await;
        queue.close().await;
        assert_eq!(waiting.await.unwrap(), None);
        assert!(tx.is_closed(), "closing stops the listener");
        assert_eq!(queue.next().await, None);

        let (tx, rx) = mpsc::channel::<u8>(1);
        drop(Queue::new(rx));
        assert!(tx.is_closed(), "and so does dropping it");
    }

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

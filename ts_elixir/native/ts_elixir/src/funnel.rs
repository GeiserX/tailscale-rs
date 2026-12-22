//! Funnel listeners and the connections they accept.

use std::sync::Arc;

use rustler::{Encoder, ResourceArc};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _, ReadHalf, WriteHalf},
    sync::{Mutex, mpsc, watch},
};
use ts_runtime::{funnel::FunnelAccepted, serve::AsyncReadWrite};

use crate::{Bytes, Device, Result, TOKIO_RUNTIME, atoms, erl_result, ok_arc};

/// The most bytes one `funnel_recv` returns.
const RECV_CHUNK: usize = 16 * 1024;

/// A Funnel listener. It listens until `funnel_close_listener` is called or Erlang collects it.
pub(crate) struct FunnelListener {
    inner: Arc<Incoming<FunnelAccepted>>,
    /// Keeps the device running while the program holds only the listener.
    _device: ResourceArc<Device>,
}

impl FunnelListener {
    pub(crate) fn new(
        incoming: mpsc::Receiver<FunnelAccepted>,
        device: ResourceArc<Device>,
    ) -> Self {
        Self {
            inner: Arc::new(Incoming::new(incoming)),
            _device: device,
        }
    }
}

/// The accept queue of a listener. Dropping it, or closing it, is what stops the listener.
struct Incoming<T> {
    queue: Mutex<mpsc::Receiver<T>>,
    closed: watch::Sender<bool>,
}

impl<T> Incoming<T> {
    fn new(queue: mpsc::Receiver<T>) -> Self {
        Self {
            queue: Mutex::new(queue),
            closed: watch::Sender::new(false),
        }
    }

    async fn accept(&self) -> Result<T> {
        let mut closed = self.closed.subscribe();
        let accepted = tokio::select! {
            biased;
            _ = closed.wait_for(|closed| *closed) => None,
            accepted = async { self.queue.lock().await.recv().await } => accepted,
        };
        accepted.ok_or_else(|| "the funnel listener is closed".into())
    }

    /// End every waiting `accept`, then stop the listener and drop what it did not accept yet.
    async fn close(&self) {
        self.closed.send_replace(true);
        let mut queue = self.queue.lock().await;
        queue.close();
        while queue.try_recv().is_ok() {}
    }
}

/// A connection a [`FunnelListener`] accepted, with TLS already terminated. The two directions are
/// apart, so that a waiting `recv` does not hold up a `send`.
pub(crate) struct FunnelStream {
    target: String,
    src: String,
    io: Arc<Halves<Box<dyn AsyncReadWrite>>>,
}

struct Halves<S> {
    read: Mutex<ReadHalf<S>>,
    write: Mutex<WriteHalf<S>>,
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite> Halves<S> {
    fn new(stream: S) -> Self {
        let (read, write) = tokio::io::split(stream);
        Self {
            read: Mutex::new(read),
            write: Mutex::new(write),
        }
    }

    async fn send(&self, msg: &[u8]) -> Result<usize> {
        let mut write = self.write.lock().await;
        let n = write.write(msg).await?;
        // TLS may hold a record back until it is told to send it.
        write.flush().await?;
        Ok(n)
    }

    async fn recv(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(RECV_CHUNK);
        self.read.lock().await.read_buf(&mut buf).await?;
        Ok(buf)
    }

    async fn close(&self) -> Result<()> {
        Ok(self.write.lock().await.shutdown().await?)
    }
}

#[rustler::resource_impl]
impl rustler::Resource for FunnelListener {}

#[rustler::resource_impl]
impl rustler::Resource for FunnelStream {}

#[rustler::nif(schedule = "DirtyIo")]
fn funnel_accept(env: rustler::Env<'_>, listener: ResourceArc<FunnelListener>) -> impl Encoder {
    let inner = Arc::clone(&listener.inner);

    let stream = TOKIO_RUNTIME.block_on(async move {
        let accepted = inner.accept().await?;

        ok_arc(FunnelStream {
            target: accepted.target,
            src: accepted.src,
            io: Arc::new(Halves::new(accepted.stream)),
        })
    });

    erl_result(env, stream)
}

#[rustler::nif(schedule = "DirtyIo")]
fn funnel_close_listener(listener: ResourceArc<FunnelListener>) -> rustler::Atom {
    TOKIO_RUNTIME.block_on(listener.inner.close());
    atoms::ok()
}

#[rustler::nif(schedule = "DirtyIo")]
fn funnel_send(
    env: rustler::Env<'_>,
    stream: ResourceArc<FunnelStream>,
    msg: Bytes,
) -> impl Encoder {
    erl_result(env, TOKIO_RUNTIME.block_on(stream.io.send(&msg.0)))
}

#[rustler::nif(schedule = "DirtyIo")]
fn funnel_recv(env: rustler::Env<'_>, stream: ResourceArc<FunnelStream>) -> impl Encoder {
    erl_result(env, TOKIO_RUNTIME.block_on(stream.io.recv()).map(Bytes))
}

#[rustler::nif(schedule = "DirtyIo")]
fn funnel_close(env: rustler::Env<'_>, stream: ResourceArc<FunnelStream>) -> rustler::Term<'_> {
    match TOKIO_RUNTIME.block_on(stream.io.close()) {
        Ok(()) => atoms::ok().encode(env),
        Err(e) => (atoms::error(), e.to_string()).encode(env),
    }
}

#[rustler::nif]
fn funnel_target(stream: ResourceArc<FunnelStream>) -> String {
    stream.target.clone()
}

#[rustler::nif]
fn funnel_src(stream: ResourceArc<FunnelStream>) -> String {
    stream.src.clone()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    async fn soon<T>(what: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), what)
            .await
            .expect("it ends")
    }

    /// Connections come out in order, and closing ends a waiting `accept`, tells the sender and
    /// refuses later ones.
    #[tokio::test]
    async fn closing_a_listener_ends_accept_and_the_queue() {
        let (tx, rx) = mpsc::channel(4);
        let incoming = Arc::new(Incoming::new(rx));
        tx.send(1).await.unwrap();
        tx.send(2).await.unwrap();
        assert_eq!(soon(incoming.accept()).await.unwrap(), 1);
        assert_eq!(soon(incoming.accept()).await.unwrap(), 2);

        let waiting = tokio::spawn({
            let incoming = Arc::clone(&incoming);
            async move { incoming.accept().await.is_err() }
        });
        while incoming.queue.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
        soon(incoming.close()).await;
        assert!(soon(waiting).await.unwrap());
        assert!(tx.is_closed());
        assert!(soon(incoming.accept()).await.is_err());
    }

    /// A waiting `recv` does not hold up a `send`, and `close` ends only the sending half.
    #[tokio::test]
    async fn the_two_directions_of_a_stream_are_apart() {
        let (near, mut far) = tokio::io::duplex(64);
        let stream = Arc::new(Halves::new(near));
        let reading = tokio::spawn({
            let stream = Arc::clone(&stream);
            async move { stream.recv().await.unwrap() }
        });
        while stream.read.try_lock().is_ok() {
            tokio::task::yield_now().await;
        }
        assert_eq!(soon(stream.send(b"ping")).await.unwrap(), 4);
        soon(stream.close()).await.unwrap();
        let mut sent = Vec::new();
        soon(far.read_to_end(&mut sent)).await.unwrap();
        assert_eq!(sent, b"ping");

        far.write_all(b"pong").await.unwrap();
        assert_eq!(soon(reading).await.unwrap(), b"pong");
        drop(far);
        assert!(soon(stream.recv()).await.unwrap().is_empty());
    }
}

//! Funnel listeners and the connections they accept.

use std::sync::Arc;

use rustler::{Encoder, NifResult, ResourceArc, Term};
use tailscale::WatchError;
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadHalf, WriteHalf},
    sync::{Mutex, mpsc},
};
use ts_runtime::{funnel::FunnelAccepted, serve::AsyncReadWrite};

use crate::{
    Bytes, Device, Result, TOKIO_RUNTIME, atoms, outgoing,
    wait::{Call, Events, Inbound, Subscription, Wait, received_to_erl},
};

/// The most bytes one `funnel_recv` returns.
const RECV_CHUNK: usize = 16 * 1024;

/// A Funnel listener. It listens until `funnel_close_listener` is called or Erlang collects it.
pub(crate) struct FunnelListener {
    incoming: Subscription<mpsc::Receiver<FunnelAccepted>, ()>,
    /// Keeps the device running while the program holds only the listener.
    device: ResourceArc<Device>,
}

impl FunnelListener {
    pub(crate) fn new(
        incoming: mpsc::Receiver<FunnelAccepted>,
        device: ResourceArc<Device>,
    ) -> Self {
        Self {
            incoming: Subscription::new(incoming, ()),
            device,
        }
    }
}

/// The accept queue of a listener. Dropping it, or closing it, is what stops the listener.
impl<T: Send + 'static> Events for mpsc::Receiver<T> {
    type Event = T;

    async fn recv(&mut self) -> core::result::Result<T, WatchError> {
        mpsc::Receiver::recv(self).await.ok_or(WatchError::Closed)
    }
}

/// End every waiting `accept`, then stop the listener and drop what it did not accept yet.
async fn close<T: Send + 'static>(incoming: &Subscription<mpsc::Receiver<T>, ()>) {
    incoming.close();
    // A wait that has the queue drops it, which is over when this ends.
    incoming.ready().await;
}

/// A connection a [`FunnelListener`] accepted, with TLS already terminated. The two directions are
/// apart, so that a waiting `recv` does not hold up a `send`.
pub(crate) struct FunnelStream {
    target: String,
    src: String,
    io: Arc<Halves<Box<dyn AsyncReadWrite>>>,
    received: Inbound<Bytes>,
    /// Keeps the device running while the program holds only the stream.
    _device: ResourceArc<Device>,
}

impl FunnelStream {
    fn new(accepted: FunnelAccepted, device: ResourceArc<Device>) -> Self {
        let io = Arc::new(Halves::new(accepted.stream));
        Self {
            target: accepted.target,
            src: accepted.src,
            received: receiving(&io),
            io,
            _device: device,
        }
    }
}

fn receiving<S>(io: &Arc<Halves<S>>) -> Inbound<Bytes>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let io = Arc::clone(io);
    Inbound::reading(move || {
        let io = Arc::clone(&io);
        async move { io.recv().await.map(Bytes) }
    })
}

struct Halves<S> {
    read: Mutex<ReadHalf<S>>,
    write: Mutex<WriteHalf<S>>,
}

impl<S: AsyncRead + AsyncWrite> Halves<S> {
    fn new(stream: S) -> Self {
        let (read, write) = tokio::io::split(stream);
        Self {
            read: Mutex::new(read),
            write: Mutex::new(write),
        }
    }

    /// Send some of `msg`, and tell how much. Dropped, it leaves nothing of `msg` behind, or the start
    /// that TLS took: the next `send` or `close` sends that first.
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

#[rustler::nif]
fn funnel_accept_take(env: rustler::Env<'_>, listener: ResourceArc<FunnelListener>) -> Term<'_> {
    let accepted = listener.incoming.take();
    let accepted = accepted.map(|it| it.map_err(|_| "the funnel listener is closed".into()));
    received_to_erl(env, accepted, |accepted| {
        let stream = FunnelStream::new(accepted, listener.device.clone());
        (atoms::ok(), ResourceArc::new(stream)).encode(env)
    })
}

#[rustler::nif]
fn funnel_accept_wait(
    env: rustler::Env<'_>,
    listener: ResourceArc<FunnelListener>,
    reference: Term<'_>,
) -> ResourceArc<Wait> {
    ResourceArc::new(Wait::start(env, reference, listener.incoming.ready()))
}

#[rustler::nif(schedule = "DirtyIo")]
fn funnel_close_listener(listener: ResourceArc<FunnelListener>) -> rustler::Atom {
    TOKIO_RUNTIME.block_on(close(&listener.incoming));
    atoms::ok()
}

#[rustler::nif(schedule = "DirtyCpu")]
fn funnel_send_start(
    env: rustler::Env<'_>,
    stream: ResourceArc<FunnelStream>,
    msg: Term<'_>,
    reference: Term<'_>,
) -> NifResult<ResourceArc<Call>> {
    let msg = outgoing(msg)?;
    // The stream's own resource, because it keeps the device running until the send ends.
    let sent = async move { stream.io.send(&msg.0).await };
    Ok(Call::start(env, reference, sent, |env, n| n.encode(env)))
}

#[rustler::nif]
fn funnel_recv_take(env: rustler::Env<'_>, stream: ResourceArc<FunnelStream>) -> Term<'_> {
    received_to_erl(env, stream.received.receive(), |bytes| {
        (atoms::ok(), bytes).encode(env)
    })
}

#[rustler::nif]
fn funnel_recv_wait(
    env: rustler::Env<'_>,
    stream: ResourceArc<FunnelStream>,
    reference: Term<'_>,
) -> ResourceArc<Wait> {
    ResourceArc::new(Wait::start(env, reference, stream.received.ready()))
}

#[rustler::nif]
fn funnel_close_start(
    env: rustler::Env<'_>,
    stream: ResourceArc<FunnelStream>,
    reference: Term<'_>,
) -> ResourceArc<Call> {
    let closed = async move { stream.io.close().await };
    Call::start(env, reference, closed, |env, ()| atoms::ok().encode(env))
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
    use super::*;
    use crate::wait::tests::{abandoning, soon};

    /// Connections come out in order, and closing ends a waiting `accept`, tells the sender before it
    /// returns and refuses later ones.
    #[tokio::test]
    async fn closing_a_listener_ends_accept_and_the_queue() {
        let (tx, rx) = mpsc::channel(4);
        let incoming = Subscription::new(rx, ());
        for n in [1, 2] {
            tx.send(n).await.unwrap();
        }
        assert_eq!(incoming.take(), Some(Ok(1)));
        assert_eq!(incoming.take(), Some(Ok(2)));
        assert_eq!(incoming.take(), None);

        let waiting = tokio::spawn(incoming.ready());
        // The wait is there once it has the queue.
        while incoming.is_free() {
            tokio::task::yield_now().await;
        }
        soon(close(&incoming)).await;
        assert!(tx.is_closed());
        soon(waiting).await.unwrap();
        assert_eq!(incoming.take(), Some(Err(WatchError::Closed)));
    }

    #[tokio::test]
    async fn abandoned_waits_lose_no_byte_and_do_not_hold_up_close() {
        let (near, mut far) = tokio::io::duplex(1024);
        let io = Arc::new(Halves::new(near));
        let received = receiving(&io);
        let send = async |n| far.write_all(&[n as u8]).await.unwrap();
        let len = |got: &[Bytes]| got.iter().map(|chunk| chunk.0.len()).sum::<usize>();
        let got = abandoning(&received, 200, send, |got| len(got) == 200).await;
        let got: Vec<u8> = got.into_iter().flat_map(|chunk| chunk.0).collect();
        assert_eq!(got, (0..200).collect::<Vec<u8>>());

        assert!(received.receive().is_none(), "this starts a read");
        soon(io.close()).await.unwrap();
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

    /// The client does not read. TLS takes a message whole and sends it as there is room, like the
    /// buffer here. A dropped send leaves its message there, or nothing, and `close` sends it once.
    #[tokio::test]
    async fn a_dropped_send_leaves_its_whole_message_or_nothing() {
        let (near, mut far) = tokio::io::duplex(16);
        let stream = Halves::new(tokio::io::BufStream::with_capacity(16, 48, near));
        let limit = std::time::Duration::from_millis(50);
        for msg in [
            "the first of the messages",
            "too much for what is left of the buffer",
        ] {
            let sending = stream.send(msg.as_bytes());
            assert!(tokio::time::timeout(limit, sending).await.is_err());
        }

        let mut got = Vec::new();
        let (closed, read) =
            soon(async { tokio::join!(stream.close(), async { far.read_to_end(&mut got).await }) })
                .await;
        closed.unwrap();
        read.unwrap();
        assert_eq!(got, b"the first of the messages");
    }
}

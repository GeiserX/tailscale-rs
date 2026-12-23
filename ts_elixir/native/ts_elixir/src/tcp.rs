use std::sync::Arc;

use rustler::{Encoder, NifResult, ResourceArc, Term};

use crate::{
    Bytes, Fits, IpOrSelf, Result, atoms, ip_from_erl, outgoing,
    wait::{Call, Inbound, Wait, received_to_erl},
};

pub(crate) struct TcpListener {
    inner: Arc<tailscale::netstack::TcpListener>,
    accepted: Inbound<tailscale::netstack::TcpStream>,
    /// Keeps the device running while the program holds only the listener.
    device: ResourceArc<crate::Device>,
}

impl TcpListener {
    pub(crate) fn new(
        inner: tailscale::netstack::TcpListener,
        device: ResourceArc<crate::Device>,
    ) -> Self {
        let inner = Arc::new(inner);
        Self {
            accepted: accepting(&inner),
            inner,
            device,
        }
    }
}

pub(crate) struct TcpStream {
    inner: Arc<tailscale::netstack::TcpStream>,
    received: Inbound<Bytes>,
    /// Keeps the device running while the program holds only the stream.
    _device: ResourceArc<crate::Device>,
}

impl TcpStream {
    fn new(inner: tailscale::netstack::TcpStream, device: ResourceArc<crate::Device>) -> Self {
        let inner = Arc::new(inner);
        Self {
            received: receiving(&inner),
            inner,
            _device: device,
        }
    }
}

pub(crate) fn accepting(
    listener: &Arc<tailscale::netstack::TcpListener>,
) -> Inbound<tailscale::netstack::TcpStream> {
    let listener = Arc::clone(listener);
    Inbound::reading(move || {
        let listener = Arc::clone(&listener);
        async move { Ok(listener.accept().await?) }
    })
}

pub(crate) fn receiving(stream: &Arc<tailscale::netstack::TcpStream>) -> Inbound<Bytes> {
    let stream = Arc::clone(stream);
    Inbound::reading(move || {
        let stream = Arc::clone(&stream);
        async move { Ok(Bytes(stream.recv_bytes().await?.to_vec())) }
    })
}

/// Send some of `msg`, and tell how much. A send that the network stack was asked for cannot be taken
/// back: when this is dropped, the start of `msg` that fits still goes out, once.
pub(crate) async fn send(stream: Arc<tailscale::netstack::TcpStream>, msg: Bytes) -> Result<usize> {
    if msg.0.is_empty() {
        // The network stack would wait for a byte to send.
        return Ok(0);
    }
    Ok(stream.send(&msg.0).await?)
}

#[rustler::resource_impl]
impl rustler::Resource for TcpListener {}

#[rustler::resource_impl]
impl rustler::Resource for TcpStream {}

#[rustler::nif]
fn tcp_listen_start(
    env: rustler::Env<'_>,
    dev: ResourceArc<crate::Device>,
    addr: Term<'_>,
    Fits(port): Fits<u16>,
    reference: Term<'_>,
) -> ResourceArc<Call> {
    let ip = IpOrSelf::new(addr);
    let listener = async move {
        let addr = ip.ok_or("invalid ip addr")?.resolve(&dev.inner).await?;
        let listener = dev.inner.tcp_listen((addr, port).into()).await?;
        Ok(TcpListener::new(listener, dev))
    };
    Call::start(env, reference, listener, |env, listener| {
        ResourceArc::new(listener).encode(env)
    })
}

#[rustler::nif]
fn tcp_listen_local_addr(env: rustler::Env, listener: ResourceArc<TcpListener>) -> impl Encoder {
    crate::sockaddr_to_erl(env, listener.inner.local_addr())
}

#[rustler::nif]
fn tcp_connect_start(
    env: rustler::Env<'_>,
    dev: ResourceArc<crate::Device>,
    addr: Term<'_>,
    Fits(port): Fits<u16>,
    reference: Term<'_>,
) -> ResourceArc<Call> {
    let addr = ip_from_erl(addr);
    let stream = async move {
        let addr = addr.ok_or("invalid ip addr")?;
        let stream = dev.inner.tcp_connect((addr, port).into()).await?;
        Ok((stream, dev))
    };
    Call::start(env, reference, stream, |env, (stream, dev)| {
        ResourceArc::new(TcpStream::new(stream, dev)).encode(env)
    })
}

#[rustler::nif]
fn tcp_connect_by_name_start(
    env: rustler::Env<'_>,
    dev: ResourceArc<crate::Device>,
    name: String,
    Fits(port): Fits<u16>,
    reference: Term<'_>,
) -> ResourceArc<Call> {
    let stream = async move {
        let stream = dev.inner.connect_by_name(&name, port).await?;
        Ok((stream, dev))
    };
    Call::start(env, reference, stream, |env, (stream, dev)| {
        ResourceArc::new(TcpStream::new(stream, dev)).encode(env)
    })
}

#[rustler::nif]
fn tcp_accept_take(env: rustler::Env<'_>, listener: ResourceArc<TcpListener>) -> Term<'_> {
    received_to_erl(env, listener.accepted.receive(), |stream| {
        let stream = TcpStream::new(stream, listener.device.clone());
        (atoms::ok(), ResourceArc::new(stream)).encode(env)
    })
}

#[rustler::nif]
fn tcp_accept_wait(
    env: rustler::Env<'_>,
    listener: ResourceArc<TcpListener>,
    reference: Term<'_>,
) -> ResourceArc<Wait> {
    ResourceArc::new(Wait::start(env, reference, listener.accepted.ready()))
}

#[rustler::nif(schedule = "DirtyCpu")]
fn tcp_send_start(
    env: rustler::Env<'_>,
    sock: ResourceArc<TcpStream>,
    msg: Term<'_>,
    reference: Term<'_>,
) -> NifResult<ResourceArc<Call>> {
    let msg = outgoing(msg)?;
    // The socket's own resource, because it keeps the device running until the send ends.
    let sent = async move { send(Arc::clone(&sock.inner), msg).await };
    Ok(Call::start(env, reference, sent, |env, n| n.encode(env)))
}

#[rustler::nif]
fn tcp_recv_take(env: rustler::Env<'_>, sock: ResourceArc<TcpStream>) -> Term<'_> {
    received_to_erl(env, sock.received.receive(), |bytes| {
        (atoms::ok(), bytes).encode(env)
    })
}

#[rustler::nif]
fn tcp_recv_wait(
    env: rustler::Env<'_>,
    sock: ResourceArc<TcpStream>,
    reference: Term<'_>,
) -> ResourceArc<Wait> {
    ResourceArc::new(Wait::start(env, reference, sock.received.ready()))
}

#[rustler::nif]
fn tcp_local_addr(env: rustler::Env, sock: ResourceArc<TcpStream>) -> impl Encoder {
    crate::sockaddr_to_erl(env, sock.inner.local_addr())
}

#[rustler::nif]
fn tcp_remote_addr(env: rustler::Env, sock: ResourceArc<TcpStream>) -> impl Encoder {
    crate::sockaddr_to_erl(env, sock.inner.remote_addr())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::wait::tests::{connection, soon};

    /// `count` bytes in which no part repeats.
    fn numbers(from: u32, count: usize) -> Bytes {
        let bytes = (from..).flat_map(u32::to_be_bytes);
        Bytes(bytes.take(count).collect())
    }

    /// The other side does not read. A send that is dropped then leaves the start of its message in
    /// the stream, once and in its place, and every other send tells exactly what it sent.
    #[tokio::test]
    async fn a_dropped_send_leaves_the_start_of_its_message() {
        let (client, server) = connection().await;
        let client = Arc::new(client);
        let mut told = vec![];
        let mut n = 0;
        let dropped = loop {
            n += 1;
            let msg = numbers(n << 16, 3000);
            let mut sending = Box::pin(send(Arc::clone(&client), msg.clone()));
            let Ok(sent) = tokio::time::timeout(Duration::from_millis(200), &mut sending).await
            else {
                break msg.0;
            };
            told.extend_from_slice(&msg.0[..sent.unwrap()]);
        };

        let next = numbers(u32::MAX - 1000, 3000);
        let sending = tokio::spawn(send(client, next.clone()));
        let mut got = vec![];
        loop {
            let chunk = soon(server.recv_bytes()).await.unwrap();
            if chunk.is_empty() {
                break;
            }
            got.extend_from_slice(&chunk);
        }
        let sent = soon(sending).await.unwrap().unwrap();

        let rest = got.strip_prefix(&told[..]).expect("what was told");
        let part = rest.strip_suffix(&next.0[..sent]).expect("the next send");
        assert!(!part.is_empty() && dropped.starts_with(part));
    }

    #[tokio::test]
    async fn an_empty_send_ends() {
        let (client, _server) = connection().await;
        let sent = soon(send(Arc::new(client), Bytes(vec![]))).await;
        assert_eq!(sent.unwrap(), 0);
    }
}

use std::sync::Arc;

use rustler::{Encoder, ResourceArc, Term};

use crate::{
    Bytes, IpOrSelf, TOKIO_RUNTIME, atoms, erl_result, ip_from_erl, ok_arc,
    wait::{Inbound, Wait, received_to_erl},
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

#[rustler::resource_impl]
impl rustler::Resource for TcpListener {}

#[rustler::resource_impl]
impl rustler::Resource for TcpStream {}

#[rustler::nif(schedule = "DirtyIo")]
fn tcp_listen(
    env: rustler::Env,
    dev: ResourceArc<crate::Device>,
    addr: rustler::Term,
    port: u16,
) -> impl Encoder {
    let ip = IpOrSelf::new(addr);

    let sock = TOKIO_RUNTIME.block_on(async move {
        let addr = ip.ok_or("invalid ip addr")?.resolve(&dev.inner).await?;
        let sock = dev.inner.tcp_listen((addr, port).into()).await?;

        ok_arc(TcpListener::new(sock, dev))
    });

    erl_result(env, sock)
}

#[rustler::nif]
fn tcp_listen_local_addr(env: rustler::Env, listener: ResourceArc<TcpListener>) -> impl Encoder {
    crate::sockaddr_to_erl(env, listener.inner.local_addr())
}

#[rustler::nif(schedule = "DirtyIo")]
fn tcp_connect(
    env: rustler::Env<'_>,
    dev: ResourceArc<crate::Device>,
    addr: rustler::Term,
    port: u16,
) -> impl Encoder {
    let addr = ip_from_erl(addr);

    let sock = TOKIO_RUNTIME.block_on(async move {
        let addr = addr.ok_or("invalid ip addr")?;
        let sock = dev.inner.tcp_connect((addr, port).into()).await?;

        ok_arc(TcpStream::new(sock, dev))
    });

    erl_result(env, sock)
}

#[rustler::nif(schedule = "DirtyIo")]
fn tcp_connect_by_name(
    env: rustler::Env<'_>,
    dev: ResourceArc<crate::Device>,
    name: &str,
    port: u16,
) -> impl Encoder {
    let name = name.to_owned();

    let sock = TOKIO_RUNTIME.block_on(async move {
        let sock = dev.inner.connect_by_name(&name, port).await?;

        ok_arc(TcpStream::new(sock, dev))
    });

    erl_result(env, sock)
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

#[rustler::nif(schedule = "DirtyIo")]
fn tcp_send(env: rustler::Env, sock: ResourceArc<TcpStream>, msg: Bytes) -> rustler::Term {
    let inner = sock.inner.clone();

    match TOKIO_RUNTIME.block_on(async move { inner.send(&msg.0).await }) {
        Ok(n) => (atoms::ok(), n).encode(env),
        Err(e) => (atoms::error(), e.to_string()).encode(env),
    }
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

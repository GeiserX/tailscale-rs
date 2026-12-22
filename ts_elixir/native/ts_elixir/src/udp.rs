use std::{net::SocketAddr, sync::Arc};

use rustler::{Binary, Encoder, ResourceArc, Term};

use crate::{
    Bytes, Device, Fits, IpOrSelf, Result, TOKIO_RUNTIME, atoms, ip_from_erl, ip_to_erl,
    wait::{Call, Inbound, Wait, received_to_erl},
};

pub struct UdpSocket {
    inner: Arc<tailscale::netstack::UdpSocket>,
    received: Inbound<(SocketAddr, Bytes)>,
    /// Keeps the device running while the program holds only the socket.
    _device: ResourceArc<Device>,
}

impl UdpSocket {
    fn new(inner: tailscale::netstack::UdpSocket, device: ResourceArc<Device>) -> Self {
        let inner = Arc::new(inner);
        Self {
            received: receiving(&inner),
            inner,
            _device: device,
        }
    }
}

pub(crate) fn receiving(
    sock: &Arc<tailscale::netstack::UdpSocket>,
) -> Inbound<(SocketAddr, Bytes)> {
    let sock = Arc::clone(sock);
    Inbound::reading(move || {
        let sock = Arc::clone(&sock);
        async move {
            let (who, msg) = sock.recv_from_bytes().await?;
            Ok((who, Bytes(msg.to_vec())))
        }
    })
}

#[rustler::resource_impl]
impl rustler::Resource for UdpSocket {}

#[rustler::nif]
fn udp_bind_start(
    env: rustler::Env<'_>,
    dev: ResourceArc<Device>,
    ip: Term<'_>,
    Fits(port): Fits<u16>,
    reference: Term<'_>,
) -> ResourceArc<Call> {
    let ip = IpOrSelf::new(ip);
    let sock = async move {
        let addr = ip.ok_or("invalid ip addr")?.resolve(&dev.inner).await?;
        let sock = dev.inner.udp_bind((addr, port).into()).await?;
        Ok((sock, dev))
    };
    Call::start(env, reference, sock, |env, (sock, dev)| {
        ResourceArc::new(UdpSocket::new(sock, dev)).encode(env)
    })
}

#[rustler::nif(schedule = "DirtyIo")]
fn udp_send<'env>(
    env: rustler::Env<'env>,
    sock: ResourceArc<UdpSocket>,
    ip: Term,
    Fits(port): Fits<u16>,
    msg: Binary,
) -> Term<'env> {
    let addr = ip_from_erl(ip);
    let msg = msg.to_vec();
    let sock = sock.inner.clone();

    match TOKIO_RUNTIME.block_on(async move {
        let addr = addr.ok_or("invalid ip addr")?;

        sock.send_to((addr, port).into(), &msg).await?;

        Result::<_>::Ok(())
    }) {
        Ok(_) => atoms::ok().encode(env),
        Err(e) => (atoms::error(), e.to_string()).encode(env),
    }
}

#[rustler::nif]
fn udp_recv_take(env: rustler::Env<'_>, sock: ResourceArc<UdpSocket>) -> Term<'_> {
    received_to_erl(env, sock.received.receive(), |(who, msg)| {
        (atoms::ok(), ip_to_erl(env, who.ip()), who.port(), msg).encode(env)
    })
}

#[rustler::nif]
fn udp_recv_wait(
    env: rustler::Env<'_>,
    sock: ResourceArc<UdpSocket>,
    reference: Term<'_>,
) -> ResourceArc<Wait> {
    ResourceArc::new(Wait::start(env, reference, sock.received.ready()))
}

#[rustler::nif]
fn udp_local_addr(env: rustler::Env, sock: ResourceArc<UdpSocket>) -> impl Encoder {
    crate::sockaddr_to_erl(env, sock.inner.local_addr())
}

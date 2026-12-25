use alloc::vec;
use core::net::{IpAddr, SocketAddr};

use bytes::Bytes;
use smoltcp::{
    iface::SocketHandle,
    socket::udp,
    wire::{IpListenEndpoint, IpVersion},
};

use crate::{
    Endpoint, EndpointChange,
    command::{
        Error, Response,
        udp::{Command as UdpCommand, Response as UdpResponse},
    },
};

// Use the same dynamic port range as Device::tcp_connect, with independent UDP ownership.
pub(crate) const FIRST_EPHEMERAL: u16 = 49152;

impl crate::Netstack {
    fn udp_port_available(&self, port: u16, addr: Option<IpAddr>) -> bool {
        // Both wildcard IPs become None in smoltcp. They must exclude every other binding
        // on this port, while distinct concrete addresses can share a port.
        match addr {
            None => self
                .udp_bindings
                .range((port, None)..)
                .next()
                .is_none_or(|(p, _)| *p != port),
            Some(_) => {
                !self.udp_bindings.contains(&(port, None))
                    && !self.udp_bindings.contains(&(port, addr))
            }
        }
    }

    fn udp_ephemeral_port(&mut self, addr: Option<IpAddr>) -> Option<u16> {
        // Probe the entire range at most once. Rotate the start so a new socket doesn't
        // immediately receive late datagrams for the last one to close.
        for _ in FIRST_EPHEMERAL..=u16::MAX {
            let port = self.next_udp_port;
            self.next_udp_port = port.checked_add(1).unwrap_or(FIRST_EPHEMERAL);
            if self.udp_port_available(port, addr) {
                return Some(port);
            }
        }
        None
    }

    pub(crate) fn reap_udp_binds(&mut self) {
        let mut cancelled = vec![];
        self.pending_udp_binds
            .retain(|&handle, state| match state.received() {
                None => true,
                Some(true) => false,
                Some(false) => {
                    cancelled.push(handle);
                    false
                }
            });
        for handle in cancelled {
            self.remove_socket(handle);
        }
    }

    fn bind_udp(
        &mut self,
        mut endpoint: SocketAddr,
        pending: Option<crate::udp::BindState>,
    ) -> Response {
        // A new bind may already be in the queue ahead of a cancellation wakeup.
        self.reap_udp_binds();
        // Go v1.106.0 wgengine/netstack/netstack.go:1046-1065 and tsnet/tsnet.go:1454-1465:
        // bind an available port and return the actual endpoint. The stack processes one
        // command at a time, so selection and registration cannot race another bind.
        let addr = (!endpoint.ip().is_unspecified()).then_some(endpoint.ip());
        if endpoint.port() == 0 {
            let Some(port) = self.udp_ephemeral_port(addr) else {
                return Error::unaddressable().into();
            };
            endpoint.set_port(port);
        } else if !self.udp_port_available(endpoint.port(), addr) {
            return Error::unaddressable().into();
        }

        let mut sock = udp::Socket::new(self.udp_buffer(), self.udp_buffer());
        let listen = IpListenEndpoint {
            addr: addr.map(Into::into),
            port: endpoint.port(),
        };
        if let Err(e) = sock.bind(listen) {
            return Error::from(e).into();
        }
        let handle = self.add_socket(sock);
        self.udp_bindings.insert((endpoint.port(), addr));
        let bound = Endpoint::Udp {
            addr,
            port: endpoint.port(),
        };
        self.report_endpoint(bound, EndpointChange::Opened);
        if let Some(state) = pending {
            self.pending_udp_binds.insert(handle, state);
        }

        UdpResponse::Bound {
            local: endpoint,
            handle: self.socket_id(handle),
        }
        .into()
    }

    /// Process a UDP socket command.
    #[tracing::instrument(skip_all, fields(?handle, ?cmd), level = "debug")]
    pub(crate) fn process_udp(
        &mut self,
        cmd: UdpCommand,
        handle: Option<SocketHandle>,
    ) -> Response {
        match cmd {
            UdpCommand::ReapCancelled => {
                self.reap_udp_binds();
                Response::Ok
            }
            UdpCommand::BindPending { endpoint, state } => self.bind_udp(endpoint, Some(state)),
            UdpCommand::Bind { endpoint } => self.bind_udp(endpoint, None),
            UdpCommand::Send {
                endpoint,
                local,
                buf,
            } => {
                let handle = unwrap_handle!(handle);

                let bound_addr = get_socket_mut!(self, udp::Socket, Some(handle))
                    .endpoint()
                    .addr;

                // Enforce IP-version parity only when the socket is bound to a concrete address.
                // A wildcard bind (`addr: None`, used for any-IP forwarding and wildcard dials)
                // carries no version, so it may send to either family when an eligible source IP
                // exists.
                if let Some(bound) = bound_addr {
                    let sock_is_v4 = bound.version() == IpVersion::Ipv4;
                    if endpoint.is_ipv4() != sock_is_v4 {
                        return Response::Error(Error::wrong_ip_version());
                    }
                }

                // Go v1.106.0 tsnet/tsnet.go:984-995, wgengine/netstack/netstack.go:1048-1065:
                // when sending from an unbound (wildcard) socket without an explicit spoofed
                // source, choose only from the node's own addresses in the destination family
                // and fail immediately with unaddressable if none exists (never falling back to
                // 100.100.100.100 or a hosted service VIP).
                let resolved_local = if let Some(local) = local {
                    Some(local.into())
                } else if bound_addr.is_none() {
                    if endpoint.port() == 0 || endpoint.ip().is_unspecified() {
                        return Response::Error(Error::unaddressable());
                    }
                    let Some(src) = self.dial_source_ip(endpoint.is_ipv4()) else {
                        return Response::Error(Error::unaddressable());
                    };
                    Some(src.into())
                } else {
                    None
                };

                let sock = get_socket_mut!(self, udp::Socket, Some(handle));

                if buf.len() > sock.payload_send_capacity() {
                    tracing::error!(
                        len = buf.len(),
                        socket_capacity = sock.payload_send_capacity(),
                        "requested message size overflows socket capacity",
                    );

                    return Response::Error(Error::big_packet());
                }

                // Spoof the source address when requested, so reply datagrams from a forwarder
                // appear to originate from the original destination the peer expected. smoltcp
                // honors `local_address` natively when emitting (udp.rs source selection).
                let meta = udp::UdpMetadata {
                    endpoint: endpoint.into(),
                    local_address: resolved_local,
                    ..udp::UdpMetadata::from(endpoint)
                };

                match sock.send_slice(&buf, meta) {
                    Ok(_n) => Response::Ok,
                    // This means that the _current_ buffer is too full, but since we checked if we
                    // had send capacity, it should be available in the future, so just punt and
                    // wouldblock until then.
                    Err(udp::SendError::BufferFull) => Response::WouldBlock {
                        command: UdpCommand::Send {
                            buf,
                            endpoint,
                            local,
                        }
                        .into(),
                        handle: Some(handle),
                    },
                    Err(udp::SendError::Unaddressable) => {
                        tracing::error!(?endpoint, "invalid endpoint");
                        Response::Error(Error::unaddressable())
                    }
                }
            }
            UdpCommand::Recv { max_len } => {
                let sock = get_socket_mut!(self, udp::Socket, handle);

                // The socket's bound port -- the local address of received datagrams uses the
                // captured original destination IP but this socket's port.
                let local_port = sock.endpoint().port;

                match sock.recv() {
                    Ok((b, meta)) => {
                        let mut len = b.len();
                        let mut truncated = None;

                        if let Some(max_len) = max_len {
                            let max_len = max_len.get();

                            if len > max_len {
                                truncated = Some(len);
                                tracing::warn!(len, max_len, "udp read truncated");
                            }

                            len = max_len.min(len);
                        }

                        // smoltcp always sets `local_address` on incoming datagrams to the
                        // original packet destination; this is the forwarder's dial target.
                        let local_addr = meta
                            .local_address
                            .expect("smoltcp sets local_address on every received datagram");

                        UdpResponse::RecvFrom {
                            remote: SocketAddr::new(meta.endpoint.addr.into(), meta.endpoint.port),
                            local: SocketAddr::new(local_addr.into(), local_port),
                            buf: Bytes::copy_from_slice(&b[..len]),
                            truncated,
                        }
                        .into()
                    }
                    Err(udp::RecvError::Exhausted) => Response::WouldBlock {
                        command: UdpCommand::Recv { max_len }.into(),
                        handle,
                    },
                    Err(udp::RecvError::Truncated) => {
                        // this can't occur for recv() as we have a view into the backing
                        // socketbuffer storage. truncated only occurs for recv_slice().
                        unreachable!()
                    }
                }
            }
            UdpCommand::Close => {
                // NOTE(npry): smoltcp supports socket reuse via `socket.close()`, which puts the
                // socket in a valid state to re-bound. We don't support that for API simplicity,
                // but we could in principle if there was a motivating reason.
                //
                // `remove` panics on a stale handle. A `Close` is never re-queued, but a caller
                // could send it twice, so guard the double-close rather than panic the netstack.
                let handle = unwrap_handle!(handle);
                let matches_type = self.socket_matches::<udp::Socket>(handle);
                if matches_type {
                    self.remove_socket(handle);
                }

                Response::Ok
            }
        }
    }

    fn udp_buffer(&self) -> udp::PacketBuffer<'static> {
        udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; self.config.udp_message_count],
            vec![0; self.config.udp_buffer_size],
        )
    }
}

#[cfg(test)]
mod tests {
    use smoltcp::time::Instant;

    use super::*;
    use crate::{Netstack, Request};

    fn bind(
        stack: &mut Netstack,
        endpoint: SocketAddr,
    ) -> Result<(SocketHandle, SocketAddr), Error> {
        match stack.process_udp(UdpCommand::Bind { endpoint }, None) {
            Response::Udp(UdpResponse::Bound { handle, local }) => Ok((handle.slot, local)),
            Response::Error(e) => Err(e),
            other => panic!("unexpected bind result {other:?}"),
        }
    }

    #[test]
    fn wildcard_and_concrete_collisions_in_both_orders() {
        let mut stack = Netstack::new(Default::default(), Instant::ZERO);
        let wildcard = SocketAddr::from(([0; 4], FIRST_EPHEMERAL));
        let v4 = SocketAddr::from(([192, 0, 2, 1], FIRST_EPHEMERAL));
        let v6 = SocketAddr::from(([1; 16], FIRST_EPHEMERAL));
        let (handle, _) = bind(&mut stack, wildcard).unwrap();
        for addr in [wildcard, v4, v6] {
            assert_eq!(bind(&mut stack, addr), Err(Error::unaddressable()));
        }
        let (_, assigned) = bind(&mut stack, SocketAddr::new(v6.ip(), 0)).unwrap();
        assert_eq!(assigned.port(), FIRST_EPHEMERAL + 1);
        stack
            .process_udp(UdpCommand::Close, Some(handle))
            .to_ok()
            .unwrap();

        bind(&mut stack, v4).unwrap();
        bind(&mut stack, v6).unwrap();
        assert_eq!(bind(&mut stack, v6), Err(Error::unaddressable()));
        assert_eq!(bind(&mut stack, wildcard), Err(Error::unaddressable()));
        stack.next_udp_port = FIRST_EPHEMERAL;
        let (_, assigned) = bind(&mut stack, "[::]:0".parse().unwrap()).unwrap();
        assert_eq!(assigned.port(), FIRST_EPHEMERAL + 2);
        assert!(assigned.is_ipv6() && assigned.ip().is_unspecified());
    }

    #[test]
    fn exhaustion_wrap_and_reuse() {
        let mut stack = Netstack::new(Default::default(), Instant::ZERO);
        // Fill only the index to exercise the entire range without allocating 16K buffer pairs.
        stack
            .udp_bindings
            .extend((FIRST_EPHEMERAL..u16::MAX).map(|p| (p, None)));
        let ep = SocketAddr::from(([192, 0, 2, 1], 0));
        let (handle, assigned) = bind(&mut stack, ep).unwrap();
        assert_eq!(assigned.port(), u16::MAX);
        assert_eq!(bind(&mut stack, ep), Err(Error::unaddressable()));
        assert_eq!(stack.socket_registry.len(), 1);
        stack
            .process_udp(UdpCommand::Close, Some(handle))
            .to_ok()
            .unwrap();
        assert_eq!(bind(&mut stack, ep).unwrap().1, assigned);
    }

    #[test]
    fn abandoned_bind_releases_socket_and_port() {
        let mut stack = Netstack::new(Default::default(), Instant::ZERO);
        let (resp, rx) = flume::bounded(1);
        drop(rx);
        stack.process_one_cmd(Request {
            handle: None,
            command: UdpCommand::Bind {
                endpoint: SocketAddr::from(([192, 0, 2, 1], 0)),
            }
            .into(),
            resp,
        });
        assert!(stack.socket_registry.is_empty());
        assert!(stack.udp_bindings.is_empty());
    }

    // Go v1.106.0 tsnet/tsnet.go:984-995, wgengine/netstack/netstack.go:1048-1065:
    // a wildcard UDP send on an IPv6-only node must fail immediately with unaddressable
    // for IPv4 destinations rather than sourcing packets from 100.100.100.100 or a VIP.
    #[test]
    fn ipv6_only_node_does_not_send_udp_ipv4_from_service_or_vip_ip() {
        let mut stack = Netstack::new(Default::default(), Instant::ZERO);
        let node_v6: IpAddr = "fd7a:115c:a1e0::1".parse().unwrap();
        let quad100: IpAddr = "100.100.100.100".parse().unwrap();
        let vip_v4: IpAddr = "100.65.32.1".parse().unwrap();
        assert!(stack.direct_set_ips_with_dial_sources(
            [
                IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED),
                node_v6,
                quad100,
                vip_v4,
            ],
            [node_v6],
        ));
        let (wildcard_handle, _) = bind(&mut stack, "0.0.0.0:0".parse().unwrap()).unwrap();

        // Wildcard send to IPv4 without explicit source must fail with unaddressable.
        let resp = stack.process_udp(
            UdpCommand::Send {
                endpoint: "100.64.0.2:53".parse().unwrap(),
                local: None,
                buf: Bytes::from_static(b"dns"),
            },
            Some(wildcard_handle),
        );
        assert_eq!(resp.to_ok(), Err(Error::unaddressable()));

        // Wildcard send to IPv6 uses the node's own IPv6 address and succeeds.
        let resp = stack.process_udp(
            UdpCommand::Send {
                endpoint: "[fd7a:115c:a1e0::2]:53".parse().unwrap(),
                local: None,
                buf: Bytes::from_static(b"dns"),
            },
            Some(wildcard_handle),
        );
        assert_eq!(resp.to_ok(), Ok(()));

        // Explicit spoofed source (forwarder reply path) still succeeds on a wildcard socket.
        let resp = stack.process_udp(
            UdpCommand::Send {
                endpoint: "100.64.0.2:53000".parse().unwrap(),
                local: Some(vip_v4),
                buf: Bytes::from_static(b"reply"),
            },
            Some(wildcard_handle),
        );
        assert_eq!(resp.to_ok(), Ok(()));

        // Concrete bind to 100.100.100.100:53 (MagicDNS responder) can still reply to IPv4.
        let (dns_handle, _) = bind(&mut stack, "100.100.100.100:53".parse().unwrap()).unwrap();
        let resp = stack.process_udp(
            UdpCommand::Send {
                endpoint: "100.64.0.2:53000".parse().unwrap(),
                local: None,
                buf: Bytes::from_static(b"ans"),
            },
            Some(dns_handle),
        );
        assert_eq!(resp.to_ok(), Ok(()));

        // Symmetric case: IPv4-only node hosting an IPv6 VIP must not send wildcard UDP to IPv6.
        let node_v4: IpAddr = "100.64.0.1".parse().unwrap();
        let vip_v6: IpAddr = "fd7a:115c:a1e0::99".parse().unwrap();
        assert!(stack.direct_set_ips_with_dial_sources([node_v4, quad100, vip_v6], [node_v4]));
        let resp = stack.process_udp(
            UdpCommand::Send {
                endpoint: "[fd7a:115c:a1e0::2]:53".parse().unwrap(),
                local: None,
                buf: Bytes::from_static(b"dns"),
            },
            Some(wildcard_handle),
        );
        assert_eq!(resp.to_ok(), Err(Error::unaddressable()));
    }
}

use core::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use pyo3::{Python, pyclass, pymethods};
use pyo3_async_runtimes::tokio::future_into_py;

use crate::{
    PyFut, awaitable::Awaitable, ip_or_str::IpRepr, py_value_err, recv::Reader, sockaddr_as_tuple,
};

/// A datagram and the address of its sender.
type Datagram = (Vec<u8>, (IpAddr, u16));

/// A tailscale UDP socket.
#[pyclass(frozen, module = "_internal")]
pub struct UdpSocket {
    sock: Arc<ts::netstack::UdpSocket>,
    reader: Arc<Reader<Datagram>>,
}

impl UdpSocket {
    pub(crate) fn new(sock: ts::netstack::UdpSocket) -> Self {
        let sock = Arc::new(sock);
        let reader = Reader::new({
            let sock = Arc::clone(&sock);
            move || {
                let sock = Arc::clone(&sock);
                async move {
                    let (who, msg) = sock.recv_from_bytes().await.map_err(|e| e.to_string())?;
                    Ok((Vec::from(msg), sockaddr_as_tuple(who)))
                }
            }
        });
        Self { sock, reader }
    }
}

#[pymethods]
impl UdpSocket {
    /// Send a datagram to the given address.
    ///
    /// The address argument is currently expected to adopt the 2-tuple form (host, port),
    /// where host is strictly an IP address -- DNS lookup is not yet supported.
    pub fn sendto<'p>(&self, py: Python<'p>, addr: (IpRepr, u16), msg: &[u8]) -> PyFut<'p> {
        let (ip, port) = addr;

        let addr = ip.try_into()?;
        let socket_addr = SocketAddr::new(addr, port);
        let msg = msg.to_vec();

        let sock = self.sock.clone();
        let none = py.None();

        future_into_py(py, async move {
            sock.send_to(socket_addr, &msg)
                .await
                .map_err(py_value_err)?;

            Ok(none)
        })
    }

    /// Receive a datagram from the socket.
    ///
    /// Returns a tuple `(bytes, address)`, e.g. `(b"hello", ("127.0.0.1", 1234))`.
    /// Cancelling it loses no datagram: the next `recvfrom` gets it.
    pub fn recvfrom(&self) -> Awaitable {
        Awaitable::new(self.reader.clone())
    }

    /// Get the local endpoint this socket is bound to.
    pub fn local_addr(&self) -> (IpAddr, u16) {
        sockaddr_as_tuple(self.sock.local_addr())
    }

    fn __repr__(&self) -> String {
        format!("tailscale.UdpSocket({})", self.sock.local_addr())
    }
}

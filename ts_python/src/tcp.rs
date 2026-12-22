use std::{net::IpAddr, sync::Arc};

use pyo3::{PyResult, Python, exceptions::PyOSError, pyclass, pymethods};
use pyo3_async_runtimes::tokio::future_into_py;

use crate::{PyFut, awaitable::Awaitable, py_value_err, recv::Reader, sockaddr_as_tuple};

/// A TCP listen socket.
#[pyclass(frozen, module = "_internal")]
pub struct TcpListener {
    listener: Arc<ts::netstack::TcpListener>,
    pub(crate) accepted: Arc<Reader<TcpStream>>,
}

impl TcpListener {
    pub(crate) fn new(listener: ts::netstack::TcpListener) -> Self {
        let listener = Arc::new(listener);
        let accepted = Reader::new({
            let listener = Arc::clone(&listener);
            move || {
                let listener = Arc::clone(&listener);
                async move {
                    let stream = listener.accept().await.map_err(|e| e.to_string())?;
                    Ok(TcpStream::new(stream))
                }
            }
        });
        Self { listener, accepted }
    }
}

/// An established TCP stream.
#[pyclass(frozen, module = "_internal")]
pub struct TcpStream {
    sock: Arc<ts::netstack::TcpStream>,
    reader: Arc<Reader<Vec<u8>>>,
}

impl TcpStream {
    pub(crate) fn new(sock: ts::netstack::TcpStream) -> Self {
        let sock = Arc::new(sock);
        let reader = Reader::new({
            let sock = Arc::clone(&sock);
            move || {
                let sock = Arc::clone(&sock);
                async move {
                    sock.recv_bytes()
                        .await
                        .map(Vec::from)
                        .map_err(|e| e.to_string())
                }
            }
        });
        Self { sock, reader }
    }
}

#[pymethods]
impl TcpListener {
    /// Accept a new incoming connection.
    ///
    /// Blocks indefinitely until a connection is ready to be accepted. Cancelling it loses no
    /// connection: the next `accept` gets it.
    pub fn accept(&self) -> Awaitable {
        Awaitable::new(self.accepted.clone())
    }

    /// Get the local endpoint this TCP listener is listening on.
    pub fn local_addr(&self) -> (IpAddr, u16) {
        sockaddr_as_tuple(self.listener.local_addr())
    }

    fn __repr__(&self) -> String {
        format!("tailscale.TcpListener({})", self.listener.local_addr(),)
    }
}

#[pymethods]
impl TcpStream {
    /// Send bytes to the stream, returning the number of bytes transmitted.
    ///
    /// Always sends at least one byte if not an error.
    pub fn send<'p>(&self, py: Python<'p>, msg: &[u8]) -> PyFut<'p> {
        let sock = Arc::clone(&self.sock);
        let msg = msg.to_vec();

        future_into_py(py, async move {
            let n = sock.send(&msg).await.map_err(py_value_err)?;

            Ok(n)
        })
    }

    /// Receive bytes from the stream.
    ///
    /// Returns no bytes once the remote has finished sending. Cancelling it loses no bytes: the
    /// next `recv` gets them.
    pub fn recv(&self) -> Awaitable {
        Awaitable::new(self.reader.clone())
    }

    /// Get the local endpoint this socket is bound to.
    pub fn local_addr(&self) -> (IpAddr, u16) {
        sockaddr_as_tuple(self.sock.local_addr())
    }

    /// Get the remote endpoint this socket is connected to.
    pub fn remote_addr(&self) -> (IpAddr, u16) {
        sockaddr_as_tuple(self.sock.remote_addr())
    }

    fn __repr__(&self) -> String {
        format!(
            "tailscale.TcpStream({} -> {})",
            self.sock.local_addr(),
            self.sock.remote_addr()
        )
    }

    // I/O API:

    /// Report whether the stream is writable.
    ///
    /// Always returns `True`.
    pub fn writable(&self) -> bool {
        true
    }

    /// Report whether the stream is writable.
    ///
    /// Always returns `True`.
    pub fn readable(&self) -> bool {
        true
    }

    /// Report whether the stream is writable.
    ///
    /// Always returns `False`.
    pub fn seekable(&self) -> bool {
        false
    }

    /// Report the current position.
    ///
    /// TCP streams don't support seeking, so this always returns `0`.
    pub fn tell(&self) -> usize {
        0
    }

    /// Report whether this is a TTY.
    ///
    /// Always returns `False`.
    pub fn isatty(&self) -> bool {
        false
    }

    /// Report the file descriptor number for this TCP stream.
    ///
    /// As this is a tailscale userspace device, there is no file descriptor, so this always
    /// raises an `OsError`.
    pub fn fileno(&self) -> PyResult<i32> {
        Err(PyOSError::new_err(
            "tailscale.TcpStream does not use a file descriptor",
        ))
    }
}

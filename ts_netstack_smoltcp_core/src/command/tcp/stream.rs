//! Messages for TCP streams.

use core::{
    fmt::{Debug, Formatter},
    net::SocketAddr,
};

use bytes::Bytes;

use crate::{SocketId, command};

#[doc(hidden)]
pub use crate::command::request::ReplyState as ConnectState;

/// The connection was reset or closed.
#[derive(thiserror::Error, Debug, Copy, Clone, PartialEq, Eq)]
#[error("connection reset or closed")]
pub struct ConnectionResetOrClosed;

#[cfg(feature = "std")]
impl From<ConnectionResetOrClosed> for std::io::Error {
    fn from(_: ConnectionResetOrClosed) -> Self {
        std::io::ErrorKind::ConnectionReset.into()
    }
}

/// Commands for controlling TCP streams.
pub enum Command {
    /// Connect from the given local endpoint to the given remote endpoint.
    ///
    /// A wildcard local IP selects the first configured address of the remote family.
    /// Local port zero requests an available port. The remote IP and port must be specified.
    Connect {
        /// The local endpoint to connect from.
        local_endpoint: SocketAddr,
        /// The remote endpoint to connect to.
        remote_endpoint: SocketAddr,
    },

    /// Internal form until an async connect has registered its socket.
    #[doc(hidden)]
    ConnectPending {
        local_endpoint: SocketAddr,
        remote_endpoint: SocketAddr,
        state: ConnectState,
    },
    /// Wake the stack when an async dial is abandoned.
    #[doc(hidden)]
    ReapCancelled,

    /// Receive data incoming on the socket.
    ///
    /// Blocks until at least one byte can be received (or the remote closes its end of the
    /// stream).
    Recv {
        /// If `Some`, limit the length of the received data to at most the contained value.
        /// Otherwise, no limit.
        ///
        /// The payload may contain less data than specified here.
        ///
        /// Intended to be used to emulate socket APIs where the caller provides a byte
        /// buffer -- e.g. `sock.recv(&mut [u8])` -- where providing more data than the
        /// available buffer length would cause data loss.
        max_len: Option<usize>,
    },

    /// Receive up to `max_len` already queued bytes, including both sides of a wrapped RX ring.
    /// Waits only when no byte is available; never waits to fill the requested length.
    RecvCoalesced {
        /// Maximum payload length.
        max_len: usize,
    },

    /// Send bytes over the connection.
    ///
    /// Blocks until at least one byte can be sent.
    Send {
        /// Bytes to send over the connection.
        buf: Bytes,
    },

    /// Close this connection.
    ///
    /// This message causes the connection to enter the closing state, but responds
    /// immediately -- the netstack does not wait to respond until the state machine
    /// finishes closing gracefully (this occurs in the background).
    Close,

    /// End this connection with a reset, and drop what is still in its buffers. The peer can then not
    /// take a part of the data for all of it, as after [`Close`](Self::Close).
    Abort,

    /// Half-close the **write** side of this connection (send a FIN), leaving the read side open
    /// so the peer's remaining data can still be received -- the `shutdown(SHUT_WR)` / `CloseWrite`
    /// semantics RFC 9293 §3.5 requires. Unlike [`Close`](Self::Close), the socket is NOT queued for
    /// removal: it lives on until the peer also closes (or it is dropped), so a forwarder splice that
    /// half-closes one direction still drains the other. Responds immediately; the FIN is emitted by
    /// the state machine in the background.
    ShutdownWrite,
}

impl Debug for Command {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ReapCancelled => f.write_str("ReapCancelled"),
            Self::ConnectPending {
                local_endpoint,
                remote_endpoint,
                ..
            }
            | Self::Connect {
                local_endpoint,
                remote_endpoint,
            } => f
                .debug_struct("Connect")
                .field("local_endpoint", local_endpoint)
                .field("remote_endpoint", remote_endpoint)
                .finish(),
            Self::Recv { max_len } => f.debug_struct("Recv").field("max_len", max_len).finish(),
            Self::RecvCoalesced { max_len } => f
                .debug_struct("RecvCoalesced")
                .field("max_len", max_len)
                .finish(),
            Self::Send { buf } => f.debug_struct("Send").field("buf_len", &buf.len()).finish(),
            Self::Close => f.write_str("Close"),
            Self::Abort => f.write_str("Abort"),
            Self::ShutdownWrite => f.write_str("ShutdownWrite"),
        }
    }
}

impl From<Command> for command::Command {
    fn from(value: Command) -> Self {
        command::Command::TcpStream(value)
    }
}

/// Responses to TCP stream [`Command`]s.
pub enum Response {
    /// Connection opened successfully.
    Connected {
        /// Handle for the newly created socket.
        handle: SocketId,
        /// Actual source IP and port selected for the connection.
        local: SocketAddr,
    },

    /// Sent `n` bytes over the connection
    Sent {
        /// The number of bytes of the original buffer that were accepted to be sent.
        ///
        /// Always at least 1.
        n: usize,
    },

    /// Received the contained bytes from the remote.
    Recv {
        /// Bytes received from the remote.
        buf: Bytes,
    },

    /// The remote has closed the sending side of its connection and will not send any more
    /// data; EOF.
    Finished,
}

impl From<Response> for command::Response {
    fn from(value: Response) -> Self {
        Self::TcpStream(value)
    }
}

impl Debug for Response {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Connected { handle, local } => f
                .debug_struct("Connected")
                .field("handle", handle)
                .field("local", local)
                .finish(),
            Self::Sent { n } => f.debug_struct("Sent").field("n", n).finish(),
            Self::Recv { buf } => f.debug_struct("Recv").field("buf_len", &buf.len()).finish(),
            Self::Finished => f.write_str("Finished"),
        }
    }
}

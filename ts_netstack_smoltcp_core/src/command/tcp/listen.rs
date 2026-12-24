//! TCP listener commands.

use alloc::sync::Arc;
use core::{
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
};

use smoltcp::iface::SocketHandle;

use crate::{
    command::{self, request::ReplyState},
    socket_impl::tcp::ListenerHandle,
};

/// Commands to control TCP listeners.
#[derive(Debug)]
pub enum Command {
    /// Begin listening on the given endpoint.
    Listen {
        /// Port zero requests an available port, reported by [`ListenerHandle::port`].
        local_endpoint: SocketAddr,
    },

    /// Internal form of Listen while its async request is pending.
    #[doc(hidden)]
    ListenPending {
        local_endpoint: SocketAddr,
        cancelled: Arc<AtomicBool>,
    },
    /// Release any listeners whose requests were cancelled after registration.
    #[doc(hidden)]
    ReapCancelled,

    /// Accept an incoming connection on the given listener.
    ///
    /// Response channel blocks until a connection is made.
    Accept {
        /// The handle of the listener to accept on.
        handle: ListenerHandle,
    },

    /// Internal form of Accept while its async request is pending.
    #[doc(hidden)]
    AcceptPending {
        handle: ListenerHandle,
        state: ReplyState,
    },

    /// Close the given listener.
    ///
    /// Happy-path response: [`Response::Ok`][command::Response::Ok].
    Close {
        /// The handle of hte listener to close.
        handle: ListenerHandle,
    },

    /// Query the set of local ports that currently have an explicit listener.
    ///
    /// Read-only: answered purely from the listener registry without touching the packet
    /// ingress / accept path. Used by the fallback-TCP-handler manager to learn which ports are
    /// already owned by an explicit `Listen`er, so it never binds a competing any-IP listener on
    /// a port the embedder is already serving.
    ///
    /// Response: [`Response::BoundPorts`].
    BoundPorts,
}

impl From<Command> for command::Command {
    fn from(value: Command) -> Self {
        command::Command::TcpListen(value)
    }
}

/// Responses to TCP listener [`Command`]s.
#[derive(Debug)]
pub enum Response {
    /// Successfully listening on the requested endpoint.
    Listening {
        /// Handle of the new listener.
        handle: ListenerHandle,
    },
    /// Successfully accepted an incoming TCP connection.
    Accepted {
        /// Address of the remote that initiated the connection.
        remote: SocketAddr,
        /// The local (destination) address the remote connected to.
        ///
        /// Under any-IP acceptance this is the original packet destination, which may be an
        /// address the netstack does not own. A forwarder uses this to know where to dial.
        local: SocketAddr,
        /// Handle of the new TCP connection.
        handle: SocketHandle,
    },
    /// The set of local ports that currently have an explicit listener.
    ///
    /// Answers [`Command::BoundPorts`]. Read-only snapshot of the listener registry.
    BoundPorts {
        /// Local ports with an active explicit listener (may contain duplicates if multiple
        /// listeners share a port; callers that need a set should dedup).
        ports: alloc::vec::Vec<u16>,
    },
}

impl From<Response> for command::Response {
    fn from(value: Response) -> Self {
        Self::TcpListen(value)
    }
}

// A successful send can still leave the reply buffered when the requester goes away.
// Keep cancellation tied to this request, never just a port that could have been reused.
pub(crate) struct PendingListen<'a> {
    sender: &'a flume::Sender<command::Request>,
    cancelled: Arc<AtomicBool>,
    pub(crate) received: bool,
}

impl<'a> PendingListen<'a> {
    pub(crate) fn prepare(
        sender: &'a flume::Sender<command::Request>,
        cmd: &mut command::Command,
    ) -> Option<Self> {
        let command::Command::TcpListen(Command::Listen { local_endpoint }) = *cmd else {
            return None;
        };
        let cancelled = Arc::new(AtomicBool::new(false));
        *cmd = Command::ListenPending {
            local_endpoint,
            cancelled: cancelled.clone(),
        }
        .into();
        Some(Self {
            sender,
            cancelled,
            received: false,
        })
    }
}

impl Drop for PendingListen<'_> {
    fn drop(&mut self) {
        if self.received {
            return;
        }
        self.cancelled.store(true, Ordering::Release);
        let _ = command::request_nonblocking(self.sender, None, Command::ReapCancelled);
    }
}

//! Helpers to simplify sending requests.

use alloc::sync::Arc;
use core::{
    borrow::Borrow,
    sync::atomic::{AtomicU8, Ordering},
};

use smoltcp::iface::SocketHandle;

use crate::{
    Error,
    command::{Command, Request, Response},
};

/// Helper trait to abstract over [`flume::Sender`] and [`flume::WeakSender`].
pub trait UpgradableChannel {
    /// Attempt to upgrade this value to [`flume::Sender`].
    fn upgrade(&self) -> Result<impl Borrow<flume::Sender<Request>>, ChannelClosedError>;
}

/// An error signifying that the remote end of the channel has closed.
#[derive(Debug, thiserror::Error, Clone, Copy, Eq, PartialEq)]
#[error("the remote end of the channel has closed")]
pub struct ChannelClosedError;

impl From<ChannelClosedError> for Error {
    fn from(_: ChannelClosedError) -> Self {
        Error::Internal(crate::InternalErrorKind::InternalChannelClosed)
    }
}

#[cfg(feature = "std")]
impl From<ChannelClosedError> for std::io::Error {
    fn from(_: ChannelClosedError) -> Self {
        std::io::ErrorKind::BrokenPipe.into()
    }
}

impl UpgradableChannel for flume::Sender<Request> {
    fn upgrade(&self) -> Result<impl Borrow<flume::Sender<Request>>, ChannelClosedError> {
        Ok(self)
    }
}

impl UpgradableChannel for flume::WeakSender<Request> {
    fn upgrade(&self) -> Result<impl Borrow<flume::Sender<Request>>, ChannelClosedError> {
        flume::WeakSender::<Request>::upgrade(self).ok_or(ChannelClosedError)
    }
}

impl<T> UpgradableChannel for &T
where
    T: UpgradableChannel + ?Sized,
{
    fn upgrade(&self) -> Result<impl Borrow<flume::Sender<Request>>, ChannelClosedError> {
        T::upgrade(self)
    }
}

/// Synchronously make a request over the given command channel.
///
/// Blocks on command submission and on receipt of a [`Response`].
pub fn request_blocking(
    command_tx: impl UpgradableChannel,
    handle: Option<SocketHandle>,
    command: impl Into<Command>,
) -> Result<Response, ChannelClosedError> {
    // wrapper to minimize monomorphization impact
    fn _request_blocking(
        command_tx: &flume::Sender<Request>,
        handle: Option<SocketHandle>,
        command: Command,
    ) -> Result<Response, ChannelClosedError> {
        let (resp_tx, resp_rx) = flume::bounded(1);

        command_tx
            .send(Request {
                handle,
                command,
                resp: resp_tx,
            })
            .map_err(|_| ChannelClosedError)?;

        resp_rx.recv().map_err(|_| ChannelClosedError)
    }

    let ch = command_tx.upgrade()?;
    let ch = ch.borrow();

    _request_blocking(ch, handle, command.into())
}

// A successful send can leave a socket buffered in the reply channel. Only the
// requester knows whether that reply was actually taken before cancellation.
const PENDING: u8 = 0;
const RECEIVED: u8 = 1;
const CANCELLED: u8 = 2;

#[doc(hidden)]
#[derive(Debug)]
pub struct ReplyState(Arc<AtomicU8>);

impl ReplyState {
    /// None while pending, otherwise whether the requester took the reply.
    pub(crate) fn received(&self) -> Option<bool> {
        match self.0.load(Ordering::Acquire) {
            PENDING => None,
            RECEIVED => Some(true),
            _ => Some(false),
        }
    }
}

struct PendingSocket<'a> {
    sender: &'a flume::Sender<Request>,
    state: Arc<AtomicU8>,
    wake: fn() -> Command,
}

impl<'a> PendingSocket<'a> {
    fn new(sender: &'a flume::Sender<Request>, wake: fn() -> Command) -> (ReplyState, Self) {
        let state = Arc::new(AtomicU8::new(PENDING));
        (
            ReplyState(state.clone()),
            Self {
                sender,
                state,
                wake,
            },
        )
    }

    fn received(self) {
        self.state.store(RECEIVED, Ordering::Release);
    }
}

impl Drop for PendingSocket<'_> {
    fn drop(&mut self) {
        if self.state.load(Ordering::Relaxed) == PENDING {
            self.state.store(CANCELLED, Ordering::Release);
            let _ = request_nonblocking(self.sender, None, (self.wake)());
        }
    }
}

/// Make a request over the given command channel.
///
/// Blocks on command submission and the receipt of a [`Response`].
pub fn request(
    command_tx: impl UpgradableChannel,
    handle: Option<SocketHandle>,
    command: impl Into<Command>,
) -> impl Future<Output = Result<Response, Error>> + Send {
    // wrapper to minimize monomorphization impact
    async fn _request(
        command_tx: &flume::Sender<Request>,
        handle: Option<SocketHandle>,
        mut command: Command,
    ) -> Result<Response, Error> {
        let (resp_tx, resp_rx) = flume::bounded(1);
        let mut listen = crate::tcp::listen::PendingListen::prepare(command_tx, &mut command);

        command_tx
            .send_async(Request {
                handle,
                command,
                resp: resp_tx,
            })
            .await?;

        let response = resp_rx.recv_async().await?;
        if let Some(guard) = &mut listen {
            guard.received = true;
        }
        Ok(response)
    }

    // impl Future and the returned async block below are required to do this bit of work upgrading
    // the channel and converting the command outside the async context for lifetime reasons
    let ch = command_tx.upgrade().map(|x| x.borrow().clone());
    let command = command.into();

    async move {
        let ch = ch?;
        use crate::{
            tcp::{listen, stream},
            udp,
        };

        let (command, guard) = match command {
            Command::Udp(udp::Command::Bind { endpoint }) => {
                let (state, guard) = PendingSocket::new(&ch, || udp::Command::ReapCancelled.into());
                (udp::Command::BindPending { endpoint, state }.into(), guard)
            }
            Command::TcpStream(stream::Command::Connect {
                local_endpoint,
                remote_endpoint,
            }) if handle.is_none() => {
                let (state, guard) =
                    PendingSocket::new(&ch, || stream::Command::ReapCancelled.into());
                (
                    stream::Command::ConnectPending {
                        local_endpoint,
                        remote_endpoint,
                        state,
                    }
                    .into(),
                    guard,
                )
            }
            Command::TcpListen(listen::Command::Accept { handle }) => {
                let (state, guard) =
                    PendingSocket::new(&ch, || stream::Command::ReapCancelled.into());
                (
                    listen::Command::AcceptPending { handle, state }.into(),
                    guard,
                )
            }
            _ => return _request(&ch, handle, command).await,
        };
        let response = _request(&ch, handle, command).await?;
        guard.received();
        Ok(response)
    }
}

/// Send a request without blocking on the response.
///
/// Returns an error only if the request can't be sent.
///
/// Mainly intended for use in [`Drop`] implementations, as they can't be `async`
/// and it would be frequently be surprising if they blocked the calling thread.
pub fn request_nonblocking(
    command_tx: impl UpgradableChannel,
    handle: Option<SocketHandle>,
    command: impl Into<Command>,
) -> Result<(), ChannelClosedError> {
    // wrapper to minimize monomorphization impact
    fn _request_nonblocking(
        command_tx: &flume::Sender<Request>,
        handle: Option<SocketHandle>,
        command: Command,
    ) -> Result<(), ChannelClosedError> {
        let (resp_tx, _resp_rx) = flume::bounded(1);

        match command_tx.try_send(Request {
            handle,
            command,
            resp: resp_tx,
        }) {
            Ok(_) => Ok(()),
            // Only possible with an explicitly bounded channel (`Config::command_channel_capacity`).
            Err(flume::TrySendError::Full(request)) => {
                tracing::warn!(
                    command = ?request.command,
                    "netstack command channel full; dropping a fire-and-forget command"
                );
                Ok(())
            }
            Err(flume::TrySendError::Disconnected(_)) => Err(ChannelClosedError),
        }
    }

    let ch = command_tx.upgrade()?;
    let ch = ch.borrow();

    _request_nonblocking(ch, handle, command.into())
}

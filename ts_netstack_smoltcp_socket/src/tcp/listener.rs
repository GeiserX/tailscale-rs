use alloc::boxed::Box;
use core::{
    fmt::{Debug, Formatter},
    net::SocketAddr,
};

use netcore::{HasChannel, Response, tcp};

use crate::TcpStream;

/// A TCP listener waiting to accept connections.
pub struct TcpListener {
    pub(crate) handle: netcore::TcpListenerHandle,
    pub(crate) endpoint: SocketAddr,
    pub(crate) sender: netcore::Channel,
    pub(crate) on_drop: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl Debug for TcpListener {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TcpListener")
            .field("endpoint", &self.endpoint)
            .field("handle", &self.handle)
            .finish()
    }
}

impl TcpListener {
    /// Accept a connection from a remote peer.
    ///
    /// Blocks until a connection is made.
    pub fn accept_blocking(&self) -> Result<TcpStream, netcore::Error> {
        let resp = self.sender.request_blocking(
            None,
            tcp::listen::Command::Accept {
                handle: self.handle,
            },
        )?;

        self._accept(resp)
    }

    /// Accept a connection from a remote peer.
    ///
    /// Blocks until a connection is made.
    pub async fn accept(&self) -> Result<TcpStream, netcore::Error> {
        let resp = self
            .sender
            .request(
                None,
                tcp::listen::Command::Accept {
                    handle: self.handle,
                },
            )
            .await?;

        self._accept(resp)
    }

    fn _accept(&self, response: Response) -> Result<TcpStream, netcore::Error> {
        netcore::try_response_as!(
            response,
            tcp::listen::Response::Accepted {
                handle,
                remote,
                local
            }
        );

        // Use the per-connection `local` (the original packet destination under any-IP
        // acceptance), not `self.endpoint` (which may be a wildcard listen address). This is
        // what lets a forwarder learn the real dial target.
        Ok(TcpStream::new(self.sender.clone(), handle, remote, local))
    }

    /// Report the local endpoint on which this is listening.
    pub const fn local_addr(&self) -> SocketAddr {
        self.endpoint
    }

    /// Attach a callback to run once when this listener is dropped (used by `Device::listen_service`
    /// to withdraw the service port advertisement on listener close).
    ///
    /// Callbacks chain: attaching another one keeps every earlier callback alive, and on drop they
    /// run in the order they were attached.
    #[doc(hidden)]
    pub fn with_on_drop(mut self, on_drop: impl FnOnce() + Send + Sync + 'static) -> Self {
        self.on_drop = Some(match self.on_drop.take() {
            Some(earlier) => Box::new(move || {
                earlier();
                on_drop();
            }),
            None => Box::new(on_drop),
        });
        self
    }
}

impl Drop for TcpListener {
    fn drop(&mut self) {
        if let Some(on_drop) = self.on_drop.take() {
            on_drop();
        }
        if let Err(e) = self.sender.request_nonblocking(
            None,
            tcp::listen::Command::Close {
                handle: self.handle,
            },
        ) {
            tracing::warn!(error = %e, "possible socket leak on drop");
        }
    }
}

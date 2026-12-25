//! Support for the [`axum`] http server wrapping [`netstack::TcpListener`].
//!
//! # Example
//!
//! ```rust,no_run
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn core::error::Error>> {
//! # use tailscale::{Config, Device};
//! let dev = Device::new(
//!     &Config::default_with_key_file("tsrs_keys.json").await?,
//!     Some("YOUR_AUTH_KEY".to_owned()),
//! ).await?;
//!
//! let listener = dev.tcp_listen((dev.ipv4_addr().await?, 80).into()).await?;
//! let listener: tailscale::axum::Listener = listener.into();
//!
//! async fn index() -> &'static str { "Hello world!" }
//! let router = axum::Router::new().route("/", axum::routing::get(index));
//!
//! axum::serve(listener, router).await?;
//! #   Ok(())
//! # }
//! ```

use std::{net::SocketAddr, time::Duration};

use crate::netstack;

/// Wrapper type implementing [`axum::serve::Listener`] on [`netstack::TcpListener`].
///
/// [`axum::serve::Listener::accept`] cannot return an error, so when the netstack shuts down the
/// listener parks indefinitely rather than spinning. A plain `axum::serve` call therefore does not
/// return after the netstack closes; callers that need the server task to exit should attach
/// graceful shutdown (for example `axum::serve(listener, router).with_graceful_shutdown(...)`).
#[derive(Debug)]
pub struct Listener(netstack::TcpListener);

impl From<netstack::TcpListener> for Listener {
    fn from(listener: netstack::TcpListener) -> Self {
        Self(listener)
    }
}

impl From<Listener> for netstack::TcpListener {
    fn from(listener: Listener) -> Self {
        listener.0
    }
}

impl AsRef<netstack::TcpListener> for Listener {
    fn as_ref(&self) -> &netstack::TcpListener {
        &self.0
    }
}

/// Handle an error returned by [`netstack::TcpListener::accept`].
///
/// Parks forever when the netstack command channel has closed (the trait cannot return an error),
/// and waits 1 s on any other error before retrying so a persistent error cannot spin the runtime.
async fn handle_accept_error(e: netstack::Error) {
    match e {
        netstack::Error::Internal(netstack::InternalErrorKind::InternalChannelClosed) => {
            tracing::debug!("netstack closed; axum listener stopping");
            std::future::pending::<()>().await;
        }
        e => {
            tracing::error!(err = %e, "tcp accept");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

impl axum::serve::Listener for Listener {
    type Io = netstack::TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let stream = loop {
            match self.0.accept().await {
                Ok(stream) => break stream,
                Err(e) => handle_accept_error(e).await,
            }
        };

        let addr = stream.remote_addr();

        (stream, addr)
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.0.local_addr())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddr, SocketAddrV4},
        sync::mpsc,
        time::Duration,
    };

    use axum::serve::Listener as _;
    use ts_netstack_smoltcp::{CreateSocket as _, HasChannel as _};

    use super::Listener;

    #[test]
    fn accept_stops_spinning_when_netstack_closes() {
        let (done_tx, done_rx) = mpsc::channel();
        // Run on a dedicated thread with an outer timeout: a tight error loop on a
        // current-thread runtime never yields to the timer, so `tokio::time::timeout` alone
        // would hang the test process.
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .expect("current-thread tokio runtime");
            rt.block_on(async move {
                let (stack, _pipe) =
                    ts_netstack_smoltcp::piped(ts_netstack_smoltcp::netcore::Config::default());
                let chan = stack.command_channel();
                let runner = stack.spawn_tokio();
                let tcp = chan
                    .tcp_listen(SocketAddr::V4(SocketAddrV4::new(
                        Ipv4Addr::new(100, 64, 0, 1),
                        8080,
                    )))
                    .await
                    .expect("tcp_listen");
                // Abort and await the netstack task so its command receiver drops and the
                // channel closes.
                runner.abort();
                drop(runner.await);

                let mut listener = Listener::from(tcp);
                let timed_out = tokio::time::timeout(Duration::from_millis(100), listener.accept())
                    .await
                    .is_err();
                let _ = done_tx.send(timed_out);
            });
        });

        let timed_out = done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Listener::accept spun without yielding after netstack closed");
        assert!(
            timed_out,
            "accept must remain pending after netstack closes"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn transient_accept_error_waits_one_second() {
        let start = tokio::time::Instant::now();
        super::handle_accept_error(crate::netstack::Error::missing_socket()).await;
        assert_eq!(start.elapsed(), Duration::from_secs(1));
    }
}

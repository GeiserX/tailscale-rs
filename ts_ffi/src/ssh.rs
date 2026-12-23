//! The Tailscale SSH server for the C FFI. Not built on Windows, which has no login shells to serve.

use std::{ffi::c_char, sync::Arc};

use tailscale::ssh::{ChannelServer, ShellHandler, russh};

use crate::{TOKIO_RUNTIME, device, ffi_guard, util};

/// A running SSH server. Free it with [`ts_ssh_close`], exactly once.
pub struct ssh_server(tokio::task::JoinHandle<()>);

/// Run a Tailscale SSH server on `addr` that gives each authorized connection a login shell of the
/// local user the tailnet's SSH policy maps it to.
///
/// **This starts login shells on this machine.** The tailnet's SSH policy alone decides who gets one
/// and as which local user; the program is not asked. Go's `tsnet` differs here: its `ListenSSH`
/// starts no shell, checks only the tailnet's TCP rules, and hands each session to the program,
/// which decides what the session may do.
///
/// `host_key` is the server's private host key in OpenSSH or PEM text form, without a passphrase.
/// Keep the same key between runs, so that clients recognize the server. While a server on port 22
/// runs, control tells the tailnet its public half.
///
/// The process must run as root to become the local user. Without that, and for every connection
/// the policy does not allow, the session is refused.
///
/// Returns `NULL` if an argument is `NULL`, the key cannot be read or the address is in use. The
/// server runs in the background until [`ts_ssh_close`]; [`ts_deinit`](crate::ts_deinit) stops it
/// too, but does not free the handle. Not available on Windows.
///
/// This may be called from any thread. The three arguments are only read during the call: the
/// caller keeps them, and may free or change `host_key` and `addr` once it has returned.
///
/// # Safety
///
/// `dev` must be `NULL` or a live handle, and stay live until the call returns: no other thread may
/// pass it to [`ts_deinit`](crate::ts_deinit) meanwhile. `addr` must be `NULL` or point to a
/// `ts_sockaddr` that nothing changes during the call. `host_key` must be `NULL`, or NUL-terminated
/// and valid for reading up to and including the NUL, and nothing may change it during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_listen_ssh(
    dev: Option<&device>,
    host_key: *const c_char,
    addr: Option<&crate::sockaddr>,
) -> Option<Box<ssh_server>> {
    ffi_guard(move || {
        let (Some(dev), Some(addr)) = (dev, addr) else {
            tracing::error!("listen_ssh: dev or addr is null");
            return None;
        };
        // SAFETY: ensured by function precondition
        let Some(host_key) = (unsafe { util::str(host_key) }) else {
            tracing::error!("listen_ssh: host_key is null or invalid utf-8");
            return None;
        };
        // The error can quote parts of its input, which here is a private key.
        let Ok(host_key) = russh::keys::decode_secret_key(host_key, None) else {
            tracing::error!("listen_ssh: host_key is not an unencrypted private key");
            return None;
        };
        let config = russh::server::Config {
            keys: vec![host_key],
            ..Default::default()
        };
        let addr = addr.try_into().ok()?;

        let listener = match TOKIO_RUNTIME.block_on(dev.inner.tcp_listen(addr)) {
            Ok(listener) => listener,
            Err(e) => {
                tracing::error!(err = %e, "listen_ssh");
                return None;
            }
        };
        let serve =
            Arc::clone(&dev.inner).serve_ssh_on::<ChannelServer<ShellHandler>>(config, listener);
        let task = TOKIO_RUNTIME.spawn(async move {
            if let Err(e) = serve.await {
                tracing::error!(err = %e, "ssh server stopped");
            }
        });
        dev.track_ssh(task.abort_handle());
        Some(Box::new(ssh_server(task)))
    })
}

/// Stop an SSH server and free its handle. Passing `NULL` is a no-op.
///
/// The server takes no connection after this returns, and its port is free. Its sessions are told to
/// end, but the call does not wait for them: a shell can still run for a moment.
///
/// Every handle [`ts_listen_ssh`] returned is owned by the caller and must be closed exactly once,
/// from any thread, before or after [`ts_deinit`](crate::ts_deinit) of its device. The handle must
/// not be used afterwards: a second close, also from another thread, is undefined behavior. Set the
/// variable that held it to `NULL`.
#[unsafe(no_mangle)]
pub extern "C" fn ts_ssh_close(server: Option<Box<ssh_server>>) {
    ffi_guard(move || {
        if let Some(server) = server {
            server.0.abort();
            TOKIO_RUNTIME.block_on(server.0).ok();
        }
    })
}

#[cfg(test)]
mod tests {
    use std::{
        ffi::CString,
        time::{Duration, Instant},
    };

    use super::*;

    /// The server on a real device whose control server never answers, in a child process that has
    /// the opt-in environment variable from the start (see `ipn::tests::calls_on_a_device`).
    #[test]
    fn an_ssh_server_runs_until_it_is_closed_or_the_device_goes() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "ssh::tests::ssh_server_child"])
            .env("TS_RS_EXPERIMENT", "this_is_unstable_software")
            .env("TS_DISABLE_PORTMAPPER", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&child.stdout);
        let stderr = String::from_utf8_lossy(&child.stderr);
        assert!(
            child.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{stderr}"
        );
    }

    #[test]
    #[ignore = "run by its parent, in a process with the experiment opt-in"]
    fn ssh_server_child() {
        // The calls block, so a hang has to end the process.
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(60));
            eprintln!("the calls ran past 60 s");
            std::process::exit(1);
        });
        let control = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", control.local_addr().unwrap());
        let config = tailscale::Config {
            control_server_url: url.parse().unwrap(),
            ..Default::default()
        };
        let dev = TOKIO_RUNTIME
            .block_on(tailscale::Device::new(&config, None))
            .expect("the device starts offline");
        let dev = Box::new(device::new(dev, None));

        let key = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[7; 32]);
        let key = russh::keys::PrivateKey::from(key)
            .to_openssh(Default::default())
            .unwrap();
        let key = CString::new(key.as_str()).unwrap();
        let addr = std::net::SocketAddr::from(([0, 0, 0, 0], 22)).into();
        // SAFETY: the handle is live, and each string is null or NUL-terminated.
        let listen = |key: *const c_char| unsafe { ts_listen_ssh(Some(&dev), key, Some(&addr)) };

        // SAFETY: as above.
        unsafe {
            assert!(ts_listen_ssh(None, key.as_ptr(), Some(&addr)).is_none());
            assert!(ts_listen_ssh(Some(&dev), key.as_ptr(), None).is_none());
        }
        assert!(listen(c"\xff".as_ptr()).is_none(), "not UTF-8");
        assert!(listen(std::ptr::null()).is_none());
        assert!(listen(c"not a key".as_ptr()).is_none());
        let first = listen(key.as_ptr()).expect("the server listens");
        assert!(listen(key.as_ptr()).is_none(), "the port is taken");
        ts_ssh_close(Some(first));
        let second = listen(key.as_ptr()).expect("the closed server freed its port");
        ts_ssh_close(None);

        // The device goes although the server still runs, and the handle can be freed after it.
        let alive = Arc::downgrade(&dev.inner);
        let started = Instant::now();
        crate::ts_deinit(dev);
        assert_eq!(alive.strong_count(), 0);
        assert!(started.elapsed() < crate::DEINIT_SHUTDOWN_TIMEOUT);
        assert!(second.0.is_finished());
        ts_ssh_close(Some(second));
    }
}

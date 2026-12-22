//! The SSH servers this node runs, whose host keys it advertises (`HostInfo.sshHostKeys`).

use alloc::{string::String, vec::Vec};
use std::sync::{Arc, Mutex};

/// Live registry of the node's running Tailscale SSH servers (port 22) and the host keys each one
/// presents.
///
/// Go fills `Hostinfo.SSH_HostKeys` while Tailscale SSH is on and clears it when it is turned off
/// (`ipn/ipnlocal/local.go:7087-7100`), so a peer's `tailscale ssh` can check the host key it is
/// shown. Here a server registers its keys while it listens. The control client sends a Hostinfo
/// update when the set changes, and every register and map request carries it.
#[derive(Debug, Default)]
pub struct SshServers {
    /// One entry per server; the [`SshServerGuard`] holds the same `Arc` and removes it.
    servers: Mutex<Vec<Arc<Vec<String>>>>,
    #[cfg(feature = "async_tokio")]
    changes: ::tokio::sync::watch::Sender<u64>,
}

impl SshServers {
    /// Register a running server that presents `host_keys`, each an OpenSSH public-key line. The
    /// server counts as running until the returned guard is dropped.
    pub fn register(self: &Arc<Self>, host_keys: Vec<String>) -> SshServerGuard {
        let host_keys = Arc::new(host_keys);
        self.lock().push(Arc::clone(&host_keys));
        self.changed();
        SshServerGuard {
            registry: Arc::clone(self),
            host_keys,
        }
    }

    /// Whether any server is running (Go `Prefs.RunSSH`).
    pub fn is_running(&self) -> bool {
        !self.lock().is_empty()
    }

    /// The host keys of all running servers, in the order they were registered, each once.
    pub fn host_keys(&self) -> Vec<String> {
        let mut keys = Vec::new();
        for key in self.lock().iter().flat_map(|server| server.iter()) {
            if !keys.contains(key) {
                keys.push(key.clone());
            }
        }
        keys
    }

    /// Subscribe to changes, so the control client can send the new host keys.
    #[cfg(feature = "async_tokio")]
    pub(crate) fn subscribe(&self) -> ::tokio::sync::watch::Receiver<u64> {
        self.changes.subscribe()
    }

    fn changed(&self) {
        #[cfg(feature = "async_tokio")]
        self.changes.send_modify(|rev| *rev = rev.wrapping_add(1));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Arc<Vec<String>>>> {
        self.servers.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Keeps a server registered in [`SshServers`]; dropping it withdraws the server's host keys.
#[derive(Debug)]
pub struct SshServerGuard {
    registry: Arc<SshServers>,
    host_keys: Arc<Vec<String>>,
}

impl Drop for SshServerGuard {
    fn drop(&mut self) {
        self.registry
            .lock()
            .retain(|server| !Arc::ptr_eq(server, &self.host_keys));
        self.registry.changed();
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, vec};

    use super::*;

    #[test]
    fn each_server_keeps_its_keys_until_its_own_guard_drops() {
        let servers = Arc::new(SshServers::default());
        assert!(!servers.is_running());
        let keys = |names: &[&str]| names.iter().map(ToString::to_string).collect::<Vec<_>>();

        let first = servers.register(keys(&["a", "b"]));
        // A second server may share a key, or present the very same set.
        let second = servers.register(keys(&["b", "c"]));
        let same = servers.register(keys(&["a", "b"]));
        assert_eq!(servers.host_keys(), keys(&["a", "b", "c"]));

        drop(same);
        assert_eq!(servers.host_keys(), keys(&["a", "b", "c"]));
        drop(first);
        assert_eq!(servers.host_keys(), keys(&["b", "c"]));
        drop(second);
        assert_eq!(servers.host_keys(), Vec::<String>::new());
        assert!(!servers.is_running());

        // A server without usable keys still runs.
        let _keyless = servers.register(vec![]);
        assert!(servers.is_running());
        assert!(servers.host_keys().is_empty());
    }
}

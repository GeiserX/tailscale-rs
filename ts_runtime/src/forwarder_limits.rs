//! What the forwarder may use on this host.

use ts_forwarder::FlowLimits;

/// The limits for a forwarder on a netstack with this `config`. `memory` replaces the default if it
/// is not zero.
pub(crate) fn flow_limits(config: &netstack::netcore::Config, memory: Option<usize>) -> FlowLimits {
    limits(config.tcp_socket_memory(), memory, open_files())
}

/// A flow has one socket. The rest of the process keeps a quarter of its files, so that forwarded
/// flows cannot stop the tunnel from opening its own sockets.
fn limits(tcp_connection: usize, memory: Option<usize>, open_files: Option<usize>) -> FlowLimits {
    let mut limits = FlowLimits::for_tcp_connection(tcp_connection);
    if let Some(memory) = memory.filter(|&bytes| bytes != 0) {
        limits.memory = memory;
    }
    limits.sockets = open_files.map_or(usize::MAX, |files| files - files / 4);
    limits
}

/// How many files this process may have open, if there is a limit.
fn open_files() -> Option<usize> {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, getrlimit};
        getrlimit(Resource::Nofile)
            .current
            .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
    }
    #[cfg(not(unix))]
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_follow_the_config_and_the_host() {
        let default = FlowLimits::for_tcp_connection(128 << 10);
        for unset in [None, Some(0)] {
            let set = limits(128 << 10, unset, None);
            assert_eq!(set.memory, default.memory);
            // Without a limit for files there is none for sockets.
            assert_eq!(set.sockets, usize::MAX);
        }
        let set = limits(128 << 10, Some(5 << 20), Some(1024));
        assert_eq!((set.memory, set.sockets), (5 << 20, 768));
        assert_eq!(set.tcp_connection, 128 << 10);
    }

    #[cfg(unix)]
    #[test]
    fn the_file_limit_of_the_process_counts() {
        let files = open_files().unwrap_or(usize::MAX);
        assert!(files > 0);
        let limits = flow_limits(&Default::default(), None);
        assert!(limits.sockets > files / 2);
        assert_eq!(limits.memory, FlowLimits::default().memory);
    }
}

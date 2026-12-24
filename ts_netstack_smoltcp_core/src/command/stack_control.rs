//! Commands that mutate network stack configuration.

use alloc::{collections::BTreeSet, vec::Vec};
use core::net::IpAddr;

use crate::command;

/// Mutate the network stack's configuration.
#[derive(Debug)]
pub enum Command {
    /// Set the network interface's IPs.
    SetIps {
        /// IPs to assign to the netstack's interface.
        ///
        /// If the netstack was configured with
        /// [`Config::loopback`](crate::Config::loopback) enabled, the loopback addresses
        /// should not be included here.
        ///
        /// May fail if `smoltcp` was not configured with a sufficient
        /// `iface-max-addr-count-*` (feature flag).
        new_ips: Vec<IpAddr>,
    },

    /// Set the network interface's IPs and the subset of node-owned addresses eligible as
    /// automatic outbound dial sources.
    ///
    /// Addresses present in `new_ips` but absent from `dial_sources` (such as the MagicDNS
    /// service IP `100.100.100.100` or hosted VIP service addresses) remain reachable on the
    /// interface and can still be bound explicitly, but are never chosen automatically when
    /// dialing from an unspecified local address.
    SetIpsWithDialSources {
        /// IPs to assign to the netstack's interface.
        new_ips: Vec<IpAddr>,
        /// Node-owned IPs eligible for automatic outbound source selection.
        dial_sources: Vec<IpAddr>,
    },

    /// Enable or disable "any-IP" acceptance on the interface.
    ///
    /// When enabled, the interface accepts inbound packets addressed to destinations it does
    /// not own (i.e. arbitrary non-local addresses), capturing the original destination so a
    /// forwarder can splice the flow to a real OS socket. This is the mechanism that lets a
    /// node act as a subnet router / exit node.
    ///
    /// This MUST only be enabled on a dedicated forwarder netstack -- never on the shared
    /// application netstack, where it would silently capture traffic not destined for us.
    SetAnyIp {
        /// Whether any-IP acceptance is enabled.
        enabled: bool,
    },

    /// Abort every TCP connection between a local port and one of the remote addresses, also one that
    /// was not accepted yet.
    ///
    /// What is still in their buffers is dropped, also in those of a connection whose stream was
    /// closed already. The remote gets a reset. All of the sockets are looked at once, however many
    /// addresses there are.
    ///
    /// The TCP sequence numbers come from a new random seed afterwards. So a packet that was sent before
    /// cannot complete a new handshake, unless its sender guesses a 32-bit number.
    AbortTcp {
        /// The remote addresses of the connections.
        remotes: BTreeSet<IpAddr>,
        /// Their local port.
        local_port: u16,
    },
}

impl From<Command> for command::Command {
    fn from(command: Command) -> Self {
        command::Command::StackControl(command)
    }
}

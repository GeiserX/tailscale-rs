//! The hook through which the control client runs the disco, TSMP, ICMP and PeerAPI pings that
//! control asks for in a [`PingRequest`](ts_control_serde::PingRequest) (Go
//! `controlclient.Pinger`, `control/controlclient/direct.go:213-216`).

use alloc::{boxed::Box, string::String};
use core::{future::Future, net::IpAddr, pin::Pin};

pub use ts_control_serde::PingType;

/// What one ping measured (Go `ipnstate.PingResult`, `ipn/ipnstate/ipnstate.go`).
///
/// The control client turns it into a [`PingResponse`](ts_control_serde::PingResponse) with the
/// ping's type, as Go `PingResult.ToPingResponse` does (`ipn/ipnstate/ipnstate.go:781-796`), and
/// posts that to control. A result with [`err`](Self::err) set is still posted: it is how a node
/// tells control that, for example, the target is its own address.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PingResult {
    /// The ping destination.
    pub ip: String,
    /// The Tailscale IP of the node handling [`ip`](Self::ip); differs for subnet routers.
    pub node_ip: String,
    /// The DNS name base or hostname of the node that answered.
    pub node_name: String,
    /// A short description of why the ping could not be done.
    pub err: String,
    /// The measured round-trip time in seconds, or zero if none was measured.
    pub latency_seconds: f64,
    /// `{ip}:{port}` when direct UDP was used.
    pub endpoint: String,
    /// `{ip}:{port}:vni:{vni}` when a peer relay was used.
    pub peer_relay: String,
    /// The DERP region ID when DERP was used, or zero.
    pub derp_region_id: u32,
    /// The three-letter code of [`derp_region_id`](Self::derp_region_id).
    pub derp_region_code: String,
    /// The peer's PeerAPI port, as a TSMP pong reports it, or zero.
    pub peer_api_port: u16,
    /// The PeerAPI URL a [`PingType::PeerApi`] ping reached, as `http://{ip}:{port}`. Empty for
    /// other pings and for a ping that failed (Go `PeerAPIURL`,
    /// `ipn/ipnstate/ipnstate.go:770-772`). It is not part of the answer to control, as in Go.
    pub peer_api_url: String,
    /// Whether the target is this node's own address.
    pub is_local_ip: bool,
}

impl PingResult {
    /// The response control expects for this result of a `ping_type` ping (Go
    /// `PingResult.ToPingResponse`).
    pub fn to_ping_response(&self, ping_type: PingType) -> ts_control_serde::PingResponse {
        ts_control_serde::PingResponse {
            ping_type,
            ip: self.ip.clone(),
            node_ip: self.node_ip.clone(),
            node_name: self.node_name.clone(),
            err: self.err.clone(),
            latency_seconds: self.latency_seconds,
            endpoint: self.endpoint.clone(),
            peer_relay: self.peer_relay.clone(),
            derp_region_id: self.derp_region_id,
            derp_region_code: self.derp_region_code.clone(),
            peer_api_port: self.peer_api_port,
            is_local_ip: self.is_local_ip,
        }
    }
}

/// Runs the pings control asks for (Go `controlclient.Pinger`, which `LocalBackend.Ping`
/// implements, `ipn/ipnlocal/local.go:5046-5081`).
///
/// Install one on [`Config::pinger`](crate::Config::pinger). The runtime installs its own; with
/// none installed, the client logs each typed ping and drops it, as Go does with a nil pinger
/// (`direct.go:1820-1823`).
pub trait Pinger: Send + Sync {
    /// Ping the peer that handles `ip` with `ping_type` (one of [`PingType::Disco`],
    /// [`PingType::Tsmp`], [`PingType::Icmp`] or [`PingType::PeerApi`]).
    ///
    /// Return `Ok` with [`PingResult::err`] set for an answer control should see (no matching
    /// peer, the node's own IP), and `Err` only when there is nothing to report; Go logs that
    /// case and posts nothing (`direct.go:1829-1834`). The control client bounds the call to
    /// 10 seconds, as Go does (`direct.go:1826`), so an implementation need not time out itself.
    fn ping<'a>(
        &'a self,
        ip: IpAddr,
        ping_type: PingType,
    ) -> Pin<Box<dyn Future<Output = Result<PingResult, String>> + Send + 'a>>;
}

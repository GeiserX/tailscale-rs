#![doc = include_str!("../README.md")]

pub mod bind;
mod captive_portal;
mod derp_latency;
pub mod https;
mod icmp;
pub mod report;
pub mod stun;

pub use bind::{BindParseError, ProbeBindConfig, ProbeReply, ProbeSocket};
pub use derp_latency::{Config, REPORT_TIMEOUT, RegionResult, measure_derp_map};
#[doc(inline)]
pub use https::measure_https_latency;
pub use report::{
    FULL_REPORT_INTERVAL, NetcheckClient, PREFERRED_DERP_FRAME_TIME,
    PREFERRED_DERP_KEEP_ALIVE_TIMEOUT, PortMapProbeResult, Report, ReportConfig, ReportError,
    STUN_PROBE_TIMEOUT, check_os_has_ipv6, region_can_serve_derp, run_report,
};

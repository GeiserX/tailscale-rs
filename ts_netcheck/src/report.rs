//! Full network-conditions report matching Go v1.106.0 `net/netcheck/netcheck.go`.
//!
//! Probes STUN over IPv4 and (when enabled) IPv6, tracks reflexive addresses and symmetric-NAT
//! detection (`MappingVariesByDestIP`), checks OS IPv6 support (`[::1]:0`), falls back to HTTPS
//! latency probing when UDP is blocked, optionally checks DERP port-80 captive portal endpoints,
//! carries port-mapping flags (UPnP/PMP/PCP), and computes `PreferredDERP` with rolling report
//! history and hysteresis.

use core::{
    cmp::Ordering,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    time::Duration,
};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::Instant,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use ts_control::{DerpMap, DerpRegion};
use ts_derp::{IpUsage, RegionId, ServerConnInfo};

use crate::{
    REPORT_TIMEOUT, RegionResult,
    bind::{ProbeBindConfig, ProbeReply, ProbeSocket, ProbeSockets, bind_probe_sockets},
    captive_portal, icmp, stun,
};

/// Maximum time spent waiting for UDP STUN replies before falling back to HTTPS
/// (`net/netcheck/netcheck.go:66`).
pub const STUN_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Maximum interval between full netcheck reports (`net/netcheck/netcheck.go:1379`).
pub const FULL_REPORT_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// Minimum absolute latency improvement required to switch `PreferredDERP`
/// (`net/netcheck/netcheck.go:1387`).
const PREFERRED_DERP_ABS_DIFF: Duration = Duration::from_millis(10);

/// A region that sent a DERP frame within this time counts as reachable without a probe answer
/// (`net/netcheck/netcheck.go:1388-1392`).
pub const PREFERRED_DERP_FRAME_TIME: Duration = Duration::from_secs(8);

/// With no latency data at all, the home region stays while it sent a DERP frame within this time:
/// two DERP KeepAlive periods (`net/netcheck/netcheck.go:1393-1401`).
pub const PREFERRED_DERP_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(2 * 60);

/// Retransmit spacing for initial STUN probes (`net/netcheck/netcheck.go:87`).
const INITIAL_RETRANSMIT_DELAY: Duration = Duration::from_millis(100);

/// Default number of regions to hear from before starting the early-stop timer
/// (`net/netcheck/netcheck.go:285`).
const DEFAULT_ENOUGH_REGIONS: usize = 3;

/// Port-mapping discovery flags passed into or observed during a netcheck report
/// (`net/netcheck/netcheck.go:105-113`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortMapProbeResult {
    /// Whether UPnP appears present on the LAN (`None` = not checked).
    pub upnp: Option<bool>,
    /// Whether NAT-PMP appears present on the LAN (`None` = not checked).
    pub pmp: Option<bool>,
    /// Whether PCP appears present on the LAN (`None` = not checked).
    pub pcp: Option<bool>,
}

/// Result of a single full network check — Rust counterpart of Go v1.106.0
/// `net/netcheck/netcheck.go:91-131` (`netcheck.Report`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// UTC timestamp when the report completed (`Report.Now`, `netcheck.go:92`).
    pub now: DateTime<Utc>,
    /// A UDP STUN round trip completed (`Report.UDP`, `netcheck.go:93`).
    pub udp: bool,
    /// An IPv6 STUN (or fallback TCP) round trip completed (`Report.IPv6`, `netcheck.go:94`).
    pub ipv6: bool,
    /// An IPv4 STUN (or fallback TCP/ICMP) round trip completed (`Report.IPv4`, `netcheck.go:95`).
    pub ipv4: bool,
    /// An IPv6 STUN packet was able to be sent (`Report.IPv6CanSend`, `netcheck.go:96`).
    pub ipv6_can_send: bool,
    /// An IPv4 STUN packet was able to be sent (`Report.IPv4CanSend`, `netcheck.go:97`).
    pub ipv4_can_send: bool,
    /// Could bind a UDP6 socket to `[::1]:0` (`Report.OSHasIPv6`, `netcheck.go:98`).
    pub os_has_ipv6: bool,
    /// An ICMPv4 round trip completed (`Report.ICMPv4`, `netcheck.go:99`).
    pub icmpv4: bool,

    /// Whether IPv4 STUN results vary by destination STUN server
    /// (`Report.MappingVariesByDestIP`, `netcheck.go:103`). `None` until >= 2 IPv4 STUN replies.
    pub mapping_varies_by_dest_ip: Option<bool>,

    /// Whether UPnP appears present on the LAN (`Report.UPnP`, `netcheck.go:107`).
    pub upnp: Option<bool>,
    /// Whether NAT-PMP appears present on the LAN (`Report.PMP`, `netcheck.go:110`).
    pub pmp: Option<bool>,
    /// Whether PCP appears present on the LAN (`Report.PCP`, `netcheck.go:113`).
    pub pcp: Option<bool>,

    /// Preferred home DERP region ID (`Report.PreferredDERP`, `netcheck.go:115`).
    pub preferred_derp: Option<u32>,
    /// Per-region minimum measured latency across all probes (`Report.RegionLatency`, `netcheck.go:116`).
    pub region_latency: BTreeMap<u32, Duration>,
    /// Per-region minimum IPv4 STUN latency (`Report.RegionV4Latency`, `netcheck.go:117`).
    pub region_v4_latency: BTreeMap<u32, Duration>,
    /// Per-region minimum IPv6 STUN latency (`Report.RegionV6Latency`, `netcheck.go:118`).
    pub region_v6_latency: BTreeMap<u32, Duration>,

    /// Observation counts for each IPv4 reflexive endpoint (`Report.GlobalV4Counters`, `netcheck.go:120`).
    pub global_v4_counters: BTreeMap<SocketAddrV4, usize>,
    /// Observation counts for each IPv6 reflexive endpoint (`Report.GlobalV6Counters`, `netcheck.go:121`).
    pub global_v6_counters: BTreeMap<SocketAddrV6, usize>,

    /// Primary IPv4 reflexive endpoint (`Report.GlobalV4`, `netcheck.go:123`).
    pub global_v4: Option<SocketAddrV4>,
    /// Primary IPv6 reflexive endpoint (`Report.GlobalV6`, `netcheck.go:124`).
    pub global_v6: Option<SocketAddrV6>,

    /// Whether a captive portal appears to intercept HTTP traffic
    /// (`Report.CaptivePortal`, `netcheck.go:128`). `None` if not checked.
    pub captive_portal: Option<bool>,
}

impl Default for Report {
    fn default() -> Self {
        Self {
            now: DateTime::<Utc>::UNIX_EPOCH,
            udp: false,
            ipv6: false,
            ipv4: false,
            ipv6_can_send: false,
            ipv4_can_send: false,
            os_has_ipv6: false,
            icmpv4: false,
            mapping_varies_by_dest_ip: None,
            upnp: None,
            pmp: None,
            pcp: None,
            preferred_derp: None,
            region_latency: BTreeMap::new(),
            region_v4_latency: BTreeMap::new(),
            region_v6_latency: BTreeMap::new(),
            global_v4_counters: BTreeMap::new(),
            global_v6_counters: BTreeMap::new(),
            global_v4: None,
            global_v6: None,
            captive_portal: None,
        }
    }
}

impl Report {
    /// Return the IPv4 and IPv6 global reflexive endpoints observed during the netcheck:
    /// primary endpoint first, followed by any other endpoint observed more than once
    /// (`net/netcheck/netcheck.go:137-168`).
    pub fn get_global_addrs(&self) -> (Vec<SocketAddrV4>, Vec<SocketAddrV6>) {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        if let Some(ep) = self.global_v4 {
            v4.push(ep);
        }
        if let Some(ep) = self.global_v6 {
            v6.push(ep);
        }
        for (&ep, &count) in &self.global_v4_counters {
            if Some(ep) != self.global_v4 && count > 1 {
                v4.push(ep);
            }
        }
        for (&ep, &count) in &self.global_v6_counters {
            if Some(ep) != self.global_v6 && count > 1 {
                v6.push(ep);
            }
        }
        (v4, v6)
    }

    /// Report whether any of `upnp`, `pmp`, or `pcp` was checked
    /// (`net/netcheck/netcheck.go:171-173`).
    pub fn any_port_mapping_checked(&self) -> bool {
        self.upnp.is_some() || self.pmp.is_some() || self.pcp.is_some()
    }

    /// Report whether DERP TCP dials should prefer IPv6 (holding back IPv4 by 200 ms).
    ///
    /// Matches Go v1.106.0 `wgengine/magicsock/derp.go:1070-1075` (`derpAddrFamSelector.PreferIPv6`).
    pub fn prefer_ipv6(&self) -> bool {
        self.ipv6
    }

    /// Compare two region IDs by measured latency, defined regions first, ties broken by ID
    /// (`net/netcheck/netcheck.go:206-214`).
    pub fn compare_region_latency(&self, i: u32, j: u32) -> Ordering {
        match (self.region_latency.get(&i), self.region_latency.get(&j)) {
            (Some(a), Some(b)) => a.cmp(b).then_with(|| i.cmp(&j)),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => i.cmp(&j),
        }
    }

    /// Convert the report's DERP-capable region latencies into sorted [`RegionResult`] entries
    /// for callers (such as `ts_runtime::derp_latency`) that consume per-region measurements.
    ///
    /// STUN-only regions are excluded because they cannot serve as a home DERP relay
    /// (`net/netcheck/netcheck.go:1469-1475`).
    pub fn to_region_results(&self, map: &DerpMap) -> Vec<RegionResult> {
        let mut out = Vec::with_capacity(self.region_latency.len());
        for (&rid, &latency) in &self.region_latency {
            let Some(nz) = core::num::NonZeroU32::new(rid) else {
                continue;
            };
            let id = RegionId(nz);
            let Some(region) = map.get(&id) else {
                continue;
            };
            if !region_can_serve_derp(region) {
                continue;
            }
            let prefer_v6 = match (
                self.region_v6_latency.get(&rid),
                self.region_v4_latency.get(&rid),
            ) {
                (Some(v6), Some(v4)) => v6 < v4,
                (Some(_), None) => true,
                _ => false,
            };
            let latency_map_key = if prefer_v6 {
                format!("{rid}-v6")
            } else {
                format!("{rid}-v4")
            };
            let connected_remote = best_remote_hint(region, prefer_v6);
            out.push(RegionResult {
                latency,
                id,
                latency_map_key,
                connected_remote,
            });
        }
        out.sort();
        out
    }
}

/// Configuration for running a full netcheck [`Report`].
#[derive(Debug, Clone)]
pub struct ReportConfig {
    /// Whether IPv6 STUN probing is enabled.
    ///
    /// Standalone callers (e.g. `tnet netcheck`) default to `true`. Runtime callers pass the
    /// device's `enable_ipv6` setting so IPv4-only devices never emit IPv6 packets.
    pub enable_ipv6: bool,

    /// Optional local bind address and/or UDP port for STUN probe sockets
    /// (`cmd/tailscale/cli/netcheck.go:57-58`).
    pub bind: ProbeBindConfig,

    /// Measure latency over HTTPS on TCP port 443 only (`GetReportOpts.OnlyTCP443`), without UDP and
    /// ICMP.
    ///
    /// As in Go, a full report still checks for a captive portal over plain HTTP on port 80. Set
    /// [`captive_portal_check`](Self::captive_portal_check) to `false` to leave that out.
    pub only_tcp_443: bool,

    /// Constrain measurement to UDP STUN probes (`GetReportOpts.OnlySTUN`).
    ///
    /// Only servers with a fixed address in the DERP map are probed: unlike Go, a server known by
    /// hostname alone is not looked up in DNS, so a map with only such servers gives an empty
    /// report.
    pub only_stun: bool,

    /// Avoid probing external/LAN services (captive portal, etc.); set `true` in unit tests
    /// (`Client.SkipExternalNetwork`, `netcheck.go:245`).
    pub skip_external_network: bool,

    /// Run DERP port-80 captive portal detection on full reports unless STUN succeeds first
    /// (`netcheck.go:951-992`).
    pub captive_portal_check: bool,

    /// If `Some(rid)`, force this region to be preferred whenever it is reachable
    /// (`Client.ForcePreferredDERP`, `netcheck.go:262`).
    pub force_preferred_derp: Option<u32>,

    /// Optional port-mapping discovery flags to include in the report.
    pub port_map: Option<PortMapProbeResult>,

    /// Maximum time to wait for STUN replies before falling back to HTTPS (`netcheck.go:66`).
    pub stun_probe_timeout: Duration,

    /// Hard upper bound on the whole report (`netcheck.go:61`).
    pub report_timeout: Duration,

    /// Configuration for HTTPS fallback probes.
    pub https: crate::https::Config,

    /// Number of responding regions that trigger the early-stop timer (`netcheck.go:285`).
    pub complete_threshold: usize,
}

impl Default for ReportConfig {
    fn default() -> Self {
        Self {
            enable_ipv6: true,
            bind: ProbeBindConfig::default(),
            only_tcp_443: false,
            only_stun: false,
            skip_external_network: false,
            captive_portal_check: true,
            force_preferred_derp: None,
            port_map: None,
            stun_probe_timeout: STUN_PROBE_TIMEOUT,
            report_timeout: REPORT_TIMEOUT,
            https: crate::https::Config::default(),
            complete_threshold: DEFAULT_ENOUGH_REGIONS,
        }
    }
}

/// Errors returned by [`NetcheckClient::get_report`] / [`run_report`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReportError {
    /// Both `only_stun` and `only_tcp_443` were set (`netcheck.go:835-837`).
    #[error("netcheck: only one of only_stun or only_tcp_443 may be set")]
    ConflictingOptions,

    /// No DERP map was available to probe (`netcheck.go:854-856`).
    #[error("netcheck: no DERP map available")]
    NoDerpMap,

    /// Binding the requested probe socket(s) failed (`standalone.go:62-65`).
    #[error("netcheck: failed to bind probe socket: {0}")]
    BindFailed(String),

    /// The runtime actor backing the device has already shut down.
    #[error("netcheck: runtime is closed")]
    RuntimeClosed,
}

/// Stateful netcheck client that maintains rolling report history for `PreferredDERP`
/// smoothing (`net/netcheck/netcheck.go:222-274`).
#[derive(Debug, Default)]
pub struct NetcheckClient {
    next_full: bool,
    prev: Vec<(Instant, Report)>,
    last: Option<Report>,
    last_full: Option<Instant>,
    last_derp_activity: LastDerpActivity,
    home_derp: HomeDerp,
    socket: Option<Arc<dyn ProbeSocket>>,
    open_echo: OpenEcho,
}

/// How a report opens the socket for its pings. Tests put their own here.
struct OpenEcho(icmp::OpenEcho);

impl Default for OpenEcho {
    fn default() -> Self {
        Self(icmp::open_raw)
    }
}

impl core::fmt::Debug for OpenEcho {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenEcho").finish_non_exhaustive()
    }
}

/// Go `GetReportOpts.GetLastDERPActivity` (`net/netcheck/netcheck.go:785-806`).
#[derive(Default)]
struct LastDerpActivity(Option<Box<dyn Fn(RegionId) -> Option<Instant> + Send + Sync>>);

impl core::fmt::Debug for LastDerpActivity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("LastDerpActivity")
            .field(&self.0.is_some())
            .finish()
    }
}

/// The caller's actual current home DERP region (Go `makeProbePlan`, `#13969`).
#[derive(Default)]
struct HomeDerp(Option<Box<dyn Fn() -> Option<RegionId> + Send + Sync>>);

impl core::fmt::Debug for HomeDerp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("HomeDerp").field(&self.0.is_some()).finish()
    }
}

impl NetcheckClient {
    /// Create a new [`NetcheckClient`] with empty history.
    pub fn new() -> Self {
        Self::default()
    }

    /// Send the STUN probes from `socket` instead of from sockets bound for each report. A report
    /// whose config has a [`bind`](ReportConfig::bind) address or port still binds its own.
    pub fn with_probe_socket(mut self, socket: Arc<dyn ProbeSocket>) -> Self {
        self.socket = Some(socket);
        self
    }

    /// Force the next [`get_report`](Self::get_report) call to run a full report
    /// (`netcheck.go:304-308`).
    pub fn make_next_report_full(&mut self) {
        self.next_full = true;
    }

    /// Give the client the time the last DERP frame arrived from a region. A home region that
    /// still sends frames is then kept when its probe answer is lost
    /// (`GetReportOpts.GetLastDERPActivity`, `netcheck.go:785-806`).
    pub fn set_last_derp_activity(
        &mut self,
        last_heard: impl Fn(RegionId) -> Option<Instant> + Send + Sync + 'static,
    ) {
        self.last_derp_activity = LastDerpActivity(Some(Box::new(last_heard)));
    }

    /// Give the client the node's actual current home DERP region so STUN probing always probes
    /// it (with 4 tries) and does not stop early before it answers (`netcheck.go` `makeProbePlan`).
    pub fn set_home_derp(&mut self, home: impl Fn() -> Option<RegionId> + Send + Sync + 'static) {
        self.home_derp = HomeDerp(Some(Box::new(home)));
    }

    /// Return the most recently produced [`Report`], if any.
    pub fn last_report(&self) -> Option<&Report> {
        self.last.as_ref()
    }

    /// Return the lowest latency seen per DERP region across the retained history window
    /// (`net/netcheck/netcheck.go:1546-1564`).
    pub fn recent_region_latency(&self) -> BTreeMap<u32, Duration> {
        let mut best = BTreeMap::new();
        for (_, r) in &self.prev {
            for (&rid, &d) in &r.region_latency {
                best.entry(rid)
                    .and_modify(|cur: &mut Duration| {
                        if d < *cur {
                            *cur = d;
                        }
                    })
                    .or_insert(d);
            }
        }
        best
    }

    /// Run a full netcheck against `map` using `config` and update history.
    pub async fn get_report(
        &mut self,
        map: &DerpMap,
        config: &ReportConfig,
    ) -> Result<Report, ReportError> {
        self.get_report_with_scores(map, None, config).await
    }

    /// Like [`get_report`](Self::get_report), applying optional control-provided per-region
    /// preference scores when selecting `PreferredDERP` (`netcheck.go:1444-1467`).
    pub async fn get_report_with_scores(
        &mut self,
        map: &DerpMap,
        region_scores: Option<&HashMap<RegionId, f64>>,
        config: &ReportConfig,
    ) -> Result<Report, ReportError> {
        if config.only_stun && config.only_tcp_443 {
            return Err(ReportError::ConflictingOptions);
        }

        let now_mono = Instant::now();
        let do_full = self.next_full
            || self.last.is_none()
            || self
                .last_full
                .is_none_or(|t| now_mono.saturating_duration_since(t) > FULL_REPORT_INTERVAL)
            || self
                .last
                .as_ref()
                .is_some_and(|r| !r.udp && r.captive_portal == Some(true));
        if do_full {
            self.next_full = false;
            self.last_full = Some(now_mono);
        }

        let prev_preferred = self.home_derp.0.as_ref().and_then(|f| f()).or_else(|| {
            self.last
                .as_ref()
                .and_then(|r| r.preferred_derp)
                .and_then(core::num::NonZeroU32::new)
                .map(RegionId)
        });

        let mut report = probe_once(
            map,
            config,
            do_full,
            prev_preferred,
            self.socket.as_ref(),
            self.open_echo.0,
        )
        .await?;
        let finish_mono = Instant::now();
        let finish_utc = Utc::now();
        self.fold_report(
            &mut report,
            map,
            region_scores,
            config.force_preferred_derp,
            Some(now_mono),
            finish_mono,
            finish_utc,
        );
        Ok(report)
    }

    /// Record `report` in rolling history, prune entries older than
    /// `FULL_REPORT_INTERVAL + REPORT_TIMEOUT`, and set `report.preferred_derp` using Go's
    /// hysteresis rules (`net/netcheck/netcheck.go:1426-1541`).
    ///
    /// The start of the report is not known here, so only the age of the last DERP frame (see
    /// [`set_last_derp_activity`](Self::set_last_derp_activity)) keeps a region without a probe
    /// answer.
    pub fn add_report_history_and_set_preferred_derp(
        &mut self,
        report: &mut Report,
        map: &DerpMap,
        region_scores: Option<&HashMap<RegionId, f64>>,
        force_preferred_derp: Option<u32>,
        now_mono: Instant,
        now_utc: DateTime<Utc>,
    ) {
        self.fold_report(
            report,
            map,
            region_scores,
            force_preferred_derp,
            None,
            now_mono,
            now_utc,
        );
    }

    /// `started` is when `report` started (Go `reportState.start`): a region that sent a DERP frame
    /// since then is reachable.
    #[allow(clippy::too_many_arguments)]
    fn fold_report(
        &mut self,
        report: &mut Report,
        map: &DerpMap,
        region_scores: Option<&HashMap<RegionId, f64>>,
        force_preferred_derp: Option<u32>,
        started: Option<Instant>,
        now_mono: Instant,
        now_utc: DateTime<Utc>,
    ) {
        let prev_derp = self
            .home_derp
            .0
            .as_ref()
            .and_then(|f| f())
            .map(|id| id.0.get())
            .or_else(|| self.last.as_ref().and_then(|r| r.preferred_derp))
            .filter(|&rid| {
                core::num::NonZeroU32::new(rid)
                    .map(RegionId)
                    .is_some_and(|id| map.contains_key(&id))
            });

        report.now = now_utc;

        let max_age = FULL_REPORT_INTERVAL.saturating_add(REPORT_TIMEOUT);
        self.prev.push((now_mono, report.clone()));
        self.prev
            .retain(|(t, _)| now_mono.saturating_duration_since(*t) <= max_age);

        let mut best_recent = self.recent_region_latency();
        let scale = |rid: u32, d: Duration| -> Duration {
            let Some(scores) = region_scores else {
                return d;
            };
            let Some(nz) = core::num::NonZeroU32::new(rid) else {
                return d;
            };
            match scores.get(&RegionId(nz)) {
                Some(&score) if score > 0.0 => {
                    Duration::from_nanos((d.as_nanos() as f64 * score) as u64)
                }
                _ => d,
            }
        };

        for (&rid, d) in &mut best_recent {
            *d = scale(rid, *d);
        }

        let mut best_any = Duration::MAX;
        let mut old_region_cur_latency: Option<Duration> = None;
        report.preferred_derp = None;

        for (&rid, &raw_d) in &report.region_latency {
            let Some(nz) = core::num::NonZeroU32::new(rid) else {
                continue;
            };
            let Some(region) = map.get(&RegionId(nz)) else {
                continue;
            };
            if !region_can_serve_derp(region) {
                continue;
            }
            let d = scale(rid, raw_d);
            if prev_derp == Some(rid) {
                old_region_cur_latency = Some(d);
            }
            let best = best_recent.get(&rid).copied().unwrap_or(d);
            if report.preferred_derp.is_none() || best < best_any {
                best_any = best;
                report.preferred_derp = Some(rid);
            }
        }

        let last_heard = |rid: u32| -> Option<Instant> {
            let id = RegionId(core::num::NonZeroU32::new(rid)?);
            if !map.get(&id).is_some_and(region_can_serve_derp) {
                return None;
            }
            self.last_derp_activity.0.as_ref()?(id)
        };
        let heard_within = |rid: u32, window: Duration| {
            last_heard(rid).is_some_and(|at| now_mono.saturating_duration_since(at) < window)
        };
        let heard_recently = |rid: u32| {
            last_heard(rid).is_some_and(|at| started.is_some_and(|start| at > start))
                || heard_within(rid, PREFERRED_DERP_FRAME_TIME)
        };

        // Stickiness check (`net/netcheck/netcheck.go:1487-1522`). A region without a probe answer
        // that sent a DERP frame counts as reachable, with a latency of zero.
        let old_region_cur_latency =
            old_region_cur_latency.filter(|d| !d.is_zero()).or_else(|| {
                prev_derp
                    .is_some_and(heard_recently)
                    .then_some(Duration::ZERO)
            });
        if let (Some(prev), Some(old_cur)) = (prev_derp, old_region_cur_latency)
            && report.preferred_derp.is_some_and(|new| new != prev)
            && (old_cur.saturating_sub(best_any) < PREFERRED_DERP_ABS_DIFF
                || best_any > old_cur / 3 * 2)
        {
            report.preferred_derp = Some(prev);
        }

        // Forced preferred DERP override (`net/netcheck/netcheck.go:1523-1534`).
        if let Some(forced) = force_preferred_derp
            && core::num::NonZeroU32::new(forced)
                .map(RegionId)
                .is_some_and(|id| map.contains_key(&id))
            && (report.region_latency.contains_key(&forced) || heard_recently(forced))
        {
            report.preferred_derp = Some(forced);
        }

        // Without any latency data, keep a home region whose connection is alive
        // (`net/netcheck/netcheck.go:1535-1540`).
        if report.preferred_derp.is_none() {
            report.preferred_derp =
                prev_derp.filter(|&prev| heard_within(prev, PREFERRED_DERP_KEEP_ALIVE_TIMEOUT));
        }

        // Update the stored copy with the resolved `preferred_derp`.
        if let Some((_, last_stored)) = self.prev.last_mut() {
            last_stored.preferred_derp = report.preferred_derp;
        }
        self.last = Some(report.clone());
    }
}

/// Run a single standalone netcheck report against `map`.
pub async fn run_report(map: &DerpMap, config: &ReportConfig) -> Result<Report, ReportError> {
    let mut client = NetcheckClient::new();
    client.get_report(map, config).await
}

/// Check whether the OS supports binding an IPv6 UDP socket on `[::1]:0`
/// (`net/netcheck/netcheck.go:928-932`).
pub fn check_os_has_ipv6() -> bool {
    std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_ok()
}

/// Shared mutable state while collecting STUN replies for one report.
struct StunState {
    report: Report,
    in_flight: HashMap<stun::TxId, (u32, Instant)>,
    got_ep4: Option<SocketAddrV4>,
    /// The generation of the socket that the mapping fields of `report` describe.
    mapped_socket: Option<u64>,
    enough_regions: usize,
    /// The current home region when it has at least one STUN target in this probe plan.
    /// Early-stop waits until this region has answered (or the normal STUN limit expires) so a
    /// single lost packet to the home cannot cut off its retransmit.
    home_region: Option<u32>,
    stop_tx: Option<tokio::sync::oneshot::Sender<Duration>>,
}

impl StunState {
    /// Drop what the replies so far said about the NAT mapping.
    fn forget_mapping(&mut self) {
        self.got_ep4 = None;
        self.report.mapping_varies_by_dest_ip = None;
        self.report.global_v4 = None;
        self.report.global_v6 = None;
        self.report.global_v4_counters.clear();
        self.report.global_v6_counters.clear();
    }

    fn record_stun_reply(
        &mut self,
        tx_id: stun::TxId,
        mapped: SocketAddr,
        generation: u64,
        received: Instant,
    ) {
        let Some((rid, sent_at)) = self.in_flight.remove(&tx_id) else {
            return;
        };
        // A new socket has a new mapping. Compared with one of the old socket it would look like
        // a NAT that maps each destination differently. A reply of the old socket that comes late
        // says nothing about the new one.
        if self.mapped_socket < Some(generation) {
            self.forget_mapping();
            self.mapped_socket = Some(generation);
        }
        let current = self.mapped_socket == Some(generation);
        let latency = received.saturating_duration_since(sent_at);
        self.report.udp = true;
        update_latency(&mut self.report.region_latency, rid, latency);

        match mapped {
            SocketAddr::V6(v6) => {
                // Go `netcheck.go:709-716`: receiving a v6 STUN reply proves IPv6 works.
                self.report.ipv6_can_send = true;
                update_latency(&mut self.report.region_v6_latency, rid, latency);
                self.report.ipv6 = true;
                if current {
                    self.report.global_v6 = Some(v6);
                    *self.report.global_v6_counters.entry(v6).or_insert(0) += 1;
                }
            }
            SocketAddr::V4(v4) => {
                // Go `netcheck.go:719-733`: track MappingVariesByDestIP across v4 replies.
                self.report.ipv4_can_send = true;
                update_latency(&mut self.report.region_v4_latency, rid, latency);
                self.report.ipv4 = true;
                if current {
                    *self.report.global_v4_counters.entry(v4).or_insert(0) += 1;
                }
                match self.got_ep4 {
                    _ if !current => {}
                    None => {
                        self.got_ep4 = Some(v4);
                        self.report.global_v4 = Some(v4);
                    }
                    Some(first) => {
                        if first != v4 {
                            self.report.mapping_varies_by_dest_ip = Some(true);
                        } else if self.report.mapping_varies_by_dest_ip.is_none() {
                            self.report.mapping_varies_by_dest_ip = Some(false);
                        }
                    }
                }
            }
        }

        let home_answered = self
            .home_region
            .is_none_or(|rid| self.report.region_latency.contains_key(&rid));
        if home_answered
            && self.report.region_latency.len() >= self.enough_regions
            && let Some(tx) = self.stop_tx.take()
        {
            let max_lat = self
                .report
                .region_latency
                .values()
                .copied()
                .max()
                .unwrap_or(Duration::ZERO);
            let _ = tx.send(max_lat.saturating_mul(2));
        }
    }
}

async fn probe_once(
    map: &DerpMap,
    config: &ReportConfig,
    do_full: bool,
    prev_preferred: Option<RegionId>,
    shared: Option<&Arc<dyn ProbeSocket>>,
    open_echo: icmp::OpenEcho,
) -> Result<Report, ReportError> {
    let report_deadline = tokio::time::Instant::now() + config.report_timeout;
    let mut base_report = Report {
        os_has_ipv6: check_os_has_ipv6(),
        ..Report::default()
    };
    if let Some(pm) = config.port_map {
        base_report.upnp = pm.upnp;
        base_report.pmp = pm.pmp;
        base_report.pcp = pm.pcp;
    }

    // Start captive portal detection concurrently on full reports (unless skipped or only_stun).
    let captive_task = if do_full
        && config.captive_portal_check
        && !config.only_stun
        && !config.skip_external_network
    {
        let map_clone = map.clone();
        let now_unix = Utc::now().timestamp();
        Some(tokio::spawn(async move {
            captive_portal::detect_captive_portal(&map_clone, prev_preferred, now_unix).await
        }))
    } else {
        None
    };

    // Phase 1: UDP STUN probing (unless only_tcp_443).
    if !config.only_tcp_443 {
        let targets = collect_stun_targets(map, config.enable_ipv6, prev_preferred);
        let has_explicit_bind = config.bind.is_explicit();
        let shared = shared.filter(|_| !has_explicit_bind);

        // Bind probe sockets when there are STUN targets OR when the caller explicitly requested
        // a bind address/port (so an invalid/unavailable bind surfaces as `ReportError::BindFailed`).
        if !targets.is_empty() || has_explicit_bind {
            let socks = match shared {
                Some(_) => ProbeSockets { v4: None, v6: None },
                None => bind_probe_sockets(&config.bind, config.enable_ipv6)
                    .map_err(|e| ReportError::BindFailed(e.to_string()))?,
            };

            if !targets.is_empty() {
                let home_region = prev_preferred
                    .map(|id| id.0.get())
                    .filter(|&rid| targets.iter().any(|t| t.region_id == rid));
                let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
                let state = Arc::new(Mutex::new(StunState {
                    report: base_report,
                    in_flight: HashMap::new(),
                    got_ep4: None,
                    mapped_socket: None,
                    enough_regions: config.complete_threshold.max(1),
                    home_region,
                    stop_tx: Some(stop_tx),
                }));

                let mut recv_tasks = tokio::task::JoinSet::new();
                let (v4_sock, v6_sock) = match shared {
                    Some(socket) => {
                        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                        recv_tasks.spawn(shared_recv_loop(rx, state.clone()));
                        let sender = StunSender::Shared(socket.clone(), tx);
                        (Some(sender.clone()), Some(sender))
                    }
                    None => {
                        let mut own = |sock: Option<tokio::net::UdpSocket>| {
                            let sock = Arc::new(sock?);
                            recv_tasks.spawn(stun_recv_loop(sock.clone(), state.clone()));
                            Some(StunSender::Own(sock))
                        };
                        (own(socks.v4), own(socks.v6))
                    }
                };

                // Spawn STUN send tasks (up to 3 tries per region/family spaced by 100 ms,
                // mirroring `makeProbePlanInitial`, `netcheck.go:569-578`).
                let mut send_tasks = tokio::task::JoinSet::new();
                for target in targets {
                    let sock = match target.addr {
                        SocketAddr::V4(_) => v4_sock.clone(),
                        SocketAddr::V6(_) => v6_sock.clone(),
                    };
                    let Some(sock) = sock else {
                        continue;
                    };
                    let st = state.clone();
                    send_tasks.spawn(async move {
                        send_stun_probe(sock, target, st).await;
                    });
                }

                let stun_deadline =
                    (tokio::time::Instant::now() + config.stun_probe_timeout).min(report_deadline);

                tokio::select! {
                    _ = tokio::time::sleep_until(stun_deadline) => {}
                    Ok(extra_wait) = stop_rx => {
                        let early_deadline =
                            (tokio::time::Instant::now() + extra_wait).min(stun_deadline);
                        tokio::time::sleep_until(early_deadline).await;
                    }
                }

                send_tasks.abort_all();
                recv_tasks.abort_all();

                let mut guard = state.lock().await;
                if let Some(socket) = shared
                    && guard.mapped_socket != Some(socket.generation())
                {
                    // Rebound since the last reply: this mapping is gone. The rebind asks for a
                    // new report.
                    guard.forget_mapping();
                }
                base_report = core::mem::take(&mut guard.report);
            }
        }
    }

    // A UDP reply makes the captive portal check needless (`netcheck.go:983-992`).
    if base_report.udp
        && let Some(handle) = &captive_task
    {
        handle.abort();
    }

    // Phase 2: HTTPS, and ICMP beside it, when UDP STUN got no responses and !only_stun
    // (Go v1.106.8 `netcheck.go:1003-1058`).
    if !base_report.udp && !config.only_stun {
        let remaining = report_deadline.saturating_duration_since(tokio::time::Instant::now());
        if !remaining.is_zero() {
            let https_cfg = crate::Config {
                complete_threshold: config.complete_threshold,
                report_timeout: remaining,
                probe_timeout: remaining,
                https: config.https,
                ..crate::Config::default()
            };
            // As in Go: `need` (`netcheck.go:1005-1010`), and the lower of the two latencies counts.
            let need: Vec<_> = map
                .iter()
                .filter(|(id, region)| {
                    !config.only_tcp_443
                        && !base_report.region_latency.contains_key(&id.0.get())
                        && region_can_serve_derp(region)
                        && !region.info.avoid
                        && !region.info.no_measure_no_home
                })
                .map(|(id, region)| (*id, region))
                .collect();
            let icmp_deadline =
                (tokio::time::Instant::now() + icmp::PROBE_TIMEOUT).min(report_deadline);
            let (results, pings) = tokio::join!(
                crate::measure_derp_map(map, &https_cfg),
                icmp::measure(&need, open_echo, icmp_deadline),
            );
            for (id, latency) in pings {
                update_latency(&mut base_report.region_latency, id.0.get(), latency);
                base_report.ipv4 = true;
                base_report.icmpv4 = true;
            }
            for r in results {
                let rid = r.id.0.get();
                update_latency(&mut base_report.region_latency, rid, r.latency);
                match r.connected_remote {
                    SocketAddr::V4(_) => base_report.ipv4 = true,
                    SocketAddr::V6(_) => base_report.ipv6 = true,
                }
            }
        }
    }

    // The check ran beside the HTTPS fallback, so a stalled one costs it no time
    // (`netcheck.go:1060-1061`).
    if !base_report.udp
        && let Some(handle) = captive_task
    {
        let remaining = report_deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Ok(res)) = tokio::time::timeout(remaining, handle).await {
            base_report.captive_portal = res;
        }
    }

    Ok(base_report)
}

#[derive(Debug, Clone, Copy)]
struct StunTarget {
    region_id: u32,
    addr: SocketAddr,
    delay: Duration,
}

fn collect_stun_targets(
    map: &DerpMap,
    enable_ipv6: bool,
    home: Option<RegionId>,
) -> Vec<StunTarget> {
    let mut targets = Vec::new();
    for (&id, region) in map {
        if region.info.no_measure_no_home || region.servers.is_empty() {
            continue;
        }
        let rid = id.0.get();
        // Go `makeProbePlan` (`netcheck.go:514-518`, `#13969`): always probe the home region with
        // 4 tries so a single lost packet does not flip-flop the home region.
        let tries = if home == Some(id) { 4usize } else { 3usize };
        for attempt in 0..tries {
            let server = &region.servers[attempt % region.servers.len()];
            let Some(stun_port) = server.stun_port else {
                continue;
            };
            let delay = INITIAL_RETRANSMIT_DELAY.saturating_mul(attempt as u32);
            if let IpUsage::FixedAddr(v4) = server.ipv4 {
                targets.push(StunTarget {
                    region_id: rid,
                    addr: SocketAddr::from((v4, stun_port)),
                    delay,
                });
            }
            if enable_ipv6 && let IpUsage::FixedAddr(v6) = server.ipv6 {
                targets.push(StunTarget {
                    region_id: rid,
                    addr: SocketAddr::from((v6, stun_port)),
                    delay,
                });
            }
        }
    }
    targets
}

/// Where a probe leaves from.
#[derive(Clone)]
enum StunSender {
    /// A socket bound for this report.
    Own(Arc<tokio::net::UdpSocket>),
    /// A socket of the caller, and where it sends the replies.
    Shared(
        Arc<dyn ProbeSocket>,
        tokio::sync::mpsc::UnboundedSender<ProbeReply>,
    ),
}

impl StunSender {
    async fn send(&self, tx_id: stun::TxId, req: &[u8], server: SocketAddr) -> bool {
        match self {
            Self::Own(sock) => sock
                .send_to(req, server)
                .await
                .is_ok_and(|n| n == req.len()),
            Self::Shared(sock, replies) => {
                let sent = sock.send_probe(tx_id, req, server, replies).await;
                if let Err(error) = &sent {
                    tracing::debug!(%server, %error, "netcheck: shared socket sent no probe");
                }
                sent.is_ok()
            }
        }
    }
}

async fn send_stun_probe(sock: StunSender, target: StunTarget, state: Arc<Mutex<StunState>>) {
    if !target.delay.is_zero() {
        tokio::time::sleep(target.delay).await;
    }

    // Skip retry if this probe wouldn't yield new info (`probeWouldHelp`, `netcheck.go:645-673`).
    {
        let guard = state.lock().await;
        let have_region = guard.report.region_latency.contains_key(&target.region_id);
        let need_v6 = target.addr.is_ipv6() && guard.report.region_v6_latency.is_empty();
        let need_v4_vary =
            target.addr.is_ipv4() && guard.report.mapping_varies_by_dest_ip.is_none();
        if have_region && !need_v6 && !need_v4_vary {
            return;
        }
    }

    let tx_id = stun::new_tx_id();
    let req = stun::encode_binding_request(tx_id);
    let sent_at = Instant::now();
    {
        let mut guard = state.lock().await;
        guard.in_flight.insert(tx_id, (target.region_id, sent_at));
    }

    if sock.send(tx_id, &req, target.addr).await {
        let mut guard = state.lock().await;
        match target.addr {
            SocketAddr::V4(_) => guard.report.ipv4_can_send = true,
            SocketAddr::V6(_) => guard.report.ipv6_can_send = true,
        }
    }
}

async fn stun_recv_loop(sock: Arc<tokio::net::UdpSocket>, state: Arc<Mutex<StunState>>) {
    let mut buf = [0u8; 2048];
    loop {
        let Ok((n, _src)) = sock.recv_from(&mut buf).await else {
            return;
        };
        let pkt = &buf[..n];
        if !stun::is_stun(pkt) {
            continue;
        }
        if let Some((tx_id, mapped)) = stun::parse_binding_response(pkt) {
            let mut guard = state.lock().await;
            guard.record_stun_reply(tx_id, mapped, 0, Instant::now());
        }
    }
}

/// Take the replies that the owner of a shared socket passes on.
async fn shared_recv_loop(
    mut replies: tokio::sync::mpsc::UnboundedReceiver<ProbeReply>,
    state: Arc<Mutex<StunState>>,
) {
    while let Some(reply) = replies.recv().await {
        if let Some((tx_id, mapped)) = stun::parse_binding_response(&reply.packet) {
            let mut guard = state.lock().await;
            // The send may have waited for the socket. That is no latency of the region.
            if let Some((_, sent_at)) = guard.in_flight.get_mut(&tx_id) {
                *sent_at = reply.sent;
            }
            guard.record_stun_reply(tx_id, mapped, reply.generation, reply.received);
        }
    }
}

fn update_latency(map: &mut BTreeMap<u32, Duration>, rid: u32, d: Duration) {
    map.entry(rid)
        .and_modify(|cur| {
            if d < *cur {
                *cur = d;
            }
        })
        .or_insert(d);
}

/// Whether `region` may be the home region: control allows it, and it has a relay.
pub fn region_can_serve_derp(region: &DerpRegion) -> bool {
    !region.info.no_measure_no_home && region.servers.iter().any(|s| !s.stun_only)
}

fn best_remote_hint(region: &DerpRegion, prefer_v6: bool) -> SocketAddr {
    let pick = |s: &ServerConnInfo| -> Option<SocketAddr> {
        if prefer_v6 {
            if let IpUsage::FixedAddr(v6) = s.ipv6 {
                return Some(SocketAddr::from((v6, s.https_port)));
            }
            if let IpUsage::FixedAddr(v4) = s.ipv4 {
                return Some(SocketAddr::from((v4, s.https_port)));
            }
        } else {
            if let IpUsage::FixedAddr(v4) = s.ipv4 {
                return Some(SocketAddr::from((v4, s.https_port)));
            }
            if let IpUsage::FixedAddr(v6) = s.ipv6 {
                return Some(SocketAddr::from((v6, s.https_port)));
            }
        }
        None
    };
    region
        .servers
        .iter()
        .find_map(pick)
        .unwrap_or_else(|| SocketAddr::from((IpAddr::V4(Ipv4Addr::UNSPECIFIED), 443)))
}

#[cfg(test)]
mod tests {
    use core::num::NonZeroU32;
    use tokio::net::UdpSocket;
    use ts_derp::{RegionInfo, TlsValidationConfig};

    use super::*;
    use crate::icmp::tests::{Answer, Script};

    fn rid(n: u32) -> RegionId {
        RegionId(NonZeroU32::new(n).unwrap())
    }

    fn make_server(
        ipv4: IpUsage<Ipv4Addr>,
        ipv6: IpUsage<Ipv6Addr>,
        stun_port: Option<u16>,
        stun_only: bool,
    ) -> ServerConnInfo {
        ServerConnInfo {
            hostname: "derp.test".to_owned(),
            ipv4,
            ipv6,
            tls_validation_config: TlsValidationConfig::CommonName {
                common_name: "derp.test".to_owned(),
            },
            https_port: 443,
            stun_port,
            stun_only,
            supports_port_80: false,
        }
    }

    fn make_region(id: u32, servers: Vec<ServerConnInfo>) -> (RegionId, DerpRegion) {
        (
            rid(id),
            DerpRegion {
                info: RegionInfo {
                    name: format!("Region {id}"),
                    code: format!("r{id}"),
                    no_measure_no_home: false,
                    avoid: false,
                },
                servers,
            },
        )
    }

    /// Spawn a mock STUN server on `bind_addr` that echoes back `override_mapped` (or the actual
    /// packet source address if `None`) and records every source address it saw.
    async fn spawn_mock_stun(
        bind_addr: SocketAddr,
        override_mapped: Option<SocketAddr>,
    ) -> (
        SocketAddr,
        Arc<Mutex<Vec<SocketAddr>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let sock = UdpSocket::bind(bind_addr).await.unwrap();
        let addr = sock.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = seen.clone();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, src)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                if let Some(tx_id) = stun::parse_binding_request(&buf[..n]) {
                    seen_clone.lock().await.push(src);
                    let mapped = override_mapped.unwrap_or(src);
                    let resp = stun::encode_binding_response(tx_id, mapped);
                    drop(sock.send_to(&resp, src).await);
                }
            }
        });
        (addr, seen, handle)
    }

    #[tokio::test]
    async fn ipv4_stun_report_sets_fields_and_mapping_varies() {
        let ep1: SocketAddr = "198.51.100.1:40001".parse().unwrap();
        let ep2: SocketAddr = "198.51.100.2:40002".parse().unwrap();

        let (s1_addr, _, h1) =
            spawn_mock_stun(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), Some(ep1)).await;
        let (s2_addr, _, h2) =
            spawn_mock_stun(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), Some(ep2)).await;

        let mut map = DerpMap::new();
        let (id1, reg1) = make_region(
            1,
            vec![make_server(
                IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
                IpUsage::Disable,
                Some(s1_addr.port()),
                false,
            )],
        );
        let (id2, reg2) = make_region(
            2,
            vec![make_server(
                IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
                IpUsage::Disable,
                Some(s2_addr.port()),
                false,
            )],
        );
        map.insert(id1, reg1);
        map.insert(id2, reg2);

        let cfg = ReportConfig {
            enable_ipv6: false,
            bind: ProbeBindConfig {
                bind_address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                bind_port: Some(0),
            },
            skip_external_network: true,
            captive_portal_check: false,
            port_map: Some(PortMapProbeResult {
                upnp: Some(false),
                pmp: Some(true),
                pcp: Some(false),
            }),
            stun_probe_timeout: Duration::from_millis(500),
            complete_threshold: 2,
            ..Default::default()
        };

        let report = run_report(&map, &cfg).await.expect("report succeeds");
        h1.abort();
        h2.abort();

        assert!(report.udp);
        assert!(report.ipv4);
        assert!(report.ipv4_can_send);
        assert!(!report.ipv6);
        assert!(!report.ipv6_can_send);
        assert!(!report.prefer_ipv6());
        assert_eq!(report.mapping_varies_by_dest_ip, Some(true));
        assert_eq!(report.upnp, Some(false));
        assert_eq!(report.pmp, Some(true));
        assert_eq!(report.pcp, Some(false));
        assert!(report.any_port_mapping_checked());
        assert!(report.preferred_derp.is_some());
        assert_eq!(report.region_v4_latency.len(), 2);
        assert!(report.global_v4.is_some());
    }

    #[tokio::test]
    async fn ipv6_stun_probing_sets_ipv6_fields_and_prefer_ipv6() {
        if !check_os_has_ipv6() {
            return;
        }
        let ep6: SocketAddr = "[2001:db8::1]:41641".parse().unwrap();
        let (s6_addr, _, h6) =
            spawn_mock_stun(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)), Some(ep6)).await;

        let mut map = DerpMap::new();
        let (id1, reg1) = make_region(
            1,
            vec![make_server(
                IpUsage::Disable,
                IpUsage::FixedAddr(Ipv6Addr::LOCALHOST),
                Some(s6_addr.port()),
                false,
            )],
        );
        map.insert(id1, reg1);

        let cfg = ReportConfig {
            enable_ipv6: true,
            bind: ProbeBindConfig {
                bind_address: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
                bind_port: Some(0),
            },
            skip_external_network: true,
            captive_portal_check: false,
            stun_probe_timeout: Duration::from_millis(500),
            complete_threshold: 1,
            ..Default::default()
        };

        let report = run_report(&map, &cfg).await.expect("v6 report succeeds");
        h6.abort();

        assert!(report.udp);
        assert!(report.os_has_ipv6);
        assert!(report.ipv6);
        assert!(report.ipv6_can_send);
        assert!(report.prefer_ipv6());
        assert_eq!(
            report.global_v6,
            Some("[2001:db8::1]:41641".parse().unwrap())
        );
        assert!(report.region_v6_latency.contains_key(&1));
        assert_eq!(report.preferred_derp, Some(1));
    }

    #[tokio::test]
    async fn bind_address_and_port_pin_probe_source_socket() {
        // Reserve a free loopback port, drop it, then pass it as `--bind-port`.
        let probe_port = {
            let tmp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            tmp.local_addr().unwrap().port()
        };
        let (s_addr, seen, handle) =
            spawn_mock_stun(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), None).await;

        let mut map = DerpMap::new();
        let (id1, reg1) = make_region(
            1,
            vec![make_server(
                IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
                IpUsage::Disable,
                Some(s_addr.port()),
                false,
            )],
        );
        map.insert(id1, reg1);

        let cfg = ReportConfig {
            enable_ipv6: false,
            bind: ProbeBindConfig {
                bind_address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                bind_port: Some(probe_port),
            },
            skip_external_network: true,
            captive_portal_check: false,
            stun_probe_timeout: Duration::from_millis(500),
            complete_threshold: 1,
            ..Default::default()
        };

        let report = run_report(&map, &cfg).await.expect("pinned bind succeeds");
        handle.abort();

        let observed = seen.lock().await;
        assert!(!observed.is_empty());
        assert_eq!(
            observed[0],
            SocketAddr::from((Ipv4Addr::LOCALHOST, probe_port))
        );
        assert_eq!(
            report.global_v4,
            Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, probe_port))
        );
    }

    /// The caller's socket of [`NetcheckClient::with_probe_socket`]. It answers each probe from a
    /// script: the mapping, and the generation the socket has from then on.
    #[derive(Debug, Default)]
    struct ScriptedSocket {
        generation: std::sync::atomic::AtomicU64,
        script: std::sync::Mutex<std::collections::VecDeque<(u64, &'static str)>>,
        /// The generation once the script is used up.
        last: Option<u64>,
        sent: std::sync::atomic::AtomicUsize,
        /// A socket that is closed, so that a send never ends.
        closed: bool,
        /// How long a send waits for the socket.
        wait: Duration,
    }

    impl ProbeSocket for ScriptedSocket {
        fn send_probe<'a>(
            &'a self,
            tx_id: stun::TxId,
            _request: &'a [u8],
            _server: SocketAddr,
            replies: &'a tokio::sync::mpsc::UnboundedSender<ProbeReply>,
        ) -> core::pin::Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + 'a>> {
            use std::sync::atomic::Ordering::SeqCst;
            Box::pin(async move {
                self.sent.fetch_add(1, SeqCst);
                if self.closed {
                    return core::future::pending().await;
                }
                tokio::time::sleep(self.wait).await;
                let sent = Instant::now();
                let mut script = self.script.lock().unwrap();
                if let Some((generation, mapped)) = script.pop_front() {
                    self.generation.store(generation, SeqCst);
                    let reply = ProbeReply {
                        packet: stun::encode_binding_response(tx_id, mapped.parse().unwrap()),
                        generation,
                        sent,
                        received: Instant::now(),
                    };
                    replies.send(reply).unwrap();
                }
                if let (true, Some(last)) = (script.is_empty(), self.last) {
                    self.generation.store(last, SeqCst);
                }
                Ok(())
            })
        }

        fn generation(&self) -> u64 {
            self.generation.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// A map with one IPv4 server in each of `regions` regions, on ports nobody listens on.
    fn v4_map(regions: u32) -> DerpMap {
        let server = || {
            make_server(
                IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
                IpUsage::Disable,
                Some(9),
                false,
            )
        };
        (1..=regions)
            .map(|id| make_region(id, vec![server()]))
            .collect()
    }

    async fn report_from(socket: ScriptedSocket, regions: u32) -> (Report, usize) {
        let socket = Arc::new(socket);
        let cfg = ReportConfig {
            enable_ipv6: false,
            only_stun: true,
            skip_external_network: true,
            captive_portal_check: false,
            stun_probe_timeout: Duration::from_millis(600),
            complete_threshold: 9,
            ..Default::default()
        };
        let mut client = NetcheckClient::new().with_probe_socket(socket.clone());
        let map = v4_map(regions);
        let report = tokio::time::timeout(Duration::from_secs(5), client.get_report(&map, &cfg))
            .await
            .expect("the report ends")
            .expect("report succeeds");
        let sent = socket.sent.load(std::sync::atomic::Ordering::SeqCst);
        (report, sent)
    }

    fn scripted(script: &[(u64, &'static str)]) -> ScriptedSocket {
        ScriptedSocket {
            script: std::sync::Mutex::new(script.iter().copied().collect()),
            ..Default::default()
        }
    }

    const A: &str = "198.51.100.1:40001";
    const B: &str = "198.51.100.1:40002";

    #[tokio::test(start_paused = true)]
    async fn shared_socket_reports_its_own_mapping() {
        let (report, _) = report_from(scripted(&[(1, A), (1, A)]), 2).await;
        assert!(report.udp && report.ipv4 && report.ipv4_can_send);
        assert_eq!(report.global_v4, Some(A.parse().unwrap()));
        assert_eq!(report.mapping_varies_by_dest_ip, Some(false));

        let (report, _) = report_from(scripted(&[(1, A), (1, B)]), 2).await;
        assert_eq!(report.mapping_varies_by_dest_ip, Some(true), "a hard NAT");
    }

    /// The time that a probe waits for the socket, as during a rebind, is no latency.
    #[tokio::test]
    async fn a_wait_for_the_shared_socket_is_no_latency() {
        let wait = Duration::from_millis(200);
        let waiting = ScriptedSocket {
            wait,
            ..scripted(&[(1, A)])
        };
        let (report, _) = report_from(waiting, 1).await;
        let latency = report.region_latency[&1];
        assert!(latency < wait / 4, "{latency:?}");
    }

    /// Two mappings of two sockets say nothing about the NAT.
    #[tokio::test(start_paused = true)]
    async fn rebind_during_a_report_is_no_hard_nat() {
        let (report, _) = report_from(scripted(&[(1, A), (2, B)]), 2).await;
        assert_ne!(report.mapping_varies_by_dest_ip, Some(true));
        assert_eq!(report.global_v4, Some(B.parse().unwrap()));
        assert_eq!(report.global_v4_counters.len(), 1);
        assert_eq!(report.region_v4_latency.len(), 2, "latency stays valid");

        // The socket is replaced after the last reply, or closed with nothing in its place.
        for last in [2, 0] {
            let gone = ScriptedSocket {
                last: Some(last),
                ..scripted(&[(1, A), (1, B)])
            };
            let (report, _) = report_from(gone, 2).await;
            assert!(report.udp);
            assert_eq!(report.mapping_varies_by_dest_ip, None);
            assert_eq!(report.global_v4, None, "a mapping of a closed socket");
        }

        // A reply of the old socket arrives after one of the new socket.
        let late = ScriptedSocket {
            last: Some(2),
            ..scripted(&[(2, B), (1, A)])
        };
        let (report, _) = report_from(late, 2).await;
        assert_eq!(report.global_v4, Some(B.parse().unwrap()));
        assert_eq!(report.global_v4_counters.len(), 1);
        assert_ne!(report.mapping_varies_by_dest_ip, Some(true));
        assert_eq!(report.region_v4_latency.len(), 2, "latency stays valid");
    }

    #[tokio::test(start_paused = true)]
    async fn closed_shared_socket_does_not_hold_the_report() {
        let closed = ScriptedSocket {
            closed: true,
            ..Default::default()
        };
        let (report, sent) = report_from(closed, 2).await;
        assert!(sent > 0);
        assert!(!report.udp && !report.ipv4_can_send);
        assert_eq!(report.mapping_varies_by_dest_ip, None);
    }

    /// A bind address or port asks for sockets of its own.
    #[tokio::test]
    async fn explicit_bind_does_not_use_the_shared_socket() {
        let socket = Arc::new(scripted(&[(1, A)]));
        let (server, seen, handle) =
            spawn_mock_stun(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), None).await;
        let server = make_server(
            IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
            IpUsage::Disable,
            Some(server.port()),
            false,
        );
        let map = DerpMap::from_iter([make_region(1, vec![server])]);
        let cfg = ReportConfig {
            enable_ipv6: false,
            bind: ProbeBindConfig {
                bind_address: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                bind_port: None,
            },
            only_stun: true,
            skip_external_network: true,
            captive_portal_check: false,
            complete_threshold: 1,
            ..Default::default()
        };
        let mut client = NetcheckClient::new().with_probe_socket(socket.clone());
        let report = client.get_report(&map, &cfg).await.unwrap();
        handle.abort();
        assert_eq!(socket.sent.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            report.global_v4.map(SocketAddr::V4),
            seen.lock().await.first().copied()
        );
    }

    #[tokio::test]
    async fn conflicting_only_stun_and_only_tcp_443_rejected() {
        let map = DerpMap::new();
        let cfg = ReportConfig {
            only_stun: true,
            only_tcp_443: true,
            ..Default::default()
        };
        assert_eq!(
            run_report(&map, &cfg).await,
            Err(ReportError::ConflictingOptions)
        );
    }

    #[test]
    fn preferred_derp_skips_stun_only_regions_and_applies_stickiness() {
        let mut map = DerpMap::new();
        let (id1, reg1) = make_region(
            1,
            vec![make_server(
                IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
                IpUsage::Disable,
                Some(3478),
                true, // STUN-only: cannot be preferred DERP
            )],
        );
        let (id2, reg2) = make_region(
            2,
            vec![make_server(
                IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
                IpUsage::Disable,
                Some(3478),
                false,
            )],
        );
        let (id3, reg3) = make_region(
            3,
            vec![make_server(
                IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
                IpUsage::Disable,
                Some(3478),
                false,
            )],
        );
        map.insert(id1, reg1);
        map.insert(id2, reg2);
        map.insert(id3, reg3);

        let mut client = NetcheckClient::new();
        let t0 = Instant::now();
        let mut r1 = Report::default();
        r1.region_latency.insert(1, Duration::from_millis(1));
        r1.region_latency.insert(2, Duration::from_millis(30));
        r1.region_latency.insert(3, Duration::from_millis(40));
        client.add_report_history_and_set_preferred_derp(&mut r1, &map, None, None, t0, Utc::now());
        // Region 1 is STUN-only so region 2 wins.
        assert_eq!(r1.preferred_derp, Some(2));

        // Second report: region 3 is slightly faster (25ms vs 30ms), within 10ms diff -> sticky on 2.
        let mut r2 = Report::default();
        r2.region_latency.insert(2, Duration::from_millis(30));
        r2.region_latency.insert(3, Duration::from_millis(25));
        client.add_report_history_and_set_preferred_derp(
            &mut r2,
            &map,
            None,
            None,
            t0 + Duration::from_secs(10),
            Utc::now(),
        );
        assert_eq!(r2.preferred_derp, Some(2));

        // Third report: region 3 is much faster (10ms vs 60ms) -> switches to 3.
        let mut r3 = Report::default();
        r3.region_latency.insert(2, Duration::from_millis(60));
        r3.region_latency.insert(3, Duration::from_millis(10));
        client.add_report_history_and_set_preferred_derp(
            &mut r3,
            &map,
            None,
            None,
            t0 + Duration::from_secs(20),
            Utc::now(),
        );
        assert_eq!(r3.preferred_derp, Some(3));
    }

    /// The cases of `net/netcheck/netcheck_test.go:408-575` that use `GetLastDERPActivity`.
    #[test]
    fn a_region_that_still_sends_frames_stays_preferred() {
        let map: DerpMap = [1, 2]
            .map(|rid| {
                make_region(
                    rid,
                    vec![make_server(
                        IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
                        IpUsage::Disable,
                        Some(3478),
                        false,
                    )],
                )
            })
            .into_iter()
            .collect();
        let now = Instant::now() + Duration::from_secs(1000);
        let ago = |secs| now - Duration::from_secs(secs);
        // Home is region 1; the next report has `latency` and the region `heard` is heard from at
        // `at`, with `started` as the start of the report.
        let next_on = |now_map: &DerpMap,
                       latency: &[(u32, u64)],
                       heard: u32,
                       at: Instant,
                       started: Instant,
                       forced: Option<u32>| {
            let mut client = NetcheckClient::new();
            client.set_last_derp_activity(move |id| (id.0.get() == heard).then_some(at));
            let mut first = Report::default();
            first.region_latency.insert(1, Duration::from_millis(4));
            let utc = Utc::now();
            client.add_report_history_and_set_preferred_derp(
                &mut first,
                &map,
                None,
                None,
                ago(300),
                utc,
            );
            assert_eq!(first.preferred_derp, Some(1));
            let mut report = Report::default();
            for &(rid, ms) in latency {
                report.region_latency.insert(rid, Duration::from_millis(ms));
            }
            client.fold_report(&mut report, now_map, None, forced, Some(started), now, utc);
            report.preferred_derp
        };
        let next = |latency: &[(u32, u64)], heard, at, started, forced| {
            next_on(&map, latency, heard, at, started, forced)
        };

        // Region 1 did not answer the probe, but sent a frame lately or since the report started.
        assert_eq!(next(&[(2, 4)], 1, ago(2), ago(1), None), Some(1));
        assert_eq!(next(&[(2, 4)], 1, ago(20), ago(30), None), Some(1));
        // It has been silent for longer, or another region was heard.
        assert_eq!(next(&[(2, 4)], 1, ago(20), ago(10), None), Some(2));
        assert_eq!(next(&[(2, 4)], 2, ago(2), ago(1), None), Some(2));
        // Nothing answered: the KeepAlive window decides.
        assert_eq!(next(&[], 1, ago(119), ago(1), None), Some(1));
        assert_eq!(next(&[], 1, ago(121), ago(1), None), None);
        // A forced region is taken on its frames alone.
        assert_eq!(next(&[(1, 4)], 2, ago(2), ago(1), Some(2)), Some(2));
        assert_eq!(next(&[(1, 4)], 2, ago(20), ago(1), Some(2)), Some(1));
        // Frames do not keep a region that control no longer allows as home.
        let closed = |rid: u32| {
            let mut map = map.clone();
            let region = map.get_mut(&RegionId(rid.try_into().unwrap())).unwrap();
            region.info.no_measure_no_home = true;
            map
        };
        assert_eq!(
            next_on(&closed(1), &[(2, 4)], 1, ago(2), ago(1), None),
            Some(2)
        );
        assert_eq!(next_on(&closed(1), &[], 1, ago(2), ago(1), None), None);
        assert_eq!(
            next_on(&closed(2), &[(1, 4)], 2, ago(2), ago(1), Some(2)),
            Some(1)
        );
    }

    /// Without UDP, regions are measured over HTTPS. One that control marks with the old `Avoid` flag
    /// is not (Go `net/netcheck/netcheck.go:1007`).
    #[tokio::test]
    async fn https_fallback_leaves_out_a_region_to_avoid() {
        let mut ports = Vec::new();
        let mut hits = Vec::new();
        for _ in 0..2 {
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            ports.push(listener.local_addr().unwrap().port());
            let hit = Arc::new(std::sync::atomic::AtomicBool::new(false));
            hits.push(hit.clone());
            tokio::spawn(async move {
                // Each connection closes at once, so the probe fails without a wait.
                while listener.accept().await.is_ok() {
                    hit.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
        let region = |id: usize| {
            serde_json::json!({
                "RegionID": id, "RegionCode": "r", "RegionName": "R", "Avoid": id == 1,
                "Nodes": [{
                    "Name": "n", "RegionID": id, "HostName": "derp.test", "IPv4": "127.0.0.1",
                    "IPv6": "none", "STUNPort": -1, "DERPPort": ports[id - 1],
                }],
            })
        };
        let json = serde_json::json!({ "Regions": { "1": region(1), "2": region(2) } }).to_string();
        let map: ts_control_serde::DerpMap<'_> = serde_json::from_str(&json).unwrap();
        let map: DerpMap = ts_control::convert_derp_map(&map).collect();

        let config = ReportConfig {
            captive_portal_check: false,
            ..Default::default()
        };
        run_report(&map, &config).await.unwrap();
        let hits: Vec<bool> = hits
            .iter()
            .map(|hit| hit.load(std::sync::atomic::Ordering::SeqCst))
            .collect();
        assert_eq!(hits, [false, true], "only region 2 is measured");
    }

    /// Servers `192.0.2.<id>` that answer neither UDP nor TCP. Regions 4 to 8 get no ping.
    fn silent_map() -> DerpMap {
        let v4 = |id: u32| IpUsage::FixedAddr(Ipv4Addr::new(192, 0, 2, id as u8));
        let mut map: DerpMap = (1..=8)
            .map(|id| {
                let mut server = make_server(v4(id), IpUsage::Disable, Some(3478), false);
                server.hostname = format!("derp{id}.test");
                let mut second = server.clone();
                second.ipv4 = v4(100 + id);
                make_region(id, vec![server, second])
            })
            .collect();
        let region = |map: &mut DerpMap, id| map.remove(&rid(id)).unwrap();
        for (id, change) in [
            (
                4,
                (|r| r.servers[0].stun_port = None) as fn(&mut DerpRegion),
            ),
            (5, |r| r.servers[0].ipv4 = IpUsage::Disable),
            (6, |r| r.info.avoid = true),
            (7, |r| r.info.no_measure_no_home = true),
            (8, |r| r.servers.iter_mut().for_each(|s| s.stun_only = true)),
        ] {
            let mut changed = region(&mut map, id);
            change(&mut changed);
            map.insert(rid(id), changed);
        }
        map
    }

    /// A report on a network where every TCP connection fails at once and no UDP answer comes.
    async fn report_with_pings(open: icmp::OpenEcho, config: ReportConfig) -> Report {
        let _hook = ts_netns::test_hooks::install_bypass_hook(|addr| match addr.port() {
            443 => Err(std::io::Error::other("blocked")),
            _ => Ok(()),
        })
        .await;
        let config = ReportConfig {
            captive_portal_check: false,
            stun_probe_timeout: Duration::from_millis(20),
            ..config
        };
        let mut client = NetcheckClient {
            open_echo: OpenEcho(open),
            ..Default::default()
        };
        client.get_report(&silent_map(), &config).await.unwrap()
    }

    /// Without UDP, the first server of each region gets one ping, as in Go. A region that cannot be a
    /// home, or that has no address or no STUN, gets none.
    #[tokio::test]
    async fn regions_are_pinged_if_udp_is_blocked() {
        let script = Script::new(&[(1, Answer::After(60)), (2, Answer::After(5))]).await;
        let start = Instant::now();
        let report = report_with_pings(icmp::tests::fake, ReportConfig::default()).await;
        // Region 3 never answers, and the others are not lost with it.
        assert!(start.elapsed() >= icmp::PROBE_TIMEOUT);
        assert!(start.elapsed() < icmp::PROBE_TIMEOUT * 3);
        assert_eq!(
            script.pinged(),
            [1, 2, 3].map(|host| Ipv4Addr::new(192, 0, 2, host))
        );
        assert!(report.icmpv4 && report.ipv4 && !report.udp && !report.ipv6);
        assert_eq!(report.region_latency.keys().collect::<Vec<_>>(), [&1, &2]);
        assert!(report.region_latency[&1] >= Duration::from_millis(60));
        assert_eq!(report.preferred_derp, Some(2));
        assert!(
            report.region_v4_latency.is_empty(),
            "only STUN counts there"
        );
    }

    /// `only_tcp_443` and `only_stun` leave no room for a ping, and neither does a UDP answer.
    #[tokio::test]
    async fn no_ping_where_it_is_not_wanted() {
        let script = Script::new(&[(1, Answer::After(0))]).await;
        for config in [
            ReportConfig {
                only_tcp_443: true,
                ..Default::default()
            },
            ReportConfig {
                only_stun: true,
                ..Default::default()
            },
        ] {
            let report = report_with_pings(icmp::tests::fake, config).await;
            assert_eq!(script.pinged(), [Ipv4Addr::UNSPECIFIED; 0]);
            assert!(!report.icmpv4);
            assert!(report.region_latency.is_empty());
        }

        let socket = scripted(&[(0, "198.51.100.1:1"); 3]);
        let mut client = NetcheckClient {
            open_echo: OpenEcho(icmp::tests::fake),
            ..Default::default()
        }
        .with_probe_socket(Arc::new(socket));
        let config = ReportConfig {
            captive_portal_check: false,
            stun_probe_timeout: Duration::from_millis(200),
            ..Default::default()
        };
        let report = client.get_report(&v4_map(1), &config).await.unwrap();
        assert!(report.udp && !report.icmpv4);
        assert_eq!(script.pinged(), [Ipv4Addr::UNSPECIFIED; 0]);
    }

    /// Pings without an answer do not count as working ICMP.
    #[tokio::test]
    async fn pings_without_an_answer_say_that_icmp_does_not_work() {
        let script = Script::new(&[]).await;
        let report = report_with_pings(icmp::tests::fake, ReportConfig::default()).await;
        assert!(!script.pinged().is_empty());
        assert!(!report.icmpv4 && !report.ipv4);
    }

    /// A process that may not open the socket gets the report it got before.
    #[tokio::test]
    async fn no_permission_for_a_ping_is_no_error() {
        let report = report_with_pings(icmp::tests::no_permission, ReportConfig::default()).await;
        assert!(!report.icmpv4 && !report.ipv4);
        assert!(report.region_latency.is_empty());
    }

    /// An answer that is not for this ping says nothing about the latency.
    #[tokio::test]
    async fn only_the_right_answer_to_a_ping_counts() {
        for answer in [
            Answer::Request,
            Answer::OtherId,
            Answer::OtherSeq,
            Answer::OtherPayload,
            Answer::BadChecksum,
            Answer::SendFails,
        ] {
            let _script = Script::new(&[(1, answer), (2, Answer::After(0))]).await;
            let report = report_with_pings(icmp::tests::fake, ReportConfig::default()).await;
            assert_eq!(report.region_latency.keys().collect::<Vec<_>>(), [&2]);
        }
    }

    /// The lower of the latencies over HTTPS and ICMP counts.
    #[test]
    fn the_lower_latency_counts() {
        for (first, second) in [(5, 9), (9, 5)] {
            let mut latency = BTreeMap::new();
            update_latency(&mut latency, 1, Duration::from_millis(first));
            update_latency(&mut latency, 1, Duration::from_millis(second));
            assert_eq!(latency[&1], Duration::from_millis(5));
        }
    }

    /// The start of an earlier report does not count for measurements the caller folds in itself.
    #[tokio::test]
    async fn an_earlier_report_start_does_not_keep_a_silent_region() {
        let map: DerpMap = [1, 2]
            .map(|rid| {
                let any = IpUsage::FixedAddr(Ipv4Addr::LOCALHOST);
                let server = make_server(any, IpUsage::Disable, Some(3478), false);
                make_region(rid, vec![server])
            })
            .into_iter()
            .collect();
        let mut client = NetcheckClient::new();
        let config = ReportConfig {
            only_stun: true,
            captive_portal_check: false,
            ..Default::default()
        };
        client
            .get_report(&DerpMap::default(), &config)
            .await
            .unwrap();

        // Region 1 answers and sends its last frame a second later. 300 seconds on, only region 2
        // answers.
        let base = Instant::now();
        let heard = base + Duration::from_secs(1);
        client.set_last_derp_activity(move |id| (id.0.get() == 1).then_some(heard));
        for (rid, after) in [(1, 1), (2, 300)] {
            let mut report = Report::default();
            report.region_latency.insert(rid, Duration::from_millis(4));
            client.add_report_history_and_set_preferred_derp(
                &mut report,
                &map,
                None,
                None,
                base + Duration::from_secs(after),
                Utc::now(),
            );
            assert_eq!(report.preferred_derp, Some(rid));
        }
    }

    #[test]
    fn get_global_addrs_returns_primary_then_repeated_only() {
        let a: SocketAddrV4 = "198.51.100.1:1000".parse().unwrap();
        let b: SocketAddrV4 = "198.51.100.2:2000".parse().unwrap();
        let c: SocketAddrV4 = "198.51.100.3:3000".parse().unwrap();
        let mut r = Report {
            global_v4: Some(a),
            ..Default::default()
        };
        r.global_v4_counters.insert(a, 2);
        r.global_v4_counters.insert(b, 1); // singular -> excluded
        r.global_v4_counters.insert(c, 3); // repeated -> included
        let (v4, v6) = r.get_global_addrs();
        assert_eq!(v4, vec![a, c]);
        assert!(v6.is_empty());
    }

    /// One lost STUN packet to the current home region must not let the early-stop after 3 other
    /// answers cut off the home's retransmit and move the home region.
    #[tokio::test(start_paused = true)]
    async fn lost_first_stun_to_home_waits_for_retransmit_and_keeps_home() {
        #[derive(Debug)]
        struct LossyHomeSocket {
            home_port: u16,
            home_probes: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl ProbeSocket for LossyHomeSocket {
            fn send_probe(
                &self,
                tx_id: stun::TxId,
                _request: &[u8],
                server: SocketAddr,
                replies: &tokio::sync::mpsc::UnboundedSender<ProbeReply>,
            ) -> core::pin::Pin<
                Box<dyn core::future::Future<Output = std::io::Result<()>> + Send + '_>,
            > {
                let replies = replies.clone();
                let is_home = server.port() == self.home_port;
                let home_probes = self.home_probes.clone();
                Box::pin(async move {
                    if is_home {
                        let attempt = home_probes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if attempt == 0 {
                            // Drop the first packet to the home region.
                            return Ok(());
                        }
                    }
                    let sent = Instant::now();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        let packet = stun::encode_binding_response(
                            tx_id,
                            "198.51.100.1:41641".parse().unwrap(),
                        );
                        drop(replies.send(ProbeReply {
                            packet,
                            generation: 1,
                            sent,
                            received: Instant::now(),
                        }));
                    });
                    Ok(())
                })
            }

            fn generation(&self) -> u64 {
                1
            }
        }

        let map: DerpMap = [1u32, 2, 3, 4]
            .map(|rid| {
                let server = make_server(
                    IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
                    IpUsage::Disable,
                    Some(3470 + rid as u16),
                    false,
                );
                make_region(rid, vec![server])
            })
            .into_iter()
            .collect();

        let home_probes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sock = Arc::new(LossyHomeSocket {
            home_port: 3471,
            home_probes: home_probes.clone(),
        });
        let mut client = NetcheckClient::new().with_probe_socket(sock);
        client.set_home_derp(|| Some(RegionId(core::num::NonZeroU32::new(1).unwrap())));

        let config = ReportConfig {
            only_stun: true,
            enable_ipv6: false,
            captive_portal_check: false,
            skip_external_network: true,
            complete_threshold: 3,
            stun_probe_timeout: Duration::from_secs(1),
            ..Default::default()
        };

        let report = client.get_report(&map, &config).await.unwrap();
        assert!(
            report.region_latency.contains_key(&1),
            "home region 1 must be probed until its retransmit answers: {:?}",
            report.region_latency
        );
        assert_eq!(
            report.preferred_derp,
            Some(1),
            "one lost packet to home must not move the home region"
        );
        assert!(
            home_probes.load(std::sync::atomic::Ordering::SeqCst) >= 2,
            "home must have been retransmitted"
        );
    }

    /// A home region that stays completely dead must still receive 4 tries, end at the normal
    /// STUN limit, and be replaced by a reachable region.
    #[tokio::test(start_paused = true)]
    async fn dead_home_ends_at_stun_limit_and_moves_home() {
        #[derive(Debug)]
        struct DeadHomeSocket {
            home_port: u16,
            home_probes: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl ProbeSocket for DeadHomeSocket {
            fn send_probe(
                &self,
                tx_id: stun::TxId,
                _request: &[u8],
                server: SocketAddr,
                replies: &tokio::sync::mpsc::UnboundedSender<ProbeReply>,
            ) -> core::pin::Pin<
                Box<dyn core::future::Future<Output = std::io::Result<()>> + Send + '_>,
            > {
                let replies = replies.clone();
                let is_home = server.port() == self.home_port;
                let home_probes = self.home_probes.clone();
                Box::pin(async move {
                    if is_home {
                        home_probes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        return Ok(());
                    }
                    let sent = Instant::now();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        let packet = stun::encode_binding_response(
                            tx_id,
                            "198.51.100.1:41641".parse().unwrap(),
                        );
                        drop(replies.send(ProbeReply {
                            packet,
                            generation: 1,
                            sent,
                            received: Instant::now(),
                        }));
                    });
                    Ok(())
                })
            }

            fn generation(&self) -> u64 {
                1
            }
        }

        let map: DerpMap = [1u32, 2, 3, 4]
            .map(|rid| {
                let server = make_server(
                    IpUsage::FixedAddr(Ipv4Addr::LOCALHOST),
                    IpUsage::Disable,
                    Some(3470 + rid as u16),
                    false,
                );
                make_region(rid, vec![server])
            })
            .into_iter()
            .collect();

        let home_probes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sock = Arc::new(DeadHomeSocket {
            home_port: 3471,
            home_probes: home_probes.clone(),
        });
        let mut client = NetcheckClient::new().with_probe_socket(sock);
        client.set_home_derp(|| Some(RegionId(core::num::NonZeroU32::new(1).unwrap())));

        let stun_limit = Duration::from_secs(1);
        let config = ReportConfig {
            only_stun: true,
            enable_ipv6: false,
            captive_portal_check: false,
            skip_external_network: true,
            complete_threshold: 3,
            stun_probe_timeout: stun_limit,
            ..Default::default()
        };

        let start = tokio::time::Instant::now();
        let report = client.get_report(&map, &config).await.unwrap();
        let elapsed = start.elapsed();

        assert_eq!(
            home_probes.load(std::sync::atomic::Ordering::SeqCst),
            4,
            "home region must be probed 4 times before giving up"
        );
        assert!(
            elapsed >= stun_limit,
            "dead home must wait until the normal STUN limit ({stun_limit:?}), finished in {elapsed:?}"
        );
        assert!(!report.region_latency.contains_key(&1));
        assert!(
            matches!(report.preferred_derp, Some(2..=4)),
            "dead home must be replaced by a reachable region, got {:?}",
            report.preferred_derp
        );
    }
}

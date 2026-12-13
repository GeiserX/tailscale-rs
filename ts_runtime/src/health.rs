//! Structured, non-blocking engine health tracker (Go `health.Tracker`).
//!
//! Mirrors Go v1.106.0 `health/health.go`, `health/state.go`, and `health/warnings.go` for the
//! health conditions the engine actually observes:
//!
//! - [`INVALID_PACKET_FILTER`] (`ipn/ipnlocal/local.go:3554-3559`)
//! - [`NODE_REMOVED`] (`ipn/ipnlocal/local.go:1913-1920,1954-1958,2002`)
//! - [`NOT_IN_MAP_POLL`] (`health/warnings.go:123-133`, `health/health.go:1177-1182`)
//! - [`DNS`] (`health/health.go:170,182-194`, `net/dns/manager.go:325-333`)
//! - [`CONTROL_STATUS_BEHIND`] (fork-specific map-poll backpressure warning)
//!
//! Reads ([`HealthTracker::current_state`], [`HealthTracker::strings`],
//! [`HealthTracker::is_unhealthy`]) take only an internal [`std::sync::Mutex`] and never await an
//! actor mailbox, so embedders can read engine health in every [`DeviceState`](crate::DeviceState)
//! including while control registration is still in flight.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use blake2::{Blake2s256, Digest};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tokio::sync::watch;

/// Globally unique identifier for a [`Warnable`] (Go `health/health.go:243`).
pub type WarnableCode = String;

/// Dynamic key-value arguments attached to an unhealthy [`Warnable`] (Go `health/health.go:358`).
pub type Args = BTreeMap<String, String>;

/// Canonical Go warnable code constants (`tsconst/health.go:7-29`, `ipn/ipnlocal/local.go:3555`).
pub mod codes {
    /// Control sent an invalid packet filter permitting traffic to unlocked nodes
    /// (`ipn/ipnlocal/local.go:3555`).
    pub const INVALID_PACKET_FILTER: &str = "invalid-packet-filter";
    /// Control reported that this node was removed from the tailnet (`tsconst/health.go:14`).
    pub const NODE_REMOVED: &str = "node-removed";
    /// Client is not in a streaming map poll (`tsconst/health.go:15`).
    pub const NOT_IN_MAP_POLL: &str = "not-in-map-poll";
    /// Legacy DNS subsystem error (`health/health.go:170`).
    pub const DNS: &str = "dns";
    /// Fork-specific warning while the control client pauses its map poll for a slow consumer.
    pub const CONTROL_STATUS_BEHIND: &str = "control-status-behind";
    /// Network down warnable code referenced by `DependsOn` (`tsconst/health.go:10`).
    pub const NETWORK_STATUS: &str = "network-status";
    /// Stopped-backend warnable code referenced by `DependsOn` (`tsconst/health.go:11`).
    pub const WANT_RUNNING_FALSE: &str = "wantrunning-false";
    /// Startup warm-up warnable code implicitly depended on by all other warnables
    /// (`tsconst/health.go:26`, `health/state.go:100-104`).
    pub const WARMING_UP: &str = "warming-up";
}

/// Legacy error argument key used by subsystem warnables such as [`DNS`] (`health/health.go:194`).
pub const ARG_LEGACY_ERROR: &str = "LegacyError";

/// Delay after a map poll ends before [`NOT_IN_MAP_POLL`] is even marked unhealthy
/// (Go `health/health.go:1177`).
pub const NOT_IN_MAP_POLL_GRACE: Duration = Duration::from_secs(10);

/// Visibility delay for [`NOT_IN_MAP_POLL`] once it is marked unhealthy
/// (Go `health/warnings.go:131`).
pub const NOT_IN_MAP_POLL_TIME_TO_VISIBLE: Duration = Duration::from_secs(8 * 60);

/// Text of the fork-specific warning while the control client holds its map poll for a slow status
/// consumer.
pub const CONTROL_STATUS_BEHIND_TEXT: &str = "Processing of coordination-server updates is behind; the map poll is paused until it catches up";

/// How serious a health warning is (Go `health/health.go:337-350`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Critical error needing immediate attention (`"high"`).
    High,
    /// Important but non-critical error (`"medium"`).
    Medium,
    /// Low-priority notice (`"low"`).
    Low,
}

/// Optional call-to-action attached to an [`UnhealthyState`] (Go `health/state.go:81-84`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnhealthyStateAction {
    /// Target URL for the action.
    #[serde(rename = "URL")]
    pub url: String,
    /// Human-readable button/link label.
    #[serde(rename = "Label")]
    pub label: String,
}

/// Snapshot of the backend's current visible health warnings (Go `health/state.go:22-31`).
///
/// Serializes `Warnings` as `null` when empty and as a JSON object keyed by [`WarnableCode`] when
/// non-empty, matching Go's `encoding/json` output for `map[WarnableCode]UnhealthyState`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthState {
    /// Currently visible, non-dependency-suppressed unhealthy warnables.
    #[serde(
        rename = "Warnings",
        default,
        serialize_with = "serialize_warnings_map",
        deserialize_with = "deserialize_warnings_map"
    )]
    pub warnings: BTreeMap<WarnableCode, UnhealthyState>,
}

fn serialize_warnings_map<S>(
    warnings: &BTreeMap<WarnableCode, UnhealthyState>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    if warnings.is_empty() {
        serializer.serialize_none()
    } else {
        warnings.serialize(serializer)
    }
}

fn deserialize_warnings_map<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<WarnableCode, UnhealthyState>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<BTreeMap<WarnableCode, UnhealthyState>>::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Structured information describing one currently unhealthy [`Warnable`]
/// (Go `health/state.go:36-55`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnhealthyState {
    /// Globally unique warnable code.
    #[serde(rename = "WarnableCode")]
    pub warnable_code: WarnableCode,
    /// Warning severity (`"high"`, `"medium"`, or `"low"`).
    #[serde(rename = "Severity")]
    pub severity: Severity,
    /// Short single-line title for UI display.
    #[serde(rename = "Title")]
    pub title: String,
    /// Extended human-readable warning text.
    #[serde(rename = "Text")]
    pub text: String,
    /// UTC timestamp when the warnable became unhealthy (`json:",omitempty"`).
    #[serde(
        rename = "BrokenSince",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub broken_since: Option<DateTime<Utc>>,
    /// Dynamic arguments for localized formatting (`json:",omitempty"`).
    #[serde(rename = "Args", default, skip_serializing_if = "BTreeMap::is_empty")]
    pub args: Args,
    /// Codes of warnables that must be healthy for this warning to be relevant (`json:",omitempty"`).
    #[serde(rename = "DependsOn", default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<WarnableCode>,
    /// Whether this condition impacts tailnet or Internet connectivity (`json:",omitempty"`).
    #[serde(
        rename = "ImpactsConnectivity",
        default,
        skip_serializing_if = "is_false"
    )]
    pub impacts_connectivity: bool,
    /// Optional user action (`json:",omitempty"`).
    #[serde(
        rename = "PrimaryAction",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub primary_action: Option<UnhealthyStateAction>,
    /// Opaque content hash identifying this exact [`UnhealthyState`] (`json:",omitzero"`).
    #[serde(rename = "ETag", default, skip_serializing_if = "String::is_empty")]
    pub etag: String,
}

impl UnhealthyState {
    /// Return a copy with [`Self::etag`] populated from a deterministic hash of all other fields
    /// (Go `health/state.go:57-76`).
    pub fn with_etag(mut self) -> Self {
        self.etag.clear();
        if let Ok(encoded) = serde_json::to_vec(&self) {
            let digest = Blake2s256::digest(&encoded);
            let mut hex = String::with_capacity(digest.len() * 2);
            for byte in digest {
                use std::fmt::Write as _;
                write!(&mut hex, "{byte:02x}").expect("writing to String cannot fail");
            }
            self.etag = hex;
        }
        self
    }
}

/// Static descriptor for a health condition tracked by [`HealthTracker`]
/// (Go `health/health.go:254-292`).
#[derive(Clone, Copy)]
pub struct Warnable {
    /// Globally unique code (`tsconst/health.go`).
    pub code: &'static str,
    /// Short single-line title.
    pub title: &'static str,
    /// Severity level.
    pub severity: Severity,
    /// Formats the warning text from the unhealthy state's [`Args`].
    pub text: fn(&Args) -> String,
    /// Codes of warnables that suppress this warnable while unhealthy.
    pub depends_on: &'static [&'static str],
    /// Whether this condition impacts connectivity.
    pub impacts_connectivity: bool,
    /// Minimum time the warnable must remain unhealthy before becoming visible.
    pub time_to_visible: Duration,
}

impl std::fmt::Debug for Warnable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Warnable")
            .field("code", &self.code)
            .field("title", &self.title)
            .field("severity", &self.severity)
            .field("depends_on", &self.depends_on)
            .field("impacts_connectivity", &self.impacts_connectivity)
            .field("time_to_visible", &self.time_to_visible)
            .finish()
    }
}

impl Warnable {
    /// Whether this warnable has been unhealthy long enough to be shown to users
    /// (Go `health/health.go:379-384`).
    pub fn is_visible(&self, broken_since: Instant, now: Instant) -> bool {
        if self.time_to_visible.is_zero() {
            return true;
        }
        now.saturating_duration_since(broken_since) >= self.time_to_visible
    }

    fn unhealthy_state(&self, ws: &WarningState) -> UnhealthyState {
        let mut depends_on: Vec<WarnableCode> =
            self.depends_on.iter().map(|c| (*c).to_string()).collect();
        // Go `health/state.go:100-104`: every warnable except `warming-up` implicitly depends on
        // `warming-up`.
        if self.code != codes::WARMING_UP {
            depends_on.push(codes::WARMING_UP.to_string());
        }
        UnhealthyState {
            warnable_code: self.code.to_string(),
            severity: self.severity,
            title: self.title.to_string(),
            text: (self.text)(&ws.args),
            broken_since: Some(ws.broken_since_wall),
            args: ws.args.clone(),
            depends_on,
            impacts_connectivity: self.impacts_connectivity,
            primary_action: None,
            etag: String::new(),
        }
        .with_etag()
    }
}

/// Control sent an invalid packet filter permitting traffic to unlocked nodes
/// (Go `ipn/ipnlocal/local.go:3554-3559`).
pub static INVALID_PACKET_FILTER: Warnable = Warnable {
    code: codes::INVALID_PACKET_FILTER,
    title: "Invalid packet filter",
    severity: Severity::High,
    text: |_| crate::packetfilter::INVALID_PACKET_FILTER_WARNING.to_string(),
    depends_on: &[],
    impacts_connectivity: false,
    time_to_visible: Duration::ZERO,
};

/// Control reported that this node was removed from the tailnet
/// (Go `ipn/ipnlocal/local.go:1913-1920`).
pub static NODE_REMOVED: Warnable = Warnable {
    code: codes::NODE_REMOVED,
    title: "Device removed",
    severity: Severity::High,
    text: |_| {
        "This device has been removed from the tailnet. Log in again to reconnect.".to_string()
    },
    depends_on: &[codes::WANT_RUNNING_FALSE],
    impacts_connectivity: true,
    time_to_visible: Duration::ZERO,
};

/// Client is not in an active map poll with the coordination server
/// (Go `health/warnings.go:123-133`, `health/health.go:1177-1182`).
pub static NOT_IN_MAP_POLL: Warnable = Warnable {
    code: codes::NOT_IN_MAP_POLL,
    title: "Out of sync",
    severity: Severity::Medium,
    text: |_| {
        "Unable to connect to the Tailscale coordination server to synchronize the state of your tailnet. Peer reachability might degrade over time.".to_string()
    },
    depends_on: &[codes::NETWORK_STATUS, codes::WANT_RUNNING_FALSE],
    impacts_connectivity: false,
    time_to_visible: NOT_IN_MAP_POLL_TIME_TO_VISIBLE,
};

/// Host-DNS configuration error reported by `TunActor` (Go `health/health.go:170,182-194`).
pub static DNS: Warnable = Warnable {
    code: codes::DNS,
    title: "",
    severity: Severity::Medium,
    text: |args| args.get(ARG_LEGACY_ERROR).cloned().unwrap_or_default(),
    depends_on: &[],
    impacts_connectivity: false,
    time_to_visible: Duration::ZERO,
};

/// Fork-specific warning while the control client pauses its map poll because the status consumer
/// fell behind.
pub static CONTROL_STATUS_BEHIND: Warnable = Warnable {
    code: codes::CONTROL_STATUS_BEHIND,
    title: "Control updates behind",
    severity: Severity::Medium,
    text: |_| CONTROL_STATUS_BEHIND_TEXT.to_string(),
    depends_on: &[],
    impacts_connectivity: false,
    time_to_visible: Duration::ZERO,
};

/// Time source for [`HealthTracker`]: monotonic instants for grace delays (`TimeToVisible` and
/// `not-in-map-poll`'s 10 s trigger) and UTC wall-clock timestamps for
/// [`UnhealthyState::broken_since`].
pub trait HealthClock: Send + Sync + 'static {
    /// Current monotonic instant.
    fn now(&self) -> Instant;
    /// Current UTC wall-clock timestamp.
    fn wall(&self) -> DateTime<Utc>;
}

/// Real system clock used by production [`HealthTracker`] instances.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl HealthClock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn wall(&self) -> DateTime<Utc> {
        let d = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        DateTime::from_timestamp(d.as_secs() as i64, d.subsec_nanos())
            .unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
    }
}

#[derive(Debug, Clone)]
struct WarningState {
    warnable: &'static Warnable,
    broken_since_mono: Instant,
    broken_since_wall: DateTime<Utc>,
    args: Args,
}

struct ControlInput {
    handle: ts_control::ControlHandle,
    last_connected: bool,
}

struct TrackerInner {
    clock: Arc<dyn HealthClock>,
    warnables: BTreeMap<&'static str, WarningState>,
    /// Whether the map-poll liveness state machine has been armed (true once control registers or
    /// `set_in_map_poll` is called directly).
    map_poll_tracked: bool,
    /// Whether the client is currently inside a live streaming map poll.
    in_map_poll: bool,
    /// When the last live map poll ended (`None` if we have never completed a poll yet).
    /// Go `health/health.go:84,724-736,1177`.
    last_map_poll_ended_at: Option<(Instant, DateTime<Utc>)>,
    /// Non-blocking control handle attached once `ControlRunner` finishes registration.
    control: Option<ControlInput>,
    /// Optional watch receiver mirroring the packet-filter rejection flag.
    invalid_filter_rx: Option<watch::Receiver<bool>>,
    /// Optional watch receiver mirroring the host-DNS apply error.
    dns_health_rx: Option<watch::Receiver<Option<String>>>,
}

impl TrackerInner {
    fn new(clock: Arc<dyn HealthClock>) -> Self {
        Self {
            clock,
            warnables: BTreeMap::new(),
            map_poll_tracked: false,
            in_map_poll: false,
            last_map_poll_ended_at: None,
            control: None,
            invalid_filter_rx: None,
            dns_health_rx: None,
        }
    }

    fn set_unhealthy_at(
        &mut self,
        warnable: &'static Warnable,
        args: Args,
        now_mono: Instant,
        now_wall: DateTime<Utc>,
    ) {
        // Go `health/health.go:416-421`: preserve the earlier `BrokenSince` if already unhealthy.
        let (broken_since_mono, broken_since_wall) = match self.warnables.get(warnable.code) {
            Some(existing) => (existing.broken_since_mono, existing.broken_since_wall),
            None => (now_mono, now_wall),
        };
        self.warnables.insert(
            warnable.code,
            WarningState {
                warnable,
                broken_since_mono,
                broken_since_wall,
                args,
            },
        );
    }

    fn set_healthy(&mut self, warnable: &'static Warnable) {
        self.warnables.remove(warnable.code);
    }

    fn set_in_map_poll(&mut self, in_map_poll: bool) {
        let now_mono = self.clock.now();
        let now_wall = self.clock.wall();
        self.map_poll_tracked = true;
        if in_map_poll {
            self.in_map_poll = true;
            self.last_map_poll_ended_at = None;
            self.set_healthy(&NOT_IN_MAP_POLL);
        } else {
            if self.in_map_poll {
                // Go `health/health.go:724-736`: record when the live map poll ended.
                self.in_map_poll = false;
                self.last_map_poll_ended_at = Some((now_mono, now_wall));
            }
            self.evaluate_not_in_map_poll(now_mono, now_wall);
        }
    }

    /// Re-evaluate Go's `notInMapPollWarnable` rule (`health/health.go:1177-1182`) at `now`.
    fn evaluate_not_in_map_poll(&mut self, now_mono: Instant, now_wall: DateTime<Utc>) {
        if !self.map_poll_tracked || self.in_map_poll {
            return;
        }
        match self.last_map_poll_ended_at {
            None => {
                // Never in a map poll yet (`lastMapPollEndedAt.IsZero()`): unhealthy immediately,
                // hidden for `TimeToVisible` (8 min).
                self.set_unhealthy_at(&NOT_IN_MAP_POLL, Args::new(), now_mono, now_wall);
            }
            Some((ended_mono, ended_wall)) => {
                // Go `health/health.go:1177`: only becomes unhealthy once disconnected for > 10 s
                // (or >= 10 s so that `ended + 10s + 8m` is the exact visibility threshold).
                if now_mono.saturating_duration_since(ended_mono) >= NOT_IN_MAP_POLL_GRACE {
                    let trigger_mono = ended_mono + NOT_IN_MAP_POLL_GRACE;
                    let trigger_wall =
                        ended_wall + TimeDelta::from_std(NOT_IN_MAP_POLL_GRACE).unwrap_or_default();
                    self.set_unhealthy_at(
                        &NOT_IN_MAP_POLL,
                        Args::new(),
                        trigger_mono,
                        trigger_wall,
                    );
                } else {
                    self.set_healthy(&NOT_IN_MAP_POLL);
                }
            }
        }
    }

    /// Sample every attached non-blocking input (watch cells and `ControlHandle`) before reading.
    fn sync_inputs(&mut self) {
        let now_mono = self.clock.now();
        let now_wall = self.clock.wall();

        if let Some(rx) = &self.invalid_filter_rx {
            let invalid = *rx.borrow();
            if invalid {
                self.set_unhealthy_at(&INVALID_PACKET_FILTER, Args::new(), now_mono, now_wall);
            } else {
                self.set_healthy(&INVALID_PACKET_FILTER);
            }
        }

        if let Some(rx) = &self.dns_health_rx {
            let dns_err = rx.borrow().clone();
            match dns_err {
                Some(err) => {
                    let mut args = Args::new();
                    args.insert(ARG_LEGACY_ERROR.to_string(), err);
                    self.set_unhealthy_at(&DNS, args, now_mono, now_wall);
                }
                None => self.set_healthy(&DNS),
            }
        }

        let control_sample = self.control.as_mut().map(|ctrl| {
            let connected = ctrl.handle.is_connected();
            let connected_changed = ctrl.last_connected != connected;
            if connected_changed {
                ctrl.last_connected = connected;
            }
            let behind = ctrl.handle.status_consumer_behind();
            (connected_changed.then_some(connected), behind)
        });
        if let Some((connected_update, behind)) = control_sample {
            if let Some(connected) = connected_update {
                self.set_in_map_poll(connected);
            }
            if behind {
                self.set_unhealthy_at(&CONTROL_STATUS_BEHIND, Args::new(), now_mono, now_wall);
            } else {
                self.set_healthy(&CONTROL_STATUS_BEHIND);
            }
        }

        self.evaluate_not_in_map_poll(now_mono, now_wall);
    }

    /// Reports whether `code` is effectively healthy because it is either unset or suppressed by an
    /// unhealthy dependency (Go `health/state.go:187-205`).
    fn is_effectively_healthy(&self, code: &str, depth: usize) -> bool {
        if depth > 8 {
            return true;
        }
        let Some(ws) = self.warnables.get(code) else {
            return true;
        };
        if code != codes::WARMING_UP && self.warnables.contains_key(codes::WARMING_UP) {
            return true;
        }
        for dep in ws.warnable.depends_on {
            if !self.is_effectively_healthy(dep, depth + 1) {
                return true;
            }
        }
        false
    }
}

/// Thread-safe, non-blocking health tracker matching Go's `health.Tracker` semantics.
///
/// Cloning a `HealthTracker` shares the same underlying state (`Arc<Mutex<_>>`). Every read and
/// write takes only a short synchronous lock and never awaits an actor mailbox.
#[derive(Clone)]
pub struct HealthTracker {
    inner: Arc<Mutex<TrackerInner>>,
}

impl std::fmt::Debug for HealthTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HealthTracker").finish_non_exhaustive()
    }
}

impl Default for HealthTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl HealthTracker {
    /// Construct a new tracker backed by [`SystemClock`].
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }

    /// Construct a new tracker backed by an injected [`HealthClock`] (for deterministic tests).
    pub fn with_clock(clock: Arc<dyn HealthClock>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(TrackerInner::new(clock))),
        }
    }

    /// Mark `warnable` unhealthy with `args` (Go `health/health.go:402-409`).
    ///
    /// Preserves the original `BrokenSince` timestamp if `warnable` is already unhealthy.
    pub fn set_unhealthy(&self, warnable: &'static Warnable, args: Args) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now_mono = inner.clock.now();
        let now_wall = inner.clock.wall();
        inner.set_unhealthy_at(warnable, args, now_mono, now_wall);
    }

    /// Mark `warnable` healthy (Go `health/health.go:462-469`).
    pub fn set_healthy(&self, warnable: &'static Warnable) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.set_healthy(warnable);
    }

    /// Reports whether `code` is currently marked unhealthy, even while still within its
    /// `TimeToVisible` grace delay (Go `health/health.go:388-396`).
    pub fn is_unhealthy(&self, code: &str) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.sync_inputs();
        inner.warnables.contains_key(code)
    }

    /// Set or clear [`INVALID_PACKET_FILTER`].
    pub fn set_invalid_packet_filter(&self, invalid: bool) {
        if invalid {
            self.set_unhealthy(&INVALID_PACKET_FILTER, Args::new());
        } else {
            self.set_healthy(&INVALID_PACKET_FILTER);
        }
    }

    /// Set or clear [`NODE_REMOVED`] (Go `ipn/ipnlocal/local.go:1924-1934`).
    pub fn set_node_removed(&self, removed: bool) {
        if removed {
            self.set_unhealthy(&NODE_REMOVED, Args::new());
        } else {
            self.set_healthy(&NODE_REMOVED);
        }
    }

    /// Record whether the control client is currently in a live streaming map poll
    /// (Go `health/health.go:708-736`).
    pub fn set_in_map_poll(&self, in_map_poll: bool) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.set_in_map_poll(in_map_poll);
    }

    /// Set or clear [`CONTROL_STATUS_BEHIND`].
    pub fn set_control_status_behind(&self, behind: bool) {
        if behind {
            self.set_unhealthy(&CONTROL_STATUS_BEHIND, Args::new());
        } else {
            self.set_healthy(&CONTROL_STATUS_BEHIND);
        }
    }

    /// Set or clear [`DNS`] (Go `health/health.go:574`).
    pub fn set_dns_health(&self, error: Option<&str>) {
        match error {
            Some(err) => {
                let mut args = Args::new();
                args.insert(ARG_LEGACY_ERROR.to_string(), err.to_string());
                self.set_unhealthy(&DNS, args);
            }
            None => self.set_healthy(&DNS),
        }
    }

    /// Attach the live [`ControlHandle`](ts_control::ControlHandle) once control has
    /// registered so subsequent reads sample `is_connected()` and `status_consumer_behind()`
    /// without blocking on the control actor.
    pub(crate) fn attach_control_handle(&self, handle: ts_control::ControlHandle) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let connected = handle.is_connected();
        let behind = handle.status_consumer_behind();
        inner.control = Some(ControlInput {
            handle,
            last_connected: connected,
        });
        inner.set_in_map_poll(connected);
        let now_mono = inner.clock.now();
        let now_wall = inner.clock.wall();
        if behind {
            inner.set_unhealthy_at(&CONTROL_STATUS_BEHIND, Args::new(), now_mono, now_wall);
        } else {
            inner.set_healthy(&CONTROL_STATUS_BEHIND);
        }
    }

    /// Attach the packet-filter rejection watch receiver for non-blocking sampling.
    pub(crate) fn attach_invalid_filter(&self, rx: watch::Receiver<bool>) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.invalid_filter_rx = Some(rx);
    }

    /// Attach the host-DNS health watch receiver for non-blocking sampling.
    pub(crate) fn attach_dns_health(&self, rx: watch::Receiver<Option<String>>) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.dns_health_rx = Some(rx);
    }

    /// Return a structured snapshot of every visible, non-dependency-suppressed unhealthy warnable
    /// (Go `health/state.go:123-170`).
    ///
    /// Never blocks on any actor or I/O.
    pub fn current_state(&self) -> HealthState {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.sync_inputs();
        let now = inner.clock.now();
        let mut warnings = BTreeMap::new();
        for (&code, ws) in &inner.warnables {
            if !ws.warnable.is_visible(ws.broken_since_mono, now) {
                continue;
            }
            if inner.is_effectively_healthy(code, 0) {
                continue;
            }
            warnings.insert(code.to_string(), ws.warnable.unhealthy_state(ws));
        }
        HealthState { warnings }
    }

    /// Return the human-readable text of every visible, non-dependency-suppressed unhealthy
    /// warnable, in deterministic code order (Go `health/health.go:999-1046`).
    ///
    /// Never blocks on any actor or I/O.
    pub fn strings(&self) -> Vec<String> {
        self.current_state()
            .warnings
            .into_values()
            .map(|u| u.text)
            .collect()
    }
}

#[cfg(test)]
pub(crate) mod test_clock {
    use std::{
        sync::Mutex,
        time::{Duration, Instant},
    };

    use chrono::{DateTime, TimeDelta, Utc};

    use super::HealthClock;

    /// Deterministic manual clock for health tests (no sleeps).
    pub(crate) struct ManualClock {
        state: Mutex<(Instant, DateTime<Utc>)>,
    }

    impl ManualClock {
        pub(crate) fn new() -> Self {
            let wall = DateTime::from_timestamp(1_700_000_000, 0).expect("valid fixed timestamp");
            Self {
                state: Mutex::new((Instant::now(), wall)),
            }
        }

        pub(crate) fn advance(&self, delta: Duration) {
            let mut guard = self.state.lock().unwrap();
            guard.0 += delta;
            guard.1 += TimeDelta::from_std(delta).expect("delta fits in TimeDelta");
        }
    }

    impl HealthClock for ManualClock {
        fn now(&self) -> Instant {
            self.state.lock().unwrap().0
        }

        fn wall(&self) -> DateTime<Utc> {
            self.state.lock().unwrap().1
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{test_clock::ManualClock, *};

    static FAKE_WANT_RUNNING_FALSE: Warnable = Warnable {
        code: codes::WANT_RUNNING_FALSE,
        title: "Tailscale off",
        severity: Severity::Low,
        text: |_| "Tailscale is stopped.".to_string(),
        depends_on: &[],
        impacts_connectivity: false,
        time_to_visible: Duration::ZERO,
    };

    static FAKE_WARMING_UP: Warnable = Warnable {
        code: codes::WARMING_UP,
        title: "Tailscale is starting",
        severity: Severity::Low,
        text: |_| "Tailscale is starting. Please wait.".to_string(),
        depends_on: &[],
        impacts_connectivity: false,
        time_to_visible: Duration::ZERO,
    };

    #[test]
    fn healthy_state_serializes_warnings_as_null_matching_go() {
        let tracker = HealthTracker::with_clock(Arc::new(ManualClock::new()));
        let state = tracker.current_state();
        assert!(state.warnings.is_empty());
        assert!(tracker.strings().is_empty());

        let json = serde_json::to_string(&state).unwrap();
        assert_eq!(json, r#"{"Warnings":null}"#);

        let decoded: HealthState = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, state);
        let decoded_empty_obj: HealthState = serde_json::from_str(r#"{"Warnings":{}}"#).unwrap();
        assert_eq!(decoded_empty_obj, state);
    }

    #[test]
    fn not_in_map_poll_enforces_10s_grace_plus_8m_time_to_visible() {
        let clock = Arc::new(ManualClock::new());
        let tracker = HealthTracker::with_clock(clock.clone());

        // Connected initially: healthy.
        tracker.set_in_map_poll(true);
        assert!(tracker.strings().is_empty());
        assert!(!tracker.is_unhealthy(codes::NOT_IN_MAP_POLL));

        // Disconnect at t=0.
        tracker.set_in_map_poll(false);
        assert!(
            !tracker.is_unhealthy(codes::NOT_IN_MAP_POLL),
            "not even marked unhealthy at t=0"
        );
        assert!(tracker.strings().is_empty());

        // At t=9s: still inside the 10 s grace window (Go health/health.go:1177).
        clock.advance(Duration::from_secs(9));
        assert!(!tracker.is_unhealthy(codes::NOT_IN_MAP_POLL));
        assert!(tracker.strings().is_empty());

        // At t=10s: marked unhealthy, but hidden by TimeToVisible (8 min).
        clock.advance(Duration::from_secs(1));
        assert!(tracker.is_unhealthy(codes::NOT_IN_MAP_POLL));
        assert!(tracker.strings().is_empty());

        // At t=10s + 7m59s: still hidden.
        clock.advance(Duration::from_secs(7 * 60 + 59));
        assert!(tracker.is_unhealthy(codes::NOT_IN_MAP_POLL));
        assert!(tracker.strings().is_empty());

        // At t=10s + 8m00s: now visible!
        clock.advance(Duration::from_secs(1));
        let state = tracker.current_state();
        let entry = state
            .warnings
            .get(codes::NOT_IN_MAP_POLL)
            .expect("not-in-map-poll must become visible at 10s + 8m");
        assert_eq!(entry.warnable_code, codes::NOT_IN_MAP_POLL);
        assert_eq!(entry.severity, Severity::Medium);
        assert_eq!(entry.title, "Out of sync");
        assert!(entry.text.contains("Tailscale coordination server"));
        assert!(!entry.etag.is_empty());
        assert_eq!(
            entry.depends_on,
            vec![
                codes::NETWORK_STATUS.to_string(),
                codes::WANT_RUNNING_FALSE.to_string(),
                codes::WARMING_UP.to_string(),
            ]
        );

        // Reconnect clears it immediately.
        tracker.set_in_map_poll(true);
        assert!(!tracker.is_unhealthy(codes::NOT_IN_MAP_POLL));
        assert!(tracker.strings().is_empty());
    }

    #[test]
    fn not_in_map_poll_never_connected_waits_8m_time_to_visible() {
        let clock = Arc::new(ManualClock::new());
        let tracker = HealthTracker::with_clock(clock.clone());

        // Never connected (`lastMapPollEndedAt.IsZero()` in Go health/health.go:1177).
        tracker.set_in_map_poll(false);
        assert!(tracker.is_unhealthy(codes::NOT_IN_MAP_POLL));
        assert!(tracker.strings().is_empty());

        clock.advance(Duration::from_secs(7 * 60 + 59));
        assert!(tracker.strings().is_empty());

        clock.advance(Duration::from_secs(1));
        assert!(
            tracker
                .current_state()
                .warnings
                .contains_key(codes::NOT_IN_MAP_POLL)
        );
    }

    #[test]
    fn reconnect_within_grace_cancels_warning_and_resets_timer() {
        let clock = Arc::new(ManualClock::new());
        let tracker = HealthTracker::with_clock(clock.clone());

        tracker.set_in_map_poll(true);
        tracker.set_in_map_poll(false);
        clock.advance(Duration::from_secs(5 * 60));
        assert!(tracker.strings().is_empty());

        // Reconnect before 10s + 8m elapses.
        tracker.set_in_map_poll(true);
        assert!(!tracker.is_unhealthy(codes::NOT_IN_MAP_POLL));

        // Second disconnect starts a fresh 10s + 8m window.
        tracker.set_in_map_poll(false);
        clock.advance(Duration::from_secs(5 * 60));
        assert!(tracker.strings().is_empty());
        clock.advance(Duration::from_secs(3 * 60 + 10));
        assert!(
            tracker
                .current_state()
                .warnings
                .contains_key(codes::NOT_IN_MAP_POLL)
        );
    }

    #[test]
    fn unhealthy_state_json_matches_go_shape_and_stable_etag() {
        let clock = Arc::new(ManualClock::new());
        let tracker = HealthTracker::with_clock(clock.clone());

        tracker.set_node_removed(true);
        let state1 = tracker.current_state();
        let entry1 = &state1.warnings[codes::NODE_REMOVED];

        // Advancing the clock without clearing must preserve BrokenSince and ETag.
        clock.advance(Duration::from_secs(60));
        tracker.set_node_removed(true);
        let state2 = tracker.current_state();
        let entry2 = &state2.warnings[codes::NODE_REMOVED];
        assert_eq!(entry1.broken_since, entry2.broken_since);
        assert_eq!(entry1.etag, entry2.etag);

        let value: serde_json::Value = serde_json::to_value(&state1).unwrap();
        let w = &value["Warnings"]["node-removed"];
        assert_eq!(w["WarnableCode"], "node-removed");
        assert_eq!(w["Severity"], "high");
        assert_eq!(w["Title"], "Device removed");
        assert_eq!(
            w["Text"],
            "This device has been removed from the tailnet. Log in again to reconnect."
        );
        assert_eq!(w["ImpactsConnectivity"], true);
        assert!(w["BrokenSince"].is_string());
        assert!(w["ETag"].is_string());
        assert!(w.get("Args").is_none(), "empty Args must be omitted");
        assert!(
            w.get("PrimaryAction").is_none(),
            "None PrimaryAction must be omitted"
        );
    }

    #[test]
    fn depends_on_and_warming_up_suppress_dependent_warnables() {
        let clock = Arc::new(ManualClock::new());
        let tracker = HealthTracker::with_clock(clock.clone());

        tracker.set_node_removed(true);
        assert!(
            tracker
                .current_state()
                .warnings
                .contains_key(codes::NODE_REMOVED)
        );

        // `node-removed` depends on `wantrunning-false` (Go ipn/ipnlocal/local.go:1918).
        tracker.set_unhealthy(&FAKE_WANT_RUNNING_FALSE, Args::new());
        let state = tracker.current_state();
        assert!(state.warnings.contains_key(codes::WANT_RUNNING_FALSE));
        assert!(
            !state.warnings.contains_key(codes::NODE_REMOVED),
            "dependent warnable must be suppressed while dependency is unhealthy"
        );

        // Clearing the dependency reveals `node-removed` again.
        tracker.set_healthy(&FAKE_WANT_RUNNING_FALSE);
        assert!(
            tracker
                .current_state()
                .warnings
                .contains_key(codes::NODE_REMOVED)
        );

        // `warming-up` suppresses every other warnable (Go health/state.go:192-195).
        tracker.set_invalid_packet_filter(true);
        tracker.set_unhealthy(&FAKE_WARMING_UP, Args::new());
        let warming = tracker.current_state();
        assert_eq!(warming.warnings.len(), 1);
        assert!(warming.warnings.contains_key(codes::WARMING_UP));
    }

    #[test]
    fn immediate_warnables_compose_without_hiding_each_other() {
        let clock = Arc::new(ManualClock::new());
        let tracker = HealthTracker::with_clock(clock);

        tracker.set_invalid_packet_filter(true);
        tracker.set_control_status_behind(true);
        tracker.set_dns_health(Some("dns failed"));

        let state = tracker.current_state();
        assert_eq!(state.warnings.len(), 3);
        assert_eq!(
            state.warnings[codes::INVALID_PACKET_FILTER].text,
            crate::packetfilter::INVALID_PACKET_FILTER_WARNING
        );
        assert_eq!(
            state.warnings[codes::CONTROL_STATUS_BEHIND].text,
            CONTROL_STATUS_BEHIND_TEXT
        );
        assert_eq!(state.warnings[codes::DNS].text, "dns failed");
        assert_eq!(
            state.warnings[codes::DNS].args.get(ARG_LEGACY_ERROR),
            Some(&"dns failed".to_string())
        );

        tracker.set_dns_health(None);
        assert!(!tracker.current_state().warnings.contains_key(codes::DNS));
    }
}

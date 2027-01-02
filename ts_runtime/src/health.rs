//! Structured, non-blocking engine health tracker (Go `health.Tracker`).
//!
//! Mirrors Go v1.106.0 `health/health.go`, `health/state.go`, and `health/warnings.go` for the
//! health conditions the engine actually observes:
//!
//! - [`INVALID_PACKET_FILTER`] (`ipn/ipnlocal/local.go:3554-3559`)
//! - [`NODE_REMOVED`] (`ipn/ipnlocal/local.go:1913-1920,1954-1958,2002`)
//! - [`NOT_IN_MAP_POLL`] (`health/warnings.go:123-133`, `health/health.go:1177-1182`)
//! - [`DNS`] (`health/health.go:170,182-194,574`) and [`DNS_SET_OS_CONFIG_FAILED`]
//!   (`net/dns/manager.go:241-246,325-333`), both raised by one host-DNS apply failure as in Go
//!   (`wgengine/userspace.go:947-948`)
//! - [`UPDATE_AVAILABLE`] and [`SECURITY_UPDATE_AVAILABLE`] (`health/health.go:1077-1085,1271-1289`),
//!   from the version control offers
//! - [`CONTROL_STATUS_BEHIND`] (fork-specific map-poll backpressure warning)
//! - the messages control asks this node to show (`health/state.go:148-168`), as
//!   `control-health.<id>`
//!
//! Reads ([`HealthTracker::current_state`], [`HealthTracker::strings`],
//! [`HealthTracker::is_unhealthy`]) take only an internal [`std::sync::Mutex`] and never await an
//! actor mailbox, so embedders can read engine health in every [`DeviceState`](crate::DeviceState)
//! including while control registration is still in flight.
//!
//! [`HealthTracker::watch`] publishes every change of [`HealthState`], including a change no write
//! causes: a hidden warnable crossing its `TimeToVisible` delay, or `not-in-map-poll` crossing its
//! 10 s grace. Go publishes those from a timer (`health/health.go:441-456`) to the watchers that
//! feed `Notify.Health` (`ipn/ipnlocal/local.go`, `ipn/backend.go:512-515`).

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};

use chrono::{DateTime, Datelike, TimeDelta, Timelike, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use ts_control::{DisplayMessage, MapPollState};

use crate::failure::FailureRx;

/// Globally unique identifier for a [`Warnable`] (Go `health/health.go:243`).
pub type WarnableCode = String;

/// Dynamic key-value arguments attached to an unhealthy [`Warnable`] (Go `health/health.go:358`).
pub type Args = BTreeMap<String, String>;

/// Canonical Go warnable code constants (`tsconst/health.go:7-29`, `ipn/ipnlocal/local.go:3555`).
pub mod codes {
    /// A newer version is available (`tsconst/health.go:7`).
    pub const UPDATE_AVAILABLE: &str = "update-available";
    /// A newer version with an important security fix is available (`tsconst/health.go:8`).
    pub const SECURITY_UPDATE_AVAILABLE: &str = "security-update-available";
    /// Control sent an invalid packet filter permitting traffic to unlocked nodes
    /// (`ipn/ipnlocal/local.go:3555`).
    pub const INVALID_PACKET_FILTER: &str = "invalid-packet-filter";
    /// Control reported that this node was removed from the tailnet (`tsconst/health.go:14`).
    pub const NODE_REMOVED: &str = "node-removed";
    /// Client is not in a streaming map poll (`tsconst/health.go:15`).
    pub const NOT_IN_MAP_POLL: &str = "not-in-map-poll";
    /// Legacy router subsystem error (`health/health.go:167`).
    pub const ROUTER: &str = "router";
    /// Legacy DNS subsystem error (`health/health.go:170`).
    pub const DNS: &str = "dns";
    /// Legacy Tailnet Lock subsystem error (`health/health.go:177`, `SysTKA`).
    pub const TAILNET_LOCK: &str = "tailnet-lock";
    /// Tailnet Lock state is kept only in memory because no state directory was configured
    /// (`ipn/ipnlocal/tailnet-lock.go:131`).
    pub const NO_TAILNET_LOCK_STATE_DIR: &str = "no-tailnet-lock-state-dir";
    /// The host DNS configuration could not be applied (`net/dns/manager.go:326`).
    pub const DNS_SET_OS_CONFIG_FAILED: &str = "dns-set-os-config-failed";
    /// Fork-specific warning while the control client pauses its map poll for a slow consumer.
    pub const CONTROL_STATUS_BEHIND: &str = "control-status-behind";
    /// Fork-specific warning while the peer relay server runs next to an exit node that takes its
    /// packets.
    pub const RELAY_SERVER_WITH_EXIT_NODE: &str = "relay-server-with-exit-node";
    /// Fork-specific warning while an exit node is selected and the traffic of the host goes around
    /// it, because this node has no valid login.
    pub const EXIT_NODE_BYPASSED: &str = "exit-node-bypassed";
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

/// Error argument key (Go `health.ArgError`, `health/args.go:20`).
pub const ARG_ERROR: &str = "error";

/// Argument key of the version this node runs (Go `health.ArgCurrentVersion`, `health/args.go:14`).
pub const ARG_CURRENT_VERSION: &str = "current-version";

/// Argument key of the version control offers (Go `health.ArgAvailableVersion`,
/// `health/args.go:11`).
pub const ARG_AVAILABLE_VERSION: &str = "available-version";

/// Text prefix of [`DNS_SET_OS_CONFIG_FAILED`] (Go `net/dns/manager.go:328-330`). The host-DNS
/// health cell carries the whole sentence; the tracker splits the error back out of it.
pub const DNS_SET_OS_CONFIG_FAILED_PREFIX: &str =
    "Tailscale failed to set the DNS configuration of your device: ";

/// Delay after a map poll ends before [`NOT_IN_MAP_POLL`] is even marked unhealthy
/// (Go `health/health.go:1177`).
pub const NOT_IN_MAP_POLL_GRACE: Duration = Duration::from_secs(10);

/// Visibility delay for [`NOT_IN_MAP_POLL`] once it is marked unhealthy
/// (Go `health/warnings.go:131`).
pub const NOT_IN_MAP_POLL_TIME_TO_VISIBLE: Duration = Duration::from_secs(8 * 60);

/// Longest wait of the [`HealthTracker::watch`] publisher between two looks at the state. Every
/// write wakes it at once and every visibility delay is timed, so this only bounds how late it sees
/// an input it samples without a write: the control handle's connection and backpressure flags.
const WATCH_RESAMPLE_INTERVAL: Duration = Duration::from_secs(5);

/// Text of the fork-specific warning while the control client holds its map poll for a slow status
/// consumer.
pub const CONTROL_STATUS_BEHIND_TEXT: &str = "Processing of coordination-server updates is behind; the map poll is paused until it catches up";

/// Text of [`TAILNET_LOCK`] when this node's own key is not authorized by Tailnet Lock
/// (Go `health/healthmsg/healthmsg.go:13`).
pub const LOCKED_OUT_TEXT: &str = "this node is locked out; it will not have connectivity until it is signed. For more info, see https://tailscale.com/s/locked-out";

/// Text of [`NO_TAILNET_LOCK_STATE_DIR`] when Tailnet Lock state cannot be saved to disk
/// (Go `health/healthmsg/healthmsg.go:14`).
pub const IN_MEMORY_TAILNET_LOCK_STATE_TEXT: &str = "Tailnet Lock state is only being stored in-memory. Set --statedir to store state on disk, which is more secure. See https://tailscale.com/kb/1226/tailnet-lock#tailnet-lock-state";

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

/// Go `time.Time.MarshalJSON` for a UTC time: `RFC3339Nano`, fractional seconds with trailing zeros
/// removed and no fraction at all on a whole second (`time/format.go`).
fn go_time_string(t: &DateTime<Utc>) -> String {
    let mut out = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        t.year(),
        t.month(),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    );
    let nanos = t.nanosecond() % 1_000_000_000;
    if nanos != 0 {
        let frac = format!("{nanos:09}");
        out.push('.');
        out.push_str(frac.trim_end_matches('0'));
    }
    out.push('Z');
    out
}

fn serialize_go_time<S>(t: &Option<DateTime<Utc>>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match t {
        Some(t) => serializer.serialize_str(&go_time_string(t)),
        None => serializer.serialize_none(),
    }
}

fn deserialize_go_time<'de, D>(deserializer: D) -> Result<Option<DateTime<Utc>>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(s) = Option::<String>::deserialize(deserializer)? else {
        return Ok(None);
    };
    DateTime::parse_from_rfc3339(&s)
        .map(|t| Some(t.with_timezone(&Utc)))
        .map_err(serde::de::Error::custom)
}

/// The bytes Go's `json.NewEncoder(w).Encode(u)` writes for `u` (`health/state.go:59-67`): the
/// `encoding/json` HTML escapes (`<`, `>`, `&`, U+2028, U+2029 as `\u` escapes) and a trailing
/// newline. Those characters only ever occur inside JSON strings, so escaping the serialized text
/// as a whole is exact.
fn go_json_encoder_bytes<T: Serialize>(v: &T) -> serde_json::Result<Vec<u8>> {
    let json = serde_json::to_string(v)?;
    let mut out = String::with_capacity(json.len() + 1);
    for c in json.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out.push('\n');
    Ok(out.into_bytes())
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
    ///
    /// Encoded as Go's `time.Time` JSON (RFC 3339 with trailing fractional zeros trimmed,
    /// `time/format.go` `RFC3339Nano`), so the [`etag`](Self::etag) hash input matches Go's.
    #[serde(
        rename = "BrokenSince",
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_go_time",
        deserialize_with = "deserialize_go_time"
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
    /// (Go `health/state.go:57-76`): hex SHA-256 of the Go `json.Encoder` output, byte for byte
    /// the ETag Go computes for the same state.
    pub fn with_etag(mut self) -> Self {
        self.etag.clear();
        if let Ok(encoded) = go_json_encoder_bytes(&self) {
            let digest = Sha256::digest(&encoded);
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
    text: |args| match args.get(ARG_ERROR) {
        None => {
            "This device has been removed from the tailnet. Log in again to reconnect.".to_string()
        }
        Some(now) => format!("This device has been removed from the tailnet. It {now}."),
    },
    depends_on: &[codes::WANT_RUNNING_FALSE],
    impacts_connectivity: true,
    time_to_visible: Duration::ZERO,
};

/// No network interface is up (Go `health/warnings.go:71-80`, set by `SetAnyInterfaceUp`,
/// `health/health.go:888-897,1093-1097`). While it is unhealthy, [`NOT_IN_MAP_POLL`] and
/// [`DNS_SET_OS_CONFIG_FAILED`], which depend on it, stay hidden.
pub static NETWORK_STATUS: Warnable = Warnable {
    code: codes::NETWORK_STATUS,
    title: "Network down",
    severity: Severity::Medium,
    text: |_| {
        "Tailscale cannot connect because the network is down. Check your Internet connection."
            .to_string()
    },
    depends_on: &[],
    impacts_connectivity: true,
    time_to_visible: Duration::from_secs(5),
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

/// Legacy router subsystem error, set from host-route apply failures (Go
/// `health/health.go:167,182-194`, `wgengine/userspace.go:916-918`, `SetRouterHealth`). Its text
/// is the bare error.
pub static ROUTER: Warnable = Warnable {
    code: codes::ROUTER,
    title: "",
    severity: Severity::Medium,
    text: |args| args.get(ARG_LEGACY_ERROR).cloned().unwrap_or_default(),
    depends_on: &[],
    impacts_connectivity: false,
    time_to_visible: Duration::ZERO,
};

/// The peer relay server runs while an exit node is selected, on a system where the packets of the
/// server then go into the tunnel (Windows and macOS).
pub static RELAY_SERVER_WITH_EXIT_NODE: Warnable = Warnable {
    code: codes::RELAY_SERVER_WITH_EXIT_NODE,
    title: "Peer relay server does not work with an exit node",
    severity: Severity::Medium,
    text: |_| {
        "This device is a peer relay server and also uses an exit node. On this system the packets \
         of the relay server then go into the tunnel, so other devices cannot use it as a relay. \
         Turn off the peer relay server or the exit node."
            .to_string()
    },
    depends_on: &[],
    impacts_connectivity: false,
    time_to_visible: Duration::ZERO,
};

/// An exit node is selected, and this node has no valid login: its key expired, control removed it,
/// or it logged out. The host then has its own routes and DNS servers, as with Go (`NeedsLogin`,
/// v1.106.8 `ipn/ipnlocal/local.go:7305-7315`), which does not warn about that.
pub static EXIT_NODE_BYPASSED: Warnable = Warnable {
    code: codes::EXIT_NODE_BYPASSED,
    title: "Exit node not in use",
    severity: Severity::High,
    text: |_| {
        "This device has no valid login to the tailnet, so its internet traffic does not go through \
         the exit node. Log in again to use the exit node."
            .to_string()
    },
    depends_on: &[codes::WANT_RUNNING_FALSE],
    impacts_connectivity: false,
    time_to_visible: Duration::ZERO,
};

/// Whether the sockets of the peer relay server follow the routes of the host here, so that those of
/// an exit node take its packets into the tunnel. On Linux the policy rules keep them out.
pub(crate) const RELAY_FOLLOWS_HOST_ROUTES: bool = cfg!(any(windows, target_os = "macos"));

/// Legacy DNS subsystem error, set from the same host-DNS apply failure as
/// [`DNS_SET_OS_CONFIG_FAILED`] (Go `health/health.go:170,182-194,574`,
/// `wgengine/userspace.go:947-948`). Its text is the bare error.
pub static DNS: Warnable = Warnable {
    code: codes::DNS,
    title: "",
    severity: Severity::Medium,
    text: |args| args.get(ARG_LEGACY_ERROR).cloned().unwrap_or_default(),
    depends_on: &[],
    impacts_connectivity: false,
    time_to_visible: Duration::ZERO,
};

/// Legacy Tailnet Lock subsystem error (Go `health/health.go:177,182-194,590`, `SetTKAHealth`).
/// Its text is the bare error, e.g. [`LOCKED_OUT_TEXT`].
pub static TAILNET_LOCK: Warnable = Warnable {
    code: codes::TAILNET_LOCK,
    title: "",
    severity: Severity::Medium,
    text: |args| args.get(ARG_LEGACY_ERROR).cloned().unwrap_or_default(),
    depends_on: &[],
    impacts_connectivity: false,
    time_to_visible: Duration::ZERO,
};

/// Tailnet Lock state is stored only in memory because no state directory was configured
/// (Go `ipn/ipnlocal/tailnet-lock.go:130-135,562`).
pub static NO_TAILNET_LOCK_STATE_DIR: Warnable = Warnable {
    code: codes::NO_TAILNET_LOCK_STATE_DIR,
    title: "No statedir for Tailnet Lock",
    severity: Severity::Medium,
    text: |_| IN_MEMORY_TAILNET_LOCK_STATE_TEXT.to_string(),
    depends_on: &[],
    impacts_connectivity: false,
    time_to_visible: Duration::ZERO,
};

/// The host DNS configuration could not be applied (Go `net/dns/manager.go:241-246,325-333`).
pub static DNS_SET_OS_CONFIG_FAILED: Warnable = Warnable {
    code: codes::DNS_SET_OS_CONFIG_FAILED,
    title: "Failed to set system DNS configuration",
    severity: Severity::Medium,
    text: |args| {
        format!(
            "{DNS_SET_OS_CONFIG_FAILED_PREFIX}{}",
            args.get(ARG_ERROR).map(String::as_str).unwrap_or_default()
        )
    },
    depends_on: &[codes::NETWORK_STATUS],
    impacts_connectivity: false,
    time_to_visible: Duration::ZERO,
};

/// The text of an update warning that starts with `what`. Go ends it with "Run `tailscale update`"
/// only in the builds which that command updates (`health/warnings.go:31-37,50-56`); nothing
/// updates this engine that way.
fn update_text(what: &str, args: &Args) -> String {
    let arg = |key| args.get(key).map(String::as_str).unwrap_or_default();
    format!(
        "{what} from version {} to {} is available.",
        arg(ARG_CURRENT_VERSION),
        arg(ARG_AVAILABLE_VERSION)
    )
}

/// Control offers a newer version (Go `health/warnings.go:26-40`). Set only while
/// the update-check preference is on and `Config::auto_update_apply` is not.
///
/// The current version in the text is [`ts_control::TAILSCALE_VERSION`], which this node reports to
/// control as its `IPNVersion`, and not the version of the program that embeds it. Go does the same
/// for a `tsnet` program: the warning has `version.Short()` (`health/health.go:1079`) and `Hostinfo`
/// has `version.Long()` (`hostinfo/hostinfo.go:49`), both of the Tailscale library.
pub static UPDATE_AVAILABLE: Warnable = Warnable {
    code: codes::UPDATE_AVAILABLE,
    title: "Update available",
    severity: Severity::Low,
    text: |args| update_text("An update", args),
    depends_on: &[],
    impacts_connectivity: false,
    time_to_visible: Duration::ZERO,
};

/// Control offers a newer version and this one misses an important security fix (Go
/// `health/warnings.go:42-59`). Set only while the update-check preference is on.
pub static SECURITY_UPDATE_AVAILABLE: Warnable = Warnable {
    code: codes::SECURITY_UPDATE_AVAILABLE,
    title: "Security update available",
    severity: Severity::Medium,
    text: |args| update_text("A security update", args),
    depends_on: &[],
    impacts_connectivity: false,
    time_to_visible: Duration::ZERO,
};

/// Fork-specific warning while the control client pauses its map poll because the status consumer
/// fell behind. Not a Go warnable code (`tsconst/health.go` has no such entry).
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

impl HealthState {
    /// Format `visible` into a state. Called without the tracker lock held.
    fn new(visible: &Visible) -> Self {
        let warnables = visible.warnings.iter().map(|ws| {
            (
                ws.warnable.code.to_string(),
                ws.warnable.unhealthy_state(ws),
            )
        });
        let control = visible.control_messages.iter().map(|(id, msg)| {
            let state = control_message_state(id, msg);
            (state.warnable_code.clone(), state)
        });
        Self {
            warnings: warnables.chain(control).collect(),
        }
    }
}

/// What the tracker shows: the visible warnables and control's messages.
struct Visible {
    warnings: Vec<WarningState>,
    control_messages: Arc<BTreeMap<String, DisplayMessage>>,
}

/// The warning for control's message `id` (Go `health/state.go:148-168,172-181`). It depends on no
/// other warning, so none hides it.
fn control_message_state(id: &str, msg: &DisplayMessage) -> UnhealthyState {
    UnhealthyState {
        warnable_code: format!("control-health.{id}"),
        severity: match msg.severity.as_str() {
            "high" => Severity::High,
            "low" => Severity::Low,
            _ => Severity::Medium,
        },
        title: msg.title.clone(),
        text: msg.text.clone(),
        broken_since: None,
        args: Args::new(),
        depends_on: Vec::new(),
        impacts_connectivity: msg.impacts_connectivity,
        primary_action: msg
            .primary_action
            .clone()
            .map(|(url, label)| UnhealthyStateAction { url, label }),
        etag: String::new(),
    }
    .with_etag()
}

/// The line that shows control's message (Go `health/health.go:1029-1042`).
fn control_message_text(msg: &DisplayMessage) -> String {
    let mut line = match (msg.title.as_str(), msg.text.as_str()) {
        ("", text) => text.to_string(),
        (title, "") => format!("{title}."),
        (title, text) => format!("{title}: {text}"),
    };
    if let Some((url, label)) = &msg.primary_action {
        line.push_str(&format!(" {label}: {url}"));
    }
    line
}

#[derive(Debug, Clone)]
struct WarningState {
    warnable: &'static Warnable,
    broken_since_mono: Instant,
    broken_since_wall: DateTime<Utc>,
    args: Args,
}

/// The longest version from control that a warning shows, in characters.
const MAX_SHOWN_VERSION: usize = 64;

/// What the update warnings need of a [`ts_control::ClientVersion`]. Health is read often, so the
/// notification text and URL are not copied with it.
struct UpdateOffer {
    /// The offered version as a warning shows it.
    version: String,
    urgent: bool,
}

impl UpdateOffer {
    /// The newer version `v` offers, or `None` when it offers none. Control writes the version, so
    /// only its first [`MAX_SHOWN_VERSION`] characters count, and only the visible ASCII ones are
    /// shown: a warning stays one short line. Go shows the string as it is.
    fn new(v: &ts_control::ClientVersion) -> Option<Self> {
        if v.running_latest || v.latest_version.is_empty() {
            return None;
        }
        let mut version: String = v
            .latest_version
            .chars()
            .take(MAX_SHOWN_VERSION)
            .filter(char::is_ascii_graphic)
            .collect();
        if version.is_empty() {
            version.push_str("unknown");
        }
        Some(Self {
            version,
            urgent: v.urgent_security_update,
        })
    }
}

/// See [`HealthTracker::attach_relay_and_exit_node`].
type RelayAndExit = (
    watch::Receiver<bool>,
    watch::Receiver<Option<ts_control::ExitNodeSelector>>,
);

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
    /// Non-blocking control handle attached once `ControlRunner` finishes registration. Source of
    /// the status-consumer-behind state.
    control: Option<ts_control::ControlHandle>,
    /// The control client's live map-poll state ([`ts_control::ControlHandle::is_connected`]),
    /// followed so each connect and disconnect is recorded when it happens.
    connected_rx: Option<watch::Receiver<MapPollState>>,
    /// Optional watch receiver mirroring the packet-filter rejection.
    invalid_filter_rx: Option<FailureRx>,
    /// Optional watch receiver mirroring the host-DNS apply error.
    dns_health_rx: Option<FailureRx>,
    /// Optional watch receiver mirroring the host-router apply error.
    router_health_rx: Option<FailureRx>,
    /// Whether the peer relay server runs, and the selected exit node. Only where the two do not work
    /// together.
    relay_and_exit_rx: Option<RelayAndExit>,
    /// Whether the traffic of the host goes around the selected exit node.
    exit_node_bypassed_rx: Option<watch::Receiver<bool>>,
    /// The version control offers.
    client_version_rx: Option<watch::Receiver<Option<ts_control::ClientVersion>>>,
    /// Whether to warn about that version (Go `AutoUpdatePrefs.Check`), live.
    auto_update_check_rx: Option<watch::Receiver<bool>>,
    /// Whether updates are installed without the user (Go `AutoUpdatePrefs.Apply`).
    auto_update_apply: bool,
    /// The messages control asks this node to show, by id (Go `controlMessages`).
    control_messages: Arc<BTreeMap<String, DisplayMessage>>,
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
            connected_rx: None,
            invalid_filter_rx: None,
            dns_health_rx: None,
            router_health_rx: None,
            relay_and_exit_rx: None,
            exit_node_bypassed_rx: None,
            client_version_rx: None,
            auto_update_check_rx: None,
            auto_update_apply: false,
            control_messages: Arc::default(),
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
        self.set_unhealthy_since(warnable, args, broken_since_mono, broken_since_wall);
    }

    /// Mark `warnable` unhealthy since the given time, also if it already was since another.
    fn set_unhealthy_since(
        &mut self,
        warnable: &'static Warnable,
        args: Args,
        broken_since_mono: Instant,
        broken_since_wall: DateTime<Utc>,
    ) {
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

    /// Raise or clear both DNS warnables from the host-DNS apply result. `warning` is the
    /// `TunActor` sentence (`<prefix><error>`); Go sets [`DNS_SET_OS_CONFIG_FAILED`] with the error
    /// and the legacy [`DNS`] subsystem with the same error (`net/dns/manager.go:241-246`,
    /// `wgengine/userspace.go:947-948`).
    fn apply_dns_health(
        &mut self,
        warning: Option<&str>,
        now_mono: Instant,
        now_wall: DateTime<Utc>,
    ) {
        match warning {
            Some(warning) => {
                let err = warning
                    .strip_prefix(DNS_SET_OS_CONFIG_FAILED_PREFIX)
                    .unwrap_or(warning)
                    .to_string();
                let os_args = Args::from([(ARG_ERROR.to_string(), err.clone())]);
                self.set_unhealthy_at(&DNS_SET_OS_CONFIG_FAILED, os_args, now_mono, now_wall);
                let legacy_args = Args::from([(ARG_LEGACY_ERROR.to_string(), err)]);
                self.set_unhealthy_at(&DNS, legacy_args, now_mono, now_wall);
            }
            None => {
                self.set_healthy(&DNS_SET_OS_CONFIG_FAILED);
                self.set_healthy(&DNS);
            }
        }
    }

    /// Raise or clear the update warnables for the version control offers (Go
    /// `updateBuiltinWarnablesLocked` and `showUpdateWarnable`, `health/health.go:1077-1085,
    /// 1271-1289`). Go leaves the first warnable raised when the second replaces it; here only the
    /// one that applies is raised.
    fn apply_client_version(
        &mut self,
        offer: Option<UpdateOffer>,
        now_mono: Instant,
        now_wall: DateTime<Utc>,
    ) {
        let (raise, clear) = match &offer {
            Some(offer) if offer.urgent => (Some(&SECURITY_UPDATE_AVAILABLE), &UPDATE_AVAILABLE),
            Some(_) if !self.auto_update_apply => {
                (Some(&UPDATE_AVAILABLE), &SECURITY_UPDATE_AVAILABLE)
            }
            _ => {
                self.set_healthy(&UPDATE_AVAILABLE);
                (None, &SECURITY_UPDATE_AVAILABLE)
            }
        };
        self.set_healthy(clear);
        if let (Some(warnable), Some(offer)) = (raise, offer) {
            let args = Args::from([
                (
                    ARG_CURRENT_VERSION.to_string(),
                    ts_control::TAILSCALE_VERSION.to_string(),
                ),
                (ARG_AVAILABLE_VERSION.to_string(), offer.version),
            ]);
            self.set_unhealthy_at(warnable, args, now_mono, now_wall);
        }
    }

    fn set_in_map_poll(&mut self, in_map_poll: bool) {
        let now_mono = self.clock.now();
        let now_wall = self.clock.wall();
        self.set_in_map_poll_at(in_map_poll, now_mono, now_wall);
    }

    fn set_in_map_poll_at(
        &mut self,
        in_map_poll: bool,
        now_mono: Instant,
        now_wall: DateTime<Utc>,
    ) {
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
                    let trigger_wall = TimeDelta::from_std(NOT_IN_MAP_POLL_GRACE)
                        .ok()
                        .and_then(|delta| ended_wall.checked_add_signed(delta))
                        .unwrap_or(ended_wall);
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

    /// Reconcile map-poll liveness from the followed connection state, and status-consumer-behind
    /// state from the attached `ControlHandle`.
    fn sync_control_inner(&mut self, now_mono: Instant, now_wall: DateTime<Utc>) {
        // A closed channel reads as disconnected, as `ControlHandle::is_connected` does.
        if let Some((open, state)) = self
            .connected_rx
            .as_ref()
            .map(|rx| (rx.has_changed().is_ok(), *rx.borrow()))
        {
            let connected = open && state.connected;
            if !self.map_poll_tracked || self.in_map_poll != connected {
                self.set_in_map_poll_at(connected, now_mono, now_wall);
            }
            // The client knows when the poll ended, also when a reconnect in between went unseen.
            if !state.connected
                && let Some(ended) = state.ended
                && self.last_map_poll_ended_at.map(|(mono, _)| mono) != Some(ended)
            {
                let ended_wall = TimeDelta::from_std(now_mono.saturating_duration_since(ended))
                    .ok()
                    .and_then(|ago| now_wall.checked_sub_signed(ago))
                    .unwrap_or(now_wall);
                self.last_map_poll_ended_at = Some((ended, ended_wall));
                // Evaluate anew: the warning must not keep the start time of the poll before.
                self.set_healthy(&NOT_IN_MAP_POLL);
                self.evaluate_not_in_map_poll(now_mono, now_wall);
            }
        }
        if let Some(behind) = self.control.as_ref().map(|h| h.status_consumer_behind()) {
            if behind {
                self.set_unhealthy_at(&CONTROL_STATUS_BEHIND, Args::new(), now_mono, now_wall);
            } else {
                self.set_healthy(&CONTROL_STATUS_BEHIND);
            }
        }
    }

    /// Sample every attached non-blocking input (watch cells and `ControlHandle`) before reading.
    fn sync_inputs(&mut self) {
        let now_mono = self.clock.now();
        let now_wall = self.clock.wall();

        let current = |rx: &Option<FailureRx>| rx.as_ref().map(|rx| rx.borrow().clone());
        match current(&self.invalid_filter_rx) {
            Some(Some(f)) => self.set_unhealthy_since(
                &INVALID_PACKET_FILTER,
                Args::new(),
                f.since_mono,
                f.since_wall,
            ),
            Some(None) => self.set_healthy(&INVALID_PACKET_FILTER),
            None => {}
        }
        if let Some(failure) = current(&self.dns_health_rx) {
            // Cleared first, so the failure's own start time counts, not that of an earlier one.
            self.apply_dns_health(None, now_mono, now_wall);
            if let Some(f) = failure {
                self.apply_dns_health(Some(&f), f.since_mono, f.since_wall);
            }
        }
        // Go `health/health.go:167,182-194`, `wgengine/userspace.go:916-918`.
        match current(&self.router_health_rx) {
            Some(Some(f)) => {
                let args = Args::from([(ARG_LEGACY_ERROR.to_string(), f.error)]);
                self.set_unhealthy_since(&ROUTER, args, f.since_mono, f.since_wall);
            }
            Some(None) => self.set_healthy(&ROUTER),
            None => {}
        }

        match self.exit_node_bypassed_rx.as_ref().map(|rx| *rx.borrow()) {
            Some(true) => {
                self.set_unhealthy_at(&EXIT_NODE_BYPASSED, Args::new(), now_mono, now_wall);
            }
            Some(false) => self.set_healthy(&EXIT_NODE_BYPASSED),
            None => {}
        }

        if let Some((relay, exit)) = &self.relay_and_exit_rx {
            let both = *relay.borrow() && exit.borrow().is_some();
            if both {
                let warnable = &RELAY_SERVER_WITH_EXIT_NODE;
                self.set_unhealthy_at(warnable, Args::new(), now_mono, now_wall);
            } else {
                self.set_healthy(&RELAY_SERVER_WITH_EXIT_NODE);
            }
        }

        if let Some(rx) = &self.client_version_rx {
            // Go `health/health.go:1271-1274`: no warning while update checks are off.
            let check = self
                .auto_update_check_rx
                .as_ref()
                .is_some_and(|on| *on.borrow());
            let offer = check
                .then(|| rx.borrow().as_ref().and_then(UpdateOffer::new))
                .flatten();
            self.apply_client_version(offer, now_mono, now_wall);
        }

        self.sync_control_inner(now_mono, now_wall);
        self.evaluate_not_in_map_poll(now_mono, now_wall);
    }

    /// How long until the visible state can change with no write: the earliest moment a hidden
    /// warnable passes its `TimeToVisible` delay (Go arms a timer for it,
    /// `health/health.go:441-456`), or `not-in-map-poll` passes its 10 s grace
    /// (`health/health.go:1177`). `None` when nothing is pending.
    fn next_visibility_change(&self) -> Option<Duration> {
        let now = self.clock.now();
        let hidden = self.warnables.values().filter_map(|ws| {
            let visible_at = ws
                .broken_since_mono
                .checked_add(ws.warnable.time_to_visible)?;
            (visible_at > now).then(|| visible_at - now)
        });
        let grace = (self.map_poll_tracked && !self.in_map_poll)
            .then_some(self.last_map_poll_ended_at)
            .flatten()
            .and_then(|(ended, _)| ended.checked_add(NOT_IN_MAP_POLL_GRACE))
            .filter(|trigger| *trigger > now)
            .map(|trigger| trigger - now);
        hidden.chain(grace).min()
    }

    /// Every visible, non-dependency-suppressed unhealthy warnable (Go `health/state.go:123-170`),
    /// after sampling the attached inputs, and control's messages. Formatting them into a
    /// [`HealthState`] is left to [`HealthState::new`], after the lock is released: a `Warnable::text` formatter may
    /// read the tracker again.
    fn visible(&mut self) -> Visible {
        self.sync_inputs();
        let now = self.clock.now();
        let mut visiting = Vec::new();
        let warnings = self
            .warnables
            .iter()
            .filter(|&(&code, ws)| {
                if !ws.warnable.is_visible(ws.broken_since_mono, now) {
                    return false;
                }
                visiting.clear();
                !self.is_effectively_healthy(code, &mut visiting)
            })
            .map(|(_, ws)| ws.clone())
            .collect();
        Visible {
            warnings,
            control_messages: Arc::clone(&self.control_messages),
        }
    }

    /// Reports whether `code` is effectively healthy because it is either unset or suppressed by an
    /// unhealthy dependency (Go `health/state.go:187-205`). Tracks codes on the active recursion
    /// path so cycles terminate without truncating arbitrarily deep acyclic chains.
    fn is_effectively_healthy<'a>(&self, code: &'a str, visiting: &mut Vec<&'a str>) -> bool {
        if visiting.contains(&code) {
            return true;
        }
        let Some(ws) = self.warnables.get(code) else {
            return true;
        };
        if code != codes::WARMING_UP && self.warnables.contains_key(codes::WARMING_UP) {
            return true;
        }
        visiting.push(code);
        let suppressed = ws
            .warnable
            .depends_on
            .iter()
            .any(|dep| !self.is_effectively_healthy(dep, visiting));
        visiting.pop();
        suppressed
    }
}

/// Thread-safe, non-blocking health tracker matching Go's `health.Tracker` semantics.
///
/// Cloning a `HealthTracker` shares the same underlying state (`Arc<Mutex<_>>`). Every read and
/// write takes only a short synchronous lock and never awaits an actor mailbox.
#[derive(Clone)]
pub struct HealthTracker {
    inner: Arc<Mutex<TrackerInner>>,
    publisher: Arc<Publisher>,
}

/// The [`HealthTracker::watch`] channel and the wake-up its publisher task waits on.
#[derive(Default)]
struct Publisher {
    /// Woken after every write. `notify_one` keeps a permit while the task is busy, so a write
    /// made while it computes the state is not lost.
    wake: tokio::sync::Notify,
    /// The live channel, created by the first [`HealthTracker::watch`]. Its task clears it when it
    /// ends, so a channel in here has a task that serves it.
    tx: Mutex<Option<watch::Sender<HealthState>>>,
}

impl Publisher {
    fn wake(&self) {
        self.wake.notify_one();
    }
}

/// A channel and the task that publishes on it. Dropping it takes the channel out of the
/// [`Publisher`], also when a runtime shutdown drops the task: the next
/// [`HealthTracker::watch`] then starts a new one, and the receivers left see the channel close.
struct Publishing {
    publisher: Arc<Publisher>,
    tx: watch::Sender<HealthState>,
}

impl Publishing {
    /// Take the channel out of `slot`, unless a newer one has replaced it.
    fn clear(&self, slot: &mut Option<watch::Sender<HealthState>>) {
        if slot.as_ref().is_some_and(|tx| tx.same_channel(&self.tx)) {
            *slot = None;
        }
    }

    /// End the channel if it still has no receiver. [`HealthTracker::watch`] subscribes under the
    /// same lock, so it gets either a channel that goes on or a new one.
    fn retire(&self) -> bool {
        let mut slot = self.publisher.tx.lock().unwrap_or_else(|e| e.into_inner());
        if !self.tx.is_closed() {
            return false;
        }
        self.clear(&mut slot);
        true
    }
}

impl Drop for Publishing {
    fn drop(&mut self) {
        self.clear(&mut self.publisher.tx.lock().unwrap_or_else(|e| e.into_inner()));
        // This task may have taken a wake-up meant for the task that replaced it.
        self.publisher.wake();
    }
}

/// Publish the tracker's state on `tx` until every receiver has gone or the tracker is dropped:
/// at once after a write, when the next visibility delay ends, and at least every
/// [`WATCH_RESAMPLE_INTERVAL`]. Only a changed state is sent.
async fn publish_health(inner: Weak<Mutex<TrackerInner>>, publishing: Publishing) {
    loop {
        let Some(tracker) = inner.upgrade() else {
            return;
        };
        let (visible, next) = {
            let mut inner = tracker.lock().unwrap_or_else(|e| e.into_inner());
            (inner.visible(), inner.next_visibility_change())
        };
        drop(tracker);
        let state = HealthState::new(&visible);
        publishing.tx.send_if_modified(|current| {
            let changed = *current != state;
            if changed {
                *current = state;
            }
            changed
        });
        let wait = next.map_or(WATCH_RESAMPLE_INTERVAL, |d| d.min(WATCH_RESAMPLE_INTERVAL));
        tokio::select! {
            () = publishing.publisher.wake.notified() => {}
            () = tokio::time::sleep(wait) => {}
            () = publishing.tx.closed() => {
                if publishing.retire() {
                    return;
                }
            }
        }
    }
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
            publisher: Arc::default(),
        }
    }

    /// Watch the [`HealthState`] (Go `health.Tracker.RegisterWatcher`, which feeds
    /// `Notify.Health`, `ipn/backend.go:512-515`).
    ///
    /// The receiver holds the current state and changes on every change of it: a write, an input
    /// cell changing, and a change no write causes, which is a hidden warnable passing its
    /// `TimeToVisible` delay or `not-in-map-poll` passing its 10 s grace (Go publishes those from a
    /// timer, `health/health.go:441-456`). The control connection is sampled, so a change there is
    /// seen when control reports it, or at most 5 s later.
    ///
    /// Publishing runs on the Tokio runtime of the first call and serves every receiver. When that
    /// runtime shuts down, the receivers see the channel close, and the next call publishes on its
    /// own runtime. Called outside a runtime, with no other receiver, the receiver holds the state
    /// at the call and never changes.
    pub fn watch(&self) -> watch::Receiver<HealthState> {
        let mut slot = self.publisher.tx.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = slot.as_ref().filter(|tx| !tx.is_closed()) {
            return tx.subscribe();
        }
        let (tx, rx) = watch::channel(self.current_state());
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            *slot = Some(tx.clone());
            // Spawning on a runtime that shuts down drops the task here, and that takes the lock.
            drop(slot);
            rt.spawn(publish_health(
                Arc::downgrade(&self.inner),
                Publishing {
                    publisher: Arc::clone(&self.publisher),
                    tx,
                },
            ));
        }
        rx
    }

    /// Mark `warnable` unhealthy with `args` (Go `health/health.go:402-409`).
    ///
    /// Preserves the original `BrokenSince` timestamp if `warnable` is already unhealthy.
    pub fn set_unhealthy(&self, warnable: &'static Warnable, args: Args) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now_mono = inner.clock.now();
        let now_wall = inner.clock.wall();
        inner.set_unhealthy_at(warnable, args, now_mono, now_wall);
        self.publisher.wake();
    }

    /// Mark `warnable` healthy (Go `health/health.go:462-469`).
    pub fn set_healthy(&self, warnable: &'static Warnable) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.set_healthy(warnable);
        self.publisher.wake();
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

    /// Set [`NODE_REMOVED`] with what the node did about it: `It {what}.`
    pub(crate) fn set_node_removed_while(&self, what: &str) {
        let what = what.trim_end_matches('.').to_owned();
        self.set_unhealthy(&NODE_REMOVED, Args::from([(ARG_ERROR.to_string(), what)]));
    }

    /// Record whether any network interface is up: set or clear [`NETWORK_STATUS`]
    /// (Go `health/health.go:888-897`, called on every link change by
    /// `wgengine/userspace.go:1176`).
    pub fn set_any_interface_up(&self, up: bool) {
        if up {
            self.set_healthy(&NETWORK_STATUS);
        } else {
            self.set_unhealthy(&NETWORK_STATUS, Args::new());
        }
    }

    /// Record whether the control client is currently in a live streaming map poll
    /// (Go `health/health.go:708-736`).
    pub fn set_in_map_poll(&self, in_map_poll: bool) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.set_in_map_poll(in_map_poll);
        self.publisher.wake();
    }

    /// Whether the map poll is open and has had a map (Go `health.Tracker.GetInPollNetMap`,
    /// `health/health.go:738-747`).
    pub(crate) fn in_map_poll(&self) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.sync_inputs();
        inner.in_map_poll
    }

    /// Set or clear [`CONTROL_STATUS_BEHIND`].
    pub fn set_control_status_behind(&self, behind: bool) {
        if behind {
            self.set_unhealthy(&CONTROL_STATUS_BEHIND, Args::new());
        } else {
            self.set_healthy(&CONTROL_STATUS_BEHIND);
        }
    }

    /// Set or clear the Tailnet Lock health error (Go `Tracker.SetTKAHealth`,
    /// `health/health.go:590`).
    pub fn set_tka_health(&self, error: Option<&str>) {
        match error {
            Some(msg) => {
                let mut args = Args::new();
                args.insert(ARG_LEGACY_ERROR.to_string(), msg.to_string());
                self.set_unhealthy(&TAILNET_LOCK, args);
            }
            None => self.set_healthy(&TAILNET_LOCK),
        }
    }

    /// Set or clear [`NO_TAILNET_LOCK_STATE_DIR`] (Go `noTailnetLockStateDirWarnable`,
    /// `ipn/ipnlocal/tailnet-lock.go:130-135,562`).
    pub fn set_no_tailnet_lock_state_dir(&self, in_memory: bool) {
        if in_memory {
            self.set_unhealthy(&NO_TAILNET_LOCK_STATE_DIR, Args::new());
        } else {
            self.set_healthy(&NO_TAILNET_LOCK_STATE_DIR);
        }
    }

    /// Set or clear the host-DNS apply failure: [`DNS_SET_OS_CONFIG_FAILED`] and the legacy
    /// [`DNS`] warnable together, as Go raises both (`net/dns/manager.go:241-246`,
    /// `health/health.go:574`). `warning` is the full sentence, with or without
    /// [`DNS_SET_OS_CONFIG_FAILED_PREFIX`].
    pub fn set_dns_health(&self, warning: Option<&str>) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now_mono = inner.clock.now();
        let now_wall = inner.clock.wall();
        inner.apply_dns_health(warning, now_mono, now_wall);
        self.publisher.wake();
    }

    /// Replace the messages control asks this node to show, by id (Go `SetControlHealth`,
    /// `health/health.go:691-701`). An empty map clears them.
    pub(crate) fn set_control_health(&self, messages: BTreeMap<String, DisplayMessage>) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.control_messages = Arc::new(messages);
        self.publisher.wake();
    }

    /// Attach the live [`ControlHandle`](ts_control::ControlHandle) once control has
    /// registered so subsequent reads sample `is_connected()` and `status_consumer_behind()`
    /// without blocking on the control actor.
    ///
    /// The connection state is also followed, so a disconnect is recorded when it happens: the
    /// `not-in-map-poll` grace starts then, as Go's `lastMapPollEndedAt` does
    /// (`health/health.go:724-736,1177`), and a connect and disconnect between two reads is not
    /// missed.
    pub(crate) fn attach_control_handle(&self, handle: ts_control::ControlHandle) {
        let connected = handle.subscribe_connected();
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).control = Some(handle);
        self.attach_connected(connected);
    }

    /// The attached [`ControlHandle`](ts_control::ControlHandle), once control has started.
    pub(crate) fn control_handle(&self) -> Option<ts_control::ControlHandle> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .control
            .clone()
    }

    /// Follow the control client's map-poll state (see
    /// [`attach_control_handle`](Self::attach_control_handle)).
    fn attach_connected(&self, rx: watch::Receiver<MapPollState>) {
        self.follow(rx.clone());
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.connected_rx = Some(rx);
        let now_mono = inner.clock.now();
        let now_wall = inner.clock.wall();
        inner.sync_control_inner(now_mono, now_wall);
        inner.evaluate_not_in_map_poll(now_mono, now_wall);
        self.publisher.wake();
    }

    /// Re-sample the attached [`ControlHandle`](ts_control::ControlHandle)'s live connection and
    /// backpressure flags so `ControlRunner` never overwrites map-poll health with a stale queued
    /// `Status` boolean.
    pub(crate) fn sync_control(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now_mono = inner.clock.now();
        let now_wall = inner.clock.wall();
        inner.sync_control_inner(now_mono, now_wall);
        inner.evaluate_not_in_map_poll(now_mono, now_wall);
        self.publisher.wake();
    }

    /// Attach the packet-filter rejection watch receiver. Reads sample it, and a follower task
    /// wakes the [`watch`](Self::watch) publisher on each change. `BrokenSince` is when the filter
    /// was rejected (Go sets the warnable at the update, `local.go:3554-3559`): see
    /// [`Failure`](crate::failure::Failure).
    pub(crate) fn attach_invalid_filter(&self, rx: FailureRx) {
        self.follow(rx.clone());
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.invalid_filter_rx = Some(rx);
        inner.sync_inputs();
        self.publisher.wake();
    }

    /// Attach the host-DNS health watch receiver, sampled on reads and followed on change like
    /// [`attach_invalid_filter`](Self::attach_invalid_filter).
    pub(crate) fn attach_dns_health(&self, rx: FailureRx) {
        self.follow(rx.clone());
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.dns_health_rx = Some(rx);
        inner.sync_inputs();
        self.publisher.wake();
    }

    /// Attach the host-router health watch receiver, sampled on reads and followed on change like
    /// [`attach_invalid_filter`](Self::attach_invalid_filter).
    pub(crate) fn attach_router_health(&self, rx: FailureRx) {
        self.follow(rx.clone());
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.router_health_rx = Some(rx);
        inner.sync_inputs();
        self.publisher.wake();
    }

    /// The cell of [`attach_router_health`](Self::attach_router_health), if there is one.
    pub(crate) fn router_health(&self) -> Option<FailureRx> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.router_health_rx.clone()
    }

    /// Warn while `bypassed` says that the traffic of the host goes around the selected exit node.
    /// Sampled on reads and followed on change like
    /// [`attach_invalid_filter`](Self::attach_invalid_filter).
    pub(crate) fn attach_exit_node_bypassed(&self, bypassed: watch::Receiver<bool>) {
        self.follow(bypassed.clone());
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.exit_node_bypassed_rx = Some(bypassed);
        inner.sync_inputs();
        self.publisher.wake();
    }

    /// Warn while the peer relay server runs (`relay`) and an exit node is selected (`exit`). Both are
    /// sampled on reads and followed on change like
    /// [`attach_invalid_filter`](Self::attach_invalid_filter). For a node whose exit node changes the
    /// routes of the host, on a system with [`RELAY_FOLLOWS_HOST_ROUTES`].
    pub(crate) fn attach_relay_and_exit_node(
        &self,
        relay: watch::Receiver<bool>,
        exit: watch::Receiver<Option<ts_control::ExitNodeSelector>>,
    ) {
        self.follow(relay.clone());
        self.follow(exit.clone());
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.relay_and_exit_rx = Some((relay, exit));
        inner.sync_inputs();
        self.publisher.wake();
    }

    /// Warn about the version control offers while `check` is on, both sampled on reads and
    /// followed on change like [`attach_invalid_filter`](Self::attach_invalid_filter). `apply` says
    /// updates are installed without the user (Go `SetLatestVersion` and `SetAutoUpdatePrefs`,
    /// `health/health.go:930-957`).
    pub(crate) fn attach_client_version(
        &self,
        rx: watch::Receiver<Option<ts_control::ClientVersion>>,
        check: watch::Receiver<bool>,
        apply: bool,
    ) {
        self.follow(rx.clone());
        self.follow(check.clone());
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.client_version_rx = Some(rx);
        inner.auto_update_check_rx = Some(check);
        inner.auto_update_apply = apply;
        inner.sync_inputs();
        self.publisher.wake();
    }

    /// Re-sample the attached inputs whenever `rx` changes, on the current Tokio runtime (none:
    /// reads alone sample). The task holds the tracker weakly and ends when the cell's sender
    /// drops or the tracker is gone.
    fn follow<T: Send + Sync + 'static>(&self, mut rx: watch::Receiver<T>) {
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let inner = Arc::downgrade(&self.inner);
        let publisher = Arc::downgrade(&self.publisher);
        rt.spawn(async move {
            while rx.changed().await.is_ok() {
                let Some(inner) = inner.upgrade() else {
                    return;
                };
                inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .sync_inputs();
                if let Some(publisher) = publisher.upgrade() {
                    publisher.wake();
                }
            }
        });
    }

    /// Return a structured snapshot of every visible, non-dependency-suppressed unhealthy warnable
    /// and of the messages from control (Go `health/state.go:123-170`).
    ///
    /// Never blocks on any actor or I/O.
    pub fn current_state(&self) -> HealthState {
        HealthState::new(&self.visible())
    }

    fn visible(&self) -> Visible {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .visible()
    }

    /// Return the human-readable text of every visible, non-dependency-suppressed unhealthy
    /// warnable, in deterministic code order, and then the messages from control, sorted (Go
    /// `health/health.go:999-1046`).
    ///
    /// Never blocks on any actor or I/O.
    pub fn strings(&self) -> Vec<String> {
        let visible = self.visible();
        let mut control: Vec<String> = visible
            .control_messages
            .values()
            .map(control_message_text)
            .collect();
        control.sort();
        visible
            .warnings
            .iter()
            .map(|ws| (ws.warnable.text)(&ws.args))
            .chain(control)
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
    use crate::failure::{publish_failure, publish_failure_at};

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

    fn message(title: &str, text: &str, action: Option<(&str, &str)>) -> DisplayMessage {
        DisplayMessage {
            title: title.to_string(),
            text: text.to_string(),
            primary_action: action.map(|(url, label)| (url.to_string(), label.to_string())),
            ..DisplayMessage::default()
        }
    }

    fn messages<const N: usize>(
        list: [(&str, DisplayMessage); N],
    ) -> BTreeMap<String, DisplayMessage> {
        list.map(|(id, msg)| (id.to_string(), msg)).into()
    }

    /// Go's `TestControlHealth` (`health/health_test.go:671-769`), beside a warning of our own.
    #[test]
    fn control_messages_are_warnings_and_strings_as_in_go() {
        let tracker = HealthTracker::with_clock(Arc::new(ManualClock::new()));
        let router = Args::from([(ARG_LEGACY_ERROR.to_string(), "zzz".to_string())]);
        tracker.set_unhealthy(&ROUTER, router);
        let action = ("http://www.example.com", "Learn more");
        tracker.set_control_health(messages([
            (
                "test",
                message("Control health message", "Extra help.", None),
            ),
            ("title", message("Control health title only", "", None)),
            ("text", message("", "Only a text", None)),
            (
                "with-action",
                message("Control health message", "Extra help.", Some(action)),
            ),
        ]));

        let state = |code: &str, title: &str, text: &str, action: Option<(&str, &str)>| {
            UnhealthyState {
                warnable_code: code.to_string(),
                severity: Severity::Medium,
                title: title.to_string(),
                text: text.to_string(),
                broken_since: None,
                args: Args::new(),
                depends_on: Vec::new(),
                impacts_connectivity: false,
                primary_action: action.map(|(url, label)| UnhealthyStateAction {
                    url: url.to_string(),
                    label: label.to_string(),
                }),
                etag: String::new(),
            }
            .with_etag()
        };
        let mut got = tracker.current_state().warnings;
        assert!(got.remove(codes::ROUTER).is_some());
        assert_eq!(
            got.into_values().collect::<Vec<_>>(),
            [
                state(
                    "control-health.test",
                    "Control health message",
                    "Extra help.",
                    None
                ),
                state("control-health.text", "", "Only a text", None),
                state(
                    "control-health.title",
                    "Control health title only",
                    "",
                    None
                ),
                state(
                    "control-health.with-action",
                    "Control health message",
                    "Extra help.",
                    Some(action)
                ),
            ]
        );
        assert_eq!(
            tracker.strings(),
            [
                "zzz",
                "Control health message: Extra help.",
                "Control health message: Extra help. Learn more: http://www.example.com",
                "Control health title only.",
                "Only a text",
            ]
        );

        tracker.set_control_health(BTreeMap::new());
        assert_eq!(tracker.strings(), ["zzz"]);
    }

    /// Go's `TestControlHealthNotifies` (`health/health_test.go:771-893`): a watcher hears of a
    /// change, and only of a change.
    #[tokio::test(start_paused = true)]
    async fn a_watcher_hears_when_the_control_messages_change() {
        let tracker = HealthTracker::with_clock(Arc::new(ManualClock::new()));
        let mut rx = tracker.watch();
        let with_url = |url| messages([("test", message("Title", "", Some((url, "Sign in"))))]);
        for (name, next, want) in [
            (
                "set",
                messages([("test", message("Title", "", None))]),
                true,
            ),
            (
                "no change",
                messages([("test", message("Title", "", None))]),
                false,
            ),
            (
                "details change",
                messages([("test", message("Updated title", "", None))]),
                true,
            ),
            ("action set", with_url("http://www.example.com/a/1"), true),
            (
                "action changes",
                with_url("http://www.example.com/a/2"),
                true,
            ),
            ("cleared", BTreeMap::new(), true),
        ] {
            tracker.set_control_health(next);
            let heard = tokio::time::timeout(Duration::from_secs(1), rx.changed()).await;
            assert_eq!(heard.is_ok(), want, "{name}");
        }
        assert!(rx.borrow().warnings.is_empty());
    }

    /// Go's `TestCurrentStateETagControlHealth` (`health/health_test.go:936-1040`), and the
    /// severities (`health/state.go:172-181`).
    #[test]
    fn each_detail_of_a_control_message_changes_its_etag() {
        let base = || {
            let mut msg = message("Title", "Text.", Some(("https://example.com/", "open")));
            msg.severity = "high".to_string();
            msg.impacts_connectivity = true;
            msg
        };
        let entry = |msg: DisplayMessage| {
            let tracker = HealthTracker::with_clock(Arc::new(ManualClock::new()));
            tracker.set_control_health(messages([("test", msg)]));
            tracker.current_state().warnings["control-health.test"].clone()
        };
        let first = entry(base());
        assert_eq!(first.severity, Severity::High);
        assert!(first.impacts_connectivity);
        assert_eq!(entry(base()).etag, first.etag);

        let changes: [fn(&mut DisplayMessage); 7] = [
            |m| m.severity = "low".to_string(),
            |m| m.title.push('!'),
            |m| m.text.push('!'),
            |m| m.impacts_connectivity = false,
            |m| m.primary_action = None,
            |m| m.primary_action.as_mut().unwrap().0.push('a'),
            |m| m.primary_action.as_mut().unwrap().1.push('a'),
        ];
        let mut etags = std::collections::BTreeSet::from([first.etag]);
        for change in changes {
            let mut msg = base();
            change(&mut msg);
            etags.insert(entry(msg).etag);
        }
        assert_eq!(etags.len(), 8);

        for (severity, want) in [
            ("low", Severity::Low),
            ("medium", Severity::Medium),
            ("", Severity::Medium),
            ("new", Severity::Medium),
        ] {
            let mut msg = base();
            msg.severity = severity.to_string();
            assert_eq!(entry(msg).severity, want, "{severity:?}");
        }
    }

    /// Go's `TestShowUpdateWarnable` table (`health/health_test.go:490-575`): whether each version
    /// raises a warning, which one, and its text.
    #[test]
    fn the_offered_version_raises_the_warning_go_raises() {
        let offer = |json: &str| serde_json::from_str::<ts_control::ClientVersion>(json).unwrap();
        let regular = offer(r#"{"LatestVersion": "1.110.0"}"#);
        let security = offer(r#"{"LatestVersion": "1.110.0", "UrgentSecurityUpdate": true}"#);
        let (update, urgent) = (codes::UPDATE_AVAILABLE, codes::SECURITY_UPDATE_AVAILABLE);
        for (name, apply, version, want) in [
            ("no version", false, None, None),
            (
                "running latest",
                false,
                Some(offer(r#"{"RunningLatest": true}"#)),
                None,
            ),
            ("no latest version", false, Some(offer("{}")), None),
            ("update", false, Some(regular.clone()), Some(update)),
            (
                "security update",
                false,
                Some(security.clone()),
                Some(urgent),
            ),
            ("update, auto-updates on", true, Some(regular.clone()), None),
            (
                "security, auto-updates on",
                true,
                Some(security.clone()),
                Some(urgent),
            ),
        ] {
            let tracker = HealthTracker::with_clock(Arc::new(ManualClock::new()));
            let cell = watch::Sender::new(version);
            tracker.attach_client_version(cell.subscribe(), watch::channel(true).1, apply);
            let raised: Vec<_> = tracker.current_state().warnings.into_keys().collect();
            assert_eq!(raised, Vec::from_iter(want), "{name}");
        }

        // One tracker through several versions: each replaces what the one before it raised.
        let tracker = HealthTracker::with_clock(Arc::new(ManualClock::new()));
        let cell = watch::Sender::new(Some(regular));
        let check = watch::Sender::new(true);
        tracker.attach_client_version(cell.subscribe(), check.subscribe(), false);
        assert_eq!(
            tracker.strings(),
            ["An update from version 1.106.0 to 1.110.0 is available."]
        );
        cell.send_replace(Some(security));
        assert_eq!(
            tracker.strings(),
            ["A security update from version 1.106.0 to 1.110.0 is available."]
        );
        // The preference decides while the node runs, in both directions.
        check.send_replace(false);
        assert!(tracker.strings().is_empty());
        check.send_replace(true);
        assert_eq!(tracker.strings().len(), 1);
        cell.send_replace(Some(offer(r#"{"RunningLatest": true}"#)));
        assert!(tracker.strings().is_empty());
    }

    /// Control compares the version the node reports with the latest one, so the warning must name
    /// that same version (Go `version.Short()` and `version.Long()`, one stamp).
    #[test]
    fn the_warning_names_the_version_the_node_reports_to_control() {
        let tracker = HealthTracker::with_clock(Arc::new(ManualClock::new()));
        let mut version = ts_control::ClientVersion::default();
        version.latest_version = "999.0.0".to_string();
        let cell = watch::Sender::new(Some(version));
        tracker.attach_client_version(cell.subscribe(), watch::channel(true).1, false);
        let reported = ts_control::HostInfoData::detect().ipn_version;
        let state = tracker.current_state();
        assert_eq!(
            state.warnings[codes::UPDATE_AVAILABLE]
                .args
                .get(ARG_CURRENT_VERSION),
            Some(&reported)
        );
    }

    #[test]
    fn a_warning_shows_a_short_clean_version() {
        for (latest_version, shown) in [
            (
                format!("1.110.0\n{}", "x".repeat(1 << 20)),
                "1.110.0".to_string() + &"x".repeat(56),
            ),
            (
                "1.110.0\r\n\u{1b}[31m\u{202e}".to_string(),
                "1.110.0[31m".to_string(),
            ),
            ("\n \t".to_string(), "unknown".to_string()),
        ] {
            let tracker = HealthTracker::with_clock(Arc::new(ManualClock::new()));
            let mut version = ts_control::ClientVersion::default();
            version.latest_version = latest_version;
            let cell = watch::Sender::new(Some(version));
            tracker.attach_client_version(cell.subscribe(), watch::channel(true).1, false);
            assert_eq!(
                tracker.strings(),
                [format!(
                    "An update from version 1.106.0 to {shown} is available."
                )]
            );
        }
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

    /// A link that goes down raises `network-status` after its 5 s grace and hides
    /// `not-in-map-poll`, which depends on it (Go `health/warnings.go:71-80,123-133`). A link that
    /// comes back clears it and reveals `not-in-map-poll` again.
    #[test]
    fn link_down_hides_not_in_map_poll() {
        let clock = Arc::new(ManualClock::new());
        let tracker = HealthTracker::with_clock(clock.clone());
        tracker.set_in_map_poll(true);
        tracker.set_in_map_poll(false);
        clock.advance(NOT_IN_MAP_POLL_TIME_TO_VISIBLE + Duration::from_secs(10));
        assert!(
            tracker
                .current_state()
                .warnings
                .contains_key(codes::NOT_IN_MAP_POLL)
        );

        tracker.set_any_interface_up(false);
        let state = tracker.current_state();
        assert!(!state.warnings.contains_key(codes::NOT_IN_MAP_POLL));
        assert!(
            !state.warnings.contains_key(codes::NETWORK_STATUS),
            "hidden for 5 s"
        );
        clock.advance(Duration::from_secs(5));
        let state = tracker.current_state();
        let entry = state
            .warnings
            .get(codes::NETWORK_STATUS)
            .expect("network-status visible after 5 s");
        assert_eq!(entry.title, "Network down");
        assert!(entry.impacts_connectivity);
        assert!(!state.warnings.contains_key(codes::NOT_IN_MAP_POLL));

        tracker.set_any_interface_up(true);
        let state = tracker.current_state();
        assert!(!state.warnings.contains_key(codes::NETWORK_STATUS));
        assert!(state.warnings.contains_key(codes::NOT_IN_MAP_POLL));
    }

    #[test]
    fn immediate_warnables_compose_without_hiding_each_other() {
        let clock = Arc::new(ManualClock::new());
        let tracker = HealthTracker::with_clock(clock);

        tracker.set_invalid_packet_filter(true);
        tracker.set_control_status_behind(true);
        tracker.set_dns_health(Some(&format!(
            "{DNS_SET_OS_CONFIG_FAILED_PREFIX}dns failed"
        )));

        let state = tracker.current_state();
        assert_eq!(state.warnings.len(), 4);
        assert_eq!(
            state.warnings[codes::INVALID_PACKET_FILTER].text,
            crate::packetfilter::INVALID_PACKET_FILTER_WARNING
        );
        assert_eq!(
            state.warnings[codes::CONTROL_STATUS_BEHIND].text,
            CONTROL_STATUS_BEHIND_TEXT
        );
        // One host-DNS failure raises both Go warnables (`net/dns/manager.go:241-246`,
        // `wgengine/userspace.go:947-948`): the legacy one carries the bare error.
        assert_eq!(state.warnings[codes::DNS].text, "dns failed");
        assert_eq!(state.warnings[codes::DNS].title, "");
        assert_eq!(
            state.warnings[codes::DNS].args.get(ARG_LEGACY_ERROR),
            Some(&"dns failed".to_string())
        );
        let os = &state.warnings[codes::DNS_SET_OS_CONFIG_FAILED];
        assert_eq!(
            os.text,
            "Tailscale failed to set the DNS configuration of your device: dns failed"
        );
        assert_eq!(os.title, "Failed to set system DNS configuration");
        assert_eq!(os.args.get(ARG_ERROR), Some(&"dns failed".to_string()));
        assert_eq!(
            os.depends_on,
            vec![
                codes::NETWORK_STATUS.to_string(),
                codes::WARMING_UP.to_string()
            ]
        );

        tracker.set_dns_health(None);
        let cleared = tracker.current_state();
        assert!(!cleared.warnings.contains_key(codes::DNS));
        assert!(
            !cleared
                .warnings
                .contains_key(codes::DNS_SET_OS_CONFIG_FAILED)
        );
    }

    #[test]
    fn a_relay_server_next_to_an_exit_node_is_a_warning() {
        let tracker = HealthTracker::with_clock(Arc::new(ManualClock::new()));
        let (relay, relay_rx) = watch::channel(false);
        let (exit, exit_rx) = watch::channel(None);
        tracker.attach_relay_and_exit_node(relay_rx, exit_rx);
        let selected: ts_control::ExitNodeSelector = "100.64.0.2".parse().unwrap();
        for (runs, node, warns) in [
            (false, None, false),
            (true, None, false),
            (true, Some(selected.clone()), true),
            (false, Some(selected.clone()), false),
            (true, Some(selected), true),
            (true, None, false),
        ] {
            relay.send_replace(runs);
            exit.send_replace(node);
            assert_eq!(
                tracker.is_unhealthy(codes::RELAY_SERVER_WITH_EXIT_NODE),
                warns
            );
            let texts = tracker.strings();
            assert_eq!(texts.len(), usize::from(warns), "{texts:?}");
            assert!(texts.iter().all(|t| t.contains("peer relay server")));
        }
    }

    /// A host-route apply failure raises Go's legacy `router` warnable with the bare error, once,
    /// next to the host-DNS ones, and clears when routes apply again (Go
    /// `health/health.go:167,182-194,564`, `wgengine/userspace.go:916-919`).
    #[test]
    fn router_health_cell_raises_and_clears_the_legacy_router_warnable() {
        let tracker = HealthTracker::with_clock(Arc::new(ManualClock::new()));
        let (dns_tx, dns_rx) = watch::channel(None);
        let (router_tx, router_rx) = watch::channel(None);
        tracker.attach_dns_health(dns_rx);
        tracker.attach_router_health(router_rx);
        assert!(tracker.strings().is_empty());

        publish_failure(&router_tx, Some("router failed".to_string()));
        let state = tracker.current_state();
        assert_eq!(state.warnings.len(), 1);
        let router = &state.warnings[codes::ROUTER];
        assert_eq!(router.text, "router failed");
        assert_eq!(router.title, "");
        assert_eq!(
            router.args.get(ARG_LEGACY_ERROR),
            Some(&"router failed".to_string())
        );
        assert_eq!(tracker.strings(), vec!["router failed".to_string()]);

        publish_failure(
            &dns_tx,
            Some(format!("{DNS_SET_OS_CONFIG_FAILED_PREFIX}dns failed")),
        );
        assert_eq!(
            tracker.strings(),
            vec![
                "dns failed".to_string(),
                format!("{DNS_SET_OS_CONFIG_FAILED_PREFIX}dns failed"),
                "router failed".to_string(),
            ]
        );

        router_tx.send_replace(None);
        let state = tracker.current_state();
        assert!(!state.warnings.contains_key(codes::ROUTER));
        assert_eq!(state.warnings.len(), 2);

        dns_tx.send_replace(None);
        assert!(tracker.strings().is_empty());
    }

    /// Byte-exact against Go v1.106.0: the JSON `encoding/json` writes for these two states and
    /// the ETag `UnhealthyState.withETag` computes (`health/state.go:57-76`), taken from a Go
    /// program that declares the same struct. Covers a fractional `BrokenSince` (Go trims the
    /// trailing zero), a whole-second one, `Args`, and the HTML escapes Go's encoder applies.
    #[test]
    fn unhealthy_state_json_and_etag_are_byte_exact_with_go() {
        let removed = UnhealthyState {
            warnable_code: codes::NODE_REMOVED.to_string(),
            severity: Severity::High,
            title: "Device removed".to_string(),
            text: "This device has been removed from the tailnet. Log in again to reconnect."
                .to_string(),
            broken_since: DateTime::from_timestamp(1_700_000_010, 120_000_000),
            args: Args::new(),
            depends_on: vec![
                codes::WANT_RUNNING_FALSE.to_string(),
                codes::WARMING_UP.to_string(),
            ],
            impacts_connectivity: true,
            primary_action: None,
            etag: String::new(),
        }
        .with_etag();
        assert_eq!(
            removed.etag,
            "08ab61aca958a1b6f46c2c7edfd35000449fa64dfe5956acfb637b49f77dbbba"
        );
        assert_eq!(
            serde_json::to_string(&removed).unwrap(),
            r#"{"WarnableCode":"node-removed","Severity":"high","Title":"Device removed","Text":"This device has been removed from the tailnet. Log in again to reconnect.","BrokenSince":"2023-11-14T22:13:30.12Z","DependsOn":["wantrunning-false","warming-up"],"ImpactsConnectivity":true,"ETag":"08ab61aca958a1b6f46c2c7edfd35000449fa64dfe5956acfb637b49f77dbbba"}"#
        );

        let dns = UnhealthyState {
            warnable_code: codes::DNS_SET_OS_CONFIG_FAILED.to_string(),
            severity: Severity::Medium,
            title: "Failed to set system DNS configuration".to_string(),
            text: format!("{DNS_SET_OS_CONFIG_FAILED_PREFIX}a<b & c>d"),
            broken_since: DateTime::from_timestamp(1_700_000_000, 0),
            args: Args::from([(ARG_ERROR.to_string(), "a<b & c>d".to_string())]),
            depends_on: vec![
                codes::NETWORK_STATUS.to_string(),
                codes::WARMING_UP.to_string(),
            ],
            impacts_connectivity: false,
            primary_action: None,
            etag: String::new(),
        }
        .with_etag();
        assert_eq!(
            dns.etag,
            "d494ad19c9dfd7215be5573e6606b8f1a4ed85c31e31deccda8cad35478e26f4"
        );
        let json = serde_json::to_string(&dns).unwrap();
        assert!(
            json.contains(r#""BrokenSince":"2023-11-14T22:13:20Z""#),
            "{json}"
        );
        let back: UnhealthyState = serde_json::from_str(&json).unwrap();
        assert_eq!(back, dns);
    }

    /// A rejected filter's `BrokenSince` is when the filter was rejected, not when health was next
    /// read, and the follower task records it without a read (Go sets the warnable at the filter
    /// update, `ipn/ipnlocal/local.go:3554-3559`).
    #[tokio::test]
    async fn followed_input_records_broken_since_at_the_change() {
        let clock = Arc::new(ManualClock::new());
        let tracker = HealthTracker::with_clock(clock.clone());
        let (tx, rx) = watch::channel(None);
        tracker.attach_invalid_filter(rx);
        let changed_at = clock.wall();

        publish_failure_at(&tx, Some("rejected".to_string()), &*clock);
        let mut seen = false;
        for _ in 0..100 {
            tokio::task::yield_now().await;
            let inner = tracker.inner.lock().unwrap();
            if inner.warnables.contains_key(codes::INVALID_PACKET_FILTER) {
                seen = true;
                break;
            }
        }
        assert!(seen, "the follower must record the change without a read");

        clock.advance(Duration::from_secs(60));
        let state = tracker.current_state();
        assert_eq!(
            state.warnings[codes::INVALID_PACKET_FILTER].broken_since,
            Some(changed_at)
        );
    }

    /// The warning about the traffic around the exit node comes and goes with its cell.
    #[test]
    fn a_bypassed_exit_node_is_a_warning_until_it_is_used_again() {
        let tracker = HealthTracker::new();
        let bypassed = watch::Sender::new(false);
        tracker.attach_exit_node_bypassed(bypassed.subscribe());
        assert!(!tracker.is_unhealthy(codes::EXIT_NODE_BYPASSED));
        bypassed.send_replace(true);
        let state = tracker.current_state();
        let warning = &state.warnings[codes::EXIT_NODE_BYPASSED];
        assert!(
            warning.text.contains("does not go through the exit node"),
            "{warning:?}"
        );
        bypassed.send_replace(false);
        assert!(!tracker.is_unhealthy(codes::EXIT_NODE_BYPASSED));
    }

    /// A failure that repeats keeps its start time, with its latest text. One that comes back after
    /// a recovery starts anew, also when nobody read the tracker while it was healthy (Go's
    /// producers set every state on the tracker itself, `health/health.go:402-469`).
    #[test]
    fn an_unseen_recovery_starts_a_new_failure_episode() {
        let clock = Arc::new(ManualClock::new());
        let tracker = HealthTracker::with_clock(clock.clone());
        let (filter_tx, filter_rx) = watch::channel(None);
        let (dns_tx, dns_rx) = watch::channel(None);
        let (router_tx, router_rx) = watch::channel(None);
        // No Tokio runtime here, so no follower: only the reads below see the cells.
        tracker.attach_invalid_filter(filter_rx);
        tracker.attach_dns_health(dns_rx);
        tracker.attach_router_health(router_rx);
        let publish = |error: Option<&str>| {
            for tx in [&filter_tx, &dns_tx, &router_tx] {
                publish_failure_at(tx, error.map(str::to_owned), &*clock);
            }
        };
        let expect = |since: DateTime<Utc>, text: &str| {
            let warnings = tracker.current_state().warnings;
            for code in [
                codes::INVALID_PACKET_FILTER,
                codes::DNS,
                codes::DNS_SET_OS_CONFIG_FAILED,
                codes::ROUTER,
            ] {
                assert_eq!(warnings[code].broken_since, Some(since), "{code} {text}");
            }
            assert_eq!(warnings[codes::DNS].text, text);
            assert_eq!(warnings[codes::ROUTER].text, text);
        };

        let first = clock.wall();
        publish(Some("first"));
        clock.advance(Duration::from_secs(60));
        expect(first, "first");
        publish(Some("again"));
        expect(first, "again");

        clock.advance(Duration::from_secs(60));
        publish(None);
        clock.advance(Duration::from_secs(60));
        let second = clock.wall();
        publish(Some("second"));
        clock.advance(Duration::from_secs(60));
        expect(second, "second");

        publish(None);
        assert!(tracker.current_state().warnings.is_empty());
    }

    /// End the live map poll as the control client does.
    fn end_map_poll(tx: &watch::Sender<MapPollState>, clock: &dyn HealthClock) {
        tx.send_replace(MapPollState {
            connected: false,
            ended: Some(clock.now()),
        });
    }

    /// A reconnect that nobody reads still ends the first disconnect: the grace and `BrokenSince`
    /// count from the second one (Go `health/health.go:722-735,1177-1182`).
    #[test]
    fn an_unseen_reconnect_restarts_the_map_poll_grace() {
        for read_in_grace in [true, false] {
            let clock = Arc::new(ManualClock::new());
            let tracker = HealthTracker::with_clock(clock.clone());
            let (tx, rx) = watch::channel(MapPollState::default());
            // No Tokio runtime here, so no follower: only the reads below see the cell.
            tracker.attach_connected(rx);

            tx.send_modify(|state| state.connected = true);
            end_map_poll(&tx, &*clock);
            clock.advance(Duration::from_secs(60));
            assert!(tracker.is_unhealthy(codes::NOT_IN_MAP_POLL));

            tx.send_modify(|state| state.connected = true);
            clock.advance(Duration::from_secs(60));
            let second = clock.wall();
            end_map_poll(&tx, &*clock);
            clock.advance(Duration::from_secs(5));
            if read_in_grace {
                assert!(
                    !tracker.is_unhealthy(codes::NOT_IN_MAP_POLL),
                    "the second disconnect gets its own grace"
                );
            }
            clock.advance(Duration::from_secs(9 * 60));
            assert_eq!(
                tracker.current_state().warnings[codes::NOT_IN_MAP_POLL].broken_since,
                Some(second + TimeDelta::seconds(10)),
                "read in grace: {read_in_grace}"
            );
        }
    }

    /// The map-poll state is followed: a connect and a disconnect with no health read between them
    /// still start the grace at the disconnect, and a reconnect clears the warning, again with no
    /// read. Before, the state was sampled only on reads, so the connect was missed and the warning
    /// counted from the first read after the disconnect.
    #[tokio::test]
    async fn followed_map_poll_starts_the_grace_at_the_disconnect() {
        async fn settle(tracker: &HealthTracker, done: impl Fn(&TrackerInner) -> bool) {
            for _ in 0..100 {
                tokio::task::yield_now().await;
                if done(&tracker.inner.lock().unwrap()) {
                    return;
                }
            }
            panic!("the follower must record the change without a read");
        }

        let clock = Arc::new(ManualClock::new());
        let tracker = HealthTracker::with_clock(clock.clone());
        let (tx, rx) = watch::channel(MapPollState::default());
        tracker.attach_connected(rx);

        tx.send_modify(|state| state.connected = true);
        settle(&tracker, |inner| inner.in_map_poll).await;
        clock.advance(Duration::from_secs(60));
        let disconnected_at = clock.wall();
        end_map_poll(&tx, &*clock);
        settle(&tracker, |inner| inner.last_map_poll_ended_at.is_some()).await;

        // The first read is a minute after the disconnect.
        clock.advance(Duration::from_secs(60));
        assert!(tracker.is_unhealthy(codes::NOT_IN_MAP_POLL));
        clock.advance(Duration::from_secs(8 * 60));
        let state = tracker.current_state();
        assert_eq!(
            state.warnings[codes::NOT_IN_MAP_POLL].broken_since,
            Some(disconnected_at + TimeDelta::seconds(10)),
            "the grace started at the disconnect, not at the first read"
        );

        tx.send_modify(|state| state.connected = true);
        settle(&tracker, |inner| {
            !inner.warnables.contains_key(codes::NOT_IN_MAP_POLL)
        })
        .await;
        assert!(tracker.current_state().warnings.is_empty());
    }

    /// A [`HealthClock`] on Tokio's clock, so a paused test runtime moves the tracker's time and
    /// the publisher's sleeps together.
    struct TokioClock;

    impl HealthClock for TokioClock {
        fn now(&self) -> Instant {
            tokio::time::Instant::now().into_std()
        }

        fn wall(&self) -> DateTime<Utc> {
            DateTime::from_timestamp(1_700_000_000, 0).expect("valid fixed timestamp")
        }
    }

    /// Wait for the next published state, failing the test if none comes within `within`.
    async fn next_state(
        rx: &mut watch::Receiver<HealthState>,
        within: Duration,
    ) -> Option<HealthState> {
        tokio::time::timeout(within, rx.changed())
            .await
            .ok()?
            .ok()?;
        Some(rx.borrow_and_update().clone())
    }

    /// A write is published at once, and so is the write that clears it (Go publishes each
    /// change, `health/health.go:441-445`).
    #[tokio::test(start_paused = true)]
    async fn watch_publishes_writes() {
        let tracker = HealthTracker::with_clock(Arc::new(TokioClock));
        let mut rx = tracker.watch();
        assert!(rx.borrow().warnings.is_empty());

        tracker.set_node_removed(true);
        let state = next_state(&mut rx, Duration::from_millis(1))
            .await
            .expect("the write is published");
        assert!(state.warnings.contains_key(codes::NODE_REMOVED));

        tracker.set_node_removed(false);
        let state = next_state(&mut rx, Duration::from_millis(1))
            .await
            .expect("the clearing write is published");
        assert!(state.warnings.is_empty());
    }

    /// `not-in-map-poll` turns visible 10 s + 8 min after the map poll ends with no write at all,
    /// and the watcher sees it then and not before (Go's timer, `health/health.go:446-456`).
    #[tokio::test(start_paused = true)]
    async fn watch_publishes_timer_only_visibility() {
        let tracker = HealthTracker::with_clock(Arc::new(TokioClock));
        tracker.set_in_map_poll(true);
        let mut rx = tracker.watch();
        tracker.set_in_map_poll(false);

        let visible_after = NOT_IN_MAP_POLL_GRACE + NOT_IN_MAP_POLL_TIME_TO_VISIBLE;
        let early = visible_after - Duration::from_secs(1);
        assert!(
            next_state(&mut rx, early).await.is_none(),
            "nothing is visible inside the grace and the visibility delay"
        );

        let state = next_state(&mut rx, Duration::from_secs(2))
            .await
            .expect("the timer-only transition is published");
        assert!(state.warnings.contains_key(codes::NOT_IN_MAP_POLL));
        assert!(rx.borrow().warnings.contains_key(codes::NOT_IN_MAP_POLL));
    }

    /// A hidden warnable is published when its own `TimeToVisible` ends, not at the next resample:
    /// 7 s is off the 5 s resample grid, so only the armed deadline can deliver it in time.
    #[tokio::test(start_paused = true)]
    async fn watch_publishes_at_the_visibility_deadline() {
        static SLOW: Warnable = Warnable {
            code: "test-slow",
            title: "slow",
            severity: Severity::Low,
            text: |_| "slow".to_string(),
            depends_on: &[],
            impacts_connectivity: false,
            time_to_visible: Duration::from_secs(7),
        };
        let tracker = HealthTracker::with_clock(Arc::new(TokioClock));
        let mut rx = tracker.watch();
        let start = tokio::time::Instant::now();
        tracker.set_unhealthy(&SLOW, Args::new());

        let state = next_state(&mut rx, Duration::from_secs(60))
            .await
            .expect("the warnable turns visible");
        assert!(state.warnings.contains_key("test-slow"));
        assert_eq!(
            start.elapsed(),
            Duration::from_secs(7),
            "published at the deadline, not at a resample"
        );
    }

    /// A state that does not change is not sent again, and a watch made after every receiver
    /// dropped starts a fresh publisher.
    #[tokio::test(start_paused = true)]
    async fn watch_sends_only_changes_and_restarts() {
        let tracker = HealthTracker::with_clock(Arc::new(TokioClock));
        let mut rx = tracker.watch();
        tracker.set_healthy(&NODE_REMOVED);
        assert!(
            next_state(&mut rx, WATCH_RESAMPLE_INTERVAL * 3)
                .await
                .is_none(),
            "an unchanged state is not sent"
        );
        drop(rx);
        tokio::task::yield_now().await;

        let mut rx = tracker.watch();
        tracker.set_node_removed(true);
        let state = next_state(&mut rx, Duration::from_millis(1))
            .await
            .expect("a new watch publishes");
        assert!(state.warnings.contains_key(codes::NODE_REMOVED));
    }

    /// A watch made between the last receiver going and the publisher ending keeps the publisher:
    /// it looks for receivers again under the lock before it ends.
    #[tokio::test(start_paused = true)]
    async fn publisher_with_a_new_receiver_does_not_retire() {
        let tracker = HealthTracker::with_clock(Arc::new(TokioClock));
        let (tx, rx) = watch::channel(tracker.current_state());
        *tracker.publisher.tx.lock().unwrap() = Some(tx.clone());
        let publishing = Publishing {
            publisher: Arc::clone(&tracker.publisher),
            tx,
        };
        let revived = tracker.watch();
        drop(rx);
        assert!(!publishing.retire(), "the new receiver still needs it");
        assert!(tracker.publisher.tx.lock().unwrap().is_some());

        drop(revived);
        assert!(publishing.retire());
        assert!(tracker.publisher.tx.lock().unwrap().is_none());
    }

    /// When the first subscriber's runtime shuts down, its receivers see the channel close, and a
    /// watch from another runtime publishes again.
    #[test]
    fn watch_survives_the_first_runtime() {
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        };
        let tracker = HealthTracker::with_clock(Arc::new(SystemClock));
        let first = runtime();
        let mut old = first.block_on(async { tracker.watch() });
        let handle = first.handle().clone();
        drop(first);

        runtime().block_on(async {
            tokio::time::timeout(WATCH_RESAMPLE_INTERVAL, old.changed())
                .await
                .expect("the old channel reports an end")
                .expect_err("the old channel closed");
            let mut rx = tracker.watch();
            tracker.set_node_removed(true);
            let state = next_state(&mut rx, WATCH_RESAMPLE_INTERVAL * 2)
                .await
                .expect("the new watch publishes");
            assert!(state.warnings.contains_key(codes::NODE_REMOVED));
        });

        // A watch on a runtime that has already shut down returns, with a closed channel.
        let _entered = handle.enter();
        assert!(tracker.watch().has_changed().is_err());
    }

    /// Outside a Tokio runtime the receiver holds the state at the call.
    #[test]
    fn watch_without_runtime_holds_the_snapshot() {
        let tracker = HealthTracker::with_clock(Arc::new(ManualClock::new()));
        tracker.set_node_removed(true);
        let rx = tracker.watch();
        assert!(rx.borrow().warnings.contains_key(codes::NODE_REMOVED));
    }

    /// Wall-clock addition at `DateTime::<Utc>::MAX_UTC` must not panic when the 10-second
    /// `not-in-map-poll` grace elapses.
    #[test]
    fn grace_deadline_wall_clock_max_utc_does_not_panic() {
        struct MaxUtcClock {
            mono: std::sync::Mutex<Instant>,
        }
        impl HealthClock for MaxUtcClock {
            fn now(&self) -> Instant {
                *self.mono.lock().unwrap()
            }
            fn wall(&self) -> DateTime<Utc> {
                DateTime::<Utc>::MAX_UTC
            }
        }
        let clock = Arc::new(MaxUtcClock {
            mono: std::sync::Mutex::new(Instant::now()),
        });
        let tracker = HealthTracker::with_clock(clock.clone());
        tracker.set_in_map_poll(true);
        tracker.set_in_map_poll(false);
        *clock.mono.lock().unwrap() += NOT_IN_MAP_POLL_GRACE + Duration::from_secs(1);
        let _state = tracker.current_state();
        assert!(tracker.is_unhealthy(codes::NOT_IN_MAP_POLL));
    }

    /// A 10-warning acyclic dependency chain `W0 -> W1 -> ... -> W9` must suppress `W0` (not flip
    /// parity at depth 8), and a cycle `C1 <-> C2` must terminate without recursing forever.
    #[test]
    fn deep_acyclic_dependency_chain_suppresses_root_and_cycle_terminates() {
        static W9: Warnable = Warnable {
            code: "test-chain-9",
            severity: Severity::Low,
            title: "9",
            text: |_| "9".to_string(),
            depends_on: &[],
            impacts_connectivity: false,
            time_to_visible: Duration::ZERO,
        };
        static W8: Warnable = Warnable {
            code: "test-chain-8",
            depends_on: &["test-chain-9"],
            ..W9
        };
        static W7: Warnable = Warnable {
            code: "test-chain-7",
            depends_on: &["test-chain-8"],
            ..W9
        };
        static W6: Warnable = Warnable {
            code: "test-chain-6",
            depends_on: &["test-chain-7"],
            ..W9
        };
        static W5: Warnable = Warnable {
            code: "test-chain-5",
            depends_on: &["test-chain-6"],
            ..W9
        };
        static W4: Warnable = Warnable {
            code: "test-chain-4",
            depends_on: &["test-chain-5"],
            ..W9
        };
        static W3: Warnable = Warnable {
            code: "test-chain-3",
            depends_on: &["test-chain-4"],
            ..W9
        };
        static W2: Warnable = Warnable {
            code: "test-chain-2",
            depends_on: &["test-chain-3"],
            ..W9
        };
        static W1: Warnable = Warnable {
            code: "test-chain-1",
            depends_on: &["test-chain-2"],
            ..W9
        };
        static W0: Warnable = Warnable {
            code: "test-chain-0",
            depends_on: &["test-chain-1"],
            ..W9
        };

        let tracker = HealthTracker::new();
        for w in [&W0, &W1, &W2, &W3, &W4, &W5, &W6, &W7, &W8, &W9] {
            tracker.set_unhealthy(w, Args::new());
        }
        let state = tracker.current_state();
        assert!(
            !state.warnings.contains_key("test-chain-0"),
            "W0 has 9 hops to W9 (odd depth) so it must be suppressed"
        );
        assert!(state.warnings.contains_key("test-chain-9"));

        // Cycle termination check.
        static C1: Warnable = Warnable {
            code: "test-cycle-1",
            depends_on: &["test-cycle-2"],
            ..W9
        };
        static C2: Warnable = Warnable {
            code: "test-cycle-2",
            depends_on: &["test-cycle-1"],
            ..W9
        };
        let cycle_tracker = HealthTracker::new();
        cycle_tracker.set_unhealthy(&C1, Args::new());
        cycle_tracker.set_unhealthy(&C2, Args::new());
        drop(cycle_tracker.current_state());
    }

    /// A `Warnable::text` formatter that calls back into the same `HealthTracker` must not
    /// deadlock (the tracker lock is released before formatting).
    #[test]
    fn formatter_reentering_tracker_does_not_deadlock() {
        use std::sync::OnceLock;
        static REENTRANT_TRACKER: OnceLock<HealthTracker> = OnceLock::new();
        static REENTRANT: Warnable = Warnable {
            code: "test-reentrant",
            severity: Severity::Low,
            title: "reentrant",
            text: |_| {
                let t = REENTRANT_TRACKER.get().unwrap();
                format!("unhealthy={}", t.is_unhealthy("test-reentrant"))
            },
            depends_on: &[],
            impacts_connectivity: false,
            time_to_visible: Duration::ZERO,
        };
        let tracker = HealthTracker::new();
        drop(REENTRANT_TRACKER.set(tracker.clone()));
        tracker.set_unhealthy(&REENTRANT, Args::new());

        let (tx, rx) = std::sync::mpsc::channel();
        let t = tracker.clone();
        std::thread::spawn(move || {
            let state = t.current_state();
            drop(tx.send(state.warnings["test-reentrant"].text.clone()));
        });
        let text = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("current_state deadlocked when formatter called is_unhealthy");
        assert_eq!(text, "unhealthy=true");
    }
}

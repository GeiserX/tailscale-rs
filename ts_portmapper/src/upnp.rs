//! UPnP-IGD (Internet Gateway Device) discovery, device description parsing, and SOAP port
//! mapping.
//!
//! Ported from Go Tailscale v1.106.0 `net/portmapper/upnp.go`, `net/portmapper/legacy_upnp.go`,
//! and the SSDP probe logic in `net/portmapper/portmapper.go`.
//!
//! All network I/O goes through [`PxpTransport`] (implemented only by `GatewayCap` in production
//! and `TestCap` in tests), so this module contains no sockets, no HTTP client crate, and no
//! arbitrary-destination networking.

use std::{
    cmp::Ordering,
    fmt,
    net::{Ipv4Addr, SocketAddrV4},
    num::{NonZeroU16, NonZeroU32},
    time::Duration,
};

use tokio::time::Instant;

use crate::{
    cap::{CapError, PxpTransport, SendEvidence},
    is_plausible_external,
};

/// Standard SSDP UDP discovery port (Go `net/portmapper/portmapper.go:1239`).
pub const UPNP_PORT: u16 = 1900;

/// SSDP IPv4 multicast address (Go `net/portmapper/portmapper.go:924`).
pub const SSDP_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);

/// Timeout for fetching the UPnP root device XML over the LAN (Go `net/portmapper/upnp.go:279`).
pub const ROOT_DESC_TIMEOUT: Duration = Duration::from_secs(3);

/// Overall budget for a UPnP mapping or delete SOAP exchange.
pub const SOAP_TIMEOUT: Duration = Duration::from_secs(3);

/// Maximum HTTP response body accepted from a LAN UPnP device (256 KiB).
pub const MAX_HTTP_BODY: usize = 256 * 1024;

/// Maximum number of SSDP discovery responses collected per probe
/// (Go `net/portmapper/portmapper.go:1091`).
pub const MAX_DISCO_RESPONSES: usize = 10;

/// Window to keep collecting additional UPnP SSDP replies after the first reply arrives
/// (Go `net/portmapper/portmapper.go:1068`).
pub const SSDP_COLLECT_WINDOW: Duration = Duration::from_millis(50);

/// UPnP UDP protocol string; must be uppercase (Go `net/portmapper/upnp.go:101`).
const UPNP_PROTOCOL_UDP: &str = "UDP";

/// Human-readable label sent in `NewPortMappingDescription` (Go `net/portmapper/upnp.go:164`).
const TS_PORT_MAPPING_DESC: &str = "tailscale-portmap";

/// SSDP `ssdp:all` M-SEARCH discovery packet (Go `net/portmapper/portmapper.go:1243-1247`).
pub const SSDP_ALL_PACKET: &[u8] = b"M-SEARCH * HTTP/1.1\r\n\
HOST: 239.255.255.250:1900\r\n\
ST: ssdp:all\r\n\
MAN: \"ssdp:discover\"\r\n\
MX: 2\r\n\r\n";

/// SSDP `InternetGatewayDevice:1` M-SEARCH discovery packet
/// (Go `net/portmapper/portmapper.go:1252-1256`).
pub const SSDP_IGD_PACKET: &[u8] = b"M-SEARCH * HTTP/1.1\r\n\
HOST: 239.255.255.250:1900\r\n\
ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
MAN: \"ssdp:discover\"\r\n\
MX: 2\r\n\r\n";

const URN_WAN_IP_2: &str = "urn:schemas-upnp-org:service:WANIPConnection:2";
const URN_WAN_IP_1: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
const URN_WAN_PPP_1: &str = "urn:schemas-upnp-org:service:WANPPPConnection:1";
const URN_LEGACY_WAN_PPP_1: &str = "urn:dslforum-org:service:WANPPPConnection:1";
const URN_LEGACY_WAN_IP_1: &str = "urn:dslforum-org:service:WANIPConnection:1";

/// UPnP SOAP error code for Invalid Args (Go `net/portmapper/upnp.go:678`).
const UPNP_ERR_INVALID_ARGS: i32 = 402;
/// UPnP SOAP error code for SpecifiedArrayIndexInvalid (IGD spec §2.2.15).
const UPNP_ERR_INVALID_INDEX: i32 = 713;
/// UPnP SOAP error code for NoSuchEntryInArray (IGD spec §2.2.16, §2.2.19).
const UPNP_ERR_NO_SUCH_ENTRY: i32 = 714;
/// UPnP SOAP error code for OnlyPermanentLeasesSupported (Go `net/portmapper/upnp.go:679`).
const UPNP_ERR_ONLY_PERMANENT_LEASES: i32 = 725;

/// Maximum `GetGenericPortMappingEntry` entries scanned when locating an unconfirmed
/// `AddAnyPortMapping` rule on `WANIPConnection:2`.
pub(crate) const MAX_GENERIC_ENTRIES: u32 = 64;

/// A parsed SSDP discovery response (Go `net/portmapper/upnp.go:760-767`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoResponse {
    /// The `LOCATION` header URL.
    pub location: String,
    /// The `SERVER` header value (e.g. `MiniUPnPd/2.2.1`).
    pub server: String,
    /// The `USN` header value (contains the device URN such as `InternetGatewayDevice:2`).
    pub usn: String,
}

/// Supported UPnP IGD service types in preference order (Go `net/portmapper/upnp.go:310-340`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServiceKind {
    /// `urn:schemas-upnp-org:service:WANIPConnection:2` (supports `AddAnyPortMapping`).
    WanIp2,
    /// `urn:schemas-upnp-org:service:WANIPConnection:1`.
    WanIp1,
    /// `urn:schemas-upnp-org:service:WANPPPConnection:1`.
    WanPpp1,
    /// `urn:dslforum-org:service:WANPPPConnection:1` (legacy TR-064).
    LegacyWanPpp1,
    /// `urn:dslforum-org:service:WANIPConnection:1` (legacy TR-064).
    LegacyWanIp1,
}

impl ServiceKind {
    /// The UPnP service type URN sent in `SOAPAction` and XML namespace.
    pub const fn urn(self) -> &'static str {
        match self {
            Self::WanIp2 => URN_WAN_IP_2,
            Self::WanIp1 => URN_WAN_IP_1,
            Self::WanPpp1 => URN_WAN_PPP_1,
            Self::LegacyWanPpp1 => URN_LEGACY_WAN_PPP_1,
            Self::LegacyWanIp1 => URN_LEGACY_WAN_IP_1,
        }
    }

    fn from_urn(urn: &str) -> Option<Self> {
        match urn.trim() {
            URN_WAN_IP_2 => Some(Self::WanIp2),
            URN_WAN_IP_1 => Some(Self::WanIp1),
            URN_WAN_PPP_1 => Some(Self::WanPpp1),
            URN_LEGACY_WAN_PPP_1 => Some(Self::LegacyWanPpp1),
            URN_LEGACY_WAN_IP_1 => Some(Self::LegacyWanIp1),
            _ => None,
        }
    }
}

impl fmt::Display for ServiceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WanIp2 => "WANIPConnection2",
            Self::WanIp1 => "WANIPConnection1",
            Self::WanPpp1 => "WANPPPConnection1",
            Self::LegacyWanPpp1 => "legacyWANPPPConnection1",
            Self::LegacyWanIp1 => "legacyWANIPConnection1",
        })
    }
}

/// A resolved UPnP service control endpoint on the gateway.
///
/// The host is always the validated gateway IPv4 address; only the TCP port and HTTP path are
/// carried here so no caller can redirect traffic off-gateway.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ServiceEndpoint {
    /// Service type (determines URN and whether `AddAnyPortMapping` is used).
    pub kind: ServiceKind,
    /// TCP port on the gateway.
    pub port: u16,
    /// Request path on the gateway (starts with `/`).
    pub control_path: String,
}

/// A parsed UPnP root device description (Go `goupnp.RootDevice` subset).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootDevice {
    /// Root device friendly name, for diagnostics.
    pub friendly_name: String,
    /// Root device manufacturer, for diagnostics.
    pub manufacturer: String,
    /// The location port + path used to fetch this root device.
    pub location: LocationUrl,
    /// Supported WAN connection services in Go preference order.
    pub services: Vec<ServiceEndpoint>,
}

/// A parsed UPnP `LOCATION` URL pinned to the gateway's IPv4 address.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LocationUrl {
    /// TCP port on the gateway.
    pub port: u16,
    /// Request target path (and optional query), always starting with `/`.
    pub path: String,
}

/// A SOAP fault carrying a `<UPnPError>` detail (Go `net/portmapper/upnp.go:740-758`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoapFault {
    /// Numeric `<errorCode>`.
    pub code: i32,
    /// `<errorDescription>`, if present.
    pub description: String,
}

/// Errors from UPnP discovery, XML parsing, or SOAP actions.
#[derive(Debug, thiserror::Error)]
pub enum UpnpError {
    /// Underlying LAN capability / transport error.
    #[error("{0}")]
    Cap(#[from] CapError),
    /// Malformed SSDP discovery response.
    #[error("malformed SSDP response: {0}")]
    BadDisco(&'static str),
    /// Invalid or unsupported UPnP `LOCATION` URL.
    #[error("invalid UPnP location URL: {0}")]
    BadLocation(String),
    /// Malformed HTTP response from the gateway.
    #[error("malformed UPnP HTTP response: {0}")]
    BadHttp(String),
    /// Non-2xx HTTP status without a parsed UPnP SOAP fault.
    #[error("UPnP HTTP status {status}")]
    HttpStatus {
        /// HTTP status code.
        status: u16,
    },
    /// SOAP fault with a `<UPnPError>` code.
    #[error("UPnP SOAP error {code}: {description}")]
    SoapFault {
        /// UPnP `<errorCode>`.
        code: i32,
        /// UPnP `<errorDescription>`.
        description: String,
    },
    /// Root device XML contained no supported WANIP/WANPPP service.
    #[error("no supported UPnP services")]
    NoSupportedServices,
    /// External IP address was missing, unparseable, or implausible (e.g. `0.0.0.0`, `127.0.0.1`).
    #[error("invalid UPnP external IP: {0}")]
    BadExternalIp(String),
    /// `AddAnyPortMapping` returned port 0 or a missing `NewReservedPort`.
    #[error("invalid UPnP reserved port: {0}")]
    BadReservedPort(String),
}

/// Whether an SSDP UDP datagram advertises an Internet Gateway Device
/// (Go `net/portmapper/portmapper.go:1101,1107`).
pub fn is_igd_response(body: &[u8]) -> bool {
    body.windows(b":InternetGatewayDevice:".len())
        .any(|w| w == b":InternetGatewayDevice:")
}

/// Parse an SSDP HTTP-over-UDP discovery response (Go `net/portmapper/upnp.go:770-780`).
pub fn parse_disco_response(body: &[u8]) -> Result<DiscoResponse, UpnpError> {
    let text = std::str::from_utf8(body).map_err(|_| UpnpError::BadDisco("not valid UTF-8"))?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or(UpnpError::BadDisco("empty response"))?;
    if !status_line.starts_with("HTTP/1.") {
        return Err(UpnpError::BadDisco("missing HTTP/1.x status line"));
    }
    let mut r = DiscoResponse::default();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("location") {
            r.location = value.to_owned();
        } else if name.eq_ignore_ascii_case("server") {
            r.server = value.to_owned();
        } else if name.eq_ignore_ascii_case("usn") {
            r.usn = value.to_owned();
        }
    }
    Ok(r)
}

/// Sort and deduplicate SSDP discovery responses in Go's deterministic order
/// (Go `net/portmapper/upnp.go:705-735`):
///
/// 1. Sort by `USN` descending (so `InternetGatewayDevice:2` precedes `InternetGatewayDevice:1`),
///    then `Location` ascending, then `Server` ascending.
/// 2. Compact adjacent entries that share the same `(Location, Server)`, keeping the first
///    (highest USN).
pub fn process_disco_responses(metas: &mut Vec<DiscoResponse>) {
    metas.sort_by(|a, b| {
        b.usn
            .cmp(&a.usn)
            .then_with(|| a.location.cmp(&b.location))
            .then_with(|| a.server.cmp(&b.server))
    });
    metas.dedup_by(|b, a| a.location == b.location && a.server == b.server);
}

/// `url` without its `http://` scheme, in any case. The URL comes from the network, so it can hold
/// any UTF-8.
fn strip_http_scheme(url: &str) -> Option<&str> {
    let (scheme, rest) = url.split_at_checked("http://".len())?;
    scheme.eq_ignore_ascii_case("http://").then_some(rest)
}

/// Parse an HTTP `LOCATION` URL and validate its host/port (Go `net/portmapper/upnp.go:258-272`).
///
/// Only plain `http://` URLs with a literal IPv4 `host:port` authority are accepted (no DNS
/// lookup, no TLS). If the literal IPv4 differs from `gw`, it is repointed at `gw` as Go does
/// for floating gateway IPs (tailscale/tailscale#5502).
pub fn parse_location_for_gateway(location: &str, gw: Ipv4Addr) -> Result<LocationUrl, UpnpError> {
    let rest = strip_http_scheme(location)
        .ok_or_else(|| UpnpError::BadLocation(format!("non-http location {location:?}")))?;

    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    let addr: SocketAddrV4 = authority
        .parse()
        .map_err(|_| UpnpError::BadLocation(format!("unexpected host {authority:?}")))?;
    if addr.port() == 0 {
        return Err(UpnpError::BadLocation("port 0".to_owned()));
    }
    if *addr.ip() != gw {
        tracing::debug!(
            location = %location,
            gateway = %gw,
            "portmapper: UPnP location IP differs from gateway; repointing at gateway"
        );
    }

    let path = sanitize_http_path(path_part)?;
    Ok(LocationUrl {
        port: addr.port(),
        path,
    })
}

fn sanitize_http_path(path: &str) -> Result<String, UpnpError> {
    if path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(UpnpError::BadLocation(
            "control characters in path".to_owned(),
        ));
    }
    if path.starts_with('/') {
        Ok(path.to_owned())
    } else {
        Ok(format!("/{path}"))
    }
}

/// Resolve a `<controlURL>` relative to `base` (either `<URLBase>` or the `LOCATION` URL).
fn resolve_control_url(control_url: &str, base: &LocationUrl) -> Result<(u16, String), UpnpError> {
    let trimmed = control_url.trim();
    if trimmed.is_empty() {
        return Err(UpnpError::BadLocation("empty controlURL".to_owned()));
    }
    if let Some(rest) = strip_http_scheme(trimmed) {
        let (authority, path_part) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let port = if let Ok(addr) = authority.parse::<SocketAddrV4>() {
            if addr.port() == 0 {
                return Err(UpnpError::BadLocation("controlURL port 0".to_owned()));
            }
            addr.port()
        } else if authority.parse::<Ipv4Addr>().is_ok() {
            80
        } else {
            return Err(UpnpError::BadLocation(format!(
                "unexpected controlURL host {authority:?}"
            )));
        };
        return Ok((port, sanitize_http_path(path_part)?));
    }
    if trimmed.starts_with('/') {
        return Ok((base.port, sanitize_http_path(trimmed)?));
    }
    // Relative path: resolve against directory of base.path.
    let dir = match base.path.rfind('/') {
        Some(idx) => &base.path[..=idx],
        None => "/",
    };
    let joined = format!("{dir}{trimmed}");
    Ok((base.port, sanitize_http_path(&joined)?))
}

/// Parse a UPnP root device XML document into a [`RootDevice`] with supported services ordered
/// per Go `net/portmapper/upnp.go:313-340`.
pub fn parse_root_device(xml: &str, location: &LocationUrl) -> Result<RootDevice, UpnpError> {
    let mut url_base = location.clone();
    if let Some(raw_base) = extract_tag_text(xml, "URLBase")
        && !raw_base.trim().is_empty()
        && let Ok(parsed) = parse_location_port_and_path(raw_base.trim())
    {
        url_base = parsed;
    }

    // Extract top-level friendlyName and manufacturer from the first <device>.
    let friendly_name = extract_tag_text(xml, "friendlyName").unwrap_or_default();
    let manufacturer = extract_tag_text(xml, "manufacturer").unwrap_or_default();

    // Collect every <service>...</service> block anywhere in the device tree.
    let mut buckets: [Vec<ServiceEndpoint>; 5] = Default::default();
    for block in iter_element_blocks(xml, "service") {
        let Some(svc_type) = extract_tag_text(block, "serviceType") else {
            continue;
        };
        let Some(kind) = ServiceKind::from_urn(&svc_type) else {
            continue;
        };
        let Some(ctrl) = extract_tag_text(block, "controlURL") else {
            continue;
        };
        let Ok((port, control_path)) = resolve_control_url(&ctrl, &url_base) else {
            continue;
        };
        let idx = match kind {
            ServiceKind::WanIp2 => 0,
            ServiceKind::WanIp1 => 1,
            ServiceKind::WanPpp1 => 2,
            ServiceKind::LegacyWanPpp1 => 3,
            ServiceKind::LegacyWanIp1 => 4,
        };
        buckets[idx].push(ServiceEndpoint {
            kind,
            port,
            control_path,
        });
    }

    let mut services = Vec::new();
    for bucket in buckets {
        services.extend(bucket);
    }

    Ok(RootDevice {
        friendly_name,
        manufacturer,
        location: location.clone(),
        services,
    })
}

fn parse_location_port_and_path(url: &str) -> Result<LocationUrl, UpnpError> {
    let rest = strip_http_scheme(url)
        .ok_or_else(|| UpnpError::BadLocation(format!("non-http URLBase {url:?}")))?;
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let port = if let Ok(addr) = authority.parse::<SocketAddrV4>() {
        if addr.port() == 0 {
            return Err(UpnpError::BadLocation("URLBase port 0".to_owned()));
        }
        addr.port()
    } else if authority.parse::<Ipv4Addr>().is_ok() {
        80
    } else {
        return Err(UpnpError::BadLocation(format!(
            "unexpected URLBase host {authority:?}"
        )));
    };
    Ok(LocationUrl {
        port,
        path: sanitize_http_path(path_part)?,
    })
}

// -----------------------------------------------------------------------------------------------
// Minimal, bounded HTTP/1.1 codec (LAN-only, no external crate)

/// Build an HTTP/1.1 `GET` request for a UPnP root device description.
pub fn build_get_request(gw: Ipv4Addr, port: u16, path: &str) -> Vec<u8> {
    format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {gw}:{port}\r\n\
         User-Agent: tailscale-rs/upnp\r\n\
         Connection: close\r\n\r\n"
    )
    .into_bytes()
}

/// Build an HTTP/1.1 `POST` SOAP request.
pub fn build_soap_request(
    gw: Ipv4Addr,
    service: &ServiceEndpoint,
    action: &str,
    body: &str,
) -> Vec<u8> {
    let mut out = format!(
        "POST {} HTTP/1.1\r\n\
         Host: {gw}:{}\r\n\
         User-Agent: tailscale-rs/upnp\r\n\
         Content-Type: text/xml; charset=\"utf-8\"\r\n\
         SOAPAction: \"{}#{action}\"\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        service.control_path,
        service.port,
        service.kind.urn(),
        body.len(),
    )
    .into_bytes();
    out.extend_from_slice(body.as_bytes());
    out
}

/// A parsed HTTP/1.1 response from a LAN UPnP device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code (e.g. 200, 500).
    pub status: u16,
    /// Decoded response body bytes.
    pub body: Vec<u8>,
}

/// Parse an HTTP/1.1 response (supports `Content-Length`, `Transfer-Encoding: chunked`, and
/// close-delimited bodies).
pub fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, UpnpError> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| UpnpError::BadHttp("missing header terminator".to_owned()))?;
    let header_bytes = &raw[..header_end];
    let body_raw = &raw[header_end + 4..];

    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| UpnpError::BadHttp("non-UTF-8 headers".to_owned()))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| UpnpError::BadHttp("empty status line".to_owned()))?;
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| UpnpError::BadHttp("missing HTTP version".to_owned()))?;
    if !version.starts_with("HTTP/1.") {
        return Err(UpnpError::BadHttp(format!(
            "unsupported HTTP version {version:?}"
        )));
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| UpnpError::BadHttp("invalid status code".to_owned()))?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            content_length = value.parse().ok();
        }
    }

    let body = if chunked {
        decode_chunked(body_raw)?
    } else if let Some(len) = content_length {
        if len > MAX_HTTP_BODY {
            return Err(UpnpError::BadHttp("response exceeds size limit".to_owned()));
        }
        body_raw
            .get(..len)
            .ok_or_else(|| UpnpError::BadHttp("truncated body".to_owned()))?
            .to_vec()
    } else {
        if body_raw.len() > MAX_HTTP_BODY {
            return Err(UpnpError::BadHttp("response exceeds size limit".to_owned()));
        }
        body_raw.to_vec()
    };

    Ok(HttpResponse { status, body })
}

fn decode_chunked(mut input: &[u8]) -> Result<Vec<u8>, UpnpError> {
    let mut out = Vec::new();
    loop {
        let line_end = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| UpnpError::BadHttp("truncated chunk size".to_owned()))?;
        let size_line = std::str::from_utf8(&input[..line_end])
            .map_err(|_| UpnpError::BadHttp("invalid chunk size".to_owned()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| UpnpError::BadHttp(format!("bad chunk size {size_hex:?}")))?;
        input = &input[line_end + 2..];
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > MAX_HTTP_BODY {
            return Err(UpnpError::BadHttp("chunked body exceeds limit".to_owned()));
        }
        if input.len() < size + 2 {
            return Err(UpnpError::BadHttp("truncated chunk data".to_owned()));
        }
        out.extend_from_slice(&input[..size]);
        if &input[size..size + 2] != b"\r\n" {
            return Err(UpnpError::BadHttp("missing chunk CRLF".to_owned()));
        }
        input = &input[size + 2..];
    }
    Ok(out)
}

// -----------------------------------------------------------------------------------------------
// SOAP XML builders and parsers

fn soap_envelope(service_urn: &str, action: &str, args_xml: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body>\
         <u:{action} xmlns:u=\"{service_urn}\">{args_xml}</u:{action}>\
         </s:Body>\
         </s:Envelope>"
    )
}

/// Build the SOAP body for `GetStatusInfo`.
pub fn soap_get_status_info(service_urn: &str) -> String {
    soap_envelope(service_urn, "GetStatusInfo", "")
}

/// Build the SOAP body for `GetExternalIPAddress`.
pub fn soap_get_external_ip_address(service_urn: &str) -> String {
    soap_envelope(service_urn, "GetExternalIPAddress", "")
}

/// Build the SOAP body for `AddPortMapping` or `AddAnyPortMapping`.
pub fn soap_add_port_mapping(
    service_urn: &str,
    action: &str,
    external_port: u16,
    internal_port: NonZeroU16,
    internal_client: Ipv4Addr,
    lease_secs: u32,
) -> String {
    let args = format!(
        "<NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{external_port}</NewExternalPort>\
         <NewProtocol>{UPNP_PROTOCOL_UDP}</NewProtocol>\
         <NewInternalPort>{}</NewInternalPort>\
         <NewInternalClient>{internal_client}</NewInternalClient>\
         <NewEnabled>1</NewEnabled>\
         <NewPortMappingDescription>{TS_PORT_MAPPING_DESC}</NewPortMappingDescription>\
         <NewLeaseDuration>{lease_secs}</NewLeaseDuration>",
        internal_port.get(),
    );
    soap_envelope(service_urn, action, &args)
}

/// Build the SOAP body for `DeletePortMapping` (Go `net/portmapper/upnp.go:114`).
pub fn soap_delete_port_mapping(service_urn: &str, external_port: NonZeroU16) -> String {
    let args = format!(
        "<NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{}</NewExternalPort>\
         <NewProtocol>{UPNP_PROTOCOL_UDP}</NewProtocol>",
        external_port.get(),
    );
    soap_envelope(service_urn, "DeletePortMapping", &args)
}

/// Build the SOAP body for `GetSpecificPortMappingEntry` (IGD spec §2.2.16).
pub(crate) fn soap_get_specific_port_mapping_entry(
    service_urn: &str,
    external_port: NonZeroU16,
) -> String {
    let args = format!(
        "<NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{}</NewExternalPort>\
         <NewProtocol>{UPNP_PROTOCOL_UDP}</NewProtocol>",
        external_port.get(),
    );
    soap_envelope(service_urn, "GetSpecificPortMappingEntry", &args)
}

/// Build the SOAP body for `GetGenericPortMappingEntry` (IGD spec §2.2.15).
pub(crate) fn soap_get_generic_port_mapping_entry(service_urn: &str, index: u32) -> String {
    let args = format!("<NewPortMappingIndex>{index}</NewPortMappingIndex>");
    soap_envelope(service_urn, "GetGenericPortMappingEntry", &args)
}

/// A port-mapping entry returned by `GetSpecificPortMappingEntry` or `GetGenericPortMappingEntry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PortMappingEntry {
    /// Remote host filter; empty string means wildcard (any remote host).
    pub(crate) remote_host: String,
    /// Mapped external port (present in `GetGenericPortMappingEntryResponse`; `None` in
    /// `GetSpecificPortMappingEntryResponse`).
    pub(crate) external_port: Option<NonZeroU16>,
    /// Mapped protocol (present in `GetGenericPortMappingEntryResponse`; `None` in
    /// `GetSpecificPortMappingEntryResponse`).
    pub(crate) protocol: Option<String>,
    /// Internal LAN port.
    pub(crate) internal_port: u16,
    /// Internal LAN IPv4 address, if present and non-empty in the XML.
    pub(crate) internal_client: Option<String>,
    /// Human-readable description, if `<NewPortMappingDescription>` was present in the XML.
    pub(crate) description: Option<String>,
}

impl PortMappingEntry {
    /// Whether the router returned enough fields (`NewInternalClient` and
    /// `NewPortMappingDescription`) to decide ownership. An incomplete response is inconclusive
    /// and must neither delete nor retire the target.
    pub(crate) fn is_complete(&self) -> bool {
        self.internal_client
            .as_deref()
            .is_some_and(|s| !s.is_empty())
            && self.description.is_some()
    }

    /// Whether this router entry matches a UDP mapping created by this client for
    /// `(internal_client, internal_port)`.
    pub(crate) fn is_ours(&self, internal_client: Ipv4Addr, internal_port: NonZeroU16) -> bool {
        let proto_ok = self
            .protocol
            .as_deref()
            .is_none_or(|p| p.eq_ignore_ascii_case(UPNP_PROTOCOL_UDP));
        let remote_ok = self.remote_host.is_empty();
        let client_ok = self
            .internal_client
            .as_deref()
            .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
            .is_some_and(|ip| ip == internal_client);
        let desc_ok = self
            .description
            .as_deref()
            .is_some_and(|d| d.trim() == TS_PORT_MAPPING_DESC);
        proto_ok && remote_ok && client_ok && self.internal_port == internal_port.get() && desc_ok
    }

    /// Whether this row of the whole table is ours. Unlike the answer to a question about one UDP
    /// port, a row must name its protocol: without it, the rule can be a TCP rule.
    fn row_is_ours(&self, internal_client: Ipv4Addr, internal_port: NonZeroU16) -> bool {
        self.protocol.is_some() && self.is_ours(internal_client, internal_port)
    }

    /// Whether this row could be ours: [`Self::row_is_ours`], with each field that is missing, and
    /// a protocol that is neither UDP nor TCP, taken as a match. A row with a field that proves
    /// another owner is never ours, whatever else it lacks.
    fn may_be_ours(&self, internal_client: Ipv4Addr, internal_port: NonZeroU16) -> bool {
        let filled = Self {
            protocol: self
                .protocol
                .clone()
                .filter(|p| p.eq_ignore_ascii_case("TCP")),
            internal_client: self
                .internal_client
                .clone()
                .or_else(|| Some(internal_client.to_string())),
            description: self
                .description
                .clone()
                .or_else(|| Some(TS_PORT_MAPPING_DESC.to_owned())),
            ..self.clone()
        };
        filled.is_ours(internal_client, internal_port)
    }
}

/// Parse a `GetSpecificPortMappingEntryResponse` or `GetGenericPortMappingEntryResponse`.
pub(crate) fn parse_port_mapping_entry(xml: &str) -> Result<PortMappingEntry, UpnpError> {
    if let Some(f) = parse_soap_fault(xml) {
        return Err(UpnpError::SoapFault {
            code: f.code,
            description: f.description,
        });
    }
    let internal_port_raw = extract_tag_text(xml, "NewInternalPort")
        .ok_or_else(|| UpnpError::BadHttp("missing NewInternalPort".to_owned()))?;
    let internal_port: u16 = internal_port_raw
        .trim()
        .parse()
        .map_err(|_| UpnpError::BadHttp("invalid NewInternalPort".to_owned()))?;
    let external_port = extract_tag_text(xml, "NewExternalPort")
        .and_then(|s| s.trim().parse::<u16>().ok())
        .and_then(NonZeroU16::new);
    let protocol = extract_tag_text(xml, "NewProtocol").map(|s| s.trim().to_owned());
    let remote_host = extract_tag_text(xml, "NewRemoteHost")
        .unwrap_or_default()
        .trim()
        .to_owned();
    let internal_client = extract_tag_text(xml, "NewInternalClient")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let description = extract_tag_text(xml, "NewPortMappingDescription");
    Ok(PortMappingEntry {
        remote_host,
        external_port,
        protocol,
        internal_port,
        internal_client,
        description,
    })
}

/// Parse a SOAP Fault `<UPnPError>` if present in `xml` (Go `net/portmapper/upnp.go:740-758`).
pub fn parse_soap_fault(xml: &str) -> Option<SoapFault> {
    let fault_block = iter_element_blocks(xml, "Fault").next()?;
    let upnp_err = iter_element_blocks(fault_block, "UPnPError").next()?;
    let code: i32 = extract_tag_text(upnp_err, "errorCode")?
        .trim()
        .parse()
        .ok()?;
    let description = extract_tag_text(upnp_err, "errorDescription").unwrap_or_default();
    Some(SoapFault { code, description })
}

/// Parse `GetStatusInfoResponse` and report whether the service is connected
/// (Go `net/portmapper/upnp.go:437-443`).
pub fn parse_status_info_connected(xml: &str) -> Result<bool, UpnpError> {
    if let Some(f) = parse_soap_fault(xml) {
        return Err(UpnpError::SoapFault {
            code: f.code,
            description: f.description,
        });
    }
    let status = extract_tag_text(xml, "NewConnectionStatus").unwrap_or_default();
    let status = status.trim();
    Ok(status == "Connected" || status == "Up")
}

/// Parse `GetExternalIPAddressResponse` and validate the IPv4 address
/// (Go `net/portmapper/upnp.go:630-653`).
pub fn parse_external_ip_response(xml: &str) -> Result<Ipv4Addr, UpnpError> {
    if let Some(f) = parse_soap_fault(xml) {
        return Err(UpnpError::SoapFault {
            code: f.code,
            description: f.description,
        });
    }
    let raw = extract_tag_text(xml, "NewExternalIPAddress")
        .ok_or_else(|| UpnpError::BadExternalIp("missing NewExternalIPAddress".to_owned()))?;
    let trimmed = raw.trim();
    let ip: Ipv4Addr = trimmed
        .parse()
        .map_err(|_| UpnpError::BadExternalIp(trimmed.to_owned()))?;
    if !is_plausible_external(ip) {
        return Err(UpnpError::BadExternalIp(ip.to_string()));
    }
    Ok(ip)
}

/// Parse `AddAnyPortMappingResponse` for `<NewReservedPort>`.
pub fn parse_add_any_port_response(xml: &str) -> Result<NonZeroU16, UpnpError> {
    if let Some(f) = parse_soap_fault(xml) {
        return Err(UpnpError::SoapFault {
            code: f.code,
            description: f.description,
        });
    }
    let raw = extract_tag_text(xml, "NewReservedPort")
        .ok_or_else(|| UpnpError::BadReservedPort("missing NewReservedPort".to_owned()))?;
    let port: u16 = raw
        .trim()
        .parse()
        .map_err(|_| UpnpError::BadReservedPort(raw.trim().to_owned()))?;
    NonZeroU16::new(port).ok_or_else(|| UpnpError::BadReservedPort("0".to_owned()))
}

// -----------------------------------------------------------------------------------------------
// Lightweight, bounded XML tag scanner (handles namespaces, attributes, comments, CDATA, entities)

/// Return the local name of an XML tag (stripping any `prefix:` namespace).
fn local_name(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, local)| local)
}

/// Yield the inner slice of every `<[ns:]tag ...>...</[ns:]tag>` element in `xml` matching
/// `target_local` (non-overlapping, handles nested tags of the same local name).
fn iter_element_blocks<'a>(xml: &'a str, target_local: &'a str) -> impl Iterator<Item = &'a str> {
    ElementBlockIter {
        xml,
        pos: 0,
        target_local,
    }
}

struct ElementBlockIter<'a> {
    xml: &'a str,
    pos: usize,
    target_local: &'a str,
}

impl<'a> Iterator for ElementBlockIter<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        let bytes = self.xml.as_bytes();
        while self.pos < bytes.len() {
            let rel_lt = self.xml[self.pos..].find('<')?;
            let start = self.pos + rel_lt;
            let rest = &self.xml[start..];

            if rest.starts_with("<!--") {
                if let Some(end) = rest.find("-->") {
                    self.pos = start + end + 3;
                    continue;
                }
                self.pos = bytes.len();
                return None;
            }
            if rest.starts_with("<![CDATA[") {
                if let Some(end) = rest.find("]]>") {
                    self.pos = start + end + 3;
                    continue;
                }
                self.pos = bytes.len();
                return None;
            }
            if rest.starts_with("<?") {
                if let Some(end) = rest.find("?>") {
                    self.pos = start + end + 2;
                    continue;
                }
                self.pos = bytes.len();
                return None;
            }
            let Some(gt_rel) = rest.find('>') else {
                self.pos = bytes.len();
                return None;
            };
            let tag_inner = &rest[1..gt_rel];
            let after_open = start + gt_rel + 1;

            if tag_inner.starts_with('/') || tag_inner.starts_with('!') {
                self.pos = after_open;
                continue;
            }
            let self_closing = tag_inner.trim_end().ends_with('/');
            let tag_name = tag_inner
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .next()
                .unwrap_or("");
            if local_name(tag_name) != self.target_local {
                self.pos = after_open;
                continue;
            }
            if self_closing {
                self.pos = after_open;
                return Some("");
            }

            // Find matching closing tag, tracking nesting of same local name.
            let mut depth = 1usize;
            let mut cursor = after_open;
            while cursor < bytes.len() {
                let Some(next_lt) = self.xml[cursor..].find('<') else {
                    self.pos = bytes.len();
                    return None;
                };
                let t_start = cursor + next_lt;
                let t_rest = &self.xml[t_start..];
                if t_rest.starts_with("<!--") {
                    if let Some(end) = t_rest.find("-->") {
                        cursor = t_start + end + 3;
                        continue;
                    }
                    break;
                }
                if t_rest.starts_with("<![CDATA[") {
                    if let Some(end) = t_rest.find("]]>") {
                        cursor = t_start + end + 3;
                        continue;
                    }
                    break;
                }
                let Some(t_gt) = t_rest.find('>') else {
                    break;
                };
                let t_inner = &t_rest[1..t_gt];
                let t_after = t_start + t_gt + 1;
                if let Some(close_name) = t_inner.strip_prefix('/') {
                    let cname = close_name.trim();
                    if local_name(cname) == self.target_local {
                        depth -= 1;
                        if depth == 0 {
                            self.pos = t_after;
                            return Some(&self.xml[after_open..t_start]);
                        }
                    }
                } else if !t_inner.starts_with('!')
                    && !t_inner.starts_with('?')
                    && !t_inner.trim_end().ends_with('/')
                {
                    let oname = t_inner
                        .split(|c: char| c.is_ascii_whitespace() || c == '/')
                        .next()
                        .unwrap_or("");
                    if local_name(oname) == self.target_local {
                        depth += 1;
                    }
                }
                cursor = t_after;
            }
            self.pos = bytes.len();
            return None;
        }
        None
    }
}

/// Extract and unescape the text content of the first `<[ns:]tag>...</[ns:]tag>` element.
fn extract_tag_text(xml: &str, target_local: &str) -> Option<String> {
    let inner = iter_element_blocks(xml, target_local).next()?;
    Some(element_text(inner))
}

/// The character data of an element's content: CDATA sections taken literally, comments left out,
/// entities decoded in the rest.
fn element_text(mut content: &str) -> String {
    const CDATA: &str = "<![CDATA[";
    const COMMENT: &str = "<!--";
    let mut out = String::with_capacity(content.len());
    // Each byte is scanned once: both openers start with `<!`.
    let mut from = 0;
    while let Some(found) = content[from..].find("<!") {
        let at = from + found;
        let section = &content[at..];
        let (open, close) = if section.starts_with(CDATA) {
            (CDATA, "]]>")
        } else if section.starts_with(COMMENT) {
            (COMMENT, "-->")
        } else {
            from = at + "<!".len();
            continue;
        };
        out.push_str(&unescape_xml(&content[..at]));
        let body = &section[open.len()..];
        // `iter_element_blocks` found the closing tag after this section, so it does end.
        let (text, rest) = body.split_once(close).unwrap_or((body, ""));
        if open == CDATA {
            out.push_str(text);
        }
        content = rest;
        from = 0;
    }
    out.push_str(&unescape_xml(content));
    out
}

fn unescape_xml(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            let entity = &after[..semi];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

// -----------------------------------------------------------------------------------------------
// High-level UPnP operations over `PxpTransport`

/// Pick an external port `>= 1024` (Go `net/portmapper/upnp.go:202-204`).
///
/// Wildcard port 0 and privileged ports `< 1024` are never requested.
pub fn pick_external_port(prev_port: u16) -> u16 {
    if prev_port >= 1024 {
        return prev_port;
    }
    let mut b = [0u8; 2];
    let r = if getrandom::fill(&mut b).is_ok() {
        u16::from_le_bytes(b)
    } else {
        41641
    };
    let span = u32::from(u16::MAX - 1024) + 1;
    1024 + (u32::from(r) % span) as u16
}

/// Fetch and parse a UPnP root device description from the gateway
/// (Go `net/portmapper/upnp.go:246-288`).
pub async fn fetch_root_device<T: PxpTransport>(
    t: &T,
    meta: &DiscoResponse,
    deadline: Instant,
) -> Result<RootDevice, UpnpError> {
    if meta.location.is_empty() {
        return Err(UpnpError::BadLocation("empty location".to_owned()));
    }
    let loc = parse_location_for_gateway(&meta.location, t.gateway().gw)?;
    let req = build_get_request(t.gateway().gw, loc.port, &loc.path);
    let raw = t.gateway_http(loc.port, &req, deadline, None).await?;
    let resp = parse_http_response(&raw)?;
    if !(200..300).contains(&resp.status) {
        return Err(UpnpError::HttpStatus {
            status: resp.status,
        });
    }
    let xml = String::from_utf8_lossy(&resp.body);
    parse_root_device(&xml, &loc)
}

async fn soap_call<T: PxpTransport>(
    t: &T,
    service: &ServiceEndpoint,
    action: &str,
    body: &str,
    deadline: Instant,
    evidence: Option<&SendEvidence>,
) -> Result<String, UpnpError> {
    let req = build_soap_request(t.gateway().gw, service, action, body);
    let raw = t
        .gateway_http(service.port, &req, deadline, evidence)
        .await?;
    let resp = parse_http_response(&raw)?;
    let xml = String::from_utf8_lossy(&resp.body).into_owned();
    if let Some(fault) = parse_soap_fault(&xml) {
        return Err(UpnpError::SoapFault {
            code: fault.code,
            description: fault.description,
        });
    }
    if !(200..300).contains(&resp.status) {
        return Err(UpnpError::HttpStatus {
            status: resp.status,
        });
    }
    Ok(xml)
}

/// Select the best WAN connection service from `root` (Go `net/portmapper/upnp.go:298-433`).
///
/// Preference order when multiple services exist:
/// 1. Connected (`Connected` or `Up`) + public (non-private) external IP
/// 2. Connected + private external IP
/// 3. Connected (no external IP)
/// 4. First service in preference order (`WANIPConnection:2` > `WANIPConnection:1` >
///    `WANPPPConnection:1` > legacy TR-064)
///
/// Returns the chosen service and its external IP if it was already queried during selection.
pub async fn select_best_service<T: PxpTransport>(
    t: &T,
    root: &RootDevice,
    deadline: Instant,
) -> Result<(ServiceEndpoint, Option<Ipv4Addr>), UpnpError> {
    if root.services.is_empty() {
        return Err(UpnpError::NoSupportedServices);
    }
    if root.services.len() == 1 {
        let svc = root.services[0].clone();
        tracing::debug!(
            kind = %svc.kind,
            friendly_name = %root.friendly_name,
            manufacturer = %root.manufacturer,
            method = "single",
            "portmapper: selected UPnP service"
        );
        return Ok((svc, None));
    }

    let mut connected = vec![false; root.services.len()];
    let mut external_ips: Vec<Option<Ipv4Addr>> = vec![None; root.services.len()];

    for (i, svc) in root.services.iter().enumerate() {
        let status_body = soap_get_status_info(svc.kind.urn());
        let is_up = match soap_call(t, svc, "GetStatusInfo", &status_body, deadline, None).await {
            Ok(xml) => parse_status_info_connected(&xml).unwrap_or(false),
            Err(_) => false,
        };
        connected[i] = is_up;
        if !is_up {
            continue;
        }
        let ip_body = soap_get_external_ip_address(svc.kind.urn());
        let Ok(xml) = soap_call(t, svc, "GetExternalIPAddress", &ip_body, deadline, None).await
        else {
            continue;
        };
        let Ok(ip) = parse_external_ip_response(&xml) else {
            continue;
        };
        external_ips[i] = Some(ip);
        if !ip.is_private() {
            tracing::debug!(
                kind = %svc.kind,
                friendly_name = %root.friendly_name,
                manufacturer = %root.manufacturer,
                method = "ext-public",
                "portmapper: selected UPnP service"
            );
            return Ok((svc.clone(), Some(ip)));
        }
    }

    // Fallback: try=0 up + private external IP; try=1 up only (Go upnp.go:411-427).
    for tier in 0..=1 {
        for (i, svc) in root.services.iter().enumerate() {
            if !connected[i] {
                continue;
            }
            if let Some(ip) = external_ips[i] {
                tracing::debug!(
                    kind = %svc.kind,
                    method = "ext-private",
                    "portmapper: selected UPnP service"
                );
                return Ok((svc.clone(), Some(ip)));
            } else if tier == 1 {
                tracing::debug!(
                    kind = %svc.kind,
                    method = "up",
                    "portmapper: selected UPnP service"
                );
                return Ok((svc.clone(), None));
            }
        }
    }

    let svc = root.services[0].clone();
    tracing::debug!(
        kind = %svc.kind,
        method = "none",
        "portmapper: selected UPnP service"
    );
    Ok((svc, None))
}

async fn add_any_port_mapping<T: PxpTransport>(
    t: &T,
    service: &ServiceEndpoint,
    external_port: NonZeroU16,
    internal_port: NonZeroU16,
    lease_secs: u32,
    deadline: Instant,
    evidence: Option<&SendEvidence>,
) -> Result<NonZeroU16, UpnpError> {
    let internal_client = t.gateway().self_ip;
    if service.kind == ServiceKind::WanIp2 {
        let body = soap_add_port_mapping(
            service.kind.urn(),
            "AddAnyPortMapping",
            external_port.get(),
            internal_port,
            internal_client,
            lease_secs,
        );
        let xml = soap_call(t, service, "AddAnyPortMapping", &body, deadline, evidence).await?;
        parse_add_any_port_response(&xml)
    } else {
        let body = soap_add_port_mapping(
            service.kind.urn(),
            "AddPortMapping",
            external_port.get(),
            internal_port,
            internal_client,
            lease_secs,
        );
        let _xml = soap_call(t, service, "AddPortMapping", &body, deadline, evidence).await?;
        Ok(external_port)
    }
}

/// Outcome of a successful UPnP port mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpnpMapped {
    /// External IPv4 address and mapped UDP port.
    pub external: SocketAddrV4,
    /// The service endpoint that owns the mapping (used for `DeletePortMapping`).
    pub service: ServiceEndpoint,
    /// The root device description (cached for renewals).
    pub root: RootDevice,
    /// Whether the router only accepted a permanent lease (`NewLeaseDuration = 0`).
    pub permanent: bool,
}

/// Outcome of a single device attempt: distinguishes pre-create or definitive SOAP refusals
/// from ambiguous create failures where the router may have installed a rule.
pub(crate) enum MapDeviceError {
    Definitive(UpnpError),
    Ambiguous(UpnpError),
}

/// Attempt to create or renew a UPnP UDP port mapping using `root`
/// (Go `net/portmapper/upnp.go:597-697`).
///
/// Validates the external IP before calling `AddPortMapping` so routers that only support
/// permanent leases (e.g. MikroTik) never leak a rule when the external IP is unusable.
/// Retries with lease duration 0 (permanent) on UPnP SOAP error 402 or 725.
pub async fn map_with_device<T: PxpTransport>(
    t: &T,
    root: &RootDevice,
    internal_port: NonZeroU16,
    prev_port: u16,
    lifetime: NonZeroU32,
    deadline: Instant,
    evidence: Option<&SendEvidence>,
) -> Result<UpnpMapped, UpnpError> {
    match map_with_device_tracked(
        t,
        root,
        internal_port,
        prev_port,
        lifetime,
        deadline,
        evidence,
        &mut |_, _, _| {},
        &mut |_, _| {},
    )
    .await
    {
        Ok((mapped, _)) => Ok(mapped),
        Err(MapDeviceError::Definitive(e) | MapDeviceError::Ambiguous(e)) => Err(e),
    }
}

/// Internal tracked variant of [`map_with_device`] that notifies `on_attempt` before each
/// `AddPortMapping`/`AddAnyPortMapping` send and `on_refused` when a create is definitively
/// refused by a SOAP fault.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn map_with_device_tracked<T: PxpTransport>(
    t: &T,
    root: &RootDevice,
    internal_port: NonZeroU16,
    prev_port: u16,
    lifetime: NonZeroU32,
    deadline: Instant,
    evidence: Option<&SendEvidence>,
    on_attempt: &mut (dyn FnMut(&ServiceEndpoint, NonZeroU16, bool) + Send),
    on_refused: &mut (dyn FnMut(&ServiceEndpoint, NonZeroU16) + Send),
) -> Result<(UpnpMapped, NonZeroU16), MapDeviceError> {
    let (service, maybe_ip) = select_best_service(t, root, deadline)
        .await
        .map_err(MapDeviceError::Definitive)?;

    let external_ip = match maybe_ip {
        Some(ip) => ip,
        None => {
            let body = soap_get_external_ip_address(service.kind.urn());
            let xml = soap_call(t, &service, "GetExternalIPAddress", &body, deadline, None)
                .await
                .map_err(MapDeviceError::Definitive)?;
            parse_external_ip_response(&xml).map_err(MapDeviceError::Definitive)?
        }
    };

    let req_port = NonZeroU16::new(pick_external_port(prev_port))
        .ok_or_else(|| MapDeviceError::Definitive(UpnpError::BadReservedPort("0".to_owned())))?;

    on_attempt(&service, req_port, false);
    let res = add_any_port_mapping(
        t,
        &service,
        req_port,
        internal_port,
        lifetime.get(),
        deadline,
        evidence,
    )
    .await;

    let (mapped_port, permanent) = match res {
        Ok(port) => (port, false),
        Err(UpnpError::SoapFault {
            code: code @ (UPNP_ERR_INVALID_ARGS | UPNP_ERR_ONLY_PERMANENT_LEASES),
            ..
        }) => {
            tracing::debug!(
                code,
                "portmapper: UPnP rejected timed lease; retrying with permanent lease (0)"
            );
            on_attempt(&service, req_port, true);
            match add_any_port_mapping(t, &service, req_port, internal_port, 0, deadline, evidence)
                .await
            {
                Ok(port) => (port, true),
                Err(e @ UpnpError::SoapFault { .. }) => {
                    on_refused(&service, req_port);
                    return Err(MapDeviceError::Definitive(e));
                }
                Err(e) => return Err(MapDeviceError::Ambiguous(e)),
            }
        }
        Err(e @ UpnpError::SoapFault { .. }) => {
            on_refused(&service, req_port);
            return Err(MapDeviceError::Definitive(e));
        }
        Err(e) => return Err(MapDeviceError::Ambiguous(e)),
    };

    Ok((
        UpnpMapped {
            external: SocketAddrV4::new(external_ip, mapped_port.get()),
            service,
            root: root.clone(),
            permanent,
        },
        req_port,
    ))
}

/// Delete a UPnP UDP port mapping via SOAP `DeletePortMapping`
/// (Go `net/portmapper/upnp.go:113-115`).
///
/// SOAP error 714 (`NoSuchEntryInArray`) is treated as success because the rule is already absent.
pub async fn delete_mapping<T: PxpTransport>(
    t: &T,
    service: &ServiceEndpoint,
    external_port: NonZeroU16,
    deadline: Instant,
) -> Result<(), UpnpError> {
    let body = soap_delete_port_mapping(service.kind.urn(), external_port);
    match soap_call(t, service, "DeletePortMapping", &body, deadline, None).await {
        Ok(_)
        | Err(UpnpError::SoapFault {
            code: UPNP_ERR_NO_SUCH_ENTRY,
            ..
        }) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Verify via `GetSpecificPortMappingEntry` that `external_port` still belongs to this client
/// before sending `DeletePortMapping`. Used for any non-current confirmed target and for each row of
/// a table scan, so a rule of another device that took the port before this check is not deleted.
/// Returns whether the rule was ours and is deleted.
pub(crate) async fn verify_and_delete_specific<T: PxpTransport>(
    t: &T,
    service: &ServiceEndpoint,
    external_port: NonZeroU16,
    internal_port: NonZeroU16,
    deadline: Instant,
) -> Result<bool, UpnpError> {
    let self_ip = t.gateway().self_ip;
    let body = soap_get_specific_port_mapping_entry(service.kind.urn(), external_port);
    match soap_call(
        t,
        service,
        "GetSpecificPortMappingEntry",
        &body,
        deadline,
        None,
    )
    .await
    {
        Ok(xml) => {
            let entry = parse_port_mapping_entry(&xml)?;
            if !entry.is_complete() {
                return Err(UpnpError::BadHttp(
                    "incomplete GetSpecificPortMappingEntry response".to_owned(),
                ));
            }
            if entry.is_ours(self_ip, internal_port) {
                delete_mapping(t, service, external_port, deadline).await?;
                Ok(true)
            } else {
                Ok(false)
            }
        }
        Err(UpnpError::SoapFault {
            code: UPNP_ERR_NO_SUCH_ENTRY,
            ..
        }) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Outcome of verifying and deleting an unconfirmed UPnP mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifyOutcome {
    /// One or more matching rules of ours were found and deleted, and on V2 the whole table was
    /// read.
    Deleted,
    /// The router reported no matching rule of ours exists (714 on V1, or clean end-of-table 713
    /// on V2 with no malformed rows). Callers require a second `Absent` after
    /// `UNCONFIRMED_RECHECK_DELAY` before retiring in case the router installed the rule late.
    Absent,
}

/// Prove that an unconfirmed UPnP mapping (whose create reply was lost) belongs to this client
/// before deleting it.
///
/// Never deletes a rule owned by another device, and skips any port in `skip_ports` (confirmed
/// targets still held on `service`). For `WANIPConnection:2` (`AddAnyPortMapping`), performs a
/// bounded `GetGenericPortMappingEntry` scan (at most [`MAX_GENERIC_ENTRIES`] entries within
/// `deadline`), skipping malformed rows and collecting every exact match of ours not in
/// `skip_ports` before deleting them. A row without a readable protocol is not deleted, as it can be
/// a TCP rule. Such a row, one that could not be read, a table longer than the bound, or one that
/// changed or could not be checked before the delete, may hide another rule of ours: what was found
/// is deleted, but the result is then an error, so the caller keeps the target and scans again.
pub(crate) async fn verify_and_delete_unconfirmed<T: PxpTransport>(
    t: &T,
    service: &ServiceEndpoint,
    requested_port: NonZeroU16,
    internal_port: NonZeroU16,
    skip_ports: &[NonZeroU16],
    deadline: Instant,
) -> Result<VerifyOutcome, UpnpError> {
    let self_ip = t.gateway().self_ip;
    let mut deleted = false;

    if !skip_ports.contains(&requested_port) {
        let spec_body = soap_get_specific_port_mapping_entry(service.kind.urn(), requested_port);
        match soap_call(
            t,
            service,
            "GetSpecificPortMappingEntry",
            &spec_body,
            deadline,
            None,
        )
        .await
        {
            Ok(xml) => {
                let entry = parse_port_mapping_entry(&xml)?;
                if !entry.is_complete() {
                    return Err(UpnpError::BadHttp(
                        "incomplete GetSpecificPortMappingEntry response".to_owned(),
                    ));
                }
                if entry.is_ours(self_ip, internal_port) {
                    delete_mapping(t, service, requested_port, deadline).await?;
                    deleted = true;
                }
                // On V2 the rule here can be from an earlier create, and the router can have put
                // the lost one at another port: read the whole table before the target goes.
                if service.kind != ServiceKind::WanIp2 {
                    return Ok(if deleted {
                        VerifyOutcome::Deleted
                    } else {
                        VerifyOutcome::Absent
                    });
                }
            }
            Err(UpnpError::SoapFault {
                code: UPNP_ERR_NO_SUCH_ENTRY,
                ..
            }) => {
                if service.kind != ServiceKind::WanIp2 {
                    return Ok(VerifyOutcome::Absent);
                }
            }
            Err(e) => return Err(e),
        }
    } else if service.kind != ServiceKind::WanIp2 {
        // V1 only ever asked for `requested_port`, which is already held as a confirmed target.
        return Ok(VerifyOutcome::Absent);
    }

    // WANIPConnection:2 (AddAnyPortMapping): scan GetGenericPortMappingEntry to locate every
    // router-chosen external port belonging to this client, skipping confirmed ports and
    // malformed rows.
    let mut to_delete: Vec<NonZeroU16> = Vec::new();
    let mut saw_malformed = false;
    let mut reached_end = false;
    for index in 0..MAX_GENERIC_ENTRIES {
        if Instant::now() >= deadline {
            return Err(UpnpError::Cap(CapError::io(
                "recv",
                &std::io::Error::from(std::io::ErrorKind::TimedOut),
            )));
        }
        let gen_body = soap_get_generic_port_mapping_entry(service.kind.urn(), index);
        match soap_call(
            t,
            service,
            "GetGenericPortMappingEntry",
            &gen_body,
            deadline,
            None,
        )
        .await
        {
            Ok(xml) => match parse_port_mapping_entry(&xml) {
                Ok(entry) => match entry.external_port {
                    Some(ext_port) if entry.row_is_ours(self_ip, internal_port) => {
                        if !skip_ports.contains(&ext_port) && !to_delete.contains(&ext_port) {
                            to_delete.push(ext_port);
                        }
                    }
                    _ => saw_malformed |= entry.may_be_ours(self_ip, internal_port),
                },
                Err(_) => {
                    saw_malformed = true;
                }
            },
            Err(UpnpError::SoapFault {
                code: UPNP_ERR_INVALID_INDEX,
                ..
            }) => {
                reached_end = true;
                break;
            }
            Err(e) => return Err(e),
        }
    }

    let outcome = if deleted || !to_delete.is_empty() {
        VerifyOutcome::Deleted
    } else {
        VerifyOutcome::Absent
    };
    // The row is from the scan. The router can have given its port to another device since then. If
    // the port is not ours any more, the table has changed, so it must be read again.
    let mut changed = false;
    // One port that cannot be checked does not keep the others open. The first error is returned at
    // the end, so the caller still keeps the target.
    let mut failed = None;
    for ext_port in to_delete {
        match verify_and_delete_specific(t, service, ext_port, internal_port, deadline).await {
            Ok(ours) => changed |= !ours,
            Err(e) => failed = failed.or(Some(e)),
        }
    }
    if let Some(e) = failed {
        return Err(e);
    }
    if saw_malformed || changed || !reached_end {
        return Err(UpnpError::BadHttp(
            "UPnP mapping table scan was inconclusive".to_owned(),
        ));
    }
    Ok(outcome)
}

/// Compare two `ServiceEndpoint`s for deterministic ordering (unused externally, keeps lints clean).
#[allow(dead_code)]
fn _cmp_kind(a: ServiceKind, b: ServiceKind) -> Ordering {
    a.cmp(&b)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixtures recorded from Go Tailscale v1.106.0 net/portmapper/upnp_test.go.
    const GOOGLE_WIFI_DISCO: &str = "HTTP/1.1 200 OK\r\n\
CACHE-CONTROL: max-age=120\r\n\
ST: urn:schemas-upnp-org:device:InternetGatewayDevice:2\r\n\
USN: uuid:a9708184-a6c0-413a-bbac-11bcf7e30ece::urn:schemas-upnp-org:device:InternetGatewayDevice:2\r\n\
EXT:\r\n\
SERVER: Linux/5.4.0-1034-gcp UPnP/1.1 MiniUPnPd/1.9\r\n\
LOCATION: http://192.168.86.1:5000/rootDesc.xml\r\n\
OPT: \"http://schemas.upnp.org/upnp/1/0/\"; ns=01\r\n\
01-NLS: 1\r\n\
BOOTID.UPNP.ORG: 1\r\n\
CONFIGID.UPNP.ORG: 1337\r\n\r\n";

    const PFSENSE_DISCO: &str = "HTTP/1.1 200 OK\r\n\
CACHE-CONTROL: max-age=120\r\n\
ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
USN: uuid:bee7052b-49e8-3597-b545-55a1e38ac11::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
EXT:\r\n\
SERVER: FreeBSD/12.2-STABLE UPnP/1.1 MiniUPnPd/2.2.1\r\n\
LOCATION: http://192.168.1.1:2189/rootDesc.xml\r\n\
OPT: \"http://schemas.upnp.org/upnp/1/0/\"; ns=01\r\n\
01-NLS: 1627958564\r\n\
BOOTID.UPNP.ORG: 1627958564\r\n\
CONFIGID.UPNP.ORG: 1337\r\n\r\n";

    const SAGEMCOM_DISCO: &str = "HTTP/1.1 200 OK\r\n\
CACHE-CONTROL: max-age=1800\r\n\
DATE: Tue, 14 Dec 2021 07:51:29 GMT\r\n\
EXT:\r\n\
LOCATION: http://192.168.0.1:49153/69692b70/gatedesc0b.xml\r\n\
OPT: \"http://schemas.upnp.org/upnp/1/0/\"; ns=01\r\n\
01-NLS: cabd6488-1dd1-11b2-9e52-a7461e1f098e\r\n\
SERVER: \r\n\
User-Agent: redsonic\r\n\
ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
USN: uuid:75802409-bccb-40e7-8e6c-fa095ecce13e::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";

    const HUAWEI_DISCO: &str = "HTTP/1.1 200 OK\r\n\
CACHE-CONTROL: max-age=1800\r\n\
DATE: Fri, 25 Nov 2022 07:04:37 GMT\r\n\
EXT:\r\n\
LOCATION: http://192.168.1.1:49652/49652gatedesc.xml\r\n\
OPT: \"http://schemas.upnp.org/upnp/1/0/\"; ns=01\r\n\
01-NLS: ce8dd8b0-732d-11be-a4a1-a2b26c8915fb\r\n\
SERVER: Linux/4.4.240, UPnP/1.0, Portable SDK for UPnP devices/1.12.1\r\n\
X-User-Agent: UPnP/1.0 DLNADOC/1.50\r\n\
ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
USN: uuid:00e0fc37-2525-2828-2500-0C31DCD93368::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";

    const GOOGLE_WIFI_ROOT_DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major><minor>0</minor></specVersion><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:2</deviceType><friendlyName>OnHub</friendlyName><manufacturer>Google</manufacturer><deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:2</deviceType><deviceList><device><deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:2</deviceType><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType><serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId><controlURL>/ctl/IPConn</controlURL><eventSubURL>/evt/IPConn</eventSubURL><SCPDURL>/WANIPCn.xml</SCPDURL></service></serviceList></device></deviceList></device></deviceList></device></root>"#;

    const HUAWEI_ROOT_DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><device><deviceType>urn:dslforum-org:device:InternetGatewayDevice:1</deviceType><friendlyName>HG531 V1</friendlyName><manufacturer>Huawei Technologies Co., Ltd.</manufacturer><deviceList><device><deviceType>urn:dslforum-org:device:WANDevice:1</deviceType><deviceList><device><deviceType>urn:dslforum-org:device:WANConnectionDevice:1</deviceType><serviceList><service><serviceType>urn:dslforum-org:service:WANPPPConnection:1</serviceType><serviceId>urn:dslforum-org:serviceId:WANPPPConnection1</serviceId><SCPDURL>/desc/WanPppConn.xml</SCPDURL><controlURL>/ctrlt/WANPPPConnection_1</controlURL><eventSubURL>/evt/WANPPPConnection_1</eventSubURL></service></serviceList></device></deviceList></device></deviceList></device></root>"#;

    const MIKROTIK_ROOT_DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><friendlyName>MikroTik Router</friendlyName><manufacturer>MikroTik</manufacturer><deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType><deviceList><device><deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/upnp/control/yomkmsnooi/wanipconn-1</controlURL></service></serviceList></device></deviceList></device><device><deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType><deviceList><device><deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/upnp/control/xstnsgeuyh/wanipconn-7</controlURL></service></serviceList></device></deviceList></device></deviceList></device></root>"#;

    #[test]
    fn parse_go_disco_fixtures() {
        let cases = [
            (
                GOOGLE_WIFI_DISCO,
                "http://192.168.86.1:5000/rootDesc.xml",
                "Linux/5.4.0-1034-gcp UPnP/1.1 MiniUPnPd/1.9",
                "uuid:a9708184-a6c0-413a-bbac-11bcf7e30ece::urn:schemas-upnp-org:device:InternetGatewayDevice:2",
            ),
            (
                PFSENSE_DISCO,
                "http://192.168.1.1:2189/rootDesc.xml",
                "FreeBSD/12.2-STABLE UPnP/1.1 MiniUPnPd/2.2.1",
                "uuid:bee7052b-49e8-3597-b545-55a1e38ac11::urn:schemas-upnp-org:device:InternetGatewayDevice:1",
            ),
            (
                SAGEMCOM_DISCO,
                "http://192.168.0.1:49153/69692b70/gatedesc0b.xml",
                "",
                "uuid:75802409-bccb-40e7-8e6c-fa095ecce13e::urn:schemas-upnp-org:device:InternetGatewayDevice:1",
            ),
            (
                HUAWEI_DISCO,
                "http://192.168.1.1:49652/49652gatedesc.xml",
                "Linux/4.4.240, UPnP/1.0, Portable SDK for UPnP devices/1.12.1",
                "uuid:00e0fc37-2525-2828-2500-0C31DCD93368::urn:schemas-upnp-org:device:InternetGatewayDevice:1",
            ),
        ];
        for (raw, loc, server, usn) in cases {
            assert!(is_igd_response(raw.as_bytes()));
            let got = parse_disco_response(raw.as_bytes()).unwrap();
            assert_eq!(got.location, loc);
            assert_eq!(got.server, server);
            assert_eq!(got.usn, usn);
        }
    }

    #[test]
    fn process_disco_responses_matches_go() {
        let mut same_loc = vec![
            DiscoResponse {
                location: "http://192.168.1.1:2828/control.xml".to_owned(),
                server: "MiniUPnPd/2.2.1".to_owned(),
                usn: "uuid:abc::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
            },
            DiscoResponse {
                location: "http://192.168.1.1:2828/control.xml".to_owned(),
                server: "MiniUPnPd/2.2.1".to_owned(),
                usn: "uuid:abc::urn:schemas-upnp-org:device:InternetGatewayDevice:2".to_owned(),
            },
        ];
        process_disco_responses(&mut same_loc);
        assert_eq!(same_loc.len(), 1);
        assert!(same_loc[0].usn.ends_with("InternetGatewayDevice:2"));

        let mut diff_loc = vec![
            DiscoResponse {
                location: "http://192.168.1.1:2828/control.xml".to_owned(),
                server: "MiniUPnPd/2.2.1".to_owned(),
                usn: "uuid:abc::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
            },
            DiscoResponse {
                location: "http://192.168.100.1:2828/control.xml".to_owned(),
                server: "MiniUPnPd/2.2.1".to_owned(),
                usn: "uuid:abc::urn:schemas-upnp-org:device:InternetGatewayDevice:2".to_owned(),
            },
        ];
        process_disco_responses(&mut diff_loc);
        assert_eq!(diff_loc.len(), 2);
        assert_eq!(
            diff_loc[0].location,
            "http://192.168.100.1:2828/control.xml"
        );
        assert_eq!(diff_loc[1].location, "http://192.168.1.1:2828/control.xml");
    }

    #[test]
    fn parse_root_device_fixtures() {
        let loc = LocationUrl {
            port: 5000,
            path: "/rootDesc.xml".to_owned(),
        };
        let google = parse_root_device(GOOGLE_WIFI_ROOT_DESC, &loc).unwrap();
        assert_eq!(google.friendly_name, "OnHub");
        assert_eq!(google.manufacturer, "Google");
        assert_eq!(google.services.len(), 1);
        assert_eq!(google.services[0].kind, ServiceKind::WanIp2);
        assert_eq!(google.services[0].control_path, "/ctl/IPConn");

        let huawei = parse_root_device(HUAWEI_ROOT_DESC, &loc).unwrap();
        assert_eq!(huawei.services.len(), 1);
        assert_eq!(huawei.services[0].kind, ServiceKind::LegacyWanPpp1);
        assert_eq!(huawei.services[0].control_path, "/ctrlt/WANPPPConnection_1");

        let mikrotik = parse_root_device(MIKROTIK_ROOT_DESC, &loc).unwrap();
        assert_eq!(mikrotik.services.len(), 2);
        assert_eq!(
            mikrotik.services[0].control_path,
            "/upnp/control/yomkmsnooi/wanipconn-1"
        );
        assert_eq!(
            mikrotik.services[1].control_path,
            "/upnp/control/xstnsgeuyh/wanipconn-7"
        );
    }

    #[test]
    fn parse_soap_faults_from_go_fixtures() {
        let err_725 = r#"<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
  <s:Body><s:Fault><faultCode>s:Client</faultCode><faultString>UPnPError</faultString>
    <detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0">
      <errorCode>725</errorCode><errorDescription>OnlyPermanentLeasesSupported</errorDescription>
    </UPnPError></detail>
  </s:Fault></s:Body>
</s:Envelope>"#;
        let f = parse_soap_fault(err_725).unwrap();
        assert_eq!(f.code, 725);
        assert_eq!(f.description, "OnlyPermanentLeasesSupported");

        let err_402 = r#"<?xml version="1.0"?>
<SOAP:Envelope xmlns:SOAP="http://schemas.xmlsoap.org/soap/envelope/">
 <SOAP:Body><SOAP:Fault><detail>
  <UPnPError xmlns="urn:schemas-upnp-org:control-1-0">
   <errorCode>402</errorCode><errorDescription>Invalid Args</errorDescription>
  </UPnPError>
 </detail></SOAP:Fault></SOAP:Body>
</SOAP:Envelope>"#;
        let f = parse_soap_fault(err_402).unwrap();
        assert_eq!(f.code, 402);
        assert_eq!(f.description, "Invalid Args");
    }

    #[test]
    fn parse_external_ip_rejects_bad_addresses() {
        let make = |ip: &str| {
            format!(
                "<s:Envelope><s:Body><u:GetExternalIPAddressResponse>\
                 <NewExternalIPAddress>{ip}</NewExternalIPAddress>\
                 </u:GetExternalIPAddressResponse></s:Body></s:Envelope>"
            )
        };
        assert_eq!(
            parse_external_ip_response(&make("123.123.123.123")).unwrap(),
            Ipv4Addr::new(123, 123, 123, 123)
        );
        assert_eq!(
            parse_external_ip_response(&make("10.9.8.7")).unwrap(),
            Ipv4Addr::new(10, 9, 8, 7)
        );
        assert!(parse_external_ip_response(&make("0.0.0.0")).is_err());
        assert!(parse_external_ip_response(&make("127.0.0.1")).is_err());
        assert!(parse_external_ip_response(&make("not-an-ip")).is_err());
    }

    #[test]
    fn parse_chunked_http_response() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let resp = parse_http_response(raw).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello world");
    }

    #[test]
    fn a_truncated_http_body_is_an_error() {
        let bad = |raw: &[u8]| matches!(parse_http_response(raw), Err(UpnpError::BadHttp(_)));
        assert!(bad(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"));
        assert!(bad(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhell"));
        let whole = parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello!!");
        assert_eq!(whole.unwrap().body, b"hello");
    }

    /// A URL whose seventh byte is inside a character must not panic.
    #[test]
    fn a_non_ascii_url_is_refused() {
        let gw = Ipv4Addr::new(192, 168, 1, 1);
        let bad = "aaaaaa\u{e9}";
        assert!(matches!(
            parse_location_for_gateway(bad, gw),
            Err(UpnpError::BadLocation(_))
        ));
        assert!(matches!(
            parse_location_port_and_path(bad),
            Err(UpnpError::BadLocation(_))
        ));
        let base = parse_location_for_gateway("HTTP://192.168.1.1:5000/", gw).unwrap();
        // A control URL without a scheme is a path on the same host.
        assert_eq!(
            resolve_control_url(bad, &base).unwrap(),
            (5000, format!("/{bad}"))
        );
    }

    #[test]
    fn element_text_reads_cdata_and_skips_comments() {
        let text = |inner: &str| extract_tag_text(&format!("<a><t>{inner}</t></a>"), "t").unwrap();
        assert_eq!(text("<![CDATA[/ctl?a=1&amp;b]]>"), "/ctl?a=1&amp;b");
        assert_eq!(text("x&amp;<!-- <t> no --><![CDATA[<y>]]>z"), "x&<y>z");
        assert_eq!(element_text("a&lt;<!b><!-- c --><!d>"), "a<<!b><!d>");
        assert_eq!(text("plain"), "plain");
    }

    #[test]
    fn location_repoints_floating_gateway_and_rejects_non_http() {
        let gw = Ipv4Addr::new(192, 168, 1, 1);
        let loc = parse_location_for_gateway("http://192.168.1.254:5000/rootDesc.xml", gw).unwrap();
        assert_eq!(loc.port, 5000);
        assert_eq!(loc.path, "/rootDesc.xml");

        assert!(parse_location_for_gateway("https://192.168.1.1:5000/rootDesc.xml", gw).is_err());
        assert!(parse_location_for_gateway("http://router.local:5000/rootDesc.xml", gw).is_err());
        assert!(parse_location_for_gateway("http://192.168.1.1:0/rootDesc.xml", gw).is_err());
    }

    #[test]
    fn pick_external_port_never_below_1024() {
        assert_eq!(pick_external_port(41641), 41641);
        for _ in 0..100 {
            let p = pick_external_port(0);
            assert!(p >= 1024);
            let p2 = pick_external_port(80);
            assert!(p2 >= 1024);
        }
    }

    #[test]
    fn parse_port_mapping_entry_checks_ownership_and_rejects_malformed() {
        let me = Ipv4Addr::new(192, 168, 1, 20);
        let port = NonZeroU16::new(41642).unwrap();

        let ours = r#"<s:Envelope><s:Body><u:GetGenericPortMappingEntryResponse>
            <NewRemoteHost></NewRemoteHost>
            <NewExternalPort>55123</NewExternalPort>
            <NewProtocol>UDP</NewProtocol>
            <NewInternalPort>41642</NewInternalPort>
            <NewInternalClient>192.168.1.20</NewInternalClient>
            <NewPortMappingDescription>tailscale-portmap</NewPortMappingDescription>
        </u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>"#;
        let entry = parse_port_mapping_entry(ours).unwrap();
        assert_eq!(entry.external_port, NonZeroU16::new(55123));
        assert!(entry.is_ours(me, port));

        assert!(!entry.is_ours(Ipv4Addr::new(192, 168, 1, 99), port));
        assert!(!entry.is_ours(me, NonZeroU16::new(41643).unwrap()));

        let tcp = ours.replace("UDP", "TCP");
        assert!(!parse_port_mapping_entry(&tcp).unwrap().is_ours(me, port));

        let scoped_remote = ours.replace(
            "<NewRemoteHost></NewRemoteHost>",
            "<NewRemoteHost>1.2.3.4</NewRemoteHost>",
        );
        assert!(
            !parse_port_mapping_entry(&scoped_remote)
                .unwrap()
                .is_ours(me, port)
        );

        let other_desc = ours.replace("tailscale-portmap", "other-app");
        assert!(
            !parse_port_mapping_entry(&other_desc)
                .unwrap()
                .is_ours(me, port)
        );

        assert!(parse_port_mapping_entry("<garbage/>").is_err());
        assert!(
            parse_port_mapping_entry("<NewInternalPort>not-a-number</NewInternalPort>").is_err()
        );
    }
}

//! Windows underlay socket bypass via `IP_UNICAST_IF` / `IPV6_UNICAST_IF`.
//!
//! Port of Go v1.106.0 `net/netns/netns_windows.go:33-208` and
//! `net/netmon/interfaces_windows.go:162-222` (`GetWindowsDefault`).
//!
//! Finds the host's non-Tailscale default-route interface index for IPv4 and/or IPv6
//! from the Windows IP Helper routing table and binds underlay sockets to it with
//! `IP_UNICAST_IF` (big-endian interface index) and/or `IPV6_UNICAST_IF` (host-endian
//! interface index). All selection, exclusion, error-propagation, and option-encoding
//! decisions are pure functions tested on every platform.

#![cfg_attr(not(windows), allow(dead_code))]

use std::{
    io,
    net::SocketAddr,
    sync::atomic::{AtomicU64, Ordering},
};

/// Winsock `IP_UNICAST_IF` and `IPV6_UNICAST_IF` socket option number.
///
/// Go v1.106.0 `net/netns/netns_windows.go:164` (`sockoptBoundInterface`).
pub(crate) const SOCKOPT_UNICAST_IF: i32 = 31;

/// IANA `IF_TYPE_SOFTWARE_LOOPBACK` (Go `winipcfg.IfTypeSoftwareLoopback`).
pub(crate) const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

/// IANA `IF_TYPE_PROP_VIRTUAL` (Go `winipcfg.IfTypePropVirtual`).
pub(crate) const IF_TYPE_PROP_VIRTUAL: u32 = 53;

/// Substring in the Tailscale Wintun adapter description (Go `tsconst/tsconst.go:10`).
pub(crate) const TAILSCALE_WINTUN_DESC: &str = "Tailscale Tunnel";

/// Fixed GUID of Go Tailscale's Wintun adapter (Go `tsconst/tsconst.go:14`,
/// `net/netmon/interfaces_windows.go:26,212`).
pub(crate) const TAILSCALE_WINTUN_GUID: &str = "{37217669-42da-4657-a55b-0d995d328250}";

/// Process-wide LUID of this node's own Windows TUN adapter (`0` when none is registered).
/// Registered by `ts_host_net` on `apply_routes` and cleared on `teardown` so the bypass
/// recognizes our adapter with certainty regardless of its description or name.
static EXCLUDED_LUID: AtomicU64 = AtomicU64::new(0);

/// Record (or clear with `None`) the Windows `NET_LUID.Value` of this node's own TUN adapter.
pub fn set_excluded_interface_luid(luid: Option<u64>) {
    EXCLUDED_LUID.store(luid.unwrap_or(0), Ordering::Relaxed);
}

/// Return the currently registered TUN adapter LUID, if any.
pub(crate) fn excluded_interface_luid() -> Option<u64> {
    match EXCLUDED_LUID.load(Ordering::Relaxed) {
        0 => None,
        v => Some(v),
    }
}

/// Address family selector for default-interface lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Family {
    V4,
    V6,
}

/// A candidate entry from the Windows routing table paired with its interface metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DefaultRouteCandidate<'a> {
    /// Destination prefix length (`0` for a default route).
    pub(crate) prefix_len: u8,
    /// `MIB_IPFORWARD_ROW2.Metric` (route metric offset).
    pub(crate) route_metric: u32,
    /// `MIB_IPINTERFACE_ROW.Metric` (interface metric).
    pub(crate) iface_metric: u32,
    /// `MIB_IF_ROW2.InterfaceIndex`.
    pub(crate) iface_index: u32,
    /// `MIB_IF_ROW2.InterfaceLuid.Value`.
    pub(crate) luid: u64,
    /// Formatted `MIB_IF_ROW2.InterfaceGuid` (`{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`).
    pub(crate) guid: &'a str,
    /// Whether `MIB_IF_ROW2.OperStatus == IfOperStatusUp`.
    pub(crate) oper_up: bool,
    /// `MIB_IF_ROW2.Type`.
    pub(crate) if_type: u32,
    /// Decoded `MIB_IF_ROW2.Description`.
    pub(crate) description: &'a str,
}

/// Whether the interface belongs to Tailscale (either our own registered TUN LUID, Go's fixed
/// Tailscale Wintun GUID, or a virtual adapter carrying `"Tailscale Tunnel"` in its description).
///
/// Matches Go v1.106.0 `net/netmon/interfaces_windows.go:212` and
/// `net/netns/netns_windows.go:132-133` (`tsconst.WintunInterfaceDesc == "Tailscale Tunnel"`).
/// Does NOT match other products' `"Wintun Userspace Tunnel"` adapters.
pub(crate) fn is_tailscale_adapter(
    luid: u64,
    guid: &str,
    if_type: u32,
    description: &str,
    excluded_luid: Option<u64>,
) -> bool {
    if excluded_luid.is_some_and(|ex| ex == luid) {
        return true;
    }
    if guid.eq_ignore_ascii_case(TAILSCALE_WINTUN_GUID) {
        return true;
    }
    if_type == IF_TYPE_PROP_VIRTUAL && description.contains(TAILSCALE_WINTUN_DESC)
}

/// Select the lowest-metric usable non-Tailscale default-route interface index.
///
/// Mirrors Go v1.106.0 `net/netmon/interfaces_windows.go:162-222` (`GetWindowsDefault`):
/// skips non-`/0` routes, non-up interfaces, loopback interfaces, and Tailscale adapters,
/// then chooses the route with the strictly lowest `route_metric + iface_metric`.
pub(crate) fn select_default_interface_index<'a>(
    candidates: impl IntoIterator<Item = DefaultRouteCandidate<'a>>,
    excluded_luid: Option<u64>,
) -> Option<u32> {
    let mut best_metric = u32::MAX;
    let mut best_index = None;
    for c in candidates {
        if c.prefix_len != 0 || !c.oper_up || c.iface_index == 0 {
            continue;
        }
        if c.if_type == IF_TYPE_SOFTWARE_LOOPBACK
            || is_tailscale_adapter(c.luid, c.guid, c.if_type, c.description, excluded_luid)
        {
            continue;
        }
        let metric = c.route_metric.saturating_add(c.iface_metric);
        if metric < best_metric {
            best_metric = metric;
            best_index = Some(c.iface_index);
        }
    }
    best_index
}

/// Decide which address families `(bind_v4, bind_v6)` to bind on a Windows socket.
///
/// - An IPv4 socket binds only `IP_UNICAST_IF`.
/// - A dual-stack IPv6 socket (`only_v6 == Some(false)`, which our magicsock uses for `[::]:0`,
///   unlike Go's separate `udp4`/`udp6` sockets in `magicsock.go:3910`) carries both IPv4-mapped
///   and IPv6 packets on Windows, so it binds both `IP_UNICAST_IF` and `IPV6_UNICAST_IF`.
/// - An IPv6-only socket binds only `IPV6_UNICAST_IF`.
pub(crate) fn families_to_bind(addr: SocketAddr, only_v6: Option<bool>) -> (bool, bool) {
    match addr {
        SocketAddr::V4(_) => (true, false),
        SocketAddr::V6(_) if only_v6 == Some(false) => (true, true),
        SocketAddr::V6(_) => (false, true),
    }
}

/// Encode `if_index` for Winsock `IP_UNICAST_IF` (big-endian `0.0.0.0/8` form).
///
/// Mirrors Go v1.106.0 `net/netns/netns_windows.go:167-175,204-208` (`nativeToBigEndian`).
pub(crate) fn ipv4_unicast_if_value(if_index: u32) -> i32 {
    if_index.to_be().cast_signed()
}

/// Encode `if_index` for Winsock `IPV6_UNICAST_IF` (host byte order).
///
/// Mirrors Go v1.106.0 `net/netns/netns_windows.go:189-199` (`bindSocket6`).
pub(crate) fn ipv6_unicast_if_value(if_index: u32) -> i32 {
    if_index.cast_signed()
}

/// Decode a NUL-terminated UTF-16 fixed buffer from a Windows MIB struct.
pub(crate) fn decode_utf16_nul(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Pure binding orchestration (Go `net/netns/netns_windows.go:40-107`):
/// queries the default interface for each required family and applies the bind callback.
///
/// - Any lookup error is returned immediately (never ignored, so the dial/bind fails).
/// - `Ok(None)` (no non-Tailscale default route for that family) leaves that family unbound.
/// - Any bind error is returned immediately.
pub(crate) fn bind_with<L, B>(
    addr: SocketAddr,
    only_v6: Option<bool>,
    mut lookup: L,
    mut bind: B,
) -> io::Result<()>
where
    L: FnMut(Family) -> io::Result<Option<u32>>,
    B: FnMut(Family, u32) -> io::Result<()>,
{
    let (bind_v4, bind_v6) = families_to_bind(addr, only_v6);
    if bind_v4 && let Some(idx) = lookup(Family::V4)? {
        bind(Family::V4, idx)?;
    }
    if bind_v6 && let Some(idx) = lookup(Family::V6)? {
        bind(Family::V6, idx)?;
    }
    Ok(())
}

/// Whether `GetIpForwardTable2` gave a route table for the asked IP version, from its Win32 `code`.
/// There is none when that version has no route, or when the host does not have the version at all:
/// that must not hide the other version.
fn has_route_table(code: u32) -> std::io::Result<bool> {
    const NO_ERROR: u32 = 0;
    const ERROR_NOT_SUPPORTED: u32 = 50;
    const ERROR_NOT_FOUND: u32 = 1168;
    match code {
        NO_ERROR => Ok(true),
        ERROR_NOT_FOUND | ERROR_NOT_SUPPORTED => Ok(false),
        code => Err(std::io::Error::from_raw_os_error(code.cast_signed())),
    }
}

#[cfg(windows)]
mod sys {
    use std::{
        collections::HashMap, ffi::c_void, io, mem, net::SocketAddr,
        os::windows::io::AsRawSocket as _, ptr,
    };

    use socket2::SockRef;
    use windows_sys::{
        Win32::{
            Foundation::NO_ERROR,
            NetworkManagement::{
                IpHelper::{
                    ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, FreeMibTable,
                    GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry,
                    InitializeIpInterfaceEntry, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
                    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
                },
                Ndis::{IfOperStatusUp, NET_LUID_LH},
            },
            Networking::WinSock::{
                ADDRESS_FAMILY, AF_INET, AF_INET6, IPPROTO_IP, IPPROTO_IPV6, SOCKET, SOCKET_ERROR,
                WSAGetLastError, setsockopt,
            },
        },
        core::GUID,
    };

    use super::{
        DefaultRouteCandidate, Family, SOCKOPT_UNICAST_IF, bind_with, decode_utf16_nul,
        excluded_interface_luid, has_route_table, ipv4_unicast_if_value, ipv6_unicast_if_value,
        select_default_interface_index,
    };

    fn guid_string(guid: &GUID) -> String {
        let [a, b, c, d, e, f, g, h] = guid.data4;
        format!(
            "{{{:08X}-{:04X}-{:04X}-{a:02X}{b:02X}-{c:02X}{d:02X}{e:02X}{f:02X}{g:02X}{h:02X}}}",
            guid.data1, guid.data2, guid.data3
        )
    }

    fn iface_metric(
        cache: &mut HashMap<u64, Option<u32>>,
        luid: NET_LUID_LH,
        family: ADDRESS_FAMILY,
    ) -> Option<u32> {
        // SAFETY: `NET_LUID_LH.Value` is a plain u64 valid for any bit pattern.
        let key = unsafe { luid.Value };
        if let Some(&cached) = cache.get(&key) {
            return cached;
        }
        let mut row = MIB_IPINTERFACE_ROW::default();
        // SAFETY: `row` is valid for both IP Helper calls.
        let code = unsafe {
            InitializeIpInterfaceEntry(&mut row);
            row.Family = family;
            row.InterfaceLuid = luid;
            GetIpInterfaceEntry(&mut row)
        };
        let metric = (code == NO_ERROR).then_some(row.Metric);
        cache.insert(key, metric);
        metric
    }

    fn if_entry(luid: NET_LUID_LH) -> Option<MIB_IF_ROW2> {
        let mut row: MIB_IF_ROW2 = unsafe { mem::zeroed() };
        row.InterfaceLuid = luid;
        // SAFETY: `row` is valid for `GetIfEntry2`.
        let code = unsafe { GetIfEntry2(&mut row) };
        (code == NO_ERROR).then_some(row)
    }

    /// Return the non-Tailscale default-route interface index for `family` (`AF_INET` or `AF_INET6`).
    ///
    /// Returns `Ok(None)` when the host does not have the IP version (`ERROR_NOT_SUPPORTED`), or no
    /// non-Tailscale default route exists. All other Win32 errors are returned as `Err`.
    pub(crate) fn default_interface_index(family: ADDRESS_FAMILY) -> io::Result<Option<u32>> {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
        // SAFETY: `table` is a valid out-pointer.
        if !has_route_table(unsafe { GetIpForwardTable2(family, &mut table) })? {
            return Ok(None);
        }

        struct OwnedCandidate {
            prefix_len: u8,
            route_metric: u32,
            iface_metric: u32,
            iface_index: u32,
            luid: u64,
            guid: String,
            oper_up: bool,
            if_type: u32,
            description: String,
        }

        let mut metric_cache = HashMap::new();
        let mut candidates = Vec::new();
        // SAFETY: on `NO_ERROR`, `table` points to `NumEntries` rows and is freed below.
        unsafe {
            let first = (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>();
            let rows = core::slice::from_raw_parts(first, (*table).NumEntries as usize);
            for row in rows {
                if row.DestinationPrefix.PrefixLength != 0 {
                    continue;
                }
                let Some(if_metric) = iface_metric(&mut metric_cache, row.InterfaceLuid, family)
                else {
                    continue;
                };
                let Some(entry) = if_entry(row.InterfaceLuid) else {
                    continue;
                };
                candidates.push(OwnedCandidate {
                    prefix_len: row.DestinationPrefix.PrefixLength,
                    route_metric: row.Metric,
                    iface_metric: if_metric,
                    iface_index: entry.InterfaceIndex,
                    luid: entry.InterfaceLuid.Value,
                    guid: guid_string(&entry.InterfaceGuid),
                    oper_up: entry.OperStatus == IfOperStatusUp,
                    if_type: entry.Type,
                    description: decode_utf16_nul(&entry.Description),
                });
            }
            FreeMibTable(table.cast::<c_void>());
        }

        let excluded = excluded_interface_luid();
        Ok(select_default_interface_index(
            candidates.iter().map(|c| DefaultRouteCandidate {
                prefix_len: c.prefix_len,
                route_metric: c.route_metric,
                iface_metric: c.iface_metric,
                iface_index: c.iface_index,
                luid: c.luid,
                guid: &c.guid,
                oper_up: c.oper_up,
                if_type: c.if_type,
                description: &c.description,
            }),
            excluded,
        ))
    }

    fn setsockopt_raw_i32(raw: SOCKET, level: i32, optname: i32, val: i32) -> io::Result<()> {
        // SAFETY: `raw` is a live Winsock handle and `val` is a live 4-byte integer.
        let rc = unsafe {
            setsockopt(
                raw,
                level,
                optname,
                (&raw const val).cast::<u8>(),
                mem::size_of::<i32>() as i32,
            )
        };
        if rc == SOCKET_ERROR {
            // SAFETY: called immediately after a failing Winsock call on this thread.
            Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
        } else {
            Ok(())
        }
    }

    fn setsockopt_i32(sock: &SockRef<'_>, level: i32, optname: i32, val: i32) -> io::Result<()> {
        setsockopt_raw_i32(sock.as_raw_socket() as SOCKET, level, optname, val)
    }

    /// Resolve a Windows network interface alias (for example `"Tailscale"`) to its interface
    /// index via `ConvertInterfaceAliasToLuid` + `ConvertInterfaceLuidToIndex`.
    pub fn interface_index_by_name(name: &str) -> Option<core::num::NonZeroU32> {
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let mut luid = NET_LUID_LH::default();
        // SAFETY: `wide` is NUL-terminated and both pointers are valid for the call.
        if unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) } != NO_ERROR {
            return None;
        }
        let mut index: u32 = 0;
        // SAFETY: both pointers are valid for the call.
        if unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) } != NO_ERROR {
            return None;
        }
        core::num::NonZeroU32::new(index)
    }

    /// Bind a Windows socket to a specific interface index via `IP_UNICAST_IF` (big-endian, IPv4)
    /// or `IPV6_UNICAST_IF` (host order, IPv6), matching Go v1.106.0
    /// `net/netns/netns_windows.go:165-200`.
    pub fn bind_to_interface_index(
        socket: &impl std::os::windows::io::AsRawSocket,
        if_index: core::num::NonZeroU32,
        ipv6: bool,
    ) -> io::Result<()> {
        let raw = socket.as_raw_socket() as SOCKET;
        let idx = if_index.get();
        if ipv6 {
            setsockopt_raw_i32(
                raw,
                IPPROTO_IPV6,
                SOCKOPT_UNICAST_IF,
                ipv6_unicast_if_value(idx),
            )
        } else {
            setsockopt_raw_i32(
                raw,
                IPPROTO_IP,
                SOCKOPT_UNICAST_IF,
                ipv4_unicast_if_value(idx),
            )
        }
    }

    /// Bind `sock` to the host's non-Tailscale default interface via `IP_UNICAST_IF` and/or
    /// `IPV6_UNICAST_IF`.
    ///
    /// Matches Go v1.106.0 `net/netns/netns_windows.go:50-107`:
    /// - Returns an error if the interface lookup or `setsockopt` fails.
    /// - Leaves a family unbound if no non-Tailscale default route exists for it (`Ok(None)`).
    pub(crate) fn bind_to_default_interface(
        sock: &SockRef<'_>,
        addr: SocketAddr,
    ) -> io::Result<()> {
        let only_v6 = addr.is_ipv6().then(|| sock.only_v6().ok()).flatten();
        bind_with(
            addr,
            only_v6,
            |family| match family {
                Family::V4 => default_interface_index(AF_INET),
                Family::V6 => default_interface_index(AF_INET6),
            },
            |family, idx| match family {
                Family::V4 => setsockopt_i32(
                    sock,
                    IPPROTO_IP,
                    SOCKOPT_UNICAST_IF,
                    ipv4_unicast_if_value(idx),
                ),
                Family::V6 => setsockopt_i32(
                    sock,
                    IPPROTO_IPV6,
                    SOCKOPT_UNICAST_IF,
                    ipv6_unicast_if_value(idx),
                ),
            },
        )
    }
}

#[cfg(windows)]
pub(crate) use sys::bind_to_default_interface;
#[cfg(windows)]
pub use sys::{bind_to_interface_index, interface_index_by_name};

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::*;

    fn cand<'a>(
        iface_index: u32,
        route_metric: u32,
        iface_metric: u32,
        if_type: u32,
        description: &'a str,
    ) -> DefaultRouteCandidate<'a> {
        DefaultRouteCandidate {
            prefix_len: 0,
            route_metric,
            iface_metric,
            iface_index,
            luid: u64::from(iface_index) * 100,
            guid: "{00000000-0000-0000-0000-000000000001}",
            oper_up: true,
            if_type,
            description,
        }
    }

    #[test]
    fn a_missing_ip_version_is_no_route_and_a_failure_is_an_error() {
        assert!(has_route_table(0).unwrap());
        assert!(!has_route_table(1168).unwrap(), "ERROR_NOT_FOUND");
        assert!(!has_route_table(50).unwrap(), "ERROR_NOT_SUPPORTED");
        // ERROR_ACCESS_DENIED, ERROR_NOT_ENOUGH_MEMORY
        for code in [5, 8] {
            assert_eq!(
                has_route_table(code).unwrap_err().raw_os_error(),
                Some(code.cast_signed())
            );
        }
    }

    #[test]
    fn selects_lowest_combined_metric_non_tailscale_default() {
        let candidates = [
            // Non-default route: ignored even with metric 0.
            DefaultRouteCandidate {
                prefix_len: 1,
                ..cand(1, 0, 0, 6, "Ethernet")
            },
            // Tailscale Tunnel adapter with metric 0: must be skipped (Go tsconst.WintunInterfaceDesc).
            cand(2, 0, 0, IF_TYPE_PROP_VIRTUAL, "Tailscale Tunnel"),
            // Loopback with metric 0: must be skipped.
            cand(3, 0, 0, IF_TYPE_SOFTWARE_LOOPBACK, "Software Loopback"),
            // Down interface with metric 1: must be skipped.
            DefaultRouteCandidate {
                oper_up: false,
                ..cand(4, 1, 0, 6, "Disconnected Ethernet")
            },
            // Wi-Fi: 25 + 10 = 35.
            cand(5, 25, 10, 71, "Intel Wi-Fi"),
            // Wired Ethernet: 10 + 5 = 15 (winner).
            cand(6, 10, 5, 6, "Realtek PCIe GbE"),
            // Another Ethernet with equal metric 15: first seen wins (strict `<`).
            cand(7, 5, 10, 6, "Second Ethernet"),
        ];
        assert_eq!(select_default_interface_index(candidates, None), Some(6));
    }

    #[test]
    fn skips_tailscale_tunnel_registered_luid_and_go_guid_but_keeps_other_wintun() {
        // Registered LUID with arbitrary description is skipped.
        let own_luid = 0xdead_beef_u64;
        let candidates = [
            DefaultRouteCandidate {
                luid: own_luid,
                ..cand(10, 0, 0, IF_TYPE_PROP_VIRTUAL, "Custom Adapter Name")
            },
            // Go's fixed Wintun GUID is skipped even with an arbitrary description.
            DefaultRouteCandidate {
                guid: TAILSCALE_WINTUN_GUID,
                ..cand(11, 0, 0, IF_TYPE_PROP_VIRTUAL, "Other Name")
            },
            // "Tailscale Tunnel" is skipped.
            cand(12, 0, 0, IF_TYPE_PROP_VIRTUAL, "Tailscale Tunnel"),
            // Another product's Wintun adapter is NOT skipped.
            cand(13, 5, 5, IF_TYPE_PROP_VIRTUAL, "Wintun Userspace Tunnel"),
        ];
        assert_eq!(
            select_default_interface_index(candidates, Some(own_luid)),
            Some(13)
        );
    }

    #[test]
    fn returns_none_when_only_tailscale_or_loopback_has_default() {
        let candidates = [
            cand(2, 0, 0, IF_TYPE_PROP_VIRTUAL, "Tailscale Tunnel"),
            cand(3, 0, 0, IF_TYPE_SOFTWARE_LOOPBACK, "Loopback"),
            cand(0, 1, 1, 6, "Zero index"),
        ];
        assert_eq!(select_default_interface_index(candidates, None), None);
    }

    #[test]
    fn lookup_error_fails_bind_and_none_leaves_unbound() {
        let v4 = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 1), 443));
        let v6 = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));

        // Lookup error must propagate, never silently succeed.
        let err = bind_with(
            v4,
            None,
            |_| Err(io::Error::other("GetIpForwardTable2 failed")),
            |_, _| panic!("bind must not run after lookup error"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("GetIpForwardTable2 failed"));

        // Dual-stack socket: V4 succeeds, V6 lookup error fails the whole call.
        let mut bound = Vec::new();
        let err = bind_with(
            v6,
            Some(false),
            |fam| match fam {
                Family::V4 => Ok(Some(7)),
                Family::V6 => Err(io::Error::other("v6 lookup failed")),
            },
            |fam, idx| {
                bound.push((fam, idx));
                Ok(())
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("v6 lookup failed"));
        assert_eq!(bound, vec![(Family::V4, 7)]);

        // Ok(None) (no default route) leaves socket unbound and succeeds.
        let mut bound = Vec::new();
        bind_with(
            v6,
            Some(false),
            |_| Ok(None),
            |fam, idx| {
                bound.push((fam, idx));
                Ok(())
            },
        )
        .unwrap();
        assert!(bound.is_empty());
    }

    #[test]
    fn families_to_bind_handles_v4_v6_and_dual_stack() {
        let v4 = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        let v6 = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
        assert_eq!(families_to_bind(v4, None), (true, false));
        assert_eq!(families_to_bind(v6, Some(false)), (true, true));
        assert_eq!(families_to_bind(v6, Some(true)), (false, true));
        assert_eq!(families_to_bind(v6, None), (false, true));
    }

    #[test]
    fn ipv4_unicast_if_is_big_endian_and_ipv6_is_host_endian() {
        // Go net/netns/netns_windows.go:175,192: IP_UNICAST_IF takes network byte order,
        // IPV6_UNICAST_IF takes host byte order.
        let idx = 0x0000_000c_u32;
        assert_eq!(ipv4_unicast_if_value(idx), idx.to_be().cast_signed());
        assert_eq!(ipv6_unicast_if_value(idx), idx.cast_signed());
    }

    #[test]
    fn decode_utf16_nul_stops_at_first_nul() {
        let raw: Vec<u16> = "Tailscale Tunnel\0trailing".encode_utf16().collect();
        assert_eq!(decode_utf16_nul(&raw), "Tailscale Tunnel");
    }

    #[cfg(windows)]
    mod live_windows {
        use std::{
            io, mem,
            net::{Ipv4Addr, Ipv6Addr, SocketAddr},
            os::windows::io::AsRawSocket as _,
        };

        use socket2::{Domain, Protocol, SockRef, Socket, Type};
        use windows_sys::Win32::{
            Foundation::NO_ERROR,
            NetworkManagement::IpHelper::GetBestInterfaceEx,
            Networking::WinSock::{
                AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IPPROTO_IP, IPPROTO_IPV6, SOCKADDR,
                SOCKADDR_IN, SOCKET, SOCKET_ERROR, WSAGetLastError, getsockopt,
            },
        };

        use super::super::{SOCKOPT_UNICAST_IF, ipv6_unicast_if_value, sys};

        fn getsockopt_i32(sock: &SockRef<'_>, level: i32, optname: i32) -> io::Result<i32> {
            let raw = sock.as_raw_socket() as SOCKET;
            let mut val: i32 = 0;
            let mut len: i32 = mem::size_of::<i32>() as i32;
            // SAFETY: `raw` is a live Winsock handle and `val`/`len` are valid out-pointers.
            let rc = unsafe {
                getsockopt(
                    raw,
                    level,
                    optname,
                    (&raw mut val).cast::<u8>(),
                    &raw mut len,
                )
            };
            if rc == SOCKET_ERROR {
                // SAFETY: called immediately after a failing Winsock call on this thread.
                Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
            } else {
                Ok(val)
            }
        }

        #[test]
        fn live_default_interface_matches_get_best_interface_ex() {
            let idx = sys::default_interface_index(AF_INET)
                .expect("default_interface_index(AF_INET) succeeds")
                .expect("Windows host has an IPv4 default route");
            assert_ne!(idx, 0);

            let dst = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 443u16.to_be(),
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes([1, 1, 1, 1]),
                    },
                },
                ..Default::default()
            };
            let mut best_idx: u32 = 0;
            // SAFETY: `dst` is a valid `SOCKADDR_IN` and `best_idx` is a valid out-pointer.
            let code = unsafe {
                GetBestInterfaceEx((&raw const dst).cast::<SOCKADDR>(), &raw mut best_idx)
            };
            assert_eq!(code, NO_ERROR, "GetBestInterfaceEx failed with {code}");
            assert_eq!(idx, best_idx);
        }

        #[test]
        fn live_bind_sets_ip_unicast_if_on_v4_v6_and_dual_stack() {
            let v4_idx = sys::default_interface_index(AF_INET)
                .expect("v4 lookup succeeds")
                .expect("host has IPv4 default route");
            let v6_idx = sys::default_interface_index(AF_INET6).expect("v6 lookup succeeds");

            // IPv4 UDP socket: IP_UNICAST_IF is set in big-endian form, and Windows returns it in host
            // order.
            let s4 = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            let r4 = SockRef::from(&s4);
            sys::bind_to_default_interface(&r4, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
                .unwrap();
            assert_eq!(
                getsockopt_i32(&r4, IPPROTO_IP, SOCKOPT_UNICAST_IF).unwrap(),
                v4_idx.cast_signed()
            );

            // IPv6-only UDP socket: IPV6_UNICAST_IF is set in host order when IPv6 default exists.
            let s6 = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            s6.set_only_v6(true).unwrap();
            let r6 = SockRef::from(&s6);
            sys::bind_to_default_interface(&r6, SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)))
                .unwrap();
            if let Some(idx6) = v6_idx {
                assert_eq!(
                    getsockopt_i32(&r6, IPPROTO_IPV6, SOCKOPT_UNICAST_IF).unwrap(),
                    ipv6_unicast_if_value(idx6)
                );
            }

            // Dual-stack IPv6 UDP socket: IP_UNICAST_IF must succeed on AF_INET6 with V6ONLY=0.
            let s_dual = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            s_dual.set_only_v6(false).unwrap();
            let r_dual = SockRef::from(&s_dual);
            sys::bind_to_default_interface(&r_dual, SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)))
                .unwrap();
            assert_eq!(
                getsockopt_i32(&r_dual, IPPROTO_IP, SOCKOPT_UNICAST_IF).unwrap(),
                v4_idx.cast_signed()
            );
            if let Some(idx6) = v6_idx {
                assert_eq!(
                    getsockopt_i32(&r_dual, IPPROTO_IPV6, SOCKOPT_UNICAST_IF).unwrap(),
                    ipv6_unicast_if_value(idx6)
                );
            }
        }

        #[tokio::test]
        async fn live_loopback_socket_stays_unbound() {
            let s4 = crate::bind_udp(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
            assert_eq!(
                getsockopt_i32(&SockRef::from(&s4), IPPROTO_IP, SOCKOPT_UNICAST_IF).unwrap(),
                0
            );

            let s6 = crate::bind_udp(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).unwrap();
            assert_eq!(
                getsockopt_i32(&SockRef::from(&s6), IPPROTO_IPV6, SOCKOPT_UNICAST_IF).unwrap(),
                0
            );
        }
    }
}

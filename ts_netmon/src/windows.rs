//! Windows IP Helper link-change monitor and interface snapshot.
//!
//! Port of Go v1.106.0 `net/netmon/netmon_windows.go:64-155` and
//! `net/netmon/interfaces_windows.go:162-238`.
//!
//! Subscribes to unicast address, route, and IP interface notifications via
//! `NotifyUnicastIpAddressChange`, `NotifyRouteChange2`, and `NotifyIpInterfaceChange`,
//! and builds [`NetworkState`] snapshots via `GetIfTable2`, `GetIpForwardTable2`, and
//! `GetUnicastIpAddressTable`. The default-route alias selection is pure and unit-tested
//! on every platform.

#![cfg_attr(not(windows), allow(dead_code))]

use std::sync::atomic::{AtomicU64, Ordering};

/// IANA `IF_TYPE_SOFTWARE_LOOPBACK` (Go `winipcfg.IfTypeSoftwareLoopback`).
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
/// IANA `IF_TYPE_PROP_VIRTUAL` (Go `winipcfg.IfTypePropVirtual`).
const IF_TYPE_PROP_VIRTUAL: u32 = 53;
/// Substring in the Tailscale Wintun adapter description (Go `tsconst/tsconst.go:10`).
const TAILSCALE_WINTUN_DESC: &str = "Tailscale Tunnel";
/// Fixed GUID of Go Tailscale's Wintun adapter (Go `tsconst/tsconst.go:14`).
const TAILSCALE_WINTUN_GUID: &str = "{37217669-42da-4657-a55b-0d995d328250}";

static EXCLUDED_LUID: AtomicU64 = AtomicU64::new(0);

/// Record (or clear with `None`) the Windows `NET_LUID.Value` of this node's own TUN adapter.
pub fn set_excluded_interface_luid(luid: Option<u64>) {
    EXCLUDED_LUID.store(luid.unwrap_or(0), Ordering::Relaxed);
}

fn excluded_interface_luid() -> Option<u64> {
    match EXCLUDED_LUID.load(Ordering::Relaxed) {
        0 => None,
        v => Some(v),
    }
}

/// A candidate default-route row paired with its interface metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RouteCandidate<'a> {
    pub(crate) prefix_len: u8,
    pub(crate) route_metric: u32,
    pub(crate) iface_metric: u32,
    pub(crate) luid: u64,
    pub(crate) guid: &'a str,
    pub(crate) oper_up: bool,
    pub(crate) if_type: u32,
    pub(crate) alias: &'a str,
    pub(crate) description: &'a str,
}

fn is_tailscale_adapter(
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

/// Select the alias of the lowest-metric usable non-Tailscale default-route interface.
///
/// Mirrors Go v1.106.0 `net/netmon/interfaces_windows.go:162-238` (`GetWindowsDefault` +
/// `defaultRoute`).
pub(crate) fn select_default_route_alias<'a>(
    candidates: impl IntoIterator<Item = RouteCandidate<'a>>,
    excluded_luid: Option<u64>,
) -> Option<String> {
    let mut best_metric = u32::MAX;
    let mut best_alias: Option<&'a str> = None;
    for c in candidates {
        if c.prefix_len != 0 || !c.oper_up {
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
            best_alias = Some(c.alias);
        }
    }
    best_alias.map(str::to_owned)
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
    use std::{collections::HashMap, ffi::c_void, future::Future, io, net::IpAddr, ptr};

    use tokio::sync::mpsc;
    use windows_sys::{
        Win32::{
            Foundation::{ERROR_NOT_FOUND, HANDLE, NO_ERROR},
            NetworkManagement::{
                IpHelper::{
                    CancelMibChangeNotify2, FreeMibTable, GetIfTable2, GetIpForwardTable2,
                    GetIpInterfaceEntry, GetUnicastIpAddressTable, InitializeIpInterfaceEntry,
                    MIB_IF_ROW2, MIB_IF_TABLE2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
                    MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
                    MIB_UNICASTIPADDRESS_TABLE, NotifyIpInterfaceChange, NotifyRouteChange2,
                    NotifyUnicastIpAddressChange,
                },
                Ndis::{IfOperStatusUp, NET_LUID_LH},
            },
            Networking::WinSock::{ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET},
        },
        core::GUID,
    };

    use super::{
        RouteCandidate, excluded_interface_luid, has_route_table, select_default_route_alias,
    };
    use crate::NetworkState;

    fn win32_error(code: u32) -> io::Error {
        io::Error::from_raw_os_error(code.cast_signed())
    }

    fn decode_utf16_nul(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    fn guid_string(guid: &GUID) -> String {
        let [a, b, c, d, e, f, g, h] = guid.data4;
        format!(
            "{{{:08X}-{:04X}-{:04X}-{a:02X}{b:02X}-{c:02X}{d:02X}{e:02X}{f:02X}{g:02X}{h:02X}}}",
            guid.data1, guid.data2, guid.data3
        )
    }

    fn ip_of(addr: &SOCKADDR_INET) -> Option<IpAddr> {
        // SAFETY: every variant starts with `si_family`, which identifies the active field.
        unsafe {
            match addr.si_family {
                AF_INET => Some(IpAddr::from(addr.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())),
                AF_INET6 => Some(IpAddr::from(addr.Ipv6.sin6_addr.u.Byte)),
                _ => None,
            }
        }
    }

    /// Holds the registered Windows IP Helper change callbacks and cancels them before freeing
    /// the channel sender context they point to.
    struct WinNotifyGuard {
        handles: [HANDLE; 3],
        ctx: *mut mpsc::Sender<()>,
    }

    // SAFETY: `HANDLE`s are process-global IP Helper notification handles and `ctx` is an owned
    // `Box<mpsc::Sender<()>>` (`mpsc::Sender<()>: Send + Sync`) only dereferenced by OS callbacks
    // before `CancelMibChangeNotify2` unregisters them in `Drop`.
    unsafe impl Send for WinNotifyGuard {}

    impl Drop for WinNotifyGuard {
        fn drop(&mut self) {
            for handle in &mut self.handles {
                if !handle.is_null() {
                    // SAFETY: `handle` was returned by `Notify*` and is cancelled at most once.
                    // `CancelMibChangeNotify2` blocks until any in-flight callback completes.
                    unsafe {
                        CancelMibChangeNotify2(*handle);
                    }
                    *handle = ptr::null_mut();
                }
            }
            if !self.ctx.is_null() {
                // SAFETY: all callbacks referencing `self.ctx` have been cancelled above.
                unsafe {
                    drop(Box::from_raw(self.ctx));
                }
                self.ctx = ptr::null_mut();
            }
        }
    }

    fn notify_signal(ctx: *const c_void) {
        if !ctx.is_null() {
            // SAFETY: `ctx` points to a live `mpsc::Sender<()>` until `CancelMibChangeNotify2`
            // finishes in `WinNotifyGuard::drop`.
            let tx = unsafe { &*ctx.cast::<mpsc::Sender<()>>() };
            let _ = tx.try_send(());
        }
    }

    unsafe extern "system" fn on_unicast_change(
        ctx: *const c_void,
        _row: *const MIB_UNICASTIPADDRESS_ROW,
        _notification: MIB_NOTIFICATION_TYPE,
    ) {
        notify_signal(ctx);
    }

    unsafe extern "system" fn on_route_change(
        ctx: *const c_void,
        _row: *const MIB_IPFORWARD_ROW2,
        _notification: MIB_NOTIFICATION_TYPE,
    ) {
        notify_signal(ctx);
    }

    unsafe extern "system" fn on_iface_change(
        ctx: *const c_void,
        _row: *const MIB_IPINTERFACE_ROW,
        _notification: MIB_NOTIFICATION_TYPE,
    ) {
        notify_signal(ctx);
    }

    /// Subscribe to Windows IP Helper unicast-address, route, and interface notifications.
    pub fn subscribe(tx: mpsc::Sender<()>) -> io::Result<impl Future<Output = io::Result<()>>> {
        let tx_wait = tx.clone();
        let ctx = Box::into_raw(Box::new(tx));
        let mut guard = WinNotifyGuard {
            handles: [ptr::null_mut(); 3],
            ctx,
        };
        let ctx_const = ctx.cast::<c_void>().cast_const();

        // SAFETY: `ctx_const` stays live until `guard` drops and cancels every handle.
        let code = unsafe {
            NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(on_unicast_change),
                ctx_const,
                false,
                &mut guard.handles[0],
            )
        };
        if code != NO_ERROR {
            return Err(win32_error(code));
        }

        // SAFETY: same as above.
        let code = unsafe {
            NotifyRouteChange2(
                AF_UNSPEC,
                Some(on_route_change),
                ctx_const,
                false,
                &mut guard.handles[1],
            )
        };
        if code != NO_ERROR {
            return Err(win32_error(code));
        }

        // SAFETY: same as above.
        let code = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(on_iface_change),
                ctx_const,
                false,
                &mut guard.handles[2],
            )
        };
        if code != NO_ERROR {
            return Err(win32_error(code));
        }

        Ok(async move {
            let _guard = guard;
            tx_wait.closed().await;
            Ok(())
        })
    }

    /// Snapshot the current Windows network interfaces and non-Tailscale default route of each
    /// address family.
    pub async fn snapshot() -> io::Result<NetworkState> {
        tokio::task::spawn_blocking(interfaces)
            .await
            .map_err(io::Error::other)?
    }

    struct IfaceInfo {
        luid: u64,
        guid: String,
        alias: String,
        description: String,
        if_type: u32,
        oper_up: bool,
    }

    fn iface_metric(
        cache: &mut HashMap<u64, Option<u32>>,
        family: ADDRESS_FAMILY,
        luid: NET_LUID_LH,
    ) -> Option<u32> {
        // SAFETY: `NET_LUID_LH.Value` is a plain u64 valid for any bit pattern.
        let key = unsafe { luid.Value };
        if let Some(&cached) = cache.get(&key) {
            return cached;
        }
        let mut row = MIB_IPINTERFACE_ROW::default();
        // SAFETY: `row` is valid for both calls.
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

    fn interfaces() -> io::Result<NetworkState> {
        let mut if_table: *mut MIB_IF_TABLE2 = ptr::null_mut();
        // SAFETY: `if_table` is a valid out-pointer.
        let code = unsafe { GetIfTable2(&mut if_table) };
        if code != NO_ERROR {
            return Err(win32_error(code));
        }

        let mut by_luid: HashMap<u64, IfaceInfo> = HashMap::new();
        // SAFETY: on `NO_ERROR`, `if_table` points to `NumEntries` rows and is freed below.
        unsafe {
            let first = (&raw const (*if_table).Table).cast::<MIB_IF_ROW2>();
            let rows = core::slice::from_raw_parts(first, (*if_table).NumEntries as usize);
            for row in rows {
                let luid = row.InterfaceLuid.Value;
                by_luid.insert(
                    luid,
                    IfaceInfo {
                        luid,
                        guid: guid_string(&row.InterfaceGuid),
                        alias: decode_utf16_nul(&row.Alias),
                        description: decode_utf16_nul(&row.Description),
                        if_type: row.Type,
                        oper_up: row.OperStatus == IfOperStatusUp,
                    },
                );
            }
            FreeMibTable(if_table.cast::<c_void>());
        }

        let mut state = NetworkState::new(default_route_alias(&by_luid, AF_INET)?)
            .with_v6_default_route(default_route_alias(&by_luid, AF_INET6)?);
        for info in by_luid.values() {
            state.record(&info.alias, info.oper_up, info.oper_up, None);
        }

        let mut addr_table: *mut MIB_UNICASTIPADDRESS_TABLE = ptr::null_mut();
        // SAFETY: `addr_table` is a valid out-pointer.
        match unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut addr_table) } {
            ERROR_NOT_FOUND => return Ok(state),
            NO_ERROR => {}
            code => return Err(win32_error(code)),
        }
        // SAFETY: on `NO_ERROR`, `addr_table` points to `NumEntries` rows and is freed below.
        unsafe {
            let first = (&raw const (*addr_table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>();
            let rows = core::slice::from_raw_parts(first, (*addr_table).NumEntries as usize);
            for row in rows {
                let Some(info) = by_luid.get(&row.InterfaceLuid.Value) else {
                    continue;
                };
                let prefix = ip_of(&row.Address).map(|ip| (ip, row.OnLinkPrefixLength));
                state.record(&info.alias, info.oper_up, info.oper_up, prefix);
            }
            FreeMibTable(addr_table.cast::<c_void>());
        }

        Ok(state)
    }

    fn default_route_alias(
        by_luid: &HashMap<u64, IfaceInfo>,
        family: ADDRESS_FAMILY,
    ) -> io::Result<Option<String>> {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
        // SAFETY: `table` is a valid out-pointer.
        if !has_route_table(unsafe { GetIpForwardTable2(family, &mut table) })? {
            return Ok(None);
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
                let Some(info) = by_luid.get(&row.InterfaceLuid.Value) else {
                    continue;
                };
                let Some(if_metric) = iface_metric(&mut metric_cache, family, row.InterfaceLuid)
                else {
                    continue;
                };
                candidates.push((
                    row.DestinationPrefix.PrefixLength,
                    row.Metric,
                    if_metric,
                    info,
                ));
            }
            FreeMibTable(table.cast::<c_void>());
        }

        let excluded = excluded_interface_luid();
        Ok(select_default_route_alias(
            candidates
                .into_iter()
                .map(
                    |(prefix_len, route_metric, iface_metric, info)| RouteCandidate {
                        prefix_len,
                        route_metric,
                        iface_metric,
                        luid: info.luid,
                        guid: &info.guid,
                        oper_up: info.oper_up,
                        if_type: info.if_type,
                        alias: &info.alias,
                        description: &info.description,
                    },
                ),
            excluded,
        ))
    }
}

#[cfg(windows)]
pub use sys::{snapshot, subscribe};

#[cfg(test)]
mod tests {
    use super::*;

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
    fn picks_lowest_metric_non_tailscale_default_alias() {
        let own_luid = 0x1234_u64;
        let candidates = [
            RouteCandidate {
                prefix_len: 0,
                route_metric: 0,
                iface_metric: 0,
                luid: own_luid,
                guid: "{00000000-0000-0000-0000-000000000001}",
                oper_up: true,
                if_type: IF_TYPE_PROP_VIRTUAL,
                alias: "CustomTun",
                description: "Custom Adapter",
            },
            RouteCandidate {
                prefix_len: 0,
                route_metric: 0,
                iface_metric: 0,
                luid: 2,
                guid: "{00000000-0000-0000-0000-000000000002}",
                oper_up: true,
                if_type: IF_TYPE_PROP_VIRTUAL,
                alias: "Tailscale",
                description: "Tailscale Tunnel",
            },
            RouteCandidate {
                prefix_len: 0,
                route_metric: 0,
                iface_metric: 0,
                luid: 3,
                guid: "{00000000-0000-0000-0000-000000000003}",
                oper_up: true,
                if_type: IF_TYPE_SOFTWARE_LOOPBACK,
                alias: "Loopback Pseudo-Interface 1",
                description: "Software Loopback Interface 1",
            },
            RouteCandidate {
                prefix_len: 0,
                route_metric: 20,
                iface_metric: 25,
                luid: 4,
                guid: "{00000000-0000-0000-0000-000000000004}",
                oper_up: true,
                if_type: 71,
                alias: "Wi-Fi",
                description: "Intel Wi-Fi",
            },
            RouteCandidate {
                prefix_len: 0,
                route_metric: 10,
                iface_metric: 5,
                luid: 5,
                guid: "{00000000-0000-0000-0000-000000000005}",
                oper_up: true,
                if_type: 6,
                alias: "Ethernet",
                description: "Realtek PCIe GbE",
            },
        ];
        assert_eq!(
            select_default_route_alias(candidates, Some(own_luid)).as_deref(),
            Some("Ethernet")
        );
    }

    #[test]
    fn skips_non_default_and_down_routes() {
        let candidates = [
            RouteCandidate {
                prefix_len: 1,
                route_metric: 0,
                iface_metric: 0,
                luid: 1,
                guid: "{00000000-0000-0000-0000-000000000001}",
                oper_up: true,
                if_type: 6,
                alias: "Ethernet",
                description: "Realtek PCIe GbE",
            },
            RouteCandidate {
                prefix_len: 0,
                route_metric: 0,
                iface_metric: 0,
                luid: 2,
                guid: "{00000000-0000-0000-0000-000000000002}",
                oper_up: false,
                if_type: 71,
                alias: "Wi-Fi",
                description: "Intel Wi-Fi",
            },
        ];
        assert_eq!(select_default_route_alias(candidates, None), None);
    }

    #[cfg(windows)]
    mod live_windows {
        use std::time::Duration;

        use tokio::sync::mpsc;

        use super::super::{snapshot, subscribe};

        #[tokio::test]
        async fn live_subscribe_and_cancel_100_times_without_deadlock() {
            tokio::time::timeout(Duration::from_secs(30), async {
                for _ in 0..100 {
                    let (tx, rx) = mpsc::channel(1);
                    let fut = subscribe(tx).expect("Windows IP Helper subscribe succeeds");
                    let handle = tokio::spawn(fut);
                    drop(rx);
                    handle
                        .await
                        .expect("subscribe task joined cleanly")
                        .expect("subscribe returned Ok");
                }
            })
            .await
            .expect("100 subscribe/cancel cycles completed without deadlock");
        }

        #[tokio::test]
        async fn live_snapshot_finds_default_route_with_address() {
            let state = snapshot().await.expect("Windows network snapshot succeeds");
            assert!(
                !state.default_route_ips().is_empty(),
                "Windows host snapshot should report at least one default-route IP"
            );
        }
    }
}

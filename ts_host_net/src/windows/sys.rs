//! The Windows calls behind [`WindowsHostNet`]. The decisions are in the parent module.

use core::{ffi::c_void, net::IpAddr, ptr};
use std::{
    collections::BTreeSet,
    io,
    os::windows::{ffi::OsStringExt as _, process::CommandExt as _},
    path::PathBuf,
    process::Command,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use ipnet::IpNet;
use windows_registry::LOCAL_MACHINE;
use windows_sys::{
    Win32::{
        Foundation::{
            ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_NOT_SUPPORTED, ERROR_PATH_NOT_FOUND,
            NO_ERROR,
        },
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToGuid, CreateIpForwardEntry2,
                CreateUnicastIpAddressEntry, DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry,
                FreeMibTable, GetIfTable2, GetIpForwardEntry2, GetIpForwardTable2,
                GetIpInterfaceEntry, GetUnicastIpAddressTable, InitializeIpForwardEntry,
                InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry, MIB_IF_ROW2,
                MIB_IF_TABLE2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
                MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE, SetIpInterfaceEntry,
                SetUnicastIpAddressEntry,
            },
            Ndis::NET_LUID_LH,
        },
        Networking::WinSock::{
            ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0,
            IpDadStatePreferred, RouterDiscoveryDisabled, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
        },
        System::{
            Com::CoCreateGuid,
            GroupPolicy::GenerateGPNotification,
            Registry::{HKEY_LOCAL_MACHINE, RegDeleteKeyExW},
            SystemInformation::GetSystemDirectoryW,
            Threading::DETACHED_PROCESS,
        },
    },
    core::GUID,
};

use super::{
    Adapter, DnsSettings, Families, Interface, OwnRoutes, Registry, RouteRow, Value, apply_dns,
    apply_routes, is_public_ipv6_route, next_hop, reachable_dns,
};
use crate::{HostDns, HostNet, HostNetError, HostRoutes, process};

/// Windows host-networking implementation.
pub(crate) struct WindowsHostNet {
    routes: OwnRoutes,
    dns: DnsSettings<LocalMachine>,
    /// The adapter of the last DNS settings.
    adapter: Option<Adapter>,
}

impl WindowsHostNet {
    /// Construct an instance that has installed nothing yet. Touches no system state.
    pub(crate) fn new() -> Self {
        Self {
            routes: OwnRoutes::default(),
            dns: DnsSettings::new(LocalMachine),
            adapter: None,
        }
    }

    /// Make Windows use the changed DNS settings.
    fn announce_dns(&mut self) {
        if self.dns.group_policy_changed {
            match notify_policy_changed() {
                Ok(()) => self.dns.group_policy_changed = false,
                Err(e) => tracing::warn!(error = %e, "could not announce the DNS policy change"),
            }
        }
        refresh_dns_client();
    }
}

impl WindowsHostNet {
    /// What [`HostNet::apply_routes`] has to know first: the interface, the IP families it has, and
    /// whether IPv6 traffic could take another adapter.
    fn look_up(
        &mut self,
        routes: &HostRoutes,
    ) -> Result<(NET_LUID_LH, Families, bool), HostNetError> {
        let failed = |e: io::Error| HostNetError::Route(format!("interface lookup: {e}"));
        let luid = luid_of(&routes.if_name).map_err(failed)?;
        // SAFETY: `NET_LUID_LH.Value` is a plain u64 valid for any bit pattern.
        let luid_val = unsafe { luid.Value };
        ts_netns::set_excluded_interface_luid(Some(luid_val));
        ts_netmon::windows::set_excluded_interface_luid(Some(luid_val));
        ts_netmon::set_excluded_interface_name(Some(&routes.if_name));
        let have = families(luid).map_err(failed)?;
        // For DNS settings that start withdrawn, and so name no interface.
        self.adapter = Some(Adapter {
            guid: guid_of(luid).map_err(failed)?,
            have,
        });
        let wants_v6_default = routes.routed_v6.iter().any(|net| net.prefix_len() == 0);
        let other_has_public_v6 = if !have.v6 && wants_v6_default {
            has_external_public_ipv6_route(luid)
                .map_err(|e| HostNetError::Route(format!("route table: {e}")))?
        } else {
            false
        };
        Ok((luid, have, other_has_public_v6))
    }
}

impl HostNet for WindowsHostNet {
    fn apply_routes(&mut self, routes: &HostRoutes) -> Result<(), HostNetError> {
        // Before anything that can fail: see `OwnRoutes::has_exit_routes`.
        self.routes.self_v4 = Some(routes.self_v4);
        let (luid, have, other_has_public_v6) = self
            .look_up(routes)
            .map_err(|e| super::not_sure(routes, e))?;
        apply_routes(
            &Tun(luid),
            have,
            other_has_public_v6,
            routes,
            &mut self.routes,
        )
    }

    fn apply_dns(&mut self, dns: &HostDns) -> Result<(), HostNetError> {
        let result = if dns.is_withdrawal() {
            let Some(adapter) = &self.adapter else {
                return Ok(());
            };
            self.dns.apply(adapter, dns, new_guid)
        } else {
            let failed = |e: io::Error| HostNetError::Dns(format!("interface lookup: {e}"));
            let luid = luid_of(&dns.if_name).map_err(failed)?;
            let adapter = self.adapter.insert(Adapter {
                guid: guid_of(luid).map_err(failed)?,
                have: families(luid).map_err(failed)?,
            });
            apply_dns(
                &mut self.dns,
                &Tun(luid),
                adapter,
                dns,
                self.routes.has_v6_address(),
                new_guid,
            )
        };
        // A failed apply removed the settings, which Windows must notice too.
        self.announce_dns();
        result
    }

    fn reachable_dns(&self, dns: &HostDns) -> HostDns {
        let has_v6 = self.routes.has_v6_address();
        match (&self.adapter, luid_of(&dns.if_name)) {
            (Some(adapter), Ok(luid)) => reachable_dns(&Tun(luid), adapter.have, dns, has_v6),
            _ => dns.reachable(has_v6),
        }
    }

    fn has_exit_routes(&self) -> bool {
        let Ok(luid) = luid_of(self.routes.installed.if_name()) else {
            return false;
        };
        families(luid).is_ok_and(|have| self.routes.has_exit_routes(&Tun(luid), have))
    }

    fn teardown(&mut self) {
        // Without the adapter its routes are gone too.
        if let Ok(luid) = luid_of(self.routes.installed.if_name()) {
            self.routes.teardown(&Tun(luid));
        }
        ts_netns::set_excluded_interface_luid(None);
        ts_netmon::windows::set_excluded_interface_luid(None);
        ts_netmon::set_excluded_interface_name(None);
        if let Some(adapter) = &self.adapter {
            if let Err(e) = self.dns.remove(adapter) {
                tracing::warn!(error = %e, "could not remove the host DNS settings");
            }
            self.announce_dns();
        }
    }
}

/// Remove the NRPT rules of a node that ran before. Unlike the settings of an interface they stay
/// when its process dies, and can then keep this node from reaching control (Go
/// `net/dns/nrpt_windows.go:55-73`).
pub(crate) fn clean_up_dns() -> Result<(), HostNetError> {
    let mut host = WindowsHostNet::new();
    let result = host.dns.clean_up();
    if !matches!(result, Ok(false)) {
        host.announce_dns();
    }
    Ok(result.map(drop)?)
}

/// The result of a call that returns a Win32 error code.
fn check(code: u32) -> io::Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(win32_error(code))
    }
}

fn win32_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code.cast_signed())
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn luid_of(if_name: &str) -> io::Result<NET_LUID_LH> {
    let mut luid = NET_LUID_LH::default();
    // SAFETY: the name is NUL-terminated and both pointers are valid for the call.
    check(unsafe { ConvertInterfaceAliasToLuid(wide(if_name).as_ptr(), &mut luid) })?;
    Ok(luid)
}

fn guid_of(luid: NET_LUID_LH) -> io::Result<String> {
    let mut guid = GUID::from_u128(0);
    // SAFETY: both pointers are valid for the call.
    check(unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) })?;
    Ok(guid_string(&guid))
}

fn guid_string(guid: &GUID) -> String {
    let [a, b, c, d, e, f, g, h] = guid.data4;
    format!(
        "{{{:08X}-{:04X}-{:04X}-{a:02X}{b:02X}-{c:02X}{d:02X}{e:02X}{f:02X}{g:02X}{h:02X}}}",
        guid.data1, guid.data2, guid.data3
    )
}

fn new_guid() -> io::Result<String> {
    let mut guid = GUID::from_u128(0);
    // SAFETY: the pointer is valid for the call.
    let result = unsafe { CoCreateGuid(&mut guid) };
    if result < 0 {
        return Err(io::Error::from_raw_os_error(result));
    }
    Ok(guid_string(&guid))
}

/// The settings of `luid` for one IP version, or `None` if the adapter does not have it.
fn ip_interface(
    luid: NET_LUID_LH,
    family: ADDRESS_FAMILY,
) -> io::Result<Option<MIB_IPINTERFACE_ROW>> {
    let mut row = MIB_IPINTERFACE_ROW::default();
    // SAFETY: the pointer is valid for both calls.
    let code = unsafe {
        InitializeIpInterfaceEntry(&mut row);
        row.Family = family;
        row.InterfaceLuid = luid;
        GetIpInterfaceEntry(&mut row)
    };
    match code {
        NO_ERROR => Ok(Some(row)),
        // The second one means there is no such interface at all.
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(None),
        code => Err(win32_error(code)),
    }
}

fn families(luid: NET_LUID_LH) -> io::Result<Families> {
    Ok(Families {
        v4: ip_interface(luid, AF_INET)?.is_some(),
        v6: ip_interface(luid, AF_INET6)?.is_some(),
    })
}

/// Go `ifconfig_windows.go:469-472`: set interface metric to 0 when routing a default route so
/// equal-prefix ties prefer the TUN interface, and restore automatic metric otherwise.
fn set_ipv4_options(luid: NET_LUID_LH, zero_metric: bool) -> io::Result<()> {
    let Some(mut row) = ip_interface(luid, AF_INET)? else {
        return Ok(());
    };
    // For IPv4 the setter takes only 0, and the getter can return something else.
    row.SitePrefixLength = 0;
    row.UseAutomaticMetric = !zero_metric;
    if zero_metric {
        row.Metric = 0;
    }
    // SAFETY: the pointer is valid for the call.
    check(unsafe { SetIpInterfaceEntry(&mut row) })
}

/// Go `ifconfig_windows.go:475-497`: no duplicate address detection, which would hold the address
/// back, no router discovery, and metric 0 when routing a default route. The MTU is set when the
/// TUN is created.
fn set_ipv6_options(luid: NET_LUID_LH, zero_metric: bool) -> io::Result<()> {
    let Some(mut row) = ip_interface(luid, AF_INET6)? else {
        return Ok(());
    };
    row.DadTransmits = 0;
    row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
    row.UseAutomaticMetric = !zero_metric;
    if zero_metric {
        row.Metric = 0;
    }
    // SAFETY: the pointer is valid for the call.
    check(unsafe { SetIpInterfaceEntry(&mut row) })
}

/// Whether any non-TUN adapter currently has a route for public IPv6.
fn has_external_public_ipv6_route(exclude_luid: NET_LUID_LH) -> io::Result<bool> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
    // SAFETY: `table` is a valid out-pointer freed with `FreeMibTable` on success.
    match unsafe { GetIpForwardTable2(AF_INET6, &mut table) } {
        ERROR_NOT_FOUND | ERROR_NOT_SUPPORTED => return Ok(false),
        code => check(code)?,
    }
    // SAFETY: on success `table` points to `NumEntries` rows, of which the type declares only the
    // first, and it is ours until `FreeMibTable`.
    let found = unsafe {
        let first = (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>();
        let rows = core::slice::from_raw_parts(first, (*table).NumEntries as usize);
        let found = rows.iter().any(|row| {
            row.InterfaceLuid.Value != exclude_luid.Value
                && prefix(
                    &row.DestinationPrefix.Prefix,
                    row.DestinationPrefix.PrefixLength,
                )
                .is_some_and(is_public_ipv6_route)
        });
        FreeMibTable(table.cast::<c_void>());
        found
    };
    Ok(found)
}

/// Return both alias and GUID strings for every Hyper-V / WSL2 virtual adapter (MAC prefix
/// `00:15:5d`, Go `ipn/ipnlocal/local.go`), so `external_lan_subnets` keeps those subnets local.
pub(crate) fn hyperv_interface_names() -> Vec<String> {
    let mut table: *mut MIB_IF_TABLE2 = ptr::null_mut();
    // SAFETY: `table` is a valid out-pointer freed with `FreeMibTable` on success.
    if unsafe { GetIfTable2(&mut table) } != NO_ERROR || table.is_null() {
        return Vec::new();
    }
    let mut names = Vec::new();
    // SAFETY: on success `table` points to `NumEntries` rows, of which the type declares only the
    // first, and it is ours until `FreeMibTable`.
    unsafe {
        let first = (&raw const (*table).Table).cast::<MIB_IF_ROW2>();
        let rows = core::slice::from_raw_parts(first, (*table).NumEntries as usize);
        for row in rows {
            let len = (row.PhysicalAddressLength as usize).min(row.PhysicalAddress.len());
            if crate::is_hyperv_mac(&row.PhysicalAddress[..len]) {
                names.push(guid_string(&row.InterfaceGuid));
                let nul = row
                    .Alias
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(row.Alias.len());
                if nul > 0 {
                    let alias = std::ffi::OsString::from_wide(&row.Alias[..nul]);
                    if let Some(s) = alias.to_str() {
                        names.push(s.to_owned());
                    }
                }
            }
        }
        FreeMibTable(table.cast::<c_void>());
    }
    names
}

fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    match ip {
        IpAddr::V4(ip) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                ..Default::default()
            },
        },
        IpAddr::V6(ip) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: ip.octets() },
                },
                ..Default::default()
            },
        },
    }
}

fn ip_of(addr: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: every variant starts with the family, which says which one it is. All bit patterns
    // are valid for the integers in them.
    unsafe {
        match addr.si_family {
            AF_INET => Some(IpAddr::from(addr.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())),
            AF_INET6 => Some(IpAddr::from(addr.Ipv6.sin6_addr.u.Byte)),
            _ => None,
        }
    }
}

fn prefix(addr: &SOCKADDR_INET, len: u8) -> Option<IpNet> {
    IpNet::new(ip_of(addr)?, len).ok()
}

fn route_of(row: &MIB_IPFORWARD_ROW2) -> Option<RouteRow> {
    let destination = &row.DestinationPrefix;
    Some(RouteRow {
        net: prefix(&destination.Prefix, destination.PrefixLength)?,
        next_hop: ip_of(&row.NextHop)?,
        metric: row.Metric,
        protocol: row.Protocol,
        origin: row.Origin,
        site_prefix_length: row.SitePrefixLength,
        publish: row.Publish,
        immortal: row.Immortal,
        loopback: row.Loopback,
        autoconfigured: row.AutoconfigureAddress,
    })
}

/// The TUN interface.
struct Tun(NET_LUID_LH);

impl Tun {
    /// The rows of its unicast addresses.
    fn address_rows(&self) -> io::Result<Vec<MIB_UNICASTIPADDRESS_ROW>> {
        let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = ptr::null_mut();
        // SAFETY: the pointer is valid for the call.
        match unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) } {
            ERROR_NOT_FOUND => return Ok(Vec::new()),
            code => check(code)?,
        }
        // SAFETY: on success `table` points to `NumEntries` rows, of which the type declares only
        // the first, and it is ours until `FreeMibTable`. `Value` is valid for every bit pattern.
        unsafe {
            let first = (&raw const (*table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>();
            let rows = core::slice::from_raw_parts(first, (*table).NumEntries as usize);
            let ours = rows
                .iter()
                .filter(|row| row.InterfaceLuid.Value == self.0.Value)
                .copied()
                .collect();
            FreeMibTable(table.cast::<c_void>());
            Ok(ours)
        }
    }

    fn address_row(&self, net: &IpNet) -> MIB_UNICASTIPADDRESS_ROW {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        // SAFETY: the pointer is valid for the call.
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceLuid = self.0;
        row.Address = sockaddr(net.addr());
        row.OnLinkPrefixLength = net.prefix_len();
        // Usable at once, without duplicate address detection.
        row.DadState = IpDadStatePreferred;
        row
    }

    fn route_row(&self, net: &IpNet) -> MIB_IPFORWARD_ROW2 {
        let mut row = MIB_IPFORWARD_ROW2::default();
        // SAFETY: the pointer is valid for the call.
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = self.0;
        row.DestinationPrefix.Prefix = sockaddr(net.network());
        row.DestinationPrefix.PrefixLength = net.prefix_len();
        row.NextHop = sockaddr(next_hop(net));
        row.Metric = 0;
        row
    }
}

/// The result of deleting something that may be gone already.
fn check_delete(code: u32) -> io::Result<()> {
    match code {
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(()),
        code => check(code),
    }
}

impl Interface for Tun {
    fn set_options(&self, have: Families, all_v4: bool, all_v6: bool) -> io::Result<()> {
        if have.v4 {
            set_ipv4_options(self.0, all_v4)?;
        }
        if have.v6 {
            set_ipv6_options(self.0, all_v6)?;
        }
        Ok(())
    }

    fn addresses(&self) -> io::Result<Vec<IpNet>> {
        let rows = self.address_rows()?;
        Ok(rows
            .iter()
            .filter_map(|row| prefix(&row.Address, row.OnLinkPrefixLength))
            .collect())
    }

    fn set_address(&self, net: &IpNet, present: bool) -> io::Result<()> {
        let row = self.address_row(net);
        // SAFETY: the pointer is valid for both calls.
        unsafe {
            if present {
                check(CreateUnicastIpAddressEntry(&row))
            } else {
                check_delete(DeleteUnicastIpAddressEntry(&row))
            }
        }
    }

    fn skip_as_source(&self, net: &IpNet) -> io::Result<()> {
        for mut row in self.address_rows()? {
            if prefix(&row.Address, row.OnLinkPrefixLength) == Some(*net) && !row.SkipAsSource {
                row.SkipAsSource = true;
                // SAFETY: the pointer is valid for the call.
                check(unsafe { SetUnicastIpAddressEntry(&row) })?;
            }
        }
        Ok(())
    }

    fn routes(&self) -> io::Result<Vec<RouteRow>> {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
        // SAFETY: the pointer is valid for the call.
        match unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) } {
            ERROR_NOT_FOUND => return Ok(Vec::new()),
            code => check(code)?,
        }
        // SAFETY: as in `address_rows`.
        unsafe {
            let first = (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>();
            let rows = core::slice::from_raw_parts(first, (*table).NumEntries as usize);
            let ours = rows
                .iter()
                .filter(|row| row.InterfaceLuid.Value == self.0.Value)
                .filter_map(route_of)
                .collect();
            FreeMibTable(table.cast::<c_void>());
            Ok(ours)
        }
    }

    fn route(&self, net: &IpNet) -> io::Result<Option<RouteRow>> {
        // Destination, next hop and interface are the key.
        let mut row = self.route_row(net);
        // SAFETY: the pointer is valid for the call.
        match unsafe { GetIpForwardEntry2(&mut row) } {
            ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(None),
            code => check(code).map(|()| route_of(&row)),
        }
    }

    fn set_route(&self, net: &IpNet, present: bool) -> io::Result<()> {
        let row = self.route_row(net);
        // SAFETY: the pointer is valid for both calls.
        unsafe {
            if present {
                check(CreateIpForwardEntry2(&row))
            } else {
                check_delete(DeleteIpForwardEntry2(&row))
            }
        }
    }
}

/// `HKEY_LOCAL_MACHINE`.
struct LocalMachine;

/// The plain Win32 code, so that `kind()` works. This crate's errors wrap it in an `HRESULT`.
fn registry_result<T>(result: windows_registry::Result<T>) -> io::Result<T> {
    const FACILITY_WIN32: u32 = 0x8007;
    result.map_err(|e| {
        let code = e.code().0.cast_unsigned();
        if code >> 16 == FACILITY_WIN32 {
            win32_error(code & 0xffff)
        } else {
            e.into()
        }
    })
}

/// `None` for a missing key or value.
fn if_present<T>(result: windows_registry::Result<T>) -> io::Result<Option<T>> {
    match registry_result(result) {
        Ok(value) => Ok(Some(value)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

impl Registry for LocalMachine {
    fn set(&mut self, key: &str, create: bool, name: &str, value: &Value) -> io::Result<()> {
        let mut options = LOCAL_MACHINE.options();
        options.write();
        if create {
            options.create();
        }
        let key = registry_result(options.open(key))?;
        registry_result(match value {
            Value::Dword(n) => key.set_u32(name, *n),
            Value::String(s) => key.set_string(name, s),
            Value::Strings(list) => {
                let list: Vec<&str> = list.iter().map(String::as_str).collect();
                key.set_multi_string(name, &list)
            }
        })
    }

    fn delete_value(&mut self, key: &str, name: &str) -> io::Result<()> {
        if let Some(key) = if_present(LOCAL_MACHINE.options().write().open(key))? {
            if_present(key.remove_value(name))?;
        }
        Ok(())
    }

    // Not `Key::remove_tree`: that would also delete a rule someone else adds at this moment.
    fn delete_key(&mut self, key: &str) -> io::Result<bool> {
        // SAFETY: the name is NUL-terminated and valid for the call.
        match unsafe { RegDeleteKeyExW(HKEY_LOCAL_MACHINE, wide(key).as_ptr(), 0, 0) } {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(false),
            code => check(code).map(|()| true),
        }
    }

    fn subkeys(&self, key: &str) -> io::Result<Vec<String>> {
        let Some(key) = if_present(LOCAL_MACHINE.open(key))? else {
            return Ok(Vec::new());
        };
        Ok(registry_result(key.keys())?.collect())
    }

    fn is_empty(&self, key: &str) -> io::Result<bool> {
        let Some(key) = if_present(LOCAL_MACHINE.open(key))? else {
            return Ok(false);
        };
        // An empty default value does not count (Go `nrpt_windows.go:152-156`).
        let no_values =
            registry_result(key.values())?.all(|(name, value)| name.is_empty() && value.is_empty());
        Ok(no_values && registry_result(key.keys())?.next().is_none())
    }

    fn string_lists(&self, key: &str) -> io::Result<Vec<(String, Vec<String>)>> {
        let Some(key) = if_present(LOCAL_MACHINE.open(key))? else {
            return Ok(Vec::new());
        };
        let names: BTreeSet<String> = registry_result(key.values())?
            .filter(|(_, value)| value.ty() == windows_registry::Type::MultiString)
            .map(|(name, _)| name)
            .collect();
        names
            .into_iter()
            .map(|name| {
                let list = registry_result(key.get_multi_string(&name))?;
                Ok((name, list))
            })
            .collect()
    }
}

/// Tell Windows that group policy rules changed (Go `util/winutil/gp/gp_windows.go:80-91`). Only
/// the LocalSystem account may.
fn notify_policy_changed() -> io::Result<()> {
    // SAFETY: the name is NUL-terminated and valid for the call.
    check(unsafe { GenerateGPNotification(1, wide("tailscale-rs").as_ptr(), 0) })
}

fn system_directory() -> io::Result<PathBuf> {
    let mut path = [0; 260];
    // SAFETY: the pointer is valid for the length given.
    let len = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
    match path.get(..len) {
        Some(path) if len != 0 => Ok(std::ffi::OsString::from_wide(path).into()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Make the DNS client read its settings again and forget cached answers, in the background (Go
/// `manager_windows.go:547-560`, `flush_windows.go`). Registering is the call that makes Windows
/// notice changed adapter settings. One run is under way and one waits at most.
fn refresh_dns_client() {
    static RUNNING: Mutex<()> = Mutex::new(());
    static WAITING: AtomicBool = AtomicBool::new(false);
    if WAITING.swap(true, Ordering::AcqRel) {
        return;
    }
    let refresh = || {
        let _running = RUNNING.lock().unwrap_or_else(PoisonError::into_inner);
        WAITING.store(false, Ordering::Release);
        for arg in ["/registerdns", "/flushdns"] {
            // In the background, so there is time.
            const LIMIT: Duration = Duration::from_secs(60);
            let status = system_directory().and_then(|dir| {
                let mut command = Command::new(dir.join("ipconfig.exe"));
                command.arg(arg).creation_flags(DETACHED_PROCESS);
                process::output(&mut command, "", LIMIT).map(|output| output.status)
            });
            match status {
                Ok(status) if status.success() => {}
                Ok(status) => tracing::warn!(arg, %status, "ipconfig failed"),
                Err(error) => tracing::warn!(arg, %error, "could not run ipconfig"),
            }
        }
    };
    let thread = std::thread::Builder::new().name("ts-dns-refresh".to_owned());
    if let Err(error) = thread.spawn(refresh) {
        WAITING.store(false, Ordering::Release);
        tracing::warn!(%error, "could not refresh the DNS client");
    }
}

//! Live Windows TUN, routing, DNS, underlay-bypass, and monitor tests.
//!
//! These tests require Administrator privileges and `wintun.dll` next to the test executable (or
//! in `PATH`). They are `#[ignore]` so `cargo test` never touches a developer's or CI runner's
//! network unless invoked explicitly via `-- --ignored --test-threads=1` inside the protected
//! `windows_live_tun` job of `.github/workflows/windows-net.yml`.
//!
//! All tests except `live_09_brief_exit_routes_and_root_nrpt_with_netns_dial` (and the brief
//! IPv6-only `::/0` placeholder check in test 04) use RFC 5737 / RFC 3849 documentation prefixes
//! (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and `.example.test` for
//! NRPT so the runner's own network is never disturbed.
#![cfg(windows)]

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::{
    env, fs,
    net::UdpSocket,
    num::NonZeroU32,
    os::windows::io::AsRawSocket,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use ts_host_net::{HostDns, HostNet, HostRoutes, clean_up_dns, host_net};
use tun_rs::{AsyncDevice, DeviceBuilder, SyncDevice};
use windows_sys::Win32::{
    Foundation::NO_ERROR,
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceAliasToLuid, GetIpInterfaceEntry, InitializeIpInterfaceEntry,
            MIB_IPINTERFACE_ROW,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{
        AF_INET, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, getsockopt,
    },
};

/// The process that test 10 kills. If the test fails first, this kills it and removes its DNS rule.
struct CrashChild(Child);

impl Drop for CrashChild {
    fn drop(&mut self) {
        drop(self.0.kill());
        drop(self.0.wait());
        drop(clean_up_dns());
    }
}

/// Drop guard that always tears down `HostNet` even if a test panics.
struct HostGuard(Box<dyn HostNet>);

impl HostGuard {
    fn new() -> Self {
        Self(host_net().expect("create WindowsHostNet"))
    }
}

impl Drop for HostGuard {
    fn drop(&mut self) {
        self.0.teardown();
    }
}

/// Run `script` and return what it prints. Any error in it fails the test.
fn ps(script: &str) -> String {
    let stop = format!("$ErrorActionPreference = 'Stop'; {script}");
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &stop])
        .output()
        .expect("spawn powershell.exe");
    assert!(
        out.status.success(),
        "powershell failed ({}):\nscript: {script}\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Whether `query` finds something. Only its own "no such object" counts as absent; any other error
/// fails the test, a missing cmdlet too.
fn exists(query: &str) -> bool {
    let found = ps(&format!(
        "try {{ @({query}).Count -gt 0 }} catch {{ \
         if ($_.FullyQualifiedErrorId -notlike 'CmdletizationQuery_NotFound*') {{ throw }}; $false }}"
    ));
    match found.as_str() {
        "True" => true,
        "False" => false,
        other => panic!("{query}: {other:?}"),
    }
}

fn ps_ok(script: &str) -> bool {
    Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn create_tun(name: &str) -> SyncDevice {
    DeviceBuilder::new()
        .name(name)
        .mtu(1280)
        .build_sync()
        .unwrap_or_else(|e| panic!("create Wintun adapter {name:?}: {e}"))
}

fn create_async_tun(name: &str) -> AsyncDevice {
    DeviceBuilder::new()
        .name(name)
        .mtu(1280)
        .build_async()
        .unwrap_or_else(|e| panic!("create async Wintun adapter {name:?}: {e}"))
}

fn wait_for_adapter_gone(if_name: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let present = exists(&format!("Get-NetAdapter -Name '{if_name}'"));
        if !present {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for Wintun adapter {if_name:?} to disappear"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn wait_for_address_preferred(if_name: &str, ip: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let state = ps(&format!(
            "(Get-NetIPAddress -InterfaceAlias '{if_name}' -IPAddress '{ip}' -ErrorAction SilentlyContinue | Select-Object -First 1).AddressState"
        ));
        if state.eq_ignore_ascii_case("Preferred") {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {ip} on {if_name} to become Preferred (last state: {state:?})"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn base_routes(if_name: &str, routed: &[&str], routed_v6: &[&str]) -> HostRoutes {
    HostRoutes {
        if_name: if_name.to_owned(),
        self_v4: "100.64.0.1/32".parse().unwrap(),
        self_v6: Some("fd7a:115c:a1e0::1/128".parse().unwrap()),
        routed: routed.iter().map(|s| s.parse().unwrap()).collect(),
        routed_v6: routed_v6.iter().map(|s| s.parse().unwrap()).collect(),
        ..Default::default()
    }
}

fn getsockopt_u32(sock: &Socket, level: i32, optname: i32) -> u32 {
    let mut val: u32 = 0;
    let mut len = core::mem::size_of::<u32>() as i32;
    // SAFETY: `val` is a valid aligned `u32` and `len` is its exact size.
    let rc = unsafe {
        getsockopt(
            sock.as_raw_socket() as SOCKET,
            level,
            optname,
            (&raw mut val).cast::<u8>(),
            &raw mut len,
        )
    };
    assert_eq!(
        rc,
        0,
        "getsockopt({level}, {optname}) failed: {}",
        std::io::Error::last_os_error()
    );
    val
}

fn ipv4_interface_metric(if_name: &str) -> (bool, u32) {
    let wide: Vec<u16> = if_name.encode_utf16().chain([0]).collect();
    let mut luid = NET_LUID_LH::default();
    // SAFETY: `wide` is NUL-terminated and `luid` is a valid out-pointer.
    let rc = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) };
    assert_eq!(
        rc, NO_ERROR,
        "ConvertInterfaceAliasToLuid({if_name}) failed: {rc}"
    );
    let mut row = MIB_IPINTERFACE_ROW::default();
    // SAFETY: `row` is valid for initialization and lookup.
    let rc = unsafe {
        InitializeIpInterfaceEntry(&mut row);
        row.Family = AF_INET;
        row.InterfaceLuid = luid;
        GetIpInterfaceEntry(&mut row)
    };
    assert_eq!(
        rc, NO_ERROR,
        "GetIpInterfaceEntry({if_name}, AF_INET) failed: {rc}"
    );
    (row.UseAutomaticMetric, row.Metric)
}

fn find_net_route_if_index(remote_ip: &str) -> u32 {
    let out = ps(&format!(
        "(Find-NetRoute -RemoteIPAddress '{remote_ip}' | Select-Object -First 1).InterfaceIndex"
    ));
    out.parse::<u32>()
        .unwrap_or_else(|e| panic!("parse InterfaceIndex for {remote_ip} ({out:?}): {e}"))
}

fn wait_for_interface_index(if_name: &str) -> NonZeroU32 {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(idx) = ts_netns::interface_index_by_name(if_name) {
            return idx;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for interface index of {if_name:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Test 1: bind a `ts_netns` socket for IPv4, IPv6, and dual-stack; read back `IP_UNICAST_IF` and
/// `IPV6_UNICAST_IF` and verify IPv4 matches `Find-NetRoute 1.1.1.1`.
#[test]
#[ignore = "requires Windows admin + wintun.dll"]
fn live_01_netns_bind_matches_default_route() {
    let default_v4 = find_net_route_if_index("1.1.1.1");

    // IPv4 socket
    let s4 = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    ts_netns::apply_underlay_bypass(
        &SockRef::from(&s4),
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
    )
    .unwrap();
    // Windows returns IP_UNICAST_IF in host byte order.
    let got_v4 = getsockopt_u32(&s4, IPPROTO_IP, IP_UNICAST_IF);
    assert_eq!(
        got_v4, default_v4,
        "IP_UNICAST_IF should match Find-NetRoute 1.1.1.1"
    );

    // IPv6-only socket (best-effort if runner has no IPv6 default route)
    let s6 = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    s6.set_only_v6(true).unwrap();
    ts_netns::apply_underlay_bypass(
        &SockRef::from(&s6),
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    )
    .unwrap();
    // 0 is what an unbound socket has. A host without an IPv6 default route leaves it so.
    let default_v6 = ps(
        "(Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue | Measure-Object).Count",
    );
    let want_v6 = match default_v6.as_str() {
        "0" => 0,
        _ => find_net_route_if_index("2606:4700:4700::1111"),
    };
    let got_v6 = getsockopt_u32(&s6, IPPROTO_IPV6, IPV6_UNICAST_IF);
    assert_eq!(
        got_v6, want_v6,
        "IPV6_UNICAST_IF ({default_v6} default routes)"
    );

    // Dual-stack IPv6 socket
    let s_dual = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    s_dual.set_only_v6(false).unwrap();
    ts_netns::apply_underlay_bypass(
        &SockRef::from(&s_dual),
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    )
    .unwrap();
    let dual_v4 = getsockopt_u32(&s_dual, IPPROTO_IP, IP_UNICAST_IF);
    assert_eq!(
        dual_v4, default_v4,
        "dual-stack IP_UNICAST_IF should match Find-NetRoute 1.1.1.1"
    );
    let dual_v6 = getsockopt_u32(&s_dual, IPPROTO_IPV6, IPV6_UNICAST_IF);
    assert_eq!(dual_v6, want_v6, "dual-stack IPV6_UNICAST_IF");
}

/// Test 2: create the adapter through real `WindowsHostNet`, add an address and `192.0.2.0/24`,
/// read both back, remove the route, and verify it is gone.
#[test]
#[ignore = "requires Windows admin + wintun.dll"]
fn live_02_windows_host_net_add_read_remove_route() {
    let if_name = "ts-live-02";
    let tun = create_tun(if_name);
    let mut host = HostGuard::new();

    host.0
        .apply_routes(&base_routes(if_name, &["192.0.2.0/24"], &[]))
        .expect("apply 192.0.2.0/24");

    let addr = ps(&format!(
        "(Get-NetIPAddress -InterfaceAlias '{if_name}' -AddressFamily IPv4).IPAddress"
    ));
    assert!(
        addr.lines().any(|l| l.trim() == "100.64.0.1"),
        "expected 100.64.0.1 on {if_name}, got: {addr:?}"
    );
    let route = ps(&format!(
        "(Get-NetRoute -InterfaceAlias '{if_name}' -DestinationPrefix '192.0.2.0/24').DestinationPrefix"
    ));
    assert_eq!(route.trim(), "192.0.2.0/24");

    // Remove the route.
    host.0
        .apply_routes(&base_routes(if_name, &[], &[]))
        .expect("remove 192.0.2.0/24");
    let gone = exists(&format!(
        "Get-NetRoute -InterfaceAlias '{if_name}' -DestinationPrefix '192.0.2.0/24'"
    ));
    assert!(!gone, "192.0.2.0/24 should be removed");

    drop(host);
    drop(tun);
    wait_for_adapter_gone(if_name);
}

/// Test 3: `Find-NetRoute 192.0.2.1` and `2001:db8::1` choose the TUN; an ordinary UDP socket's
/// packet arrives at the TUN reader (positive control), while a `ts_netns` socket's packet does
/// not.
#[tokio::test]
#[ignore = "requires Windows admin + wintun.dll"]
async fn live_03_tun_capture_vs_netns_bypass() {
    let if_name = "ts-live-03";
    let tun = Arc::new(create_async_tun(if_name));
    let tun_idx = wait_for_interface_index(if_name);
    let mut host = HostGuard::new();

    host.0
        .apply_routes(&base_routes(if_name, &["192.0.2.0/24"], &["2001:db8::/32"]))
        .expect("apply doc routes");

    assert_eq!(find_net_route_if_index("192.0.2.1"), tun_idx.get());
    assert_eq!(find_net_route_if_index("2001:db8::1"), tun_idx.get());

    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let tun_reader = tun.clone();
    let reader = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                res = tun_reader.recv(&mut buf) => {
                    match res {
                        Ok(n) => {
                            if tx.send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });

    // Positive control: ordinary UDP socket -> captured by TUN.
    let ordinary = UdpSocket::bind("0.0.0.0:0").unwrap();
    let tag_captured = b"TS-LIVE-CAPTURED-03";
    ordinary.send_to(tag_captured, "192.0.2.1:54321").unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut saw_captured = false;
    while Instant::now() < deadline {
        if let Ok(Some(pkt)) = tokio::time::timeout(Duration::from_millis(100), rx.recv()).await
            && pkt.windows(tag_captured.len()).any(|w| w == tag_captured)
        {
            saw_captured = true;
            break;
        }
    }
    assert!(
        saw_captured,
        "positive control failed: ordinary UDP packet to 192.0.2.1 was not received by TUN"
    );

    // Bypass check: `ts_netns`-bound UDP socket -> must NOT arrive at TUN.
    let bypass = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    ts_netns::apply_underlay_bypass(
        &SockRef::from(&bypass),
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
    )
    .unwrap();
    bypass
        .bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into())
        .unwrap();
    let bypass_udp: UdpSocket = bypass.into();
    let tag_bypass = b"TS-LIVE-BYPASSED-03";
    bypass_udp.send_to(tag_bypass, "192.0.2.1:54321").unwrap();

    // An ordinary packet sent after it proves that the reader still ran.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let tag_after = b"TS-LIVE-AFTER-03";
    ordinary.send_to(tag_after, "192.0.2.1:54321").unwrap();
    loop {
        let pkt = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("the packet after the bypass check did not arrive")
            .expect("the TUN reader stopped");
        assert!(
            !pkt.windows(tag_bypass.len()).any(|w| w == tag_bypass),
            "ts_netns-bound UDP packet leaked into the TUN!"
        );
        if pkt.windows(tag_after.len()).any(|w| w == tag_after) {
            break;
        }
    }

    let _ = stop_tx.send(true);
    drop(reader.await);
    drop(host);
    drop(tun);
    wait_for_adapter_gone(if_name);
}

/// Test 4: IPv4-only node (`self_v6: None`) requesting `::/0`: our `plan_routes` code selects the
/// placeholder address and Windows accepts both it and the IPv6 exit routes via
/// `fd7a:115c:a1e0::53`.
#[test]
#[ignore = "requires Windows admin + wintun.dll"]
fn live_04_ipv4_only_placeholder_and_ipv6_route() {
    let if_name = "ts-live-04";
    let tun = create_tun(if_name);
    let mut host = HostGuard::new();

    // Pass self_v6: None and request ::/0 so plan_routes itself chooses the placeholder address.
    let routes = HostRoutes {
        if_name: if_name.to_owned(),
        self_v4: "100.64.0.1/32".parse().unwrap(),
        self_v6: None,
        routed: vec!["192.0.2.0/24".parse().unwrap()],
        routed_v6: vec!["::/0".parse().unwrap()],
        ..Default::default()
    };
    host.0
        .apply_routes(&routes)
        .expect("Windows must accept placeholder IPv6 address chosen by plan_routes and ::/0");

    let expected_placeholder: Ipv6Addr = "fd7a:115c:a1e0:ab12:4843:cd96:6200::".parse().unwrap();
    let v6_addrs = ps(&format!(
        "(Get-NetIPAddress -InterfaceAlias '{if_name}' -AddressFamily IPv6).IPAddress"
    ));
    assert!(
        v6_addrs
            .lines()
            .filter_map(|l| l.trim().parse::<Ipv6Addr>().ok())
            .any(|ip| ip == expected_placeholder),
        "expected placeholder IPv6 address {expected_placeholder} on {if_name}, got: {v6_addrs:?}"
    );
    let next_hop_lo = ps(&format!(
        "(Get-NetRoute -InterfaceAlias '{if_name}' -DestinationPrefix '::/1').NextHop"
    ));
    let next_hop_hi = ps(&format!(
        "(Get-NetRoute -InterfaceAlias '{if_name}' -DestinationPrefix '8000::/1').NextHop"
    ));
    assert_eq!(next_hop_lo.trim(), "fd7a:115c:a1e0::53");
    assert_eq!(next_hop_hi.trim(), "fd7a:115c:a1e0::53");

    drop(host);
    drop(tun);
    wait_for_adapter_gone(if_name);
}

/// Test 5: disable `ms_tcpip6` on the TUN adapter only, confirm IPv6 is disabled, apply an IPv4
/// and IPv6 route: the IPv4 route is installed, no IPv6 route is installed, and clearing the plan
/// leaves nothing behind.
#[test]
#[ignore = "requires Windows admin + wintun.dll"]
fn live_05_ipv6_disabled_captures_ipv4_and_clears_cleanly() {
    let if_name = "ts-live-05";
    let tun = create_tun(if_name);
    let mut host = HostGuard::new();

    ps(&format!(
        "Disable-NetAdapterBinding -Name '{if_name}' -ComponentID ms_tcpip6"
    ));
    let enabled = ps(&format!(
        "(Get-NetAdapterBinding -Name '{if_name}' -ComponentID ms_tcpip6).Enabled"
    ));
    assert!(
        enabled.eq_ignore_ascii_case("False"),
        "expected ms_tcpip6 to be disabled on {if_name}, got {enabled:?}"
    );

    host.0
        .apply_routes(&base_routes(if_name, &["192.0.2.0/24"], &["2001:db8::/32"]))
        .expect("IPv4 route should install even with ms_tcpip6 disabled");

    let v4_present = exists(&format!(
        "Get-NetRoute -InterfaceAlias '{if_name}' -DestinationPrefix '192.0.2.0/24'"
    ));
    assert!(v4_present, "192.0.2.0/24 must be installed");
    let v6_present = exists(&format!(
        "Get-NetRoute -InterfaceAlias '{if_name}' -DestinationPrefix '2001:db8::/32'"
    ));
    assert!(
        !v6_present,
        "2001:db8::/32 must not be installed with ms_tcpip6 disabled"
    );

    // Clear the plan and verify nothing stays.
    host.0
        .apply_routes(&base_routes(if_name, &[], &[]))
        .expect("clear routes");
    let v4_still = exists(&format!(
        "Get-NetRoute -InterfaceAlias '{if_name}' -DestinationPrefix '192.0.2.0/24'"
    ));
    assert!(!v4_still, "192.0.2.0/24 must be removed on clear");

    drop(host);
    drop(tun);
    wait_for_adapter_gone(if_name);
}

/// Test 6: overlap: put `198.51.100.0/24` on a second test adapter (waiting until Preferred) and
/// the same prefix on the TUN; record which wins with full route/interface diagnostics, then add
/// `198.51.100.0/25` on the second adapter and assert it wins.
#[test]
#[ignore = "requires Windows admin + wintun.dll"]
fn live_06_overlap_same_prefix_and_more_specific() {
    let tun_name = "ts-live-06-tun";
    let lan_name = "ts-live-06-lan";
    let tun = create_tun(tun_name);
    let lan = create_tun(lan_name);
    let tun_idx = wait_for_interface_index(tun_name);
    let lan_idx = wait_for_interface_index(lan_name);
    let mut host = HostGuard::new();

    ps(&format!(
        "New-NetIPAddress -InterfaceAlias '{lan_name}' -IPAddress 198.51.100.2 -PrefixLength 24 -SkipAsSource $false | Out-Null"
    ));
    wait_for_address_preferred(lan_name, "198.51.100.2");

    host.0
        .apply_routes(&base_routes(tun_name, &["198.51.100.0/24"], &[]))
        .expect("install overlapping /24 on TUN");

    let diag = ps(&format!(
        "Get-NetIPAddress -InterfaceAlias '{lan_name}','{tun_name}' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Format-Table InterfaceAlias,IPAddress,AddressState,PrefixLength | Out-String; \
         Get-NetIPInterface -InterfaceAlias '{lan_name}','{tun_name}' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Format-Table InterfaceAlias,InterfaceIndex,InterfaceMetric,ConnectionState | Out-String; \
         Get-NetRoute -DestinationPrefix '198.51.100.0/24' -ErrorAction SilentlyContinue | Format-Table InterfaceAlias,InterfaceIndex,DestinationPrefix,NextHop,RouteMetric,State | Out-String; \
         exit 0"
    ));
    eprintln!("live_06 diagnostics before /25:\n{diag}");

    let same_prefix_winner = find_net_route_if_index("198.51.100.10");
    eprintln!(
        "live_06: equal-prefix 198.51.100.0/24 winner={same_prefix_winner} (tun={}, lan={})",
        tun_idx.get(),
        lan_idx.get()
    );
    assert!(
        same_prefix_winner == tun_idx.get() || same_prefix_winner == lan_idx.get(),
        "unexpected winner {same_prefix_winner}"
    );

    // Add a more specific /25 on the second adapter: longest prefix must win.
    ps(&format!(
        "New-NetRoute -InterfaceAlias '{lan_name}' -DestinationPrefix '198.51.100.0/25' -NextHop '0.0.0.0' | Out-Null"
    ));
    let diag_after = ps(
        "Get-NetRoute -DestinationPrefix '198.51.100.0/24','198.51.100.0/25' -ErrorAction SilentlyContinue | Format-Table InterfaceAlias,InterfaceIndex,DestinationPrefix,NextHop,RouteMetric,State | Out-String; exit 0",
    );
    eprintln!("live_06 diagnostics after /25:\n{diag_after}");

    let more_specific_winner = find_net_route_if_index("198.51.100.10");
    assert_eq!(
        more_specific_winner,
        lan_idx.get(),
        "more specific /25 on second adapter must win over TUN /24"
    );

    drop(host);
    drop(tun);
    drop(lan);
    wait_for_adapter_gone(tun_name);
    wait_for_adapter_gone(lan_name);
}

/// Test 7: monitor: adding an address to a second adapter emits an event; our own TUN route
/// changes emit no major change.
#[tokio::test]
#[ignore = "requires Windows admin + wintun.dll"]
async fn live_07_netmon_external_event_and_own_route_filter() {
    let tun_name = "ts-live-07-tun";
    let ext_name = "ts-live-07-ext";
    let tun = create_tun(tun_name);
    let ext = create_tun(ext_name);
    let mut host = HostGuard::new();

    // Register our TUN LUID with ts_netmon via initial apply.
    host.0
        .apply_routes(&base_routes(tun_name, &["192.0.2.0/24"], &[]))
        .expect("initial apply");

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let (mut rx, _handle) = ts_netmon::watch_changes(
        shutdown_rx,
        ts_netmon::windows::subscribe,
        ts_netmon::windows::snapshot,
    );

    // Let initial snapshot settle.
    tokio::time::sleep(Duration::from_millis(600)).await;
    while rx.try_recv().is_ok() {}

    // Our own TUN route changes must not emit a Major link change.
    host.0
        .apply_routes(&base_routes(
            tun_name,
            &["192.0.2.0/24", "203.0.113.0/24"],
            &[],
        ))
        .expect("own route change");
    let quiet = tokio::time::sleep(Duration::from_millis(1500));
    tokio::pin!(quiet);
    loop {
        tokio::select! {
            () = &mut quiet => break,
            ev = rx.recv() => assert_ne!(
                ev.expect("monitor channel closed").action(),
                ts_netmon::LinkAction::Major,
                "own TUN route change must not trigger a Major link change"
            ),
        }
    }

    // Adding an address to an external adapter is a Major link change.
    ps(&format!(
        "New-NetIPAddress -InterfaceAlias '{ext_name}' -IPAddress 198.51.100.5 -PrefixLength 24 | Out-Null"
    ));
    tokio::time::timeout(Duration::from_secs(5), async {
        while rx.recv().await.expect("monitor channel closed").action()
            != ts_netmon::LinkAction::Major
        {}
    })
    .await
    .expect("timed out waiting for a Major link change from the external adapter");

    let _ = shutdown_tx.send(true);
    drop(host);
    drop(tun);
    drop(ext);
    wait_for_adapter_gone(tun_name);
    wait_for_adapter_gone(ext_name);
}

/// Build a minimal IPv4+UDP DNS A-record response (`192.0.2.42`) for an incoming IPv4+UDP query.
fn build_dns_a_reply(query_ip_pkt: &[u8]) -> Option<Vec<u8>> {
    if query_ip_pkt.len() < 28 || (query_ip_pkt[0] >> 4) != 4 || query_ip_pkt[9] != 17 {
        return None;
    }
    let ihl = ((query_ip_pkt[0] & 0x0f) as usize) * 4;
    if query_ip_pkt.len() < ihl + 8 + 12 {
        return None;
    }
    let src_ip: [u8; 4] = query_ip_pkt[12..16].try_into().ok()?;
    let dst_ip: [u8; 4] = query_ip_pkt[16..20].try_into().ok()?;
    let src_port = u16::from_be_bytes([query_ip_pkt[ihl], query_ip_pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([query_ip_pkt[ihl + 2], query_ip_pkt[ihl + 3]]);
    if dst_port != 53 {
        return None;
    }
    let dns = &query_ip_pkt[ihl + 8..];
    // Find end of QNAME + QTYPE(2) + QCLASS(2).
    let mut pos = 12;
    while pos < dns.len() {
        let len = dns[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        pos += len;
    }
    if pos + 4 > dns.len() {
        return None;
    }
    let question = &dns[12..pos + 4];
    let mut resp_dns = Vec::with_capacity(12 + question.len() + 16);
    resp_dns.extend_from_slice(&dns[0..2]); // TXID
    resp_dns.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, NOERROR
    resp_dns.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp_dns.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    resp_dns.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    resp_dns.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    resp_dns.extend_from_slice(question);
    // Answer: pointer to 0x000c, TYPE A (1), CLASS IN (1), TTL 60, RDLENGTH 4, 192.0.2.42
    resp_dns.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
    resp_dns.extend_from_slice(&60u32.to_be_bytes());
    resp_dns.extend_from_slice(&4u16.to_be_bytes());
    resp_dns.extend_from_slice(&[192, 0, 2, 42]);

    let udp_len = (8 + resp_dns.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.extend_from_slice(&[0x45, 0x00]);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00, 0x40, 0x00, 64, 17, 0x00, 0x00]);
    pkt.extend_from_slice(&dst_ip); // reply src = original dst (100.100.100.100)
    pkt.extend_from_slice(&src_ip); // reply dst = original src (100.64.0.1)
    // IPv4 header checksum
    let mut sum = 0u32;
    for chunk in pkt.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    // UDP header (checksum 0 is valid for IPv4)
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&resp_dns);
    Some(pkt)
}

/// Test 8: DNS: NRPT rule for `.example.test` with a responder behind the TUN answers
/// `Resolve-DnsName a.example.test`, and TUN-bound IPv4 and IPv6 sockets send into the TUN even
/// when a second adapter holds a more specific route for the same destinations.
#[tokio::test]
#[ignore = "requires Windows admin + wintun.dll"]
async fn live_08_nrpt_split_dns_and_tun_bound_socket() {
    let if_name = "ts-live-08";
    let other_name = "ts-live-08-other";
    let tun = Arc::new(create_async_tun(if_name));
    let other = create_tun(other_name);
    let tun_idx = wait_for_interface_index(if_name);
    let mut host = HostGuard::new();

    host.0
        .apply_routes(&base_routes(
            if_name,
            &["100.100.100.100/32", "192.0.2.0/24"],
            &["2001:db8::/32"],
        ))
        .expect("apply DNS routes");
    host.0
        .apply_dns(&HostDns {
            if_name: if_name.to_owned(),
            nameservers: vec![IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100))],
            search_domains: vec![],
            match_domains: vec!["example.test".to_owned()],
        })
        .expect("apply split NRPT rule for .example.test");

    // Put more specific routes on a second adapter for 192.0.2.53/32 and 2001:db8::53/128 so an
    // unbound socket would NOT go to the TUN; only IP_UNICAST_IF / IPV6_UNICAST_IF sends them in.
    ps(&format!(
        "New-NetIPAddress -InterfaceAlias '{other_name}' -IPAddress 192.0.2.10 -PrefixLength 24 | Out-Null; \
         New-NetRoute -InterfaceAlias '{other_name}' -DestinationPrefix '192.0.2.53/32' -NextHop '0.0.0.0' | Out-Null; \
         New-NetIPAddress -InterfaceAlias '{other_name}' -IPAddress '2001:db8::10' -PrefixLength 64 | Out-Null; \
         New-NetRoute -InterfaceAlias '{other_name}' -DestinationPrefix '2001:db8::53/128' -NextHop '::' | Out-Null"
    ));
    wait_for_address_preferred(other_name, "192.0.2.10");

    let tun_tag_v4 = b"TS-LIVE-TUN-BOUND-V4-08";
    let tun_tag_v6 = b"TS-LIVE-TUN-BOUND-V6-08";
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let (v4_tx, mut v4_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let (v6_tx, mut v6_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let tun_reader = tun.clone();
    let responder = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                res = tun_reader.recv(&mut buf) => {
                    let Ok(n) = res else { break };
                    let pkt = &buf[..n];
                    if pkt.windows(tun_tag_v4.len()).any(|w| w == tun_tag_v4) {
                        let _ = v4_tx.send(());
                    }
                    if pkt.windows(tun_tag_v6.len()).any(|w| w == tun_tag_v6) {
                        let _ = v6_tx.send(());
                    }
                    if let Some(reply) = build_dns_a_reply(pkt) {
                        drop(tun_reader.send(&reply).await);
                    }
                }
            }
        }
    });

    let resolved = tokio::task::spawn_blocking(|| {
        ps("(Resolve-DnsName -Name 'a.example.test' -Type A -DnsOnly | Select-Object -First 1).IPAddress")
    })
    .await
    .unwrap();
    assert_eq!(
        resolved.trim(),
        "192.0.2.42",
        "NRPT split DNS query should be answered by responder behind TUN"
    );

    // TUN-bound IPv4 socket overrides the /32 on `ts-live-08-other`.
    let s4 = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    ts_netns::bind_to_interface_index(&s4, tun_idx, false).unwrap();
    s4.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into())
        .unwrap();
    let udp4: UdpSocket = s4.into();
    udp4.send_to(tun_tag_v4, "192.0.2.53:53").unwrap();
    tokio::time::timeout(Duration::from_secs(3), v4_rx.recv())
        .await
        .expect("timed out waiting for TUN-bound IPv4 packet")
        .expect("v4 channel closed");

    // TUN-bound IPv6 socket overrides the /128 on `ts-live-08-other`.
    let s6 = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    s6.set_only_v6(true).unwrap();
    ts_netns::bind_to_interface_index(&s6, tun_idx, true).unwrap();
    s6.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())
        .unwrap();
    let udp6: UdpSocket = s6.into();
    udp6.send_to(tun_tag_v6, "[2001:db8::53]:53").unwrap();
    tokio::time::timeout(Duration::from_secs(3), v6_rx.recv())
        .await
        .expect("timed out waiting for TUN-bound IPv6 packet")
        .expect("v6 channel closed");

    let _ = stop_tx.send(true);
    drop(responder.await);
    drop(host);
    drop(tun);
    drop(other);
    wait_for_adapter_gone(if_name);
    wait_for_adapter_gone(other_name);
}

/// Test 9: brief (<= 5 s) real `/1` exit routes + root NRPT rule in one process: check
/// `Find-NetRoute` for `1.1.1.1` and `2606:4700:4700::1111`, check interface metric is 0, check a
/// `ts_netns` TCP dial to `1.1.1.1:443`, then remove everything immediately and write results to
/// a local file.
#[test]
#[ignore = "requires Windows admin + wintun.dll"]
fn live_09_brief_exit_routes_and_root_nrpt_with_netns_dial() {
    let if_name = "ts-live-09";
    let tun = create_tun(if_name);
    let tun_idx = wait_for_interface_index(if_name);
    let mut host = HostGuard::new();

    let log_path: PathBuf = env::temp_dir().join("ts-live-09.log");
    let start = Instant::now();

    let exit_routes = base_routes(if_name, &["0.0.0.0/0", "100.100.100.100/32"], &["::/0"]);
    let route_res = host.0.apply_routes(&exit_routes);
    let dns_res = host.0.apply_dns(&HostDns {
        if_name: if_name.to_owned(),
        nameservers: vec![IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100))],
        search_domains: vec![],
        match_domains: vec![ts_host_net::PRIMARY_RESOLVER_DOMAIN.to_owned()],
    });

    let v4_route_idx = find_net_route_if_index("1.1.1.1");
    let v6_route_idx = find_net_route_if_index("2606:4700:4700::1111");
    let (v4_auto_metric, v4_metric) = ipv4_interface_metric(if_name);

    // Dial 1.1.1.1:443 over a ts_netns-bound TCP socket (bypasses the TUN).
    let tcp = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    ts_netns::apply_underlay_bypass(
        &SockRef::from(&tcp),
        SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443)),
    )
    .unwrap();
    let dial_res = tcp.connect_timeout(
        &SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443)).into(),
        Duration::from_secs(3),
    );
    drop(tcp);

    // Another program deletes one IPv6 half: the exit routes are incomplete until the next apply.
    let complete = host.0.has_exit_routes();
    let deleted = ps_ok(&format!(
        "Remove-NetRoute -InterfaceAlias '{if_name}' -DestinationPrefix '::/1' -Confirm:$false -ErrorAction Stop"
    ));
    let incomplete = !host.0.has_exit_routes();
    let again_res = host.0.apply_routes(&exit_routes);
    let complete_again = host.0.has_exit_routes();

    // Tear down immediately before asserting or logging.
    drop(host);
    drop(tun);
    let elapsed = start.elapsed();
    wait_for_adapter_gone(if_name);

    let report = format!(
        "elapsed_ms={}\nroute_res={route_res:?}\ndns_res={dns_res:?}\ntun_idx={tun_idx}\nv4_route_idx={v4_route_idx}\nv6_route_idx={v6_route_idx}\nv4_auto_metric={v4_auto_metric}\nv4_metric={v4_metric}\ndial_res={dial_res:?}\n",
        elapsed.as_millis()
    );
    drop(fs::write(&log_path, &report));
    eprintln!("live_09 report ({}):\n{report}", log_path.display());

    route_res.expect("apply real /1 exit routes");
    dns_res.expect("apply root NRPT rule");
    assert_eq!(v4_route_idx, tun_idx.get(), "1.1.1.1 must route to TUN");
    assert!(
        !v4_auto_metric && v4_metric == 0,
        "TUN IPv4 interface metric should be manual 0 when default routes are installed (auto={v4_auto_metric}, metric={v4_metric})"
    );
    assert_eq!(
        v6_route_idx,
        tun_idx.get(),
        "2606:4700:4700::1111 must route to TUN"
    );
    again_res.expect("apply the exit routes again");
    assert_eq!(
        (complete, deleted, incomplete, complete_again),
        (true, true, true, true),
        "exit routes complete, ::/1 deleted, incomplete, complete again"
    );
    dial_res
        .expect("ts_netns-bound TCP dial to 1.1.1.1:443 must succeed while exit routes are active");
    assert!(
        elapsed <= Duration::from_secs(5),
        "live_09 active window took {:?} (> 5s)",
        elapsed
    );
}

/// Test 10: crash: spawn a child process that creates a TUN, route, and `.example.test` NRPT rule;
/// force-kill it, verify the adapter & route are gone while the NRPT rule remains, then call
/// `clean_up_dns` and verify the rule is gone.
#[test]
#[ignore = "requires Windows admin + wintun.dll"]
fn live_10_crash_leaves_nrpt_and_clean_up_dns_repairs() {
    let ready_file = env::temp_dir().join("ts-live-10-ready.txt");
    drop(fs::remove_file(&ready_file));

    if env::var_os("TS_LIVE_CRASH_CHILD").is_some() {
        let if_name = "ts-live-10";
        let _tun = create_tun(if_name);
        let mut host = host_net().expect("child host_net");
        host.apply_routes(&base_routes(
            if_name,
            &["100.100.100.100/32", "192.0.2.0/24"],
            &[],
        ))
        .expect("child apply_routes");
        host.apply_dns(&HostDns {
            if_name: if_name.to_owned(),
            nameservers: vec![IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100))],
            search_domains: vec![],
            match_domains: vec!["example.test".to_owned()],
        })
        .expect("child apply_dns");
        fs::write(&ready_file, "ready").unwrap();
        // Sleep until parent kills us with Stop-Process -Force (never runs teardown).
        std::thread::sleep(Duration::from_secs(60));
        return;
    }

    let exe = env::current_exe().expect("current_exe");
    let child = Command::new(exe)
        .args([
            "--exact",
            "live_10_crash_leaves_nrpt_and_clean_up_dns_repairs",
            "--ignored",
            "--nocapture",
        ])
        .env("TS_LIVE_CRASH_CHILD", "1")
        .spawn()
        .expect("spawn crash child");
    let mut child = CrashChild(child);

    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready_file.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for crash child to become ready"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let pid = child.0.id();
    ps(&format!("Stop-Process -Id {pid} -Force"));
    drop(child.0.wait());
    drop(fs::remove_file(&ready_file));

    wait_for_adapter_gone("ts-live-10");

    let route_still = exists("Get-NetRoute -DestinationPrefix '192.0.2.0/24'");
    assert!(
        !route_still,
        "192.0.2.0/24 should disappear when crashed process exits"
    );

    let rule_before = ps(
        "@(Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains '.example.test' }).Count",
    );
    assert!(
        rule_before.trim().parse::<u32>().unwrap_or(0) >= 1,
        "NRPT rule for .example.test should survive a crash (got {rule_before:?})"
    );

    clean_up_dns().expect("clean_up_dns");

    let rule_after = ps(
        "@(Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains '.example.test' }).Count",
    );
    assert_eq!(
        rule_after.trim().parse::<u32>().unwrap_or(0),
        0,
        "clean_up_dns must remove the leftover .example.test NRPT rule"
    );
}

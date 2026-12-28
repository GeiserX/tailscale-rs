//! Loopback fake UPnP-IGD server and end-to-end Go-parity tests (ported from Go Tailscale
//! v1.106.0 `net/portmapper/upnp_test.go` and `net/portmapper/select_test.go`).

use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    num::{NonZeroU16, NonZeroU32},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::Instant,
};

use super::{FakeRouter, ManualClock, RouterOptions, ScriptedLookup, TestCap, TestCaps};
use crate::{
    Client, Config, Gateway, PolicyHandle,
    oneshot::{Proto, ProtoSet},
    probe_tool::{ProbeOptions, run_with},
    upnp::{self, LocationUrl},
};

type SoapHandler = Arc<dyn Fn(&str, &str) -> (u16, String) + Send + Sync>;
type RuleTable = Arc<Mutex<Vec<(u16, u16, String, String)>>>;

/// The port that a fake `WANIPConnection:2` router chooses itself. The client asks for a random port
/// from 1024 up, so a fixed port in these tests is below that: it can never be the requested one.
const ROUTER_PORT: u16 = 501;

struct FakeUpnpServer {
    ssdp_addr: SocketAddr,
    http_port: u16,
    ssdp_task: JoinHandle<()>,
    http_task: JoinHandle<()>,
}

impl FakeUpnpServer {
    async fn start(root_desc: String, usn: String, control: HashMap<String, SoapHandler>) -> Self {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let http_port = tcp.local_addr().unwrap().port();
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let ssdp_addr = udp.local_addr().unwrap();

        let location = format!("http://127.0.0.1:{http_port}/rootDesc.xml");
        let disco_reply = format!(
            "HTTP/1.1 200 OK\r\n\
             CACHE-CONTROL: max-age=120\r\n\
             ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
             USN: {usn}\r\n\
             EXT:\r\n\
             SERVER: TestRouter/1.0 UPnP/1.1 MiniUPnPd/2.2.1\r\n\
             LOCATION: {location}\r\n\r\n"
        );

        let ssdp_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((_n, src)) = udp.recv_from(&mut buf).await {
                drop(udp.send_to(disco_reply.as_bytes(), src).await);
            }
        });

        let root_desc = Arc::new(root_desc);
        let control = Arc::new(control);
        let http_task = tokio::spawn(async move {
            while let Ok((stream, _)) = tcp.accept().await {
                let root_desc = root_desc.clone();
                let control = control.clone();
                tokio::spawn(async move {
                    handle_http_conn(stream, &root_desc, &control).await;
                });
            }
        });

        Self {
            ssdp_addr,
            http_port,
            ssdp_task,
            http_task,
        }
    }

    fn shutdown(self) {
        self.ssdp_task.abort();
        self.http_task.abort();
    }
}

async fn handle_http_conn(
    stream: TcpStream,
    root_desc: &str,
    control: &HashMap<String, SoapHandler>,
) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        if stream.readable().await.is_err() {
            return;
        }
        match stream.try_read(&mut buf) {
            Ok(0) => return,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => return,
        }
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };

    let header_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut req_parts = req_line.split_whitespace();
    let _method = req_parts.next().unwrap_or("");
    let path = req_parts.next().unwrap_or("/");

    let mut content_len = 0usize;
    let mut soap_action = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            } else if k.trim().eq_ignore_ascii_case("soapaction") {
                soap_action = v.trim().trim_matches('"').to_owned();
            }
        }
    }

    while raw.len() < header_end + 4 + content_len {
        if stream.readable().await.is_err() {
            break;
        }
        match stream.try_read(&mut buf) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => break,
        }
    }
    let body = String::from_utf8_lossy(&raw[header_end + 4..]).into_owned();

    let (status, resp_body) = if path == "/rootDesc.xml" {
        (200, root_desc.to_owned())
    } else if let Some(handler) = control.get(path) {
        let action = soap_action.rsplit_once('#').map_or("", |(_, a)| a);
        handler(action, &body)
    } else {
        (404, "not found".to_owned())
    };
    if status == 1 {
        // Simulate a dead/hanging gateway without blocking a Tokio worker thread.
        tokio::time::sleep(Duration::from_secs(20)).await;
        return;
    }
    if status == 0 {
        // Simulate a lost HTTP response (connection closed after the router handled the request).
        return;
    }

    let status_text = match status {
        200 => "OK",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {status_text}\r\n\
         Content-Type: text/xml; charset=\"utf-8\"\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {resp_body}",
        resp_body.len()
    );
    let bytes = resp.as_bytes();
    let mut written = 0;
    while written < bytes.len() {
        if stream.writable().await.is_err() {
            break;
        }
        match stream.try_write(&bytes[written..]) {
            Ok(0) => break,
            Ok(n) => written += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => break,
        }
    }
}

const GW: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
const ME: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 20);

fn test_gw() -> Gateway {
    Gateway {
        gw: GW,
        self_ip: ME,
        prefix_len: 24,
        if_index: 4,
        if_name: "en0".to_owned(),
    }
}

const TEST_ROOT_DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>Test Router</friendlyName>
    <manufacturer>Test</manufacturer>
    <deviceList>
      <device>
        <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
        <deviceList>
          <device>
            <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
            <serviceList>
              <service>
                <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
                <controlURL>/ctl/IPConn</controlURL>
              </service>
            </serviceList>
          </device>
        </deviceList>
      </device>
    </deviceList>
  </device>
</root>"#;

const WANIP2_ROOT_DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:2</deviceType>
    <friendlyName>OnHub</friendlyName>
    <manufacturer>Google</manufacturer>
    <deviceList>
      <device>
        <deviceType>urn:schemas-upnp-org:device:WANDevice:2</deviceType>
        <deviceList>
          <device>
            <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:2</deviceType>
            <serviceList>
              <service>
                <serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>
                <controlURL>/ctl/IPConn</controlURL>
              </service>
            </serviceList>
          </device>
        </deviceList>
      </device>
    </deviceList>
  </device>
</root>"#;

const HUAWEI_LEGACY_ROOT_DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:dslforum-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>HG531 V1</friendlyName>
    <manufacturer>Huawei Technologies Co., Ltd.</manufacturer>
    <deviceList>
      <device>
        <deviceType>urn:dslforum-org:device:WANDevice:1</deviceType>
        <deviceList>
          <device>
            <deviceType>urn:dslforum-org:device:WANConnectionDevice:1</deviceType>
            <serviceList>
              <service>
                <serviceType>urn:dslforum-org:service:WANPPPConnection:1</serviceType>
                <controlURL>/ctrlt/WANPPPConnection_1</controlURL>
              </service>
            </serviceList>
          </device>
        </deviceList>
      </device>
    </deviceList>
  </device>
</root>"#;

const TWO_SVC_ROOT_DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>MikroTik Router</friendlyName>
    <manufacturer>MikroTik</manufacturer>
    <deviceList>
      <device>
        <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
        <deviceList>
          <device>
            <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
            <serviceList>
              <service>
                <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
                <controlURL>/upnp/control/yomkmsnooi/wanipconn-1</controlURL>
              </service>
            </serviceList>
          </device>
        </deviceList>
      </device>
      <device>
        <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
        <deviceList>
          <device>
            <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
            <serviceList>
              <service>
                <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
                <controlURL>/upnp/control/xstnsgeuyh/wanipconn-7</controlURL>
              </service>
            </serviceList>
          </device>
        </deviceList>
      </device>
    </deviceList>
  </device>
</root>"#;

const NO_SUPPORTED_ROOT_DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <serviceList>
      <service>
        <serviceType>urn:example:service:SomethingElse:1</serviceType>
        <controlURL>/ctl/other</controlURL>
      </service>
    </serviceList>
  </device>
</root>"#;

fn resp_ext_ip(ip: &str) -> String {
    format!(
        r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewExternalIPAddress>{ip}</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>"#
    )
}

fn resp_status(status: &str) -> String {
    format!(
        r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetStatusInfoResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewConnectionStatus>{status}</NewConnectionStatus><NewLastConnectionError>ERROR_NONE</NewLastConnectionError><NewUptime>9999</NewUptime></u:GetStatusInfoResponse></s:Body></s:Envelope>"#
    )
}

fn resp_fault(code: i32, desc: &str) -> String {
    format!(
        r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultCode>s:Client</faultCode><faultString>UPnPError</faultString><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>{code}</errorCode><errorDescription>{desc}</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>"#
    )
}

const RESP_ADD_OK: &str = r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:AddPortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"/></s:Body></s:Envelope>"#;
const RESP_DEL_OK: &str = r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:DeletePortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"/></s:Body></s:Envelope>"#;

async fn wait_for<F: Fn() -> bool>(what: &str, pred: F) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !pred() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// UPnP-only router: probe discovers UPnP, Client maps via UPnP, renews the same port,
/// and releases it with SOAP DeletePortMapping on close().
#[tokio::test]
async fn upnp_only_router_full_lifecycle() {
    let deleted_ports: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
    let add_calls = Arc::new(AtomicUsize::new(0));
    let deleted_ports_c = deleted_ports.clone();
    let add_calls_c = add_calls.clone();

    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(move |action, body| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.42")),
            "AddPortMapping" => {
                assert!(body.contains("<NewProtocol>UDP</NewProtocol>"));
                assert!(body.contains("<NewInternalPort>41642</NewInternalPort>"));
                assert!(body.contains("<NewInternalClient>192.168.1.20</NewInternalClient>"));
                add_calls_c.fetch_add(1, Ordering::SeqCst);
                (200, RESP_ADD_OK.to_owned())
            }
            "DeletePortMapping" => {
                if let Some(start) = body.find("<NewExternalPort>") {
                    let rest = &body[start + "<NewExternalPort>".len()..];
                    if let Some(end) = rest.find('<')
                        && let Ok(p) = rest[..end].parse::<u16>()
                    {
                        deleted_ports_c.lock().unwrap().push(p);
                    }
                }
                (200, RESP_DEL_OK.to_owned())
            }
            other => panic!("unexpected SOAP action {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        TEST_ROOT_DESC.to_owned(),
        "uuid:test-1::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
        control,
    )
    .await;

    // Fake PXP router with BOTH PMP and PCP disabled (simulates a UPnP-only router).
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();

    let caps = TestCaps::new();
    caps.add(GW, pxp_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let lookup = ScriptedLookup::new(test_gw());
    let clock = ManualClock::new();

    let (client, rx) = Client::new(Config {
        lookup,
        caps,
        clock: clock.clone(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();

    assert_eq!(client.tick().await, None);
    wait_for("UPnP mapping", || rx.borrow().mapping.is_some()).await;

    let state = rx.borrow().clone();
    assert_eq!(state.facets.pmp, Some(false));
    assert_eq!(state.facets.pcp, Some(false));
    assert_eq!(state.facets.upnp, Some(true));
    let mapped = state.mapping.unwrap();
    assert_eq!(mapped.proto, Proto::Upnp);
    assert_eq!(*mapped.external.ip(), Ipv4Addr::new(198, 51, 100, 42));
    assert!(mapped.external.port() >= 1024);
    assert!(state.advertise);
    assert_eq!(add_calls.load(Ordering::SeqCst), 1);

    // Advance past half-lease and renew: should reuse the same external port.
    clock.advance(Duration::from_secs(3700));
    let _ = client.tick().await;
    wait_for("UPnP renewal", || {
        rx.borrow()
            .mapping
            .is_some_and(|m| m.expires_at > mapped.expires_at)
    })
    .await;
    assert_eq!(add_calls.load(Ordering::SeqCst), 2);
    let renewed = rx.borrow().mapping.unwrap();
    assert_eq!(renewed.external, mapped.external);

    // Close must send SOAP DeletePortMapping for the exact mapped external port.
    client.close(Duration::from_secs(2)).await;
    assert_eq!(*deleted_ports.lock().unwrap(), vec![mapped.external.port()]);

    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// Go selection order: PMP beats UPnP; PCP beats UPnP when PMP is absent.
#[tokio::test]
async fn selection_order_prefers_pmp_then_pcp_then_upnp() {
    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(|action, _| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.99")),
            "AddPortMapping" => (200, RESP_ADD_OK.to_owned()),
            "DeletePortMapping" => (200, RESP_DEL_OK.to_owned()),
            _ => (500, String::new()),
        }),
    );
    let upnp_srv = FakeUpnpServer::start(
        TEST_ROOT_DESC.to_owned(),
        "uuid:sel::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
        control,
    )
    .await;

    // 1. PMP + UPnP -> picks PMP.
    {
        let pxp = FakeRouter::start(RouterOptions {
            pmp: true,
            pcp: false,
            ..RouterOptions::default()
        })
        .await
        .unwrap();
        let caps = TestCaps::new();
        caps.add(GW, pxp.endpoint());
        caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
        let (client, rx) = Client::new(Config {
            lookup: ScriptedLookup::new(test_gw()),
            caps,
            clock: ManualClock::new(),
            protos: ProtoSet::BOTH,
            advertise_nonpublic_external: true,
            lifetime: NonZeroU32::new(7200).unwrap(),
        });
        client.set_upnp_enabled(true);
        client.set_local_port(41642).unwrap();
        let _ = client.tick().await;
        wait_for("PMP mapping", || rx.borrow().mapping.is_some()).await;
        assert_eq!(rx.borrow().mapping.unwrap().proto, Proto::Pmp);
        assert_eq!(rx.borrow().facets.upnp, Some(true));
        client.close(Duration::from_secs(1)).await;
        pxp.shutdown().await;
    }

    // 2. PCP + UPnP (no PMP) -> picks PCP.
    {
        let pxp = FakeRouter::start(RouterOptions {
            pmp: false,
            pcp: true,
            ..RouterOptions::default()
        })
        .await
        .unwrap();
        let caps = TestCaps::new();
        caps.add(GW, pxp.endpoint());
        caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
        let (client, rx) = Client::new(Config {
            lookup: ScriptedLookup::new(test_gw()),
            caps,
            clock: ManualClock::new(),
            protos: ProtoSet::BOTH,
            advertise_nonpublic_external: true,
            lifetime: NonZeroU32::new(7200).unwrap(),
        });
        client.set_upnp_enabled(true);
        client.set_local_port(41642).unwrap();
        let _ = client.tick().await;
        wait_for("PCP mapping", || rx.borrow().mapping.is_some()).await;
        assert_eq!(rx.borrow().mapping.unwrap().proto, Proto::Pcp);
        assert_eq!(rx.borrow().facets.upnp, Some(true));
        client.close(Duration::from_secs(1)).await;
        pxp.shutdown().await;
    }

    upnp_srv.shutdown();
}

/// Go upnp_test.go TestGetUPnPPortMapping_LeaseDuration: error 725 and 402 retry with lease 0.
#[tokio::test]
async fn permanent_lease_fallback_on_725_and_402() {
    for (code, desc) in [(725, "OnlyPermanentLeasesSupported"), (402, "Invalid Args")] {
        let saw_timed = Arc::new(AtomicBool::new(false));
        let saw_perm = Arc::new(AtomicBool::new(false));
        let saw_timed_c = saw_timed.clone();
        let saw_perm_c = saw_perm.clone();

        let mut control: HashMap<String, SoapHandler> = HashMap::new();
        control.insert(
            "/ctl/IPConn".to_owned(),
            Arc::new(move |action, body| match action {
                "GetExternalIPAddress" => (200, resp_ext_ip("123.123.123.123")),
                "AddPortMapping" => {
                    if !body.contains("<NewLeaseDuration>0</NewLeaseDuration>") {
                        saw_timed_c.store(true, Ordering::SeqCst);
                        (500, resp_fault(code, desc))
                    } else {
                        saw_perm_c.store(true, Ordering::SeqCst);
                        (200, RESP_ADD_OK.to_owned())
                    }
                }
                _ => (500, String::new()),
            }),
        );
        let srv = FakeUpnpServer::start(
            TEST_ROOT_DESC.to_owned(),
            "uuid:perm::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
            control,
        )
        .await;
        let pxp = FakeRouter::start(RouterOptions::default()).await.unwrap();
        let cap = TestCap::new(test_gw(), &pxp, PolicyHandle::new(true));
        let loc = LocationUrl {
            port: srv.http_port,
            path: "/rootDesc.xml".to_owned(),
        };
        let root = upnp::parse_root_device(TEST_ROOT_DESC, &loc).unwrap();
        let mapped = upnp::map_with_device(
            &*cap,
            &root,
            NonZeroU16::new(12345).unwrap(),
            0,
            NonZeroU32::new(7200).unwrap(),
            Instant::now() + Duration::from_secs(3),
            None,
        )
        .await
        .unwrap();
        assert_eq!(*mapped.external.ip(), Ipv4Addr::new(123, 123, 123, 123));
        assert!(saw_timed.load(Ordering::SeqCst), "code {code}");
        assert!(saw_perm.load(Ordering::SeqCst), "code {code}");
        pxp.shutdown().await;
        srv.shutdown();
    }
}

/// WANIPConnection:2 calls AddAnyPortMapping and honours NewReservedPort.
#[tokio::test]
async fn wanip2_uses_add_any_port_mapping() {
    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(|action, _| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("203.0.113.5")),
            "AddAnyPortMapping" => (
                200,
                r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:AddAnyPortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:2"><NewReservedPort>54321</NewReservedPort></u:AddAnyPortMappingResponse></s:Body></s:Envelope>"#.to_owned(),
            ),
            other => panic!("expected AddAnyPortMapping, got {other}"),
        }),
    );
    let srv = FakeUpnpServer::start(
        WANIP2_ROOT_DESC.to_owned(),
        "uuid:v2::urn:schemas-upnp-org:device:InternetGatewayDevice:2".to_owned(),
        control,
    )
    .await;
    let pxp = FakeRouter::start(RouterOptions::default()).await.unwrap();
    let cap = TestCap::new(test_gw(), &pxp, PolicyHandle::new(true));
    let loc = LocationUrl {
        port: srv.http_port,
        path: "/rootDesc.xml".to_owned(),
    };
    let root = upnp::parse_root_device(WANIP2_ROOT_DESC, &loc).unwrap();
    let mapped = upnp::map_with_device(
        &*cap,
        &root,
        NonZeroU16::new(41642).unwrap(),
        0,
        NonZeroU32::new(7200).unwrap(),
        Instant::now() + Duration::from_secs(3),
        None,
    )
    .await
    .unwrap();
    assert_eq!(mapped.external, "203.0.113.5:54321".parse().unwrap());
    pxp.shutdown().await;
    srv.shutdown();
}

/// Legacy TR-064 Huawei fixture (`urn:dslforum-org:service:WANPPPConnection:1`).
#[tokio::test]
async fn legacy_dslforum_service_maps() {
    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctrlt/WANPPPConnection_1".to_owned(),
        Arc::new(|action, _| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("123.123.123.123")),
            "AddPortMapping" => (200, RESP_ADD_OK.to_owned()),
            other => panic!("unexpected action {other}"),
        }),
    );
    let srv = FakeUpnpServer::start(
        HUAWEI_LEGACY_ROOT_DESC.to_owned(),
        "uuid:hw::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
        control,
    )
    .await;
    let pxp = FakeRouter::start(RouterOptions::default()).await.unwrap();
    let cap = TestCap::new(test_gw(), &pxp, PolicyHandle::new(true));
    let loc = LocationUrl {
        port: srv.http_port,
        path: "/rootDesc.xml".to_owned(),
    };
    let root = upnp::parse_root_device(HUAWEI_LEGACY_ROOT_DESC, &loc).unwrap();
    let mapped = upnp::map_with_device(
        &*cap,
        &root,
        NonZeroU16::new(12345).unwrap(),
        0,
        NonZeroU32::new(7200).unwrap(),
        Instant::now() + Duration::from_secs(3),
        None,
    )
    .await
    .unwrap();
    assert_eq!(*mapped.external.ip(), Ipv4Addr::new(123, 123, 123, 123));
    pxp.shutdown().await;
    srv.shutdown();
}

/// Go upnp_test.go TestGetUPnPPortMapping_Invalid: bad external IPs fail before AddPortMapping.
#[tokio::test]
async fn invalid_external_ip_never_calls_add_port_mapping() {
    for bad_ip in ["0.0.0.0", "127.0.0.1"] {
        let add_calls = Arc::new(AtomicUsize::new(0));
        let add_calls_c = add_calls.clone();
        let bad_ip_s = bad_ip.to_owned();
        let mut control: HashMap<String, SoapHandler> = HashMap::new();
        control.insert(
            "/ctl/IPConn".to_owned(),
            Arc::new(move |action, _| match action {
                "GetExternalIPAddress" => (200, resp_ext_ip(&bad_ip_s)),
                "AddPortMapping" => {
                    add_calls_c.fetch_add(1, Ordering::SeqCst);
                    (200, RESP_ADD_OK.to_owned())
                }
                _ => (500, String::new()),
            }),
        );
        let srv = FakeUpnpServer::start(
            TEST_ROOT_DESC.to_owned(),
            "uuid:bad::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
            control,
        )
        .await;
        let pxp = FakeRouter::start(RouterOptions::default()).await.unwrap();
        let cap = TestCap::new(test_gw(), &pxp, PolicyHandle::new(true));
        let loc = LocationUrl {
            port: srv.http_port,
            path: "/rootDesc.xml".to_owned(),
        };
        let root = upnp::parse_root_device(TEST_ROOT_DESC, &loc).unwrap();
        let err = upnp::map_with_device(
            &*cap,
            &root,
            NonZeroU16::new(12345).unwrap(),
            0,
            NonZeroU32::new(7200).unwrap(),
            Instant::now() + Duration::from_secs(3),
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, upnp::UpnpError::BadExternalIp(_)),
            "{bad_ip}: {err}"
        );
        assert_eq!(add_calls.load(Ordering::SeqCst), 0, "{bad_ip}");
        pxp.shutdown().await;
        srv.shutdown();
    }
}

/// Go upnp_test.go TestGetUPnPPortMapping_NoValidServices.
#[tokio::test]
async fn no_supported_services_returns_error() {
    let pxp = FakeRouter::start(RouterOptions::default()).await.unwrap();
    let cap = TestCap::new(test_gw(), &pxp, PolicyHandle::new(true));
    let loc = LocationUrl {
        port: 5000,
        path: "/rootDesc.xml".to_owned(),
    };
    let root = upnp::parse_root_device(NO_SUPPORTED_ROOT_DESC, &loc).unwrap();
    let err = upnp::select_best_service(&*cap, &root, Instant::now() + Duration::from_secs(1))
        .await
        .unwrap_err();
    assert!(matches!(err, upnp::UpnpError::NoSupportedServices));
    pxp.shutdown().await;
}

/// Go select_test.go: prefer connected + public IP over disconnected or private IP, and reuse
/// the external IP queried during selection (MikroTik test).
#[tokio::test]
async fn select_best_service_matches_go_priority() {
    // Case 1: first disconnected, second connected + public -> picks second.
    // Case 2: first private IP (10.9.8.7), second public IP -> picks second.
    // Case 3: both private IP -> picks first.
    let cases: [(&str, &str, &str, &str, &str, &str); 3] = [
        (
            "first_disconnected",
            "Disconnected",
            "10.0.0.1",
            "Connected",
            "123.123.123.123",
            "/upnp/control/xstnsgeuyh/wanipconn-7",
        ),
        (
            "prefer_public_over_private",
            "Connected",
            "10.9.8.7",
            "Connected",
            "123.123.123.123",
            "/upnp/control/xstnsgeuyh/wanipconn-7",
        ),
        (
            "all_private_picks_first",
            "Connected",
            "10.9.8.7",
            "Connected",
            "10.9.8.8",
            "/upnp/control/yomkmsnooi/wanipconn-1",
        ),
    ];

    for (name, st1, ip1, st2, ip2, want_path) in cases {
        let ext_ip_calls = Arc::new(AtomicUsize::new(0));
        let ext_ip_calls_c = ext_ip_calls.clone();
        let (st1, ip1, st2, ip2) = (
            st1.to_owned(),
            ip1.to_owned(),
            st2.to_owned(),
            ip2.to_owned(),
        );
        let mut control: HashMap<String, SoapHandler> = HashMap::new();
        control.insert(
            "/upnp/control/yomkmsnooi/wanipconn-1".to_owned(),
            Arc::new(move |action, _| match action {
                "GetStatusInfo" => (200, resp_status(&st1)),
                "GetExternalIPAddress" => (200, resp_ext_ip(&ip1)),
                "AddPortMapping" => (200, RESP_ADD_OK.to_owned()),
                _ => (500, String::new()),
            }),
        );
        control.insert(
            "/upnp/control/xstnsgeuyh/wanipconn-7".to_owned(),
            Arc::new(move |action, _| match action {
                "GetStatusInfo" => (200, resp_status(&st2)),
                "GetExternalIPAddress" => {
                    ext_ip_calls_c.fetch_add(1, Ordering::SeqCst);
                    (200, resp_ext_ip(&ip2))
                }
                "AddPortMapping" => (200, RESP_ADD_OK.to_owned()),
                _ => (500, String::new()),
            }),
        );

        let srv = FakeUpnpServer::start(
            TWO_SVC_ROOT_DESC.to_owned(),
            "uuid:mt::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
            control,
        )
        .await;
        let pxp = FakeRouter::start(RouterOptions::default()).await.unwrap();
        let cap = TestCap::new(test_gw(), &pxp, PolicyHandle::new(true));
        let loc = LocationUrl {
            port: srv.http_port,
            path: "/rootDesc.xml".to_owned(),
        };
        let root = upnp::parse_root_device(TWO_SVC_ROOT_DESC, &loc).unwrap();
        let mapped = upnp::map_with_device(
            &*cap,
            &root,
            NonZeroU16::new(12345).unwrap(),
            0,
            NonZeroU32::new(7200).unwrap(),
            Instant::now() + Duration::from_secs(3),
            None,
        )
        .await
        .unwrap();
        assert_eq!(mapped.service.control_path, want_path, "{name}");
        if want_path == "/upnp/control/xstnsgeuyh/wanipconn-7" {
            // Must NOT re-query GetExternalIPAddress after select_best_service already got it.
            assert_eq!(ext_ip_calls.load(Ordering::SeqCst), 1, "{name}");
        }
        pxp.shutdown().await;
        srv.shutdown();
    }
}

fn resp_specific_entry(internal_port: u16, internal_client: &str, desc: &str) -> String {
    format!(
        r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetSpecificPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewInternalPort>{internal_port}</NewInternalPort><NewInternalClient>{internal_client}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{desc}</NewPortMappingDescription><NewLeaseDuration>7200</NewLeaseDuration></u:GetSpecificPortMappingEntryResponse></s:Body></s:Envelope>"#
    )
}

fn parse_xml_u16(body: &str, tag: &str) -> Option<u16> {
    let open = format!("<{tag}>");
    let start = body.find(&open)? + open.len();
    let end = body[start..].find('<')?;
    body[start..start + end].parse().ok()
}

async fn settle_client(c: &Client<TestCap>) {
    wait_for("client tasks to settle", || {
        !c.attempt_in_flight() && c.reap() == 0
    })
    .await;
}

/// Box 1: a router that only accepts permanent leases (SOAP 725 -> lease 0) must not have its
/// ledger entry expire locally without sending `DeletePortMapping`.
#[tokio::test]
async fn permanent_lease_survives_local_expiry_and_is_deleted() {
    let deleted_ports: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
    let deleted_ports_c = deleted_ports.clone();

    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(move |action, body| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.77")),
            "AddPortMapping" => {
                if !body.contains("<NewLeaseDuration>0</NewLeaseDuration>") {
                    (500, resp_fault(725, "OnlyPermanentLeasesSupported"))
                } else {
                    (200, RESP_ADD_OK.to_owned())
                }
            }
            "GetSpecificPortMappingEntry" => (
                200,
                resp_specific_entry(41642, "192.168.1.20", "tailscale-portmap"),
            ),
            "DeletePortMapping" => {
                if let Some(p) = parse_xml_u16(body, "NewExternalPort") {
                    deleted_ports_c.lock().unwrap().push(p);
                }
                (200, RESP_DEL_OK.to_owned())
            }
            other => panic!("unexpected SOAP action {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        TEST_ROOT_DESC.to_owned(),
        "uuid:perm-life::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
        control,
    )
    .await;
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();

    let caps = TestCaps::new();
    caps.add(GW, pxp_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let clock = ManualClock::new();

    let (client, rx) = Client::new(Config {
        lookup: ScriptedLookup::new(test_gw()),
        caps,
        clock: clock.clone(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();

    let _ = client.tick().await;
    wait_for("permanent UPnP mapping", || rx.borrow().mapping.is_some()).await;
    let mapped_port = rx.borrow().mapping.unwrap().external.port();

    clock.advance(Duration::from_secs(7300));
    assert!(client.expire_if_due());
    assert!(rx.borrow().mapping.is_none());
    assert_eq!(
        client.owned_rules(),
        1,
        "permanent UPnP rule must not retire on local expiry without DeletePortMapping"
    );

    assert_eq!(client.cleanup().await, 1);
    assert_eq!(*deleted_ports.lock().unwrap(), vec![mapped_port]);
    assert_eq!(client.owned_rules(), 0);

    client.close(Duration::from_secs(1)).await;
    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// Box 5: a renewal that switches to another WAN service verifies and deletes the rule created on
/// the first WAN service, and SOAP 714 (shared table already deleted) counts as acknowledged.
#[tokio::test]
async fn renewal_switching_wan_service_deletes_both_services() {
    let prefer_second = Arc::new(AtomicBool::new(false));
    let svc1_deleted: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
    let svc2_deleted: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));

    let p1 = prefer_second.clone();
    let d1 = svc1_deleted.clone();
    let p2 = prefer_second.clone();
    let d2 = svc2_deleted.clone();

    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/upnp/control/yomkmsnooi/wanipconn-1".to_owned(),
        Arc::new(move |action, body| match action {
            "GetStatusInfo" => {
                if p1.load(Ordering::SeqCst) {
                    (200, resp_status("Disconnected"))
                } else {
                    (200, resp_status("Connected"))
                }
            }
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.11")),
            "AddPortMapping" => (200, RESP_ADD_OK.to_owned()),
            "GetSpecificPortMappingEntry" => (
                200,
                resp_specific_entry(41642, "192.168.1.20", "tailscale-portmap"),
            ),
            "DeletePortMapping" => {
                if let Some(port) = parse_xml_u16(body, "NewExternalPort") {
                    d1.lock().unwrap().push(port);
                }
                (200, RESP_DEL_OK.to_owned())
            }
            other => panic!("unexpected action on svc1: {other}"),
        }),
    );
    control.insert(
        "/upnp/control/xstnsgeuyh/wanipconn-7".to_owned(),
        Arc::new(move |action, body| match action {
            "GetStatusInfo" => {
                if p2.load(Ordering::SeqCst) {
                    (200, resp_status("Connected"))
                } else {
                    (200, resp_status("Disconnected"))
                }
            }
            "GetExternalIPAddress" => (200, resp_ext_ip("203.0.113.22")),
            "AddPortMapping" => (200, RESP_ADD_OK.to_owned()),
            "DeletePortMapping" => {
                if let Some(port) = parse_xml_u16(body, "NewExternalPort") {
                    d2.lock().unwrap().push(port);
                }
                (500, resp_fault(714, "NoSuchEntryInArray"))
            }
            other => panic!("unexpected action on svc2: {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        TWO_SVC_ROOT_DESC.to_owned(),
        "uuid:dual-wan::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
        control,
    )
    .await;
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();

    let caps = TestCaps::new();
    caps.add(GW, pxp_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let clock = ManualClock::new();

    let (client, rx) = Client::new(Config {
        lookup: ScriptedLookup::new(test_gw()),
        caps,
        clock: clock.clone(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();

    let _ = client.tick().await;
    wait_for("first WAN mapping", || rx.borrow().mapping.is_some()).await;
    let first = rx.borrow().mapping.unwrap();
    assert_eq!(*first.external.ip(), Ipv4Addr::new(198, 51, 100, 11));

    prefer_second.store(true, Ordering::SeqCst);
    clock.advance(Duration::from_secs(3700));
    let _ = client.tick().await;
    wait_for("renewed on second WAN", || {
        rx.borrow()
            .mapping
            .is_some_and(|m| *m.external.ip() == Ipv4Addr::new(203, 0, 113, 22))
    })
    .await;
    let second = rx.borrow().mapping.unwrap();

    client.close(Duration::from_secs(2)).await;
    assert_eq!(*svc1_deleted.lock().unwrap(), vec![first.external.port()]);
    assert_eq!(*svc2_deleted.lock().unwrap(), vec![second.external.port()]);
    assert_eq!(client.owned_rules(), 0);

    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// Major 1 (`rv1`): permanent UPnP rules on four gone networks must be parked outside the four
/// admission slots so a fifth network can still map.
#[tokio::test]
async fn parked_permanent_rules_do_not_starve_fifth_network() {
    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(|action, body| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
            "AddPortMapping" => {
                if !body.contains("<NewLeaseDuration>0</NewLeaseDuration>") {
                    (500, resp_fault(725, "OnlyPermanentLeasesSupported"))
                } else {
                    (200, RESP_ADD_OK.to_owned())
                }
            }
            "DeletePortMapping" => (200, RESP_DEL_OK.to_owned()),
            other => panic!("unexpected action {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        TEST_ROOT_DESC.to_owned(),
        "uuid:rv1::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
        control,
    )
    .await;
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();

    let caps = TestCaps::new();
    let lookup = ScriptedLookup::new(test_gw());
    let clock = ManualClock::new();
    let (client, rx) = Client::new(Config {
        lookup: lookup.clone(),
        caps: caps.clone(),
        clock: clock.clone(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();

    for k in 1..=5u8 {
        let gw = Gateway {
            gw: Ipv4Addr::new(192, 168, k, 1),
            self_ip: Ipv4Addr::new(192, 168, k, 20),
            ..test_gw()
        };
        caps.add(gw.gw, pxp_router.endpoint());
        caps.set_upnp_ssdp(gw.gw, Some(upnp_srv.ssdp_addr));
        lookup.set(gw);
        clock.advance(Duration::from_secs(700));
        let _ = client.tick().await;
        settle_client(&client).await;
        assert!(
            rx.borrow().mapping.is_some(),
            "network {k} must obtain a mapping"
        );
        if k < 5 {
            lookup.set_no_route();
            let _ = client.check_network().await;
        }
    }

    client.close(Duration::from_secs(1)).await;
    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// Major 1 (`rv9`): a refusing permanent UPnP router must not block NAT-PMP after UPnP is turned
/// off and fast delete retries are exhausted.
#[tokio::test]
async fn refusing_permanent_upnp_does_not_block_pmp_when_upnp_disabled() {
    let broken = Arc::new(AtomicBool::new(false));
    let broken_c = broken.clone();

    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(move |action, body| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
            "AddPortMapping" => {
                if !body.contains("<NewLeaseDuration>0</NewLeaseDuration>") {
                    (500, resp_fault(725, "OnlyPermanentLeasesSupported"))
                } else {
                    (200, RESP_ADD_OK.to_owned())
                }
            }
            _ if broken_c.load(Ordering::SeqCst) => (500, "oops".to_owned()),
            "DeletePortMapping" => (200, RESP_DEL_OK.to_owned()),
            other => panic!("unexpected action {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        TEST_ROOT_DESC.to_owned(),
        "uuid:rv9::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
        control,
    )
    .await;
    let quiet_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();
    let pmp_router = FakeRouter::start(RouterOptions {
        pmp: true,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();

    let caps = TestCaps::new();
    caps.add(GW, quiet_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let clock = ManualClock::new();
    let (client, rx) = Client::new(Config {
        lookup: ScriptedLookup::new(test_gw()),
        caps: caps.clone(),
        clock: clock.clone(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();

    let _ = client.tick().await;
    settle_client(&client).await;
    assert_eq!(rx.borrow().mapping.unwrap().proto, Proto::Upnp);

    // Router stops answering deletes; NAT-PMP becomes available; UPnP is turned off.
    broken.store(true, Ordering::SeqCst);
    caps.add(GW, pmp_router.endpoint());
    client.drop_cached_net();
    client.set_upnp_enabled(false);
    // Force expiry of local UPnP trust (if not already withdrawn by set_upnp_enabled(false)),
    // then run ticks until NAT-PMP maps.
    clock.advance(Duration::from_secs(7300));
    let _ = client.expire_if_due();
    for _ in 0..8 {
        clock.advance(Duration::from_secs(60));
        let _ = client.tick().await;
        settle_client(&client).await;
        if rx.borrow().mapping.is_some_and(|m| m.proto == Proto::Pmp) {
            break;
        }
    }
    assert_eq!(
        rx.borrow().mapping.map(|m| m.proto),
        Some(Proto::Pmp),
        "NAT-PMP must map once refusing permanent UPnP rule is parked"
    );

    client.close(Duration::from_secs(1)).await;
    quiet_router.shutdown().await;
    pmp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// Major 2 (`rv8`): a finite UPnP target from before a network-down expires when its lease ends,
/// so `close()` deletes our current mapping and never deletes another device's rule on the old
/// port.
#[tokio::test]
async fn expired_finite_target_never_deletes_foreign_device_rule() {
    let table: RuleTable = Arc::new(Mutex::new(Vec::new()));
    let t_c = table.clone();

    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(move |action, body| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
            "AddPortMapping" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                let int = parse_xml_u16(body, "NewInternalPort").unwrap();
                let mut t = t_c.lock().unwrap();
                t.retain(|x| x.0 != ext);
                t.push((
                    ext,
                    int,
                    "192.168.1.20".to_owned(),
                    "tailscale-portmap".to_owned(),
                ));
                (200, RESP_ADD_OK.to_owned())
            }
            "GetSpecificPortMappingEntry" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                match t_c.lock().unwrap().iter().find(|x| x.0 == ext) {
                    Some(x) => (200, resp_specific_entry(x.1, &x.2, &x.3)),
                    None => (500, resp_fault(714, "NoSuchEntryInArray")),
                }
            }
            "DeletePortMapping" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                t_c.lock().unwrap().retain(|x| x.0 != ext);
                (200, RESP_DEL_OK.to_owned())
            }
            other => panic!("unexpected action {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        TEST_ROOT_DESC.to_owned(),
        "uuid:rv8::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
        control,
    )
    .await;
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();

    let caps = TestCaps::new();
    caps.add(GW, pxp_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let clock = ManualClock::new();
    let (client, rx) = Client::new(Config {
        lookup: ScriptedLookup::new(test_gw()),
        caps,
        clock: clock.clone(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();

    let _ = client.tick().await;
    settle_client(&client).await;
    let old_port = rx.borrow().mapping.unwrap().external.port();

    // Network down and back up: creates a new mapping (new random port).
    client.note_network_down();
    clock.advance(Duration::from_secs(60));
    let _ = client.tick().await;
    settle_client(&client).await;
    let live_port = rx.borrow().mapping.unwrap().external.port();

    // Advance well past old_port's 7200 s lease while renewing live_port.
    for _ in 0..4 {
        clock.advance(Duration::from_secs(3700));
        let _ = client.tick().await;
        settle_client(&client).await;
    }

    // Another device ("console") takes old_port after our lease expired.
    if old_port != live_port {
        let mut t = table.lock().unwrap();
        t.retain(|x| x.0 != old_port);
        t.push((
            old_port,
            3074,
            "192.168.1.99".to_owned(),
            "console".to_owned(),
        ));
    }

    client.close(Duration::from_secs(1)).await;
    let remaining = table.lock().unwrap().clone();
    assert!(
        !remaining.iter().any(|x| x.3 == "tailscale-portmap"),
        "our current mapping must be deleted on close"
    );
    if old_port != live_port {
        assert!(
            remaining.iter().any(|x| x.3 == "console"),
            "console rule on expired old port must survive close"
        );
    }

    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// Major 3 & Minor 3 (`rw2`): `close()` deletes the current mapping first so a dead old WAN
/// service cannot exhaust the shutdown budget, and a cleanup pass with multiple dead targets
/// stays bounded to ~SOAP_TIMEOUT (3 s).
#[tokio::test]
async fn close_deletes_current_mapping_before_dead_old_service_and_bounds_cleanup() {
    let ta: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
    let tb: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
    let up_a = Arc::new(AtomicBool::new(true));
    let hang_a = Arc::new(AtomicBool::new(false));
    let hang_b = Arc::new(AtomicBool::new(false));

    let mk_svc =
        |t: Arc<Mutex<Vec<u16>>>, up: Arc<AtomicBool>, hang: Arc<AtomicBool>| -> SoapHandler {
            Arc::new(move |action, body| match action {
                "GetStatusInfo" => (
                    200,
                    resp_status(if up.load(Ordering::SeqCst) {
                        "Connected"
                    } else {
                        "Disconnected"
                    }),
                ),
                "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
                "AddPortMapping" => {
                    t.lock()
                        .unwrap()
                        .push(parse_xml_u16(body, "NewExternalPort").unwrap());
                    (200, RESP_ADD_OK.to_owned())
                }
                "GetSpecificPortMappingEntry" | "DeletePortMapping" => {
                    if hang.load(Ordering::SeqCst) {
                        return (1, String::new());
                    }
                    let p = parse_xml_u16(body, "NewExternalPort").unwrap();
                    if action == "GetSpecificPortMappingEntry" {
                        if t.lock().unwrap().contains(&p) {
                            (
                                200,
                                resp_specific_entry(41642, "192.168.1.20", "tailscale-portmap"),
                            )
                        } else {
                            (500, resp_fault(714, "NoSuchEntryInArray"))
                        }
                    } else {
                        t.lock().unwrap().retain(|x| *x != p);
                        (200, RESP_DEL_OK.to_owned())
                    }
                }
                other => panic!("unexpected action {other}"),
            })
        };

    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/upnp/control/yomkmsnooi/wanipconn-1".to_owned(),
        mk_svc(ta.clone(), up_a.clone(), hang_a.clone()),
    );
    control.insert(
        "/upnp/control/xstnsgeuyh/wanipconn-7".to_owned(),
        mk_svc(tb.clone(), Arc::new(AtomicBool::new(true)), hang_b.clone()),
    );

    let upnp_srv = FakeUpnpServer::start(
        TWO_SVC_ROOT_DESC.to_owned(),
        "uuid:rw2::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
        control,
    )
    .await;
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();

    let caps = TestCaps::new();
    caps.add(GW, pxp_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let clock = ManualClock::new();
    let (client, _rx) = Client::new(Config {
        lookup: ScriptedLookup::new(test_gw()),
        caps,
        clock: clock.clone(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();

    // Map on svc1, then switch to svc2 on renewal.
    let _ = client.tick().await;
    settle_client(&client).await;
    up_a.store(false, Ordering::SeqCst);
    clock.advance(Duration::from_secs(3700));
    let _ = client.tick().await;
    settle_client(&client).await;
    assert_eq!(tb.lock().unwrap().len(), 1);

    // Hang svc1 (the old service); close(1s) must still delete the live rule on svc2 first!
    hang_a.store(true, Ordering::SeqCst);
    client.close(Duration::from_secs(1)).await;
    assert_eq!(
        tb.lock().unwrap().len(),
        0,
        "live mapping on second service must be deleted first before dead old service"
    );

    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// Minor 1 (`rv6`): across nine permanent network-down/up cycles, the current live mapping is
/// never evicted when the 8-target cap is reached, and is deleted at `close()`.
#[tokio::test]
async fn ninth_permanent_target_keeps_current_mapping_and_deletes_it_at_close() {
    let table: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
    let t_c = table.clone();

    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(move |action, body| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
            "AddPortMapping" => {
                if !body.contains("<NewLeaseDuration>0</NewLeaseDuration>") {
                    return (500, resp_fault(725, "OnlyPermanentLeasesSupported"));
                }
                let p = parse_xml_u16(body, "NewExternalPort").unwrap();
                let mut t = t_c.lock().unwrap();
                if !t.contains(&p) {
                    t.push(p);
                }
                (200, RESP_ADD_OK.to_owned())
            }
            "GetSpecificPortMappingEntry" => {
                let p = parse_xml_u16(body, "NewExternalPort").unwrap();
                if t_c.lock().unwrap().contains(&p) {
                    (
                        200,
                        resp_specific_entry(41642, "192.168.1.20", "tailscale-portmap"),
                    )
                } else {
                    (500, resp_fault(714, "NoSuchEntryInArray"))
                }
            }
            "DeletePortMapping" => {
                let p = parse_xml_u16(body, "NewExternalPort").unwrap();
                t_c.lock().unwrap().retain(|x| *x != p);
                (200, RESP_DEL_OK.to_owned())
            }
            other => panic!("unexpected action {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        TEST_ROOT_DESC.to_owned(),
        "uuid:rv6::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
        control,
    )
    .await;
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();

    let caps = TestCaps::new();
    caps.add(GW, pxp_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let clock = ManualClock::new();
    let (client, rx) = Client::new(Config {
        lookup: ScriptedLookup::new(test_gw()),
        caps,
        clock: clock.clone(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();

    for i in 0..9 {
        let _ = client.tick().await;
        settle_client(&client).await;
        assert!(rx.borrow().mapping.is_some());
        if i < 8 {
            client.note_network_down();
        }
        clock.advance(Duration::from_secs(60));
    }
    let live = rx.borrow().mapping.unwrap().external.port();
    client.close(Duration::from_secs(2)).await;
    assert!(
        !table.lock().unwrap().contains(&live),
        "live mapping {live} must never be evicted and must be deleted at close"
    );

    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// Blocking A (`rx1`): four direct network switches without a "no route" state in between park
/// unreachable permanent UPnP rules via `defer_delete` so the fifth network still maps.
#[tokio::test]
async fn direct_network_switches_park_permanent_rules_and_fifth_maps() {
    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(|action, body| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
            "AddPortMapping" => {
                if !body.contains("<NewLeaseDuration>0</NewLeaseDuration>") {
                    (500, resp_fault(725, "OnlyPermanentLeasesSupported"))
                } else {
                    (200, RESP_ADD_OK.to_owned())
                }
            }
            "DeletePortMapping" => (200, RESP_DEL_OK.to_owned()),
            other => panic!("unexpected action {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        TEST_ROOT_DESC.to_owned(),
        "uuid:rx1::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
        control,
    )
    .await;
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();

    let caps = TestCaps::new();
    caps.add(GW, pxp_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let lookup = ScriptedLookup::new(test_gw());
    let clock = ManualClock::new();
    let (client, rx) = Client::new(Config {
        lookup: lookup.clone(),
        caps: caps.clone(),
        clock: clock.clone(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();

    let _ = client.tick().await;
    settle_client(&client).await;
    assert!(rx.borrow().mapping.is_some());

    for k in 2..=5u8 {
        caps.set_present(Ipv4Addr::new(192, 168, k - 1, 1), false);
        let next = Gateway {
            gw: Ipv4Addr::new(192, 168, k, 1),
            self_ip: Ipv4Addr::new(192, 168, k, 20),
            ..test_gw()
        };
        caps.add(next.gw, pxp_router.endpoint());
        caps.set_upnp_ssdp(next.gw, Some(upnp_srv.ssdp_addr));
        caps.set_present(next.gw, true);
        lookup.set(next);
        let _ = client.check_network().await;
        settle_client(&client).await;
        clock.advance(Duration::from_secs(700));
        let _ = client.tick().await;
        settle_client(&client).await;
        assert!(
            rx.borrow().mapping.is_some(),
            "network {k} must map after direct switches without no-route"
        );
    }

    client.close(Duration::from_secs(1)).await;
    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// Blocking B (`rx2`): a parked permanent rule (from a router that refused deletes for a minute)
/// is retried every 10 minutes on the matching gateway and deleted once the router recovers.
#[tokio::test]
async fn parked_permanent_rule_is_retried_and_deleted_after_router_recovers() {
    let table: RuleTable = Arc::new(Mutex::new(Vec::new()));
    let broken = Arc::new(AtomicBool::new(false));
    let t_c = table.clone();
    let b_c = broken.clone();

    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(move |action, body| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
            "AddPortMapping" if !body.contains("<NewLeaseDuration>0</NewLeaseDuration>") => {
                (500, resp_fault(725, "OnlyPermanentLeasesSupported"))
            }
            "AddPortMapping" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                let int = parse_xml_u16(body, "NewInternalPort").unwrap();
                let mut t = t_c.lock().unwrap();
                t.retain(|x| x.0 != ext);
                t.push((
                    ext,
                    int,
                    "192.168.1.20".to_owned(),
                    "tailscale-portmap".to_owned(),
                ));
                (200, RESP_ADD_OK.to_owned())
            }
            _ if b_c.load(Ordering::SeqCst) => (500, "oops".to_owned()),
            "GetSpecificPortMappingEntry" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                match t_c.lock().unwrap().iter().find(|x| x.0 == ext) {
                    Some(x) => (200, resp_specific_entry(x.1, &x.2, &x.3)),
                    None => (500, resp_fault(714, "NoSuchEntryInArray")),
                }
            }
            "DeletePortMapping" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                t_c.lock().unwrap().retain(|x| x.0 != ext);
                (200, RESP_DEL_OK.to_owned())
            }
            other => panic!("unexpected action {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        TEST_ROOT_DESC.to_owned(),
        "uuid:rx2::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
        control,
    )
    .await;
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();

    let caps = TestCaps::new();
    caps.add(GW, pxp_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let clock = ManualClock::new();
    let (client, _rx) = Client::new(Config {
        lookup: ScriptedLookup::new(test_gw()),
        caps,
        clock: clock.clone(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();

    let _ = client.tick().await;
    settle_client(&client).await;

    // Router refuses deletes while local port changes -> rule hits MAX_DELETE_TRIES and parks.
    broken.store(true, Ordering::SeqCst);
    client.set_local_port(41643).unwrap();
    settle_client(&client).await;
    for _ in 0..4 {
        clock.advance(Duration::from_secs(12));
        let _ = client.tick().await;
        settle_client(&client).await;
    }

    // Router recovers -> 10-minute parked retry cleans up the old port 41642 rule!
    broken.store(false, Ordering::SeqCst);
    for _ in 0..3 {
        clock.advance(Duration::from_secs(660));
        let _ = client.tick().await;
        settle_client(&client).await;
    }
    assert_eq!(
        table
            .lock()
            .unwrap()
            .iter()
            .filter(|x| x.1 == 41642)
            .count(),
        0,
        "parked permanent rule on port 41642 must be deleted once router recovers"
    );

    client.close(Duration::from_secs(1)).await;
    assert!(table.lock().unwrap().is_empty());
    assert_eq!(client.owned_rules(), 0);

    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// Blocking C (`rx3b` + sleep at `close()`): returning to a network after 72 h away or waking
/// from a 5 h sleep verifies ownership before deleting, so another device's replacement rule
/// survives both `cleanup()` and `close()`.
#[tokio::test]
async fn stale_current_after_away_or_sleep_never_deletes_foreign_rule() {
    // Part A: permanent rule, direct switch away for 72 h, console takes port, return & cleanup.
    {
        let table: RuleTable = Arc::new(Mutex::new(Vec::new()));
        let refuse = Arc::new(AtomicBool::new(false));
        let t_c = table.clone();
        let r_c = refuse.clone();

        let mut control: HashMap<String, SoapHandler> = HashMap::new();
        control.insert(
            "/ctl/IPConn".to_owned(),
            Arc::new(move |action, body| match action {
                "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
                "AddPortMapping" if r_c.load(Ordering::SeqCst) => {
                    (500, resp_fault(718, "Conflict"))
                }
                "AddPortMapping" if !body.contains("<NewLeaseDuration>0</NewLeaseDuration>") => {
                    (500, resp_fault(725, "OnlyPermanentLeasesSupported"))
                }
                "AddPortMapping" => {
                    let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                    t_c.lock().unwrap().push((
                        ext,
                        41642,
                        "192.168.1.20".to_owned(),
                        "tailscale-portmap".to_owned(),
                    ));
                    (200, RESP_ADD_OK.to_owned())
                }
                "GetSpecificPortMappingEntry" => {
                    let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                    match t_c.lock().unwrap().iter().find(|x| x.0 == ext) {
                        Some(x) => (200, resp_specific_entry(x.1, &x.2, &x.3)),
                        None => (500, resp_fault(714, "NoSuchEntryInArray")),
                    }
                }
                "DeletePortMapping" => {
                    let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                    t_c.lock().unwrap().retain(|x| x.0 != ext);
                    (200, RESP_DEL_OK.to_owned())
                }
                other => panic!("unexpected action {other}"),
            }),
        );

        let upnp_srv = FakeUpnpServer::start(
            TEST_ROOT_DESC.to_owned(),
            "uuid:rx3b::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
            control,
        )
        .await;
        let pxp_router = FakeRouter::start(RouterOptions {
            pmp: false,
            pcp: false,
            ..RouterOptions::default()
        })
        .await
        .unwrap();

        let caps = TestCaps::new();
        caps.add(GW, pxp_router.endpoint());
        caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
        let lookup = ScriptedLookup::new(test_gw());
        let clock = ManualClock::new();
        let (client, _rx) = Client::new(Config {
            lookup: lookup.clone(),
            caps: caps.clone(),
            clock: clock.clone(),
            protos: ProtoSet::BOTH,
            advertise_nonpublic_external: true,
            lifetime: NonZeroU32::new(7200).unwrap(),
        });
        client.set_upnp_enabled(true);
        client.set_local_port(41642).unwrap();

        let _ = client.tick().await;
        settle_client(&client).await;
        refuse.store(true, Ordering::SeqCst);

        // Switch to network 2 for 72 h; router 1 gives the port to a console.
        let net2 = Gateway {
            gw: Ipv4Addr::new(192, 168, 2, 1),
            self_ip: Ipv4Addr::new(192, 168, 2, 20),
            ..test_gw()
        };
        caps.set_present(GW, false);
        caps.add(net2.gw, pxp_router.endpoint());
        caps.set_upnp_ssdp(net2.gw, Some(upnp_srv.ssdp_addr));
        caps.set_present(net2.gw, true);
        lookup.set(net2);
        let _ = client.check_network().await;
        settle_client(&client).await;

        clock.advance(Duration::from_secs(72 * 3600));
        for row in table.lock().unwrap().iter_mut() {
            row.1 = 3074;
            row.2 = "192.168.1.99".to_owned();
            row.3 = "console".to_owned();
        }

        // Return to network 1 and run cleanup: must check ownership and preserve console rule!
        caps.set_present(Ipv4Addr::new(192, 168, 2, 1), false);
        caps.set_present(GW, true);
        lookup.set(test_gw());
        let _ = client.check_network().await;
        settle_client(&client).await;
        clock.advance(Duration::from_secs(700));
        let _ = client.cleanup().await;
        assert_eq!(
            table.lock().unwrap().len(),
            1,
            "console rule after 72 h away must survive cleanup"
        );

        client.close(Duration::from_secs(1)).await;
        pxp_router.shutdown().await;
        upnp_srv.shutdown();
    }

    // Part B: finite lease ends during 5 h host sleep, then close() runs immediately without an
    // intervening check_clock(): console rule on the expired port must survive close().
    {
        let table: RuleTable = Arc::new(Mutex::new(Vec::new()));
        let t_c = table.clone();

        let mut control: HashMap<String, SoapHandler> = HashMap::new();
        control.insert(
            "/ctl/IPConn".to_owned(),
            Arc::new(move |action, body| match action {
                "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
                "AddPortMapping" => {
                    let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                    t_c.lock().unwrap().push((
                        ext,
                        41642,
                        "192.168.1.20".to_owned(),
                        "tailscale-portmap".to_owned(),
                    ));
                    (200, RESP_ADD_OK.to_owned())
                }
                "GetSpecificPortMappingEntry" => {
                    let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                    match t_c.lock().unwrap().iter().find(|x| x.0 == ext) {
                        Some(x) => (200, resp_specific_entry(x.1, &x.2, &x.3)),
                        None => (500, resp_fault(714, "NoSuchEntryInArray")),
                    }
                }
                "DeletePortMapping" => {
                    let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                    t_c.lock().unwrap().retain(|x| x.0 != ext);
                    (200, RESP_DEL_OK.to_owned())
                }
                other => panic!("unexpected action {other}"),
            }),
        );

        let upnp_srv = FakeUpnpServer::start(
            TEST_ROOT_DESC.to_owned(),
            "uuid:rx3a::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
            control,
        )
        .await;
        let pxp_router = FakeRouter::start(RouterOptions {
            pmp: false,
            pcp: false,
            ..RouterOptions::default()
        })
        .await
        .unwrap();

        let caps = TestCaps::new();
        caps.add(GW, pxp_router.endpoint());
        caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
        let clock = ManualClock::new();
        let (client, _rx) = Client::new(Config {
            lookup: ScriptedLookup::new(test_gw()),
            caps,
            clock: clock.clone(),
            protos: ProtoSet::BOTH,
            advertise_nonpublic_external: true,
            lifetime: NonZeroU32::new(7200).unwrap(),
        });
        client.set_upnp_enabled(true);
        client.set_local_port(41642).unwrap();

        let _ = client.tick().await;
        settle_client(&client).await;

        // Host sleeps 5 h (wall clock advances, monotonic Instant pauses); console takes the port.
        clock.suspend(Duration::from_secs(5 * 3600));
        for row in table.lock().unwrap().iter_mut() {
            row.1 = 3074;
            row.2 = "192.168.1.99".to_owned();
            row.3 = "console".to_owned();
        }

        // Immediate close() without prior check_clock() must NOT delete the console rule!
        client.close(Duration::from_secs(1)).await;
        assert_eq!(
            table.lock().unwrap().len(),
            1,
            "console rule after 5 h sleep must survive close()"
        );

        pxp_router.shutdown().await;
        upnp_srv.shutdown();
    }
}

fn resp_generic_entry(
    external_port: u16,
    proto: &str,
    internal_port: u16,
    internal_client: &str,
    desc: &str,
) -> String {
    format!(
        r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:2"><NewRemoteHost></NewRemoteHost><NewExternalPort>{external_port}</NewExternalPort><NewProtocol>{proto}</NewProtocol><NewInternalPort>{internal_port}</NewInternalPort><NewInternalClient>{internal_client}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{desc}</NewPortMappingDescription><NewLeaseDuration>7200</NewLeaseDuration></u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>"#
    )
}

/// Box 3 & Major 5: V1 AddPortMapping with a lost answer records its target before sending,
/// proves ownership via GetSpecificPortMappingEntry before deleting, never deletes another
/// device's rule, and requires a second "absent" after the recheck delay before retiring.
#[tokio::test]
async fn v1_lost_answer_verifies_ownership_before_deleting() {
    for (name, owner_ip, owner_desc, expect_delete) in [
        (
            "our_rule_is_deleted",
            "192.168.1.20",
            "tailscale-portmap",
            true,
        ),
        (
            "other_host_not_deleted",
            "192.168.1.99",
            "tailscale-portmap",
            false,
        ),
        ("other_desc_not_deleted", "192.168.1.20", "other-app", false),
    ] {
        let requested_port = Arc::new(Mutex::new(None::<u16>));
        let deleted_ports: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
        let specific_checks = Arc::new(AtomicUsize::new(0));

        let req_c = requested_port.clone();
        let del_c = deleted_ports.clone();
        let spec_c = specific_checks.clone();
        let owner_ip = owner_ip.to_owned();
        let owner_desc = owner_desc.to_owned();

        let mut control: HashMap<String, SoapHandler> = HashMap::new();
        control.insert(
            "/ctl/IPConn".to_owned(),
            Arc::new(move |action, body| match action {
                "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
                "AddPortMapping" => {
                    *req_c.lock().unwrap() = parse_xml_u16(body, "NewExternalPort");
                    (0, String::new())
                }
                "GetSpecificPortMappingEntry" => {
                    spec_c.fetch_add(1, Ordering::SeqCst);
                    (200, resp_specific_entry(41642, &owner_ip, &owner_desc))
                }
                "DeletePortMapping" => {
                    if let Some(p) = parse_xml_u16(body, "NewExternalPort") {
                        del_c.lock().unwrap().push(p);
                    }
                    (200, RESP_DEL_OK.to_owned())
                }
                other => panic!("{name}: unexpected action {other}"),
            }),
        );

        let upnp_srv = FakeUpnpServer::start(
            TEST_ROOT_DESC.to_owned(),
            "uuid:v1-lost::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
            control,
        )
        .await;
        let pxp_router = FakeRouter::start(RouterOptions {
            pmp: false,
            pcp: false,
            ..RouterOptions::default()
        })
        .await
        .unwrap();

        let caps = TestCaps::new();
        caps.add(GW, pxp_router.endpoint());
        caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
        let clock = ManualClock::new();
        let (client, _rx) = Client::new(Config {
            lookup: ScriptedLookup::new(test_gw()),
            caps,
            clock: clock.clone(),
            protos: ProtoSet::BOTH,
            advertise_nonpublic_external: true,
            lifetime: NonZeroU32::new(7200).unwrap(),
        });
        client.set_upnp_enabled(true);
        client.set_local_port(41642).unwrap();

        let _ = client.tick().await;
        settle_client(&client).await;

        let req_port = requested_port.lock().unwrap().expect("AddPortMapping sent");
        assert!(
            specific_checks.load(Ordering::SeqCst) >= 1,
            "{name}: must verify ownership via GetSpecificPortMappingEntry"
        );
        if expect_delete {
            assert_eq!(*deleted_ports.lock().unwrap(), vec![req_port], "{name}");
            assert_eq!(client.owned_rules(), 0, "{name}");
        } else {
            assert!(
                deleted_ports.lock().unwrap().is_empty(),
                "{name}: must NEVER delete another device's rule"
            );
            // First absent schedules a 5 s recheck; advancing past 5 s retires on second absent.
            clock.advance(Duration::from_secs(6));
            let _ = client.cleanup().await;
            assert!(deleted_ports.lock().unwrap().is_empty(), "{name}");
            assert_eq!(client.owned_rules(), 0, "{name}");
        }

        client.close(Duration::from_secs(1)).await;
        pxp_router.shutdown().await;
        upnp_srv.shutdown();
    }
}

/// Box 4: V2 AddAnyPortMapping with a lost answer locates the router-chosen external port via
/// GetGenericPortMappingEntry without deleting another device's port.
#[tokio::test]
async fn v2_add_any_lost_answer_finds_router_chosen_port_via_generic_entry() {
    let requested_port = Arc::new(Mutex::new(None::<u16>));
    let deleted_ports: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
    let generic_calls = Arc::new(AtomicUsize::new(0));

    let req_c = requested_port.clone();
    let del_c = deleted_ports.clone();
    let gen_c = generic_calls.clone();

    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(move |action, body| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("203.0.113.88")),
            "AddAnyPortMapping" => {
                *req_c.lock().unwrap() = parse_xml_u16(body, "NewExternalPort");
                (0, String::new())
            }
            "GetSpecificPortMappingEntry" => {
                let (ip, desc) = match parse_xml_u16(body, "NewExternalPort") {
                    Some(ROUTER_PORT) => ("192.168.1.20", "tailscale-portmap"),
                    _ => ("192.168.1.99", "someone-else"),
                };
                (200, resp_specific_entry(41642, ip, desc))
            }
            "GetGenericPortMappingEntry" => {
                gen_c.fetch_add(1, Ordering::SeqCst);
                let idx = parse_xml_u16(body, "NewPortMappingIndex").unwrap_or(99);
                match idx {
                    0 => (
                        200,
                        resp_generic_entry(400, "UDP", 41642, "192.168.1.99", "someone-else"),
                    ),
                    1 => (
                        200,
                        resp_generic_entry(
                            ROUTER_PORT,
                            "UDP",
                            41642,
                            "192.168.1.20",
                            "tailscale-portmap",
                        ),
                    ),
                    _ => (500, resp_fault(713, "SpecifiedArrayIndexInvalid")),
                }
            }
            "DeletePortMapping" => {
                if let Some(p) = parse_xml_u16(body, "NewExternalPort") {
                    del_c.lock().unwrap().push(p);
                }
                (200, RESP_DEL_OK.to_owned())
            }
            other => panic!("unexpected action {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        WANIP2_ROOT_DESC.to_owned(),
        "uuid:v2-lost::urn:schemas-upnp-org:device:InternetGatewayDevice:2".to_owned(),
        control,
    )
    .await;
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();

    let caps = TestCaps::new();
    caps.add(GW, pxp_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let (client, _rx) = Client::new(Config {
        lookup: ScriptedLookup::new(test_gw()),
        caps,
        clock: ManualClock::new(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();

    let _ = client.tick().await;
    settle_client(&client).await;

    assert!(requested_port.lock().unwrap().is_some());
    assert!(generic_calls.load(Ordering::SeqCst) >= 2);
    assert_eq!(*deleted_ports.lock().unwrap(), vec![ROUTER_PORT]);
    assert_eq!(client.owned_rules(), 0);

    client.close(Duration::from_secs(1)).await;
    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// Box 2 & Major 4 (`rv4`): with two discovered UPnP devices, an ambiguous create on the first
/// continues to the second device (so a broken first device does not block a working second
/// device), while keeping the first device's unconfirmed target owned whether the second
/// succeeds or refuses.
#[tokio::test]
async fn multi_device_ambiguous_create_continues_to_working_second_device_and_keeps_first_owned() {
    for second_works in [true, false] {
        let dev_a_deleted: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
        let dev_b_adds = Arc::new(AtomicUsize::new(0));
        let dev_b_deleted: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
        let dev_a_req = Arc::new(Mutex::new(None::<u16>));

        let del_a = dev_a_deleted.clone();
        let req_a = dev_a_req.clone();
        let mut ctrl_a: HashMap<String, SoapHandler> = HashMap::new();
        ctrl_a.insert(
            "/ctl/IPConn".to_owned(),
            Arc::new(move |action, body| match action {
                "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.10")),
                "AddPortMapping" => {
                    *req_a.lock().unwrap() = parse_xml_u16(body, "NewExternalPort");
                    // Bare HTTP 500 without a SOAP fault (ambiguous create).
                    (500, "oops".to_owned())
                }
                "GetSpecificPortMappingEntry" => (
                    200,
                    resp_specific_entry(41642, "192.168.1.20", "tailscale-portmap"),
                ),
                "DeletePortMapping" => {
                    if let Some(p) = parse_xml_u16(body, "NewExternalPort") {
                        del_a.lock().unwrap().push(p);
                    }
                    (200, RESP_DEL_OK.to_owned())
                }
                other => panic!("dev_a unexpected action {other}"),
            }),
        );

        let adds_b = dev_b_adds.clone();
        let del_b = dev_b_deleted.clone();
        let mut ctrl_b: HashMap<String, SoapHandler> = HashMap::new();
        ctrl_b.insert(
            "/ctl/IPConn".to_owned(),
            Arc::new(move |action, body| match action {
                "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.20")),
                "AddPortMapping" => {
                    adds_b.fetch_add(1, Ordering::SeqCst);
                    if second_works {
                        (200, RESP_ADD_OK.to_owned())
                    } else {
                        (500, resp_fault(718, "ConflictInMappingEntry"))
                    }
                }
                "DeletePortMapping" => {
                    if let Some(p) = parse_xml_u16(body, "NewExternalPort") {
                        del_b.lock().unwrap().push(p);
                    }
                    (200, RESP_DEL_OK.to_owned())
                }
                other => panic!("dev_b unexpected action {other}"),
            }),
        );

        let srv_a = FakeUpnpServer::start(
            TEST_ROOT_DESC.to_owned(),
            "uuid:same-prefix::urn:schemas-upnp-org:device:InternetGatewayDevice:2".to_owned(),
            ctrl_a,
        )
        .await;
        let srv_b = FakeUpnpServer::start(
            TEST_ROOT_DESC.to_owned(),
            "uuid:same-prefix::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
            ctrl_b,
        )
        .await;

        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let ssdp_addr = udp.local_addr().unwrap();
        let reply_a = format!(
            "HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:2\r\nUSN: uuid:same-prefix::urn:schemas-upnp-org:device:InternetGatewayDevice:2\r\nSERVER: DevA/1.0\r\nLOCATION: http://127.0.0.1:{}/rootDesc.xml\r\n\r\n",
            srv_a.http_port
        );
        let reply_b = format!(
            "HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:same-prefix::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nSERVER: DevB/1.0\r\nLOCATION: http://127.0.0.1:{}/rootDesc.xml\r\n\r\n",
            srv_b.http_port
        );
        let ssdp_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((_n, src)) = udp.recv_from(&mut buf).await {
                drop(udp.send_to(reply_a.as_bytes(), src).await);
                drop(udp.send_to(reply_b.as_bytes(), src).await);
            }
        });

        let pxp_router = FakeRouter::start(RouterOptions {
            pmp: false,
            pcp: false,
            ..RouterOptions::default()
        })
        .await
        .unwrap();

        let caps = TestCaps::new();
        caps.add(GW, pxp_router.endpoint());
        caps.set_upnp_ssdp(GW, Some(ssdp_addr));
        let (client, rx) = Client::new(Config {
            lookup: ScriptedLookup::new(test_gw()),
            caps,
            clock: ManualClock::new(),
            protos: ProtoSet::BOTH,
            advertise_nonpublic_external: true,
            lifetime: NonZeroU32::new(7200).unwrap(),
        });
        client.set_upnp_enabled(true);
        client.set_local_port(41642).unwrap();

        let _ = client.tick().await;
        settle_client(&client).await;

        assert_eq!(
            dev_b_adds.load(Ordering::SeqCst),
            1,
            "second_works={second_works}: must continue to second device after ambiguous first"
        );
        let req_port = dev_a_req
            .lock()
            .unwrap()
            .expect("dev_a AddPortMapping sent");
        if second_works {
            let mapped_b = rx.borrow().mapping.expect("working second device must map");
            assert_eq!(*mapped_b.external.ip(), Ipv4Addr::new(198, 51, 100, 20));
            client.close(Duration::from_secs(2)).await;
            assert_eq!(
                *dev_b_deleted.lock().unwrap(),
                vec![mapped_b.external.port()]
            );
            assert_eq!(*dev_a_deleted.lock().unwrap(), vec![req_port]);
            assert_eq!(client.owned_rules(), 0);
        } else {
            assert!(rx.borrow().mapping.is_none());
            assert_eq!(
                *dev_a_deleted.lock().unwrap(),
                vec![req_port],
                "ambiguous first device must stay owned and be cleaned up when second refuses"
            );
            assert_eq!(client.owned_rules(), 0);
            client.close(Duration::from_secs(1)).await;
        }

        ssdp_task.abort();
        pxp_router.shutdown().await;
        srv_a.shutdown();
        srv_b.shutdown();
    }
}

/// Major 5 (`rw5`): an early 714 ("not found") on an unconfirmed permanent target does not
/// retire it immediately; a later recheck after 5 s catches and deletes a late-installed rule.
#[tokio::test]
async fn unconfirmed_early_absent_rechecks_after_delay_and_catches_late_install() {
    let installed: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
    let installed_c = installed.clone();
    let req_port = Arc::new(Mutex::new(None::<u16>));
    let req_c = req_port.clone();

    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(move |action, body| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
            "AddPortMapping" if !body.contains("<NewLeaseDuration>0</NewLeaseDuration>") => {
                (500, resp_fault(725, "OnlyPermanentLeasesSupported"))
            }
            "AddPortMapping" => {
                let p = parse_xml_u16(body, "NewExternalPort").unwrap();
                *req_c.lock().unwrap() = Some(p);
                // Drop reply before installing; test simulates late router install right after
                // the first early 714 check.
                (0, String::new())
            }
            "GetSpecificPortMappingEntry" => {
                let p = parse_xml_u16(body, "NewExternalPort").unwrap();
                if installed_c.lock().unwrap().contains(&p) {
                    (
                        200,
                        resp_specific_entry(41642, "192.168.1.20", "tailscale-portmap"),
                    )
                } else {
                    (500, resp_fault(714, "NoSuchEntryInArray"))
                }
            }
            "DeletePortMapping" => {
                let p = parse_xml_u16(body, "NewExternalPort").unwrap();
                installed_c.lock().unwrap().retain(|x| *x != p);
                (200, RESP_DEL_OK.to_owned())
            }
            other => panic!("unexpected action {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        TEST_ROOT_DESC.to_owned(),
        "uuid:rw5::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
        control,
    )
    .await;
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();

    let caps = TestCaps::new();
    caps.add(GW, pxp_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let clock = ManualClock::new();
    let (client, _rx) = Client::new(Config {
        lookup: ScriptedLookup::new(test_gw()),
        caps,
        clock: clock.clone(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();

    // Create loses reply -> immediate cleanup sees 714 -> must NOT retire yet!
    let _ = client.tick().await;
    settle_client(&client).await;
    assert_eq!(
        client.owned_rules(),
        1,
        "first early 714 must keep unconfirmed target for recheck"
    );

    // Router finishes installing the rule late.
    let p = req_port.lock().unwrap().expect("AddPortMapping sent");
    installed.lock().unwrap().push(p);

    // Advance past the 5 s recheck delay and run cleanup -> must find and delete it!
    clock.advance(Duration::from_secs(6));
    assert_eq!(client.cleanup().await, 1);
    assert!(installed.lock().unwrap().is_empty());
    assert_eq!(client.owned_rules(), 0);

    client.close(Duration::from_secs(1)).await;
    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// Major 6 (`rv3`): after a lost V2 AddAnyPortMapping followed by a successful create, `close()`
/// skips confirmed ports during the unconfirmed scan and deletes both the live rule and the lost
/// rule even when the router lists newest entries first.
#[tokio::test]
async fn v2_scan_skips_confirmed_live_rule_and_deletes_lost_rule() {
    let table: RuleTable = Arc::new(Mutex::new(Vec::new()));
    let lose = Arc::new(AtomicUsize::new(1));
    let broken = Arc::new(AtomicBool::new(true));
    let choose = Arc::new(Mutex::new(Some(ROUTER_PORT)));

    let t_c = table.clone();
    let l_c = lose.clone();
    let b_c = broken.clone();
    let ch_c = choose.clone();

    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(move |action, body| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
            "AddAnyPortMapping" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                let p = ch_c.lock().unwrap().take().unwrap_or(ext);
                let mut t = t_c.lock().unwrap();
                t.retain(|x| x.0 != p);
                t.push((
                    p,
                    41642,
                    "192.168.1.20".to_owned(),
                    "tailscale-portmap".to_owned(),
                ));
                if l_c.load(Ordering::SeqCst) > 0 {
                    l_c.fetch_sub(1, Ordering::SeqCst);
                    return (500, "oops".to_owned());
                }
                (
                    200,
                    format!("<a><NewReservedPort>{p}</NewReservedPort></a>"),
                )
            }
            _ if b_c.load(Ordering::SeqCst) => (500, "oops".to_owned()),
            "GetSpecificPortMappingEntry" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                match t_c.lock().unwrap().iter().find(|x| x.0 == ext) {
                    Some(x) => (200, resp_specific_entry(x.1, &x.2, &x.3)),
                    None => (500, resp_fault(714, "NoSuchEntryInArray")),
                }
            }
            "GetGenericPortMappingEntry" => {
                let idx = parse_xml_u16(body, "NewPortMappingIndex").unwrap() as usize;
                match t_c.lock().unwrap().get(idx) {
                    Some(x) => (200, resp_generic_entry(x.0, "UDP", x.1, &x.2, &x.3)),
                    None => (500, resp_fault(713, "SpecifiedArrayIndexInvalid")),
                }
            }
            "DeletePortMapping" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                t_c.lock().unwrap().retain(|x| x.0 != ext);
                (200, RESP_DEL_OK.to_owned())
            }
            other => panic!("unexpected action {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        WANIP2_ROOT_DESC.to_owned(),
        "uuid:rv3::urn:schemas-upnp-org:device:InternetGatewayDevice:2".to_owned(),
        control,
    )
    .await;
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();

    let caps = TestCaps::new();
    caps.add(GW, pxp_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let clock = ManualClock::new();
    let (client, rx) = Client::new(Config {
        lookup: ScriptedLookup::new(test_gw()),
        caps,
        clock: clock.clone(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();

    // First create loses reply (installed at `ROUTER_PORT`) and initial cleanup fails while router is broken.
    let _ = client.tick().await;
    settle_client(&client).await;
    // Second create succeeds with a live port.
    clock.advance(Duration::from_secs(60));
    let _ = client.tick().await;
    settle_client(&client).await;
    assert!(rx.borrow().mapping.is_some());

    // Router recovers and lists newest entry first.
    broken.store(false, Ordering::SeqCst);
    table.lock().unwrap().reverse();
    assert_eq!(table.lock().unwrap().len(), 2);

    client.close(Duration::from_secs(2)).await;
    assert!(
        table.lock().unwrap().is_empty(),
        "both live and lost V2 rules must be deleted at close"
    );
    assert_eq!(client.owned_rules(), 0);

    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// Minors 4 & 5 (`rv7`): a malformed row in `GetGenericPortMappingEntry` is skipped so our rule
/// after it is still deleted, but the target stays until a scan reads every row; a table shift that hides our rule during one scan keeps the target
/// so a subsequent scan finds and deletes it.
#[tokio::test]
async fn v2_generic_scan_handles_malformed_row_and_table_shift() {
    for bad_row in [true, false] {
        let table: RuleTable = Arc::new(Mutex::new(vec![(
            400,
            5000,
            "192.168.1.99".to_owned(),
            "other".to_owned(),
        )]));
        let shift = Arc::new(AtomicBool::new(!bad_row));
        let garbled = Arc::new(AtomicBool::new(bad_row));
        let lose = Arc::new(AtomicUsize::new(1));
        let choose = Arc::new(Mutex::new(Some(ROUTER_PORT)));

        let t_c = table.clone();
        let s_c = shift.clone();
        let g_c = garbled.clone();
        let l_c = lose.clone();
        let ch_c = choose.clone();

        let mut control: HashMap<String, SoapHandler> = HashMap::new();
        control.insert(
            "/ctl/IPConn".to_owned(),
            Arc::new(move |action, body| match action {
                "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
                "AddAnyPortMapping" => {
                    let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                    let p = ch_c.lock().unwrap().take().unwrap_or(ext);
                    t_c.lock().unwrap().push((
                        p,
                        41642,
                        "192.168.1.20".to_owned(),
                        "tailscale-portmap".to_owned(),
                    ));
                    if l_c.load(Ordering::SeqCst) > 0 {
                        l_c.fetch_sub(1, Ordering::SeqCst);
                        return (500, "oops".to_owned());
                    }
                    (
                        200,
                        format!("<a><NewReservedPort>{p}</NewReservedPort></a>"),
                    )
                }
                "GetSpecificPortMappingEntry" => {
                    let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                    match t_c.lock().unwrap().iter().find(|x| x.0 == ext) {
                        Some(x) => (200, resp_specific_entry(x.1, &x.2, &x.3)),
                        None => (500, resp_fault(714, "NoSuchEntryInArray")),
                    }
                }
                "GetGenericPortMappingEntry" => {
                    let idx = parse_xml_u16(body, "NewPortMappingIndex").unwrap() as usize;
                    if idx == 0 && g_c.load(Ordering::SeqCst) {
                        return (
                            200,
                            "<a/><NewInternalPort>not-a-port</NewInternalPort>".to_owned(),
                        );
                    }
                    let mut t = t_c.lock().unwrap();
                    let out = match t.get(idx) {
                        Some(x) => (200, resp_generic_entry(x.0, "UDP", x.1, &x.2, &x.3)),
                        None => (500, resp_fault(713, "SpecifiedArrayIndexInvalid")),
                    };
                    if idx == 0 && s_c.swap(false, Ordering::SeqCst) {
                        t.remove(0);
                    }
                    out
                }
                "DeletePortMapping" => {
                    let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                    t_c.lock().unwrap().retain(|x| x.0 != ext);
                    (200, RESP_DEL_OK.to_owned())
                }
                other => panic!("unexpected action {other}"),
            }),
        );

        let upnp_srv = FakeUpnpServer::start(
            WANIP2_ROOT_DESC.to_owned(),
            "uuid:rv7::urn:schemas-upnp-org:device:InternetGatewayDevice:2".to_owned(),
            control,
        )
        .await;
        let pxp_router = FakeRouter::start(RouterOptions {
            pmp: false,
            pcp: false,
            ..RouterOptions::default()
        })
        .await
        .unwrap();

        let caps = TestCaps::new();
        caps.add(GW, pxp_router.endpoint());
        caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
        let clock = ManualClock::new();
        let (client, _rx) = Client::new(Config {
            lookup: ScriptedLookup::new(test_gw()),
            caps,
            clock: clock.clone(),
            protos: ProtoSet::BOTH,
            advertise_nonpublic_external: true,
            lifetime: NonZeroU32::new(7200).unwrap(),
        });
        client.set_upnp_enabled(true);
        client.set_local_port(41642).unwrap();

        let _ = client.tick().await;
        settle_client(&client).await;

        if !bad_row {
            // Table shift hid `ROUTER_PORT` on the first scan -> must NOT be forgotten; recheck finds it.
            assert_eq!(client.owned_rules(), 1);
            clock.advance(Duration::from_secs(6));
            let _ = client.cleanup().await;
        }

        assert!(
            !table.lock().unwrap().iter().any(|x| x.0 == ROUTER_PORT),
            "bad_row={bad_row}: our rule at the port the router chose must be deleted"
        );
        if bad_row {
            // The garbled row could hide another rule of ours, so the target is not retired yet.
            assert_eq!(client.owned_rules(), 1);
            garbled.store(false, Ordering::SeqCst);
            for _ in 0..4 {
                clock.advance(Duration::from_secs(12));
                let _ = client.cleanup().await;
            }
        }
        assert_eq!(client.owned_rules(), 0, "bad_row={bad_row}");

        client.close(Duration::from_secs(1)).await;
        pxp_router.shutdown().await;
        upnp_srv.shutdown();
    }
}

/// A WANIPConnection:2 router that lost two answers can hold a rule of ours at the port we asked for
/// and one more at a port it chose. Cleanup deletes both, and leaves alone every rule that is not
/// exactly ours, including one with our description for another host or another internal port.
#[tokio::test]
async fn v2_cleanup_deletes_the_second_rule_after_the_one_at_the_requested_port() {
    let me = "192.168.1.20";
    let desc = "tailscale-portmap";
    let foreign = [
        (400, 41642, "192.168.1.99", desc),
        (401, 41643, me, desc),
        (402, 41642, me, "other-app"),
    ]
    .map(|(ext, int, ip, d)| (ext, int, ip.to_owned(), d.to_owned()));
    let table: RuleTable = Arc::new(Mutex::new(foreign.to_vec()));
    let installed = Arc::new(Mutex::new(None::<u16>));

    let t_c = table.clone();
    let i_c = installed.clone();
    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(move |action, body| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
            "AddAnyPortMapping" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                *i_c.lock().unwrap() = Some(ext);
                let mut t = t_c.lock().unwrap();
                for port in [ext, ROUTER_PORT] {
                    t.push((port, 41642, me.to_owned(), desc.to_owned()));
                }
                (500, "oops".to_owned())
            }
            "GetSpecificPortMappingEntry" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                match t_c.lock().unwrap().iter().find(|x| x.0 == ext) {
                    Some(x) => (200, resp_specific_entry(x.1, &x.2, &x.3)),
                    None => (500, resp_fault(714, "NoSuchEntryInArray")),
                }
            }
            "GetGenericPortMappingEntry" => {
                let idx = parse_xml_u16(body, "NewPortMappingIndex").unwrap() as usize;
                match t_c.lock().unwrap().get(idx) {
                    Some(x) => (200, resp_generic_entry(x.0, "UDP", x.1, &x.2, &x.3)),
                    None => (500, resp_fault(713, "SpecifiedArrayIndexInvalid")),
                }
            }
            "DeletePortMapping" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                t_c.lock().unwrap().retain(|x| x.0 != ext);
                (200, RESP_DEL_OK.to_owned())
            }
            other => panic!("unexpected action {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        WANIP2_ROOT_DESC.to_owned(),
        "uuid:v2-second::urn:schemas-upnp-org:device:InternetGatewayDevice:2".to_owned(),
        control,
    )
    .await;
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();

    let caps = TestCaps::new();
    caps.add(GW, pxp_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let (client, _rx) = Client::new(Config {
        lookup: ScriptedLookup::new(test_gw()),
        caps,
        clock: ManualClock::new(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();

    let _ = client.tick().await;
    settle_client(&client).await;

    assert!(installed.lock().unwrap().is_some(), "a create was sent");
    assert_eq!(
        *table.lock().unwrap(),
        foreign,
        "both rules of ours are gone and no other rule is"
    );
    assert_eq!(client.owned_rules(), 0);

    client.close(Duration::from_secs(1)).await;
    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// The router gives the port of our lost rule to another device after the scan read the row. Cleanup
/// looks at the port once more before it deletes, and leaves the new rule alone. It reads the table
/// again before it forgets our rule.
#[tokio::test]
async fn v2_cleanup_checks_a_row_again_before_it_deletes() {
    let rule = |ip: &str| {
        (
            ROUTER_PORT,
            41642,
            ip.to_owned(),
            "tailscale-portmap".to_owned(),
        )
    };
    let table: RuleTable = Arc::new(Mutex::new(Vec::new()));
    let asked = Arc::new(Mutex::new(Vec::new()));

    let (t_c, a_c) = (table.clone(), asked.clone());
    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(move |action, body| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
            "AddAnyPortMapping" => {
                *t_c.lock().unwrap() = vec![rule("192.168.1.20")];
                (500, "oops".to_owned())
            }
            "GetSpecificPortMappingEntry" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                a_c.lock().unwrap().push(ext);
                match t_c.lock().unwrap().iter().find(|x| x.0 == ext) {
                    Some(x) => (200, resp_specific_entry(x.1, &x.2, &x.3)),
                    None => (500, resp_fault(714, "NoSuchEntryInArray")),
                }
            }
            "GetGenericPortMappingEntry" => {
                let idx = parse_xml_u16(body, "NewPortMappingIndex").unwrap() as usize;
                let mut t = t_c.lock().unwrap();
                if let Some(x) = t.get(idx) {
                    return (200, resp_generic_entry(x.0, "UDP", x.1, &x.2, &x.3));
                }
                // The scan is over, and nothing is deleted yet.
                *t = vec![rule("192.168.1.99")];
                (500, resp_fault(713, "SpecifiedArrayIndexInvalid"))
            }
            "DeletePortMapping" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                t_c.lock().unwrap().retain(|x| x.0 != ext);
                (200, RESP_DEL_OK.to_owned())
            }
            other => panic!("unexpected action {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        WANIP2_ROOT_DESC.to_owned(),
        "uuid:v2-again::urn:schemas-upnp-org:device:InternetGatewayDevice:2".to_owned(),
        control,
    )
    .await;
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();
    let caps = TestCaps::new();
    caps.add(GW, pxp_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let clock = ManualClock::new();
    let (client, _rx) = Client::new(Config {
        lookup: ScriptedLookup::new(test_gw()),
        caps,
        clock: clock.clone(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();
    let _ = client.tick().await;
    settle_client(&client).await;

    assert_eq!(*table.lock().unwrap(), [rule("192.168.1.99")]);
    assert!(asked.lock().unwrap().contains(&ROUTER_PORT));
    assert_eq!(client.owned_rules(), 1);

    for _ in 0..4 {
        clock.advance(Duration::from_secs(12));
        let _ = client.cleanup().await;
    }
    assert_eq!(*table.lock().unwrap(), [rule("192.168.1.99")]);
    assert_eq!(client.owned_rules(), 0);

    client.close(Duration::from_secs(1)).await;
    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// The router lists two rules of ours, and its answer for the first one alone is incomplete. Cleanup
/// still deletes the second one, and keeps the target until the first one can be checked too.
#[tokio::test]
async fn v2_cleanup_goes_on_after_a_row_it_cannot_check() {
    let rule = |port: u16| {
        let (ip, desc) = ("192.168.1.20".to_owned(), "tailscale-portmap".to_owned());
        (port, 41642, ip, desc)
    };
    let (first, second) = (ROUTER_PORT, ROUTER_PORT + 1);
    let table: RuleTable = Arc::new(Mutex::new(Vec::new()));
    let incomplete = Arc::new(AtomicBool::new(true));

    let (t_c, i_c) = (table.clone(), incomplete.clone());
    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(move |action, body| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
            "AddAnyPortMapping" => {
                *t_c.lock().unwrap() = vec![rule(first), rule(second)];
                (500, "oops".to_owned())
            }
            "GetSpecificPortMappingEntry" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                if ext == first && i_c.load(Ordering::SeqCst) {
                    return (200, "<a/>".to_owned());
                }
                match t_c.lock().unwrap().iter().find(|x| x.0 == ext) {
                    Some(x) => (200, resp_specific_entry(x.1, &x.2, &x.3)),
                    None => (500, resp_fault(714, "NoSuchEntryInArray")),
                }
            }
            "GetGenericPortMappingEntry" => {
                let idx = parse_xml_u16(body, "NewPortMappingIndex").unwrap() as usize;
                match t_c.lock().unwrap().get(idx) {
                    Some(x) => (200, resp_generic_entry(x.0, "UDP", x.1, &x.2, &x.3)),
                    None => (500, resp_fault(713, "SpecifiedArrayIndexInvalid")),
                }
            }
            "DeletePortMapping" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                t_c.lock().unwrap().retain(|x| x.0 != ext);
                (200, RESP_DEL_OK.to_owned())
            }
            other => panic!("unexpected action {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        WANIP2_ROOT_DESC.to_owned(),
        "uuid:v2-goes-on::urn:schemas-upnp-org:device:InternetGatewayDevice:2".to_owned(),
        control,
    )
    .await;
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();
    let caps = TestCaps::new();
    caps.add(GW, pxp_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let clock = ManualClock::new();
    let (client, _rx) = Client::new(Config {
        lookup: ScriptedLookup::new(test_gw()),
        caps,
        clock: clock.clone(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();
    let _ = client.tick().await;
    settle_client(&client).await;

    assert_eq!(*table.lock().unwrap(), [rule(first)]);
    assert_eq!(client.owned_rules(), 1);

    incomplete.store(false, Ordering::SeqCst);
    for _ in 0..4 {
        clock.advance(Duration::from_secs(12));
        let _ = client.cleanup().await;
    }
    assert!(table.lock().unwrap().is_empty());
    assert_eq!(client.owned_rules(), 0);

    client.close(Duration::from_secs(1)).await;
    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// The router lists rules of ours, and never answers the check of one of them. That check does not use
/// up the time of the pass, so cleanup still deletes the others. The silent port is first the one that
/// we asked for, then the first one of the table.
#[tokio::test]
async fn v2_cleanup_keeps_time_for_the_ports_after_a_silent_one() {
    let rule = |port: u16| {
        let (ip, desc) = ("192.168.1.20".to_owned(), "tailscale-portmap".to_owned());
        (port, 41642, ip, desc)
    };
    for requested_is_silent in [true, false] {
        let table: RuleTable = Arc::new(Mutex::new(Vec::new()));
        let silent = Arc::new(Mutex::new(None::<u16>));

        let (t_c, s_c) = (table.clone(), silent.clone());
        let mut control: HashMap<String, SoapHandler> = HashMap::new();
        control.insert(
            "/ctl/IPConn".to_owned(),
            Arc::new(move |action, body| match action {
                "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
                "AddAnyPortMapping" => {
                    let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                    let first = if requested_is_silent {
                        ext
                    } else {
                        ROUTER_PORT
                    };
                    *s_c.lock().unwrap() = Some(first);
                    *t_c.lock().unwrap() =
                        vec![rule(first), rule(ROUTER_PORT + 1), rule(ROUTER_PORT + 2)];
                    (500, "oops".to_owned())
                }
                "GetSpecificPortMappingEntry" => {
                    let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                    if *s_c.lock().unwrap() == Some(ext) {
                        return (1, String::new());
                    }
                    match t_c.lock().unwrap().iter().find(|x| x.0 == ext) {
                        Some(x) => (200, resp_specific_entry(x.1, &x.2, &x.3)),
                        None => (500, resp_fault(714, "NoSuchEntryInArray")),
                    }
                }
                "GetGenericPortMappingEntry" => {
                    let idx = parse_xml_u16(body, "NewPortMappingIndex").unwrap() as usize;
                    match t_c.lock().unwrap().get(idx) {
                        Some(x) => (200, resp_generic_entry(x.0, "UDP", x.1, &x.2, &x.3)),
                        None => (500, resp_fault(713, "SpecifiedArrayIndexInvalid")),
                    }
                }
                "DeletePortMapping" => {
                    let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                    t_c.lock().unwrap().retain(|x| x.0 != ext);
                    (200, RESP_DEL_OK.to_owned())
                }
                other => panic!("unexpected action {other}"),
            }),
        );

        let upnp_srv = FakeUpnpServer::start(
            WANIP2_ROOT_DESC.to_owned(),
            "uuid:v2-silent::urn:schemas-upnp-org:device:InternetGatewayDevice:2".to_owned(),
            control,
        )
        .await;
        let pxp_router = FakeRouter::start(RouterOptions {
            pmp: false,
            pcp: false,
            ..RouterOptions::default()
        })
        .await
        .unwrap();
        let caps = TestCaps::new();
        caps.add(GW, pxp_router.endpoint());
        caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
        let clock = ManualClock::new();
        let (client, _rx) = Client::new(Config {
            lookup: ScriptedLookup::new(test_gw()),
            caps,
            clock: clock.clone(),
            protos: ProtoSet::BOTH,
            advertise_nonpublic_external: true,
            lifetime: NonZeroU32::new(7200).unwrap(),
        });
        client.set_upnp_enabled(true);
        client.set_local_port(41642).unwrap();
        let _ = client.tick().await;
        settle_client(&client).await;

        let first = silent.lock().unwrap().take().expect("a create was sent");
        assert_eq!(
            *table.lock().unwrap(),
            [rule(first)],
            "{requested_is_silent}"
        );
        assert_eq!(client.owned_rules(), 1);

        for _ in 0..4 {
            clock.advance(Duration::from_secs(12));
            let _ = client.cleanup().await;
        }
        assert!(table.lock().unwrap().is_empty());
        assert_eq!(client.owned_rules(), 0);

        client.close(Duration::from_secs(1)).await;
        pxp_router.shutdown().await;
        upnp_srv.shutdown();
    }
}

/// The router gives no clear answer for the port that we asked for. Cleanup still reads the table and
/// deletes the rule at the port that the router chose, and keeps the target until the requested port
/// can be checked too.
#[tokio::test]
async fn v2_cleanup_reads_the_table_after_a_requested_port_it_cannot_check() {
    let rule = |port: u16| {
        let (ip, desc) = ("192.168.1.20".to_owned(), "tailscale-portmap".to_owned());
        (port, 41642, ip, desc)
    };
    for (name, broken_get, broken_delete) in [
        ("incomplete answer", Some((200, "<a/>")), false),
        ("server error", Some((500, "oops")), false),
        ("failed delete", None, true),
    ] {
        let table: RuleTable = Arc::new(Mutex::new(Vec::new()));
        let requested = Arc::new(Mutex::new(None::<u16>));
        let broken = Arc::new(AtomicBool::new(true));

        let (t_c, r_c, b_c) = (table.clone(), requested.clone(), broken.clone());
        let mut control: HashMap<String, SoapHandler> = HashMap::new();
        control.insert(
            "/ctl/IPConn".to_owned(),
            Arc::new(move |action, body| match action {
                "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
                "AddAnyPortMapping" => {
                    let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                    *r_c.lock().unwrap() = Some(ext);
                    *t_c.lock().unwrap() = vec![rule(ext), rule(ROUTER_PORT)];
                    (500, "oops".to_owned())
                }
                "GetSpecificPortMappingEntry" => {
                    let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                    if ext != ROUTER_PORT
                        && b_c.load(Ordering::SeqCst)
                        && let Some((status, answer)) = broken_get
                    {
                        return (status, answer.to_owned());
                    }
                    match t_c.lock().unwrap().iter().find(|x| x.0 == ext) {
                        Some(x) => (200, resp_specific_entry(x.1, &x.2, &x.3)),
                        None => (500, resp_fault(714, "NoSuchEntryInArray")),
                    }
                }
                "GetGenericPortMappingEntry" => {
                    let idx = parse_xml_u16(body, "NewPortMappingIndex").unwrap() as usize;
                    match t_c.lock().unwrap().get(idx) {
                        Some(x) => (200, resp_generic_entry(x.0, "UDP", x.1, &x.2, &x.3)),
                        None => (500, resp_fault(713, "SpecifiedArrayIndexInvalid")),
                    }
                }
                "DeletePortMapping" => {
                    let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                    if ext != ROUTER_PORT && b_c.load(Ordering::SeqCst) && broken_delete {
                        return (500, "oops".to_owned());
                    }
                    t_c.lock().unwrap().retain(|x| x.0 != ext);
                    (200, RESP_DEL_OK.to_owned())
                }
                other => panic!("unexpected action {other}"),
            }),
        );

        let upnp_srv = FakeUpnpServer::start(
            WANIP2_ROOT_DESC.to_owned(),
            "uuid:v2-requested::urn:schemas-upnp-org:device:InternetGatewayDevice:2".to_owned(),
            control,
        )
        .await;
        let pxp_router = FakeRouter::start(RouterOptions {
            pmp: false,
            pcp: false,
            ..RouterOptions::default()
        })
        .await
        .unwrap();
        let caps = TestCaps::new();
        caps.add(GW, pxp_router.endpoint());
        caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
        let clock = ManualClock::new();
        let (client, _rx) = Client::new(Config {
            lookup: ScriptedLookup::new(test_gw()),
            caps,
            clock: clock.clone(),
            protos: ProtoSet::BOTH,
            advertise_nonpublic_external: true,
            lifetime: NonZeroU32::new(7200).unwrap(),
        });
        client.set_upnp_enabled(true);
        client.set_local_port(41642).unwrap();
        let _ = client.tick().await;
        settle_client(&client).await;

        let ext = requested.lock().unwrap().expect("a create was sent");
        assert_eq!(*table.lock().unwrap(), [rule(ext)], "{name}");
        assert_eq!(client.owned_rules(), 1, "{name}");

        broken.store(false, Ordering::SeqCst);
        for _ in 0..4 {
            clock.advance(Duration::from_secs(12));
            let _ = client.cleanup().await;
        }
        assert!(table.lock().unwrap().is_empty(), "{name}");
        assert_eq!(client.owned_rules(), 0, "{name}");

        client.close(Duration::from_secs(1)).await;
        pxp_router.shutdown().await;
        upnp_srv.shutdown();
    }
}

/// A row of the table that is ours but for its protocol. Only UDP proves that we made it. Without a
/// readable protocol it stays on the router, and so does our target, for a later scan.
#[tokio::test]
async fn v2_cleanup_deletes_no_row_without_the_udp_protocol() {
    for (protocol, deleted, kept_target) in [
        (Some("UDP"), true, false),
        (Some("TCP"), false, false),
        (Some(""), false, true),
        (Some("???"), false, true),
        (None, false, true),
    ] {
        let present = Arc::new(AtomicBool::new(false));
        let p_c = present.clone();
        let mut control: HashMap<String, SoapHandler> = HashMap::new();
        control.insert(
            "/ctl/IPConn".to_owned(),
            Arc::new(move |action, body| match action {
                "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
                "AddAnyPortMapping" => {
                    p_c.store(true, Ordering::SeqCst);
                    (500, "oops".to_owned())
                }
                "GetSpecificPortMappingEntry" => {
                    let ext = parse_xml_u16(body, "NewExternalPort");
                    if ext == Some(ROUTER_PORT) && p_c.load(Ordering::SeqCst) {
                        let row = resp_specific_entry(41642, "192.168.1.20", "tailscale-portmap");
                        (200, row)
                    } else {
                        (500, resp_fault(714, "NoSuchEntryInArray"))
                    }
                }
                "GetGenericPortMappingEntry" => {
                    let index = parse_xml_u16(body, "NewPortMappingIndex").unwrap();
                    if index > 0 || !p_c.load(Ordering::SeqCst) {
                        return (500, resp_fault(713, "SpecifiedArrayIndexInvalid"));
                    }
                    let udp = "<NewProtocol>UDP</NewProtocol>";
                    let row = resp_generic_entry(
                        ROUTER_PORT,
                        "UDP",
                        41642,
                        "192.168.1.20",
                        "tailscale-portmap",
                    );
                    assert!(row.contains(udp));
                    let field = protocol.map(|p| format!("<NewProtocol>{p}</NewProtocol>"));
                    (200, row.replace(udp, &field.unwrap_or_default()))
                }
                "DeletePortMapping" => {
                    assert_eq!(parse_xml_u16(body, "NewExternalPort"), Some(ROUTER_PORT));
                    p_c.store(false, Ordering::SeqCst);
                    (200, RESP_DEL_OK.to_owned())
                }
                other => panic!("unexpected action {other}"),
            }),
        );
        let upnp_srv = FakeUpnpServer::start(
            WANIP2_ROOT_DESC.to_owned(),
            "uuid:v2-protocol::urn:schemas-upnp-org:device:InternetGatewayDevice:2".to_owned(),
            control,
        )
        .await;
        let pxp_router = FakeRouter::start(RouterOptions {
            pmp: false,
            pcp: false,
            ..RouterOptions::default()
        })
        .await
        .unwrap();
        let caps = TestCaps::new();
        caps.add(GW, pxp_router.endpoint());
        caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
        let clock = ManualClock::new();
        let (client, _rx) = Client::new(Config {
            lookup: ScriptedLookup::new(test_gw()),
            caps,
            clock: clock.clone(),
            protos: ProtoSet::BOTH,
            advertise_nonpublic_external: true,
            lifetime: NonZeroU32::new(7200).unwrap(),
        });
        client.set_upnp_enabled(true);
        client.set_local_port(41642).unwrap();
        let _ = client.tick().await;
        settle_client(&client).await;
        client.set_upnp_enabled(false);
        for _ in 0..4 {
            clock.advance(Duration::from_secs(12));
            let _ = client.cleanup().await;
        }

        assert_eq!(!present.load(Ordering::SeqCst), deleted, "{protocol:?}");
        assert_eq!(client.owned_rules() > 0, kept_target, "{protocol:?}");

        client.close(Duration::from_secs(1)).await;
        pxp_router.shutdown().await;
        upnp_srv.shutdown();
    }
}

/// Minor 6 (`rv11`): a lost V2 renewal where the router chose a different external port stays
/// distinct from the confirmed current target so both ports are deleted on `close()`.
#[tokio::test]
async fn v2_lost_renewal_on_different_port_is_cleaned_up() {
    let table: RuleTable = Arc::new(Mutex::new(Vec::new()));
    let lose = Arc::new(AtomicUsize::new(0));
    let choose = Arc::new(Mutex::new(None::<u16>));

    let t_c = table.clone();
    let l_c = lose.clone();
    let ch_c = choose.clone();

    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(move |action, body| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
            "AddAnyPortMapping" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                let p = ch_c.lock().unwrap().take().unwrap_or(ext);
                let mut t = t_c.lock().unwrap();
                t.retain(|x| x.0 != p);
                t.push((
                    p,
                    41642,
                    "192.168.1.20".to_owned(),
                    "tailscale-portmap".to_owned(),
                ));
                if l_c.load(Ordering::SeqCst) > 0 {
                    l_c.fetch_sub(1, Ordering::SeqCst);
                    return (500, "oops".to_owned());
                }
                (
                    200,
                    format!("<a><NewReservedPort>{p}</NewReservedPort></a>"),
                )
            }
            "GetSpecificPortMappingEntry" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                match t_c.lock().unwrap().iter().find(|x| x.0 == ext) {
                    Some(x) => (200, resp_specific_entry(x.1, &x.2, &x.3)),
                    None => (500, resp_fault(714, "NoSuchEntryInArray")),
                }
            }
            "GetGenericPortMappingEntry" => {
                let idx = parse_xml_u16(body, "NewPortMappingIndex").unwrap() as usize;
                match t_c.lock().unwrap().get(idx) {
                    Some(x) => (200, resp_generic_entry(x.0, "UDP", x.1, &x.2, &x.3)),
                    None => (500, resp_fault(713, "SpecifiedArrayIndexInvalid")),
                }
            }
            "DeletePortMapping" => {
                let ext = parse_xml_u16(body, "NewExternalPort").unwrap();
                t_c.lock().unwrap().retain(|x| x.0 != ext);
                (200, RESP_DEL_OK.to_owned())
            }
            other => panic!("unexpected action {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        WANIP2_ROOT_DESC.to_owned(),
        "uuid:rv11::urn:schemas-upnp-org:device:InternetGatewayDevice:2".to_owned(),
        control,
    )
    .await;
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();

    let caps = TestCaps::new();
    caps.add(GW, pxp_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let clock = ManualClock::new();
    let (client, _rx) = Client::new(Config {
        lookup: ScriptedLookup::new(test_gw()),
        caps,
        clock: clock.clone(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();

    let _ = client.tick().await;
    settle_client(&client).await;

    // Renewal gets `ROUTER_PORT` and loses its reply.
    *choose.lock().unwrap() = Some(ROUTER_PORT);
    lose.store(1, Ordering::SeqCst);
    clock.advance(Duration::from_secs(3700));
    let _ = client.tick().await;
    settle_client(&client).await;
    assert_eq!(table.lock().unwrap().len(), 2);

    client.close(Duration::from_secs(2)).await;
    assert!(
        table.lock().unwrap().is_empty(),
        "both current and lost V2 renewal ports must be deleted at close"
    );
    assert_eq!(client.owned_rules(), 0);

    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// Minor 2: a refused permanent retry (725 -> 0 -> 718) during renewal must not mark the
/// existing finite confirmed target as permanent.
#[tokio::test]
async fn refused_permanent_retry_does_not_mark_existing_finite_target_permanent() {
    let refuse_renew = Arc::new(AtomicBool::new(false));
    let refuse_c = refuse_renew.clone();

    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(move |action, body| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
            "AddPortMapping" => {
                if !refuse_c.load(Ordering::SeqCst) {
                    (200, RESP_ADD_OK.to_owned())
                } else if !body.contains("<NewLeaseDuration>0</NewLeaseDuration>") {
                    (500, resp_fault(725, "OnlyPermanentLeasesSupported"))
                } else {
                    (500, resp_fault(718, "ConflictInMappingEntry"))
                }
            }
            "DeletePortMapping" => (200, RESP_DEL_OK.to_owned()),
            other => panic!("unexpected action {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        TEST_ROOT_DESC.to_owned(),
        "uuid:min2::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
        control,
    )
    .await;
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();

    let caps = TestCaps::new();
    caps.add(GW, pxp_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let clock = ManualClock::new();
    let (client, rx) = Client::new(Config {
        lookup: ScriptedLookup::new(test_gw()),
        caps,
        clock: clock.clone(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();

    let _ = client.tick().await;
    settle_client(&client).await;
    assert!(rx.borrow().mapping.is_some());

    // Renewal triggers 725 -> lease 0 retry -> refused with 718.
    refuse_renew.store(true, Ordering::SeqCst);
    clock.advance(Duration::from_secs(3700));
    let _ = client.tick().await;
    settle_client(&client).await;

    assert!(
        !client.owned_snapshot()[0].is_permanent(),
        "refused permanent retry must not mark an existing finite target as permanent"
    );
    // Advance well past any finite lease bound: must expire and retire cleanly without a delete!
    clock.advance(Duration::from_secs(20 * 3600));
    assert!(client.expire_if_due());
    assert_eq!(client.owned_rules(), 0);

    client.close(Duration::from_secs(1)).await;
    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// Box 6: `set_upnp_enabled(false)` aborts an in-flight UPnP create (preventing it from
/// installing and cleaning up any rule it may have created) and withdraws + deletes an active
/// UPnP mapping without bumping `generation` (so in-flight NAT-PMP/PCP probes are preserved).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_upnp_enabled_false_aborts_inflight_and_cleans_up_active_mapping() {
    let (arrived_tx, arrived_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let arrived_tx = Mutex::new(Some(arrived_tx));
    let release_rx = Mutex::new(Some(release_rx));
    let deleted_ports: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
    let del_c = deleted_ports.clone();

    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(move |action, body| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.66")),
            "AddPortMapping" => {
                if let Some(tx) = arrived_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                    if let Some(rx) = release_rx.lock().unwrap().take() {
                        let _ = rx.recv_timeout(Duration::from_secs(2));
                    }
                }
                (200, RESP_ADD_OK.to_owned())
            }
            "GetSpecificPortMappingEntry" => (
                200,
                resp_specific_entry(41642, "192.168.1.20", "tailscale-portmap"),
            ),
            "DeletePortMapping" => {
                if let Some(p) = parse_xml_u16(body, "NewExternalPort") {
                    del_c.lock().unwrap().push(p);
                }
                (200, RESP_DEL_OK.to_owned())
            }
            other => panic!("unexpected action {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        TEST_ROOT_DESC.to_owned(),
        "uuid:disable-inflight::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
        control,
    )
    .await;
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();

    let caps = TestCaps::new();
    caps.add(GW, pxp_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let clock = ManualClock::new();

    let (client, rx) = Client::new(Config {
        lookup: ScriptedLookup::new(test_gw()),
        caps,
        clock: clock.clone(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();

    let _ = client.tick().await;
    arrived_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("AddPortMapping arrived at fake gateway");
    assert!(client.attempt_in_flight());

    let gen_before = rx.borrow().generation;
    client.set_upnp_enabled(false);
    let _ = release_tx.send(());

    wait_for("in-flight UPnP attempt aborted", || {
        !client.attempt_in_flight()
    })
    .await;
    // Wait for either the background cleanup spawned by set_upnp_enabled(false) or an explicit
    // cleanup pass to finish deleting the orphaned rule.
    let dl = Instant::now() + Duration::from_secs(3);
    while client.owned_rules() > 0 {
        assert!(
            Instant::now() < dl,
            "timed out waiting for owned_rules == 0"
        );
        let _ = client.cleanup().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(client.owned_rules(), 0);
    assert_eq!(
        rx.borrow().generation,
        gen_before,
        "disabling UPnP must not bump generation and discard in-flight NAT-PMP/PCP probes"
    );
    assert!(
        rx.borrow().mapping.is_none(),
        "in-flight UPnP mapping must not install after set_upnp_enabled(false)"
    );
    assert_ne!(rx.borrow().facets.upnp, Some(true));
    assert_eq!(deleted_ports.lock().unwrap().len(), 1);

    clock.advance(Duration::from_secs(10));
    client.set_upnp_enabled(true);
    let _ = client.tick().await;
    wait_for("active UPnP mapping", || rx.borrow().mapping.is_some()).await;
    let active_port = rx.borrow().mapping.unwrap().external.port();

    client.set_upnp_enabled(false);
    assert!(
        rx.borrow().mapping.is_none(),
        "active UPnP mapping must be withdrawn immediately on set_upnp_enabled(false)"
    );
    wait_for("active UPnP mapping deleted", || client.owned_rules() == 0).await;
    assert_eq!(deleted_ports.lock().unwrap().last(), Some(&active_port));

    client.close(Duration::from_secs(1)).await;
    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// Box 6 & Minor 7 (`rw7`): rapid `set_upnp_enabled(false)` -> `set_upnp_enabled(true)` while a
/// permanent UPnP create is hanging cleans up the aborted rule, re-maps cleanly, and leaves zero
/// rules after `close()`.
#[tokio::test]
async fn set_upnp_enabled_rapid_toggle_cleans_up_and_remaps() {
    let table: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
    let adds = Arc::new(AtomicUsize::new(0));
    let first_perm = Arc::new(AtomicBool::new(true));

    let t_c = table.clone();
    let a_c = adds.clone();
    let f_c = first_perm.clone();

    let mut control: HashMap<String, SoapHandler> = HashMap::new();
    control.insert(
        "/ctl/IPConn".to_owned(),
        Arc::new(move |action, body| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.55")),
            "AddPortMapping" if !body.contains("<NewLeaseDuration>0</NewLeaseDuration>") => {
                a_c.fetch_add(1, Ordering::SeqCst);
                (500, resp_fault(725, "OnlyPermanentLeasesSupported"))
            }
            "AddPortMapping" => {
                a_c.fetch_add(1, Ordering::SeqCst);
                let p = parse_xml_u16(body, "NewExternalPort").unwrap();
                t_c.lock().unwrap().push(p);
                if f_c.swap(false, Ordering::SeqCst) {
                    (1, String::new())
                } else {
                    (200, RESP_ADD_OK.to_owned())
                }
            }
            "GetSpecificPortMappingEntry" => {
                let p = parse_xml_u16(body, "NewExternalPort").unwrap();
                if t_c.lock().unwrap().contains(&p) {
                    (
                        200,
                        resp_specific_entry(41642, "192.168.1.20", "tailscale-portmap"),
                    )
                } else {
                    (500, resp_fault(714, "NoSuchEntryInArray"))
                }
            }
            "DeletePortMapping" => {
                let p = parse_xml_u16(body, "NewExternalPort").unwrap();
                t_c.lock().unwrap().retain(|x| *x != p);
                (200, RESP_DEL_OK.to_owned())
            }
            other => panic!("unexpected action {other}"),
        }),
    );

    let upnp_srv = FakeUpnpServer::start(
        TEST_ROOT_DESC.to_owned(),
        "uuid:rw7::urn:schemas-upnp-org:device:InternetGatewayDevice:1".to_owned(),
        control,
    )
    .await;
    let pxp_router = FakeRouter::start(RouterOptions {
        pmp: false,
        pcp: false,
        ..RouterOptions::default()
    })
    .await
    .unwrap();

    let caps = TestCaps::new();
    caps.add(GW, pxp_router.endpoint());
    caps.set_upnp_ssdp(GW, Some(upnp_srv.ssdp_addr));
    let clock = ManualClock::new();
    let (client, rx) = Client::new(Config {
        lookup: ScriptedLookup::new(test_gw()),
        caps,
        clock: clock.clone(),
        protos: ProtoSet::BOTH,
        advertise_nonpublic_external: true,
        lifetime: NonZeroU32::new(7200).unwrap(),
    });
    client.set_upnp_enabled(true);
    client.set_local_port(41642).unwrap();

    let _ = client.tick().await;
    wait_for("permanent AddPortMapping in flight", || {
        adds.load(Ordering::SeqCst) == 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    client.set_upnp_enabled(false);
    client.set_upnp_enabled(true);

    for _ in 0..4 {
        clock.advance(Duration::from_secs(20));
        let _ = client.tick().await;
        settle_client(&client).await;
    }
    assert!(
        rx.borrow().mapping.is_some(),
        "must re-map cleanly after rapid disable/re-enable toggle"
    );
    assert_eq!(table.lock().unwrap().len(), 1);
    assert_eq!(client.owned_rules(), 1);

    client.close(Duration::from_secs(1)).await;
    assert!(table.lock().unwrap().is_empty());
    assert_eq!(client.owned_rules(), 0);

    pxp_router.shutdown().await;
    upnp_srv.shutdown();
}

/// Run the one-shot probe over UPnP only, against a WANIPConnection:1 service with `answer`.
async fn run_upnp_probe(hold: Duration, answer: SoapHandler) -> (i32, String) {
    run_upnp_probe_on(hold, vec![answer]).await
}

/// [`run_upnp_probe`] against one device per answer, discovered in that order.
async fn run_upnp_probe_on(hold: Duration, answers: Vec<SoapHandler>) -> (i32, String) {
    let opts = ProbeOptions {
        hold,
        ..ProbeOptions::default()
    };
    run_upnp_probe_with(opts, answers).await
}

async fn run_upnp_probe_with(opts: ProbeOptions, answers: Vec<SoapHandler>) -> (i32, String) {
    // Discovery sorts by USN, descending.
    let usn = |n| {
        let id = 9 - n;
        format!("uuid:probe{id}::urn:schemas-upnp-org:device:InternetGatewayDevice:1")
    };
    let mut servers = Vec::new();
    for (n, answer) in answers.into_iter().enumerate() {
        let control = HashMap::from([("/ctl/IPConn".to_owned(), answer)]);
        servers.push(FakeUpnpServer::start(TEST_ROOT_DESC.to_owned(), usn(n), control).await);
    }
    let ssdp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let ssdp_addr = ssdp.local_addr().unwrap();
    let replies: Vec<String> = servers
        .iter()
        .enumerate()
        .map(|(n, server)| {
            format!(
                "HTTP/1.1 200 OK\r\n\
                 ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
                 USN: {}\r\n\
                 Location: http://127.0.0.1:{}/rootDesc.xml\r\n\r\n",
                usn(n),
                server.http_port
            )
        })
        .collect();
    let answering = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        let mut answered = false;
        while let Ok((_, src)) = ssdp.recv_from(&mut buf).await {
            if !std::mem::replace(&mut answered, true) {
                for reply in &replies {
                    ssdp.send_to(reply.as_bytes(), src).await.unwrap();
                }
            }
        }
    });
    let router = FakeRouter::start(RouterOptions::default()).await.unwrap();
    let gateway = Gateway {
        self_ip: Ipv4Addr::LOCALHOST,
        ..test_gw()
    };
    let cap = TestCap::new(gateway, &router, PolicyHandle::new(true));
    cap.set_upnp_ssdp(Some(ssdp_addr));
    let opts = ProbeOptions {
        protos: ProtoSet {
            pmp: false,
            pcp: false,
        },
        upnp: true,
        ..opts
    };
    let mut out = Vec::new();
    let code = run_with(&opts, &*cap, "discovered", std::future::pending(), &mut out).await;
    // Only UPnP was asked for, so nothing went to the NAT-PMP/PCP port.
    assert!(router.requests().is_empty());
    router.shutdown().await;
    answering.abort();
    for server in servers {
        server.shutdown();
    }
    (code, String::from_utf8(out).unwrap())
}

/// A router that answers late leaves less of the lease than the hold needs, and the probe says so.
#[tokio::test]
async fn probe_reports_a_upnp_lease_that_ended_during_the_hold() {
    for (delay, want) in [(0, 0), (1500, 1)] {
        let answer: SoapHandler = Arc::new(move |action, _| match action {
            "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.42")),
            "AddPortMapping" => {
                std::thread::sleep(Duration::from_millis(delay));
                (200, RESP_ADD_OK.to_owned())
            }
            "DeletePortMapping" => (200, RESP_DEL_OK.to_owned()),
            other => panic!("unexpected action {other}"),
        });
        let opts = ProbeOptions {
            lifetime: 2,
            hold: Duration::from_secs(1),
            ..ProbeOptions::default()
        };
        let (code, out) = run_upnp_probe_with(opts, vec![answer]).await;
        assert_eq!(code, want, "{out}");
        let expired = out.contains("hold proto=upnp result=expired lease=2\n");
        assert_eq!(expired, want != 0, "{out}");
        assert!(
            out.contains("delete proto=upnp sent=ok reply=ok\n"),
            "{out}"
        );
    }
}

/// The one-shot probe maps its test port over UPnP, holds it and deletes that same rule.
#[tokio::test]
async fn probe_maps_holds_and_deletes_over_upnp() {
    type Call = (String, Option<u16>);
    let calls: Arc<Mutex<Vec<Call>>> = Arc::default();
    let seen = calls.clone();
    let (code, out) = run_upnp_probe(
        Duration::from_millis(100),
        Arc::new(move |action, body| {
            seen.lock()
                .unwrap()
                .push((action.to_owned(), parse_xml_u16(body, "NewExternalPort")));
            match action {
                "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.42")),
                // Only a permanent rule is accepted, and the output says so.
                "AddPortMapping" if !body.contains("<NewLeaseDuration>0</NewLeaseDuration>") => {
                    (500, resp_fault(725, "OnlyPermanentLeasesSupported"))
                }
                "AddPortMapping" => (200, RESP_ADD_OK.to_owned()),
                "DeletePortMapping" => (200, RESP_DEL_OK.to_owned()),
                other => panic!("unexpected action {other}"),
            }
        }),
    )
    .await;
    assert_eq!(code, 0, "{out}");
    let calls = calls.lock().unwrap().clone();
    let (_, port) = calls[2].clone();
    let port = port.unwrap();
    assert_eq!(
        calls[1..],
        [
            ("AddPortMapping".to_owned(), Some(port)),
            ("AddPortMapping".to_owned(), Some(port)),
            ("DeletePortMapping".to_owned(), Some(port)),
        ]
    );
    for want in [
        " upnp=true ".to_owned(),
        format!("result=ok external=198.51.100.42:{port} lease=permanent "),
        "hold proto=upnp ".to_owned(),
        "delete proto=upnp sent=ok reply=ok\n".to_owned(),
        "done exit=0 mapped_and_deleted=1/1\n".to_owned(),
    ] {
        assert!(out.contains(&want), "{want:?} missing in:\n{out}");
    }
}

/// When the answer to the create is lost, the probe deletes the rule only if it is ours.
#[tokio::test]
async fn probe_cleans_up_after_a_lost_upnp_answer() {
    for (owner, ours) in [("127.0.0.1", true), ("192.168.1.99", false)] {
        let created: Arc<Mutex<(Option<u16>, u16)>> = Arc::default();
        let deleted: Arc<Mutex<Vec<Option<u16>>>> = Arc::default();
        let (create, delete) = (created.clone(), deleted.clone());
        let (code, out) = run_upnp_probe(
            Duration::ZERO,
            Arc::new(move |action, body| match action {
                "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.42")),
                "AddPortMapping" => {
                    *create.lock().unwrap() = (
                        parse_xml_u16(body, "NewExternalPort"),
                        parse_xml_u16(body, "NewInternalPort").unwrap(),
                    );
                    (0, String::new())
                }
                "GetSpecificPortMappingEntry" => {
                    let (_, internal) = *create.lock().unwrap();
                    (
                        200,
                        resp_specific_entry(internal, owner, "tailscale-portmap"),
                    )
                }
                "DeletePortMapping" => {
                    delete
                        .lock()
                        .unwrap()
                        .push(parse_xml_u16(body, "NewExternalPort"));
                    (200, RESP_DEL_OK.to_owned())
                }
                other => panic!("unexpected action {other}"),
            }),
        )
        .await;
        assert_eq!(code, 1, "{out}");
        assert!(
            out.contains("map proto=upnp ") && out.contains("result=error"),
            "{out}"
        );
        assert!(
            out.contains(&format!(
                "unconfirmed=true recheck=false found={ours} sent=ok reply=ok\n"
            )),
            "{out}"
        );
        let expected = if ours {
            vec![created.lock().unwrap().0]
        } else {
            vec![]
        };
        assert_eq!(*deleted.lock().unwrap(), expected, "{out}");
    }
}

/// A router that accepts only permanent rules and loses the answer to the create. `lookup` answers
/// each question about the rule, given the test port and how many came before.
fn loses_a_permanent_create(
    lookup: impl Fn(u16, usize) -> (u16, String) + Send + Sync + 'static,
    deletes: Arc<Mutex<usize>>,
) -> SoapHandler {
    let internal = Mutex::new(0);
    let asked = Mutex::new(0);
    Arc::new(move |action, body| match action {
        "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.42")),
        "AddPortMapping" if !body.contains("<NewLeaseDuration>0</NewLeaseDuration>") => {
            (500, resp_fault(725, "OnlyPermanentLeasesSupported"))
        }
        "AddPortMapping" => {
            *internal.lock().unwrap() = parse_xml_u16(body, "NewInternalPort").unwrap();
            (0, String::new())
        }
        "GetSpecificPortMappingEntry" => {
            let mut asked = asked.lock().unwrap();
            *asked += 1;
            lookup(*internal.lock().unwrap(), *asked - 1)
        }
        "DeletePortMapping" => {
            *deletes.lock().unwrap() += 1;
            (200, RESP_DEL_OK.to_owned())
        }
        other => panic!("unexpected action {other}"),
    })
}

/// A rule that one device may have kept is a failure, and is named, although the next device mapped
/// and deleted the port.
#[tokio::test]
async fn probe_fails_when_a_upnp_cleanup_is_unresolved() {
    let silent = loses_a_permanent_create(|_, _| (0, String::new()), Arc::default());
    let works: SoapHandler = Arc::new(|action, _| match action {
        "GetExternalIPAddress" => (200, resp_ext_ip("198.51.100.43")),
        "AddPortMapping" => (200, RESP_ADD_OK.to_owned()),
        "DeletePortMapping" => (200, RESP_DEL_OK.to_owned()),
        other => panic!("unexpected action {other}"),
    });
    let (code, out) = run_upnp_probe_on(Duration::ZERO, vec![silent, works]).await;
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("result=ok external=198.51.100.43:"), "{out}");
    assert!(
        out.contains("delete proto=upnp sent=ok reply=ok\n"),
        "{out}"
    );
    let unresolved: Vec<_> = out.lines().filter(|l| l.starts_with("cleanup ")).collect();
    assert_eq!(unresolved.len(), 1, "{out}");
    assert!(unresolved[0].starts_with("cleanup proto=upnp result=unresolved external_port="));
    assert!(unresolved[0].ends_with(" lease=permanent"), "{out}");
}

/// A rule the router installs after the first clean-up is found and deleted by the second.
#[tokio::test]
async fn probe_deletes_a_upnp_rule_that_is_installed_late() {
    let deletes = Arc::new(Mutex::new(0));
    let late = loses_a_permanent_create(
        |internal, before| match before {
            0 => (500, resp_fault(714, "NoSuchEntryInArray")),
            _ => (
                200,
                resp_specific_entry(internal, "127.0.0.1", "tailscale-portmap"),
            ),
        },
        deletes.clone(),
    );
    let (_, out) = run_upnp_probe(Duration::ZERO, late).await;
    assert_eq!(*deletes.lock().unwrap(), 1, "{out}");
    for (recheck, found) in [(false, false), (true, true)] {
        let line = format!("unconfirmed=true recheck={recheck} found={found} sent=ok reply=ok\n");
        assert!(out.contains(&line), "{line} missing in:\n{out}");
    }
    assert!(!out.contains("unresolved"), "{out}");
}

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
    upnp::{self, LocationUrl},
};

type SoapHandler = Arc<dyn Fn(&str, &str) -> (u16, String) + Send + Sync>;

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

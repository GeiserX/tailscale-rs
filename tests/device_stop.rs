//! A stopped device keeps no caller waiting.

use std::{future::Future, pin::Pin, time::Duration};

use tailscale::{Config, Device, ServiceMode};

type Call<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + 'a>>;

/// The calls that wait while the first registration is pending, by name.
fn calls(device: &Device) -> Vec<(&'static str, Call<'_>)> {
    macro_rules! call {
        ($name:literal, $call:expr) => {
            (
                $name,
                Box::pin(async move { $call.await.map(drop).map_err(|e| e.to_string()) }) as Call,
            )
        };
    }
    let ip = "100.64.0.7".parse().unwrap();
    let service = ServiceMode::Tcp { port: 80 };
    vec![
        call!("ipv4_addr", device.ipv4_addr()),
        call!("self_node", device.self_node()),
        call!("peer_by_name", device.peer_by_name("peer")),
        call!("whois", device.whois((ip, 80).into())),
        call!("direct_path", device.direct_path(ip)),
        call!(
            "ping_disco",
            device.ping_disco(ip, Duration::from_secs(3600))
        ),
        call!("tcp_connect", device.tcp_connect((ip, 80).into())),
        call!("wait_until_running", device.wait_until_running(None)),
        call!("listen_service", device.listen_service("svc:web", service)),
        call!("set_dns", device.set_dns("a.example", "1")),
        call!("fetch_id_token", device.fetch_id_token("audience")),
        call!(
            "taildrop_await_waiting_files",
            device.taildrop_await_waiting_files()
        ),
    ]
}

/// The names of the calls that do not end with an error in time.
async fn waiting(calls: Vec<(&'static str, Call<'_>)>) -> Vec<&'static str> {
    let mut waiting = Vec::new();
    for (name, call) in calls {
        let end = tokio::time::timeout(Duration::from_secs(2), call).await;
        if !matches!(end, Ok(Err(_))) {
            waiting.push(name);
        }
    }
    waiting
}

#[test]
fn a_stop_ends_every_waiting_call() {
    // SAFETY: this is the only test of this program, and no other thread runs yet.
    unsafe {
        std::env::set_var("TS_RS_EXPERIMENT", "this_is_unstable_software");
        std::env::set_var("TS_DISABLE_PORTMAPPER", "1");
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        // Control accepts the connection and never answers.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let files = std::env::temp_dir().join(format!("ts-rs-device-stop-{}", std::process::id()));
        let config = Config {
            control_server_url: format!("http://{}", silent.local_addr().unwrap())
                .parse()
                .unwrap(),
            disable_port_mapper: true,
            taildrop_dir: Some(files.clone()),
            ..Default::default()
        };
        let device = Device::new(&config, None).await.unwrap();

        let mut pending = calls(&device);
        for (name, call) in &mut pending {
            let end = tokio::time::timeout(Duration::ZERO, call).await;
            assert!(end.is_err(), "{name} waits");
        }
        device.stop();
        let waited = waiting(pending).await;
        assert!(device.stopped(Some(Duration::from_secs(10))).await);
        let later = waiting(calls(&device)).await;
        drop(device);
        std::fs::remove_dir_all(&files).ok();

        let none: [&str; 0] = [];
        assert_eq!(waited, none, "waited when the device stopped");
        assert_eq!(later, none, "called after the stop");
    });
}

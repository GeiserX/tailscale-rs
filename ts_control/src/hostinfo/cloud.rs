//! The cloud that a Linux host runs in (`Hostinfo.Cloud`, Go `util/cloudenv/cloudenv.go`).

use std::sync::OnceLock;

/// What the firmware says about the cloud.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Firmware {
    Cloud(&'static str),
    /// An old machine of Google, or Hyper-V, which Azure and others use. Only the metadata server
    /// of the cloud can tell.
    AskMetadata,
    Unknown,
}

/// The answer of the metadata server, empty for none. It stays for the life of the process.
static METADATA: OnceLock<&'static str> = OnceLock::new();

/// The cloud, as far as it is known without a request.
pub(super) fn known() -> &'static str {
    match firmware() {
        Firmware::Cloud(name) => name,
        Firmware::AskMetadata => METADATA.get().copied().unwrap_or_default(),
        Firmware::Unknown => "",
    }
}

fn firmware() -> Firmware {
    if !cfg!(target_os = "linux") {
        return Firmware::Unknown;
    }
    let read =
        |name| std::fs::read_to_string(format!("/sys/class/dmi/id/{name}")).unwrap_or_default();
    classify(
        read("bios_vendor").trim(),
        read("sys_vendor").trim(),
        read("product_name").trim(),
    )
}

fn classify(bios_vendor: &str, sys_vendor: &str, product: &str) -> Firmware {
    match (bios_vendor, sys_vendor, product) {
        (bios, ..) if bios == "Amazon EC2" || bios.ends_with(".amazon") => Firmware::Cloud("aws"),
        (_, "DigitalOcean", _) => Firmware::Cloud("digitalocean"),
        (_, "Hetzner", _) => Firmware::Cloud("hetzner"),
        (.., "Google Compute Engine") => Firmware::Cloud("gcp"),
        (.., "Google" | "Virtual Machine") | ("Microsoft Corporation", ..) => Firmware::AskMetadata,
        _ => Firmware::Unknown,
    }
}

/// Ask the metadata server once, if the firmware leaves the question open.
#[cfg(feature = "async_tokio")]
pub(super) async fn probe() {
    /// The same address in every cloud. It is link-local, so the request does not leave the cloud.
    const METADATA_SERVER: &str = "http://169.254.169.254/";

    // The runners of our tests are such machines, and a test must not depend on that.
    if cfg!(any(test, feature = "test-util"))
        || METADATA.get().is_some()
        || firmware() != Firmware::AskMetadata
    {
        return;
    }
    let Ok(server) = METADATA_SERVER.parse() else {
        return;
    };
    METADATA.set(metadata::ask(&server).await).ok();
}

#[cfg(feature = "async_tokio")]
mod metadata {
    use core::time::Duration;

    use ts_http_util::{
        BytesBody, Client, HeaderName, HeaderValue, Http1, Method, Request, ResponseExt, http1,
    };
    use url::Url;

    /// For all requests together, as in Go.
    const LIMIT: Duration = Duration::from_secs(2);

    /// Azure answers with about 3 kB.
    const MAX_ANSWER: usize = 64 * 1024;

    /// The cloud whose metadata server `server` is. Empty for any other, or if none answers.
    pub(super) async fn ask(server: &Url) -> &'static str {
        let answer = tokio::time::timeout(LIMIT, identify(server)).await;
        answer.ok().flatten().unwrap_or_default()
    }

    async fn identify(server: &Url) -> Option<&'static str> {
        // Only AWS answers this one well, but the others say who they are when they refuse it. AWS
        // counts any other request without a token as a fault of the machine.
        let request = request(
            server,
            Method::PUT,
            "/latest/api/token",
            ("x-aws-ec2-metadata-token-ttl-seconds", "5"),
        )?;
        let refusal = connect(server).await?.send(request).await.ok()?;
        let header = |name| refusal.headers().get(name)?.to_str().ok();
        if header("metadata-flavor") == Some("Google") {
            return Some("gcp");
        }
        match header("server")? {
            "EC2ws" => Some("aws"),
            server_name if server_name.starts_with("Microsoft") => azure(server).await,
            _ => None,
        }
    }

    /// Whether the Microsoft server is the one of Azure.
    async fn azure(server: &Url) -> Option<&'static str> {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Compute {
            #[serde(default)]
            az_environment: String,
        }

        let request = request(
            server,
            Method::GET,
            "/metadata/instance/compute?api-version=2021-02-01",
            ("metadata", "true"),
        )?;
        // The connection must live until the whole answer is there.
        let client = connect(server).await?;
        let answer = client.send(request).await.ok()?;
        let answer = answer.collect_bytes_limited(MAX_ANSWER).await.ok()?;
        let compute: Compute = serde_json::from_slice(&answer).ok()?;
        compute
            .az_environment
            .starts_with("Azure")
            .then_some("azure")
    }

    /// Dials by itself, since a machine without such a server is no error to log.
    async fn connect(server: &Url) -> Option<Http1<BytesBody>> {
        let port = server.port_or_known_default()?;
        let conn = ts_netns::connect_tcp_host(server.host_str()?, port).await;
        http1::connect(conn.ok()?).await.ok()
    }

    fn request(
        server: &Url,
        method: Method,
        path: &'static str,
        (name, value): (&'static str, &'static str),
    ) -> Option<Request<BytesBody>> {
        let (host_name, host) = ts_http_util::host_header(server)?;
        Request::builder()
            .method(method)
            .uri(path)
            .header(host_name, host)
            .header(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            )
            .body(BytesBody::default())
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_firmware_names_most_clouds() {
        use Firmware::{AskMetadata, Cloud, Unknown};
        for (bios, system, product, expected) in [
            ("Amazon EC2", "", "", Cloud("aws")),
            ("4.11.amazon", "", "", Cloud("aws")),
            ("", "DigitalOcean", "", Cloud("digitalocean")),
            ("", "Hetzner", "", Cloud("hetzner")),
            ("", "", "Google Compute Engine", Cloud("gcp")),
            ("Google", "Google", "Google", AskMetadata),
            ("", "", "Virtual Machine", AskMetadata),
            ("Microsoft Corporation", "", "", AskMetadata),
            ("American Megatrends", "ASUS", "Desktop", Unknown),
            ("", "", "", Unknown),
        ] {
            assert_eq!(classify(bios, system, product), expected);
        }
    }

    #[cfg(feature = "async_tokio")]
    mod metadata {
        use std::sync::{Arc, Mutex};

        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        use super::super::metadata::ask;

        /// Ask a server that gives these answers in turn, one for each connection. Returns the cloud
        /// and the requests.
        async fn ask_server(answers: &[&str]) -> (&'static str, Vec<String>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server = format!("http://{}/", listener.local_addr().unwrap());
            let requests = Arc::new(Mutex::new(vec![]));
            let seen = requests.clone();
            let answers: Vec<String> = answers.iter().map(|&answer| answer.into()).collect();
            let serve = tokio::spawn(async move {
                for answer in answers {
                    let (mut conn, _) = listener.accept().await.unwrap();
                    let mut request = vec![];
                    while !request.ends_with(b"\r\n\r\n") {
                        request.push(conn.read_u8().await.unwrap());
                    }
                    let request = String::from_utf8(request).unwrap().to_lowercase();
                    seen.lock().unwrap().push(request);
                    conn.write_all(answer.as_bytes()).await.unwrap();
                }
            });
            let cloud = ask(&server.parse().unwrap()).await;
            serve.abort();
            let requests = requests.lock().unwrap().clone();
            (cloud, requests)
        }

        const IIS: &str =
            "HTTP/1.1 405 Not Allowed\r\nServer: Microsoft-IIS/10.0\r\nContent-Length: 0\r\n\r\n";

        #[tokio::test]
        async fn a_metadata_server_names_its_cloud_in_a_header() {
            let google =
                "HTTP/1.1 404 Not Found\r\nMetadata-Flavor: Google\r\nContent-Length: 0\r\n\r\n";
            let (cloud, requests) = ask_server(&[google]).await;
            assert_eq!(cloud, "gcp");
            assert!(requests[0].starts_with("put /latest/api/token http/1.1\r\n"));
            assert!(requests[0].contains("\r\nx-aws-ec2-metadata-token-ttl-seconds: 5\r\n"));

            let amazon = "HTTP/1.1 200 OK\r\nServer: EC2ws\r\nContent-Length: 5\r\n\r\ntoken";
            assert_eq!(ask_server(&[amazon]).await.0, "aws");
            let other = "HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n";
            assert_eq!(ask_server(&[other]).await.0, "");
        }

        #[tokio::test]
        async fn azure_is_told_apart_from_another_hyper_v() {
            for (compute, expected) in [
                (r#"{"azEnvironment":"AzurePublicCloud"}"#, "azure"),
                (r#"{"azEnvironment":""}"#, ""),
                ("{}", ""),
                ("no JSON", ""),
            ] {
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{compute}",
                    compute.len()
                );
                let (cloud, requests) = ask_server(&[IIS, &answer]).await;
                assert_eq!(cloud, expected, "{compute}");
                assert!(
                    requests[1]
                        .starts_with("get /metadata/instance/compute?api-version=2021-02-01 ")
                );
                assert!(requests[1].contains("\r\nmetadata: true\r\n"));
            }
        }

        #[tokio::test]
        async fn a_host_without_a_metadata_server_is_in_no_known_cloud() {
            assert_eq!(ask_server(&[]).await.0, "");
        }
    }
}

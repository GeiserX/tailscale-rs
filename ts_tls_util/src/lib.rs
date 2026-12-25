#![doc = include_str!("../README.md")]

use std::sync::{Arc, OnceLock};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        self, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
        client::{
            WebPkiServerVerifier,
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        },
        crypto::{
            CryptoProvider,
            ring::{default_provider, kx_group::SECP384R1},
        },
        pki_types::{CertificateDer, UnixTime},
        version::TLS13,
    },
};
pub use tokio_rustls::{client::TlsStream, rustls::pki_types::ServerName};
use url::Url;

#[cfg(feature = "insecure")]
mod insecure;

#[cfg(feature = "insecure")]
pub use insecure::connect_insecure;

mod pinned;
mod pq;

pub use pinned::connect_pinned;

/// Env var naming a PEM file of additional trust-anchor certificate(s) to try
/// after the system certificate store and before the baked-in webpki roots.
const EXTRA_CA_PEM_VAR: &str = "TS_RS_EXTRA_CA_PEM";

/// Root certificate stores checked in Go's `net/tlsdial/tlsdial.go:166-226` order:
/// 1. OS / system certificate store (`rustls-native-certs`),
/// 2. optional extra roots from `TS_RS_EXTRA_CA_PEM`,
/// 3. baked-in Mozilla/webpki roots.
struct RootStores {
    system: Option<Arc<RootCertStore>>,
    extra: Option<Arc<RootCertStore>>,
    baked: Arc<RootCertStore>,
}

impl RootStores {
    fn load() -> Self {
        let system = {
            let result = rustls_native_certs::load_native_certs();
            for error in &result.errors {
                tracing::warn!(%error, "error loading system root certificates");
            }
            let mut store = RootCertStore::empty();
            let (added, ignored) = store.add_parsable_certificates(result.certs);
            tracing::debug!(added, ignored, "loaded system root certificates");
            (!store.is_empty()).then(|| Arc::new(store))
        };

        let extra =
            std::env::var(EXTRA_CA_PEM_VAR)
                .ok()
                .and_then(|path| match load_pem_certs(&path) {
                    Ok(certs) => {
                        let mut store = RootCertStore::empty();
                        let (added, ignored) = store.add_parsable_certificates(certs);
                        tracing::info!(
                            %path, added, ignored,
                            "loaded extra control-plane CA cert(s) into root store"
                        );
                        (!store.is_empty()).then(|| Arc::new(store))
                    }
                    Err(e) => {
                        tracing::error!(error = %e, %path, "failed to load {EXTRA_CA_PEM_VAR}");
                        None
                    }
                });

        let baked = Arc::new(RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.into(),
        });

        Self {
            system,
            extra,
            baked,
        }
    }

    fn verifier(
        &self,
        provider: Arc<CryptoProvider>,
    ) -> Result<Arc<LayeredCertVerifier>, rustls::Error> {
        let mut verifiers: Vec<Arc<dyn ServerCertVerifier>> = Vec::with_capacity(3);
        for roots in [&self.system, &self.extra]
            .into_iter()
            .flatten()
            .chain(std::iter::once(&self.baked))
        {
            let v = WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone())
                .build()
                .map_err(|e| rustls::Error::General(format!("root verifier setup failed: {e}")))?;
            verifiers.push(v);
        }
        Ok(Arc::new(LayeredCertVerifier { verifiers }))
    }
}

static ROOT_STORES: OnceLock<RootStores> = OnceLock::new();

/// Initialize `cell` on Tokio's blocking pool so the first TLS dial does not block an async
/// worker thread, while keeping the in-flight load alive if the first caller is cancelled.
async fn get_or_init_blocking<T: Send + Sync + 'static>(
    cell: &'static OnceLock<T>,
    init: impl FnOnce() -> T + Send + 'static,
) -> std::io::Result<&'static T> {
    if let Some(val) = cell.get() {
        return Ok(val);
    }
    tokio::task::spawn_blocking(move || cell.get_or_init(init))
        .await
        .map_err(|e| std::io::Error::other(format!("loading root certificates: {e}")))
}

async fn root_stores() -> std::io::Result<&'static RootStores> {
    get_or_init_blocking(&ROOT_STORES, RootStores::load).await
}

/// Verifies server certificates against a sequence of root stores in order
/// (system roots, then extra roots, then baked-in roots), matching Go's
/// `net/tlsdial/tlsdial.go:166-226`.
#[derive(Debug)]
struct LayeredCertVerifier {
    verifiers: Vec<Arc<dyn ServerCertVerifier>>,
}

impl ServerCertVerifier for LayeredCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut first_err = None;
        for verifier in &self.verifiers {
            match verifier.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ) {
                Ok(verified) => return Ok(verified),
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        Err(first_err.unwrap_or_else(|| {
            rustls::Error::General("no root certificate stores configured".into())
        }))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifiers[0].verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifiers[0].verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifiers[0].supported_verify_schemes()
    }
}

/// Wraps a [`ServerCertVerifier`] to validate the server certificate against `cert_name`
/// while sending a different SNI in the ClientHello (Go `net/tlsdial/tlsdial.go:242`,
/// `SetConfigExpectedCert`).
#[derive(Debug)]
struct ExpectedCertNameVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    cert_name: ServerName<'static>,
}

impl ServerCertVerifier for ExpectedCertNameVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            &self.cert_name,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Read and PEM-decode all certificates from `path`.
fn load_pem_certs(
    path: &str,
) -> std::io::Result<Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>>> {
    let pem = std::fs::read(path)?;
    let mut reader = std::io::BufReader::new(&pem[..]);
    rustls_pemfile::certs(&mut reader).collect()
}

/// Establishes a TLS stream with a server over an existing connection.
///
/// See module-level documentation for information on root certificates.
pub async fn connect<Io>(server_name: ServerName<'_>, io: Io) -> std::io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    connect_alpn::<Io>(server_name, io, []).await
}

/// Establishes a TLS stream sending `sni_name` in the ClientHello SNI while verifying
/// the server certificate against `cert_name` (Go `net/tlsdial/tlsdial.go:242`,
/// `SetConfigExpectedCert`).
pub async fn connect_with_cert_name<Io>(
    sni_name: ServerName<'_>,
    cert_name: ServerName<'static>,
    io: Io,
) -> std::io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    if sni_name == cert_name {
        return connect(sni_name, io).await;
    }
    let provider = Arc::new(default_provider());
    let inner = root_stores()
        .await?
        .verifier(provider.clone())
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("rustls verifier setup failed: {e}"),
            )
        })?;
    let verifier = Arc::new(ExpectedCertNameVerifier { inner, cert_name });
    let rustls_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("rustls provider/protocol setup failed: {e}"),
            )
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(rustls_config))
        .connect(sni_name.to_owned(), io)
        .await
}

/// Establishes a TLS stream with a server over an existing connection, with an optional set of
/// ALPN protocols to negotiate.
///
/// See module-level documentation for information on root certificates.
pub async fn connect_alpn<Io>(
    server_name: ServerName<'_>,
    io: Io,
    alpn: impl IntoIterator<Item = Vec<u8>>,
) -> tokio::io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    // Pin the ring provider explicitly. `ClientConfig::builder()` auto-detects the
    // process-default provider and panics when feature unification enables both
    // ring and aws-lc-rs (e.g. another dependency pulls aws-lc-rs into the final
    // binary). Being explicit keeps this ring-only and panic-free.
    let provider = Arc::new(default_provider());
    let verifier = root_stores()
        .await?
        .verifier(provider.clone())
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("rustls verifier setup failed: {e}"),
            )
        })?;
    let mut rustls_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("rustls provider/protocol setup failed: {e}"),
            )
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    rustls_config
        .alpn_protocols
        .extend(alpn.into_iter().map(|x| x.to_owned()));

    let connector = TlsConnector::from(Arc::new(rustls_config));

    let stream = connector.connect(server_name.to_owned(), io).await?;

    Ok(stream)
}

/// [`connect_alpn`] over TLS 1.3 with only the post-quantum `X25519MLKEM768` and P-384 key exchanges.
/// The server picks one.
///
/// As in Go's `tlsModePQOrP384` (`control/controlhttp/client.go`), 256-bit curves are not offered on
/// their own, so this fails against a server that supports nothing else. The caller falls back to
/// [`connect_alpn`].
pub async fn connect_pq_or_p384<Io>(
    server_name: ServerName<'_>,
    io: Io,
    alpn: impl IntoIterator<Item = Vec<u8>>,
) -> std::io::Result<TlsStream<Io>>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    let provider = pq_or_p384_provider();
    let verifier = root_stores()
        .await?
        .verifier(provider.clone())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols.extend(alpn);
    TlsConnector::from(Arc::new(config))
        .connect(server_name.to_owned(), io)
        .await
}

fn pq_or_p384_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![pq::X25519MLKEM768, SECP384R1],
        ..default_provider()
    })
}

#[cfg(test)]
fn pq_or_p384_config(
    roots: Arc<RootCertStore>,
) -> Result<ClientConfig, tokio_rustls::rustls::Error> {
    Ok(ClientConfig::builder_with_provider(pq_or_p384_provider())
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// If possible, converts the host portion of the given [`Url`] to a [`ServerName`] for establishing
/// TLS streams.
pub fn server_name(url: &Url) -> Option<ServerName<'_>> {
    host_server_name(url.host_str()?)
}

/// The [`ServerName`] of a host as a URL has it. A URL puts an IPv6 address in brackets, which are
/// not part of the TLS name (Go `url.URL.Hostname`).
pub fn host_server_name(host: &str) -> Option<ServerName<'_>> {
    let address = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'));
    ServerName::try_from(address.unwrap_or(host)).ok()
}

#[cfg(test)]
mod tests {
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{
            NamedGroup, ServerConfig,
            crypto::{
                SupportedKxGroup,
                ring::kx_group::{SECP256R1, X25519},
            },
            pki_types::PrivateKeyDer,
        },
    };

    use super::*;

    /// The group a [`pq_or_p384_config`] client agrees on with a server that supports `groups`.
    async fn negotiate(
        groups: &[&'static dyn SupportedKxGroup],
    ) -> std::io::Result<Option<NamedGroup>> {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["control.example".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let provider = CryptoProvider {
            kx_groups: groups.to_vec(),
            ..default_provider()
        };
        let server = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let connector = TlsConnector::from(Arc::new(pq_or_p384_config(Arc::new(roots)).unwrap()));
        let name = ServerName::try_from("control.example").unwrap();
        let (client, _server) = tokio::join!(
            connector.connect(name, client_io),
            TlsAcceptor::from(Arc::new(server)).accept(server_io),
        );
        let client = client?;
        Ok(client
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|group| group.name()))
    }

    #[tokio::test]
    async fn strong_client_takes_pq_then_p384_and_never_a_256_bit_curve() {
        let pq = pq::X25519MLKEM768;
        for (server, want) in [
            (vec![pq], NamedGroup::X25519MLKEM768),
            (vec![X25519, SECP384R1, pq], NamedGroup::X25519MLKEM768),
            (vec![X25519, SECP256R1, SECP384R1], NamedGroup::secp384r1),
        ] {
            assert_eq!(negotiate(&server).await.unwrap(), Some(want), "{server:?}");
        }
        assert!(negotiate(&[X25519, SECP256R1]).await.is_err());
    }

    #[tokio::test]
    async fn system_store_ca_is_trusted_without_extra_ca_env() {
        const CHILD_ENV: &str = "TS_TLS_UTIL_TEST_SYSTEM_STORE_CHILD";
        const CERT_ENV: &str = "TS_TLS_UTIL_TEST_SERVER_CERT";
        const KEY_ENV: &str = "TS_TLS_UTIL_TEST_SERVER_KEY";

        if std::env::var_os(CHILD_ENV).is_some() {
            let cert_pem = std::fs::read(std::env::var(CERT_ENV).unwrap()).unwrap();
            let key_pem = std::fs::read(std::env::var(KEY_ENV).unwrap()).unwrap();
            let certs: Vec<_> = rustls_pemfile::certs(&mut &cert_pem[..])
                .collect::<Result<_, _>>()
                .unwrap();
            let key = rustls_pemfile::private_key(&mut &key_pem[..])
                .unwrap()
                .unwrap();
            let server = ServerConfig::builder_with_provider(Arc::new(default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap();

            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let name = ServerName::try_from("control.example").unwrap();
            let (client, server_res) = tokio::join!(
                connect(name, client_io),
                TlsAcceptor::from(Arc::new(server)).accept(server_io),
            );
            client.expect("server signed by system store CA must be trusted");
            server_res.expect("server handshake must succeed");
            return;
        }

        // Generate a test CA and leaf cert signed by it, put the CA in SSL_CERT_FILE,
        // and run this test in a child process with TS_RS_EXTRA_CA_PEM unset.
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_params =
            rcgen::CertificateParams::new(vec!["control.example".to_string()]).unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let dir =
            std::env::temp_dir().join(format!("ts_tls_util_sys_ca_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_path = dir.join("ca.pem");
        let cert_path = dir.join("leaf.pem");
        let key_path = dir.join("leaf.key");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        std::fs::write(&cert_path, leaf_cert.pem()).unwrap();
        std::fs::write(&key_path, leaf_key.serialize_pem()).unwrap();

        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::system_store_ca_is_trusted_without_extra_ca_env",
                "--nocapture",
            ])
            .env(CHILD_ENV, "1")
            .env("SSL_CERT_FILE", &ca_path)
            .env(CERT_ENV, &cert_path)
            .env(KEY_ENV, &key_path)
            .env_remove(EXTRA_CA_PEM_VAR)
            .output()
            .unwrap();

        drop(std::fs::remove_dir_all(&dir));
        assert!(
            out.status.success(),
            "child test failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }

    #[test]
    fn layered_verifier_checks_system_then_extra_then_baked() {
        let make_ca_and_leaf = |dns: &str| {
            let ca_key = rcgen::KeyPair::generate().unwrap();
            let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
            ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();

            let leaf_key = rcgen::KeyPair::generate().unwrap();
            let leaf_params = rcgen::CertificateParams::new(vec![dns.to_string()]).unwrap();
            let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

            let mut store = RootCertStore::empty();
            store.add(ca_cert.der().clone()).unwrap();
            (Arc::new(store), leaf_cert)
        };

        let (sys_store, sys_leaf) = make_ca_and_leaf("sys.example");
        let (extra_store, extra_leaf) = make_ca_and_leaf("extra.example");
        let (baked_store, baked_leaf) = make_ca_and_leaf("baked.example");
        let (_untrusted_store, untrusted_leaf) = make_ca_and_leaf("untrusted.example");

        let stores = RootStores {
            system: Some(sys_store),
            extra: Some(extra_store),
            baked: baked_store,
        };
        let verifier = stores.verifier(Arc::new(default_provider())).unwrap();
        let now = UnixTime::now();

        for (leaf, host) in [
            (&sys_leaf, "sys.example"),
            (&extra_leaf, "extra.example"),
            (&baked_leaf, "baked.example"),
        ] {
            let res = verifier.verify_server_cert(
                leaf.der(),
                &[],
                &ServerName::try_from(host).unwrap(),
                &[],
                now,
            );
            assert!(res.is_ok(), "cert for {host} should verify: {res:?}");
        }

        let res = verifier.verify_server_cert(
            untrusted_leaf.der(),
            &[],
            &ServerName::try_from("untrusted.example").unwrap(),
            &[],
            now,
        );
        assert!(res.is_err(), "untrusted cert must be rejected");
    }

    #[tokio::test]
    async fn cancelled_callers_trigger_only_one_blocking_load() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static TEST_CELL: OnceLock<usize> = OnceLock::new();
        static LOADS: AtomicUsize = AtomicUsize::new(0);

        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();

        let first = tokio::spawn(async move {
            get_or_init_blocking(&TEST_CELL, move || {
                LOADS.fetch_add(1, Ordering::SeqCst);
                let _ = started_tx.send(());
                let _ = release_rx.recv();
                42
            })
            .await
        });

        // Wait until the blocking load is in progress, then cancel the first caller
        // and also start + cancel a second caller while the load is still running.
        tokio::task::spawn_blocking(move || started_rx.recv().unwrap())
            .await
            .unwrap();
        first.abort();
        drop(first.await);

        let second = tokio::spawn(async move {
            get_or_init_blocking(&TEST_CELL, || {
                LOADS.fetch_add(1, Ordering::SeqCst);
                99
            })
            .await
        });
        tokio::task::yield_now().await;
        second.abort();
        drop(second.await);

        // Release the original load; a subsequent caller must see its result with 1 total load.
        release_tx.send(()).unwrap();
        let got = get_or_init_blocking(&TEST_CELL, || {
            LOADS.fetch_add(1, Ordering::SeqCst);
            100
        })
        .await
        .unwrap();

        assert_eq!(*got, 42);
        assert_eq!(LOADS.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn expected_cert_name_verifier_sends_sni_and_checks_cert_name() {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_params =
            rcgen::CertificateParams::new(vec!["cert.derp.example".to_string()]).unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let server_cfg = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_cert.der().clone()],
                PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap(),
            )
            .unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        let provider = Arc::new(default_provider());
        let base_verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .unwrap();

        // Matching CertName with distinct SNI succeeds and server observes HostName as SNI.
        let verifier = Arc::new(ExpectedCertNameVerifier {
            inner: base_verifier.clone(),
            cert_name: ServerName::try_from("cert.derp.example")
                .unwrap()
                .to_owned(),
        });
        let client_cfg = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let sni = ServerName::try_from("front.derp.example")
            .unwrap()
            .to_owned();
        let (client_res, server_res) = tokio::join!(
            TlsConnector::from(Arc::new(client_cfg)).connect(sni, client_io),
            TlsAcceptor::from(Arc::new(server_cfg.clone())).accept(server_io),
        );
        client_res.expect("handshake must succeed when cert matches CertName");
        let server_stream = server_res.expect("server accept must succeed");
        assert_eq!(
            server_stream.get_ref().1.server_name(),
            Some("front.derp.example")
        );

        // Wrong CertName is rejected even when SNI matches the cert.
        let wrong_verifier = Arc::new(ExpectedCertNameVerifier {
            inner: base_verifier,
            cert_name: ServerName::try_from("other.derp.example")
                .unwrap()
                .to_owned(),
        });
        let wrong_client_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(wrong_verifier)
            .with_no_client_auth();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let sni = ServerName::try_from("cert.derp.example")
            .unwrap()
            .to_owned();
        let (client_res, _server_res) = tokio::join!(
            TlsConnector::from(Arc::new(wrong_client_cfg)).connect(sni, client_io),
            TlsAcceptor::from(Arc::new(server_cfg)).accept(server_io),
        );
        assert!(
            client_res.is_err(),
            "cert not matching expected CertName must fail"
        );
    }
}

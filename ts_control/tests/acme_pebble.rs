//! Live-CA integration test for the RFC 8555 ACME (DNS-01) engine in
//! [`ts_control::acme`]. It proves the fork's hand-rolled, ring-only ACME engine
//! issues a *real* certificate end-to-end against a real ACME server
//! ([Pebble](https://github.com/letsencrypt/pebble)) — directory fetch,
//! `newAccount`, `newOrder`, dns-01 challenge publish, finalize, and chain
//! download — not just that it compiles.
//!
//! # How to run
//!
//! Bring up Pebble + challtestsrv, export the printed vars, then run the test:
//!
//! ```text
//! ./scripts/pebble-up.sh
//!
//! export TS_RS_TEST_PEBBLE=1
//! export TS_RS_ACME_DIRECTORY="https://localhost:14000/dir"
//! export TS_RS_EXTRA_CA_PEM="$PWD/scripts/.pebble/pebble-root.pem"
//! export TS_RS_CHALLTESTSRV_URL="http://localhost:8055"
//!
//! TS_RS_EXPERIMENT=this_is_unstable_software \
//!   cargo test -p geiserx_ts_control --features acme --test acme_pebble -- --nocapture
//!
//! ./scripts/pebble-down.sh
//! ```
//!
//! Pebble can take over the valid authorization of an earlier order. With `PEBBLE_AUTHZREUSE=100` or
//! `PEBBLE_AUTHZREUSE=0` set for both `pebble-up.sh` and the test, it always or never does, and the test
//! checks that this path ran.
//!
//! Without `TS_RS_TEST_PEBBLE` (and the CA/directory env) the test is a no-op
//! early-return, so it stays green in CI where no ACME server is running.
//!
//! `TS_RS_EXTRA_CA_PEM` MUST be set before the first TLS connection in the
//! process: `ts_tls_util` reads it once into a `LazyLock` root store. The test
//! sets it from env (or programmatically) at the very top, before any
//! `issue_certificate` call.
//!
//! # RFC-compliance gaps this test surfaced (now fixed)
//!
//! Bringing this up against Pebble exposed three RFC bugs that have since been
//! fixed in the shared HTTP stack (`ts_http_util`, used by the engine — not in
//! this test's scope) so the engine now completes issuance end-to-end:
//!
//! 1. **Absolute-form request target.** The h1 client wrote the request line in
//!    absolute-form (`POST https://host/path HTTP/1.1`) instead of origin-form
//!    (`POST /path HTTP/1.1`). A compliant ACME server compares the JWS `url`
//!    header against `scheme + Host + RequestURI`; the doubled URL made every
//!    signed POST fail with `malformed: JWS header parameter 'url' incorrect`.
//!    Fixed: the client now sends origin-form path+query.
//! 2. **Missing `User-Agent`.** RFC 8555 §6.1 requires one; Pebble >= v2.10.0
//!    (and Boulder / Let's Encrypt) 400 requests that omit it. Fixed: the client
//!    now sends a `User-Agent`.
//! 3. **Host header dropped the non-default port.** The `Host` header omitted a
//!    non-443 port, so Pebble advertised unreachable `:443` resource URLs. Fixed
//!    in `ts_http_util::host_header`.
//!
//! # DNS-01 publishing gotcha this test must handle (in this test's scope)
//!
//! challtestsrv keys its TXT challenge store by the RAW host string with NO FQDN
//! normalization (unlike its A/AAAA/CNAME records), while Pebble's DNS query name
//! always arrives fully-qualified WITH a trailing dot. The publisher must POST
//! the record name WITH a trailing dot or the lookup misses and Pebble reports
//! "No TXT records found" despite a 200 from /set-txt. See
//! `ChalltestsrvPublisher::post_set_txt` for the full root-cause note.

#![cfg(feature = "acme")]

use std::{
    io::{Read, Write},
    net::TcpStream,
    path::Path,
    pin::Pin,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use serde_json::{Value, json};
use ts_control::{
    CertCache, CertError, PublishTxt,
    acme::{AcmeAccountKey, IssuedCert, issue_certificate, renew_certificate, renewal_info},
    cert_renewal_id, certified_key_from_pem,
};

/// challtestsrv management API URL (its `POST /set-txt` publishes the dns-01 TXT
/// that Pebble then resolves). Overridable via `TS_RS_CHALLTESTSRV_URL`.
const DEFAULT_CHALLTESTSRV_URL: &str = "http://localhost:8055";

/// Default Pebble ACME directory (overridable via `TS_RS_ACME_DIRECTORY`).
const DEFAULT_DIRECTORY_URL: &str = "https://localhost:14000/dir";

/// A [`PublishTxt`] that publishes the dns-01 TXT record into `pebble-challtestsrv`
/// via its management HTTP API (`POST {mgmt}/set-txt`, body `{"host","value"}`),
/// so Pebble's resolver (pointed at challtestsrv) can answer the challenge query.
///
/// Hand-rolled plain-HTTP POST over `std::net::TcpStream` (the mgmt API is HTTP,
/// not HTTPS) to keep the dependency graph clean — this repo is ring-only and
/// avoids pulling a second HTTP/TLS client into the test.
struct ChalltestsrvPublisher {
    /// `host:port` of the challtestsrv management API (parsed from its URL).
    authority: String,
    /// How many records the engine published.
    published: AtomicUsize,
}

impl ChalltestsrvPublisher {
    /// Build from the mgmt base URL (e.g. `http://localhost:8055`), extracting
    /// the `host:port` authority for the raw TCP POST.
    fn new(mgmt_url: &str) -> Self {
        let authority = mgmt_url
            .trim_end_matches('/')
            .strip_prefix("http://")
            .unwrap_or(mgmt_url)
            .to_string();
        Self {
            authority,
            published: AtomicUsize::new(0),
        }
    }

    /// Blocking, zero-dep HTTP/1.1 `POST /set-txt` to challtestsrv. Returns the
    /// status line so the caller can assert a 2xx.
    fn post_set_txt(authority: &str, record_name: &str, value: &str) -> Result<String, String> {
        // CRITICAL host-key normalization (root cause of the historical "No TXT
        // records found" validation failure):
        //
        // Unlike A/AAAA/CNAME records — which challtestsrv FQDN-normalizes on both
        // store AND lookup (`dns.Fqdn(host)` in mockdns.go) — its TXT challenge
        // store does NOT. `AddDNSOneChallenge`/`GetDNSOneChallenge`
        // (challtestsrv@v1.3.2 dnsone.go) key the in-memory `dnsOne` map by the
        // RAW host string, with no normalization on either side.
        //
        // On the DNS *query* side, the question name (`q.Name`) always arrives in
        // fully-qualified form WITH a trailing dot (e.g.
        // `_acme-challenge.host.example.com.`) — that is what `txtAnswers` looks
        // up. So if we POST the record WITHOUT a trailing dot, challtestsrv stores
        // it under `...com` while Pebble queries `...com.`, the map lookup misses,
        // and Pebble reports "No TXT records found" even though /set-txt returned
        // 200 and logged "Added DNS-01 TXT challenge". Appending the trailing dot
        // here makes the stored key match the FQDN-form query name exactly.
        let record_name = if record_name.ends_with('.') {
            record_name.to_string()
        } else {
            format!("{record_name}.")
        };
        // JSON body: challtestsrv decodes `host` + `value` (Go default lowercase
        // keys).
        let body = format!(
            "{{\"host\":\"{}\",\"value\":\"{}\"}}",
            json_escape(&record_name),
            json_escape(value)
        );
        let request = format!(
            "POST /set-txt HTTP/1.1\r\n\
             Host: {host}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {len}\r\n\
             Connection: close\r\n\
             \r\n\
             {body}",
            host = authority,
            len = body.len(),
            body = body,
        );

        let mut stream = TcpStream::connect(authority)
            .map_err(|e| format!("connect {authority} failed: {e}"))?;
        stream
            .write_all(request.as_bytes())
            .map_err(|e| format!("write set-txt failed: {e}"))?;
        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .map_err(|e| format!("read set-txt response failed: {e}"))?;

        let status_line = response.lines().next().unwrap_or("").to_string();
        if !status_line.contains(" 200") {
            return Err(format!(
                "challtestsrv /set-txt did not return 200: status={status_line:?} full={response:?}"
            ));
        }
        Ok(status_line)
    }
}

impl PublishTxt for ChalltestsrvPublisher {
    fn publish_txt(
        &self,
        name: &str,
        value: &str,
    ) -> Pin<Box<dyn core::future::Future<Output = Result<(), CertError>> + Send + '_>> {
        // The mgmt POST is blocking std I/O; run it on the blocking pool so we
        // never stall the tokio reactor that drives the ACME HTTP round-trips.
        let name = name.to_string();
        let value = value.to_string();
        let authority = self.authority.clone();
        self.published.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || Self::post_set_txt(&authority, &name, &value))
                .await
                .map_err(|e| CertError::Acme(format!("publish_txt join error: {e}")))?
                .map_err(CertError::Acme)?;
            Ok(())
        })
    }

    /// challtestsrv serves a record as soon as it has it.
    fn settle(&self) -> Pin<Box<dyn core::future::Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }
}

/// Minimal JSON string escaping for the two values we emit (dns name + base64url
/// TXT). Neither contains control chars; we only need `"` and `\` escaped.
fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Truthy env check: set + not `0`/`false`/empty.
fn env_truthy(key: &str) -> bool {
    matches!(
        std::env::var(key).ok().as_deref(),
        Some(v) if !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false")
    )
}

// Pebble issues for any name by default, so these are stable DNS names.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pebble_issues_a_real_certificate() {
    issue_from_pebble("test-host.example.com").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pebble_issues_a_wildcard_certificate() {
    issue_from_pebble("*.wildcard-host.example.com").await;
}

/// Renewals use one account, whose key is in the certificate folder.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pebble_renews_with_the_stored_account() {
    renew_from_pebble("renewed-host.example.com", "second-host.example.com", 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pebble_renews_a_wildcard_with_the_stored_account() {
    renew_from_pebble("*.renewed-wild.example.com", "*.second-wild.example.com", 2).await;
}

/// The ACME directory of Pebble and a publisher for its resolver. `None` if Pebble is not set up.
fn pebble() -> Option<(url::Url, ChalltestsrvPublisher)> {
    // --- Runtime guard: no-op unless explicitly enabled with a CA + directory ---
    if !env_truthy("TS_RS_TEST_PEBBLE") {
        eprintln!(
            "skipping pebble integration test: set TS_RS_TEST_PEBBLE=1 (and run \
             scripts/pebble-up.sh) to enable"
        );
        return None;
    }
    let ca_pem = std::env::var("TS_RS_EXTRA_CA_PEM").unwrap_or_default();
    if ca_pem.is_empty() {
        eprintln!(
            "skipping pebble integration test: TS_RS_EXTRA_CA_PEM unset (point it at \
             scripts/.pebble/pebble-root.pem)"
        );
        return None;
    }
    // ts_tls_util reads TS_RS_EXTRA_CA_PEM once into a LazyLock root store, so it
    // must already be set before the first TLS connect. It is read from env here
    // and re-asserted so the failure mode (untrusted Pebble CA) is obvious.
    assert!(
        std::path::Path::new(&ca_pem).is_file(),
        "TS_RS_EXTRA_CA_PEM={ca_pem} does not point at a readable file; run \
         scripts/pebble-up.sh first"
    );

    let directory =
        std::env::var("TS_RS_ACME_DIRECTORY").unwrap_or_else(|_| DEFAULT_DIRECTORY_URL.to_string());
    let directory_url = url::Url::parse(&directory)
        .unwrap_or_else(|e| panic!("invalid TS_RS_ACME_DIRECTORY {directory:?}: {e}"));

    let challtestsrv_url = std::env::var("TS_RS_CHALLTESTSRV_URL")
        .unwrap_or_else(|_| DEFAULT_CHALLTESTSRV_URL.to_string());
    let publisher = ChalltestsrvPublisher::new(&challtestsrv_url);

    // Fail fast with a clear message if challtestsrv's mgmt API is unreachable.
    ChalltestsrvPublisher::post_set_txt(
        &publisher.authority,
        "_acme-challenge.preflight.example.com",
        "preflight-probe",
    )
    .unwrap_or_else(|e| {
        panic!(
            "challtestsrv mgmt API at {challtestsrv_url} unreachable (run \
             scripts/pebble-up.sh): {e}"
        )
    });
    Some((directory_url, publisher))
}

/// Order `name`, renew it three times and then order `second`, with the account key read back from the
/// folder for each order. The CA must see the first two renewals as such.
/// `records` is the number of TXT records for one of these names.
async fn renew_from_pebble(name: &str, second: &str, records: usize) {
    let Some((directory, publisher)) = pebble() else {
        return;
    };
    let dir = std::env::temp_dir().join(format!("ts-pebble-{records}-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    let id = |issued: &IssuedCert| cert_renewal_id(&issued.certified.cert[0]).unwrap();
    let order = async |name: &str, old: Option<&IssuedCert>| {
        // A new cache each time, as after a restart.
        let account = CertCache::new().with_dir(&dir).account_key().await.unwrap();
        let before = publisher.published.load(Ordering::SeqCst);
        let replaces = old.map(id);
        let issued = renew_certificate(name, replaces.as_deref(), &directory, &account, &publisher)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        check_issued(name, &issued);
        (issued, publisher.published.load(Ordering::SeqCst) - before)
    };

    let (first, published) = order(name, None).await;
    assert_eq!(published, records, "the first order proves the name");
    let account = Account::of(&dir, &directory);
    assert_eq!(account.orders().len(), 1);

    let info = renewal_info(&directory, &id(&first)).await.unwrap();
    let info = info.expect("Pebble has renewal information");
    assert!(info.start < info.end, "{info:?}");

    let (renewed, published) = order(name, Some(&first)).await;
    let leaf = |issued: &IssuedCert| issued.certified.cert[0].clone();
    assert_ne!(leaf(&renewed), leaf(&first), "a new certificate");
    assert_ne!(renewed.key_pem, first.key_pem, "with a new key");
    let reuse = std::env::var("PEBBLE_AUTHZREUSE").unwrap_or_default();
    match reuse.as_str() {
        "100" => assert_eq!(published, 0, "every authorization is reused"),
        "0" => assert_eq!(published, records, "no authorization is reused"),
        _ => assert!(published <= records),
    }

    order(name, Some(&renewed)).await;
    // This one is replaced already, so the CA refuses to replace it, and the order goes on without it.
    order(name, Some(&first)).await;
    let (_, published_second) = order(second, None).await;
    assert_eq!(published_second, records, "the account is new to this name");

    let after = Account::of(&dir, &directory);
    assert_eq!(after.kid, account.kid);
    let orders = after.orders();
    assert_eq!(orders.len(), 5, "all orders are of one account");
    let mut replaced: Vec<_> = orders
        .iter()
        .map(|url| after.post(url.as_str().unwrap(), "").1["replaces"].clone())
        .filter(|id| !id.is_null())
        .collect();
    replaced.sort_by_key(Value::to_string);
    let mut want = [json!(id(&first)), json!(id(&renewed))];
    want.sort_by_key(Value::to_string);
    assert_eq!(replaced, want, "the orders that replace a certificate");
    eprintln!(
        "PASS: 5 orders of one account; reuse {reuse:?}: the renewal of {name} published {published} \
         of {records} records"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// What the CA itself says about the account whose key is in a folder. It has its own small client, so that
/// it does not depend on the engine.
struct Account {
    key: EcdsaKeyPair,
    new_nonce: String,
    kid: String,
    orders: String,
}

impl Account {
    /// Look the account up. `onlyReturnExisting` never makes a new one (RFC 8555 section 7.3.1).
    fn of(dir: &Path, directory: &url::Url) -> Self {
        let pem = std::fs::read(dir.join("acme-account.key.pem")).unwrap();
        let der = rustls_pemfile::private_key(&mut pem.as_slice())
            .unwrap()
            .unwrap();
        let rng = ring::rand::SystemRandom::new();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der.secret_der(), &rng);
        let urls: Value = serde_json::from_str(&curl(&[directory.as_str()])).unwrap();
        let url = |name: &str| urls[name].as_str().unwrap().to_owned();
        let mut account = Self {
            key: key.unwrap(),
            new_nonce: url("newNonce"),
            kid: String::new(),
            orders: String::new(),
        };
        let look_up = json!({"onlyReturnExisting": true}).to_string();
        let (head, body) = account.post(&url("newAccount"), &look_up);
        assert!(
            head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/2 200"),
            "{head}"
        );
        account.kid = header(&head, "location").unwrap();
        account.orders = body["orders"].as_str().unwrap().to_owned();
        account
    }

    /// The URLs of its orders. Pebble gives them in pages.
    fn orders(&self) -> Vec<Value> {
        let mut orders = Vec::new();
        let mut page = Some(self.orders.clone());
        while let Some(url) = page {
            let (head, body) = self.post(&url, "");
            orders.extend(body["orders"].as_array().unwrap().clone());
            page = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .filter(|(name, _)| name.eq_ignore_ascii_case("link"))
                .filter(|(_, link)| link.contains("rel=\"next\""))
                .find_map(|(_, link)| Some(link.split_once('<')?.1.split_once('>')?.0.to_owned()));
        }
        orders
    }

    fn post(&self, url: &str, payload: &str) -> (String, Value) {
        let b64 = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        for _ in 0..100 {
            let nonce = header(&curl(&["-I", &self.new_nonce]), "replay-nonce").unwrap();
            let mut protected = json!({"alg": "ES256", "nonce": nonce, "url": url});
            if self.kid.is_empty() {
                let (x, y) = self.key.public_key().as_ref()[1..].split_at(32);
                protected["jwk"] = json!({"kty": "EC", "crv": "P-256", "x": b64(x), "y": b64(y)});
            } else {
                protected["kid"] = json!(self.kid);
            }
            let (protected, payload) = (
                b64(protected.to_string().as_bytes()),
                b64(payload.as_bytes()),
            );
            let rng = ring::rand::SystemRandom::new();
            let signature = self
                .key
                .sign(&rng, format!("{protected}.{payload}").as_bytes());
            let signature = b64(signature.unwrap().as_ref());
            let jws = json!({"protected": protected, "payload": payload, "signature": signature});
            let kind = "Content-Type: application/jose+json";
            let answer = curl(&["-i", "-H", kind, "-d", &jws.to_string(), url]);
            let (head, body) = answer.split_once("\r\n\r\n").unwrap();
            let body: Value = serde_json::from_str(body).unwrap();
            // Pebble refuses some good nonces on purpose.
            if body["type"] != "urn:ietf:params:acme:error:badNonce" {
                return (head.to_owned(), body);
            }
        }
        panic!("Pebble took no nonce")
    }
}

fn curl(args: &[&str]) -> String {
    let ca = std::env::var("TS_RS_EXTRA_CA_PEM").unwrap();
    let out = Command::new("curl")
        .args(["-sS", "--max-time", "10", "--cacert", &ca])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn header(head: &str, name: &str) -> Option<String> {
    let mut lines = head.lines().filter_map(|line| line.split_once(':'));
    let (_, value) = lines.find(|(n, _)| n.eq_ignore_ascii_case(name))?;
    Some(value.trim().to_owned())
}

/// Issue a certificate for `name` from Pebble and check it. Does nothing if Pebble is not set up.
async fn issue_from_pebble(name: &str) {
    let Some((directory_url, publisher)) = pebble() else {
        return;
    };

    // --- Account key (generate + PKCS#8 round-trip, the documented usage) ---
    let (_account_key, der) =
        AcmeAccountKey::generate().expect("generating ACME account key failed");
    let account_key =
        AcmeAccountKey::from_pkcs8(&der).expect("reloading ACME account key from PKCS#8 failed");

    // --- The whole integration: real RFC 8555 issuance against Pebble ---
    // `issue_certificate` returns an `IssuedCert`: the ready-to-serve `CertifiedKey` PLUS the raw
    // chain + leaf-key PEMs (the `Device::cert_pair` / `tnet cert` path) from the SAME issuance.
    let issued = issue_certificate(name, &directory_url, &account_key, &publisher)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "issue_certificate({name}) against Pebble at {directory_url} FAILED: {e}\n\
                 (directory reachable + CA trusted? account/order/challenge/finalize step?)"
            )
        });
    check_issued(name, &issued);
}

/// Check that `issued` is a certificate chain with its key.
fn check_issued(name: &str, issued: &IssuedCert) {
    let certified = &issued.certified;

    // --- Assert we got a usable, non-empty cert chain ---
    assert!(
        !certified.cert.is_empty(),
        "issued CertifiedKey has an EMPTY certificate chain"
    );
    // Pebble returns leaf + at least one intermediate.
    eprintln!(
        "PASS: Pebble issued a certificate for {name}: chain has {} cert(s), \
         leaf DER {} bytes",
        certified.cert.len(),
        certified.cert[0].as_ref().len()
    );
    // The leaf DER must be a plausible X.509 (non-trivial size, SEQUENCE tag).
    assert!(
        certified.cert[0].as_ref().len() > 200,
        "leaf certificate DER suspiciously small: {} bytes",
        certified.cert[0].as_ref().len()
    );
    assert_eq!(
        certified.cert[0].as_ref()[0],
        0x30,
        "leaf certificate DER does not start with an ASN.1 SEQUENCE tag (0x30)"
    );

    // --- Assert the PEM pair (the `Device::cert_pair` surface) is well-formed and matched ---
    // The chain PEM parses to at least one certificate.
    let chain_certs: Vec<_> = rustls_pemfile::certs(&mut issued.cert_chain_pem.as_bytes())
        .collect::<Result<_, _>>()
        .expect("cert_chain_pem must parse as PEM certificates");
    assert!(
        !chain_certs.is_empty(),
        "cert_chain_pem parsed to ZERO certificates"
    );
    // The leaf-key PEM parses as a private key (the no-key-export-needed invariant: the PEM is
    // already in hand). NOTE: never print `issued.key_pem` — it is private key material.
    let parsed_key = rustls_pemfile::private_key(&mut issued.key_pem.as_bytes())
        .expect("key_pem must parse as PEM")
        .expect("key_pem must contain a private key");
    assert!(
        !parsed_key.secret_der().is_empty(),
        "parsed leaf private key DER is empty"
    );
    // The pair MUST match: `certified_key_from_pem` rebuilds a `CertifiedKey` from these exact PEMs
    // and runs `keys_match()` internally, so a mismatch fails here (reuses the production verifier —
    // never weakened). This is the same check `IssuedCert::certified` already passed.
    certified_key_from_pem(issued.cert_chain_pem.as_bytes(), issued.key_pem.as_bytes())
        .expect("the returned cert_chain_pem + key_pem must form a matched CertifiedKey");
    eprintln!("PASS: cert_pair PEMs are well-formed and the key matches the leaf");
}

//! The certificates and the ACME account key of a node on disk, so that a restart does not order a
//! new certificate. Go `certFileStore` (`feature/acme/certstore.go:118-186`).
//!
//! Each name has one file, `<name>.pem`, with the private key and then the chain. Go writes a `.key` and
//! a `.crt` one after the other, and a crash between the two leaves a pair that does not match. A
//! wildcard `*.<name>` is in `wildcard_.<name>.pem`, and the account key is in
//! `acme-account.key.pem`, both as in Go.
//!
//! No text of a file is ever in an error or in the log.

use std::{
    collections::BTreeMap,
    io::{self, Read as _},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Weak},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use tokio_rustls::rustls::{
    client::verify_server_name,
    pki_types::{PrivateKeyDer, ServerName},
    server::ParsedCertificate,
};
use zeroize::Zeroizing;

use crate::{
    acme::AcmeAccountKey,
    cert::{CertError, certified_key_from_pem},
    cert_cache::{CertBundle, DomainGuard, parse_cert_validity},
    private_file,
};

/// The file of the ACME account key. Go `acmePEMName` (`feature/acme/certstore.go:127`).
const ACCOUNT_KEY_FILE: &str = "acme-account.key.pem";

/// The largest file that is read. A key with its chain is a few KiB.
const MAX_FILE: u64 = 1024 * 1024;

/// What the store has for a name.
#[derive(Debug)]
pub(crate) enum Stored {
    /// No file.
    Missing,
    /// A certificate that has not expired. It can be one that is not valid yet by the clock of this host.
    Usable(CertBundle),
    /// A file that is of no use, and why.
    Unusable(&'static str),
}

/// One folder of certificates. All nodes of this process with the same folder share one.
#[derive(Debug)]
pub(crate) struct CertStore {
    dir: PathBuf,
    /// One order at a time for a name, also for two nodes of this process.
    pub(crate) domain_locks: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Held while the account key is read or made, so that two first orders make one.
    account: Arc<tokio::sync::Mutex<()>>,
}

impl CertStore {
    /// The store in `dir`. Nothing is read or created yet.
    pub(crate) fn open(dir: &Path) -> Arc<Self> {
        static STORES: Mutex<BTreeMap<PathBuf, Weak<CertStore>>> = Mutex::new(BTreeMap::new());

        // Fixed now, so that a later change of the working directory does not move it.
        let dir: PathBuf = std::path::absolute(dir)
            .unwrap_or_else(|_| dir.to_owned())
            .components()
            .collect();
        let mut stores = STORES.lock().unwrap_or_else(|e| e.into_inner());
        stores.retain(|_, store| store.strong_count() > 0);
        if let Some(store) = stores.get(&dir).and_then(Weak::upgrade) {
            return store;
        }
        let store = Arc::new(Self {
            dir: dir.clone(),
            domain_locks: Mutex::default(),
            account: Arc::default(),
        });
        stores.insert(dir, Arc::downgrade(&store));
        store
    }

    /// The certificate of `domain`, judged at `now`. An error means that the file is there and cannot be
    /// used safely, or that `domain` cannot be the name of a file.
    pub(crate) async fn load(&self, domain: &str, now: DateTime<Utc>) -> Result<Stored, CertError> {
        let path = self.path(domain)?;
        let Some(text) = blocking(move || read(&path)).await? else {
            return Ok(Stored::Missing);
        };
        Ok(judge(domain, &text, now))
    }

    /// Replace the certificate of `domain`. The old file stays until the new one is complete. The write goes on
    /// if the caller stops waiting, and it holds `guard`, the lock of the domain, until it ends.
    pub(crate) async fn save(
        &self,
        domain: &str,
        bundle: &CertBundle,
        guard: &DomainGuard,
    ) -> Result<(), CertError> {
        let path = self.path(domain)?;
        let text = Zeroizing::new(format!(
            "{}\n{}",
            bundle.key_pem.trim_end(),
            bundle.cert_chain_pem
        ));
        let guard = Arc::clone(guard);
        blocking(move || {
            let _guard = guard;
            write(&path, &text)
        })
        .await?;
        Ok(())
    }

    /// The account key of this folder, a new one if there is none or the file is damaged. A complete key that
    /// this node cannot use is an error. Its file stays, because it can be the only copy.
    pub(crate) async fn account_key(&self) -> Result<AcmeAccountKey, CertError> {
        let one = Arc::clone(&self.account).lock_owned().await;
        let path = self.dir.join(ACCOUNT_KEY_FILE);
        let from = path.clone();
        if let Some(text) = blocking(move || read(&from)).await? {
            match account_key_from_pem(&text) {
                StoredKey::Usable(key) => return Ok(*key),
                StoredKey::Other => {
                    return Err(CertError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "{}: the ACME account key is not a usable P-256 key; move the file away to \
                             make a new one",
                            path.display()
                        ),
                    )));
                }
                StoredKey::Damaged => tracing::warn!(
                    path = %path.display(),
                    "the stored ACME account key is damaged; making a new one"
                ),
            }
        }
        let (key, der) = AcmeAccountKey::generate()?;
        let text = account_key_to_pem(&Zeroizing::new(der));
        // Before the first request with it. Otherwise each start would make a new account. The write goes on
        // if the caller stops waiting, so it holds the lock.
        blocking(move || {
            let _one = one;
            write(&path, &text)
        })
        .await?;
        Ok(key)
    }

    fn path(&self, domain: &str) -> Result<PathBuf, CertError> {
        match file_name(domain) {
            Some(name) => Ok(self.dir.join(name)),
            None => Err(CertError::NotTailnetName(domain.to_owned())),
        }
    }
}

/// The file for `domain`, which is in lower case and has no dot at the end. `None` unless it is a plain DNS
/// name, or `*.` and one. As a label has only letters, digits and hyphens, no name leaves the folder, and
/// none is the file of a wildcard. The file of the account key is not for a name either.
fn file_name(domain: &str) -> Option<String> {
    let (prefix, name) = match domain.strip_prefix("*.") {
        Some(base) => ("wildcard_.", base),
        None => ("", domain),
    };
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let plain = name.len() <= 253 && name.contains('.') && name.split('.').all(label);
    let file = format!("{prefix}{name}.pem");
    (plain && file != ACCOUNT_KEY_FILE).then_some(file)
}

/// Judge the text of the file of `domain`.
fn judge(domain: &str, text: &str, now: DateTime<Utc>) -> Stored {
    // The errors below can quote the file, so none of them goes on.
    let Some(chain) = text.find("-----BEGIN CERTIFICATE-----") else {
        return Stored::Unusable("it has no certificate");
    };
    let (key_pem, cert_chain_pem) = text.split_at(chain);
    let Ok(certified) = certified_key_from_pem(cert_chain_pem.as_bytes(), key_pem.as_bytes())
    else {
        return Stored::Unusable("it is damaged, or the key does not match the certificate");
    };
    let leaf = &certified.cert[0];
    let (Ok(validity), Ok(parsed)) = (
        parse_cert_validity(leaf.as_ref()),
        ParsedCertificate::try_from(leaf),
    ) else {
        return Stored::Unusable("the certificate is damaged");
    };
    let covers = |name: String| {
        ServerName::try_from(name).is_ok_and(|name| verify_server_name(&parsed, &name).is_ok())
    };
    // A wildcard certificate also has the name itself (Go `certRequest`).
    let named = match domain.strip_prefix("*.") {
        Some(base) => covers(format!("any.{base}")) && covers(base.to_owned()),
        None => covers(domain.to_owned()),
    };
    if !named {
        return Stored::Unusable("the certificate is for another name");
    }
    // Nothing can say when to renew it.
    if validity.not_after <= validity.not_before {
        return Stored::Unusable("the certificate ends before it begins");
    }
    if validity.is_expired_at(now) {
        return Stored::Unusable("the certificate has expired");
    }
    Stored::Usable(CertBundle {
        certified: Arc::new(certified),
        cert_chain_pem: cert_chain_pem.to_owned(),
        key_pem: key_pem.to_owned(),
    })
}

/// What the file of the account key has.
enum StoredKey {
    Usable(Box<AcmeAccountKey>),
    /// A complete key that this node cannot use, for example an RSA key or an encrypted one.
    Other,
    /// No complete key.
    Damaged,
}

/// Judge the text of the file of the account key. Go writes it as SEC1.
fn account_key_from_pem(text: &str) -> StoredKey {
    let key = match rustls_pemfile::private_key(&mut text.as_bytes()) {
        Ok(Some(PrivateKeyDer::Pkcs8(der))) => AcmeAccountKey::from_pkcs8(der.secret_pkcs8_der()),
        Ok(Some(PrivateKeyDer::Sec1(der))) => AcmeAccountKey::from_sec1(der.secret_sec1_der()),
        Ok(Some(_)) => return StoredKey::Other,
        // The parser skips kinds that it does not know.
        _ => {
            let end = |l: &str| l.starts_with("-----END ") && l.ends_with("PRIVATE KEY-----");
            return if text.lines().any(|l| end(l.trim_end())) {
                StoredKey::Other
            } else {
                StoredKey::Damaged
            };
        }
    };
    // The error can quote the key.
    key.map_or(StoredKey::Other, |key| StoredKey::Usable(Box::new(key)))
}

fn account_key_to_pem(der: &[u8]) -> Zeroizing<String> {
    let base64 = Zeroizing::new(STANDARD.encode(der));
    let mut text = Zeroizing::new(String::with_capacity(base64.len() + 128));
    text.push_str("-----BEGIN PRIVATE KEY-----\n");
    for (i, c) in base64.chars().enumerate() {
        if i > 0 && i % 64 == 0 {
            text.push('\n');
        }
        text.push(c);
    }
    text.push_str("\n-----END PRIVATE KEY-----\n");
    text
}

/// The text of the file at `path`, or `None` if there is none. Text that is not UTF-8 or too long is read
/// as empty, so that the file counts as damaged.
fn read(path: &Path) -> io::Result<Option<Zeroizing<String>>> {
    let Some(file) = private_file::open_secret(path)? else {
        return Ok(None);
    };
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    let text = match std::str::from_utf8(&bytes) {
        Ok(text) if bytes.len() as u64 <= MAX_FILE => text,
        _ => "",
    };
    Ok(Some(Zeroizing::new(text.to_owned())))
}

fn write(path: &Path, text: &str) -> io::Result<()> {
    let written = private_file::create_dir_all(private_file::parent_dir(path))
        .and_then(|()| private_file::write_atomic(path, text.as_bytes()));
    written.map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))
}

/// Run `f` where it may wait for the disk.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| Err(io::Error::other(e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &str = "host.tail1234.ts.net";

    fn now() -> DateTime<Utc> {
        crate::CertClock::now(&crate::SystemClock)
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ts-cert-store-{name}-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        dir
    }

    /// The key and the certificate for `names`, valid from `from` to `to` (days from now).
    fn pem(names: &[&str], from: i64, to: i64) -> (String, String) {
        let names: Vec<_> = names.iter().map(|n| (*n).to_owned()).collect();
        let mut params = rcgen::CertificateParams::new(names).unwrap();
        let day = |n| rcgen::date_time_ymd(1970, 1, 1) + at(n);
        (params.not_before, params.not_after) = (day(from), day(to));
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (key.serialize_pem(), cert.pem())
    }

    fn at(day: i64) -> std::time::Duration {
        let time = now() + chrono::TimeDelta::days(day);
        std::time::Duration::from_secs(time.timestamp().try_into().unwrap())
    }

    fn judged(domain: &str, (key, cert): &(String, String)) -> Stored {
        judge(domain, &format!("{key}{cert}"), now())
    }

    /// Only a plain DNS name, or `*.` and one, becomes the name of a file.
    #[test]
    fn only_a_plain_dns_name_becomes_a_file() {
        for (domain, file) in [
            (NAME, "host.tail1234.ts.net.pem"),
            ("a-1.x.ts.net", "a-1.x.ts.net.pem"),
            (
                "*.host.tail1234.ts.net",
                "wildcard_.host.tail1234.ts.net.pem",
            ),
        ] {
            assert_eq!(file_name(domain).as_deref(), Some(file));
        }
        let long_label = format!("{}.ts.net", "a".repeat(64));
        let long_name = format!("{}ts.net", "a.".repeat(125));
        for domain in [
            "",
            "host",
            ".ts.net",
            "..ts.net",
            "../x.ts.net",
            "a/../../x.ts.net",
            "/etc/x.ts.net",
            "a\\b.ts.net",
            "..\\x.ts.net",
            "c:x.ts.net",
            "a..ts.net",
            "a.ts.net.",
            "a\0.ts.net",
            "a b.ts.net",
            "A.ts.net",
            "\u{e9}.ts.net",
            "*",
            "*.",
            "*.net",
            "*.*.ts.net",
            "a.*.ts.net",
            "**.ts.net",
            "*.../x.ts.net",
            // The file of a wildcard.
            "wildcard_.host.ts.net",
            // The file of the account key.
            "acme-account.key",
            &long_label,
            &long_name,
        ] {
            assert_eq!(file_name(domain), None, "{domain:?}");
        }
    }

    /// No file is touched for a name that cannot be one.
    #[tokio::test]
    async fn a_bad_name_is_an_error() {
        let dir = scratch("bad-name");
        let store = CertStore::open(&dir.join("certs"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("x.ts.net.pem"), "secret").unwrap();
        let err = store.load("../x.ts.net", now()).await.unwrap_err();
        assert!(matches!(err, CertError::NotTailnetName(_)), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_stored_certificate_is_judged() {
        let good = pem(&[NAME], -1, 89);
        assert!(matches!(judged(NAME, &good), Stored::Usable(_)));
        // The clock of this host is behind.
        assert!(matches!(
            judged(NAME, &pem(&[NAME], 1, 90)),
            Stored::Usable(_)
        ));

        let other_key = pem(&[NAME], -1, 89).0;
        for (what, pair, why) in [
            ("expired", pem(&[NAME], -91, -1), "expired"),
            ("reversed", pem(&[NAME], 90, 89), "ends before"),
            ("no time", pem(&[NAME], 89, 89), "ends before"),
            (
                "other name",
                pem(&["b.tail1234.ts.net"], -1, 89),
                "another name",
            ),
            ("other key", (other_key, good.1.clone()), "does not match"),
            ("no key", (String::new(), good.1.clone()), "damaged"),
            (
                "no certificate",
                (good.0.clone(), String::new()),
                "no certificate",
            ),
            (
                "cut off",
                (good.0.clone(), good.1[..200].to_owned()),
                "damaged",
            ),
            ("empty", (String::new(), String::new()), "no certificate"),
        ] {
            match judged(NAME, &pair) {
                Stored::Unusable(reason) => assert!(reason.contains(why), "{what}: {reason}"),
                stored => panic!("{what}: {stored:?}"),
            }
        }
    }

    /// A wildcard certificate needs both names, and it is not one for the name alone.
    #[test]
    fn a_stored_wildcard_has_both_names() {
        let wildcard = format!("*.{NAME}");
        let both = pem(&[&wildcard, NAME], -1, 89);
        assert!(matches!(judged(&wildcard, &both), Stored::Usable(_)));
        for names in [&[wildcard.as_str()][..], &[NAME]] {
            assert!(matches!(
                judged(&wildcard, &pem(names, -1, 89)),
                Stored::Unusable(_)
            ));
        }
    }

    /// The account key is made once and stays. Go can read the file too: it is PKCS#8 PEM. A damaged one is
    /// replaced.
    #[tokio::test]
    async fn the_account_key_stays() {
        let dir = scratch("account");
        let store = CertStore::open(&dir);
        let file = dir.join(ACCOUNT_KEY_FILE);

        // Two first orders at once make one key.
        let (a, b) = tokio::join!(store.account_key(), store.account_key());
        let first = std::fs::read_to_string(&file).unwrap();
        assert!(first.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        let public = a.unwrap().public_xy();
        assert_eq!(b.unwrap().public_xy(), public);

        assert_eq!(store.account_key().await.unwrap().public_xy(), public);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), first);

        std::fs::write(&file, &first[..80]).unwrap();
        assert_ne!(store.account_key().await.unwrap().public_xy(), public);
        assert_ne!(std::fs::read_to_string(&file).unwrap(), first);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A caller that leaves while the new key is written does not let the next one make another key.
    #[test]
    fn the_lock_of_the_account_key_lasts_until_the_file_is_written() {
        use futures_util::FutureExt as _;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = scratch("account-write");
            let store = CertStore::open(&dir);
            let mut call = Box::pin(store.account_key());
            assert!((&mut call).now_or_never().is_none(), "it reads");

            // The one thread for files is busy after the read, so the write has to wait.
            let (started, start) = tokio::sync::oneshot::channel();
            let (release, busy) = std::sync::mpsc::channel::<()>();
            let busy = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                busy.recv()
            });
            start.await.unwrap();
            assert!((&mut call).now_or_never().is_none(), "it writes");
            drop(call);
            assert!(store.account.try_lock().is_err());

            release.send(()).unwrap();
            busy.await.unwrap().unwrap();
            let key = store.account_key().await.unwrap().public_xy();
            assert_eq!(store.account_key().await.unwrap().public_xy(), key);
            std::fs::remove_dir_all(&dir).unwrap();
        });
    }

    /// A program that moves here from Go keeps its account: Go writes the key as SEC1, with the curve
    /// (`encodeECDSAKey`, `feature/acme/certstore.go:329-336`). The file stays as it is.
    #[tokio::test]
    async fn the_account_key_of_go_is_used() {
        let dir = scratch("account-go");
        let store = CertStore::open(&dir);
        let public = store.account_key().await.unwrap().public_xy();
        let file = dir.join(ACCOUNT_KEY_FILE);

        // The same key as `x509.MarshalECPrivateKey` writes it.
        let ours = std::fs::read(&file).unwrap();
        let der = rustls_pemfile::private_key(&mut &ours[..])
            .unwrap()
            .unwrap();
        let der = der.secret_der();
        let after = |mark: &[u8], len: usize| {
            let at = der.windows(mark.len()).position(|w| w == mark).unwrap() + mark.len();
            &der[at..at + len]
        };
        let (secret, point) = (after(&[2, 1, 1, 4, 32], 32), after(&[3, 66, 0], 65));
        let curve = [6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
        let sec1 = [
            &[0x30, 119, 2, 1, 1, 4, 32][..],
            secret,
            &[0xa0, 10],
            &curve,
            &[0xa1, 68, 3, 66, 0],
            point,
        ]
        .concat();
        assert_eq!(sec1.len(), 121);
        let base64 = STANDARD.encode(&sec1);
        let lines: Vec<_> = base64.as_bytes().chunks(64).collect();
        let kind = "EC PRIVATE KEY";
        let go = [
            format!("-----BEGIN {kind}-----\n").as_bytes(),
            &lines.join(&b'\n'),
            format!("\n-----END {kind}-----\n").as_bytes(),
        ]
        .concat();

        std::fs::write(&file, &go).unwrap();
        for _ in 0..2 {
            assert_eq!(store.account_key().await.unwrap().public_xy(), public);
            assert_eq!(std::fs::read(&file).unwrap(), go);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A complete key that cannot be used is an error, and it stays, because it can be the only copy.
    #[tokio::test]
    async fn an_account_key_of_another_kind_is_not_replaced() {
        let dir = scratch("account-other");
        let store = CertStore::open(&dir);
        store.account_key().await.unwrap();
        let file = dir.join(ACCOUNT_KEY_FILE);
        let block = |kind: &str| {
            let body = STANDARD.encode([0x30, 3, 2, 1, 0]);
            format!("-----BEGIN {kind}-----\n{body}\n-----END {kind}-----\n")
        };
        let p384 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        for (what, text) in [
            ("P-384", p384.serialize_pem()),
            ("RSA", block("RSA PRIVATE KEY")),
            ("other SEC1", block("EC PRIVATE KEY")),
            ("encrypted", block("ENCRYPTED PRIVATE KEY")),
        ] {
            std::fs::write(&file, &text).unwrap();
            for _ in 0..2 {
                let err = store.account_key().await.err().expect(what).to_string();
                assert!(
                    err.contains("not a usable P-256 key") && err.contains(ACCOUNT_KEY_FILE),
                    "{what}: {err}"
                );
                assert_eq!(std::fs::read_to_string(&file).unwrap(), text, "{what}");
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Without a place for the account key there is an error, before any request to the CA.
    #[tokio::test]
    async fn an_account_key_that_cannot_be_stored_is_an_error() {
        let dir = scratch("account-blocked");
        std::fs::write(&dir, "a file in the place of the folder").unwrap();
        let err = CertStore::open(&dir).account_key().await.err().unwrap();
        assert!(matches!(err, CertError::Io(_)), "{err}");
        std::fs::remove_file(&dir).unwrap();
    }

    /// The rule of the key file: a file that others can read is made private and used. A link, or something
    /// that is no file, is an error with its path.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_file_that_others_can_read_is_made_private() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = scratch("rights");
        let store = CertStore::open(&dir);
        store.account_key().await.unwrap();
        let (key, cert) = pem(&[NAME], -1, 89);
        let file = dir.join(format!("{NAME}.pem"));
        write(&file, &format!("{key}{cert}")).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&dir), mode(&file)), (0o700, 0o600));
        assert_eq!(mode(&dir.join(ACCOUNT_KEY_FILE)), 0o600);

        for open in [0o640, 0o660, 0o644] {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(open)).unwrap();
            let stored = store.load(NAME, now()).await.unwrap();
            assert!(matches!(stored, Stored::Usable(_)), "{open:o}");
            assert_eq!(mode(&file), 0o600, "{open:o}");
        }

        let elsewhere = dir.join("elsewhere");
        std::fs::rename(&file, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &file).unwrap();
        let link = store.load(NAME, now()).await.unwrap_err().to_string();
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        let folder = store.load(NAME, now()).await.unwrap_err().to_string();
        for (err, why) in [(link, "it is a link"), (folder, "not a regular file")] {
            assert!(
                err.contains(why) && err.contains(&*file.to_string_lossy()),
                "{err}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The same on Windows: a file that everybody can read is made private and used.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_file_that_others_can_read_is_made_private() {
        use crate::windows_acl::{Others, access, open};

        let dir = scratch("rights-win");
        let store = CertStore::open(&dir);
        let (key, cert) = pem(&[NAME], -1, 89);
        let file = dir.join(format!("{NAME}.pem"));
        write(&file, &format!("{key}{cert}")).unwrap();
        let others = || access(&open(&file).unwrap()).unwrap().others;
        assert_eq!(others(), Others::Nothing);

        let out = std::process::Command::new("icacls")
            .arg(&file)
            .args(["/grant", "*S-1-1-0:R"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(others(), Others::Read);
        assert!(matches!(
            store.load(NAME, now()).await.unwrap(),
            Stored::Usable(_)
        ));
        assert_eq!(others(), Others::Nothing);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

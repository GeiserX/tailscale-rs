//! Host environment detection for the `Hostinfo` advertised to control, mirroring Go
//! `hostinfo.New()` so a node looks like a genuine Tailscale/tsnet client rather than an empty
//! shell.
//!
//! Go's `hostinfo.New()` (`hostinfo/hostinfo.go`) fills a dense field set: `IPNVersion`
//! (`version.Long()`), `OS` (`version.OS()`), `OSVersion`, `GoArch`/`GoVersion`, `Machine`
//! (`uname -m`), `Distro*`, `Package`, etc. The fork previously sent almost none of these — an empty
//! `OS` and an `IPNVersion` of the crate version (e.g. `0.37.4`) are glaring tells that this is not
//! `tailscaled`. This module sources the environmentally-true values once and exposes them as a
//! borrowable owned struct (the wire [`HostInfo`](ts_control_serde::HostInfo) is all `&'a str`).
//!
//! We fill what we can determine truthfully, from the build, the environment, the files of the host
//! and, on Windows, the registry. Two answers take longer. Whether a Linux host runs a desktop is a
//! question to `loginctl`, and which cloud some virtual machines run in is one to the metadata server
//! of the cloud. A registration asks both, and every later [`HostInfoData::detect`] has the answers.

mod cloud;
#[cfg_attr(not(feature = "async_tokio"), expect(dead_code))]
mod desktop;
mod linux;
#[cfg(any(windows, test))]
mod windows;

use std::path::Path;

/// Protocol compatibility target for [`ts_capabilityversion::CapabilityVersion::CURRENT`].
/// Go v1.106.0 declares capability 152 in `tailcfg/tailcfg.go`.
pub const TAILSCALE_VERSION: &str = "1.106.0";

/// Compatibility metadata paired with `TAILSCALE_VERSION` in Hostinfo.
/// Taken from that release's `go.toolchain.version`.
const GO_VERSION: &str = "go1.27.4";

/// Owned host-environment facts, detected once and borrowed into a wire
/// [`HostInfo`](ts_control_serde::HostInfo).
///
/// Construct with [`HostInfoData::detect`], bind it at the call site (so its owned strings outlive
/// the borrowing `HostInfo`), then lend its fields to the `HostInfo`, which registrations, logouts and
/// map requests all do in the same way.
#[derive(Debug, Clone)]
pub struct HostInfoData {
    /// `version.Long()`-shaped client version string.
    pub ipn_version: String,
    /// `version.OS()`-style OS name (e.g. `linux`, `macOS`, `windows`).
    pub os: String,
    /// OS version string (kernel/release), best-effort; empty when undetermined.
    pub os_version: String,
    /// `runtime.GOARCH`-style arch (e.g. `amd64`, `arm64`).
    pub go_arch: String,
    /// The Go toolchain version, reported as `HostInfo.GoVersion` (e.g. `go1.27.4`).
    pub go_version: String,
    /// The variant of [`go_arch`](Self::go_arch) that the program was built for, in the words of Go's
    /// `GOAMD64`, `GOARM64` and `GO386` (e.g. `v1`, `v8.0,lse`). Empty for any other arch.
    pub go_arch_var: String,
    /// `uname -m`-style machine (e.g. `x86_64`, `aarch64`). Empty off Unix, as in Go.
    pub machine: String,
    /// The distribution of Linux (`HostInfo.Distro`, e.g. `ubuntu`, `synology`): the `ID` of
    /// `/etc/os-release`, or Go's name of a system that it knows by its files. `Server` on Windows
    /// Server. Empty otherwise.
    pub distro: String,
    /// Distribution version (`HostInfo.DistroVersion`, e.g. `24.04`), from the version file of the
    /// distribution. Empty off Linux or when undetermined.
    pub distro_version: String,
    /// Distribution code name (`HostInfo.DistroCodeName`, e.g. `noble`/`jammy`), from
    /// `/etc/os-release`'s `VERSION_CODENAME`. Empty off Linux or when undetermined.
    pub distro_code_name: String,
    /// Whether a Linux host runs a desktop (`HostInfo.Desktop`). `None` on other systems, and before
    /// the first registration of a node in this process, which looks for one.
    pub desktop: Option<bool>,
    /// The model of a Linux device (`HostInfo.DeviceModel`, e.g. `Raspberry Pi 4 Model B Rev 1.2`),
    /// from its device tree or from the kernel of a Synology NAS. Empty when undetermined.
    pub device_model: String,
    /// Whether this node runs in a container (`HostInfo.Container`), mirroring Go `inContainer()`.
    /// `Some(true)`/`Some(false)` on Linux from best-effort file/cgroup signals; `None` off Linux
    /// (Go returns the empty `opt.Bool` there, which omits the wire field).
    pub container: Option<bool>,
    /// The known managed runtime environment (`HostInfo.Env`), mirroring Go `GetEnvType()`: a short
    /// code like `k8s`/`lm`/`fly` detected from environment variables, or [`EnvType::Unknown`](crate::EnvType::Unknown) when
    /// none matches (the common case for a plain host, which omits the wire field).
    pub env: ts_control_serde::EnvType,
    /// Cloud provider name (`HostInfo.Cloud`, e.g. `aws`, `gcp`, `azure`, `digitalocean`,
    /// `hetzner`), mirroring Go `cloudenv.Get()`. Empty off Linux or when undetermined. Azure and old
    /// machines of Google are known after the first registration of a node in this process.
    pub cloud: String,
}

impl HostInfoData {
    /// Detect the host environment as Go `hostinfo.New()` does. This reads files, but starts no
    /// program and sends nothing: for [`desktop`](Self::desktop) and some values of
    /// [`cloud`](Self::cloud) it has what the last registration of a node found.
    pub fn detect() -> Self {
        let release = release();
        Self {
            ipn_version: ipn_version_long(),
            os: go_style_os(),
            os_version: os_version(),
            go_arch: go_style_arch(),
            go_arch_var: go_arch_var(),
            go_version: GO_VERSION.to_string(),
            machine: uname_machine(),
            distro: release.distro,
            distro_version: release.version,
            distro_code_name: release.code_name,
            desktop: desktop::known(),
            device_model: device_model(),
            container: in_container(),
            env: env_type(),
            cloud: cloud::known().to_string(),
        }
    }

    /// Like [`detect`](Self::detect), but first ask what a program and the metadata server of a cloud
    /// know. Go asks when it makes its first Hostinfo. It takes up to 100 ms on Linux in the first
    /// minute, and once up to 2 s on a virtual machine that looks like one of Azure or Google.
    #[cfg(feature = "async_tokio")]
    pub(crate) async fn probe() -> Self {
        if cfg!(target_os = "linux") {
            // A probe that does not end well leaves no answer, and the field is not sent.
            let (_, ()) = tokio::join!(tokio::task::spawn_blocking(desktop::probe), cloud::probe());
        }
        Self::detect()
    }

    /// Fill in the fields of `host_info` that describe the host. Registrations, logouts and map
    /// requests all use it, so they say the same.
    pub(crate) fn describe_in<'a>(&'a self, host_info: &mut ts_control_serde::HostInfo<'a>) {
        host_info.ipn_version = self.ipn_version.as_str().into();
        host_info.os = self.os.as_str().into();
        host_info.os_version = self.os_version.as_str().into();
        host_info.go_arch = self.go_arch.as_str().into();
        host_info.go_arch_var = self.go_arch_var.as_str().into();
        host_info.go_version = self.go_version.as_str().into();
        host_info.machine = self.machine.as_str().into();
        host_info.distro = self.distro.as_str().into();
        host_info.distro_version = self.distro_version.as_str().into();
        host_info.distro_code_name = self.distro_code_name.as_str().into();
        host_info.desktop = self.desktop;
        host_info.device_model = self.device_model.as_str().into();
        host_info.container = self.container;
        host_info.env = self.env;
        host_info.cloud = self.cloud.as_str().into();
    }
}

/// Whether an upgrade of the distribution turned off the package source of Tailscale (Go
/// `DisabledEtcAptSource`, `hostinfo/hostinfo.go:454-480`). The admin console tells the user then.
#[cfg(feature = "async_tokio")]
pub(crate) fn apt_source_is_disabled() -> bool {
    const PATH: &str = "/etc/apt/sources.list.d/tailscale.list";
    cfg!(target_os = "linux")
        && std::path::Path::new(PATH).is_file()
        && std::fs::read_to_string(PATH).is_ok_and(|list| apt_list_is_disabled(&list))
}

/// Whether `list` has the comment that the upgrade leaves, and no source.
#[cfg(feature = "async_tokio")]
fn apt_list_is_disabled(list: &str) -> bool {
    let mut lines = list.lines().map(str::trim);
    list.contains("# disabled on upgrade")
        && lines.all(|line| line.is_empty() || line.starts_with('#'))
}

/// The distribution, and nothing on a system that has none.
fn release() -> linux::Release {
    #[cfg(windows)]
    if windows::is_server() {
        return linux::Release {
            distro: "Server".to_string(),
            ..Default::default()
        };
    }
    if cfg!(target_os = "linux") {
        linux::release(Path::new("/"))
    } else {
        linux::Release::default()
    }
}

fn device_model() -> String {
    if cfg!(target_os = "linux") {
        linux::device_model(Path::new("/"))
    } else {
        String::new()
    }
}

/// Whether this node runs in a container, mirroring Go `hostinfo.inContainer()` (best-effort, no
/// foolproof signal). Linux-only: Go returns the empty `opt.Bool` (→ wire field omitted) off Linux,
/// so we return `None` there. On Linux it is `Some(false)` unless a container signal is present:
/// `/.dockerenv` (Docker) or `/run/.containerenv` (CRI-O/Podman) exists, `/proc/1/cgroup` mentions
/// `/docker/` or `/lxc/`, or `/proc/mounts` carries the lxcfs cpuinfo bind. (Go's `ts_package_container`
/// build-tag fast-path has no analogue here — this fork isn't built with Go build tags — so we rely on
/// the runtime signals, which Go also checks.)
fn in_container() -> Option<bool> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    if std::path::Path::new("/.dockerenv").exists()
        || std::path::Path::new("/run/.containerenv").exists()
    {
        return Some(true);
    }
    if let Ok(cgroup) = std::fs::read_to_string("/proc/1/cgroup")
        && cgroup
            .lines()
            .any(|l| l.contains("/docker/") || l.contains("/lxc/"))
    {
        return Some(true);
    }
    if let Ok(mounts) = std::fs::read_to_string("/proc/mounts")
        && mounts
            .lines()
            .any(|l| l.contains("lxcfs /proc/cpuinfo fuse.lxcfs"))
    {
        return Some(true);
    }
    Some(false)
}

/// The known managed runtime environment, mirroring Go `hostinfo.getEnvType()`: a first-match cascade
/// of environment-variable probes (no network), in Go's exact order. Returns [`EnvType::Unknown`]
/// (the wire-omitted zero value) when none matches — the common case for a plain host. Reads the real
/// process environment via [`env_type_from`].
fn env_type() -> ts_control_serde::EnvType {
    env_type_from(|k| std::env::var(k).ok())
}

/// The pure core of [`env_type`]: the Go `getEnvType()` cascade against an arbitrary environment
/// lookup `get` (`name -> Option<value>`), so it is unit-testable without mutating the racy,
/// process-global real environment (`std::env::set_var` is `unsafe` and not test-isolated).
fn env_type_from(get: impl Fn(&str) -> Option<alloc::string::String>) -> ts_control_serde::EnvType {
    use ts_control_serde::EnvType;

    let set = |k: &str| get(k).is_some_and(|v| !v.is_empty());
    let eq = |k: &str, want: &str| get(k).as_deref() == Some(want);

    // Knative (Cloud Run): K_REVISION + K_CONFIGURATION + K_SERVICE + PORT.
    if set("K_REVISION") && set("K_CONFIGURATION") && set("K_SERVICE") && set("PORT") {
        return EnvType::KNative;
    }
    // AWS Lambda: the four AWS_LAMBDA_* vars.
    if set("AWS_LAMBDA_FUNCTION_NAME")
        && set("AWS_LAMBDA_FUNCTION_VERSION")
        && set("AWS_LAMBDA_INITIALIZATION_TYPE")
        && set("AWS_LAMBDA_RUNTIME_API")
    {
        return EnvType::AWSLambda;
    }
    // Heroku dyno: PORT + DYNO.
    if set("PORT") && set("DYNO") {
        return EnvType::Heroku;
    }
    // Azure App Service: APPSVC_RUN_ZIP + WEBSITE_STACK + WEBSITE_AUTH_AUTO_AAD.
    if set("APPSVC_RUN_ZIP") && set("WEBSITE_STACK") && set("WEBSITE_AUTH_AUTO_AAD") {
        return EnvType::AzureAppService;
    }
    // AWS Fargate: AWS_EXECUTION_ENV == "AWS_ECS_FARGATE".
    if eq("AWS_EXECUTION_ENV", "AWS_ECS_FARGATE") {
        return EnvType::AWSFargate;
    }
    // fly.io: FLY_APP_NAME + FLY_REGION.
    if set("FLY_APP_NAME") && set("FLY_REGION") {
        return EnvType::FlyDotIo;
    }
    // Kubernetes: KUBERNETES_SERVICE_HOST + KUBERNETES_SERVICE_PORT.
    if set("KUBERNETES_SERVICE_HOST") && set("KUBERNETES_SERVICE_PORT") {
        return EnvType::Kubernetes;
    }
    // Docker Desktop: TS_HOST_ENV == "dde".
    if eq("TS_HOST_ENV", "dde") {
        return EnvType::DockerDesktop;
    }
    // repl.it: REPL_OWNER + REPL_SLUG.
    if set("REPL_OWNER") && set("REPL_SLUG") {
        return EnvType::Replit;
    }
    // Home Assistant addon: SUPERVISOR_TOKEN or HASSIO_TOKEN.
    if set("SUPERVISOR_TOKEN") || set("HASSIO_TOKEN") {
        return EnvType::HomeAssistantAddOn;
    }
    EnvType::Unknown
}

/// The `HostInfo.Package` value a node embedding a Tailscale engine reports. tsnet sets this via
/// `hostinfo.SetPackage("tsnet")` (`tsnet.go`); this fork is the same shape, so it presents the same
/// package so it does not stand out as an unknown/empty packaging.
pub const PACKAGE_TSNET: &str = "tsnet";

/// A `version.Long()`-shaped version string: `"<ver>-dev<date>-t<commit>"` in Go. We don't carry a
/// VCS commit/date in this crate, so we emit the stable `<ver>` base ([`TAILSCALE_VERSION`]) — a
/// real, plausible
/// Tailscale release string that matches the capability version we advertise. This is the value the
/// admin console and control see; it must NOT be the crate version (e.g. `0.37.4`), which no real
/// `tailscaled` ever reports.
fn ipn_version_long() -> String {
    TAILSCALE_VERSION.to_string()
}

/// Map Rust's `std::env::consts::OS` to Go `version.OS()`'s spelling. Go reports `macOS` (not
/// `darwin`), `iOS`, `windows`, `linux`, etc. Rust's `OS` is `macos`/`windows`/`linux`/`ios`/…, so
/// only the Apple platforms need re-casing; everything else already matches Go's lowercase form.
fn go_style_os() -> String {
    match std::env::consts::OS {
        "macos" => "macOS".to_string(),
        "ios" => "iOS".to_string(),
        other => other.to_string(),
    }
}

/// Map Rust's `std::env::consts::ARCH` to Go's `runtime.GOARCH` spelling. The common divergences:
/// `x86_64`→`amd64`, `aarch64`→`arm64`, `x86`→`386`. Anything else is passed through (most match,
/// e.g. `arm`, `riscv64`, `s390x`, `ppc64le`).
fn go_style_arch() -> String {
    match std::env::consts::ARCH {
        "x86_64" => "amd64".to_string(),
        "aarch64" => "arm64".to_string(),
        "x86" => "386".to_string(),
        other => other.to_string(),
    }
}

/// The variant of the arch that the compiler was allowed to use (Go `goArchVar`).
fn go_arch_var() -> String {
    macro_rules! has {
        ($($feature:literal),+) => { cfg!(all($(target_feature = $feature),+)) };
    }

    let variant = if cfg!(target_arch = "x86_64") {
        // The levels of the x86-64 psABI, as in Go.
        let v2 = has!("cmpxchg16b", "popcnt", "sse3", "sse4.1", "sse4.2", "ssse3");
        let v3 = v2
            && has!(
                "avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "lzcnt", "movbe"
            );
        let v4 = v3 && has!("avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl");
        match (v4, v3, v2) {
            (true, ..) => "v4",
            (_, true, _) => "v3",
            (.., true) => "v2",
            _ => "v1",
        }
    } else if cfg!(target_arch = "aarch64") {
        match (has!("lse"), has!("aes", "sha2")) {
            (true, true) => "v8.0,lse,crypto",
            (true, false) => "v8.0,lse",
            (false, true) => "v8.0,crypto",
            (false, false) => "v8.0",
        }
    } else if cfg!(target_arch = "x86") {
        if has!("sse2") { "sse2" } else { "softfloat" }
    } else {
        ""
    };
    variant.to_string()
}

/// Best-effort OS version string.
///
/// On macOS, Go reports the **marketing/product** version (e.g. `15.6.1`) via
/// `sysctl kern.osproductversion` (`hostinfo_darwin.go` `osVersionDarwin`), NOT the Darwin kernel
/// release. The kernel release (`uname -r`, e.g. `24.6.0`) is itself an Apple tell and diverges from
/// what a real `tailscaled` macOS node sends, so we must read the product version here.
///
/// On Linux (and other unix), Go's `OSVersion` is the kernel release (Tailscale 1.32+), which
/// `uname -r` gives directly. On Windows it is the build, such as `10.0.19041.388`. Empty when
/// undetermined.
#[cfg(target_os = "macos")]
fn os_version() -> String {
    macos_product_version().unwrap_or_else(|| uname_field(UnameField::Release))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn os_version() -> String {
    uname_field(UnameField::Release)
}

#[cfg(windows)]
fn os_version() -> String {
    windows::version()
}

#[cfg(not(any(unix, windows)))]
fn os_version() -> String {
    String::new()
}

/// The macOS product (marketing) version from `sysctl kern.osproductversion` (e.g. `15.6.1`), the
/// same source Go's `osVersionDarwin` uses. `None` on any sysctl error so the caller falls back to
/// the kernel release rather than reporting an empty `OSVersion`.
#[cfg(target_os = "macos")]
fn macos_product_version() -> Option<String> {
    let name = c"kern.osproductversion";
    // SAFETY: a sysctl string read. First call with a null `oldp` to learn the buffer size, then a
    // second call to fill a buffer of exactly that size. `name` is a valid NUL-terminated C string.
    unsafe {
        let mut len: libc::size_t = 0;
        if libc::sysctlbyname(
            name.as_ptr(),
            core::ptr::null_mut(),
            &mut len,
            core::ptr::null_mut(),
            0,
        ) != 0
            || len == 0
        {
            return None;
        }
        let mut buf = alloc::vec![0u8; len];
        if libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut len,
            core::ptr::null_mut(),
            0,
        ) != 0
        {
            return None;
        }
        // `len` now includes the trailing NUL; trim it (and anything past the first NUL).
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        if end == 0 {
            return None;
        }
        Some(String::from_utf8_lossy(&buf[..end]).into_owned())
    }
}

/// `uname -m`-style machine architecture (the kernel's hardware name, e.g. `x86_64`/`aarch64`),
/// which Go fills from `unameMachine`. This is distinct from `GoArch` (Go's build arch): on Linux
/// they differ in spelling (`x86_64` vs `amd64`).
#[cfg(unix)]
fn uname_machine() -> String {
    uname_field(UnameField::Machine)
}

#[cfg(not(unix))]
fn uname_machine() -> String {
    String::new()
}

#[cfg(unix)]
#[derive(Clone, Copy)]
enum UnameField {
    Release,
    Machine,
}

/// Read a field of `uname(2)` via libc, returning the NUL-terminated string as a `String` (empty on
/// any error). `libc::utsname` is a fixed C struct of `c_char` arrays; we copy out the requested
/// field up to its first NUL.
#[cfg(unix)]
fn uname_field(field: UnameField) -> String {
    // SAFETY: `utsname` is plain old data; `uname` fills it or returns < 0 (then we return empty).
    unsafe {
        let mut uts: libc::utsname = core::mem::zeroed();
        if libc::uname(&mut uts) != 0 {
            return String::new();
        }
        let buf: &[libc::c_char] = match field {
            UnameField::Release => &uts.release,
            UnameField::Machine => &uts.machine,
        };
        let bytes: &[u8] = core::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf.len());
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use ts_control_serde::HostInfo;

    use super::*;

    #[test]
    fn hostinfo_matches_the_declared_control_protocol() {
        assert_eq!(
            u16::from(ts_capabilityversion::CapabilityVersion::CURRENT),
            152
        );
        assert_eq!(ipn_version_long(), "1.106.0");
        assert_eq!(GO_VERSION, "go1.27.4");
    }

    #[test]
    fn os_is_go_style_and_nonempty() {
        let os = go_style_os();
        assert!(!os.is_empty(), "OS must never be empty (the loudest tell)");
        // The Apple re-casing must apply; everything else passes through lowercase.
        match std::env::consts::OS {
            "macos" => assert_eq!(os, "macOS"),
            "ios" => assert_eq!(os, "iOS"),
            other => assert_eq!(os, other),
        }
    }

    #[test]
    fn arch_maps_rust_to_go_spelling() {
        let arch = go_style_arch();
        assert!(!arch.is_empty());
        // The three common divergences must be remapped to Go's GOARCH spelling.
        match std::env::consts::ARCH {
            "x86_64" => assert_eq!(arch, "amd64"),
            "aarch64" => assert_eq!(arch, "arm64"),
            "x86" => assert_eq!(arch, "386"),
            other => assert_eq!(arch, other),
        }
    }

    /// The cases of Go `TestEtcAptSourceFileIsDisabled` (`hostinfo/hostinfo_test.go`).
    #[cfg(feature = "async_tokio")]
    #[test]
    fn an_apt_list_is_disabled_by_the_comment_of_an_upgrade() {
        let source = "deb https://pkgs.tailscale.com/stable/ubuntu focal main";
        for (list, disabled) in [
            ("", false),
            ("\n", false),
            ("#foo\n# bar", false),
            (source, false),
            (&format!("{source} # disabled on upgrade to jammy"), false),
            ("# disabled on upgrade to jammy", true),
            (
                &format!("# {source} # disabled on upgrade to jammy\n\n"),
                true,
            ),
            (&format!("# disabled on upgrade to jammy\n {source}"), false),
        ] {
            assert_eq!(apt_list_is_disabled(list), disabled, "{list:?}");
        }
    }

    #[test]
    fn detect_fills_the_loud_fingerprint_fields() {
        let h = HostInfoData::detect();
        // The fields whose emptiness/fakeness were the fingerprint: all must be populated.
        assert!(!h.ipn_version.is_empty());
        assert_ne!(h.ipn_version, env!("CARGO_PKG_VERSION"));
        assert!(!h.os.is_empty());
        assert!(!h.go_arch.is_empty());
        // GoVersion must be present (a real Go tailscale node always sends it; omitting it while
        // sending Package/Userspace/a Tailscale IPNVersion is an inconsistent pair).
        assert!(h.go_version.starts_with("go1."));
        // Go has it from `uname`, which only Unix has.
        assert_eq!(!h.machine.is_empty(), cfg!(unix));
        if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
            assert!(h.go_arch_var.starts_with('v'), "{}", h.go_arch_var);
        }
    }

    /// `env_type_from` mirrors Go `getEnvType()`: each known managed environment maps to its Go code,
    /// the cascade is first-match (in Go's order), and an unrecognized/plain environment is `Unknown`.
    #[test]
    fn env_type_detects_known_environments() {
        use alloc::{collections::BTreeMap, string::ToString};

        use ts_control_serde::EnvType;

        let env = |pairs: &[(&str, &str)]| {
            let map: BTreeMap<String, String> = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            move |k: &str| map.get(k).cloned()
        };

        // Empty environment → Unknown (the common plain-host case).
        assert_eq!(env_type_from(env(&[])), EnvType::Unknown);

        // Each managed environment, by its Go env-var signature.
        assert_eq!(
            env_type_from(env(&[
                ("K_REVISION", "r"),
                ("K_CONFIGURATION", "c"),
                ("K_SERVICE", "s"),
                ("PORT", "8080"),
            ])),
            EnvType::KNative,
        );
        assert_eq!(
            env_type_from(env(&[
                ("AWS_LAMBDA_FUNCTION_NAME", "f"),
                ("AWS_LAMBDA_FUNCTION_VERSION", "1"),
                ("AWS_LAMBDA_INITIALIZATION_TYPE", "on-demand"),
                ("AWS_LAMBDA_RUNTIME_API", "127.0.0.1:9001"),
            ])),
            EnvType::AWSLambda,
        );
        assert_eq!(
            env_type_from(env(&[("PORT", "5000"), ("DYNO", "web.1")])),
            EnvType::Heroku,
        );
        assert_eq!(
            env_type_from(env(&[("AWS_EXECUTION_ENV", "AWS_ECS_FARGATE")])),
            EnvType::AWSFargate,
        );
        assert_eq!(
            env_type_from(env(&[("FLY_APP_NAME", "a"), ("FLY_REGION", "iad")])),
            EnvType::FlyDotIo,
        );
        assert_eq!(
            env_type_from(env(&[
                ("KUBERNETES_SERVICE_HOST", "10.0.0.1"),
                ("KUBERNETES_SERVICE_PORT", "443"),
            ])),
            EnvType::Kubernetes,
        );
        assert_eq!(
            env_type_from(env(&[("TS_HOST_ENV", "dde")])),
            EnvType::DockerDesktop,
        );
        assert_eq!(
            env_type_from(env(&[("REPL_OWNER", "o"), ("REPL_SLUG", "s")])),
            EnvType::Replit,
        );
        assert_eq!(
            env_type_from(env(&[("SUPERVISOR_TOKEN", "t")])),
            EnvType::HomeAssistantAddOn,
        );

        // First-match order (Go's cascade): Knative outranks Heroku even though PORT alone would also
        // satisfy Heroku's PORT+DYNO once DYNO is present — here the full Knative set wins first.
        assert_eq!(
            env_type_from(env(&[
                ("K_REVISION", "r"),
                ("K_CONFIGURATION", "c"),
                ("K_SERVICE", "s"),
                ("PORT", "8080"),
                ("DYNO", "web.1"),
            ])),
            EnvType::KNative,
            "Knative is checked before Heroku in Go's cascade",
        );

        // An empty-valued var does not count as set (Go's `os.Getenv(k) != ""`).
        assert_eq!(
            env_type_from(env(&[("FLY_APP_NAME", ""), ("FLY_REGION", "iad")])),
            EnvType::Unknown,
            "an empty FLY_APP_NAME is not 'set'",
        );
    }

    #[test]
    fn every_field_goes_into_the_hostinfo() {
        let h = HostInfoData {
            desktop: Some(true),
            device_model: "Raspberry Pi 4".into(),
            ..HostInfoData::detect()
        };
        let mut hi = HostInfo::default();
        h.describe_in(&mut hi);
        assert_eq!(hi.ipn_version, h.ipn_version);
        assert_eq!(hi.os, h.os);
        assert_eq!(hi.go_arch, h.go_arch);
        assert_eq!(hi.go_version, h.go_version);
        assert_eq!(hi.machine, h.machine);
        assert_eq!(hi.distro, h.distro);
        assert_eq!(hi.distro_version, h.distro_version);
        assert_eq!(hi.distro_code_name, h.distro_code_name);
        assert_eq!(hi.cloud, h.cloud);
        assert_eq!(hi.go_arch_var, h.go_arch_var);
        assert_eq!(hi.desktop, Some(true));
        assert_eq!(hi.device_model, "Raspberry Pi 4");
    }

    /// On macOS, `os_version` must be the marketing/product version (e.g. `15.6.1`), NOT the Darwin
    /// kernel release (`uname -r`, e.g. `24.6.0`) — the kernel release is an Apple tell that diverges
    /// from what a real tailscaled macOS node sends. The product version never starts with the
    /// Darwin-era major (>=20 for the modern macOS-11+ line is the kernel; product majors are 10-26).
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_os_version_is_product_not_kernel_release() {
        let product = os_version();
        assert!(
            !product.is_empty(),
            "macOS OSVersion must be populated (sysctl kern.osproductversion)"
        );
        // It must equal the sysctl product version, not the uname kernel release.
        let kernel = uname_field(UnameField::Release);
        assert_ne!(
            product, kernel,
            "OSVersion must be the macOS product version, not the Darwin kernel release"
        );
        if let Some(direct) = macos_product_version() {
            assert_eq!(product, direct);
        }
    }
}

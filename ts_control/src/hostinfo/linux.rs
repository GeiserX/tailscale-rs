//! The Linux distribution and the model of the device (Go `hostinfo/hostinfo_linux.go` and
//! `version/distro/distro.go`).

use std::{collections::BTreeMap, path::Path};

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Release {
    /// Go's name of a system that it knows by its files, or the `ID` of `/etc/os-release`.
    pub(super) distro: String,
    pub(super) version: String,
    pub(super) code_name: String,
}

/// The release of the system below `root`, `/` for the one that runs (Go `linuxVersionMeta`).
pub(super) fn release(root: &Path) -> Release {
    let known = known_system(root);
    let properties = match known {
        "synology" => "etc.defaults/VERSION",
        "openwrt" => "etc/openwrt_release",
        "unraid" => "etc/unraid-version",
        "wdmycloud" => return numbered(known, &read(root, "etc/version")),
        "qnap" => {
            let info = read(root, "etc/version_info");
            let version = info
                .split_whitespace()
                .find_map(|field| field.strip_prefix("QTSFW_"));
            return numbered(known, version.unwrap_or_default());
        }
        _ => "etc/os-release",
    };
    let properties = read(root, properties);
    let properties = parse(&properties);
    let get = |key| properties.get(key).copied().unwrap_or_default();

    let id = get("ID");
    let mut release = Release {
        distro: if id.is_empty() { known } else { id }.to_owned(),
        version: get("VERSION_ID").to_owned(),
        code_name: get("VERSION_CODENAME").to_owned(),
    };
    match id {
        // `VERSION_ID` is only the major version there, such as `12`. The file has `12.5`, or
        // `trixie/sid` before a release.
        "debian" => {
            let version = read(root, "etc/debian_version");
            if version.starts_with(|c: char| c.is_ascii_digit()) {
                release.version = version;
            } else if release.code_name.is_empty() {
                release.code_name = version;
            }
        }
        // CentOS 6 has no `/etc/os-release`.
        "" | "centos" if release.version.is_empty() => {
            release.version = read(root, "etc/centos-release");
        }
        _ => {}
    }
    let pretty_name = get("PRETTY_NAME");
    if release.version.is_empty() && !pretty_name.ends_with("/sid") {
        release.version = pretty_name.to_owned();
    }
    // These systems have their own names for the version; Go overrides only the version so any
    // standard `ID` or `VERSION_CODENAME` in the vendor file is preserved.
    match known {
        "synology" => release.version = get("productversion").to_owned(),
        "openwrt" => release.version = get("DISTRIB_RELEASE").to_owned(),
        "unraid" => release.version = get("version").to_owned(),
        _ => {}
    }
    release
}

fn numbered(distro: &str, version: &str) -> Release {
    Release {
        distro: distro.to_owned(),
        version: version.to_owned(),
        code_name: String::new(),
    }
}

/// Go's name of the system, by a file that only this system has. Empty for any other. The order
/// counts: some of them are made from Debian.
fn known_system(root: &Path) -> &'static str {
    const FILES: [(&str, &str); 14] = [
        ("usr/syno/", "synology"),
        ("usr/local/bin/freenas-debug", "truenas"),
        ("usr/bin/ubnt-device-info", "ubnt"),
        ("opt/google/cros-containers/bin/garcon", "crostini"),
        ("etc/debian_version", "debian"),
        ("etc/arch-release", "arch"),
        ("etc/openwrt_version", "openwrt"),
        ("run/current-system/sw/bin/nixos-version", "nixos"),
        ("etc/config/uLinux.conf", "qnap"),
        ("gokrazy/", "gokrazy"),
        ("usr/local/wdmcserver/bin/wdmc.xml", "wdmycloud"),
        ("usr/sbin/wd_crontab.sh", "wdmycloud"),
        ("etc/unraid-version", "unraid"),
        ("etc/alpine-release", "alpine"),
    ];
    let known = FILES.iter().find(|(path, _)| match path.strip_suffix('/') {
        Some(dir) => root.join(dir).is_dir(),
        None => root.join(path).exists(),
    });
    match known {
        Some((_, name)) => name,
        None if cfg!(target_arch = "arm") && device_tree_model(root) == "JetKVM" => "jetkvm",
        None => "",
    }
}

/// The model of the device, such as `Raspberry Pi 4 Model B Rev 1.2` (Go `deviceModelLinux`).
pub(super) fn device_model(root: &Path) -> String {
    let synology = read(root, "proc/sys/kernel/syno_hw_version");
    if synology.is_empty() {
        device_tree_model(root)
    } else {
        synology
    }
}

fn device_tree_model(root: &Path) -> String {
    read(root, "sys/firmware/devicetree/base/model")
}

/// The text of a file without the blanks and zero bytes around it. Empty if there is none.
fn read(root: &Path, path: &str) -> String {
    let text = std::fs::read(root.join(path)).unwrap_or_default();
    String::from_utf8_lossy(&text)
        .trim_matches(|c: char| c.is_whitespace() || c == '\0')
        .to_owned()
}

/// The `KEY=VALUE` lines of a file such as `/etc/os-release`, without the quotes.
fn parse(properties: &str) -> BTreeMap<&str, &str> {
    properties
        .lines()
        .filter_map(|line| line.trim().split_once('='))
        .map(|(key, value)| (key, value.trim_matches(['"', '\''])))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// A system with only these files, removed at the end. A path that ends in `/` is a directory.
    struct Root(PathBuf);

    impl Root {
        fn new(files: &[(&str, &str)]) -> Self {
            use core::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let name = format!(
                "ts-rs-hostinfo-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let root = Self(std::env::temp_dir().join(name));
            std::fs::create_dir_all(&root.0).unwrap();
            for (path, text) in files {
                let file = root.0.join(path);
                if path.ends_with('/') {
                    std::fs::create_dir_all(file).unwrap();
                } else {
                    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                    std::fs::write(file, text).unwrap();
                }
            }
            root
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    #[track_caller]
    fn assert_release(files: &[(&str, &str)], distro: &str, version: &str, code_name: &str) {
        let expected = Release {
            distro: distro.into(),
            version: version.into(),
            code_name: code_name.into(),
        };
        assert_eq!(release(&Root::new(files).0), expected);
    }

    #[test]
    fn os_release_names_the_distribution() {
        let ubuntu = "\n# a comment\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\n\
            VERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nID=ubuntu\nID_LIKE=debian\n";
        assert_release(
            &[
                ("etc/os-release", ubuntu),
                ("etc/debian_version", "trixie/sid\n"),
            ],
            "ubuntu",
            "24.04",
            "noble",
        );
        assert_release(
            &[("etc/os-release", "ID='fedora'\nVERSION_ID='43'\n")],
            "fedora",
            "43",
            "",
        );
        assert_release(&[], "", "", "");
    }

    #[test]
    fn debian_has_its_point_release_in_a_file_of_its_own() {
        let stable = "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n";
        assert_release(
            &[("etc/os-release", stable), ("etc/debian_version", "12.8\n")],
            "debian",
            "12.8",
            "bookworm",
        );
        let testing = "ID=debian\nPRETTY_NAME=\"Debian GNU/Linux trixie/sid\"\n";
        assert_release(
            &[
                ("etc/os-release", testing),
                ("etc/debian_version", "trixie/sid\n"),
            ],
            "debian",
            "",
            "trixie/sid",
        );
    }

    #[test]
    fn a_system_without_a_version_id_has_another_text() {
        assert_release(
            &[("etc/os-release", "ID=arch\nPRETTY_NAME=\"Arch Linux\"\n")],
            "arch",
            "Arch Linux",
            "",
        );
        assert_release(
            &[("etc/centos-release", "CentOS release 6.10 (Final)\n")],
            "",
            "CentOS release 6.10 (Final)",
            "",
        );
    }

    #[test]
    fn a_nas_or_router_has_its_own_version_file() {
        let synology = "majorversion=\"7\"\nproductversion=\"7.2.1\"\nbuildnumber=\"69057\"\n";
        assert_release(
            &[
                ("usr/syno/", ""),
                ("etc.defaults/VERSION", synology),
                ("etc/os-release", "ID=other\nVERSION_ID=1\n"),
            ],
            "synology",
            "7.2.1",
            "",
        );
        assert_release(
            &[
                ("etc/openwrt_version", "23.05.3\n"),
                (
                    "etc/openwrt_release",
                    "DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.3'\n",
                ),
            ],
            "openwrt",
            "23.05.3",
            "",
        );
        assert_release(
            &[("etc/unraid-version", "version=\"6.12.10\"\n")],
            "unraid",
            "6.12.10",
            "",
        );
        assert_release(
            &[
                ("etc/config/uLinux.conf", ""),
                (
                    "etc/version_info",
                    "commit 2910d3a594b068024ed01a64a0fe4168cb001a12\nQTSFW_5.0.0 x\n",
                ),
            ],
            "qnap",
            "5.0.0",
            "",
        );
        for file in [
            "usr/local/wdmcserver/bin/wdmc.xml",
            "usr/sbin/wd_crontab.sh",
        ] {
            assert_release(
                &[(file, ""), ("etc/version", "5.27.157\n")],
                "wdmycloud",
                "5.27.157",
                "",
            );
        }
    }

    #[test]
    fn a_system_is_known_by_its_files() {
        for (file, name) in [
            ("usr/local/bin/freenas-debug", "truenas"),
            ("usr/bin/ubnt-device-info", "ubnt"),
            ("opt/google/cros-containers/bin/garcon", "crostini"),
        ] {
            // Made from Debian.
            let root = Root::new(&[(file, ""), ("etc/debian_version", "11.9\n")]);
            assert_eq!(known_system(&root.0), name);
        }
        for (file, name) in [
            ("etc/debian_version", "debian"),
            ("etc/arch-release", "arch"),
            ("run/current-system/sw/bin/nixos-version", "nixos"),
            ("gokrazy/", "gokrazy"),
            ("etc/alpine-release", "alpine"),
            // Go wants a directory there.
            ("usr/syno", ""),
        ] {
            assert_eq!(known_system(&Root::new(&[(file, "")]).0), name);
        }
    }

    #[test]
    fn the_model_of_a_device_comes_from_the_kernel() {
        let tree = ("sys/firmware/devicetree/base/model", "Raspberry Pi 4\0");
        let synology = ("proc/sys/kernel/syno_hw_version", "DS916+-j\n");
        assert_eq!(device_model(&Root::new(&[tree]).0), "Raspberry Pi 4");
        assert_eq!(device_model(&Root::new(&[tree, synology]).0), "DS916+-j");
        assert_eq!(device_model(&Root::new(&[]).0), "");
    }

    #[test]
    fn vendor_version_preserves_codename_and_id() {
        assert_release(
            &[
                ("etc/openwrt_version", "24.10"),
                (
                    "etc/openwrt_release",
                    "DISTRIB_RELEASE='24.10'\nID=vendor\nVERSION_CODENAME=stable\n",
                ),
            ],
            "vendor",
            "24.10",
            "stable",
        );
        assert_release(
            &[
                ("usr/syno/", ""),
                (
                    "etc.defaults/VERSION",
                    "productversion=\"7.2\"\nID=dsm\nVERSION_CODENAME=geminilake\n",
                ),
            ],
            "dsm",
            "7.2",
            "geminilake",
        );
        assert_release(
            &[(
                "etc/unraid-version",
                "version=\"6.12.10\"\nID=unraid-pro\nVERSION_CODENAME=lts\n",
            )],
            "unraid-pro",
            "6.12.10",
            "lts",
        );
    }
}

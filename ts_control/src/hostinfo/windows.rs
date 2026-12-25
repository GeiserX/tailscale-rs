//! The version of Windows (Go `hostinfo/hostinfo_windows.go`). Go asks `ntdll` for it; the registry
//! has the same numbers since Windows 10, the first version that Rust supports.

#[cfg(windows)]
use windows_registry::LOCAL_MACHINE;

/// Such as `10.0.19041.388`. Windows 11 calls itself 10 here too.
#[cfg(windows)]
pub(super) fn version() -> String {
    let read = || -> windows_registry::Result<String> {
        let key = LOCAL_MACHINE.open(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")?;
        Ok(version_text(
            key.get_u32("CurrentMajorVersionNumber")?,
            key.get_u32("CurrentMinorVersionNumber")?,
            &key.get_string("CurrentBuildNumber")?,
            key.get_u32("UBR").ok(),
        ))
    };
    read().unwrap_or_default()
}

/// Whether this is Windows Server (Go `winenv.IsWindowsServer`).
#[cfg(windows)]
pub(super) fn is_server() -> bool {
    LOCAL_MACHINE
        .open(r"SYSTEM\CurrentControlSet\Control\ProductOptions")
        .and_then(|key| key.get_string("ProductType"))
        .is_ok_and(|kind| is_server_type(&kind))
}

/// `LanmanNT` is a domain controller, `ServerNT` any other server.
fn is_server_type(kind: &str) -> bool {
    !kind.eq_ignore_ascii_case("WinNT")
}

fn version_text(major: u32, minor: u32, build: &str, revision: Option<u32>) -> String {
    let version = format!("{major}.{minor}.{build}");
    match revision {
        Some(revision) if major == 10 => format!("{version}.{revision}"),
        _ => version,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_has_the_update_revision() {
        assert_eq!(version_text(10, 0, "19041", Some(388)), "10.0.19041.388");
        assert_eq!(version_text(10, 0, "26100", None), "10.0.26100");
        assert_eq!(version_text(6, 3, "9600", Some(1)), "6.3.9600");
    }

    #[test]
    fn a_domain_controller_is_a_server_too() {
        assert!(is_server_type("ServerNT"));
        assert!(is_server_type("LanmanNT"));
        assert!(!is_server_type("WinNT"));
    }

    #[cfg(windows)]
    #[test]
    fn this_windows_has_a_version() {
        assert!(version().starts_with("10.0."), "{}", version());
    }
}

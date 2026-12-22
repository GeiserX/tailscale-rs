//! Leak firewall: every socket that carries a peer's traffic out is opened in `dialer.rs`.
//!
//! WHY: `ts_forwarder/src/dialer.rs` decides which destinations a peer may reach through this host,
//! and whether its traffic may leave from the host's own address at all. A socket opened anywhere
//! else in the crate skips those rules. On a node that hides its host's address, that shows the
//! address.
//!
//! WHAT THIS CHECKS, in every file under `ts_forwarder/src/`:
//!   - outside `dialer.rs` and outside tests, nothing opens an OS socket;
//!   - nothing reads `enable_ipv6`. That setting is about the node's own tailnet addresses, as
//!     `tailscale up` has no switch for the family of the forwarded traffic either. A dialer that
//!     followed it would turn a refusal into silence, or the reverse.

use crate::{Args, BoxResult};

/// The only file that may open sockets.
const DIALER: &str = "dialer.rs";

/// Calls that open an OS socket.
const OPENS_SOCKET: &[&str] = &[
    "TcpSocket::new_v",
    "TcpStream::connect",
    "UdpSocket::bind",
    "TcpListener::bind",
    "socket2::",
];

/// How the first line of a file's unit tests ends. They stand at the end of each file.
const TESTS: &str = "mod tests {";

/// The lines of `contents` that break a rule, numbered from 1.
fn violations(file_name: &str, contents: &str) -> Vec<(usize, String)> {
    let mut in_tests = false;
    let mut out = Vec::new();
    for (index, line) in contents.lines().enumerate() {
        in_tests |= line.trim_end().ends_with(TESTS);
        let opens = file_name != DIALER
            && !in_tests
            && OPENS_SOCKET.iter().any(|token| line.contains(token));
        if opens || line.contains("enable_ipv6") {
            out.push((index + 1, line.trim().to_owned()));
        }
    }
    out
}

pub fn run(_args: &Args) -> BoxResult<()> {
    let glob =
        globwalk::GlobWalkerBuilder::from_patterns("ts_forwarder/src", &["**/*.rs"]).build()?;

    let mut hits: Vec<String> = Vec::new();
    let mut saw_dialer = false;
    for entry in glob {
        let entry = entry?;
        let path = entry.path();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        saw_dialer |= name == DIALER;
        for (line, text) in violations(&name, &std::fs::read_to_string(path)?) {
            hits.push(format!("{}:{line}: {text}", path.display()));
        }
    }

    if !saw_dialer {
        return Err("ts_forwarder/src/dialer.rs not found: this check looks at nothing".into());
    }
    if !hits.is_empty() {
        eprintln!("The forwarder's egress rules are bypassed:");
        for hit in &hits {
            eprintln!("  {hit}");
        }
        eprintln!("Open sockets in ts_forwarder/src/dialer.rs only, and do not read enable_ipv6.");
        return Err("forwarder egress outside dialer.rs".into());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_socket_outside_the_dialer_is_a_violation() {
        let code = "let s = tokio::net::UdpSocket::bind(addr).await?;\n";
        assert_eq!(violations("udp.rs", code).len(), 1);
        assert!(violations(DIALER, code).is_empty());
        assert!(violations("udp.rs", &format!("pub(crate) {TESTS}\n{code}")).is_empty());
    }

    #[test]
    fn reading_the_ipv6_setting_is_a_violation_everywhere() {
        let code = "if config.enable_ipv6 {\n";
        assert_eq!(violations("udp.rs", code).len(), 1);
        assert_eq!(violations(DIALER, code).len(), 1);
    }
}

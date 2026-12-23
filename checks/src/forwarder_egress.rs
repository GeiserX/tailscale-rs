//! Leak firewall: every socket that carries a peer's traffic out is opened in `dialer.rs`.
//!
//! WHY: `ts_forwarder/src/dialer.rs` decides which destinations a peer may reach through this host,
//! and whether its traffic may leave from the host's own address at all. A socket opened anywhere
//! else in the forwarder skips those rules. On a node that hides its host's address, that shows the
//! address.
//!
//! WHAT THIS CHECKS, in every file under `ts_forwarder/src/` and in the actor that runs the forwarder
//! (`ts_runtime/src/forwarder_actor.rs`), outside of `#[cfg(test)]` items:
//!   - nothing opens an OS socket, takes one over from a file descriptor, gives a socket type another
//!     name, or names a crate for raw system calls. `dialer.rs` may open sockets, but only in the
//!     functions in [`OPENERS`];
//!   - only `icmp_ping.rs` starts a program;
//!   - nothing reads `enable_ipv6`. That setting is about the node's own tailnet addresses, as
//!     `tailscale up` has no switch for the family of the forwarded traffic either. A dialer that
//!     followed it would turn a refusal into silence, or the reverse.
//!
//! WHAT IT CANNOT SEE: it reads tokens, not types. It stops an honest mistake, not somebody who hides
//! a call in a macro or behind another crate. It also cannot tell whether `dialer.rs` applies its
//! rules: the tests of that file and `ts_forwarder/tests/egress_guard.rs` do.

use crate::{Args, BoxResult};

/// The only file that may open sockets.
const DIALER: &str = "ts_forwarder/src/dialer.rs";

/// The functions of [`DIALER`] that open sockets: for IPv4 and IPv6 destinations, and to the upstream
/// proxy.
const OPENERS: &[&str] = &["connect_tcp", "connect_udp", "connect_through_proxy"];

/// The only file that may start a program, the system's `ping`.
const PING: &str = "ts_forwarder/src/icmp_ping.rs";

/// The actor that runs the forwarder.
const ACTOR: &str = "ts_runtime/src/forwarder_actor.rs";

/// Names that have no use but to open a socket, to take one over or to make raw system calls.
const FORBIDDEN: &[&str] = &[
    "TcpSocket",
    "TcpListener",
    "UnixStream",
    "UnixDatagram",
    "UnixListener",
    "ts_netns",
    "socket2",
    "mio",
    "libc",
    "nix",
    "rustix",
    "winapi",
    "windows_sys",
    "from_std",
    "from_raw_fd",
    "from_raw_socket",
    "FromRawFd",
    "FromRawSocket",
    "OwnedFd",
    "OwnedSocket",
];

/// Socket types that the forwarder also names in signatures. They must not be called or renamed.
const SOCKET_TYPES: &[&str] = &["TcpStream", "UdpSocket"];

/// A word or a sign of Rust source, and the number of its line.
#[derive(Clone, Copy, Debug)]
struct Token<'a> {
    text: &'a str,
    line: usize,
}

/// The number of bytes from the start of `s`, a string or a raw string, to its end. `None` if `s`
/// does not start with one.
fn string_len(s: &str) -> Option<usize> {
    let body = s.trim_start_matches(['b', 'c']);
    if s.len() - body.len() > 1 {
        return None;
    }
    let prefix = s.len() - body.len();
    if let Some(raw) = body.strip_prefix('r') {
        let hashes = raw.len() - raw.trim_start_matches('#').len();
        let text = raw[hashes..].strip_prefix('"')?;
        let end = format!("\"{}", "#".repeat(hashes));
        let len = text.find(&end).map_or(text.len(), |at| at + end.len());
        return Some(prefix + 1 + hashes + 1 + len);
    }
    let text = body.strip_prefix('"')?;
    Some(prefix + 1 + quoted_len(text, '"'))
}

/// The number of bytes in `text` up to and including the first `quote` that is not escaped.
fn quoted_len(text: &str, quote: char) -> usize {
    let mut escaped = false;
    for (at, c) in text.char_indices() {
        if c == quote && !escaped {
            return at + 1;
        }
        escaped = c == '\\' && !escaped;
    }
    text.len()
}

/// The number of bytes of the comment at the start of `s`. Block comments nest.
fn comment_len(s: &str) -> Option<usize> {
    if s.starts_with("//") {
        return Some(s.find('\n').unwrap_or(s.len()));
    }
    let mut rest = s.strip_prefix("/*")?;
    let mut depth = 1;
    while depth > 0 && !rest.is_empty() {
        if let Some(inner) = rest.strip_prefix("/*") {
            (depth, rest) = (depth + 1, inner);
        } else if let Some(outer) = rest.strip_prefix("*/") {
            (depth, rest) = (depth - 1, outer);
        } else {
            rest = &rest[rest.chars().next().map_or(0, char::len_utf8)..];
        }
    }
    Some(s.len() - rest.len())
}

/// The number of bytes of the character literal at the start of `s`. `None` for a lifetime.
fn char_len(s: &str) -> Option<usize> {
    let body = s.strip_prefix('b').unwrap_or(s).strip_prefix('\'')?;
    let mut chars = body.chars();
    let first = chars.next()?;
    (first == '\\' || chars.next() == Some('\''))
        .then(|| s.len() - body.len() + quoted_len(body, '\''))
}

/// Split Rust source into words, `::` and single signs, without comments, strings and characters.
fn tokens(source: &str) -> Vec<Token<'_>> {
    let is_word = |c: char| c == '_' || c.is_alphanumeric();
    let mut out = Vec::new();
    let (mut at, mut line) = (0, 1);
    while let Some(c) = source[at..].chars().next() {
        let rest = &source[at..];
        let (len, is_code) = if let Some(len) = comment_len(rest) {
            (len, false)
        } else if let Some(len) = string_len(rest).or_else(|| char_len(rest)) {
            (len, false)
        } else if is_word(c) {
            (rest.find(|c| !is_word(c)).unwrap_or(rest.len()), true)
        } else if rest.starts_with("::") {
            (2, true)
        } else {
            (c.len_utf8(), !c.is_whitespace())
        };
        let text = &rest[..len];
        if is_code {
            out.push(Token { text, line });
        }
        line += text.matches('\n').count();
        at += len;
    }
    out
}

/// Whether the tokens at the start of `tokens` are `texts`.
fn starts_with(tokens: &[Token<'_>], texts: &[&str]) -> bool {
    tokens.len() >= texts.len() && tokens.iter().zip(texts).all(|(t, text)| t.text == *text)
}

/// The number of tokens of the item at the start of `tokens`, with its attributes: up to its `;`, its `,` or the end of its
/// block. Too short a count is safe, because the rest of the item is then checked.
fn item_len(tokens: &[Token<'_>]) -> usize {
    let mut depth = 0usize;
    for (index, token) in tokens.iter().enumerate() {
        match token.text {
            "{" | "(" | "[" => depth += 1,
            "}" | ")" | "]" if depth == 0 => return index,
            "}" if depth == 1 => return index + 1,
            "}" | ")" | "]" => depth -= 1,
            ";" | "," if depth == 0 => return index + 1,
            _ => {}
        }
    }
    tokens.len()
}

/// Remove each item with a plain `#[cfg(test)]`, wherever it stands.
fn without_tests<'a>(tokens: &[Token<'a>]) -> Vec<Token<'a>> {
    const CFG_TEST: &[&str] = &["#", "[", "cfg", "(", "test", ")", "]"];
    let mut out = Vec::new();
    let mut rest = tokens;
    while let Some((first, tail)) = rest.split_first() {
        if !starts_with(rest, CFG_TEST) {
            out.push(*first);
            rest = tail;
            continue;
        }
        rest = &rest[CFG_TEST.len()..];
        rest = &rest[item_len(rest)..];
    }
    out
}

/// Whether the token at `index` calls or renames a socket type, or stands in a type alias.
fn uses_socket_type(tokens: &[Token<'_>], index: usize) -> bool {
    let text = |at: usize| tokens.get(at).map_or("", |t| t.text);
    // The sockets of the overlay netstack have the same names. They are no OS sockets.
    if index >= 2 && text(index - 1) == "::" && text(index - 2) == "netsock" {
        return false;
    }
    let mut next = index + 1;
    // `<UdpSocket>::bind`
    while text(next) == ">" {
        next += 1;
    }
    let is_alias = tokens[..index]
        .iter()
        .rev()
        .take_while(|t| !matches!(t.text, ";" | "{" | "}"))
        .any(|t| t.text == "type");
    matches!(text(next), "::" | "as") || is_alias
}

/// The lines of `source` that break a rule, numbered from 1. `path` starts at the root of the repo.
fn violations(path: &str, source: &str) -> Vec<(usize, String)> {
    let tokens = without_tests(&tokens(source));
    let mut lines: Vec<usize> = Vec::new();
    // The functions around the current token, each with the depth of its block.
    let mut functions: Vec<(&str, usize)> = Vec::new();
    let mut named = None;
    let mut depth = 0usize;
    for (index, token) in tokens.iter().enumerate() {
        match token.text {
            "fn" => named = tokens.get(index + 1).map(|t| t.text),
            // A function without a body.
            ";" => named = None,
            "{" => {
                depth += 1;
                functions.extend(named.take().map(|name| (name, depth)));
            }
            "}" => {
                functions.pop_if(|(_, at)| *at == depth);
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
        let opens = FORBIDDEN.contains(&token.text)
            || (SOCKET_TYPES.contains(&token.text) && uses_socket_type(&tokens, index));
        let may_open = path == DIALER && functions.iter().any(|(name, _)| OPENERS.contains(name));
        if (opens && !may_open)
            || (token.text == "Command" && path != PING)
            || token.text == "enable_ipv6"
        {
            lines.push(token.line);
        }
    }
    lines.dedup();
    let text = |line: usize| source.lines().nth(line - 1).unwrap_or_default().trim();
    lines
        .into_iter()
        .map(|line| (line, text(line).to_owned()))
        .collect()
}

pub fn run(_args: &Args) -> BoxResult<()> {
    let glob =
        globwalk::GlobWalkerBuilder::from_patterns("ts_forwarder/src", &["**/*.rs"]).build()?;
    let mut paths = vec![ACTOR.to_owned()];
    for entry in glob {
        // The separator is `\` on Windows.
        let path = entry?.path().to_string_lossy().replace('\\', "/");
        paths.push(path.trim_start_matches("./").to_owned());
    }
    if !paths.iter().any(|path| path == DIALER) {
        return Err(format!("{DIALER} not found: this check looks at nothing").into());
    }

    let mut hits: Vec<String> = Vec::new();
    for path in paths {
        let source = std::fs::read_to_string(&path)?;
        for (line, text) in violations(&path, &source) {
            hits.push(format!("{path}:{line}: {text}"));
        }
    }
    if !hits.is_empty() {
        eprintln!("The forwarder's egress rules are bypassed:");
        for hit in &hits {
            eprintln!("  {hit}");
        }
        eprintln!(
            "Open sockets for forwarded traffic only in {DIALER}, in {OPENERS:?}. Do not rename socket \
             types, and do not read enable_ipv6."
        );
        return Err("forwarder egress outside dialer.rs".into());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const UDP: &str = "ts_forwarder/src/udp.rs";

    const CLEAN: [usize; 0] = [];

    fn hits(path: &str, source: &str) -> Vec<usize> {
        let hits = violations(path, source);
        hits.into_iter().map(|(line, _)| line).collect()
    }

    /// Each of these opens a socket, or gets hold of one.
    #[test]
    fn a_socket_outside_the_dialer_is_a_violation() {
        for code in [
            "let s = tokio::net::UdpSocket::bind(addr).await?;",
            "let s = tokio::net::TcpStream::connect(addr).await?;",
            "let s = tokio::net::TcpSocket::new_v6()?;",
            "let s = std::net::TcpListener::bind(addr)?;",
            // Over several lines, with a comment between.
            "let s = tokio::net::UdpSocket::\n    bind(addr).await?;",
            "let s = tokio::net::UdpSocket\n    // the relay's\n    ::bind(addr).await?;",
            "let s = <tokio::net::UdpSocket>::bind(addr).await?;",
            // Under another name.
            "use tokio::net::UdpSocket as U;",
            "use tokio::net::{TcpStream as T, ToSocketAddrs};",
            "type U = tokio::net::UdpSocket;",
            "use tokio::net as n;\nfn f() { n::UdpSocket::bind(a); }",
            "use std::os::fd::{FromRawFd as F};",
            // Below tokio.
            "let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };",
            "use libc as c;",
            "let s = ts_netns::connect_tcp(addr).await?;",
            "use mio::net::*;",
            "let s = socket2::Socket::new(domain, ty, None)?;",
            "let s = std::net::UdpSocket::from_std(s);",
            "let s = Socket::from_std(s);",
            "let s = unsafe { Socket::from_raw_fd(fd) };",
        ] {
            assert!(!hits(UDP, code).is_empty(), "{code}");
            assert!(!hits(ACTOR, code).is_empty(), "{code}");
        }
    }

    #[test]
    fn a_line_is_reported_where_it_stands() {
        let code = "/* a\n b */\nlet s = \"\n\";\nlet s = UdpSocket::bind(a);\n";
        assert_eq!(
            violations(UDP, code),
            [(5, "let s = UdpSocket::bind(a);".to_owned())]
        );
    }

    /// The dialer opens sockets in a few functions, so that each dialer goes through them.
    #[test]
    fn the_dialer_opens_sockets_in_its_openers_only() {
        let open =
            |name: &str| format!("async fn {name}() {{ if a {{ UdpSocket::bind(a).await }} }}");
        for name in OPENERS {
            assert_eq!(hits(DIALER, &open(name)), CLEAN, "{name}");
            assert_eq!(hits(UDP, &open(name)), [1], "{name}");
        }
        assert_eq!(hits(DIALER, &open("dial_udp")), [1]);
        // The function has ended.
        let after = format!(
            "{}\nfn dial_udp() {{ UdpSocket::bind(a) }}",
            open("connect_udp")
        );
        assert_eq!(hits(DIALER, &after), [2]);
        // The name of the file alone does not count.
        assert_eq!(
            hits("ts_forwarder/src/new/dialer.rs", &open("connect_udp")),
            [1]
        );
    }

    /// What names a socket type without opening a socket, and what is no code.
    #[test]
    fn signatures_comments_and_strings_are_no_violation() {
        for code in [
            "async fn f(real: Arc<tokio::net::UdpSocket>) -> Result<tokio::net::TcpStream, E> {}",
            "use ts_netstack_smoltcp::netsock::TcpStream as Overlay;",
            "use ts_netstack_smoltcp::netsock::{TcpStream, UdpSocket};",
            "// UdpSocket::bind(addr), with enable_ipv6",
            "/* outer /* UdpSocket::bind(a) */ libc::socket() */",
            "let s = \"UdpSocket::bind \\\" libc::socket\";",
            "let s = r#\"a \" UdpSocket::bind\"#;",
            "struct PingCommand;",
        ] {
            assert_eq!(hits(UDP, code), CLEAN, "{code}");
        }
    }

    /// Only the item under `#[cfg(test)]` is left out, not what follows it.
    #[test]
    fn code_outside_of_test_items_is_checked() {
        let open = "fn f() { UdpSocket::bind(a); }";
        for before in [
            "// mod tests {",
            "/* #[cfg(test)] */",
            "const S: &str = \"#[cfg(test)] mod tests {\";",
            "#[cfg(test)]\nmod tests { fn t() { let c = '{'; let s = \"}\"; } }",
            "#[cfg(test)]\nmod tests;",
            "#[cfg(test)]\nuse a::b;",
            "#[cfg(test)]\n#[allow(dead_code)]\nconst A: [u8; 2] = [0; 2];",
            "struct S {\n#[cfg(test)] a: u8, }",
            "struct S {\n#[cfg(test)] a: u8 }",
            "let s = S {\n#[cfg(test)] a: 1, b:",
            "#[cfg(not(test))]",
            "#[cfg(any(test, unix))]",
        ] {
            let code = format!("{before}\n{open}\n");
            assert_eq!(hits(UDP, &code), [before.lines().count() + 1], "{before}");
        }
        for attributes in ["#[cfg(test)]", "#[cfg(test)]\n#[allow(dead_code)]"] {
            assert_eq!(
                hits(UDP, &format!("{attributes}\nmod tests {{ {open} }}")),
                CLEAN
            );
            assert_eq!(hits(UDP, &format!("{attributes}\n{open}")), CLEAN);
        }
    }

    #[test]
    fn a_lifetime_is_not_a_character() {
        let code =
            "fn f<'a>(x: &'a str) -> char { UdpSocket::bind(x); '\\'' }\nlet c = b'\"'; libc::x();";
        assert_eq!(hits(UDP, code), [1, 2]);
    }

    #[test]
    fn only_the_ping_relay_starts_a_program() {
        let code = "let c = tokio::process::Command::new(program);";
        assert_eq!(hits(UDP, code), [1]);
        assert_eq!(hits(PING, code), CLEAN);
    }

    #[test]
    fn reading_the_ipv6_setting_is_a_violation_everywhere() {
        let code = "fn connect_udp() { if config.enable_ipv6 {} }\n";
        for path in [UDP, DIALER, PING, ACTOR] {
            assert_eq!(hits(path, code), [1], "{path}");
        }
    }
}

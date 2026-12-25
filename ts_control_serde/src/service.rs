use alloc::borrow::Cow;

use serde::{Deserialize, Serialize};

/// The protocol that a running service uses to communicate. Most services use the
/// [`ServiceProto::Tcp`] or [`ServiceProto::Udp`] values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceProto<'a> {
    /// Standard TCP over either IPv4 or IPv6.
    Tcp,
    /// Standard UDP over either IPv4 or IPv6.
    Udp,
    /// A transport-layer protocol that provides access to a Tailscale node's PeerAPI service over
    /// IPv4.
    PeerApi4,
    /// A transport-layer protocol that provides access to a Tailscale node's PeerAPI service over
    /// IPv6.
    PeerApi6,
    /// A transport-layer protocol that provides DNS lookup proxying on Tailscale exit nodes for
    /// other nodes in the Tailnet.
    #[serde(rename = "peerapi-dns-proxy")]
    PeerApiDnsProxy,
    /// A protocol this client does not know, as the node that has the service names it. Go keeps
    /// it (`tailcfg.ServiceProto` is a `string`).
    #[serde(untagged)]
    Other(Cow<'a, str>),
}

impl Default for ServiceProto<'_> {
    /// Go's zero value, no protocol.
    fn default() -> Self {
        Self::Other(Cow::Borrowed(""))
    }
}

impl<'de: 'a, 'a> Deserialize<'de> for ServiceProto<'a> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = crate::util::text(deserializer)?;
        Ok(match &*text {
            "tcp" => Self::Tcp,
            "udp" => Self::Udp,
            "peerapi4" => Self::PeerApi4,
            "peerapi6" => Self::PeerApi6,
            "peerapi-dns-proxy" => Self::PeerApiDnsProxy,
            _ => Self::Other(text),
        })
    }
}

/// Represents a service running on a Tailscale node.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Service<'a> {
    /// The protocol that a running service uses to communicate. It's usually [`ServiceProto::Tcp`]
    /// or [`ServiceProto::Udp`].
    #[serde(borrow)]
    pub proto: ServiceProto<'a>,
    /// The transport-layer port number that the service is listening on.
    ///
    /// If [`Service::proto`] is [`ServiceProto::PeerApiDnsProxy`], this field must be set to `1`.
    #[serde(deserialize_with = "crate::util::null_to_default")]
    pub port: u16,
    /// Free-form textual description of the running service. Typically this is the name of the
    /// running service process.
    ///
    /// `#[serde(default)]` because Go `tailcfg.Service.Description` is `json:",omitempty"` — a real
    /// control plane omits it for peerapi services (`{"Proto":"peerapi4","Port":N}` with no
    /// `Description`), so without the default the whole `Hostinfo.Services` (and thus the netmap)
    /// fails to decode. (This was masked until the `Hostinfo` wire-key fix made `Services` actually
    /// decode.)
    #[serde(borrow, deserialize_with = "crate::util::text")]
    pub description: Cow<'a, str>,
}

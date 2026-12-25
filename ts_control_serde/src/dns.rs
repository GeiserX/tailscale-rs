use alloc::{borrow::Cow, collections::BTreeMap, string::ToString, vec::Vec};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::{Deserializer, Serializer};

/// DNS configuration.
///
/// The attributes give each field the decoder that takes what Go takes for it, `null` and escaped
/// text included (see [`crate::util`]). This whole struct is only reached when the parent
/// `MapResponse::dns_config` is `Some`, i.e. a present DNS snapshot; a `null` inner slice means "no
/// resolvers / no domains / …" (empty), never "unchanged" (that is the parent `Option` being `None`).
#[serde_with::apply(
    Vec<Option<Resolver<'a>>> => #[serde(borrow, deserialize_with = "crate::util::null_to_default")],
    Vec<Cow<'a, str>> => #[serde(borrow, deserialize_with = "crate::util::texts")],
)]
#[derive(serde::Deserialize, Debug, Clone, Default)]
#[serde(default, rename_all = "PascalCase")]
pub struct Config<'a> {
    /// DNS resolvers to use, in order of preference.
    pub resolvers: Vec<Option<Resolver<'a>>>,

    /// Map of DNS name suffixes to a set of resolvers to use.
    ///
    /// It is used to implement "split DNS" and other advanced DNS routing overlays.
    ///
    /// Map keys are FQDN suffixes; they may optional contain a trailing dot but no leading
    /// dot.
    ///
    /// If the value is `None` or empty, the suffix should still be handled by Tailscale's
    /// built-in resolver `100.100.100.100`, such as for the purpose of handling
    /// `extra_records`.
    #[serde(borrow, deserialize_with = "crate::util::text_map")]
    pub routes: BTreeMap<Cow<'a, str>, Option<Vec<Option<Resolver<'a>>>>>,

    /// Like [`resolvers`][Config::resolvers], but only used if split DNS is requested
    /// in a configuration that doesn't work yet without explicit default resolvers.
    ///
    /// See: <https://github.com/tailscale/tailscale/issues/1743>
    pub fallback_resolvers: Vec<Option<Resolver<'a>>>,

    /// Search domains to use.
    ///
    /// Must be FQDNs _without_ the trailing dot.
    #[serde(rename = "Domains")]
    pub search_domains: Vec<Cow<'a, str>>,

    /// Turns on MagicDNS, i.e. automatic resolution of hostnames for devices in the netmap.
    ///
    /// The legacy name in the Go codebase is `Proxied`.
    #[serde(rename = "Proxied", deserialize_with = "crate::util::null_to_default")]
    pub magic_dns: bool,

    /// The IP addresses of the global nameservers to use.
    #[deprecated = "only used when MapRequest.version ∈ [9, 14]"]
    #[serde(deserialize_with = "crate::util::addrs")]
    pub nameservers: Vec<IpAddr>,

    /// The set of DNS names for which control will assist with provisioning TLS certs.
    ///
    /// These names are FQDNs without trailing periods, and without any `_acme-challenge.`
    /// prefix.
    pub cert_domains: Vec<Cow<'a, str>>,

    /// Extra DNS records to add to the MagicDNS config.
    #[serde(borrow, deserialize_with = "crate::util::without_nulls")]
    pub extra_records: Vec<Record<'a>>,

    /// The DNS suffixes that the node, when being an exit node DNS proxy, should not
    /// answer.
    ///
    /// The entries do not contain trailing periods and are always all lowercase.
    ///
    /// If an entry starts with a period, it's a suffix match (but suffix ".a.b" doesn't
    /// match "a.b"; a prefix is required).
    ///
    /// If an entry does not start with a period, it's an exact match.
    ///
    /// Matches are case-insensitive.
    pub exit_node_filtered_set: Vec<Cow<'a, str>>,
}

/// Configuration for one DNS resolver.
#[derive(serde::Deserialize, serde::Serialize, Debug, Clone, Default)]
#[serde(rename_all = "PascalCase", default)]
pub struct Resolver<'a> {
    /// The address of the DNS resolver, as described by [`ResolverAddr`].
    #[serde(borrow, deserialize_with = "crate::util::null_to_default")]
    pub addr: ResolverAddr<'a>,

    /// Optional suggested resolution for a DNS-over-TLS or DNS-over-HTTPS resolver, if the
    /// URL doesn't reference an IP address directly.
    ///
    /// If empty, clients should use their local "classic" DNS resolver to look up the
    /// server IP.
    #[serde(deserialize_with = "crate::util::addrs")]
    pub bootstrap_resolution: Vec<IpAddr>,

    /// Continue using this resolver while an exit node is in use.
    ///
    /// Normally, DNS resolution is delegated to the exit node, but there are situations
    /// where it is preferable to still use a split DNS server and/or global DNS server
    /// instead.
    #[serde(deserialize_with = "crate::util::null_to_default")]
    pub use_with_exit_node: bool,
}

/// The address of a DNS resolver.
#[derive(Debug, Clone)]
pub enum ResolverAddr<'a> {
    /// Classic plaintext DNS on the given address.
    Plaintext(SocketAddr),

    /// DNS over HTTPS.
    ///
    /// As of 2022-09-08, only used for certain well-known resolvers, so bootstrapping isn't
    /// required.
    Https(Cow<'a, str>),

    /// DNS over HTTP over WireGuard.
    ///
    /// Implemented in the peer API for exit nodes and app connectors.
    HttpWireguard(Cow<'a, str>),

    /// DNS over TLS.
    Tls(Cow<'a, str>),

    /// Text that is none of these. Go keeps it, and its forwarder has no way to send to it.
    Other(Cow<'a, str>),
}

impl Default for ResolverAddr<'_> {
    /// Go's zero value, no address.
    fn default() -> Self {
        Self::Other(Cow::Borrowed(""))
    }
}

impl serde::Serialize for ResolverAddr<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            // Default port can be serialized as the plain IP representation
            Self::Plaintext(addr) if addr.port() == 53 => {
                addr.ip().to_string().serialize(serializer)
            }
            // Otherwise Go uses `net.ParseAddrPort`, which should be equivalent
            Self::Plaintext(addr) => addr.to_string().serialize(serializer),
            Self::HttpWireguard(addr) | Self::Tls(addr) | Self::Https(addr) | Self::Other(addr) => {
                addr.serialize(serializer)
            }
        }
    }
}

impl<'a, 'de: 'a> serde::Deserialize<'de> for ResolverAddr<'a> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let text = crate::util::text(deserializer)?;
        Ok(if text.starts_with("https://") {
            Self::Https(text)
        } else if text.starts_with("http://") {
            Self::HttpWireguard(text)
        } else if text.starts_with("tls://") {
            Self::Tls(text)
        } else if let Ok(ip) = text.parse::<IpAddr>() {
            Self::Plaintext(SocketAddr::new(ip, 53))
        } else if let Ok(addr) = text.parse::<SocketAddr>() {
            Self::Plaintext(addr)
        } else {
            Self::Other(text)
        })
    }
}

/// DNS record.
#[derive(Debug, Clone)]
pub enum Record<'a> {
    /// `A` record: bind an IPv4 address to a name.
    A {
        /// The fully-qualified domain name of the record to add.
        ///
        /// The trailing dot is optional.
        name: Cow<'a, str>,

        /// The IP address bound to `name`.
        value: Ipv4Addr,

        /// The raw wire `Type` field (for example `""` or `"A"`).
        raw_type: Cow<'a, str>,

        /// The raw wire `Value` field before IP parsing.
        raw_value: Cow<'a, str>,
    },
    /// `AAAA` record: bind an IPv6 address to a name.
    AAAA {
        /// The fully-qualified domain name of the record to add.
        ///
        /// The trailing dot is optional.
        name: Cow<'a, str>,

        /// The IP address bound to `name`.
        value: Ipv6Addr,

        /// The raw wire `Type` field (for example `""` or `"AAAA"`).
        raw_type: Cow<'a, str>,

        /// The raw wire `Value` field before IP parsing.
        raw_value: Cow<'a, str>,
    },
    /// Any other record: another type, or a value that is no address. Go ignores these
    /// (`ipn/ipnlocal/node_backend.go`, `dnsConfigForNetmap`).
    Other {
        /// The fully-qualified domain name of the record to add.
        ///
        /// The trailing dot is optional.
        name: Cow<'a, str>,
        /// The type of the record.
        ty: Cow<'a, str>,
        /// The value of the record.
        value: Cow<'a, str>,
    },
}

impl<'a, 'de: 'a> serde::Deserialize<'de> for Record<'a> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(serde::Deserialize, Default)]
        #[serde(rename_all = "PascalCase", default)]
        struct GenericRecord<'a> {
            #[serde(borrow, deserialize_with = "crate::util::text")]
            name: Cow<'a, str>,
            #[serde(borrow, deserialize_with = "crate::util::text")]
            value: Cow<'a, str>,
            #[serde(rename = "Type", borrow, deserialize_with = "crate::util::text")]
            ty: Cow<'a, str>,
        }

        let GenericRecord { name, value, ty } =
            <GenericRecord as serde::Deserialize>::deserialize(deserializer)?;

        // Go goes by the value for each of these types, so an "A" record can hold an IPv6 address.
        let ip = match &*ty {
            "" | "A" | "AAAA" => value.parse::<IpAddr>().ok(),
            _ => None,
        };
        Ok(match ip {
            Some(IpAddr::V4(ip)) => Record::A {
                name,
                value: ip,
                raw_type: ty,
                raw_value: value,
            },
            Some(IpAddr::V6(ip)) => Record::AAAA {
                name,
                value: ip,
                raw_type: ty,
                raw_value: value,
            },
            None => Record::Other { name, ty, value },
        })
    }
}

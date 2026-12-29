use ts_capabilityversion::CapabilityVersion;
use ts_control_serde::{Endpoint, HostInfo, MapRequest, NetInfo, Service};

/// Builder type for [`MapRequest`]s; smooths over the annoying parts of creating a request.
#[derive(Debug, Clone)]
pub struct MapRequestBuilder<'a> {
    req: MapRequest<'a>,
}

impl<'a> MapRequestBuilder<'a> {
    /// Create a new [`MapRequestBuilder`]. By default:
    /// - [`MapRequest::keep_alive`] is `false`
    /// - [`MapRequest::omit_peers`] is `true`
    /// - [`MapRequest::stream`] is `false`
    /// - [`MapRequest::host_info`]:
    ///     - [`HostInfo::hostname`] is populated from [`TailnetPeerConfig::hostname`]
    ///     - [`HostInfo::net_info`] is `None`, therefore:
    ///         - [`NetInfo::derp_latency`][crate::types::NetInfo::derp_latency] is not populated
    ///         - [`NetInfo::preferred_derp`][crate::types::NetInfo::preferred_derp] is not populated
    pub fn new(key_state: &ts_keys::NodeState) -> Self {
        Self {
            req: MapRequest {
                version: CapabilityVersion::CURRENT,

                // Advertise zstd response compression on every map request, matching Go
                // (`control/controlclient/direct.go` sets `request.Compress = "zstd"` unconditionally
                // for all client builds). Control then frames each `MapResponse` as an independent
                // zstd frame, which the map-poll reader (`tokio::map_stream`) decompresses. An empty
                // `Compress` (no compression) is itself an observable not-Go tell; "zstd" is what a
                // real `tailscaled`/`tsnet` node sends.
                compress: "zstd",

                keep_alive: false,
                omit_peers: true,
                stream: false,

                node_key: key_state.node_keys.public,
                disco_key: key_state.disco_keys.public,

                host_info: Some(HostInfo::default()),
                ..Default::default()
            },
        }
    }

    /// A builder over an empty request, used to read back the facets a caller sets, such as the
    /// `NetInfo` a register request carries too.
    #[cfg(feature = "async_tokio")]
    pub(crate) fn empty() -> Self {
        Self {
            req: MapRequest::default(),
        }
    }

    /// Consumes this [`MapRequestBuilder`] and returns a [`MapRequest`] with the configured
    /// values.
    pub fn build(self) -> MapRequest<'a> {
        self.req
    }

    /// Set the [`MapRequest::keep_alive`] field.
    pub fn keep_alive(mut self, value: bool) -> Self {
        self.req.keep_alive = value;
        self
    }

    /// Set the [`MapRequest::omit_peers`] field.
    pub fn omit_peers(mut self, value: bool) -> Self {
        self.req.omit_peers = value;
        self
    }

    /// Set the [`MapRequest::stream`] field.
    pub fn stream(mut self, value: bool) -> Self {
        self.req.stream = value;
        self
    }

    /// Set the [`HostInfo::hostname`] field.
    pub fn hostname(mut self, hostname: &'a str) -> Self {
        self.host_info_mut().hostname = Some(hostname.into());
        self
    }

    /// Set the [`NetInfo::preferred_derp`] field (inside [`MapRequest::host_info`] ->
    /// [`HostInfo::net_info`]).
    pub fn preferred_derp(mut self, value: ts_derp::RegionId) -> Self {
        self.net_info_mut().preferred_derp = Some(value.0.into());
        self
    }

    /// Set the [`NetInfo::working_udp`] field (Go `NetInfo.WorkingUDP`): whether the node has UDP
    /// internet connectivity, i.e. a STUN reflexive address was learned. A real `tailscaled` reports
    /// this; omitting it leaves control's NAT picture blank.
    pub fn working_udp(mut self, value: bool) -> Self {
        self.net_info_mut().working_udp = Some(value);
        self
    }

    /// Set the [`NetInfo::mapping_varies_by_dest_ip`] field (Go `NetInfo.MappingVariesByDestIP`):
    /// whether the NAT maps the bound socket to different reflexive addr:ports per destination
    /// (symmetric NAT). Mirrors magicsock's `is_symmetric_nat` determination.
    pub fn mapping_varies_by_dest_ip(mut self, value: bool) -> Self {
        self.net_info_mut().mapping_varies_by_dest_ip = Some(value);
        self
    }

    /// Set the [`NetInfo::working_ipv6`] field (Go `NetInfo.WorkingIPv6`): whether the host reaches
    /// the internet over IPv6.
    pub fn working_ipv6(mut self, value: bool) -> Self {
        self.net_info_mut().working_ipv6 = Some(value);
        self
    }

    /// Set the [`NetInfo::os_has_ipv6`] field (Go `NetInfo.OSHasIPv6`): whether the host has IPv6 at
    /// all.
    pub fn os_has_ipv6(mut self, value: bool) -> Self {
        self.net_info_mut().os_has_ipv6 = Some(value);
        self
    }

    /// Set the [`NetInfo::working_icmpv4`] field (Go `NetInfo.WorkingICMPv4`): whether a ping over IPv4
    /// got an answer.
    pub fn working_icmpv4(mut self, value: bool) -> Self {
        self.net_info_mut().working_icmpv4 = Some(value);
        self
    }

    /// Set the [`NetInfo::firewall_mode`] field (Go `NetInfo.FirewallMode`): which Linux firewall the
    /// node uses and why.
    pub fn firewall_mode(mut self, value: &'a str) -> Self {
        self.net_info_mut().firewall_mode = value.into();
        self
    }

    /// Set the [`NetInfo::upnp`] field (Go `NetInfo.UPnP`): whether UPnP-IGD is present on the LAN.
    pub fn upnp(mut self, value: bool) -> Self {
        self.net_info_mut().upnp = Some(value);
        self
    }

    /// Set the [`NetInfo::pmp`] field (Go `NetInfo.PMP`): whether NAT-PMP is present on the LAN.
    pub fn pmp(mut self, value: bool) -> Self {
        self.net_info_mut().pmp = Some(value);
        self
    }

    /// Set the [`NetInfo::pcp`] field (Go `NetInfo.PCP`): whether PCP is present on the LAN.
    pub fn pcp(mut self, value: bool) -> Self {
        self.net_info_mut().pcp = Some(value);
        self
    }

    /// Set the [`NetInfo::have_port_map`] field (Go `NetInfo.HavePortMap`): whether the node holds
    /// an open (and here: advertised) port mapping.
    pub fn have_port_map(mut self, value: bool) -> Self {
        self.net_info_mut().have_port_map = Some(value);
        self
    }

    /// Set the [`NetInfo::derp_latency`] field (inside [`MapRequest::host_info`] ->
    /// [`HostInfo::net_info`]).
    pub fn derp_latencies(mut self, value: impl IntoIterator<Item = (&'a str, f64)>) -> Self {
        self.net_info_mut().derp_latency = Some(
            value
                .into_iter()
                .map(|(region, latency)| (region.into(), latency))
                .collect(),
        );

        self
    }

    /// Advertise the node's magicsock UDP endpoints (ip:port candidates) to the control
    /// server so peers can learn where to attempt direct connections.
    pub fn endpoints(mut self, endpoints: impl IntoIterator<Item = Endpoint>) -> Self {
        self.req.endpoints = endpoints.into_iter().collect();
        self
    }

    /// Advertise the set of IP prefixes this node can route (`HostInfo.RoutableIPs`), so the
    /// control server can grant it as a subnet router and/or exit node. When the iterator yields
    /// nothing, the field is left as `None` and omitted from the wire request (advertise nothing).
    pub fn routable_ips(mut self, routes: impl IntoIterator<Item = ipnet::IpNet>) -> Self {
        let routes: alloc::vec::Vec<ipnet::IpNet> = routes.into_iter().collect();
        self.host_info_mut().routable_ips = (!routes.is_empty()).then_some(routes);
        self
    }

    /// Request to reattach to a prior map session (`MapRequest::map_session_handle` +
    /// `map_session_seq`), so a reconnect resumes the delta stream instead of cold-restarting.
    ///
    /// `handle` is the opaque session handle echoed by control in the first `MapResponse` of the
    /// previous session; `seq` is the last sequence number this client processed in that session.
    /// Control may honor the request (sending only `seq`-greater deltas) or ignore it and start a
    /// fresh session with a full netmap — either is safe. Only meaningful when
    /// [`stream`](Self::stream) is `true`. An empty `handle` leaves both fields at their defaults
    /// (start a new session).
    pub fn map_session(mut self, handle: &'a str, seq: i64) -> Self {
        self.req.map_session_handle = handle;
        self.req.map_session_seq = if handle.is_empty() { 0 } else { seq };
        self
    }

    /// Set the client application name (`HostInfo.App`) and IPN version (`HostInfo.IPNVersion`)
    /// that this node reports to control, so the tailnet admin can identify the client build.
    pub fn client_info(mut self, app: &'a str, ipn_version: &'a str) -> Self {
        let host_info = self.host_info_mut();
        host_info.app = app.into();
        host_info.ipn_version = ipn_version.into();
        self
    }

    /// Overlay the detected host-environment facts (`HostInfo.OS`/`OSVersion`/`GoArch`/`Machine`,
    /// plus `Package`/`Userspace`) onto the map request, so every map poll advertises the same dense,
    /// genuine-looking Hostinfo a Tailscale/tsnet node sends — not an empty `OS` with a crate-version
    /// `IPNVersion`. `IPNVersion` is also taken from `host` (its `version.Long()`-shaped value)
    /// rather than the `client_info` arg, so the two stay consistent.
    pub fn host_environment(mut self, host: &'a crate::hostinfo::HostInfoData) -> Self {
        let host_info = self.host_info_mut();
        host_info.ipn_version = host.ipn_version.as_str().into();
        host_info.os = host.os.as_str().into();
        host_info.os_version = host.os_version.as_str().into();
        host_info.go_arch = host.go_arch.as_str().into();
        host_info.go_version = host.go_version.as_str().into();
        host_info.machine = host.machine.as_str().into();
        host_info.distro = host.distro.as_str().into();
        host_info.distro_version = host.distro_version.as_str().into();
        host_info.distro_code_name = host.distro_code_name.as_str().into();
        host_info.container = host.container;
        host_info.env = host.env;
        host_info.cloud = host.cloud.as_str().into();
        host_info.package = crate::hostinfo::PACKAGE_TSNET.into();
        host_info.userspace = Some(true);
        self
    }

    /// Advertise the set of ACL tags this node wants to claim (`HostInfo.RequestTags`), so a
    /// tag-keyed control ACL (e.g. a self-hosted control plane's route auto-approver) can match it. When the
    /// iterator yields nothing, the field is left as `None` and omitted from the wire request
    /// (claim no tags).
    pub fn request_tags(mut self, tags: impl IntoIterator<Item = &'a str>) -> Self {
        let tags: alloc::vec::Vec<_> = tags.into_iter().map(Into::into).collect();
        self.host_info_mut().request_tags = (!tags.is_empty()).then_some(tags);
        self
    }

    /// Advertise the services this node runs (`HostInfo.Services`), so peers and control can
    /// discover this node's peerAPI port and whether it proxies DNS as an exit node. When the
    /// iterator yields nothing, the field is left as `None` and omitted from the wire request
    /// (advertise no services).
    pub fn services(mut self, services: impl IntoIterator<Item = Service<'a>>) -> Self {
        let services: alloc::vec::Vec<Service<'a>> = services.into_iter().collect();
        self.host_info_mut().services = (!services.is_empty()).then_some(services);
        self
    }

    /// Ask control to wire this node up server-side for Tailscale Funnel
    /// (`HostInfo.WireIngress`, capver 113), so the DNS/ingress records a Funnel node needs are
    /// provisioned even when no Funnel endpoint is currently live. Mirrors Go `tsnet`'s
    /// "would like to be wired up for Funnel" signal (`ipn/ipnlocal/serve.go:1900-1911`).
    pub fn wire_ingress(mut self, value: bool) -> Self {
        self.host_info_mut().wire_ingress = value;
        self
    }

    /// Signal that this node currently has at least one live Tailscale Funnel endpoint
    /// (`HostInfo.IngressEnabled`), set while a [`crate::listen_funnel`] listener is active. Unlike
    /// [`wire_ingress`](Self::wire_ingress) (the "would like to be wired up" hint), this advertises
    /// that public ingress is *actually* being served, so control routes Funnel traffic to this node
    /// via its ingress relay. Per Go's optimization, `IngressEnabled` implies `WireIngress`, so the
    /// caller sends this *instead of* `WireIngress` when a Funnel listener is up. Defaults unset
    /// (no live endpoint) — fail-closed: a node only advertises ingress while it can serve it.
    pub fn ingress_enabled(mut self, value: bool) -> Self {
        self.host_info_mut().ingress_enabled = value;
        self
    }

    /// Advertise whether this node is willing to relay traffic for other peers as a peer relay
    /// server (`HostInfo.PeerRelay`, Go `ipn/ipnlocal/local.go:7102-7103`).
    pub fn peer_relay(mut self, value: bool) -> Self {
        self.host_info_mut().peer_relay = value;
        self
    }

    /// Advertise whether this node is acting as an **app connector** (`HostInfo.AppConnector`),
    /// mirroring Go's `applyPrefsToHostinfoLocked` (`hi.AppConnector.Set(prefs.AppConnector().Advertise)`).
    /// Go calls `.Set(advertise)` **unconditionally**, so a default Go/tsnet node always sends the key:
    /// `true` → `AppConnector:true`, and `false` (the default) → `AppConnector:false` — NOT omitted.
    /// Go's `opt.Bool` `omitzero` only drops the key when it was never `Set` (the empty string); a
    /// `.Set(false)` is a non-empty value that marshals to `false`. So we set `Some(value)` (never
    /// `None` on this path): `false` serializes to `"AppConnector":false` to match Go's wire bytes
    /// byte-for-byte — omitting it would be a not-tailscaled fingerprint tell (a default node that
    /// advertises a dense Hostinfo but is *missing* `AppConnector` where Go always has it). Same
    /// `Some(false)`-is-a-real-signal reasoning as [`HostInfo::container`][ts_control_serde::HostInfo].
    /// This advertises only the capability bool — the app-connector data path (domain routes / 4via6)
    /// is a separate subsystem.
    pub fn app_connector(mut self, value: bool) -> Self {
        self.host_info_mut().app_connector = Some(value);
        self
    }

    /// Advertise that this node accepts admin-console-triggered remote updates
    /// (`HostInfo.AllowsUpdate`), mirroring Go's `applyPrefsToHostinfoLocked`
    /// (`hi.AllowsUpdate = … || prefs.AutoUpdate().Apply.EqualBool(true)`). `false` (the default)
    /// leaves the bool unset and the field is omitted from the wire request (the crate's
    /// `skip_serializing_if = is_default` rule for bools). This fork runs no updater; the flag only
    /// advertises that the node *would* accept a remote update trigger.
    pub fn allows_update(mut self, value: bool) -> Self {
        self.host_info_mut().allows_update = value;
        self
    }

    /// Advertise that this node lets the tailnet admin manage it through the c2n
    /// `/remoteapi/localapi/*` proxy (`HostInfo.RemoteConfig`, capability version 142). Pass
    /// [`Config::advertises_remote_config`](crate::Config::advertises_remote_config), as Go's
    /// `applyPrefsToHostinfoLocked` sets `hi.RemoteConfig` from the pref and the registered
    /// handler. `false` (the default) omits the field, a Go `omitzero` bool.
    pub fn remote_config(mut self, value: bool) -> Self {
        self.host_info_mut().remote_config = value;
        self
    }

    /// Set the opaque VIP-services hash this node advertises (`HostInfo.ServicesHash`), the
    /// advertise-side signal that tells control to (re)fetch the node's hosted VIP-service list via
    /// the c2n `GET /vip-services` endpoint when it changes. Compute it with
    /// [`crate::services_hash`] over [`Config::advertised_vip_services`](crate::Config::advertised_vip_services).
    /// An empty string (the default / no-services-advertised case) leaves the wire field omitted, so
    /// non-advertising nodes are byte-for-byte unchanged.
    pub fn services_hash(mut self, hash: &'a str) -> Self {
        self.host_info_mut().services_hash = hash.into();
        self
    }

    /// Advertise this node's SSH host public keys (`HostInfo.sshHostKeys`) while a Tailscale SSH
    /// server is running, mirroring Go `ipn/ipnlocal/local.go:7087-7100` (`hi.SSH_HostKeys`) and
    /// `ssh/tailssh/hostkeys.go:43-53`. Each entry is an OpenSSH authorized-key line (trimmed).
    /// An empty iterator leaves the field `None` so it is omitted from the wire request.
    pub fn ssh_host_keys(mut self, keys: impl IntoIterator<Item = &'a str>) -> Self {
        let keys: alloc::vec::Vec<_> = keys.into_iter().map(Into::into).collect();
        self.host_info_mut().ssh_host_keys = (!keys.is_empty()).then_some(keys);
        self
    }

    fn host_info_mut(&mut self) -> &mut HostInfo<'a> {
        self.req.host_info.get_or_insert_default()
    }

    fn net_info_mut(&mut self) -> &mut NetInfo<'a> {
        self.host_info_mut().net_info.get_or_insert_default()
    }
}

#[cfg(test)]
mod tests {
    use ts_control_serde::EndpointType;

    use super::*;

    /// Every map request must advertise `Compress = "zstd"` (Go sets `request.Compress = "zstd"`
    /// unconditionally in `control/controlclient/direct.go`). An empty `Compress` is an observable
    /// not-Go tell, and control would then reply uncompressed while our reader expects zstd frames.
    /// Pinned on the freshly-built request (the default the streaming poll and every side command
    /// inherit).
    #[test]
    fn new_advertises_zstd_compression() {
        let node_state = ts_keys::NodeState::generate();
        let req = MapRequestBuilder::new(&node_state).build();
        assert_eq!(req.compress, "zstd");

        // And it survives serialization as the Go wire key `Compress` (not omitted): a real
        // `tailscaled`/`tsnet` node always sends it.
        let value = serde_json::to_value(&req).unwrap();
        assert_eq!(
            value.get("Compress").and_then(serde_json::Value::as_str),
            Some("zstd"),
        );
    }

    /// The builder must declare [`CapabilityVersion::CURRENT`]. `MapRequest::default()` now
    /// carries version 0 (Go's zero value), so a builder that stopped setting it would silently
    /// declare no capability version on every map poll.
    #[test]
    fn new_declares_current_capability_version() {
        let node_state = ts_keys::NodeState::generate();
        let req = MapRequestBuilder::new(&node_state).build();
        assert_eq!(req.version, CapabilityVersion::CURRENT);

        let value = serde_json::to_value(&req).unwrap();
        assert_eq!(
            value.get("Version").and_then(serde_json::Value::as_u64),
            Some(u64::from(u16::from(CapabilityVersion::CURRENT))),
        );
    }

    #[test]
    fn endpoints_setter_populates_request() {
        let node_state = ts_keys::NodeState::generate();

        let endpoint = Endpoint {
            endpoint: "203.0.113.7:41641".parse().unwrap(),
            ty: EndpointType::Stun,
        };

        let req = MapRequestBuilder::new(&node_state)
            .endpoints([endpoint])
            .build();

        assert_eq!(req.endpoints.len(), 1);
        assert_eq!(req.endpoints[0], endpoint);
    }

    #[test]
    fn routable_ips_setter_populates_host_info() {
        let node_state = ts_keys::NodeState::generate();

        let route: ipnet::IpNet = "10.0.0.0/24".parse().unwrap();
        let req = MapRequestBuilder::new(&node_state)
            .routable_ips([route])
            .build();

        assert_eq!(
            req.host_info.unwrap().routable_ips,
            Some(alloc::vec![route])
        );
    }

    #[test]
    fn routable_ips_setter_empty_leaves_field_none() {
        let node_state = ts_keys::NodeState::generate();

        let req = MapRequestBuilder::new(&node_state).routable_ips([]).build();

        // Empty advertise set: the field stays None and is omitted from the wire request.
        assert_eq!(req.host_info.unwrap().routable_ips, None);
    }

    /// The `hostname` setter populates `HostInfo.hostname` — the mechanism a runtime
    /// `Device::set_hostname` relies on (its side-MapRequest carries the new name here).
    #[test]
    fn hostname_setter_populates_host_info() {
        let node_state = ts_keys::NodeState::generate();

        let req = MapRequestBuilder::new(&node_state)
            .hostname("my-new-host")
            .build();

        assert_eq!(
            req.host_info.unwrap().hostname.as_deref(),
            Some("my-new-host")
        );
    }

    #[test]
    fn request_tags_setter_populates_host_info() {
        let node_state = ts_keys::NodeState::generate();

        let req = MapRequestBuilder::new(&node_state)
            .request_tags(["tag:exit", "tag:server"])
            .build();

        assert_eq!(
            req.host_info.unwrap().request_tags,
            Some(alloc::vec!["tag:exit".into(), "tag:server".into()])
        );
    }

    #[test]
    fn request_tags_setter_empty_leaves_field_none() {
        let node_state = ts_keys::NodeState::generate();

        let req = MapRequestBuilder::new(&node_state).request_tags([]).build();

        // Empty tag set: the field stays None and is omitted from the wire request.
        assert_eq!(req.host_info.unwrap().request_tags, None);
    }

    #[test]
    fn wire_ingress_setter_populates_host_info() {
        let node_state = ts_keys::NodeState::generate();

        let req = MapRequestBuilder::new(&node_state)
            .wire_ingress(true)
            .build();
        let hi = req.host_info.unwrap();
        // WireIngress is the capver-113 "wire me up for Funnel" signal; IngressEnabled (endpoints
        // actually live) is set on its own.
        assert!(hi.wire_ingress);
        assert!(!hi.ingress_enabled);
    }

    #[test]
    fn wire_ingress_setter_defaults_false() {
        let node_state = ts_keys::NodeState::generate();

        let req = MapRequestBuilder::new(&node_state).build();
        assert!(!req.host_info.unwrap().wire_ingress);
    }

    /// `app_connector(true)` sets `HostInfo.AppConnector = Some(true)`, mirroring Go's
    /// `hi.AppConnector.Set(prefs.AppConnector().Advertise)`. The serialized wire key is `AppConnector`
    /// carrying the JSON bool `true`.
    #[test]
    fn app_connector_setter_populates_host_info_and_wire_key() {
        let node_state = ts_keys::NodeState::generate();

        let req = MapRequestBuilder::new(&node_state)
            .app_connector(true)
            .build();
        let hi = req.host_info.unwrap();
        assert_eq!(hi.app_connector, Some(true));

        let v = serde_json::to_value(&hi).unwrap();
        assert_eq!(
            v.get("AppConnector").and_then(serde_json::Value::as_bool),
            Some(true),
            "AppConnector is a JSON bool under the Go wire key `AppConnector`"
        );
    }

    /// `app_connector(false)` sends `AppConnector:false` — NOT omitted. Go calls
    /// `hi.AppConnector.Set(advertise)` unconditionally, and `.Set(false)` is a non-empty `opt.Bool`
    /// that marshals to `false` (only a never-`Set` `opt.Bool` is `omitzero`-dropped). So a default Go
    /// node always sends the key; a fork node that omitted it would be a not-tailscaled tell. The
    /// register + streaming-map paths always call `.app_connector(...)`, so the wire always carries it.
    #[test]
    fn app_connector_false_sends_false_wire_key() {
        let node_state = ts_keys::NodeState::generate();

        // Explicit false -> Some(false) -> "AppConnector":false on the wire (matches Go .Set(false)).
        let req = MapRequestBuilder::new(&node_state)
            .app_connector(false)
            .build();
        let hi = req.host_info.unwrap();
        assert_eq!(hi.app_connector, Some(false));
        let v = serde_json::to_value(&hi).unwrap();
        assert_eq!(
            v.get("AppConnector").and_then(serde_json::Value::as_bool),
            Some(false),
            "a non-advertising node sends AppConnector:false (Go .Set(false)), not an omitted key"
        );

        // The bare builder default (setter never called) leaves it None — but the actual register and
        // map-poll paths always send `AppConnector:false` (`.app_connector(false)`), so this
        // never-set state is not what reaches control.
        let req = MapRequestBuilder::new(&node_state).build();
        assert_eq!(req.host_info.unwrap().app_connector, None);
    }

    /// `allows_update(true)` sets `HostInfo.AllowsUpdate = true`, mirroring Go's
    /// `hi.AllowsUpdate = … || prefs.AutoUpdate().Apply.EqualBool(true)`. The serialized wire key is
    /// `AllowsUpdate` carrying the JSON bool `true`.
    #[test]
    fn allows_update_setter_populates_host_info_and_wire_key() {
        let node_state = ts_keys::NodeState::generate();

        let req = MapRequestBuilder::new(&node_state)
            .allows_update(true)
            .build();
        let hi = req.host_info.unwrap();
        assert!(hi.allows_update);

        let v = serde_json::to_value(&hi).unwrap();
        assert_eq!(
            v.get("AllowsUpdate").and_then(serde_json::Value::as_bool),
            Some(true),
            "AllowsUpdate is a JSON bool under the Go wire key `AllowsUpdate`"
        );
    }

    /// `allows_update(false)` (and the default) leaves the bool unset, so it is omitted from the wire
    /// request (the crate's `skip_serializing_if = is_default` rule for bools).
    #[test]
    fn allows_update_false_omits_wire_key() {
        let node_state = ts_keys::NodeState::generate();

        let req = MapRequestBuilder::new(&node_state)
            .allows_update(false)
            .build();
        let hi = req.host_info.unwrap();
        assert!(!hi.allows_update);
        let v = serde_json::to_value(&hi).unwrap();
        assert!(v.get("AllowsUpdate").is_none());

        // Default (setter never called) is also false.
        let req = MapRequestBuilder::new(&node_state).build();
        assert!(!req.host_info.unwrap().allows_update);
    }

    #[test]
    fn services_hash_setter_populates_host_info() {
        let node_state = ts_keys::NodeState::generate();

        let req = MapRequestBuilder::new(&node_state)
            .services_hash("deadbeef")
            .build();
        assert_eq!(req.host_info.unwrap().services_hash, "deadbeef");
    }

    #[test]
    fn services_hash_setter_defaults_empty() {
        let node_state = ts_keys::NodeState::generate();

        let req = MapRequestBuilder::new(&node_state).build();
        // Empty hash = no VIP services advertised; the field is omitted from the wire request.
        assert_eq!(req.host_info.unwrap().services_hash, "");
    }

    #[test]
    fn map_session_setter_populates_resume_fields() {
        let node_state = ts_keys::NodeState::generate();

        let req = MapRequestBuilder::new(&node_state)
            .map_session("sess-abc", 42)
            .build();

        assert_eq!(req.map_session_handle, "sess-abc");
        assert_eq!(req.map_session_seq, 42);
    }

    #[test]
    fn map_session_empty_handle_zeroes_seq() {
        let node_state = ts_keys::NodeState::generate();

        // No prior session: a stray seq must not be sent without a handle (control would ignore
        // it, but we keep the wire request clean and unambiguous).
        let req = MapRequestBuilder::new(&node_state)
            .map_session("", 99)
            .build();

        assert_eq!(req.map_session_handle, "");
        assert_eq!(req.map_session_seq, 0);
    }

    /// `host_environment` populates the loud identity fields (OS, IPNVersion, GoVersion, Machine,
    /// Package, Userspace). Every map request — including the side-command (SetDerpHomeRegion /
    /// SetEndpoints / SetRoutableIPs / SetHostname) requests, not just the streaming re-register —
    /// must carry these, mirroring Go attaching the full `hostInfoLocked()` to every `sendMapRequest`.
    /// A request built WITHOUT `host_environment` carries an empty Hostinfo (blank OS/IPNVersion),
    /// which is the regression this guards: the side arms now all call `.host_environment(&host)`.
    #[test]
    fn host_environment_populates_identity_fields() {
        let node_state = ts_keys::NodeState::generate();
        let host = crate::hostinfo::HostInfoData::detect();

        // With host_environment (what every arm now does): identity fields are populated.
        let with = MapRequestBuilder::new(&node_state)
            .host_environment(&host)
            .build();
        let hi = with.host_info.expect("host_info present");
        assert!(!hi.os.is_empty(), "OS must be populated");
        assert!(!hi.ipn_version.is_empty(), "IPNVersion must be populated");
        assert_eq!(hi.package, crate::hostinfo::PACKAGE_TSNET);
        assert_eq!(hi.userspace, Some(true));

        // Without it (the pre-fix side-arm behavior): the loud fields are empty — the tell this
        // fixes. (Asserted so the contrast is explicit and a future drop of host_environment from an
        // arm visibly regresses to this.)
        let without = MapRequestBuilder::new(&node_state).routable_ips([]).build();
        let bare = without.host_info.unwrap_or_default();
        assert!(bare.os.is_empty() && bare.ipn_version.is_empty());
    }

    /// `host_environment` forwards Linux distro, container, env and cloud metadata onto the wire
    /// `HostInfo` (`Distro`, `DistroVersion`, `DistroCodeName`, `Container`, `Env`, `Cloud`),
    /// matching Go `hostinfo.New()` (`hostinfo/hostinfo.go:48-69`).
    #[test]
    fn host_environment_forwards_distro_and_cloud_fields() {
        let node_state = ts_keys::NodeState::generate();
        let mut host = crate::hostinfo::HostInfoData::detect();
        host.distro = "ubuntu".into();
        host.distro_version = "24.04".into();
        host.distro_code_name = "noble".into();
        host.container = Some(true);
        host.env = ts_control_serde::EnvType::Kubernetes;
        host.cloud = "aws".into();

        let req = MapRequestBuilder::new(&node_state)
            .host_environment(&host)
            .build();
        let v = serde_json::to_value(req.host_info.unwrap()).unwrap();
        assert_eq!(v["Distro"], "ubuntu");
        assert_eq!(v["DistroVersion"], "24.04");
        assert_eq!(v["DistroCodeName"], "noble");
        assert_eq!(v["Container"], true);
        assert_eq!(v["Env"], "k8s");
        assert_eq!(v["Cloud"], "aws");
    }

    /// `ssh_host_keys` sets `HostInfo.sshHostKeys` (Go `ipn/ipnlocal/local.go:7087-7100`,
    /// `ssh/tailssh/hostkeys.go:43-53`), and an empty iterator omits the wire key.
    #[test]
    fn ssh_host_keys_setter_populates_and_omits_when_empty() {
        let node_state = ts_keys::NodeState::generate();
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey";

        let with = MapRequestBuilder::new(&node_state)
            .ssh_host_keys([key])
            .build();
        let hi = with.host_info.unwrap();
        assert_eq!(hi.ssh_host_keys, Some(alloc::vec![key.into()]));
        let v = serde_json::to_value(&hi).unwrap();
        assert_eq!(v["sshHostKeys"], serde_json::json!([key]));

        let empty = MapRequestBuilder::new(&node_state)
            .ssh_host_keys(core::iter::empty())
            .build();
        let hi = empty.host_info.unwrap();
        assert_eq!(hi.ssh_host_keys, None);
        let v = serde_json::to_value(&hi).unwrap();
        assert!(v.get("sshHostKeys").is_none());
    }
}

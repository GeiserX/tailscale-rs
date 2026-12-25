use alloc::collections::BTreeMap;

use ts_derp::TlsValidationConfig;

/// The full derp state, a map of [`ts_derp::RegionId`]s to [`Region`]s.
pub type Map = BTreeMap<ts_derp::RegionId, Region>;

/// Convert a derp map from the [`ts_control_serde`] representation to the [`ts_derp`]
/// representation.
pub fn convert_derp_map(
    derp_map: &ts_control_serde::DerpMap<'_>,
) -> impl Iterator<Item = (ts_derp::RegionId, Region)> {
    derp_map.regions.iter().flatten().map(|(id, region)| {
        let id = ts_derp::RegionId((*id).into());
        let region: Region = region.into();

        (id, region)
    })
}

/// A single derp [`Region`], holding the region info and all the server info.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Region {
    /// The info for this region.
    pub info: ts_derp::RegionInfo,

    /// Servers in this region.
    pub servers: Vec<ts_derp::ServerConnInfo>,
}

impl From<&ts_control_serde::DerpRegion<'_>> for Region {
    fn from(region: &ts_control_serde::DerpRegion<'_>) -> Self {
        let info = region_info(region);
        let servers = region.nodes.iter().map(server).collect();

        Region { info, servers }
    }
}

fn region_info(region: &ts_control_serde::DerpRegion) -> ts_derp::RegionInfo {
    ts_derp::RegionInfo {
        name: region.name.to_string(),
        code: region.code.to_string(),
        no_measure_no_home: region.no_measure_no_home,
        #[allow(deprecated)]
        avoid: region.avoid,
    }
}

fn server(server: &ts_control_serde::DerpServer) -> ts_derp::ServerConnInfo {
    const DEFAULT_TLS_PORT: u16 = 443;

    let https_port = match server.derp_port {
        0 => DEFAULT_TLS_PORT,
        port => port,
    };

    #[cfg_attr(not(feature = "insecure-derp"), allow(unused_mut))]
    let mut tls_config = TlsValidationConfig::from_str(
        server.cert_name.as_deref().unwrap_or_default(),
        &server.hostname,
    );

    #[cfg(feature = "insecure-derp")]
    if server.insecure_for_tests {
        tls_config = TlsValidationConfig::InsecureForTests;
    };

    ts_derp::ServerConnInfo {
        hostname: server.hostname.to_string(),
        https_port,
        stun_port: server.stun_port.into(),
        supports_port_80: server.can_port_80,

        ipv4: convert_ip_usage(server.ipv4),
        ipv6: convert_ip_usage(server.ipv6),

        stun_only: server.stun_only,

        tls_validation_config: tls_config,
    }
}

fn convert_ip_usage<T>(ip: ts_control_serde::DerpIpUsage<T>) -> ts_derp::IpUsage<T>
where
    T: Copy,
{
    match ip {
        ts_control_serde::DerpIpUsage::Disable => ts_derp::IpUsage::Disable,
        ts_control_serde::DerpIpUsage::UseDns => ts_derp::IpUsage::UseDns,
        ts_control_serde::DerpIpUsage::FixedAddr(ip) => ts_derp::IpUsage::FixedAddr(ip),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A port is a number in JSON, so any number decodes. One that is no port loses its server,
    /// not the region or the map. A STUN-only server stays: its DERP port is not used.
    #[test]
    fn a_server_without_a_valid_port_is_left_out() {
        let region: ts_control_serde::DerpRegion<'_> = serde_json::from_str(
            r#"{"RegionID": 1, "RegionCode": "r", "RegionName": "R", "Nodes": [
                {"Name": "a", "RegionID": 1, "HostName": "a.example.com"},
                {"Name": "b", "RegionID": 1, "HostName": "b.example.com", "DERPPort": 70000},
                {"Name": "c", "RegionID": 1, "HostName": "c.example.com", "DERPPort": -1},
                {"Name": "d", "RegionID": 1, "HostName": "d.example.com", "DERPPort": 8443},
                {"Name": "e", "RegionID": 1, "HostName": "e.example.com", "DERPPort": 70000,
                 "STUNOnly": true}
            ]}"#,
        )
        .unwrap();
        let servers: Vec<_> = Region::from(&region)
            .servers
            .into_iter()
            .map(|server| (server.hostname, server.https_port, server.stun_only))
            .collect();
        assert_eq!(
            servers,
            [
                ("a.example.com".into(), 443, false),
                ("d.example.com".into(), 8443, false),
                ("e.example.com".into(), 443, true)
            ]
        );
    }
}

use std::ffi::c_char;

use crate::{keys::persisted_key_state, util};

/// Tailscale configuration.
///
/// This struct is safe to zero-initialize, in which case default values will be used.
/// You _must_ actually zero-initialize this struct in this case (`struct ts_config config = {0};`);
/// an uninitialized declaration (`struct ts_config config;`) is insufficient and may invoke UB.
///
/// On the Rust side, the [`Default`] instance for this type is equivalent to a C-side zero-
/// init.
#[derive(Default)]
#[repr(C)]
pub struct config<'a> {
    /// The control server URL to use.
    ///
    /// May be `NULL` or `""` to use the default value. Non-UTF-8 or malformed URLs cause
    /// [`ts_init`](crate::ts_init) to fail and return `NULL`.
    pub control_server_url: *const c_char,

    /// The hostname to use. This will be the device's MagicDNS name, if it's available.
    ///
    /// May be `NULL` to use the default (the OS-reported hostname). Non-UTF-8 text causes
    /// [`ts_init`](crate::ts_init) to fail and return `NULL`.
    pub hostname: *const c_char,

    /// An array of tags to be requested.
    ///
    /// Use `NULL` as the sentinel for the end of the array.
    ///
    /// May be `NULL` to indicate that no tags are requested. Every non-`NULL` entry must be valid
    /// UTF-8; otherwise [`ts_init`](crate::ts_init) fails and returns `NULL`.
    pub tags: *const *const c_char,

    /// The client name to report to the control server. This is reported as `Hostinfo.App`.
    ///
    /// May be `NULL` to use the default (`ts_ffi`). Non-UTF-8 text causes
    /// [`ts_init`](crate::ts_init) to fail and return `NULL`.
    pub client_name: *const c_char,

    /// The key state to use.
    ///
    /// If `NULL`, ephemeral key state is generated.
    pub key_state: Option<&'a mut persisted_key_state>,

    /// Whether to accept (and route to) subnet routes advertised by peers (`--accept-routes`).
    ///
    /// Defaults to `false`.
    pub accept_routes: bool,

    /// Exit-node selector string (`--exit-node`): a tailnet IP or MagicDNS name.
    ///
    /// May be `NULL` (the default) for no exit node. Non-UTF-8 text causes
    /// [`ts_init`](crate::ts_init) to fail and return `NULL`. Parsing valid UTF-8 is infallible: a
    /// non-IP string is treated as a MagicDNS name.
    pub exit_node: *const c_char,

    /// Subnet routes to advertise (`--advertise-routes`), as a `NULL`-terminated array of CIDR
    /// strings (e.g. `"10.0.0.0/24"`).
    ///
    /// May be `NULL` for no advertised routes. Every non-`NULL` entry must be valid UTF-8 and a
    /// valid CIDR prefix; otherwise [`ts_init`](crate::ts_init) fails and returns `NULL`. IPv4 and
    /// IPv6 prefixes are advertised. A valid prefix that is never forwarded, such as link-local,
    /// is dropped with a warning.
    pub advertise_routes: *const *const c_char,

    /// Whether to advertise this node as an exit node (`--advertise-exit-node`).
    ///
    /// Defaults to `false`.
    pub advertise_exit_node: bool,

    /// TCP ports the inbound forwarder splices to real OS sockets, for every advertised route.
    ///
    /// Points to `forward_tcp_ports_len` `uint16_t` values. May be `NULL` (with len 0) for none.
    pub forward_tcp_ports: *const u16,
    /// Number of entries in [`forward_tcp_ports`](Self::forward_tcp_ports).
    pub forward_tcp_ports_len: usize,

    /// UDP ports the inbound forwarder splices to real OS sockets, for every advertised route.
    ///
    /// Points to `forward_udp_ports_len` `uint16_t` values. May be `NULL` (with len 0) for none.
    pub forward_udp_ports: *const u16,
    /// Number of entries in [`forward_udp_ports`](Self::forward_udp_ports).
    pub forward_udp_ports_len: usize,

    /// Forward **all** TCP/UDP ports on every advertised route (like a Go subnet router). When
    /// `true`, the explicit port sets are ignored. Defaults to `false`.
    pub forward_all_ports: bool,

    /// Whether exit-node (`0.0.0.0/0`) inbound flows actually egress via this host's real origin
    /// IP. Anti-leak opt-in, separate from `advertise_exit_node`; defaults to `false`
    /// (fail-closed).
    pub forward_exit_egress: bool,

    /// Whether to look for a newer client version. With `true`, the status of
    /// [`ts_status_json`](crate::ts_status_json) has the version control offers. Nothing is
    /// installed. [`ts_set_auto_update_check`](crate::ts_set_auto_update_check) changes it
    /// later.
    ///
    /// Defaults to `false`.
    pub auto_update_check: bool,

    /// The TCP port of the PeerAPI on this node's tailnet addresses, for example `41641`. Public
    /// Funnel connections, received Taildrop files and the DNS of an exit node come over it.
    ///
    /// `0` (the default) turns the PeerAPI off. A Funnel listener then gets connections from the
    /// tailnet only, and one for public connections only fails.
    pub peerapi_port: u16,

    /// Whether the node logs in again by itself, with a new node key and the stored auth token, when
    /// its node key expires while it runs.
    ///
    /// Defaults to `false`: an expired node stays offline. With `true` the node also comes back after
    /// an admin expired its key, because it cannot tell the two apart. The login needs an auth token
    /// that control still accepts. The option has no effect at a start: a node that starts with an
    /// expired key always logs in again with a new one.
    pub reauth_on_expiry: bool,
}

impl config<'_> {
    /// Convert this config into a [`tailscale::Config`].
    ///
    /// Returns an error (and logs it once) if any non-null string field (`control_server_url`,
    /// `hostname`, `client_name`, `exit_node`, or any element of `tags` or `advertise_routes`) is
    /// not valid UTF-8, if `control_server_url` is non-empty and malformed, or if an
    /// `advertise_routes` entry is not a valid CIDR prefix. `NULL` fields (and `""` for
    /// `control_server_url`) use their defaults.
    ///
    /// # Safety
    ///
    /// All string fields (including elements of `tags` and `advertise_routes`, if any) must be
    /// either null or NUL-terminated and valid for reads up to the nul-terminator.
    ///
    /// The `tags` and `advertise_routes` fields must be either null or pointers to contiguous
    /// arrays of valid, aligned, NUL-terminated strings, fully contained in a single
    /// [allocation](https://doc.rust-lang.org/std/ptr/index.html#allocation). A null
    /// pointer must be used to terminate each array.
    pub unsafe fn to_ts_config(&self) -> Result<tailscale::Config, &'static str> {
        let mut cfg = tailscale::Config::default();

        // SAFETY: validity ensured by preconditions
        match unsafe { util::opt_str(self.control_server_url) } {
            Ok(None | Some("")) => {}
            Ok(Some(u)) => match u.parse() {
                Ok(url) => cfg.control_server_url = url,
                Err(e) => {
                    tracing::error!(err = %e, "ts_config: invalid control_server_url");
                    return Err("invalid control_server_url");
                }
            },
            Err(e) => {
                tracing::error!(err = %e, "ts_config: control_server_url is not valid UTF-8");
                return Err("control_server_url is not valid UTF-8");
            }
        }

        // SAFETY: validity ensured by preconditions
        match unsafe { util::opt_str(self.hostname) } {
            Ok(None) => {}
            Ok(Some(hostname)) => cfg.requested_hostname = Some(hostname.to_owned()),
            Err(e) => {
                tracing::error!(err = %e, "ts_config: hostname is not valid UTF-8");
                return Err("hostname is not valid UTF-8");
            }
        }

        // SAFETY: validity ensured by preconditions
        cfg.client_name = match unsafe { util::opt_str(self.client_name) } {
            Ok(name) => Some(name.unwrap_or("ts_ffi").to_owned()),
            Err(e) => {
                tracing::error!(err = %e, "ts_config: client_name is not valid UTF-8");
                return Err("client_name is not valid UTF-8");
            }
        };

        if let Some(key_state) = &self.key_state {
            cfg.key_state = (&**key_state).into();
        }

        // SAFETY: by preconditions and function termination on null tag
        let mut requested_tags = Vec::new();
        for res in unsafe {
            load_sentinel_array(self.tags, |&tag| {
                if tag.is_null() {
                    return None;
                }
                Some([util::opt_str(tag)])
            })
        } {
            match res {
                Ok(Some(tag_str)) => requested_tags.push(tag_str.to_owned()),
                Ok(None) => unreachable!("null tag terminates the sentinel array"),
                Err(e) => {
                    tracing::error!(err = %e, "ts_config: requested tag is not valid UTF-8");
                    return Err("requested tag is not valid UTF-8");
                }
            }
        }
        cfg.requested_tags = requested_tags;

        cfg.accept_routes = self.accept_routes;
        cfg.advertise_exit_node = self.advertise_exit_node;
        cfg.forward_all_ports = self.forward_all_ports;
        cfg.forward_exit_egress = self.forward_exit_egress;
        cfg.auto_update_check = self.auto_update_check;
        cfg.reauth_on_expiry = self.reauth_on_expiry;
        cfg.peerapi_port = (self.peerapi_port != 0).then_some(self.peerapi_port);

        // SAFETY: validity ensured by preconditions
        cfg.exit_node = match unsafe { util::opt_str(self.exit_node) } {
            Ok(None) => None,
            Ok(Some(s)) => {
                // `ExitNodeSelector::from_str` is infallible.
                let Ok(sel) = s.parse();
                Some(sel)
            }
            Err(e) => {
                tracing::error!(err = %e, "ts_config: exit_node is not valid UTF-8");
                return Err("exit_node is not valid UTF-8");
            }
        };

        // SAFETY: by preconditions and termination on the null sentinel.
        let mut advertise_routes = Vec::new();
        for res in unsafe {
            load_sentinel_array(self.advertise_routes, |&route| {
                if route.is_null() {
                    return None;
                }
                Some([util::opt_str(route)])
            })
        } {
            match res {
                Ok(Some(route_str)) => match route_str.parse() {
                    Ok(net) => advertise_routes.push(net),
                    Err(e) => {
                        tracing::error!(err = %e, "ts_config: invalid advertised route");
                        return Err("invalid advertised route");
                    }
                },
                Ok(None) => unreachable!("null route terminates the sentinel array"),
                Err(e) => {
                    tracing::error!(err = %e, "ts_config: advertised route is not valid UTF-8");
                    return Err("advertised route is not valid UTF-8");
                }
            }
        }
        cfg.advertise_routes = advertise_routes;

        // SAFETY: validity ensured by preconditions
        cfg.forward_tcp_ports =
            unsafe { load_ports(self.forward_tcp_ports, self.forward_tcp_ports_len) };
        // SAFETY: validity ensured by preconditions
        cfg.forward_udp_ports =
            unsafe { load_ports(self.forward_udp_ports, self.forward_udp_ports_len) };

        Ok(cfg)
    }
}

/// Copy `len` `u16` port values starting at `ports` into a `Vec`.
///
/// # Safety
///
/// `ports` must be null (in which case an empty `Vec` is returned regardless of `len`), or valid
/// for reads of `len` `u16` values per [`core::slice::from_raw_parts`].
unsafe fn load_ports(ports: *const u16, len: usize) -> Vec<u16> {
    if ports.is_null() {
        return Vec::new();
    }

    // SAFETY: ensured by function precondition
    unsafe { core::slice::from_raw_parts(ports, len) }.to_vec()
}

/// Iterate a raw pointer `ary` as a C-style sentinel-terminated array.
///
/// Starting at `ary`, increment `ary` (strides of `size_of::<T>()`) until the pointee does
/// not satisfy `elem_txfm`, a `filter_map`-style simultaneous predicate-and-transform.
///
/// # Safety
///
/// `ary` must be either null or follow the rules for [`std::slice::from_raw_parts`], except
/// that it needn't have a definite length known before calling this function. The extents
/// of `ary` are defined by `elem_txfm`: the first element that returns `None` under
/// `elem_txfm` is the final (sentinel) element of the array (excluded here from the
/// returned iterated elements, but part of the memory extents).
///
/// The extents of `ary` must be contiguous and aligned, and its elements must be valid for
/// reads and properly-initialized. They must obey rust mutability rules -- no
/// mutations to the extents of `ary` are permitted for the lifetime of the returned
/// iterator.
///
/// Note that this definition implies a strong safety condition on the definition
/// of `elem_txfm`: it defines what memory is accessed by this function and must not permit
/// iteration beyond valid bounds.
unsafe fn load_sentinel_array<'t, T, It>(
    mut ary: *const T,
    elem_txfm: impl Fn(&T) -> Option<It> + 't,
) -> impl Iterator<Item = It::Item>
where
    T: 't,
    It: IntoIterator,
{
    std::iter::from_fn(move || {
        if ary.is_null() {
            return None;
        }

        // SAFETY: ref-validity ensured by preconditions, non-nullity by above check
        let it = match elem_txfm(unsafe { ary.as_ref().unwrap() }) {
            Some(u) => u,
            None => {
                return None;
            }
        };

        // SAFETY: ensured by preconditions
        ary = unsafe { ary.offset(1) };

        Some(it)
    })
    .flatten()
}

#[cfg(test)]
mod test {
    use std::{ffi::CString, ptr::null};

    use super::*;

    #[test]
    fn sentinel_array() {
        let mut v = unsafe { load_sentinel_array::<u8, _>(null(), |_| Option::<[u8; 1]>::None) };
        assert!(v.next().is_none());

        let ary = [0u8, 1, 2, 3, 4, 5, 6, 128, 32];

        let mut v =
            unsafe { load_sentinel_array(&ary as *const u8, |_elt| Option::<Option<u8>>::None) };
        assert!(v.next().is_none());

        let v = unsafe {
            load_sentinel_array(
                &ary as *const u8,
                |&elt| {
                    if elt < 10 { Some([elt]) } else { None }
                },
            )
        }
        .collect::<Vec<_>>();
        assert!(!v.is_empty());
        assert_eq!(v, ary[..=6].to_vec());
    }

    #[test]
    fn tags() {
        let tag_foo = CString::new("foo").unwrap();
        let tag_bar = CString::new("bar").unwrap();

        let config = config {
            tags: &[tag_foo.as_ptr(), tag_bar.as_ptr(), null()] as *const *const c_char,
            ..Default::default()
        };

        let cfg = unsafe { config.to_ts_config() }.expect("valid config");
        assert_eq!(cfg.requested_tags, vec!["foo", "bar"]);
    }

    #[test]
    fn forwarding_defaults() {
        let cfg = unsafe { config::default().to_ts_config() }.expect("valid default config");
        assert!(!cfg.accept_routes);
        assert!(!cfg.advertise_exit_node);
        assert!(!cfg.forward_all_ports);
        assert!(!cfg.forward_exit_egress);
        assert!(!cfg.auto_update_check);
        assert!(cfg.exit_node.is_none());
        assert!(cfg.advertise_routes.is_empty());
        assert!(cfg.forward_tcp_ports.is_empty());
        assert!(cfg.forward_udp_ports.is_empty());
    }

    #[test]
    fn auto_update_check_is_passed_on() {
        let config = config {
            auto_update_check: true,
            ..Default::default()
        };
        // SAFETY: every pointer is null.
        assert!(
            unsafe { config.to_ts_config() }
                .expect("valid config")
                .auto_update_check
        );
    }

    /// A zeroed struct leaves an expired node offline.
    #[test]
    fn reauth_on_expiry_is_passed_on() {
        // SAFETY: every field may be zero.
        let mut config: config = unsafe { core::mem::zeroed() };
        for value in [false, true] {
            config.reauth_on_expiry = value;
            // SAFETY: every pointer is null.
            let cfg = unsafe { config.to_ts_config() }.expect("valid config");
            assert_eq!(cfg.reauth_on_expiry, value);
        }
    }

    /// A zeroed struct has no PeerAPI.
    #[test]
    fn peerapi_port_zero_is_off() {
        for (port, expected) in [(0, None), (41641, Some(41641))] {
            let config = config {
                peerapi_port: port,
                ..Default::default()
            };
            // SAFETY: every pointer is null.
            assert_eq!(
                unsafe { config.to_ts_config() }
                    .expect("valid config")
                    .peerapi_port,
                expected
            );
        }
    }

    #[test]
    fn forwarding_fields() {
        let exit = CString::new("exit-host").unwrap();
        let r1 = CString::new("10.0.0.0/24").unwrap();
        let r2 = CString::new("192.168.1.0/24").unwrap();
        let tcp_ports = [80u16, 443];
        let udp_ports = [53u16];

        let config = config {
            accept_routes: true,
            advertise_exit_node: true,
            forward_all_ports: true,
            forward_exit_egress: true,
            exit_node: exit.as_ptr(),
            advertise_routes: &[r1.as_ptr(), r2.as_ptr(), null()] as *const *const c_char,
            forward_tcp_ports: tcp_ports.as_ptr(),
            forward_tcp_ports_len: tcp_ports.len(),
            forward_udp_ports: udp_ports.as_ptr(),
            forward_udp_ports_len: udp_ports.len(),
            ..Default::default()
        };

        let cfg = unsafe { config.to_ts_config() }.expect("valid config");
        assert!(cfg.accept_routes);
        assert!(cfg.advertise_exit_node);
        assert!(cfg.forward_all_ports);
        assert!(cfg.forward_exit_egress);
        assert_eq!(
            cfg.exit_node,
            Some(tailscale::ExitNodeSelector::Name("exit-host".into()))
        );
        assert_eq!(
            cfg.advertise_routes,
            vec![
                "10.0.0.0/24".parse().unwrap(),
                "192.168.1.0/24".parse().unwrap(),
            ]
        );
        assert_eq!(cfg.forward_tcp_ports, vec![80, 443]);
        assert_eq!(cfg.forward_udp_ports, vec![53]);
    }

    #[test]
    fn rejects_invalid_control_url_and_non_utf8_fields() {
        let bad_url = CString::new("not a url").unwrap();
        let empty = CString::new("").unwrap();
        let bad_utf8: [c_char; 2] = [-1i8 as c_char, 0];

        // Malformed control URL must fail, not fall back to default.
        let cfg = config {
            control_server_url: bad_url.as_ptr(),
            ..Default::default()
        };
        // SAFETY: `bad_url` is NUL-terminated.
        assert!(unsafe { cfg.to_ts_config() }.is_err());

        // Empty control URL uses the default (matching Go tsnet and ts_server_new).
        let cfg = config {
            control_server_url: empty.as_ptr(),
            ..Default::default()
        };
        // SAFETY: `empty` is NUL-terminated.
        let empty_url_cfg =
            unsafe { cfg.to_ts_config() }.expect("empty control_server_url uses default");
        assert_eq!(
            empty_url_cfg.control_server_url,
            tailscale::Config::default().control_server_url
        );

        // Non-UTF-8 tag and bad/non-UTF-8 advertise_routes entries must fail.
        let good_tag = CString::new("tag:ok").unwrap();
        let bad_tags = [good_tag.as_ptr(), bad_utf8.as_ptr(), null()];
        let bad_tag_cfg = config {
            tags: bad_tags.as_ptr(),
            ..Default::default()
        };
        // SAFETY: `bad_tags` is NULL-terminated with NUL-terminated entries.
        assert!(unsafe { bad_tag_cfg.to_ts_config() }.is_err());

        let bad_cidr = CString::new("not-a-cidr").unwrap();
        let bad_cidr_routes = [bad_cidr.as_ptr(), null()];
        let bad_cidr_cfg = config {
            advertise_routes: bad_cidr_routes.as_ptr(),
            ..Default::default()
        };
        // SAFETY: `bad_cidr_routes` is NULL-terminated with NUL-terminated entries.
        assert!(unsafe { bad_cidr_cfg.to_ts_config() }.is_err());

        let bad_utf8_routes = [bad_utf8.as_ptr(), null()];
        let bad_utf8_routes_cfg = config {
            advertise_routes: bad_utf8_routes.as_ptr(),
            ..Default::default()
        };
        // SAFETY: `bad_utf8_routes` is NULL-terminated with NUL-terminated entries.
        assert!(unsafe { bad_utf8_routes_cfg.to_ts_config() }.is_err());

        // Non-UTF-8 control URL, exit_node, hostname, client_name must fail.
        for cfg in [
            config {
                control_server_url: bad_utf8.as_ptr(),
                ..Default::default()
            },
            config {
                exit_node: bad_utf8.as_ptr(),
                ..Default::default()
            },
            config {
                hostname: bad_utf8.as_ptr(),
                ..Default::default()
            },
            config {
                client_name: bad_utf8.as_ptr(),
                ..Default::default()
            },
        ] {
            // SAFETY: `bad_utf8` is NUL-terminated.
            assert!(unsafe { cfg.to_ts_config() }.is_err());
        }

        // NULL fields still produce defaults.
        // SAFETY: all pointers are null.
        let default_cfg = unsafe { config::default().to_ts_config() }.expect("nulls use defaults");
        assert_eq!(
            default_cfg.control_server_url,
            tailscale::Config::default().control_server_url
        );
        assert!(default_cfg.exit_node.is_none());
    }

    #[test]
    fn ts_init_rejects_bad_config_and_non_utf8_auth_token_without_connecting() {
        let bad_url = CString::new("not a url").unwrap();
        let bad_utf8: [c_char; 2] = [-1i8 as c_char, 0];

        let bad_url_cfg = config {
            control_server_url: bad_url.as_ptr(),
            ..Default::default()
        };
        // SAFETY: `bad_url` is NUL-terminated and `auth_token` is null.
        assert!(unsafe { crate::ts_init(Some(&bad_url_cfg), null()) }.is_none());

        let bad_exit_cfg = config {
            exit_node: bad_utf8.as_ptr(),
            ..Default::default()
        };
        // SAFETY: `bad_utf8` is NUL-terminated and `auth_token` is null.
        assert!(unsafe { crate::ts_init(Some(&bad_exit_cfg), null()) }.is_none());

        // Non-UTF-8 auth_token must fail before starting a device.
        // SAFETY: `bad_utf8` is NUL-terminated.
        assert!(unsafe { crate::ts_init(None, bad_utf8.as_ptr()) }.is_none());

        let dir =
            std::env::temp_dir().join(format!("ts_ffi_bad_auth_token_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("keys.json");
        let c_key_path = CString::new(key_path.to_str().unwrap()).unwrap();
        let mut ks = persisted_key_state::default();
        // SAFETY: `c_key_path` is a valid NUL-terminated C string.
        assert_eq!(
            unsafe { crate::keys::ts_load_key_file(c_key_path.as_ptr(), true, &mut ks) },
            0
        );
        // SAFETY: both strings are NUL-terminated.
        let dev = unsafe { crate::ts_init_from_key_file(c_key_path.as_ptr(), bad_utf8.as_ptr()) };
        let was_none = dev.is_none();
        if let Some(dev) = dev {
            crate::ts_deinit(dev);
        }
        drop(std::fs::remove_dir_all(&dir));
        assert!(
            was_none,
            "ts_init_from_key_file must reject non-UTF-8 auth_token even when key file exists"
        );
    }
}

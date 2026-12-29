use std::{collections::HashMap, path::PathBuf};

use rustler::{Atom, Encoder, NifResult, Term};

use crate::{Bytes, Fits};

mod atoms {
    rustler::atoms! {
        keys,
        key_file_path,
        control_url,
        hostname,
        tags,
        auth_key,

        accept_routes,
        exit_node,
        advertise_routes,
        advertise_exit_node,
        forward_tcp_ports,
        forward_udp_ports,
        forward_all_ports,
        forward_exit_egress,

        auto_update_check,
        peerapi_port,

        reauth_on_expiry,
    }
}

/// Decoded options from an Elixir connect option map.
pub struct ConnectConfig {
    pub config: tailscale::Config,
    pub auth_key: Option<String>,
    /// Key-file path whose identity the device boots with and which every node key rotation is
    /// written back to. It wins over `keys:`, as `connect/2` always did.
    pub persist_path: Option<PathBuf>,
}

/// Load a [`ConnectConfig`] from the specified `erl_config`.
///
/// `erl_config` is expected to be a keyword list converted to a map. Any keys missing from the map
/// will adopt default values.
pub fn config_from_erl(erl_config: &HashMap<Atom, Term>) -> NifResult<ConnectConfig> {
    let mut config = tailscale::Config {
        client_name: Some("ts_elixir".to_owned()),
        ..Default::default()
    };
    let mut auth_key = None;

    // The file's identity replaces any `keys:` when the device boots (see `connect`), so rotations
    // of that same identity are what gets written back. Decode the path first so a malformed
    // `keys:` does not block a call that supplies a key file.
    let persist_path = match erl_config.get(&atoms::key_file_path()) {
        Some(value) => Some(PathBuf::from(value.decode::<&str>()?)),
        None => None,
    };

    if persist_path.is_none()
        && let Some(value) = erl_config.get(&atoms::keys())
    {
        config.key_state = value
            .decode::<Keystate>()?
            .try_into()
            .map_err(|_| rustler::Error::Atom("badkeys"))?;
    }

    if let Some(value) = erl_config.get(&atoms::control_url()) {
        config.control_server_url = value.decode::<&str>()?.parse().map_err(|e| {
            tracing::error!(error = %e, "parsing control server url");

            rustler::Error::Atom("bad_url")
        })?;
    }

    if let Some(value) = erl_config.get(&atoms::hostname()) {
        config.requested_hostname = value.decode()?;
    }

    if let Some(value) = erl_config.get(&atoms::tags()) {
        config.requested_tags = value.decode()?;
    }

    if let Some(value) = erl_config.get(&atoms::auth_key()) {
        auth_key = Some(value.decode()?);
    }

    // Lane 3: forwarding / routing config. All fields are optional and default to the native
    // `Config::default` (fail-closed: nothing forwarded, no exit egress) when absent.
    if let Some(value) = erl_config.get(&atoms::accept_routes()) {
        config.accept_routes = value.decode()?;
    }

    if let Some(value) = erl_config.get(&atoms::exit_node()) {
        // `ExitNodeSelector::from_str` is infallible (a non-IP string becomes a MagicDNS name),
        // matching the Go CLI's `--exit-node` auto-detection.
        let selector: &str = value.decode()?;
        config.exit_node = Some(
            selector
                .parse()
                .map_err(|_| rustler::Error::Atom("bad_exit_node"))?,
        );
    }

    if let Some(value) = erl_config.get(&atoms::advertise_routes()) {
        let routes: Vec<String> = value.decode()?;
        config.advertise_routes = routes
            .iter()
            .map(|s| s.parse())
            .collect::<Result<_, _>>()
            .map_err(|_| rustler::Error::Atom("bad_advertise_routes"))?;
    }

    if let Some(value) = erl_config.get(&atoms::advertise_exit_node()) {
        config.advertise_exit_node = value.decode()?;
    }

    if let Some(value) = erl_config.get(&atoms::forward_tcp_ports()) {
        config.forward_tcp_ports = ports_from_erl(*value)?;
    }

    if let Some(value) = erl_config.get(&atoms::forward_udp_ports()) {
        config.forward_udp_ports = ports_from_erl(*value)?;
    }

    if let Some(value) = erl_config.get(&atoms::forward_all_ports()) {
        config.forward_all_ports = value.decode()?;
    }

    if let Some(value) = erl_config.get(&atoms::forward_exit_egress()) {
        config.forward_exit_egress = value.decode()?;
    }

    if let Some(value) = erl_config.get(&atoms::auto_update_check()) {
        config.auto_update_check = value.decode()?;
    }

    if let Some(value) = erl_config.get(&atoms::peerapi_port()) {
        let Fits(port): Fits<u16> = value.decode()?;
        config.peerapi_port = (port != 0).then_some(port);
    }

    if let Some(value) = erl_config.get(&atoms::reauth_on_expiry()) {
        config.reauth_on_expiry = value.decode()?;
    }

    Ok(ConnectConfig {
        config,
        auth_key,
        persist_path,
    })
}

fn ports_from_erl(ports: Term<'_>) -> NifResult<Vec<u16>> {
    let ports: Vec<Fits<u16>> = ports.decode()?;
    Ok(ports.into_iter().map(|Fits(port)| port).collect())
}

#[derive(rustler::NifStruct, Debug, Clone)]
#[module = "Tailscale.Keystate"]
pub(crate) struct Keystate {
    pub machine: Bytes,
    pub node: Bytes,
    pub network_lock: Bytes,
    pub disallowed_tka_state_ids: Vec<String>,
}

impl From<tailscale::keys::PersistState> for Keystate {
    fn from(value: tailscale::keys::PersistState) -> Self {
        Self {
            machine: Bytes(value.machine_key.to_bytes().into()),
            node: Bytes(value.node_key.to_bytes().into()),
            network_lock: Bytes(value.network_lock_key.to_bytes().into()),
            disallowed_tka_state_ids: value.disallowed_tka_state_ids,
        }
    }
}

impl TryFrom<Keystate> for tailscale::keys::PersistState {
    type Error = ();

    fn try_from(value: Keystate) -> Result<Self, ()> {
        fn key<T>(v: Bytes) -> Result<T, ()>
        where
            T: From<[u8; 32]>,
        {
            Ok(<[u8; 32]>::try_from(v.0).map_err(|_| ())?.into())
        }

        Ok(Self {
            machine_key: key(value.machine)?,
            node_key: key(value.node)?,
            network_lock_key: key(value.network_lock)?,
            old_node_key: None,
            acme_account_key: None,
            disallowed_tka_state_ids: value.disallowed_tka_state_ids,
        })
    }
}

/// Rotate the node key in a [`Keystate`] for embedder-driven re-registration (mirrors
/// `Config::rotate_node_key`, which delegates to `key_state.rotate_node_key()`).
///
/// The binding exposes key material as the `Tailscale.Keystate` struct rather than a `Config`
/// resource, so we rotate at that level: the current node key is recorded as the old key and a
/// fresh node key is generated. Re-`connect/1` with the returned `keys:` to perform the rotation;
/// the next registration sends the prior key as `OldNodeKey` for key continuity. Returns
/// `{:error, :badkeys}` if the keystate bytes are not valid 32-byte keys.
///
/// NOTE: the round-trip [`Keystate`] type drops `old_node_key` (it carries only the three 32-byte
/// keys), so the rotated `old_node_key` is held in the returned native `PersistState` only until it
/// is re-encoded; on `connect/1` the freshly-rotated node key is registered. This matches the
/// fork's reactive, re-registration-on-connect rotation model.
#[rustler::nif]
fn rotate_node_key(env: rustler::Env<'_>, keys: Term) -> impl Encoder {
    let Ok(keystate) = keys.decode::<Keystate>() else {
        return (crate::atoms::error(), "badkeys").encode(env);
    };

    let mut state: tailscale::keys::PersistState = match keystate.try_into() {
        Ok(s) => s,
        Err(()) => return (crate::atoms::error(), "badkeys").encode(env),
    };

    state.rotate_node_key();

    (crate::atoms::ok(), Keystate::from(state)).encode(env)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keystate_round_trip_preserves_disallowed_tka_state_ids() {
        let original = tailscale::keys::PersistState {
            disallowed_tka_state_ids: vec!["11:22".to_string(), "33:44".to_string()],
            ..Default::default()
        };
        let erl_ks = Keystate::from(original);
        let round_trip = tailscale::keys::PersistState::try_from(erl_ks).expect("valid keys");
        assert_eq!(
            round_trip.disallowed_tka_state_ids,
            vec!["11:22".to_string(), "33:44".to_string()]
        );
    }
}

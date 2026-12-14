/// Tailscale keys.
#[derive(Debug, Clone, PartialEq, Eq)]
#[pyo3::pyclass(frozen, get_all, from_py_object, module = "tailscale")]
pub struct Keystate {
    /// Machine key.
    pub machine: Vec<u8>,
    /// Node (device) key.
    pub node: Vec<u8>,
    /// Network lock key.
    pub network_lock: Vec<u8>,
    /// Disallowed Tailnet Lock state IDs (`"<state_id1>:<state_id2>"`).
    pub disallowed_tka_state_ids: Vec<String>,
}

#[pyo3::pymethods]
impl Keystate {
    #[new]
    #[pyo3(signature = (machine=None, node=None, network_lock=None, disallowed_tka_state_ids=None))]
    pub fn new(
        machine: Option<Vec<u8>>,
        node: Option<Vec<u8>>,
        network_lock: Option<Vec<u8>>,
        disallowed_tka_state_ids: Option<Vec<String>>,
    ) -> Self {
        let mut out: Self = ts::keys::PersistState::default().into();

        if let Some(machine) = machine {
            out.machine = machine;
        }

        if let Some(node) = node {
            out.node = node;
        }

        if let Some(network_lock) = network_lock {
            out.network_lock = network_lock;
        }

        if let Some(disallowed_tka_state_ids) = disallowed_tka_state_ids {
            out.disallowed_tka_state_ids = disallowed_tka_state_ids;
        }

        out
    }

    pub fn __repr__(&self) -> String {
        match tailscale::keys::PersistState::try_from(self) {
            Ok(state) => {
                format!(
                    "tailscale.Keystate(machine={}, node={}, network_lock={})",
                    hex::encode(state.machine_key.public_key().to_bytes()),
                    hex::encode(state.node_key.public_key().to_bytes()),
                    hex::encode(state.network_lock_key.public_key().to_bytes()),
                )
            }
            Err(_) => "tailscale.Keystate(<invalid>)".to_owned(),
        }
    }
}

impl From<tailscale::keys::PersistState> for Keystate {
    fn from(value: tailscale::keys::PersistState) -> Self {
        Self {
            machine: value.machine_key.to_bytes().into(),
            node: value.node_key.to_bytes().into(),
            network_lock: value.network_lock_key.to_bytes().into(),
            disallowed_tka_state_ids: value.disallowed_tka_state_ids,
        }
    }
}

impl TryFrom<&Keystate> for tailscale::keys::PersistState {
    type Error = ();

    fn try_from(value: &Keystate) -> Result<Self, ()> {
        fn key<T>(v: &[u8]) -> Result<T, ()>
        where
            T: From<[u8; 32]>,
        {
            Ok(<[u8; 32]>::try_from(v).map_err(|_| ())?.into())
        }

        Ok(Self {
            machine_key: key(&value.machine)?,
            node_key: key(&value.node)?,
            network_lock_key: key(&value.network_lock)?,
            old_node_key: None,
            acme_account_key: None,
            disallowed_tka_state_ids: value.disallowed_tka_state_ids.clone(),
        })
    }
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
        let py_ks = Keystate::from(original);
        let round_trip = tailscale::keys::PersistState::try_from(&py_ks).expect("valid keys");
        assert_eq!(
            round_trip.disallowed_tka_state_ids,
            vec!["11:22".to_string(), "33:44".to_string()]
        );
    }
}

use std::{
    collections::HashMap,
    ffi,
    ffi::{CStr, c_char},
    sync::{Mutex, OnceLock},
};

use crate::{TOKIO_RUNTIME, ffi_guard};

/// The public halves of a key state's (machine, node, network-lock) keys.
type KeyTuple = ([u8; 32], [u8; 32], [u8; 32]);

/// Side table carrying `disallowed_tka_state_ids` for key states loaded through
/// [`ts_load_key_file`] without changing the stack-allocated C ABI of [`persisted_key_state`].
///
/// Keyed by the derived public keys, never the private bytes, so the table does not keep a static
/// copy of secrets the private key types zeroize on drop. One entry per loaded identity with a
/// non-empty list; an identity with the same three keys is the same node, so sharing is correct.
fn disallowed_tka_map() -> &'static Mutex<HashMap<KeyTuple, Vec<String>>> {
    static MAP: OnceLock<Mutex<HashMap<KeyTuple, Vec<String>>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn key_tuple(ks: &persisted_key_state) -> KeyTuple {
    let machine: ts_keys::MachinePrivateKey = (&ks.machine_private_key).into();
    let node: ts_keys::NodePrivateKey = (&ks.node_private_key).into();
    let network_lock: ts_keys::NetworkLockPrivateKey = (&ks.network_lock_private_key).into();
    (
        machine.public_key().to_bytes(),
        node.public_key().to_bytes(),
        network_lock.public_key().to_bytes(),
    )
}

fn record_disallowed_tka_ids(ks: &persisted_key_state, ids: Vec<String>) {
    let mut map = disallowed_tka_map()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let tuple = key_tuple(ks);
    if ids.is_empty() {
        map.remove(&tuple);
    } else {
        map.insert(tuple, ids);
    }
}

fn lookup_disallowed_tka_ids(ks: &persisted_key_state) -> Vec<String> {
    disallowed_tka_map()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key_tuple(ks))
        .cloned()
        .unwrap_or_default()
}

/// A Tailscale cryptographic key.
#[derive(Default)]
#[repr(transparent)]
pub struct key(pub [u8; 32]);

// Manual, redacting `Debug` so a stray `{:?}` anywhere can never leak the raw private-key bytes.
impl core::fmt::Debug for key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("key([redacted; 32])")
    }
}

macro_rules! impl_to_from {
    ($key:ty, $($keys:ty),+) => {
        impl_to_from!($key);
        impl_to_from!($($keys),+);
    };

    ($key:ty$(,)?) => {
        impl From<key> for $key {
            fn from(value: key) -> Self {
                value.0.into()
            }
        }

        impl From<&key> for $key {
            fn from(value: &key) -> Self {
                value.0.into()
            }
        }

        impl From<$key> for key {
            fn from(value: $key) -> Self {
                key(value.into())
            }
        }
        impl From<&$key> for key {
            fn from(value: &$key) -> Self {
                // `to_bytes()` (takes `&self`, returns a copy of the 32 bytes) rather than
                // `(*value).into()`: private keys are no longer `Copy`, so dereferencing the
                // borrow would be an illegal move-out. Works uniformly for public + private keys.
                key(value.to_bytes())
            }
        }
    };
}

impl_to_from!(
    ts_keys::NodePublicKey,
    ts_keys::NodePrivateKey,
    ts_keys::DiscoPublicKey,
    ts_keys::DiscoPrivateKey,
    ts_keys::MachinePrivateKey,
    ts_keys::MachinePublicKey,
    ts_keys::NetworkLockPrivateKey,
    ts_keys::NetworkLockPublicKey
);

/// Tailscale key state for running a device.
#[derive(Default)]
#[repr(C)]
pub struct persisted_key_state {
    /// Private key for the node (device) identity.
    pub node_private_key: key,
    /// Private key for the machine.
    pub machine_private_key: key,
    /// Private key for tailnet lock.
    pub network_lock_private_key: key,
}

// Manual, redacting `Debug`: print field names but never the raw private-key bytes. (The per-field
// `key` Debug above already redacts, but keep this explicit so the struct can't leak via `{:?}`.)
impl core::fmt::Debug for persisted_key_state {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("persisted_key_state")
            .field("node_private_key", &"[redacted]")
            .field("machine_private_key", &"[redacted]")
            .field("network_lock_private_key", &"[redacted]")
            .finish()
    }
}

impl From<persisted_key_state> for ts_keys::PersistState {
    fn from(value: persisted_key_state) -> Self {
        (&value).into()
    }
}

impl From<&persisted_key_state> for ts_keys::PersistState {
    fn from(value: &persisted_key_state) -> Self {
        ts_keys::PersistState {
            machine_key: (&value.machine_private_key).into(),
            network_lock_key: (&value.network_lock_private_key).into(),
            node_key: (&value.node_private_key).into(),
            old_node_key: None,
            acme_account_key: None,
            disallowed_tka_state_ids: lookup_disallowed_tka_ids(value),
        }
    }
}

impl From<ts_keys::PersistState> for persisted_key_state {
    fn from(value: ts_keys::PersistState) -> Self {
        let disallowed = value.disallowed_tka_state_ids;
        let out = Self {
            machine_private_key: value.machine_key.into(),
            network_lock_private_key: value.network_lock_key.into(),
            node_private_key: value.node_key.into(),
        };
        record_disallowed_tka_ids(&out, disallowed);
        out
    }
}

/// Load the key state from the given file path.
///
/// The second parameter indicates whether to overwrite the file with a new key state if the
/// contents couldn't be read.
///
/// Returns a negative number on error.
///
/// # Safety
///
/// `path` must be safe to convert to a [`CStr`], i.e. it must be NUL-terminated and valid for read
/// up to the NUL-terminator.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ts_load_key_file(
    path: *const c_char,
    overwrite_if_invalid: bool,
    key_state: &mut persisted_key_state,
) -> ffi::c_int {
    ffi_guard(move || {
        // SAFETY: `path` upholds the `CStr` invariants (NUL-terminated, valid for reads up to and
        // including the NUL) by this function's documented `# Safety` precondition.
        let s = unsafe { CStr::from_ptr(path) };
        let s = match s.to_str() {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, "converting path to str");
                return -1;
            }
        };

        let mode = if overwrite_if_invalid {
            tailscale::config::BadFormatBehavior::Overwrite
        } else {
            tailscale::config::BadFormatBehavior::Error
        };

        let _span = tracing::trace_span!("ts_load_key_file", ?mode, path = %s).entered();

        match TOKIO_RUNTIME.block_on(tailscale::config::load_key_file(s, mode)) {
            Ok(state) => {
                *key_state = state.into();
                tracing::info!(path = %s, "loaded key state");

                0
            }
            Err(e) => {
                tracing::error!(error = %e, "loading key file");

                -1
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;

    use super::*;

    #[test]
    fn load_key_file_preserves_disallowed_tka_state_ids() {
        let dir =
            std::env::temp_dir().join(format!("ts_ffi_disallowed_tka_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("keys.json");

        let original = ts_keys::PersistState {
            disallowed_tka_state_ids: vec!["11:22".to_string()],
            ..Default::default()
        };
        TOKIO_RUNTIME
            .block_on(tailscale::config::save_key_file(&path, original))
            .unwrap();

        let c_path = CString::new(path.to_str().unwrap()).unwrap();
        let mut loaded = persisted_key_state::default();
        // SAFETY: `c_path` is a valid NUL-terminated C string.
        let rc = unsafe { ts_load_key_file(c_path.as_ptr(), false, &mut loaded) };
        assert_eq!(rc, 0);

        let cfg = crate::config::config {
            key_state: Some(&mut loaded),
            ..Default::default()
        };
        // SAFETY: all pointer fields in `cfg` are null.
        let ts_cfg = unsafe { cfg.to_ts_config() };
        assert_eq!(
            ts_cfg.key_state.disallowed_tka_state_ids,
            vec!["11:22".to_string()]
        );

        drop(std::fs::remove_dir_all(&dir));
    }

    /// The process-wide side table must never retain private-key bytes: the private key types
    /// zeroize on drop, and a static copy would keep the secrets alive for the process lifetime.
    #[test]
    fn disallowed_tka_side_table_holds_no_private_key_bytes() {
        let original = ts_keys::PersistState {
            disallowed_tka_state_ids: vec!["55:66".to_string()],
            ..Default::default()
        };
        let secrets = [
            original.machine_key.to_bytes(),
            original.node_key.to_bytes(),
            original.network_lock_key.to_bytes(),
        ];
        let ks = persisted_key_state::from(original);

        {
            let map = disallowed_tka_map()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (a, b, c) in map.keys() {
                for k in [a, b, c] {
                    assert!(!secrets.contains(k), "side table key holds a private key");
                }
            }
        }

        let back = ts_keys::PersistState::from(&ks);
        assert_eq!(back.disallowed_tka_state_ids, vec!["55:66".to_string()]);
    }
}

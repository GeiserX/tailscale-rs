//! A plain Device user can save a rotation without enabling tsnet.

use tailscale::config::{BadFormatBehavior, load_key_file, save_key_file};

#[tokio::test]
async fn restart_loads_the_saved_identity() {
    let dir = std::env::temp_dir().join(format!("ts-key-file-{}", rand::random::<u64>()));
    let path = dir.join("node.json");
    let mut state = load_key_file(&path, BadFormatBehavior::Error)
        .await
        .unwrap();
    let machine = state.machine_key.public_key();
    let previous = state.node_key.public_key();
    state.rotate_node_key();
    let rotated = state.node_key.public_key();
    assert_ne!(previous, rotated);
    state.old_node_key = None;
    save_key_file(&path, state).await.unwrap();

    let restored = load_key_file(&path, BadFormatBehavior::Error)
        .await
        .unwrap();
    assert_eq!(restored.node_key.public_key(), rotated);
    assert_eq!(restored.machine_key.public_key(), machine);
    assert!(restored.old_node_key.is_none());
    assert!(save_key_file(&dir, restored).await.is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

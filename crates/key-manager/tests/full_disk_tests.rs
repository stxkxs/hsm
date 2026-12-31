//! What a full disk does to a rotation
//!
//! The test starts itself again in a process that can only write small files. A write that goes
//! over the limit stops half-way, like on a full disk. Only the journal of the storage gets that
//! large.

#![cfg(unix)]

use hsm_key_manager::*;
use hsm_storage::{EncryptedFileStorage, MasterKey};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

const NAMESPACE: &str = "test";

/// Set in the second process, to the folder of the storage
const FOLDER: &str = "HSM_TEST_FULL_DISK";

/// Set in the second process, to the number of changes before the first rotation
const CHANGES: &str = "HSM_TEST_CHANGES";

/// A rotation that fails leaves every key as it was, now and after the next start.
#[test]
fn test_failed_rotation_changes_nothing() {
    if let Some(folder) = std::env::var_os(FOLDER) {
        let changes = std::env::var(CHANGES).unwrap().parse().unwrap();
        return rotate_until_the_disk_is_full(Path::new(&folder), changes);
    }

    // With each change, the disk is full at another point of a rotation.
    for changes in 0..3 {
        let folder = tempfile::tempdir().unwrap();
        // Without the trap, the system would end the process at the limit.
        let output = Command::new("sh")
            .args(["-c", "trap '' XFSZ; ulimit -f 16; exec \"$0\" \"$@\""])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "test_failed_rotation_changes_nothing"])
            .env(FOLDER, folder.path())
            .env(CHANGES, changes.to_string())
            .output()
            .unwrap();
        let printed = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{printed}");
        assert!(printed.contains("1 passed"), "{printed}");

        let before = std::fs::read_to_string(folder.path().join("before")).unwrap();
        assert_eq!(keys(&start(folder.path())), before, "{changes} changes");
    }
}

fn rotate_until_the_disk_is_full(folder: &Path, changes: usize) {
    let manager = start(folder);
    let spec = KeySpec {
        key_type: KeyType::Ed25519,
        namespace: NAMESPACE.to_string(),
        policy: KeyUsagePolicy::default(),
        labels: Default::default(),
    };
    let mut key_id = manager.generate_key(spec).unwrap();
    for _ in 0..changes {
        manager
            .update_state(&key_id, NAMESPACE, KeyState::Active)
            .unwrap();
    }

    loop {
        let before = keys(&manager);
        let Ok(new_key_id) = manager.rotate_key(&key_id, NAMESPACE) else {
            assert_eq!(keys(&manager), before);
            manager.get_key(&key_id, NAMESPACE).expect("still usable");
            return std::fs::write(folder.join("before"), before).unwrap();
        };
        key_id = new_key_id;
    }
}

fn start(folder: &Path) -> DefaultKeyManager {
    let master_key = MasterKey::from_bytes(vec![0x55; 32]).unwrap();
    let storage = EncryptedFileStorage::new(folder.to_path_buf(), master_key).unwrap();
    let manager = DefaultKeyManager::with_storage(Arc::new(Mutex::new(storage)));
    manager.hydrate().unwrap();
    manager
}

/// All keys with their state, one per line
fn keys(manager: &DefaultKeyManager) -> String {
    let keys = manager.list_keys(NAMESPACE, KeyFilter::default()).unwrap();
    let mut lines: Vec<_> = keys
        .iter()
        .map(|key| format!("version {}: {} {:?}\n", key.version, key.id, key.state))
        .collect();
    lines.sort();
    lines.concat()
}

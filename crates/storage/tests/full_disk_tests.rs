//! What a full disk does to the stored keys
//!
//! The test starts itself again in a process that can only write small files. A write that goes over
//! the limit stops half-way, like on a full disk.

#![cfg(unix)]

use hsm_storage::{EncryptedFileStorage, KeyId, StorageBackend};
use std::path::{Path, PathBuf};
use std::process::Command;

const KEK: [u8; 32] = [42u8; 32];

/// Set in the second process, to the folder of the storage
const FOLDER: &str = "HSM_TEST_FULL_DISK";

#[test]
fn test_delete_works_after_a_full_disk() {
    if let Some(folder) = std::env::var_os(FOLDER) {
        return with_a_full_disk(PathBuf::from(folder));
    }

    let folder = tempfile::tempdir().unwrap();
    // Without the trap, the system would end the process at the limit.
    let output = Command::new("sh")
        .args(["-c", "trap '' XFSZ; ulimit -f 16; exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "test_delete_works_after_a_full_disk"])
        .env(FOLDER, folder.path())
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{printed}");
    assert!(printed.contains("1 passed"), "{printed}");

    let storage = open(folder.path());
    let exists = |key_id| storage.key_exists(&KeyId::new(key_id), "test").unwrap();
    assert!(!exists("deleted"));
    assert!(!exists("too-large"));
    let changed = storage.load_key(&KeyId::new("changed"), "test").unwrap();
    assert_eq!(changed, b"new");
}

fn with_a_full_disk(folder: PathBuf) {
    let mut storage = EncryptedFileStorage::create_with_new_key(folder, &KEK).unwrap();
    storage.create_namespace("test").unwrap();
    let mut store = |key_id, data: &[u8]| storage.store_key(&KeyId::new(key_id), data, "test");
    store("deleted", b"data").unwrap();
    store("changed", b"old").unwrap();

    // Larger than the limit, which is 8 or 16 KiB depending on the shell
    store("too-large", &[0; 20_000]).unwrap_err();

    // Small entries still fit, because the part of the large one is gone.
    store("changed", b"new").unwrap();
    storage.delete_key(&KeyId::new("deleted"), "test").unwrap();
}

fn open(folder: &Path) -> EncryptedFileStorage {
    EncryptedFileStorage::open(folder.to_path_buf(), &KEK).unwrap()
}

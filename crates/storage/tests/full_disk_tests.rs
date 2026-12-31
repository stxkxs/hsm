//! What a full disk does to the stored keys
//!
//! Each test starts itself again in a process that can only write small files. A write that goes
//! over the limit stops half-way, like on a full disk.

#![cfg(unix)]

use hsm_storage::{AsyncFileStorage, EncryptedFileStorage, KeyId, StorageBackend};
use std::path::{Path, PathBuf};
use std::process::Command;

const KEK: [u8; 32] = [42u8; 32];

/// Set in the second process, to the folder of the storage
const FOLDER: &str = "HSM_TEST_FULL_DISK";

/// Start a test again, in a process whose files can only have this many blocks
///
/// A block has 512 or 1024 bytes, depending on the shell.
fn run_with_a_full_disk(test: &str, folder: &Path, blocks: u32) {
    // Without the trap, the system would end the process at the limit.
    let script = format!("trap '' XFSZ; ulimit -f {blocks}; exec \"$0\" \"$@\"");
    let output = Command::new("sh")
        .args(["-c", &script])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", test])
        .env(FOLDER, folder)
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{printed}");
    assert!(printed.contains("1 passed"), "{printed}");
}

#[test]
fn test_delete_works_after_a_full_disk() {
    if let Some(folder) = std::env::var_os(FOLDER) {
        return with_a_full_disk(PathBuf::from(folder));
    }

    let folder = tempfile::tempdir().unwrap();
    run_with_a_full_disk("test_delete_works_after_a_full_disk", folder.path(), 16);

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

/// The journal also has the older versions of a key. A larger one may not fit on the disk, and
/// nobody needs it any more.
#[test]
fn test_start_writes_only_the_last_version_of_a_key() {
    let key_id = KeyId::new("key");
    if let Some(folder) = std::env::var_os(FOLDER) {
        let storage = open(folder.as_ref());
        return assert_eq!(storage.load_key(&key_id, "test").unwrap(), b"new");
    }

    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().to_path_buf();
    let mut storage = EncryptedFileStorage::create_with_new_key(path, &KEK).unwrap();
    storage.create_namespace("test").unwrap();
    storage.store_key(&key_id, &[0; 5000], "test").unwrap();
    storage.store_key(&key_id, b"new", "test").unwrap();
    drop(storage);
    let test = "test_start_writes_only_the_last_version_of_a_key";
    run_with_a_full_disk(test, folder.path(), 4);
}

/// If the new version of a key can't be written, the old one must stay.
#[tokio::test]
async fn test_async_storage_keeps_the_old_version_of_a_key() {
    let key_id = KeyId::new("key");
    if let Some(folder) = std::env::var_os(FOLDER) {
        let storage = AsyncFileStorage::open(folder.into(), &KEK).await.unwrap();
        storage
            .store_key(&key_id, b"new", "test")
            .await
            .unwrap_err();
        return;
    }

    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().to_path_buf();
    let storage = AsyncFileStorage::create_with_new_key(path, &KEK)
        .await
        .unwrap();
    storage.store_key(&key_id, b"old", "test").await.unwrap();
    let test = "test_async_storage_keeps_the_old_version_of_a_key";
    run_with_a_full_disk(test, folder.path(), 0);
    assert_eq!(storage.load_key(&key_id, "test").await.unwrap(), b"old");
}

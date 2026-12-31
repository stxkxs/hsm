//! Integration tests for hardware-backed key manager
//!
//! These tests verify that the HardwareKeyManager correctly integrates with
//! hardware backends for key generation, storage, and remote signing.

#![cfg(feature = "hardware")]

use hsm_hardware_backend::{
    AttestationReport, BackendType, HardwareBackend, HardwareError, PlaintextKey, SealedKey,
    SealedKeyMetadata, TeeMeasurements,
};
use hsm_key_manager::{
    AsyncKeyManager, Error, HardwareKeyManager, KeyFilter, KeyId, KeyManager, KeySpec, KeyState,
    KeyType, KeyUsagePolicy,
};
use hsm_storage::{HardwareStorageBackend, StorageError};
use std::collections::HashMap;
use std::time::Duration;
use tempfile::TempDir;

// Mock hardware backend for integration testing
struct MockHardwareBackend {
    seal_time: Duration,
    fail_seal: bool,
    fail_unseal: bool,
    fail_sign: bool,
}

impl MockHardwareBackend {
    fn new() -> Self {
        Self {
            seal_time: Duration::ZERO,
            fail_seal: false,
            fail_unseal: false,
            fail_sign: false,
        }
    }

    // Retained for forthcoming remote-sign failure tests (tracked in #26).
    #[allow(dead_code)]
    fn with_sign_failure() -> Self {
        Self {
            fail_sign: true,
            ..Self::new()
        }
    }
}

#[async_trait::async_trait]
impl HardwareBackend for MockHardwareBackend {
    async fn seal_key(&self, plaintext: &PlaintextKey) -> Result<SealedKey, HardwareError> {
        if self.fail_seal {
            return Err(HardwareError::SealingFailed("Mocked failure".to_string()));
        }
        tokio::time::sleep(self.seal_time).await;

        Ok(SealedKey {
            ciphertext: plaintext.as_bytes().to_vec(),
            metadata: SealedKeyMetadata {
                algorithm: "MOCK".to_string(),
                version: 1,
                sealed_at: hsm_time::Timestamp::now().unix_seconds(),
                backend_type: BackendType::Software,
                additional: HashMap::new(),
            },
            backend_data: Vec::new(),
        })
    }

    async fn unseal_key(&self, sealed: &SealedKey) -> Result<PlaintextKey, HardwareError> {
        if self.fail_unseal {
            // The text must not make this look like a missing key.
            let message = "Mocked failure: sealing key not found";
            return Err(HardwareError::UnsealingFailed(message.to_string()));
        }

        Ok(PlaintextKey::new(sealed.ciphertext.clone()))
    }

    async fn attest(&self, _nonce: Option<&[u8]>) -> Result<AttestationReport, HardwareError> {
        unimplemented!("Mock backend doesn't support attestation")
    }

    async fn verify_attestation(
        &self,
        _report: &AttestationReport,
        _expected: &TeeMeasurements,
    ) -> Result<(), HardwareError> {
        unimplemented!("Mock backend doesn't support attestation")
    }

    async fn remote_sign(&self, _key_id: &str, message: &[u8]) -> Result<Vec<u8>, HardwareError> {
        if self.fail_sign {
            return Err(HardwareError::RemoteSigningFailed(
                "Mocked failure".to_string(),
            ));
        }

        // Return a mock signature (hash of message)
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(message);
        hasher.update(b"mock-signature");
        Ok(hasher.finalize().to_vec())
    }

    fn backend_type(&self) -> BackendType {
        BackendType::Software
    }

    async fn is_available(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn test_hardware_key_manager_generation() {
    let temp_dir = TempDir::new().unwrap();
    let hw_backend = Box::new(MockHardwareBackend::new());

    let storage = HardwareStorageBackend::new(
        temp_dir.path().to_path_buf(),
        Box::new(MockHardwareBackend::new()),
    )
    .await
    .unwrap();

    let manager = HardwareKeyManager::new(storage, hw_backend).await.unwrap();

    // Create namespace
    manager.create_namespace_async("test").await.unwrap();

    // Generate a key
    let spec = KeySpec {
        key_type: KeyType::Ed25519,
        namespace: "test".to_string(),
        policy: KeyUsagePolicy::default(),
        labels: HashMap::new(),
    };

    let key_id = manager.generate_key_async(spec).await.unwrap();

    // Verify key exists
    let key = manager.get_key_async(&key_id, "test").await.unwrap();
    assert_eq!(key.key_type, KeyType::Ed25519);
    assert_eq!(key.state, KeyState::Active);
}

#[tokio::test]
async fn test_hardware_key_manager_remote_sign() {
    let temp_dir = TempDir::new().unwrap();
    let hw_backend = Box::new(MockHardwareBackend::new());

    let storage = HardwareStorageBackend::new(
        temp_dir.path().to_path_buf(),
        Box::new(MockHardwareBackend::new()),
    )
    .await
    .unwrap();

    let manager = HardwareKeyManager::new(storage, hw_backend).await.unwrap();

    // Create namespace
    manager.create_namespace_async("test").await.unwrap();

    // Generate a key
    let spec = KeySpec {
        key_type: KeyType::Ed25519,
        namespace: "test".to_string(),
        policy: KeyUsagePolicy::default(),
        labels: HashMap::new(),
    };

    let key_id = manager.generate_key_async(spec).await.unwrap();

    // Remote sign
    let message = b"test message to sign";
    let signature = manager
        .remote_sign_async(&key_id, "test", message)
        .await
        .unwrap();

    // Verify signature is returned
    assert!(!signature.is_empty());
    assert_eq!(signature.len(), 32); // SHA-256 hash length
}

#[tokio::test]
async fn test_hardware_key_manager_list_keys() {
    let temp_dir = TempDir::new().unwrap();
    let hw_backend = Box::new(MockHardwareBackend::new());

    let storage = HardwareStorageBackend::new(
        temp_dir.path().to_path_buf(),
        Box::new(MockHardwareBackend::new()),
    )
    .await
    .unwrap();

    let manager = HardwareKeyManager::new(storage, hw_backend).await.unwrap();

    // Create namespace
    manager.create_namespace_async("test").await.unwrap();

    // Generate multiple keys
    for i in 0..5 {
        let spec = KeySpec {
            key_type: if i % 2 == 0 {
                KeyType::Ed25519
            } else {
                KeyType::EcdsaP256
            },
            namespace: "test".to_string(),
            policy: KeyUsagePolicy::default(),
            labels: HashMap::new(),
        };
        manager.generate_key_async(spec).await.unwrap();
    }

    // List all keys
    let all_keys = manager
        .list_keys_async(
            "test",
            KeyFilter {
                key_type: None,
                state: None,
                labels: HashMap::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(all_keys.len(), 5);

    // List only Ed25519 keys
    let ed25519_keys = manager
        .list_keys_async(
            "test",
            KeyFilter {
                key_type: Some(KeyType::Ed25519),
                state: None,
                labels: HashMap::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(ed25519_keys.len(), 3);

    // List only ECDSA keys
    let ecdsa_keys = manager
        .list_keys_async(
            "test",
            KeyFilter {
                key_type: Some(KeyType::EcdsaP256),
                state: None,
                labels: HashMap::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(ecdsa_keys.len(), 2);
}

#[tokio::test]
async fn test_hardware_key_manager_key_rotation() {
    let temp_dir = TempDir::new().unwrap();
    let hw_backend = Box::new(MockHardwareBackend::new());

    let storage = HardwareStorageBackend::new(
        temp_dir.path().to_path_buf(),
        Box::new(MockHardwareBackend::new()),
    )
    .await
    .unwrap();

    let manager = HardwareKeyManager::new(storage, hw_backend).await.unwrap();

    // Create namespace
    manager.create_namespace_async("test").await.unwrap();

    // Generate initial key
    let spec = KeySpec {
        key_type: KeyType::Ed25519,
        namespace: "test".to_string(),
        policy: KeyUsagePolicy::default(),
        labels: HashMap::new(),
    };

    let old_key_id = manager.generate_key_async(spec).await.unwrap();

    // Rotate key
    let new_key_id = manager.rotate_key_async(&old_key_id, "test").await.unwrap();

    // Verify new key exists
    let new_key = manager.get_key_async(&new_key_id, "test").await.unwrap();
    assert_eq!(new_key.state, KeyState::Active);
    assert_eq!(new_key.version, 2);
    assert_eq!(new_key.previous_version, Some(old_key_id));

    // Verify old key is deactivated (loading it should fail)
    let old_key_result = manager.get_key_async(&old_key_id, "test").await;
    assert!(old_key_result.is_err()); // Should fail because key is deactivated

    // It can still decrypt and verify, through both interfaces
    let old_key = manager.get_key_to_decrypt_or_verify_async(&old_key_id, "test");
    let old_key = old_key.await.unwrap();
    assert_eq!(old_key.state, KeyState::Deactivated);
    assert!(old_key.private_material.is_some());
    let metadata = manager.get_metadata_async(&old_key_id, "test").await;
    assert_eq!(metadata.unwrap().state, KeyState::Deactivated);
    let blocking = tokio::task::spawn_blocking(move || {
        let old_key = manager.get_key_to_decrypt_or_verify(&old_key_id, "test");
        let metadata = manager.get_metadata(&old_key_id, "test");
        (old_key.unwrap().state, metadata.unwrap().state)
    });
    let states = blocking.await.unwrap();
    assert_eq!(states, (KeyState::Deactivated, KeyState::Deactivated));
}

/// If the new state of the old key can't be stored, there is no new key either.
#[tokio::test]
async fn test_hardware_key_manager_failed_rotation_changes_nothing() {
    let temp_dir = TempDir::new().unwrap();
    let hw_backend = || Box::new(MockHardwareBackend::new());
    let storage = HardwareStorageBackend::new(temp_dir.path().to_path_buf(), hw_backend());
    let manager = HardwareKeyManager::new(storage.await.unwrap(), hw_backend());
    let manager = manager.await.unwrap();
    manager.create_namespace_async("test").await.unwrap();
    let spec = KeySpec {
        key_type: KeyType::Ed25519,
        namespace: "test".to_string(),
        policy: KeyUsagePolicy::default(),
        labels: HashMap::new(),
    };
    let key_id = manager.generate_key_async(spec).await.unwrap();

    // A folder is in the place of a file, before or after the key itself is written.
    for file in ["sealed.tmp", "meta"] {
        let file = format!("namespaces/test/keys/{key_id}.{file}");
        let file = temp_dir.path().join(file);
        let _ = std::fs::remove_file(&file);
        std::fs::create_dir(&file).unwrap();
        let error = manager.rotate_key_async(&key_id, "test").await.unwrap_err();
        assert!(matches!(error, Error::StorageError(_)), "{error}");
        std::fs::remove_dir(&file).unwrap();

        let keys = manager.list_keys_async("test", KeyFilter::default()).await;
        let keys = keys.unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!((keys[0].id, keys[0].state), (key_id, KeyState::Active));
    }
    manager.rotate_key_async(&key_id, "test").await.unwrap();
}

/// A rotation takes a while. It must not undo what another request does to the key in the
/// meantime, and the other request must not undo the rotation.
#[tokio::test]
async fn test_hardware_key_manager_changes_one_after_the_other() {
    let temp_dir = TempDir::new().unwrap();
    let hw_backend = || {
        Box::new(MockHardwareBackend {
            seal_time: Duration::from_millis(40),
            ..MockHardwareBackend::new()
        })
    };
    let storage = HardwareStorageBackend::new(temp_dir.path().to_path_buf(), hw_backend());
    let manager = HardwareKeyManager::new(storage.await.unwrap(), hw_backend());
    let manager = manager.await.unwrap();
    manager.create_namespace_async("test").await.unwrap();

    // The rotation seals the new key first, and then the old one.
    for wait in [20, 60] {
        for (change, expected) in [
            ("delete", None),
            ("compromise", Some(KeyState::Compromised)),
            ("sign", Some(KeyState::Deactivated)),
        ] {
            let spec = KeySpec {
                key_type: KeyType::Ed25519,
                namespace: "test".to_string(),
                policy: KeyUsagePolicy::default(),
                labels: HashMap::new(),
            };
            let key_id = manager.generate_key_async(spec).await.unwrap();
            let rotation = manager.rotate_key_async(&key_id, "test");
            let other = async {
                tokio::time::sleep(Duration::from_millis(wait)).await;
                match change {
                    "delete" => manager.delete_key_async(&key_id, "test").await.unwrap(),
                    "compromise" => manager
                        .update_state_async(&key_id, "test", KeyState::Compromised)
                        .await
                        .unwrap(),
                    _ => drop(manager.remote_sign_async(&key_id, "test", b"data").await),
                }
            };
            let _ = tokio::join!(rotation, other);

            let old_key = manager.get_metadata_async(&key_id, "test").await;
            let state = old_key.map(|key| key.state).ok();
            assert_eq!(state, expected, "{change} after {wait} ms");
        }
    }
}

/// If a change can't be written, the key must stay as it was.
#[cfg(unix)]
#[tokio::test]
async fn test_hardware_key_manager_full_disk_keeps_the_key() {
    const FOLDER: &str = "HSM_TEST_FULL_DISK";
    const KEY_ID: &str = "HSM_TEST_KEY_ID";
    let open = async |folder: &std::path::Path| {
        let hw_backend = || Box::new(MockHardwareBackend::new());
        let storage = HardwareStorageBackend::new(folder.to_path_buf(), hw_backend());
        let manager = HardwareKeyManager::new(storage.await.unwrap(), hw_backend());
        manager.await.unwrap()
    };
    // The second process can't write to files.
    if let Some(folder) = std::env::var_os(FOLDER) {
        let manager = open(folder.as_ref()).await;
        let key_id = KeyId::from_string(&std::env::var(KEY_ID).unwrap()).unwrap();
        for error in [
            manager
                .remote_sign_async(&key_id, "test", b"data")
                .await
                .err(),
            manager.rotate_key_async(&key_id, "test").await.err(),
        ] {
            assert!(matches!(error, Some(Error::StorageError(_))));
        }
        return;
    }

    let temp_dir = TempDir::new().unwrap();
    let manager = open(temp_dir.path()).await;
    manager.create_namespace_async("test").await.unwrap();
    let spec = KeySpec {
        key_type: KeyType::Ed25519,
        namespace: "test".to_string(),
        policy: KeyUsagePolicy::default(),
        labels: HashMap::new(),
    };
    let key_id = manager.generate_key_async(spec).await.unwrap();
    // Without the trap, the system would end the process at the first write.
    let output = std::process::Command::new("sh")
        .args(["-c", "trap '' XFSZ; ulimit -f 0; exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "test_hardware_key_manager_full_disk_keeps_the_key",
        ])
        .env(FOLDER, temp_dir.path())
        .env(KEY_ID, key_id.to_string())
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{printed}");
    assert!(printed.contains("1 passed"), "{printed}");

    let keys = manager.list_keys_async("test", KeyFilter::default()).await;
    let keys = keys.unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!((keys[0].id, keys[0].state), (key_id, KeyState::Active));
}

#[tokio::test]
async fn test_hardware_key_manager_tells_missing_keys_from_faults() {
    let temp_dir = TempDir::new().unwrap();
    let open = |fail_unseal| {
        let mock = move || MockHardwareBackend {
            fail_unseal,
            ..MockHardwareBackend::new()
        };
        let path = temp_dir.path().to_path_buf();
        async move {
            let storage = HardwareStorageBackend::new(path, Box::new(mock())).await;
            let manager = HardwareKeyManager::new(storage.unwrap(), Box::new(mock())).await;
            manager.unwrap()
        }
    };
    let spec = |namespace: &str| KeySpec {
        key_type: KeyType::Ed25519,
        namespace: namespace.to_string(),
        policy: KeyUsagePolicy::default(),
        labels: HashMap::new(),
    };

    let manager = open(false).await;
    manager.create_namespace_async("test").await.unwrap();
    let key_id = manager.generate_key_async(spec("test")).await.unwrap();

    let missing = KeyId::new();
    for error in [
        manager.get_key_async(&missing, "test").await.err(),
        manager.get_metadata_async(&missing, "test").await.err(),
        manager.rotate_key_async(&missing, "test").await.err(),
        manager.delete_key_async(&missing, "test").await.err(),
        manager
            .increment_operations_async(&missing, "test")
            .await
            .err(),
    ] {
        assert!(matches!(error, Some(Error::KeyNotFound(id)) if id == missing));
    }
    for error in [
        manager.generate_key_async(spec("unknown")).await.err(),
        manager
            .list_keys_async("unknown", KeyFilter::default())
            .await
            .err(),
    ] {
        assert!(
            matches!(error, Some(Error::NamespaceNotFound(namespace)) if namespace == "unknown")
        );
    }

    let manager = open(true).await;
    for error in [
        manager.get_key_async(&key_id, "test").await.err(),
        manager.delete_key_async(&key_id, "test").await.err(),
    ] {
        assert!(matches!(error, Some(Error::StorageError(_))));
    }

    // A file that can't be read is not a missing key either.
    #[cfg(unix)]
    {
        let sealed = format!("namespaces/test/keys/{key_id}.sealed");
        let sealed = temp_dir.path().join(sealed);
        std::fs::remove_file(&sealed).unwrap();
        std::os::unix::fs::symlink(&sealed, &sealed).unwrap();
        let error = manager.get_key_async(&key_id, "test").await.err();
        assert!(matches!(error, Some(Error::StorageError(_))));
    }
}

/// The file with the statistics is the last one. If it can't be written, the key is already new.
#[tokio::test]
async fn test_hardware_storage_keeps_the_key_after_an_error() {
    let temp_dir = TempDir::new().unwrap();
    let hw_backend = Box::new(MockHardwareBackend::new());
    let storage = HardwareStorageBackend::new(temp_dir.path().to_path_buf(), hw_backend);
    let storage = storage.await.unwrap();
    storage.create_namespace_async("test").await.unwrap();
    let key_id = hsm_storage::KeyId::new("key");
    let stored = storage.store_key_async(&key_id, b"old", "test").await;
    stored.unwrap();

    let statistics = temp_dir.path().join("namespaces/test/keys/key.meta");
    std::fs::remove_file(&statistics).unwrap();
    std::fs::create_dir(&statistics).unwrap();
    let stored = storage.store_key_async(&key_id, b"new", "test").await;
    stored.unwrap_err();
    let loaded = storage.load_key_async(&key_id, "test").await;
    assert_eq!(loaded.unwrap(), b"old");
}

/// The storage removes everything that it has of a key. If it can't, or if it can't look into the
/// folder, that is not a success.
#[tokio::test]
async fn test_hardware_storage_deletes_all_files_of_a_key() {
    let temp_dir = TempDir::new().unwrap();
    let hw_backend = Box::new(MockHardwareBackend::new());
    let storage = HardwareStorageBackend::new(temp_dir.path().to_path_buf(), hw_backend);
    let storage = storage.await.unwrap();
    storage.create_namespace_async("test").await.unwrap();
    let key_id = hsm_storage::KeyId::new("key");
    let stored = storage.store_key_async(&key_id, b"data", "test").await;
    stored.unwrap();

    // This stays if the system stops while it stores the key.
    let keys = temp_dir.path().join("namespaces/test/keys");
    std::fs::write(keys.join("key.sealed.tmp"), b"data").unwrap();
    storage.delete_key_async(&key_id, "test").await.unwrap();
    assert_eq!(std::fs::read_dir(&keys).unwrap().count(), 0);

    // A folder can't be removed like a file.
    std::fs::create_dir(keys.join("key.sealed")).unwrap();
    storage.delete_key_async(&key_id, "test").await.unwrap_err();

    std::fs::remove_dir_all(&keys).unwrap();
    storage.delete_key_async(&key_id, "test").await.unwrap_err();
    let stored = storage.store_key_async(&key_id, b"data", "test").await;
    assert!(matches!(stored, Err(StorageError::NamespaceNotFound(_))));
}

#[tokio::test]
async fn test_hardware_key_manager_delete_key() {
    let temp_dir = TempDir::new().unwrap();
    let hw_backend = Box::new(MockHardwareBackend::new());

    let storage = HardwareStorageBackend::new(
        temp_dir.path().to_path_buf(),
        Box::new(MockHardwareBackend::new()),
    )
    .await
    .unwrap();

    let manager = HardwareKeyManager::new(storage, hw_backend).await.unwrap();

    // Create namespace
    manager.create_namespace_async("test").await.unwrap();

    // Generate a key
    let spec = KeySpec {
        key_type: KeyType::Ed25519,
        namespace: "test".to_string(),
        policy: KeyUsagePolicy::default(),
        labels: HashMap::new(),
    };

    let key_id = manager.generate_key_async(spec).await.unwrap();

    // Delete key
    manager.delete_key_async(&key_id, "test").await.unwrap();

    // Verify key is deleted
    let result = manager.get_key_async(&key_id, "test").await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_hardware_key_manager_namespace_isolation() {
    let temp_dir = TempDir::new().unwrap();
    let hw_backend = Box::new(MockHardwareBackend::new());

    let storage = HardwareStorageBackend::new(
        temp_dir.path().to_path_buf(),
        Box::new(MockHardwareBackend::new()),
    )
    .await
    .unwrap();

    let manager = HardwareKeyManager::new(storage, hw_backend).await.unwrap();

    // Create namespaces
    manager.create_namespace_async("namespace-a").await.unwrap();
    manager.create_namespace_async("namespace-b").await.unwrap();

    // Generate key in namespace A
    let spec_a = KeySpec {
        key_type: KeyType::Ed25519,
        namespace: "namespace-a".to_string(),
        policy: KeyUsagePolicy::default(),
        labels: HashMap::new(),
    };
    let key_id_a = manager.generate_key_async(spec_a).await.unwrap();

    // Generate key in namespace B
    let spec_b = KeySpec {
        key_type: KeyType::EcdsaP256,
        namespace: "namespace-b".to_string(),
        policy: KeyUsagePolicy::default(),
        labels: HashMap::new(),
    };
    let key_id_b = manager.generate_key_async(spec_b).await.unwrap();

    // Can access key from its own namespace
    assert!(manager
        .get_key_async(&key_id_a, "namespace-a")
        .await
        .is_ok());
    assert!(manager
        .get_key_async(&key_id_b, "namespace-b")
        .await
        .is_ok());

    // Cannot access key from different namespace
    assert!(manager
        .get_key_async(&key_id_a, "namespace-b")
        .await
        .is_err());
    assert!(manager
        .get_key_async(&key_id_b, "namespace-a")
        .await
        .is_err());
}

#[tokio::test]
async fn test_hardware_key_manager_sync_api() {
    let temp_dir = TempDir::new().unwrap();
    let hw_backend = Box::new(MockHardwareBackend::new());

    let storage = HardwareStorageBackend::new(
        temp_dir.path().to_path_buf(),
        Box::new(MockHardwareBackend::new()),
    )
    .await
    .unwrap();

    let manager = HardwareKeyManager::new(storage, hw_backend).await.unwrap();

    // Create namespace
    manager.create_namespace_async("test").await.unwrap();

    // Test async API
    let spec = KeySpec {
        key_type: KeyType::Ed25519,
        namespace: "test".to_string(),
        policy: KeyUsagePolicy::default(),
        labels: HashMap::new(),
    };

    // Generate key using async API
    let key_id = manager.generate_key_async(spec).await.unwrap();

    // Get key using async API
    let key = manager.get_key_async(&key_id, "test").await.unwrap();

    assert_eq!(key.key_type, KeyType::Ed25519);
}

#[tokio::test]
async fn test_hardware_key_manager_operation_counter() {
    let temp_dir = TempDir::new().unwrap();
    let hw_backend = Box::new(MockHardwareBackend::new());

    let storage = HardwareStorageBackend::new(
        temp_dir.path().to_path_buf(),
        Box::new(MockHardwareBackend::new()),
    )
    .await
    .unwrap();

    let manager = HardwareKeyManager::new(storage, hw_backend).await.unwrap();

    // Create namespace
    manager.create_namespace_async("test").await.unwrap();

    // Generate a key
    let spec = KeySpec {
        key_type: KeyType::Ed25519,
        namespace: "test".to_string(),
        policy: KeyUsagePolicy {
            can_sign: true,
            can_encrypt: true,
            can_derive: false,
            can_export: false,
            max_operations: Some(5),
            expires_at: None,
        },
        labels: HashMap::new(),
    };

    let key_id = manager.generate_key_async(spec).await.unwrap();

    // Perform 5 signing operations
    for _ in 0..5 {
        manager
            .remote_sign_async(&key_id, "test", b"message")
            .await
            .unwrap();
    }

    // 6th operation should fail (max_operations reached)
    let result = manager.remote_sign_async(&key_id, "test", b"message").await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_hardware_key_manager_persistence() {
    let temp_dir = TempDir::new().unwrap();

    let key_id = {
        // Create first instance
        let hw_backend = Box::new(MockHardwareBackend::new());
        let storage = HardwareStorageBackend::new(
            temp_dir.path().to_path_buf(),
            Box::new(MockHardwareBackend::new()),
        )
        .await
        .unwrap();

        let manager = HardwareKeyManager::new(storage, hw_backend).await.unwrap();
        manager.create_namespace_async("test").await.unwrap();

        // Generate a key
        let spec = KeySpec {
            key_type: KeyType::Ed25519,
            namespace: "test".to_string(),
            policy: KeyUsagePolicy::default(),
            labels: HashMap::new(),
        };

        manager.generate_key_async(spec).await.unwrap()
    };

    // Create second instance and verify key persisted
    {
        let hw_backend = Box::new(MockHardwareBackend::new());
        let storage = HardwareStorageBackend::new(
            temp_dir.path().to_path_buf(),
            Box::new(MockHardwareBackend::new()),
        )
        .await
        .unwrap();

        let manager = HardwareKeyManager::new(storage, hw_backend).await.unwrap();

        // Key should still exist
        let key = manager.get_key_async(&key_id, "test").await.unwrap();
        assert_eq!(key.key_type, KeyType::Ed25519);
    }
}

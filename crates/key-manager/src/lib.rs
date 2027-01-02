#![deny(unsafe_code)]

//! Key Management Module
//!
//! Provides comprehensive key lifecycle management for the HSM, including generation,
//! storage, rotation, and deletion of cryptographic keys.
//!
//! # Key Lifecycle States
//!
//! Keys progress through the following states during their lifetime:
//!
//! ```text
//! ┌──────────────┐
//! │  Generation  │  ◄─── New key created
//! └──────┬───────┘
//!        │
//!        ▼
//! ┌──────────────┐
//! │    Active    │  ◄─── Key can be used for crypto operations
//! └──────┬───────┘
//!        │
//!        ├─────► rotate_key() ─────► New Active key (version n+1)
//!        │                          Old key → Deactivated
//!        │
//!        ▼
//! ┌──────────────┐
//! │ Deactivated  │  ◄─── Key can decrypt/verify old data, but not sign/encrypt new data
//! └──────┬───────┘
//!        │
//!        ▼
//! ┌──────────────┐
//! │  Destroyed   │  ◄─── Key material zeroized and entry removed (terminal)
//! └──────────────┘
//! ```
//!
//! ## State Transitions
//!
//! - **Active → Deactivated**: Manual via `update_state()` or automatic via `rotate_key()`
//! - **Deactivated → Destroyed**: Terminal deletion via `delete_key()`
//! - **Active → Destroyed**: Terminal deletion via `delete_key()`
//!
//! Reaching `Destroyed` via [`KeyManager::delete_key`] zeroizes the private key
//! material and removes the store entry; a subsequent `get_key` therefore
//! returns [`Error::KeyNotFound`]. (`KeyState::Destroyed` itself remains a valid
//! metadata state for backends, such as the hardware manager, that retain a
//! destroyed-key tombstone.)
//!
//! If the storage fails, [`DefaultKeyManager`] returns [`Error::StorageError`].
//! Nobody can use the key any more and it stays listed as `Destroyed`, but it can
//! come back when the keys are loaded again. Repeat the call until it succeeds.
//!
//! See [`KeyState`] for detailed state documentation.
//!
//! # Key Rotation Design
//!
//! Key rotation creates a new key version while preserving the old key for decryption/verification.
//!
//! ## Rotation Process
//!
//! 1. **Generate New Key**: Create new key with same type and policy
//! 2. **Link Versions**: New key references old key via `previous_version`
//! 3. **Increment Version**: New key gets `version = old_version + 1`
//! 4. **Deactivate Old Key**: Old key transitions to `Deactivated` state
//! 5. **Activate New Key**: New key is `Active` for new operations
//!
//! After an error, nothing has changed: there is no new key, and the old one can be used as before.
//!
//! ## Version Chain
//!
//! Keys maintain a version chain for audit and rollback:
//!
//! ```text
//! key_v1 (Deactivated) ◄─── key_v2 (Deactivated) ◄─── key_v3 (Active)
//!   └─ previous_version: None    └─ previous_version: key_v1   └─ previous_version: key_v2
//! ```
//!
//! ## Use Cases
//!
//! - **Scheduled Rotation**: Rotate keys on a fixed schedule (e.g., every 90 days)
//! - **Compromise Recovery**: Rotate immediately if key may be compromised. Decrypt the data of the
//!   old key, then set it to [`KeyState::Compromised`]: a key that is only deactivated still verifies
//!   signatures, forged ones included
//! - **Compliance**: Meet regulatory requirements for key rotation
//! - **Cryptoperiod Limits**: Limit amount of data encrypted with a single key
//!
//! ## Future Implementation
//!
//! The rotation module ([`rotation`]) will provide:
//! - Automatic rotation policies (time-based, operation-count-based)
//! - Rotation scheduling and execution
//! - Rotation history and audit logs
//!
//! # Namespace Isolation
//!
//! Keys are isolated by namespace to provide multi-tenancy:
//!
//! - **Isolation**: Keys in namespace "A" cannot be accessed from namespace "B"
//! - **Organization**: Group keys by environment (prod/dev), service, or tenant
//! - **Access Control**: Integrate with RBAC for namespace-level permissions
//!
//! # Examples
//!
//! ## Basic Key Generation
//!
//! ```
//! use hsm_key_manager::{DefaultKeyManager, KeyManager, KeySpec, KeyType, KeyUsagePolicy};
//! use std::collections::HashMap;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let manager = DefaultKeyManager::new();
//!
//! // Create a key specification
//! let spec = KeySpec {
//!     key_type: KeyType::Ed25519,
//!     namespace: "production".to_string(),
//!     policy: KeyUsagePolicy {
//!         can_sign: true,
//!         can_encrypt: false,
//!         can_derive: false,
//!         can_export: false,
//!         max_operations: Some(1_000_000),
//!         expires_at: None,
//!     },
//!     labels: HashMap::new(),
//! };
//!
//! // Generate the key
//! let key_id = manager.generate_key(spec)?;
//! println!("Generated key: {:?}", key_id);
//! # Ok(())
//! # }
//! ```
//!
//! ## Key Rotation
//!
//! ```no_run
//! use hsm_key_manager::{DefaultKeyManager, KeyManager, KeySpec, KeyType, KeyUsagePolicy};
//! use std::collections::HashMap;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let manager = DefaultKeyManager::new();
//!
//! // Generate initial key
//! let spec = KeySpec {
//!     key_type: KeyType::Rsa2048,
//!     namespace: "production".to_string(),
//!     policy: KeyUsagePolicy {
//!         can_sign: true,
//!         can_encrypt: false,
//!         can_derive: false,
//!         can_export: false,
//!         max_operations: None,
//!         expires_at: None,
//!     },
//!     labels: HashMap::new(),
//! };
//! let old_key_id = manager.generate_key(spec)?;
//!
//! // Rotate the key (creates new version, deactivates old)
//! let new_key_id = manager.rotate_key(&old_key_id, "production")?;
//!
//! // Old key is now deactivated and cannot be used for new signatures
//! assert!(manager.get_key(&old_key_id, "production").is_err());
//!
//! // It can still verify old signatures
//! let old_key = manager.get_key_to_decrypt_or_verify(&old_key_id, "production")?;
//!
//! // New key is active and should be used for new signatures
//! let new_key = manager.get_key(&new_key_id, "production")?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Listing Keys with Filters
//!
//! ```
//! use hsm_key_manager::{DefaultKeyManager, KeyManager, KeyFilter, KeyState};
//! use std::collections::HashMap;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let manager = DefaultKeyManager::new();
//!
//! // List all active keys in a namespace
//! let filter = KeyFilter {
//!     key_type: None,
//!     state: Some(KeyState::Active),
//!     labels: HashMap::new(),
//! };
//!
//! let keys = manager.list_keys("production", filter)?;
//! println!("Found {} active keys", keys.len());
//! # Ok(())
//! # }
//! ```

use hsm_crypto_engine::{CryptoEngine, DefaultCryptoEngine};
use hsm_storage::{StorageBackend, StorageError};
use hsm_time::Timestamp;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

pub mod error;
pub mod hd;
pub mod key;
pub mod lifecycle;
pub mod metadata;
pub mod namespace;
pub mod policy;
pub mod rotation;
pub mod store;

#[cfg(feature = "hardware")]
pub mod hardware;

#[cfg(feature = "hardware")]
pub mod config;

pub use error::{Error, Result};
pub use hd::{HdKeyManager, MasterKeyResult, MnemonicStrength};
pub use key::{HdKeyInfo, Key, KeyId, KeySpec, KeyState, KeyType, KeyUsagePolicy};
pub use metadata::{KeyFilter, KeyMetadata};
use store::KeyStore;

#[cfg(feature = "hardware")]
pub use hardware::{AsyncKeyManager, HardwareKeyManager};

#[cfg(feature = "hardware")]
pub use config::{
    create_hardware_backend, create_hardware_key_manager, HardwareBackendConfig,
    KeyManagerBackendType, KeyManagerConfig, NitroConfig, SevConfig, SgxConfig,
};

/// Main key manager trait
pub trait KeyManager: Send + Sync {
    /// Generate a new key
    fn generate_key(&self, spec: KeySpec) -> Result<KeyId>;

    /// Import an existing key
    fn import_key(&self, key_data: Vec<u8>, spec: KeySpec) -> Result<KeyId>;

    /// Get a key by ID (for cryptographic operations). The caller checks that the key's policy
    /// allows the operation.
    fn get_key(&self, key_id: &KeyId, namespace: &str) -> Result<Arc<Key>>;

    /// Get a key by ID, only to decrypt data or verify signatures that already exist. Never encrypt
    /// or sign with the result.
    ///
    /// Unlike [`get_key`](Self::get_key), this also returns a deactivated key, so that data stays
    /// readable after a rotation. Expiry and `max_operations` apply as in `get_key`.
    fn get_key_to_decrypt_or_verify(&self, key_id: &KeyId, namespace: &str) -> Result<Arc<Key>>;

    /// Get key metadata (without key material)
    fn get_metadata(&self, key_id: &KeyId, namespace: &str) -> Result<KeyMetadata>;

    /// List keys in a namespace
    fn list_keys(&self, namespace: &str, filter: KeyFilter) -> Result<Vec<KeyMetadata>>;

    /// List keys with pagination (batch operation)
    fn list_keys_batch(
        &self,
        namespace: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<KeyMetadata>>;

    /// Generate multiple keys in batch
    fn generate_keys_batch(&self, specs: Vec<KeySpec>) -> Result<Vec<KeyId>>;

    /// Delete multiple keys in batch
    fn delete_keys_batch(&self, key_ids: Vec<(KeyId, String)>) -> Result<()>;

    /// Rotate a key (create new version)
    ///
    /// After an error, nothing has changed: there is no new key, and the old one can
    /// be used as before.
    fn rotate_key(&self, key_id: &KeyId, namespace: &str) -> Result<KeyId>;

    /// Update key state
    fn update_state(&self, key_id: &KeyId, namespace: &str, state: KeyState) -> Result<()>;

    /// Delete a key (marks as destroyed and wipes material)
    ///
    /// If the storage fails, this returns an error, and the key can still be there
    /// when the keys are loaded again. Repeat the call until it succeeds.
    fn delete_key(&self, key_id: &KeyId, namespace: &str) -> Result<()>;

    /// Increment operation counter
    fn increment_operations(&self, key_id: &KeyId, namespace: &str) -> Result<()>;
}

/// Default implementation of KeyManager
pub struct DefaultKeyManager {
    store: KeyStore,
    /// Crypto engine retained for dependency injection. Key operations currently
    /// call the crypto-engine functions directly; this handle lets an alternative
    /// engine be supplied via `with_crypto_engine`.
    #[allow(dead_code)]
    crypto_engine: Arc<dyn CryptoEngine>,
    /// Optional durable, encrypted backing store.
    ///
    /// When present, key-lifecycle mutations (generate, import, rotate, state
    /// changes, delete) are written through to encrypted persistent storage and
    /// the in-memory working set is rehydrated from it on startup via
    /// [`DefaultKeyManager::hydrate`], so keys survive process restarts. When
    /// absent the manager is purely in-memory (suitable for tests).
    ///
    /// The hot path ([`KeyManager::increment_operations`], called on every crypto
    /// operation) is intentionally NOT persisted — that would mean a disk write
    /// per signature — so the operation counter is best-effort across restarts.
    storage: Option<Arc<Mutex<dyn StorageBackend>>>,
}

impl DefaultKeyManager {
    pub fn new() -> Self {
        Self {
            store: KeyStore::new(),
            crypto_engine: Arc::new(DefaultCryptoEngine),
            storage: None,
        }
    }

    pub fn with_crypto_engine(crypto_engine: Arc<dyn CryptoEngine>) -> Self {
        Self {
            store: KeyStore::new(),
            crypto_engine,
            storage: None,
        }
    }

    /// Create a key manager backed by a durable, encrypted storage backend.
    ///
    /// Lifecycle mutations are written through to `storage`. Call
    /// [`DefaultKeyManager::hydrate`] once after construction to load any
    /// previously persisted keys into the in-memory working set.
    pub fn with_storage(storage: Arc<Mutex<dyn StorageBackend>>) -> Self {
        Self {
            store: KeyStore::new(),
            crypto_engine: Arc::new(DefaultCryptoEngine),
            storage: Some(storage),
        }
    }

    /// Load all persisted keys from the durable backing store into the in-memory
    /// working set. No-op when no storage backend is configured. Returns the
    /// number of keys loaded.
    pub fn hydrate(&self) -> Result<usize> {
        let Some(storage) = &self.storage else {
            return Ok(0);
        };
        let storage = storage
            .lock()
            .map_err(|_| Error::StorageError("storage mutex poisoned during hydrate".into()))?;
        let mut loaded = 0;
        for namespace in storage
            .list_namespaces()
            .map_err(|e| Error::StorageError(e.to_string()))?
        {
            for key_id in storage
                .list_keys(&namespace)
                .map_err(|e| Error::StorageError(e.to_string()))?
            {
                let bytes = storage
                    .load_key(&key_id, &namespace)
                    .map_err(|e| Error::StorageError(e.to_string()))?;
                let key: Key = postcard::from_bytes(&bytes).map_err(|e| {
                    Error::StorageError(format!("failed to deserialize persisted key: {e}"))
                })?;
                self.store.insert(&namespace, key)?;
                loaded += 1;
            }
        }
        Ok(loaded)
    }

    /// Count the keys of all namespaces, by namespace, type and state.
    pub fn count_keys(&self) -> HashMap<(String, KeyType, KeyState), usize> {
        self.store.counts()
    }

    /// Lock the durable backing store (`None` if there is none).
    fn lock_storage(&self) -> Result<Option<MutexGuard<'_, dyn StorageBackend + 'static>>> {
        let Some(storage) = &self.storage else {
            return Ok(None);
        };
        let storage = storage
            .lock()
            .map_err(|_| Error::StorageError("storage mutex poisoned".into()))?;
        Ok(Some(storage))
    }

    /// Write a key through to the durable backing store (no-op if none).
    fn persist_key(&self, namespace: &str, key: &Key) -> Result<()> {
        match self.lock_storage()? {
            Some(mut storage) => write_keys(&mut *storage, namespace, &[key]),
            None => Ok(()),
        }
    }

    /// Re-persist the current in-memory state of an existing key (no-op if no
    /// storage backend is configured).
    fn persist_existing(&self, namespace: &str, key_id: &KeyId) -> Result<()> {
        let Some(mut storage) = self.lock_storage()? else {
            return Ok(());
        };
        // Read the key after locking the storage. An older copy would undo what
        // another request changed in the meantime, or write back a deleted key.
        let key = self.store.get(namespace, key_id)?;
        write_keys(&mut *storage, namespace, &[&key])
    }
}

/// Write keys to the durable backing store: all of them, or none.
fn write_keys(storage: &mut dyn StorageBackend, namespace: &str, keys: &[&Key]) -> Result<()> {
    let keys = keys
        .iter()
        .map(|key| Ok((storage_key_id(&key.id), postcard::to_allocvec(key)?)))
        .collect::<postcard::Result<Vec<_>>>()
        .map_err(|e| Error::StorageError(format!("failed to serialize key: {e}")))?;
    let keys: Vec<_> = keys
        .iter()
        .map(|(id, bytes)| (id, bytes.as_slice()))
        .collect();
    // Create the namespace lazily and idempotently before the first write.
    let exists = storage
        .list_namespaces()
        .map_err(|e| Error::StorageError(e.to_string()))?
        .iter()
        .any(|n| n == namespace);
    if !exists {
        storage
            .create_namespace(namespace)
            .map_err(|e| Error::StorageError(e.to_string()))?;
    }
    storage
        .store_keys(&keys, namespace)
        .map_err(|e| Error::StorageError(e.to_string()))
}

/// Map a key-manager [`KeyId`] (a UUID) to the storage layer's string-typed
/// `KeyId`, which is the durable lookup handle in the encrypted store.
fn storage_key_id(key_id: &KeyId) -> hsm_storage::KeyId {
    hsm_storage::KeyId::new(key_id.to_string())
}

impl Default for DefaultKeyManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultKeyManager {
    /// Create a key without storing it
    fn create_key(spec: KeySpec) -> Result<Key> {
        use hsm_crypto_engine::asymmetric::{bls, ecdsa, ed25519, rsa, secp256k1};

        // Generate key material using crypto engine
        let (private_material, public_material) = match spec.key_type {
            KeyType::Ed25519 => {
                let (priv_key, pub_key) = ed25519::Ed25519Engine::generate_keypair()
                    .map_err(|e| Error::KeyGenerationFailed(e.to_string()))?;
                (Some(priv_key), Some(pub_key))
            }
            KeyType::EcdsaP256 => {
                let (priv_key, pub_key) = ecdsa::EcdsaEngine::generate_p256_keypair()
                    .map_err(|e| Error::KeyGenerationFailed(e.to_string()))?;
                (Some(priv_key), Some(pub_key))
            }
            KeyType::EcdsaP384 => {
                let (priv_key, pub_key) = ecdsa::EcdsaEngine::generate_p384_keypair()
                    .map_err(|e| Error::KeyGenerationFailed(e.to_string()))?;
                (Some(priv_key), Some(pub_key))
            }
            KeyType::Secp256k1 => {
                let (priv_key, pub_key) = secp256k1::Secp256k1Engine::generate_keypair()
                    .map_err(|e| Error::KeyGenerationFailed(e.to_string()))?;
                (Some(priv_key), Some(pub_key))
            }
            KeyType::Bls12381 => {
                let (priv_key, pub_key) = bls::BlsEngine::generate_keypair()
                    .map_err(|e| Error::KeyGenerationFailed(e.to_string()))?;
                (Some(priv_key), Some(pub_key))
            }
            KeyType::Rsa2048 => {
                let (priv_key, pub_key) = rsa::RsaEngine::generate_keypair(2048)
                    .map_err(|e| Error::KeyGenerationFailed(e.to_string()))?;
                (Some(priv_key), Some(pub_key))
            }
            KeyType::Rsa3072 => {
                let (priv_key, pub_key) = rsa::RsaEngine::generate_keypair(3072)
                    .map_err(|e| Error::KeyGenerationFailed(e.to_string()))?;
                (Some(priv_key), Some(pub_key))
            }
            KeyType::Rsa4096 => {
                let (priv_key, pub_key) = rsa::RsaEngine::generate_keypair(4096)
                    .map_err(|e| Error::KeyGenerationFailed(e.to_string()))?;
                (Some(priv_key), Some(pub_key))
            }
            _ => return Err(Error::UnsupportedKeyType(spec.key_type)),
        };

        // Create key object
        Ok(Key {
            id: KeyId::new(),
            key_type: spec.key_type,
            private_material,
            public_material,
            state: KeyState::Active,
            namespace: spec.namespace,
            created_at: Timestamp::now(),
            policy: spec.policy,
            version: 1,
            previous_version: None,
            operation_count: 0,
            hd_info: None, // Non-HD keys don't have HD info
        })
    }
}

impl KeyManager for DefaultKeyManager {
    fn generate_key(&self, spec: KeySpec) -> Result<KeyId> {
        let namespace = spec.namespace.clone();
        let key = Self::create_key(spec)?;
        let key_id = key.id;

        // Persist to durable storage first so a generated key is always
        // recoverable on restart, then publish it to the in-memory working set.
        self.persist_key(&namespace, &key)?;
        self.store.insert(&namespace, key)?;

        Ok(key_id)
    }

    fn get_key(&self, key_id: &KeyId, namespace: &str) -> Result<Arc<Key>> {
        let key = self.store.get(namespace, key_id)?;

        // Verify key can be used
        if !key.can_use() {
            return Err(Error::KeyNotUsable(*key_id));
        }

        if key.has_reached_max_operations() {
            return Err(Error::MaxOperationsReached(*key_id));
        }

        Ok(key)
    }

    fn get_key_to_decrypt_or_verify(&self, key_id: &KeyId, namespace: &str) -> Result<Arc<Key>> {
        let key = self.store.get(namespace, key_id)?;

        if !key.can_decrypt_or_verify() {
            return Err(Error::KeyNotUsable(*key_id));
        }

        if key.has_reached_max_operations() {
            return Err(Error::MaxOperationsReached(*key_id));
        }

        Ok(key)
    }

    fn get_metadata(&self, key_id: &KeyId, namespace: &str) -> Result<KeyMetadata> {
        let key = self.store.get(namespace, key_id)?;
        Ok(KeyMetadata::from_key(&key))
    }

    fn list_keys(&self, namespace: &str, filter: KeyFilter) -> Result<Vec<KeyMetadata>> {
        let key_ids = self.store.list(namespace)?;

        let mut metadata_list = Vec::new();
        for key_id in key_ids {
            if let Ok(key) = self.store.get(namespace, &key_id) {
                // Apply filters
                if let Some(key_type) = filter.key_type {
                    if key.key_type != key_type {
                        continue;
                    }
                }

                if let Some(state) = filter.state {
                    if key.state != state {
                        continue;
                    }
                }

                metadata_list.push(KeyMetadata::from_key(&key));
            }
        }

        Ok(metadata_list)
    }

    fn rotate_key(&self, key_id: &KeyId, namespace: &str) -> Result<KeyId> {
        // Get existing key
        let old_key = self.store.get(namespace, key_id)?;

        // The new key takes over the policy, so it would be expired from the start.
        if old_key.is_expired() {
            return Err(Error::KeyNotUsable(*key_id));
        }

        // Create the new key with the same properties. This can take seconds, so the storage
        // is not locked yet.
        let mut new_key = Self::create_key(KeySpec {
            key_type: old_key.key_type,
            namespace: namespace.to_string(),
            policy: old_key.policy.clone(),
            labels: std::collections::HashMap::new(),
        })?;
        new_key.previous_version = Some(*key_id);
        new_key.version = old_key.version + 1;
        let new_key_id = new_key.id;

        // The storage stays locked until the memory has the same keys.
        let mut storage = self.lock_storage()?;
        if let Some(storage) = &mut storage {
            // Another request can have changed or deleted the old key in the meantime.
            let old_key = self.store.get(namespace, key_id)?;
            let mut old_key = Key::clone(&old_key);
            old_key.deactivate();
            write_keys(&mut **storage, namespace, &[&new_key, &old_key])?;
        }
        self.store.update(namespace, key_id, Key::deactivate)?;
        self.store.insert(namespace, new_key)?;

        Ok(new_key_id)
    }

    fn update_state(&self, key_id: &KeyId, namespace: &str, state: KeyState) -> Result<()> {
        self.store.update(namespace, key_id, |key| {
            key.state = state;
        })?;
        self.persist_existing(namespace, key_id)
    }

    fn delete_key(&self, key_id: &KeyId, namespace: &str) -> Result<()> {
        // Nobody can use the key from here on, and its key material is wiped, even if
        // the storage fails. The key then stays listed as destroyed, so that the
        // caller can delete it again.
        self.store.update(namespace, key_id, |key| {
            key.state = KeyState::Destroyed;
            key.private_material = None;
        })?;

        // Keep the storage locked until the key is gone from memory too: a state
        // change that waits for the storage must not find a key to write back.
        let mut storage = self.lock_storage()?;
        if let Some(storage) = &mut storage {
            match storage.delete_key(&storage_key_id(key_id), namespace) {
                // The storage has no such key any more, and the next start does not
                // bring it back either.
                Ok(()) | Err(StorageError::KeyNotFound(_)) => {}
                Err(e) => return Err(Error::StorageError(e.to_string())),
            }
        }
        self.store.delete(namespace, key_id)?;
        Ok(())
    }

    fn increment_operations(&self, key_id: &KeyId, namespace: &str) -> Result<()> {
        self.store.update(namespace, key_id, |key| {
            key.increment_operations();
        })
    }

    fn import_key(&self, key_data: Vec<u8>, spec: KeySpec) -> Result<KeyId> {
        use hsm_crypto_engine::KeyMaterial;

        // Parse and validate key data based on key type
        let (private_material, public_material) = match spec.key_type {
            KeyType::Ed25519 => {
                // Ed25519 private key is 32 bytes
                if key_data.len() != 32 {
                    return Err(Error::InvalidKeyData(format!(
                        "Ed25519 private key must be 32 bytes, got {}",
                        key_data.len()
                    )));
                }

                // Derive public key from private key
                use ed25519_dalek::{SigningKey, VerifyingKey};
                let signing_key =
                    SigningKey::from_bytes(key_data.as_slice().try_into().map_err(|_| {
                        Error::InvalidKeyData("Invalid Ed25519 key bytes".to_string())
                    })?);
                let verifying_key: VerifyingKey = (&signing_key).into();

                (
                    Some(KeyMaterial::from_bytes(key_data)),
                    Some(verifying_key.to_bytes().to_vec()),
                )
            }

            KeyType::EcdsaP256 => {
                // ECDSA P-256 private key is typically 32 bytes (scalar)
                if key_data.len() != 32 {
                    return Err(Error::InvalidKeyData(format!(
                        "ECDSA P-256 private key must be 32 bytes, got {}",
                        key_data.len()
                    )));
                }

                // Derive public key from private key
                use p256::ecdsa::{SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey};

                let signing_key = P256SigningKey::from_slice(&key_data)
                    .map_err(|e| Error::InvalidKeyData(format!("Invalid P-256 key: {}", e)))?;
                let verifying_key: P256VerifyingKey = *signing_key.verifying_key();
                let public_bytes = verifying_key.to_encoded_point(false).as_bytes().to_vec();

                (Some(KeyMaterial::from_bytes(key_data)), Some(public_bytes))
            }

            KeyType::EcdsaP384 => {
                // ECDSA P-384 private key is typically 48 bytes (scalar)
                if key_data.len() != 48 {
                    return Err(Error::InvalidKeyData(format!(
                        "ECDSA P-384 private key must be 48 bytes, got {}",
                        key_data.len()
                    )));
                }

                // Derive public key from private key
                use p384::ecdsa::{SigningKey as P384SigningKey, VerifyingKey as P384VerifyingKey};

                let signing_key = P384SigningKey::from_slice(&key_data)
                    .map_err(|e| Error::InvalidKeyData(format!("Invalid P-384 key: {}", e)))?;
                let verifying_key: P384VerifyingKey = *signing_key.verifying_key();
                let public_bytes = verifying_key.to_encoded_point(false).as_bytes().to_vec();

                (Some(KeyMaterial::from_bytes(key_data)), Some(public_bytes))
            }

            KeyType::Secp256k1 => {
                // secp256k1 private key is 32 bytes
                if key_data.len() != 32 {
                    return Err(Error::InvalidKeyData(format!(
                        "secp256k1 private key must be 32 bytes, got {}",
                        key_data.len()
                    )));
                }

                // Derive public key from private key
                use k256::ecdsa::{SigningKey, VerifyingKey};

                let signing_key = SigningKey::from_slice(&key_data)
                    .map_err(|e| Error::InvalidKeyData(format!("Invalid secp256k1 key: {}", e)))?;
                let verifying_key: VerifyingKey = *signing_key.verifying_key();
                let public_bytes = verifying_key.to_sec1_bytes().to_vec();

                (Some(KeyMaterial::from_bytes(key_data)), Some(public_bytes))
            }

            KeyType::Bls12381 => {
                // BLS private key is 32 bytes
                if key_data.len() != 32 {
                    return Err(Error::InvalidKeyData(format!(
                        "BLS private key must be 32 bytes, got {}",
                        key_data.len()
                    )));
                }

                // Derive public key from private key
                use blst::min_pk::SecretKey;

                let secret_key = SecretKey::from_bytes(&key_data)
                    .map_err(|e| Error::InvalidKeyData(format!("Invalid BLS key: {:?}", e)))?;
                let public_key = secret_key.sk_to_pk();
                let public_bytes = public_key.compress().to_vec();

                (Some(KeyMaterial::from_bytes(key_data)), Some(public_bytes))
            }

            KeyType::Rsa2048 | KeyType::Rsa3072 | KeyType::Rsa4096 => {
                // RSA private key is in PKCS#1 DER format
                // We'll store the raw bytes and derive the public key
                use rsa::{
                    pkcs1::DecodeRsaPrivateKey, pkcs1::EncodeRsaPublicKey, traits::PublicKeyParts,
                    PrivateKey, PublicKey,
                };

                let private_key = PrivateKey::from_pkcs1_der(&key_data)
                    .map_err(|e| Error::InvalidKeyData(format!("Invalid RSA key: {}", e)))?;

                // Validate key size matches expected type
                let key_bits = private_key.n().bit_width() as usize;
                let expected_bits = match spec.key_type {
                    KeyType::Rsa2048 => 2048,
                    KeyType::Rsa3072 => 3072,
                    KeyType::Rsa4096 => 4096,
                    _ => unreachable!(),
                };

                if key_bits != expected_bits {
                    return Err(Error::InvalidKeyData(format!(
                        "RSA key size mismatch: expected {} bits, got {}",
                        expected_bits, key_bits
                    )));
                }

                let public_key = PublicKey::from(&private_key);
                let public_bytes = public_key
                    .to_pkcs1_der()
                    .map_err(|e| {
                        Error::InvalidKeyData(format!("Failed to encode public key: {}", e))
                    })?
                    .as_bytes()
                    .to_vec();

                (Some(KeyMaterial::from_bytes(key_data)), Some(public_bytes))
            }

            _ => {
                return Err(Error::UnsupportedKeyType(spec.key_type));
            }
        };

        // Create key object
        let key = Key {
            id: KeyId::new(),
            key_type: spec.key_type,
            private_material,
            public_material,
            state: KeyState::Active,
            namespace: spec.namespace.clone(),
            created_at: Timestamp::now(),
            policy: spec.policy,
            version: 1,
            previous_version: None,
            operation_count: 0,
            hd_info: None, // Imported keys don't have HD info (unless explicitly imported as HD)
        };

        let key_id = key.id;

        // Persist before publishing to the in-memory store (durable-first).
        self.persist_key(&spec.namespace, &key)?;
        self.store.insert(&spec.namespace, key)?;

        Ok(key_id)
    }

    fn list_keys_batch(
        &self,
        namespace: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<KeyMetadata>> {
        let key_ids = self.store.list_batch(namespace, offset, limit)?;

        let mut metadata_list = Vec::new();
        for key_id in key_ids {
            if let Ok(key) = self.store.get(namespace, &key_id) {
                metadata_list.push(KeyMetadata::from_key(&key));
            }
        }

        Ok(metadata_list)
    }

    fn generate_keys_batch(&self, specs: Vec<KeySpec>) -> Result<Vec<KeyId>> {
        let mut key_ids = Vec::new();

        for spec in specs {
            let key_id = self.generate_key(spec)?;
            key_ids.push(key_id);
        }

        Ok(key_ids)
    }

    fn delete_keys_batch(&self, key_ids: Vec<(KeyId, String)>) -> Result<()> {
        for (key_id, namespace) in key_ids {
            self.delete_key(&key_id, &namespace)?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tracing::level_filters::LevelFilter;
    use tracing::subscriber::DefaultGuard;
    use tracing::{Event, Level, Metadata, Subscriber};
    use tracing_subscriber::layer::{Context, SubscriberExt};
    use tracing_subscriber::registry::LookupSpan;
    use tracing_subscriber::Layer;

    /// A minimal tracing layer that counts ERROR-level events. Used to prove
    /// that `delete_key` no longer emits `tracing::error!` on the happy path.
    #[derive(Clone, Default)]
    struct ErrorCounter(Arc<AtomicUsize>);

    impl<S> Layer<S> for ErrorCounter
    where
        S: Subscriber + for<'a> LookupSpan<'a>,
    {
        fn enabled(&self, metadata: &Metadata<'_>, _ctx: Context<'_, S>) -> bool {
            *metadata.level() == Level::ERROR
        }

        fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
            if *event.metadata().level() == Level::ERROR {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    fn install_error_counter() -> (Arc<AtomicUsize>, DefaultGuard) {
        let counter = Arc::new(AtomicUsize::new(0));
        let layer = ErrorCounter(Arc::clone(&counter));
        let subscriber = tracing_subscriber::registry()
            .with(LevelFilter::ERROR)
            .with(layer);
        let guard = tracing::subscriber::set_default(subscriber);
        (counter, guard)
    }

    fn ed25519_spec(namespace: &str) -> KeySpec {
        KeySpec {
            key_type: KeyType::Ed25519,
            namespace: namespace.to_string(),
            policy: KeyUsagePolicy {
                can_sign: true,
                can_encrypt: false,
                can_derive: false,
                can_export: false,
                max_operations: None,
                expires_at: None,
            },
            labels: HashMap::new(),
        }
    }

    /// MEDIUM #20 regression: a successful `delete_key` must NOT emit any
    /// `tracing::error!` event.
    ///
    /// Before the fix, `delete_key` removed the entry and then called
    /// `update_state(.., Destroyed)`, which failed with `KeyNotFound` and
    /// logged an ERROR on EVERY delete. This test captures ERROR-level tracing
    /// events around the delete and asserts the count is zero — it FAILS on the
    /// old code (count == 1) and PASSES after the fix (count == 0).
    #[test]
    fn test_delete_key_does_not_error_log_on_happy_path() {
        let manager = DefaultKeyManager::new();
        let key_id = manager
            .generate_key(ed25519_spec("test"))
            .expect("generate");

        let (error_count, _guard) = install_error_counter();

        let result = manager.delete_key(&key_id, "test");

        let errors = error_count.load(Ordering::SeqCst);
        assert!(result.is_ok(), "delete_key should succeed");
        assert_eq!(
            errors, 0,
            "successful delete_key must not emit any tracing::error! events (got {})",
            errors
        );
    }

    /// The documented terminal lifecycle: after `delete_key`, the key is gone
    /// (zeroized + removed) and `get_key` returns `KeyNotFound`.
    #[test]
    fn test_delete_key_lifecycle_is_terminal() {
        let manager = DefaultKeyManager::new();
        let key_id = manager
            .generate_key(ed25519_spec("test"))
            .expect("generate");

        // Key exists and is Active before deletion.
        assert!(manager.get_key(&key_id, "test").is_ok());

        manager.delete_key(&key_id, "test").expect("delete");

        // After deletion the entry is removed; lookups fail with KeyNotFound.
        match manager.get_key(&key_id, "test") {
            Err(Error::KeyNotFound(missing)) => assert_eq!(missing, key_id),
            other => panic!("expected KeyNotFound after delete, got {:?}", other),
        }
    }

    /// Deleting a non-existent key still surfaces the error to the caller
    /// (the store's `KeyNotFound`), rather than swallowing it.
    #[test]
    fn test_delete_missing_key_returns_error() {
        let manager = DefaultKeyManager::new();
        let missing = KeyId::new();
        assert!(matches!(
            manager.delete_key(&missing, "test"),
            Err(Error::KeyNotFound(_))
        ));
    }

    /// A storage-backed manager persists generated keys so a fresh manager
    /// (simulating a process restart) recovers them via `hydrate`. This is the
    /// guarantee the in-memory-only server lacked: keys surviving a restart.
    #[test]
    fn test_keys_persist_across_restart() {
        use hsm_storage::{EncryptedFileStorage, MasterKey};

        let dir = tempfile::tempdir().expect("tempdir");
        let mk = || MasterKey::from_bytes(vec![0x11u8; 32]).expect("master key");

        // First boot: generate a key through the persistent manager.
        let key_id = {
            let storage =
                EncryptedFileStorage::new(dir.path().to_path_buf(), mk()).expect("storage");
            let manager = DefaultKeyManager::with_storage(Arc::new(Mutex::new(storage)));
            let key_id = manager
                .generate_key(ed25519_spec("prod"))
                .expect("generate");
            assert!(manager.get_metadata(&key_id, "prod").is_ok());
            key_id
        };

        // Second boot: a brand-new manager + fresh storage handle over the same
        // directory recovers the key after hydrate().
        let storage = EncryptedFileStorage::new(dir.path().to_path_buf(), mk()).expect("storage");
        let manager = DefaultKeyManager::with_storage(Arc::new(Mutex::new(storage)));
        let loaded = manager.hydrate().expect("hydrate");
        assert_eq!(loaded, 1, "exactly one persisted key should be recovered");
        assert!(
            manager.get_metadata(&key_id, "prod").is_ok(),
            "recovered key must be retrievable after restart"
        );
    }

    /// A key deleted before "restart" must not reappear after hydrate — the
    /// durable copy is removed on delete, not merely the in-memory entry.
    #[test]
    fn test_deleted_key_does_not_resurrect_after_restart() {
        use hsm_storage::{EncryptedFileStorage, MasterKey};

        let dir = tempfile::tempdir().expect("tempdir");
        let mk = || MasterKey::from_bytes(vec![0x22u8; 32]).expect("master key");

        let key_id = {
            let storage =
                EncryptedFileStorage::new(dir.path().to_path_buf(), mk()).expect("storage");
            let manager = DefaultKeyManager::with_storage(Arc::new(Mutex::new(storage)));
            let key_id = manager
                .generate_key(ed25519_spec("prod"))
                .expect("generate");
            manager.delete_key(&key_id, "prod").expect("delete");
            key_id
        };

        let storage = EncryptedFileStorage::new(dir.path().to_path_buf(), mk()).expect("storage");
        let manager = DefaultKeyManager::with_storage(Arc::new(Mutex::new(storage)));
        let loaded = manager.hydrate().expect("hydrate");
        assert_eq!(loaded, 0, "a deleted key must not be recovered on restart");
        assert!(manager.get_key(&key_id, "prod").is_err());
    }

    /// A manager that reads the keys in `directory`, like the server does when it
    /// starts, and its storage
    fn start_with_storage(
        directory: &std::path::Path,
    ) -> (DefaultKeyManager, Arc<Mutex<dyn StorageBackend>>) {
        use hsm_storage::{EncryptedFileStorage, MasterKey};

        let master_key = MasterKey::from_bytes(vec![0x44u8; 32]).expect("master key");
        let storage = EncryptedFileStorage::new(directory.to_path_buf(), master_key);
        let storage: Arc<Mutex<dyn StorageBackend>> =
            Arc::new(Mutex::new(storage.expect("storage")));
        let manager = DefaultKeyManager::with_storage(storage.clone());
        manager.hydrate().expect("hydrate");
        (manager, storage)
    }

    /// If the storage fails, the key can come back at the next start. The caller
    /// must learn that, and nobody may use the key any more until then.
    #[test]
    fn test_failed_delete_is_reported_and_can_be_repeated() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (manager, _) = start_with_storage(dir.path());
        let key_id = manager
            .generate_key(ed25519_spec("prod"))
            .expect("generate");

        let (folder, away) = (dir.path().join("namespaces"), dir.path().join("away"));
        std::fs::rename(&folder, &away).expect("rename");
        std::fs::write(&folder, b"a file, not a folder").expect("write");
        assert!(matches!(
            manager.delete_key(&key_id, "prod"),
            Err(Error::StorageError(_))
        ));

        assert!(matches!(
            manager.get_key(&key_id, "prod"),
            Err(Error::KeyNotUsable(_))
        ));
        assert!(matches!(
            manager.get_key_to_decrypt_or_verify(&key_id, "prod"),
            Err(Error::KeyNotUsable(_))
        ));
        let key = manager.store.get("prod", &key_id).expect("still known");
        assert_eq!(key.state, KeyState::Destroyed);
        assert!(key.private_material.is_none());

        // The folder is missing now, as if its disk was not mounted.
        std::fs::remove_file(&folder).expect("remove");
        assert!(matches!(
            manager.delete_key(&key_id, "prod"),
            Err(Error::StorageError(_))
        ));

        std::fs::rename(&away, &folder).expect("rename");
        manager.delete_key(&key_id, "prod").expect("delete");
        assert!(matches!(
            manager.get_metadata(&key_id, "prod"),
            Err(Error::KeyNotFound(_))
        ));
        drop(manager);

        let (manager, _) = start_with_storage(dir.path());
        assert!(matches!(
            manager.get_metadata(&key_id, "prod"),
            Err(Error::KeyNotFound(_))
        ));
    }

    /// A key whose file is already gone can be deleted, and the next start does not
    /// write the file again.
    #[test]
    fn test_key_without_a_file_can_be_deleted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (manager, _) = start_with_storage(dir.path());
        let key_id = manager
            .generate_key(ed25519_spec("prod"))
            .expect("generate");
        let file = format!("namespaces/prod/keys/key-{}.enc", storage_key_id(&key_id));
        std::fs::remove_file(dir.path().join(file)).expect("remove");

        manager.delete_key(&key_id, "prod").expect("delete");
        assert!(manager.get_metadata(&key_id, "prod").is_err());
        drop(manager);

        let (manager, _) = start_with_storage(dir.path());
        assert!(manager.get_metadata(&key_id, "prod").is_err());
    }

    /// If the folder of a namespace is missing, new keys must not get a new folder: they
    /// would be lost as soon as the old one is back.
    #[test]
    fn test_missing_namespace_folder_is_not_replaced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (manager, _) = start_with_storage(dir.path());
        let key_id = manager
            .generate_key(ed25519_spec("prod"))
            .expect("generate");

        let (folder, away) = (dir.path().join("namespaces/prod"), dir.path().join("away"));
        std::fs::rename(&folder, &away).expect("rename");
        assert!(matches!(
            manager.generate_key(ed25519_spec("prod")),
            Err(Error::StorageError(_))
        ));
        assert!(matches!(
            manager.rotate_key(&key_id, "prod"),
            Err(Error::StorageError(_))
        ));
        manager.get_key(&key_id, "prod").expect("still active");
        assert!(matches!(
            manager.delete_key(&key_id, "prod"),
            Err(Error::StorageError(_))
        ));
        assert!(!folder.exists());

        std::fs::rename(&away, &folder).expect("rename");
        manager.delete_key(&key_id, "prod").expect("delete");

        // The same if the namespace has no keys any more.
        std::fs::rename(&folder, &away).expect("rename");
        assert!(matches!(
            manager.generate_key(ed25519_spec("prod")),
            Err(Error::StorageError(_))
        ));
        assert!(!folder.exists());
        std::fs::rename(&away, &folder).expect("rename");
        drop(manager);

        let (manager, _) = start_with_storage(dir.path());
        let keys = manager.list_keys("prod", KeyFilter::default());
        assert!(keys.expect("list").is_empty());
    }

    /// A state change that waits for the storage while the key is deleted must not
    /// write the key back.
    #[test]
    fn test_state_change_does_not_restore_a_deleted_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (manager, storage) = start_with_storage(dir.path());
        let key_id = manager
            .generate_key(ed25519_spec("prod"))
            .expect("generate");

        std::thread::scope(|scope| {
            // While the storage is locked, the change reaches the memory and then waits.
            let mut locked = storage.lock().expect("storage");
            let change =
                scope.spawn(|| manager.update_state(&key_id, "prod", KeyState::Deactivated));
            let state = || manager.store.get("prod", &key_id).expect("known").state;
            while state() != KeyState::Deactivated {
                std::thread::yield_now();
            }
            std::thread::sleep(std::time::Duration::from_millis(50));

            let file = storage_key_id(&key_id);
            locked.delete_key(&file, "prod").expect("delete file");
            manager.store.delete("prod", &key_id).expect("delete");
            drop(locked);

            assert!(matches!(
                change.join().expect("no panic"),
                Err(Error::KeyNotFound(_))
            ));
        });

        let storage = storage.lock().expect("storage");
        assert!(storage.list_keys("prod").expect("list").is_empty());
    }

    /// A key is deleted while its new key is created. The rotation fails, and nothing
    /// stays of it.
    #[test]
    fn test_rotation_of_a_deleted_key_changes_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (manager, storage) = start_with_storage(dir.path());
        let key_id = manager
            .generate_key(ed25519_spec("prod"))
            .expect("generate");

        std::thread::scope(|scope| {
            // The rotation has the new key and waits for the storage.
            let mut locked = storage.lock().expect("storage");
            let rotation = scope.spawn(|| manager.rotate_key(&key_id, "prod"));
            std::thread::sleep(std::time::Duration::from_millis(50));

            let file = storage_key_id(&key_id);
            locked.delete_key(&file, "prod").expect("delete file");
            manager.store.delete("prod", &key_id).expect("delete");
            drop(locked);

            assert!(matches!(
                rotation.join().expect("no panic"),
                Err(Error::KeyNotFound(_))
            ));
        });

        let keys = manager.list_keys("prod", KeyFilter::default());
        assert!(keys.expect("list").is_empty());
        let storage = storage.lock().expect("storage");
        assert!(storage.list_keys("prod").expect("list").is_empty());
    }

    /// The new state of the old key is in the journal, but its file can't be written. The
    /// next start does that, so the rotation is a success.
    #[test]
    fn test_rotation_is_completed_by_the_next_start() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut manager, _) = start_with_storage(dir.path());
        let old_key_id = manager
            .generate_key(ed25519_spec("prod"))
            .expect("generate");

        // A folder is in the place of the file.
        let file = format!("namespaces/prod/keys/key-{old_key_id}.meta");
        let file = dir.path().join(file);
        std::fs::remove_file(&file).expect("remove");
        std::fs::create_dir(&file).expect("create");
        let new_key_id = manager.rotate_key(&old_key_id, "prod").expect("rotate");
        std::fs::remove_dir(&file).expect("remove");

        for restart in [false, true] {
            if restart {
                drop(manager);
                manager = start_with_storage(dir.path()).0;
            }
            let state = |key_id| manager.get_metadata(key_id, "prod").expect("known").state;
            assert_eq!(state(&old_key_id), KeyState::Deactivated);
            assert_eq!(state(&new_key_id), KeyState::Active);
        }
    }

    /// The old key of a rotation is stored with its key material, so data that it
    /// protects stays readable after a restart too.
    #[test]
    fn test_rotated_key_stays_readable_after_restart() {
        use hsm_storage::{EncryptedFileStorage, MasterKey};

        let dir = tempfile::tempdir().expect("tempdir");
        let start = || {
            let master_key = MasterKey::from_bytes(vec![0x33u8; 32]).expect("master key");
            let storage = EncryptedFileStorage::new(dir.path().to_path_buf(), master_key);
            let storage = Arc::new(Mutex::new(storage.expect("storage")));
            let manager = DefaultKeyManager::with_storage(storage);
            (manager.hydrate().expect("hydrate"), manager)
        };

        let (_, manager) = start();
        let old_key_id = manager
            .generate_key(ed25519_spec("prod"))
            .expect("generate");
        let before = manager.get_key(&old_key_id, "prod").expect("usable");
        manager.rotate_key(&old_key_id, "prod").expect("rotate");
        drop(manager);

        let (loaded, manager) = start();
        assert_eq!(loaded, 2);
        assert!(matches!(
            manager.get_key(&old_key_id, "prod"),
            Err(Error::KeyNotUsable(_))
        ));
        let after = manager.get_key_to_decrypt_or_verify(&old_key_id, "prod");
        let after = after.expect("readable");
        assert_eq!(after.state, KeyState::Deactivated);
        assert_eq!(after.public_material, before.public_material);
        let private = |key: &Key| key.private_material.as_ref().unwrap().as_bytes().to_vec();
        assert!(private(&after) == private(&before), "same private key");
    }

    /// `hydrate` reads back what `persist_key` wrote, possibly long before, so
    /// the encoding of a stored key is fixed. The key bytes are placeholders.
    #[test]
    fn test_stored_key_encoding_is_fixed() {
        let fields = [
            ("id", "1000000000000040008000000000000002"),
            ("key_type", "08"),
            (
                "private_material",
                concat!(
                    "0120",
                    "1111111111111111111111111111111111111111111111111111111111111111"
                ),
            ),
            (
                "public_material",
                concat!(
                    "0120",
                    "2222222222222222222222222222222222222222222222222222222222222222"
                ),
            ),
            ("state", "01"),
            ("namespace", "0470726f64"),
            (
                "created_at",
                "18323032362d30312d31355431303a33303a34352e3132305a",
            ),
            ("policy.can_*", "01010000"),
            ("policy.max_operations", "01e807"),
            (
                "policy.expires_at",
                "011e323032372d30312d31355431303a33303a34352e3132333435363738395a",
            ),
            ("version", "02"),
            ("previous_version", "011000000000000040008000000000000001"),
            ("operation_count", "03"),
            ("hd_info", "00"),
        ];
        let stored: Vec<u8> = fields
            .iter()
            .flat_map(|(_, hex)| (0..hex.len()).step_by(2).map(|i| &hex[i..i + 2]))
            .map(|byte| u8::from_str_radix(byte, 16).expect("hex"))
            .collect();

        let key: Key = postcard::from_bytes(&stored).expect("decode");

        assert_eq!(key.key_type, KeyType::Ed25519);
        assert_eq!(key.state, KeyState::Active);
        assert_eq!(key.created_at.to_string(), "2026-01-15T10:30:45.120Z");
        assert_eq!(
            key.policy.expires_at.expect("expiry").to_string(),
            "2027-01-15T10:30:45.123456789Z"
        );
        assert_eq!(postcard::to_allocvec(&key).expect("encode"), stored);
    }

    proptest::proptest! {
        /// Deserializing arbitrary bytes as a persisted `Key` must return `Err`,
        /// never panic. The hydrate path feeds these bytes straight from the
        /// encrypted store on startup, so a panic here would be a crash on
        /// corrupted/tampered storage.
        #[test]
        fn postcard_key_deserialization_never_panics(
            bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..1024)
        ) {
            let _ = postcard::from_bytes::<Key>(&bytes);
        }
    }
}

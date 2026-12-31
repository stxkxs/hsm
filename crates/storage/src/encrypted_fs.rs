//! Encrypted Filesystem Storage
//!
//! Main implementation of the storage backend with encryption, journaling, and checksums.
//!
//! # Crash Recovery
//!
//! This implementation guarantees atomicity through write-ahead logging. Storing and
//! deleting keys follows this protocol:
//!
//! 1. **Journal Write**: Operation is serialized and appended to the write-ahead log
//! 2. **Journal Commit**: The journal entry is fsynced to ensure durability
//! 3. **Data Write**: The actual file system mutation is performed
//! 4. **Journal Clear**: Every start and every delete empties the journal
//!
//! After step 2, the change is made: if a file can't be written in step 3, the next start
//! or the next delete does it. Only new keys whose files can't be written are taken out of
//! the journal again, and the caller gets an error.
//!
//! A namespace is not in the journal. Its folder gets its name when it is complete, and
//! loses it before it is deleted.
//!
//! ## Recovery Mechanism
//!
//! When [`EncryptedFileStorage::new`] is called, the `recover()` method automatically:
//!
//! - Scans all namespace directories for journal files (`journal/wal.log`)
//! - Reads each journal and replays the last entry of each key
//! - Applies operations idempotently (safe to re-apply completed operations)
//! - Skips corrupted entries (partial writes during crash)
//! - Empties journals after successful recovery
//! - Removes the folder of a namespace that was not created or deleted completely
//!
//! It fails if a namespace has no folder for its keys, because their disk may not be mounted.
//!
//! ## Idempotency Guarantees
//!
//! All operations are designed to be idempotent during replay:
//!
//! - `StoreKey`: Overwrites existing file (same result if replayed)
//! - `DeleteKey`: Checks existence before deletion (no error if already deleted)
//! - `CreateNamespace`: Returns success if directory already exists
//! - `DeleteNamespace`: Checks existence before deletion
//!
//! # Examples
//!
//! ## Atomic Key Storage
//!
//! ```rust,no_run
//! use hsm_storage::{EncryptedFileStorage, StorageBackend, KeyId};
//! use std::path::PathBuf;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let base_path = PathBuf::from("/data/keys");
//! let kek = [0u8; 32];
//! let mut storage = EncryptedFileStorage::create_with_new_key(base_path, &kek)?;
//! storage.create_namespace("users")?;
//!
//! // This operation is atomic - either fully completes or fully rolls back
//! let key_id = KeyId::new("user-123-auth-key");
//! storage.store_key(&key_id, b"secret key material", "users")?;
//!
//! // Even if the process crashes here, the key will either be:
//! // - Fully written (if commit succeeded)
//! // - Not present (if commit failed)
//! // Never partially written or corrupted
//! # Ok(())
//! # }
//! ```
//!
//! ## Recovery After Crash
//!
//! ```rust,no_run
//! use hsm_storage::EncryptedFileStorage;
//! use std::path::PathBuf;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Simulate: Process crashed while writing keys
//! // Journal contains uncommitted operations
//!
//! // On restart, opening storage triggers automatic recovery
//! let base_path = PathBuf::from("/data/keys");
//! let kek = [0u8; 32];
//! let storage = EncryptedFileStorage::open(base_path, &kek)?;
//!
//! // Storage is now in a consistent state:
//! // - All journaled operations have been replayed
//! // - Partial writes have been completed or discarded
//! // - Corrupted journal entries have been skipped
//! # Ok(())
//! # }
//! ```

use crate::backend::{StorageBackend, StorageError, StorageResult};
use crate::checksum::KeyMetadata;
use crate::files::{overwrite_and_remove, sync_folder, write_restricted};
use crate::journal::{JournalOp, WriteAheadLog};
use crate::master_key::{EncryptedData, MasterKey};
use crate::KeyId;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::PathBuf;
use tracing::warn;

const KEY_FILE_EXT: &str = "enc";
const META_FILE_EXT: &str = "meta";

/// The folder of a namespace that is being created or deleted. No namespace has this name:
/// [`EncryptedFileStorage::validate_path_component`] rejects it.
const TEMPORARY_NAMESPACE: &str = "..tmp";

/// A key and its encrypted bytes
type EncryptedKey<'a> = (&'a KeyId, Vec<u8>);

/// Encrypted filesystem storage implementation
///
/// This implementation provides:
/// - Encryption at rest using AES-256-GCM
/// - Atomic operations via write-ahead journaling
/// - Corruption detection via SHA-256 checksums
/// - Namespace-based directory structure
pub struct EncryptedFileStorage {
    /// Master encryption key
    master_key: MasterKey,
    /// Base directory for storage
    base_path: PathBuf,
    /// Write-ahead log for atomic operations
    journals: HashMap<String, WriteAheadLog>,
    /// All namespaces, including those whose folder is missing now
    namespaces: HashSet<String>,
    /// Namespaces with changes that are in the journal, but not in all files yet
    unfinished: HashSet<String>,
}

impl EncryptedFileStorage {
    /// Create a new encrypted file storage
    ///
    /// # Arguments
    ///
    /// * `base_path` - Base directory for all storage
    /// * `master_key` - Master encryption key
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Directory creation fails
    /// - Journal recovery fails
    pub fn new(base_path: PathBuf, master_key: MasterKey) -> StorageResult<Self> {
        // Create base directory structure
        fs::create_dir_all(&base_path)?;
        let namespaces_path = base_path.join("namespaces");
        fs::create_dir_all(&namespaces_path)?;

        let mut storage = Self {
            master_key,
            base_path,
            journals: HashMap::new(),
            namespaces: HashSet::new(),
            unfinished: HashSet::new(),
        };

        // Recover from any incomplete operations
        storage.recover()?;

        Ok(storage)
    }

    /// Create storage with a generated master key
    ///
    /// # Arguments
    ///
    /// * `base_path` - Base directory for all storage
    /// * `kek` - Key-encryption-key to protect the master key
    ///
    /// # Errors
    ///
    /// Returns an error if initialization fails
    pub fn create_with_new_key(base_path: PathBuf, kek: &[u8; 32]) -> StorageResult<Self> {
        let master_key = MasterKey::generate();
        let master_key_path = base_path.join("master_key.enc");

        // Save the master key
        master_key.save(&master_key_path, kek)?;

        Self::new(base_path, master_key)
    }

    /// Open existing storage with a saved master key
    ///
    /// # Arguments
    ///
    /// * `base_path` - Base directory for storage
    /// * `kek` - Key-encryption-key to decrypt the master key
    ///
    /// # Errors
    ///
    /// Returns an error if the master key cannot be loaded
    pub fn open(base_path: PathBuf, kek: &[u8; 32]) -> StorageResult<Self> {
        let master_key_path = base_path.join("master_key.enc");
        let master_key = MasterKey::load(&master_key_path, kek)?;
        Self::new(base_path, master_key)
    }

    /// Recover from crash by replaying journal
    ///
    /// This method is called automatically during storage initialization to ensure
    /// consistency after a crash or unclean shutdown.
    ///
    /// # Recovery Algorithm
    ///
    /// 1. Scan all namespace directories in `namespaces/`
    /// 2. For each namespace, check for journal file at `journal/wal.log`
    /// 3. Read all journal entries using [`WriteAheadLog::replay`]
    /// 4. Apply the last entry of each key (idempotent operations)
    /// 5. Truncate the journal after successful replay
    ///
    /// # Corruption Resilience
    ///
    /// The replay process is resilient to:
    /// - Incomplete journal entries (partial writes during crash)
    /// - Checksum failures (detected and skipped)
    /// - Missing files (operations are idempotent)
    /// - Duplicate operations (re-applying is safe)
    ///
    /// # Errors
    ///
    /// Returns an error only if:
    /// - Directory traversal fails (permissions, I/O error)
    /// - The keys folder of a namespace is missing
    /// - File operations fail (disk full, permissions)
    ///
    /// Corrupted journal entries are skipped, not treated as errors.
    fn recover(&mut self) -> StorageResult<()> {
        for namespace in self.list_namespaces()? {
            let keys_path = self.get_keys_path(&namespace);
            if !keys_path.try_exists()? {
                return Err(StorageError::OperationFailed(format!(
                    "{} is missing. If its disk is mounted and the namespace never had a key, \
                     remove the folder above it",
                    keys_path.display()
                )));
            }

            // An empty journal needs no folder, and a full disk has no room for a new one.
            if self.get_journal_folder(&namespace).try_exists()? {
                self.unfinished.insert(namespace.clone());
                self.empty_journal(&namespace)?;
            }
            self.namespaces.insert(namespace);
        }

        if let Err(e) = self.remove_temporary_namespace() {
            warn!("The rest of a namespace can't be removed: {}", e);
        }
        Ok(())
    }

    /// Carry out the operations in the journal of a namespace again
    fn replay_journal(&mut self, namespace: &str) -> StorageResult<()> {
        // Only the last change to a key counts. An older version can be larger, and a full
        // disk may have no room for it.
        let mut entries = self.get_or_create_journal(namespace)?.replay()?;
        let mut changed_later = HashSet::new();
        entries.reverse();
        entries.retain(|entry| match &entry.operation {
            JournalOp::StoreKey { key_id, .. } | JournalOp::DeleteKey { key_id, .. } => {
                changed_later.insert(key_id.clone())
            }
            _ => true,
        });
        entries.reverse();

        for entry in entries {
            match entry.operation {
                JournalOp::StoreKey {
                    key_id,
                    namespace,
                    data,
                } => {
                    // Journal data is already encrypted; write directly to disk
                    self.write_encrypted_to_disk(&key_id, &data, &namespace)?;
                }
                JournalOp::DeleteKey { key_id, namespace } => {
                    self.delete_key_impl(&key_id, &namespace)?;
                }
                JournalOp::CreateNamespace { namespace } => {
                    self.create_namespace_impl(&namespace)?;
                }
                JournalOp::DeleteNamespace { namespace } => {
                    self.delete_namespace_impl(&namespace)?;
                }
            }
        }
        Ok(())
    }

    /// Empty the journal of a namespace, after its changes have reached the files
    fn empty_journal(&mut self, namespace: &str) -> StorageResult<()> {
        if self.unfinished.contains(namespace) {
            self.replay_journal(namespace)?;
            self.unfinished.remove(namespace);
        }
        sync_folder(&self.get_keys_path(namespace))?;
        self.get_or_create_journal(namespace)?.truncate()
    }

    /// Get or create journal for a namespace
    fn get_or_create_journal(&mut self, namespace: &str) -> StorageResult<&mut WriteAheadLog> {
        if !self.journals.contains_key(namespace) {
            let journal_path = self.get_journal_path(namespace);
            let journal = WriteAheadLog::new(journal_path)?;
            self.journals.insert(namespace.to_string(), journal);
        }
        Ok(self.journals.get_mut(namespace).unwrap())
    }

    /// Get path to namespace directory
    fn get_namespace_path(&self, namespace: &str) -> PathBuf {
        self.base_path.join("namespaces").join(namespace)
    }

    /// Get path to keys directory for a namespace
    fn get_keys_path(&self, namespace: &str) -> PathBuf {
        self.get_namespace_path(namespace).join("keys")
    }

    /// Fail if the folder of the keys is missing, for example because its disk is not
    /// mounted. The keys may still be in there, so "key not found" would be wrong.
    fn check_keys_folder(&self, namespace: &str) -> StorageResult<()> {
        if !self.get_keys_path(namespace).try_exists()? {
            return Err(StorageError::NamespaceNotFound(namespace.to_string()));
        }
        Ok(())
    }

    /// Get path to journal directory for a namespace
    fn get_journal_folder(&self, namespace: &str) -> PathBuf {
        self.get_namespace_path(namespace).join("journal")
    }

    /// Get path to the journal file for a namespace
    fn get_journal_path(&self, namespace: &str) -> PathBuf {
        self.get_journal_folder(namespace).join("wal.log")
    }

    /// Validate that a path component (key ID or namespace) does not contain
    /// path traversal sequences or dangerous characters.
    ///
    /// Rejects values containing `/`, `\`, `..`, or null bytes to prevent
    /// path traversal attacks that could read/write outside the storage directory.
    fn validate_path_component(component: &str, label: &str) -> StorageResult<()> {
        if component.contains('/')
            || component.contains('\\')
            || component.contains("..")
            || component.contains('\0')
        {
            return Err(StorageError::OperationFailed(format!(
                "Invalid {}: contains path traversal characters",
                label
            )));
        }
        Ok(())
    }

    /// Get path to encrypted key file
    fn get_key_file_path(&self, namespace: &str, key_id: &KeyId) -> StorageResult<PathBuf> {
        Self::validate_path_component(namespace, "namespace")?;
        Self::validate_path_component(&key_id.to_string(), "key ID")?;
        Ok(self
            .get_keys_path(namespace)
            .join(format!("key-{}.{}", key_id, KEY_FILE_EXT)))
    }

    /// Get path to metadata file
    fn get_meta_file_path(&self, namespace: &str, key_id: &KeyId) -> StorageResult<PathBuf> {
        Self::validate_path_component(namespace, "namespace")?;
        Self::validate_path_component(&key_id.to_string(), "key ID")?;
        Ok(self
            .get_keys_path(namespace)
            .join(format!("key-{}.{}", key_id, META_FILE_EXT)))
    }

    /// Encrypt plaintext key data and return the serialized ciphertext bytes.
    fn encrypt_key_data(&self, data: &[u8]) -> StorageResult<Vec<u8>> {
        let encrypted = self.master_key.encrypt(data)?;
        postcard::to_allocvec(&encrypted).map_err(|e| {
            StorageError::Serialization(format!("Failed to serialize encrypted data: {}", e))
        })
    }

    /// Write pre-encrypted key bytes and metadata to disk (without journaling).
    ///
    /// The caller is responsible for ensuring `encrypted_bytes` is already encrypted
    /// via [`Self::encrypt_key_data`]. This method creates or overwrites the key file
    /// and its companion metadata file, with restricted permissions.
    fn write_encrypted_to_disk(
        &self,
        key_id: &KeyId,
        encrypted_bytes: &[u8],
        namespace: &str,
    ) -> StorageResult<()> {
        let metadata = KeyMetadata::new(encrypted_bytes);

        write_restricted(&self.get_key_file_path(namespace, key_id)?, encrypted_bytes)?;

        let meta_bytes = postcard::to_allocvec(&metadata).map_err(|e| {
            StorageError::Serialization(format!("Failed to serialize metadata: {}", e))
        })?;
        write_restricted(&self.get_meta_file_path(namespace, key_id)?, &meta_bytes)?;

        Ok(())
    }

    /// Write the files of the keys in the last commit of the journal
    ///
    /// Only new files need more space, so they come first: if one of them can't be
    /// written, the commit is undone. An existing file can be damaged after a failed
    /// write, and the journal repairs it.
    fn write_last_commit(
        &mut self,
        new: &[EncryptedKey],
        existing: &[EncryptedKey],
        namespace: &str,
    ) -> StorageResult<()> {
        let mut written = self.write_all_to_disk(new, namespace);
        if written.is_ok() {
            written = self.write_all_to_disk(existing, namespace);
        } else if self.undo_new_keys(new, namespace).is_ok() {
            return written;
        }

        if let Err(e) = written {
            // The journal keeps the change, and the next start makes it. So the caller
            // must not think that it failed.
            warn!(
                "Namespace {} has a change that is only in the journal: {}",
                namespace, e
            );
            self.unfinished.insert(namespace.to_string());
        }
        Ok(())
    }

    /// Write the files of several keys (without journaling)
    fn write_all_to_disk(&self, keys: &[EncryptedKey], namespace: &str) -> StorageResult<()> {
        keys.iter().try_for_each(|(key_id, encrypted_bytes)| {
            self.write_encrypted_to_disk(key_id, encrypted_bytes, namespace)
        })
    }

    /// Undo the last commit of the journal, whose new keys can't be written
    ///
    /// The caller learns that nothing has changed, so the next start must not make
    /// the change either. After an error, the journal still has it.
    fn undo_new_keys(&mut self, keys: &[EncryptedKey], namespace: &str) -> StorageResult<()> {
        for (key_id, _) in keys {
            self.secure_remove(&self.get_key_file_path(namespace, key_id)?, namespace)?;
        }
        // Without the journal, nothing repairs a damaged file that is still there.
        sync_folder(&self.get_keys_path(namespace))?;
        self.get_or_create_journal(namespace)?
            .revert_last_commit()?;

        // Without a key file, nobody reads these.
        for (key_id, _) in keys {
            let _ = self.secure_remove(&self.get_meta_file_path(namespace, key_id)?, namespace);
        }
        Ok(())
    }

    /// Delete key implementation (without journaling)
    ///
    /// Overwrites the files with random bytes before it removes them.
    fn delete_key_impl(&self, key_id: &KeyId, namespace: &str) -> StorageResult<()> {
        let key_path = self.get_key_file_path(namespace, key_id)?;
        let meta_path = self.get_meta_file_path(namespace, key_id)?;

        // Securely overwrite and remove both files
        self.secure_remove(&key_path, namespace)?;
        self.secure_remove(&meta_path, namespace)?;

        Ok(())
    }

    /// Remove a file of a key, see [`overwrite_and_remove`]
    ///
    /// A file that is already gone is fine, but only if its folder is there.
    fn secure_remove(&self, path: &std::path::Path, namespace: &str) -> StorageResult<()> {
        if !path.try_exists()? {
            return self.check_keys_folder(namespace);
        }
        overwrite_and_remove(path)?;
        Ok(())
    }

    /// Create namespace implementation (without journaling)
    ///
    /// The folder gets its name when it is complete: with only a part of it, nobody could
    /// use the namespace, and the next start would fail.
    fn create_namespace_impl(&self, namespace: &str) -> StorageResult<()> {
        Self::validate_path_component(namespace, "namespace")?;
        if self.get_namespace_path(namespace).try_exists()? {
            return Ok(()); // Already exists
        }

        self.remove_temporary_namespace()?;
        let temporary = self.get_namespace_path(TEMPORARY_NAMESPACE);
        // This fails if the folder of all namespaces is missing. Only a start creates it.
        fs::create_dir(&temporary)?;
        fs::create_dir(self.get_keys_path(TEMPORARY_NAMESPACE))?;
        fs::create_dir(self.get_journal_folder(TEMPORARY_NAMESPACE))?;
        sync_folder(&temporary)?;
        self.rename_namespace(TEMPORARY_NAMESPACE, namespace)
    }

    /// Delete namespace implementation (without journaling)
    ///
    /// Only takes the name of the folder away. After that, remove the folder with
    /// [`Self::remove_temporary_namespace`].
    fn delete_namespace_impl(&self, namespace: &str) -> StorageResult<()> {
        self.remove_temporary_namespace()?;
        if self.get_namespace_path(namespace).try_exists()? {
            self.rename_namespace(namespace, TEMPORARY_NAMESPACE)?;
        }
        Ok(())
    }

    /// Rename the folder of a namespace. After an error, it still has the old name.
    fn rename_namespace(&self, old: &str, new: &str) -> StorageResult<()> {
        let [old, new] = [old, new].map(|name| self.get_namespace_path(name));
        fs::rename(&old, &new)?;
        // Without this, a power loss could bring the old name back.
        if let Err(e) = sync_folder(&self.base_path.join("namespaces")) {
            let _ = fs::rename(&new, &old);
            return Err(e.into());
        }
        Ok(())
    }

    /// Remove the folder of a namespace that was not created or deleted completely
    fn remove_temporary_namespace(&self) -> StorageResult<()> {
        let path = self.get_namespace_path(TEMPORARY_NAMESPACE);
        if path.try_exists()? {
            // After a power loss, the old name must not be back without the content.
            sync_folder(&self.base_path.join("namespaces"))?;
            fs::remove_dir_all(path)?;
        }
        Ok(())
    }
}

impl StorageBackend for EncryptedFileStorage {
    /// Store several keys with one commit of the journal
    ///
    /// If the system stops in the middle of it, the next start can find a new key that
    /// nobody was told about. The same can happen if the disk fails for the commit and for
    /// its undo, and the system stops before the next change. The next start never finds a
    /// change to an existing key without the new keys, because they are written first.
    fn store_keys(&mut self, keys: &[(&KeyId, &[u8])], namespace: &str) -> StorageResult<()> {
        self.check_keys_folder(namespace)?;
        let (mut new, mut existing) = (Vec::new(), Vec::new());
        for &(key_id, data) in keys {
            let is_new = !self.get_key_file_path(namespace, key_id)?.try_exists()?;
            // Encrypt BEFORE journaling so the WAL never contains plaintext key material
            let encrypted_bytes = self.encrypt_key_data(data)?;
            let keys = if is_new { &mut new } else { &mut existing };
            keys.push((key_id, encrypted_bytes));
        }

        // Journal the already-encrypted data
        let journal = self.get_or_create_journal(namespace)?;
        for (key_id, encrypted_bytes) in new.iter().chain(&existing) {
            journal.append(JournalOp::StoreKey {
                key_id: KeyId::clone(key_id),
                namespace: namespace.to_string(),
                data: encrypted_bytes.clone(),
            })?;
        }
        journal.commit()?;

        self.write_last_commit(&new, &existing, namespace)
    }

    fn load_key(&self, key_id: &KeyId, namespace: &str) -> StorageResult<Vec<u8>> {
        // Verify namespace exists
        if !self.get_namespace_path(namespace).exists() {
            return Err(StorageError::NamespaceNotFound(namespace.to_string()));
        }

        let key_path = self.get_key_file_path(namespace, key_id)?;
        let meta_path = self.get_meta_file_path(namespace, key_id)?;

        // Check if key exists
        if !key_path.exists() {
            return Err(StorageError::KeyNotFound(key_id.to_string()));
        }

        // Read encrypted data
        let mut encrypted_bytes = Vec::new();
        File::open(&key_path)?.read_to_end(&mut encrypted_bytes)?;

        // Read and verify metadata
        if meta_path.exists() {
            let mut meta_bytes = Vec::new();
            File::open(&meta_path)?.read_to_end(&mut meta_bytes)?;

            let metadata: KeyMetadata = postcard::from_bytes(&meta_bytes).map_err(|e| {
                StorageError::Serialization(format!("Failed to deserialize metadata: {}", e))
            })?;

            // Verify integrity
            metadata.verify(&encrypted_bytes)?;
        }

        // Deserialize encrypted data
        let encrypted: EncryptedData = postcard::from_bytes(&encrypted_bytes).map_err(|e| {
            StorageError::Serialization(format!("Failed to deserialize encrypted data: {}", e))
        })?;

        // Decrypt
        self.master_key.decrypt(&encrypted)
    }

    fn delete_key(&mut self, key_id: &KeyId, namespace: &str) -> StorageResult<()> {
        self.check_keys_folder(namespace)?;
        let exists = self.get_key_file_path(namespace, key_id)?.try_exists()?;

        // Journal the operation, even if there is no key file: the journal can still
        // have the key, and the next start would write it again.
        let journal = self.get_or_create_journal(namespace)?;
        journal.append(JournalOp::DeleteKey {
            key_id: key_id.clone(),
            namespace: namespace.to_string(),
        })?;
        journal.commit()?;

        // Perform the actual operation
        if let Err(e) = self.delete_key_impl(key_id, namespace) {
            self.unfinished.insert(namespace.to_string());
            return Err(e);
        }
        // If the key was stored since the last start, the journal still has a copy of it.
        self.empty_journal(namespace)?;

        if !exists {
            return Err(StorageError::KeyNotFound(key_id.to_string()));
        }
        Ok(())
    }

    fn list_keys(&self, namespace: &str) -> StorageResult<Vec<KeyId>> {
        let keys_path = self.get_keys_path(namespace);

        if !keys_path.exists() {
            return Err(StorageError::NamespaceNotFound(namespace.to_string()));
        }

        let mut keys = Vec::new();

        for entry in fs::read_dir(&keys_path)? {
            let entry = entry?;
            let filename = entry.file_name().to_string_lossy().to_string();

            // Only process .enc files
            if filename.ends_with(&format!(".{}", KEY_FILE_EXT)) {
                // Extract key ID from filename: key-<id>.enc
                if let Some(id_part) = filename.strip_prefix("key-") {
                    if let Some(id) = id_part.strip_suffix(&format!(".{}", KEY_FILE_EXT)) {
                        keys.push(KeyId::new(id));
                    }
                }
            }
        }

        Ok(keys)
    }

    fn key_exists(&self, key_id: &KeyId, namespace: &str) -> StorageResult<bool> {
        let key_path = self.get_key_file_path(namespace, key_id)?;
        Ok(key_path.exists())
    }

    fn sync(&mut self) -> StorageResult<()> {
        // Commit all pending journal entries
        for journal in self.journals.values_mut() {
            journal.commit()?;
        }
        Ok(())
    }

    fn create_namespace(&mut self, namespace: &str) -> StorageResult<()> {
        let namespace_path = self.get_namespace_path(namespace);
        if namespace_path.exists() {
            return Err(StorageError::OperationFailed(format!(
                "Namespace already exists: {}",
                namespace
            )));
        }
        // The namespace was there before, so its folder is missing now. In a new one, its
        // keys would not be found, so deleting them would look like a success. And new keys
        // in there would be lost as soon as the old folder is back.
        if self.namespaces.contains(namespace) {
            return Err(StorageError::NamespaceNotFound(namespace.to_string()));
        }

        self.create_namespace_impl(namespace)?;
        self.namespaces.insert(namespace.to_string());

        Ok(())
    }

    fn delete_namespace(&mut self, namespace: &str) -> StorageResult<()> {
        Self::validate_path_component(namespace, "namespace")?;
        let exists = self.get_namespace_path(namespace).try_exists()?;
        // Even if there is no folder: the last attempt can have left a part of it.
        self.delete_namespace_impl(namespace)?;
        if !exists {
            return Err(StorageError::NamespaceNotFound(namespace.to_string()));
        }
        self.journals.remove(namespace);
        self.namespaces.remove(namespace);
        self.unfinished.remove(namespace);
        self.remove_temporary_namespace()
    }

    fn list_namespaces(&self) -> StorageResult<Vec<String>> {
        let namespaces_path = self.base_path.join("namespaces");

        let mut namespaces = Vec::new();

        for entry in fs::read_dir(&namespaces_path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() && entry.file_name() != TEMPORARY_NAMESPACE {
                namespaces.push(entry.file_name().to_string_lossy().to_string());
            }
        }

        Ok(namespaces)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn create_test_storage() -> (TempDir, EncryptedFileStorage) {
        let temp_dir = TempDir::new().unwrap();
        let kek = [42u8; 32];
        let storage =
            EncryptedFileStorage::create_with_new_key(temp_dir.path().to_path_buf(), &kek).unwrap();
        (temp_dir, storage)
    }

    #[test]
    fn test_create_storage() {
        let (_temp_dir, storage) = create_test_storage();
        assert!(storage.base_path.exists());
    }

    #[test]
    fn test_create_and_list_namespace() {
        let (_temp_dir, mut storage) = create_test_storage();

        storage.create_namespace("production").unwrap();
        storage.create_namespace("staging").unwrap();

        let namespaces = storage.list_namespaces().unwrap();
        assert_eq!(namespaces.len(), 2);
        assert!(namespaces.contains(&"production".to_string()));
        assert!(namespaces.contains(&"staging".to_string()));
    }

    #[test]
    fn test_store_and_load_key() {
        let (_temp_dir, mut storage) = create_test_storage();

        storage.create_namespace("test").unwrap();

        let key_id = KeyId::new("test-key-1");
        let data = b"secret key material";

        storage.store_key(&key_id, data, "test").unwrap();

        let loaded = storage.load_key(&key_id, "test").unwrap();
        assert_eq!(loaded, data);
    }

    #[test]
    fn test_delete_key() {
        let (_temp_dir, mut storage) = create_test_storage();

        storage.create_namespace("test").unwrap();

        let key_id = KeyId::new("test-key-1");
        let data = b"secret key material";

        storage.store_key(&key_id, data, "test").unwrap();
        assert!(storage.key_exists(&key_id, "test").unwrap());

        storage.delete_key(&key_id, "test").unwrap();
        assert!(!storage.key_exists(&key_id, "test").unwrap());
    }

    /// The disk is full, so the file of a new key is empty, and then the folder of the
    /// keys disappears. The file is still in there, so the journal must keep the key:
    /// the next start repairs the file, or it would not start at all. And the caller must
    /// know about the key.
    #[test]
    fn test_undo_fails_without_the_folder_of_the_key() {
        let (temp_dir, mut storage) = create_test_storage();
        storage.create_namespace("test").unwrap();
        let key_id = KeyId::new("new");
        storage.store_key(&key_id, b"data", "test").unwrap();

        let (keys, away) = (storage.get_keys_path("test"), temp_dir.path().join("away"));
        fs::write(keys.join("key-new.enc"), b"").unwrap();
        fs::rename(&keys, &away).unwrap();
        let new = [(&key_id, Vec::new())];
        storage.undo_new_keys(&new, "test").unwrap_err();
        storage.write_last_commit(&new, &[], "test").unwrap();
        fs::rename(&away, &keys).unwrap();
        drop(storage);

        let storage = EncryptedFileStorage::open(temp_dir.path().to_path_buf(), &[42u8; 32]);
        assert_eq!(storage.unwrap().load_key(&key_id, "test").unwrap(), b"data");
    }

    #[test]
    fn test_list_keys() {
        let (_temp_dir, mut storage) = create_test_storage();

        storage.create_namespace("test").unwrap();

        storage
            .store_key(&KeyId::new("key1"), b"data1", "test")
            .unwrap();
        storage
            .store_key(&KeyId::new("key2"), b"data2", "test")
            .unwrap();
        storage
            .store_key(&KeyId::new("key3"), b"data3", "test")
            .unwrap();

        let keys = storage.list_keys("test").unwrap();
        assert_eq!(keys.len(), 3);
    }

    #[test]
    fn test_namespace_isolation() {
        let (_temp_dir, mut storage) = create_test_storage();

        storage.create_namespace("ns1").unwrap();
        storage.create_namespace("ns2").unwrap();

        let key_id = KeyId::new("shared-id");

        storage.store_key(&key_id, b"data1", "ns1").unwrap();
        storage.store_key(&key_id, b"data2", "ns2").unwrap();

        let data1 = storage.load_key(&key_id, "ns1").unwrap();
        let data2 = storage.load_key(&key_id, "ns2").unwrap();

        assert_eq!(data1, b"data1");
        assert_eq!(data2, b"data2");
    }

    #[test]
    fn test_key_not_found() {
        let (_temp_dir, storage) = create_test_storage();

        let result = storage.load_key(&KeyId::new("nonexistent"), "test");
        assert!(matches!(result, Err(StorageError::NamespaceNotFound(_))));
    }

    #[test]
    fn test_namespace_not_found() {
        let (_temp_dir, mut storage) = create_test_storage();

        let result = storage.store_key(&KeyId::new("key1"), b"data", "nonexistent");
        assert!(matches!(result, Err(StorageError::NamespaceNotFound(_))));
    }

    #[test]
    fn test_delete_namespace() {
        let (_temp_dir, mut storage) = create_test_storage();

        storage.create_namespace("test").unwrap();
        storage
            .store_key(&KeyId::new("key1"), b"data", "test")
            .unwrap();

        storage.delete_namespace("test").unwrap();

        let namespaces = storage.list_namespaces().unwrap();
        assert!(!namespaces.contains(&"test".to_string()));
    }

    #[test]
    fn test_sync() {
        let (_temp_dir, mut storage) = create_test_storage();

        storage.create_namespace("test").unwrap();
        storage
            .store_key(&KeyId::new("key1"), b"data", "test")
            .unwrap();

        assert!(storage.sync().is_ok());
    }

    #[test]
    fn test_persistence() {
        let temp_dir = TempDir::new().unwrap();
        let base_path = temp_dir.path().to_path_buf();
        let kek = [42u8; 32];

        // Create storage and write data
        {
            let mut storage =
                EncryptedFileStorage::create_with_new_key(base_path.clone(), &kek).unwrap();
            storage.create_namespace("test").unwrap();
            storage
                .store_key(&KeyId::new("key1"), b"persistent data", "test")
                .unwrap();
        }

        // Reopen storage and verify data
        {
            let storage = EncryptedFileStorage::open(base_path, &kek).unwrap();
            let data = storage.load_key(&KeyId::new("key1"), "test").unwrap();
            assert_eq!(data, b"persistent data");
        }
    }
}

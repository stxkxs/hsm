//! Write-Ahead Journal
//!
//! Implements write-ahead logging for atomic operations and crash recovery.
//!
//! # Journal Replay Mechanism
//!
//! The write-ahead log ensures ACID semantics for all storage operations:
//!
//! ## Write Protocol
//!
//! ```text
//! 1. append()      - Add operation to pending queue (in-memory)
//! 2. commit()      - Serialize entries with checksums, write to disk, fsync
//! 3. [operation]   - Perform the actual file system mutation
//! 4. truncate()    - Clear journal once the files have all operations
//! ```
//!
//! ## Journal File Format
//!
//! Each journal entry is stored with length-prefixing and checksumming:
//!
//! ```text
//! ┌────────────────┬──────────────────────────────┐
//! │ Length (4B LE) │ Checksummed Entry            │
//! ├────────────────┼──────────────────────────────┤
//! │ u32            │ ChecksummedData<JournalEntry>│
//! └────────────────┴──────────────────────────────┘
//! ```
//!
//! The `ChecksummedData` wrapper contains:
//! - Serialized `JournalEntry` (postcard)
//! - SHA-256 checksum of the entry
//!
//! ## Replay Algorithm
//!
//! During recovery, [`WriteAheadLog::replay`] reads the journal file:
//!
//! 1. Read 4-byte length prefix (little-endian u32)
//! 2. Read `length` bytes of checksummed entry
//! 3. Deserialize `ChecksummedData`
//! 4. Verify SHA-256 checksum
//! 5. Deserialize `JournalEntry`
//! 6. Repeat until end of file
//!
//! ## Corruption Handling
//!
//! A write that stops half-way, in a crash or on a full disk, leaves a part of an
//! entry behind. [`WriteAheadLog::commit`] removes it if it still can.
//!
//! [`WriteAheadLog::replay`] skips everything that is not a complete entry with a
//! matching checksum, and goes on with the next one. It must not stop at the
//! damage: recovery would then restore an older state, with keys that were
//! deleted later.
//!
//! # Examples
//!
//! ## Basic Journaling
//!
//! ```rust,no_run
//! use hsm_storage::journal::{WriteAheadLog, JournalOp};
//! use hsm_storage::KeyId;
//! use std::path::PathBuf;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let journal_path = PathBuf::from("/data/journal/wal.log");
//! let mut journal = WriteAheadLog::new(journal_path)?;
//!
//! // Queue operations (in-memory, not durable yet)
//! journal.append(JournalOp::StoreKey {
//!     key_id: KeyId::new("key1"),
//!     namespace: "prod".to_string(),
//!     data: vec![1, 2, 3],
//! })?;
//!
//! // Commit to disk (fsync, now durable)
//! journal.commit()?;
//!
//! // Now safe to perform the actual file operations
//! // If we crash before completing, replay will re-apply this operation
//! # Ok(())
//! # }
//! ```
//!
//! ## Recovery from Journal
//!
//! ```rust,no_run
//! use hsm_storage::journal::WriteAheadLog;
//! use std::path::PathBuf;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // After a crash, replay the journal
//! let journal_path = PathBuf::from("/data/journal/wal.log");
//! let journal = WriteAheadLog::new(journal_path.clone())?;
//!
//! // Get all operations that need to be replayed
//! let entries = journal.replay()?;
//!
//! for entry in entries {
//!     println!("Replaying operation #{}: {:?}", entry.sequence, entry.operation);
//!     // Apply the operation to the file system
//!     // Operations are idempotent, so safe to re-apply
//! }
//!
//! // After successful replay, truncate the journal
//! let mut journal = WriteAheadLog::new(journal_path)?;
//! journal.truncate()?;
//! # Ok(())
//! # }
//! ```

use crate::backend::{StorageError, StorageResult};
use crate::checksum::ChecksummedData;
use crate::files::{overwrite_and_remove, sync_folder};
use crate::KeyId;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Journal operation types
///
/// # Security
///
/// The `data` field in `StoreKey` contains ciphertext that was encrypted by the
/// caller before being appended to the journal. Plaintext key material is never
/// written to the write-ahead log. Journal file permissions are restricted to
/// `0o600` on Unix as defense-in-depth.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum JournalOp {
    /// Store a key
    StoreKey {
        key_id: KeyId,
        namespace: String,
        /// Pre-encrypted key data (ciphertext). Callers must encrypt key material
        /// before appending to the journal.
        data: Vec<u8>,
    },
    /// Delete a key
    DeleteKey { key_id: KeyId, namespace: String },
    /// Create a namespace
    CreateNamespace { namespace: String },
    /// Delete a namespace
    DeleteNamespace { namespace: String },
}

/// A journal entry with checksum
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEntry {
    /// Sequence number for ordering
    pub sequence: u64,
    /// The operation to perform
    pub operation: JournalOp,
    /// Timestamp when entry was created
    pub timestamp: u64,
}

impl JournalEntry {
    /// Create a new journal entry
    fn new(sequence: u64, operation: JournalOp) -> Self {
        Self {
            sequence,
            operation,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        }
    }
}

/// Write-ahead log for atomic operations
pub struct WriteAheadLog {
    /// Path to the journal file
    journal_path: PathBuf,
    /// Current sequence number
    sequence: u64,
    /// Pending entries not yet committed
    pending: Vec<JournalEntry>,
    /// Length of the journal before the last commit, if it can be reverted
    before_last_commit: Option<u64>,
    /// Length of the journal before a failed commit that is still in it
    before_failed_commit: Option<u64>,
}

impl WriteAheadLog {
    /// Create a new write-ahead log
    ///
    /// # Arguments
    ///
    /// * `journal_path` - Path to store the journal file
    ///
    /// # Errors
    ///
    /// Returns an error if the journal directory cannot be created
    pub fn new(journal_path: PathBuf) -> StorageResult<Self> {
        // Create parent directory if needed
        if let Some(parent) = journal_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let entries = Self::read_entries(&journal_path)?;
        let sequence = entries.last().map_or(0, |entry| entry.sequence);

        Ok(Self {
            journal_path,
            sequence,
            pending: Vec::new(),
            before_last_commit: None,
            before_failed_commit: None,
        })
    }

    /// Append an operation to the journal
    ///
    /// # Arguments
    ///
    /// * `operation` - The operation to journal
    ///
    /// # Errors
    ///
    /// Returns an error if writing to the journal fails
    pub fn append(&mut self, operation: JournalOp) -> StorageResult<()> {
        self.sequence += 1;
        let entry = JournalEntry::new(self.sequence, operation);
        self.pending.push(entry);
        Ok(())
    }

    /// Commit all pending operations to disk
    ///
    /// After an error they are dropped: a later commit does not write them. What the failed
    /// commit has written is removed, at the latest before the next one.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Serialization fails
    /// - File write fails
    /// - fsync fails
    pub fn commit(&mut self) -> StorageResult<()> {
        self.before_last_commit = None;
        if self.pending.is_empty() {
            return Ok(());
        }

        let mut bytes = Vec::new();
        for entry in std::mem::take(&mut self.pending) {
            // Serialize entry
            let entry_bytes = postcard::to_allocvec(&entry).map_err(|e| {
                StorageError::Serialization(format!("Failed to serialize journal entry: {}", e))
            })?;

            // Create checksummed data
            let checksummed = ChecksummedData::new(entry_bytes);
            let checksummed_bytes = postcard::to_allocvec(&checksummed).map_err(|e| {
                StorageError::Serialization(format!("Failed to serialize checksummed entry: {}", e))
            })?;

            // Length prefix + data
            bytes.extend((checksummed_bytes.len() as u32).to_le_bytes());
            bytes.extend(checksummed_bytes);
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.journal_path)?;

        // Restrict journal file permissions to owner-only on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }

        if let Some(length) = self.before_failed_commit {
            Self::cut_off(&file, length)?;
            self.before_failed_commit = None;
        }
        let length = file.metadata()?.len();
        // Ensure data is written to disk
        let mut written = file.write_all(&bytes).and_then(|()| file.sync_all());
        if length == 0 {
            // The file can be new, and then a power loss must not take it either.
            written = written.and_then(|()| sync_folder(self.folder()));
        }
        if let Err(e) = written {
            // The next start must not carry out these operations.
            if Self::cut_off(&file, length).is_err() {
                self.before_failed_commit = Some(length);
            }
            return Err(e.into());
        }

        self.before_last_commit = Some(length);
        Ok(())
    }

    /// Take the operations of the last commit out of the journal again, because
    /// they could not be carried out
    ///
    /// # Errors
    ///
    /// Returns an error if the journal can't be shortened
    pub fn revert_last_commit(&mut self) -> StorageResult<()> {
        if let Some(length) = self.before_last_commit.take() {
            let file = OpenOptions::new().write(true).open(&self.journal_path)?;
            Self::cut_off(&file, length)?;
        }
        Ok(())
    }

    /// Replay the journal and return all operations
    ///
    /// This method is resilient to corruption - it will skip incomplete or
    /// corrupted entries and continue processing valid entries. This ensures
    /// that the system can recover even if the journal was partially corrupted.
    ///
    /// # Errors
    ///
    /// Returns an error only if the file cannot be opened or read.
    /// Corrupted entries are skipped.
    pub fn replay(&self) -> StorageResult<Vec<JournalEntry>> {
        Self::read_entries(&self.journal_path)
    }

    /// Empty the journal, after all of its operations have reached the files
    ///
    /// The encrypted keys in it are overwritten with random bytes, like those of a
    /// deleted key.
    ///
    /// # Errors
    ///
    /// Returns an error if file operations fail. Some of the encrypted keys can still
    /// be there then, so repeat the call.
    pub fn truncate(&mut self) -> StorageResult<()> {
        let old_path = self.journal_path.with_extension("old");
        if old_path.try_exists()? {
            overwrite_and_remove(&old_path)?;
        }
        if self.journal_path.try_exists()? {
            // Nobody replays the journal under its new name. Under the old one, a power
            // loss could leave the entry of a key without the one of its delete.
            fs::rename(&self.journal_path, &old_path)?;
        }
        // This fails if the folder is missing. The journal is still in there.
        sync_folder(self.folder())?;
        if old_path.try_exists()? {
            overwrite_and_remove(&old_path)?;
        }
        self.sequence = 0;
        self.pending.clear();
        self.before_last_commit = None;
        self.before_failed_commit = None;
        Ok(())
    }

    /// Check if there are pending operations
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Get the number of pending operations
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Shorten the journal to a length that it had before
    ///
    /// After an error, it still has all of its entries.
    fn cut_off(file: &File, length: u64) -> io::Result<()> {
        file.set_len(length)?;
        // Without this, a power loss could bring the entries back.
        let _ = file.sync_all();
        Ok(())
    }

    /// The folder of the journal file
    fn folder(&self) -> &Path {
        match self.journal_path.parent() {
            Some(folder) if folder != Path::new("") => folder,
            _ => Path::new("."),
        }
    }

    /// Read all undamaged entries from the journal file
    fn read_entries(journal_path: &Path) -> StorageResult<Vec<JournalEntry>> {
        if !journal_path.try_exists()? {
            return Ok(Vec::new());
        }
        let journal = fs::read(journal_path)?;

        let mut entries = Vec::new();
        let mut rest = journal.as_slice();
        while !rest.is_empty() {
            let size = match Self::first_entry(rest) {
                Some((entry, size)) => {
                    entries.push(entry);
                    size
                }
                // A write that stopped half-way leaves a part of an entry, and its
                // length says nothing about where the next one starts. Losing the
                // entries after it would restore an older state, with deleted keys.
                None => 1,
            };
            rest = &rest[size..];
        }

        Ok(entries)
    }

    /// The entry at the start of `bytes` and its size, if it is complete and its
    /// checksum matches
    fn first_entry(bytes: &[u8]) -> Option<(JournalEntry, usize)> {
        let (length, rest) = bytes.split_first_chunk::<4>()?;
        let length = u32::from_le_bytes(*length) as usize;
        let checksummed: ChecksummedData = postcard::from_bytes(rest.get(..length)?).ok()?;
        let entry = postcard::from_bytes(&checksummed.into_verified_data().ok()?).ok()?;
        Some((entry, 4 + length))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_journal_creation() {
        let temp_dir = TempDir::new().unwrap();
        let journal_path = temp_dir.path().join("journal.log");
        let journal = WriteAheadLog::new(journal_path).unwrap();
        assert_eq!(journal.sequence, 0);
        assert!(!journal.has_pending());
    }

    #[test]
    fn test_append_and_commit() {
        let temp_dir = TempDir::new().unwrap();
        let journal_path = temp_dir.path().join("journal.log");
        let mut journal = WriteAheadLog::new(journal_path).unwrap();

        let op = JournalOp::StoreKey {
            key_id: KeyId::new("test-key"),
            namespace: "test".to_string(),
            data: vec![1, 2, 3],
        };

        journal.append(op).unwrap();
        assert!(journal.has_pending());
        assert_eq!(journal.pending_count(), 1);

        journal.commit().unwrap();
        assert!(!journal.has_pending());
    }

    #[test]
    fn test_replay() {
        let temp_dir = TempDir::new().unwrap();
        let journal_path = temp_dir.path().join("journal.log");

        // Write some operations
        {
            let mut journal = WriteAheadLog::new(journal_path.clone()).unwrap();

            journal
                .append(JournalOp::StoreKey {
                    key_id: KeyId::new("key1"),
                    namespace: "ns1".to_string(),
                    data: vec![1, 2, 3],
                })
                .unwrap();

            journal
                .append(JournalOp::DeleteKey {
                    key_id: KeyId::new("key2"),
                    namespace: "ns1".to_string(),
                })
                .unwrap();

            journal.commit().unwrap();
        }

        // Replay in a new journal instance
        {
            let journal = WriteAheadLog::new(journal_path).unwrap();
            let entries = journal.replay().unwrap();
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[0].sequence, 1);
            assert_eq!(entries[1].sequence, 2);
        }
    }

    #[test]
    fn test_truncate() {
        let temp_dir = TempDir::new().unwrap();
        let journal_path = temp_dir.path().join("journal.log");

        let mut journal = WriteAheadLog::new(journal_path.clone()).unwrap();

        journal
            .append(JournalOp::CreateNamespace {
                namespace: "test".to_string(),
            })
            .unwrap();

        journal.commit().unwrap();
        assert!(journal_path.exists());

        journal.truncate().unwrap();
        assert!(!journal_path.exists());
        assert_eq!(journal.sequence, 0);
    }

    #[test]
    fn test_multiple_commits() {
        let temp_dir = TempDir::new().unwrap();
        let journal_path = temp_dir.path().join("journal.log");
        let mut journal = WriteAheadLog::new(journal_path).unwrap();

        // First commit
        journal
            .append(JournalOp::StoreKey {
                key_id: KeyId::new("key1"),
                namespace: "ns1".to_string(),
                data: vec![1],
            })
            .unwrap();
        journal.commit().unwrap();

        // Second commit
        journal
            .append(JournalOp::StoreKey {
                key_id: KeyId::new("key2"),
                namespace: "ns1".to_string(),
                data: vec![2],
            })
            .unwrap();
        journal.commit().unwrap();

        // Replay should get both
        let entries = journal.replay().unwrap();
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn test_sequence_numbering() {
        let temp_dir = TempDir::new().unwrap();
        let journal_path = temp_dir.path().join("journal.log");
        let mut journal = WriteAheadLog::new(journal_path.clone()).unwrap();

        for i in 1..=5 {
            journal
                .append(JournalOp::StoreKey {
                    key_id: KeyId::new(format!("key{}", i)),
                    namespace: "ns1".to_string(),
                    data: vec![i as u8],
                })
                .unwrap();
        }

        journal.commit().unwrap();

        let entries = journal.replay().unwrap();
        assert_eq!(entries.len(), 5);
        for (i, entry) in entries.iter().enumerate() {
            assert_eq!(entry.sequence, (i + 1) as u64);
        }
    }

    fn delete(key_id: &str) -> JournalOp {
        JournalOp::DeleteKey {
            key_id: KeyId::new(key_id),
            namespace: "ns1".to_string(),
        }
    }

    /// A write that stops half-way, for example on a full disk, leaves a part of
    /// an entry behind.
    #[test]
    fn test_replay_continues_after_a_partial_entry() {
        let temp_dir = TempDir::new().unwrap();
        let journal_path = temp_dir.path().join("journal.log");
        let mut journal = WriteAheadLog::new(journal_path.clone()).unwrap();
        journal.append(delete("key1")).unwrap();
        journal.commit().unwrap();
        let first = fs::read(&journal_path).unwrap();
        journal.append(delete("key2")).unwrap();
        journal.commit().unwrap();
        let second = fs::read(&journal_path).unwrap().split_off(first.len());

        for length in 0..first.len() {
            let partial = &first[..length];
            fs::write(&journal_path, [&first, partial, &second].concat()).unwrap();

            let journal = WriteAheadLog::new(journal_path.clone()).unwrap();
            assert_eq!(journal.sequence, 2, "after {length} bytes");
            let entries = journal.replay().unwrap();
            let operations: Vec<_> = entries.into_iter().map(|e| e.operation).collect();
            assert_eq!(
                operations,
                [delete("key1"), delete("key2")],
                "after {length} bytes"
            );
        }
    }

    #[test]
    fn test_revert_removes_only_the_last_commit() {
        let temp_dir = TempDir::new().unwrap();
        let journal_path = temp_dir.path().join("journal.log");
        let mut journal = WriteAheadLog::new(journal_path).unwrap();
        for key_ids in [vec!["key1"], vec!["key2", "key3"]] {
            for key_id in key_ids {
                journal.append(delete(key_id)).unwrap();
            }
            journal.commit().unwrap();
        }

        // The second time, there is nothing left to revert.
        for _ in 0..2 {
            journal.revert_last_commit().unwrap();
            let entries = journal.replay().unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].operation, delete("key1"));
        }

        journal.append(delete("key4")).unwrap();
        journal.commit().unwrap();
        journal.truncate().unwrap();
        journal.revert_last_commit().unwrap();
        assert!(journal.replay().unwrap().is_empty());
    }

    /// Whoever takes a journal that can't be read for an empty one loses its operations.
    #[test]
    #[cfg(unix)]
    fn test_unreadable_journal_is_not_empty() {
        let temp_dir = TempDir::new().unwrap();
        let journal_path = temp_dir.path().join("journal.log");
        let mut journal = WriteAheadLog::new(journal_path.clone()).unwrap();

        // A link to itself can't be followed.
        std::os::unix::fs::symlink(&journal_path, &journal_path).unwrap();
        journal.replay().unwrap_err();
        journal.truncate().unwrap_err();
        assert!(WriteAheadLog::new(journal_path).is_err());
    }

    /// The journal is still in the folder when the folder is back.
    #[test]
    fn test_truncate_fails_without_the_folder() {
        let temp_dir = TempDir::new().unwrap();
        let folder = temp_dir.path().join("journal");
        let mut journal = WriteAheadLog::new(folder.join("wal.log")).unwrap();
        journal.truncate().unwrap();
        fs::remove_dir(&folder).unwrap();
        journal.truncate().unwrap_err();
    }

    /// Whoever asked for the operation was told that it failed, so it must not
    /// happen at the next start.
    #[test]
    fn test_failed_commit_is_not_repeated() {
        let temp_dir = TempDir::new().unwrap();
        let journal_path = temp_dir.path().join("journal.log");
        let away = temp_dir.path().join("away");
        let mut journal = WriteAheadLog::new(journal_path.clone()).unwrap();
        journal.append(delete("key1")).unwrap();
        journal.commit().unwrap();

        fs::rename(&journal_path, &away).unwrap();
        fs::create_dir(&journal_path).unwrap();
        journal.append(delete("key2")).unwrap();
        assert!(journal.commit().is_err());
        assert!(!journal.has_pending());
        fs::remove_dir(&journal_path).unwrap();
        fs::rename(&away, &journal_path).unwrap();

        // It is not in the journal, so there is nothing to revert either.
        journal.revert_last_commit().unwrap();
        journal.append(delete("key3")).unwrap();
        journal.commit().unwrap();

        let entries = journal.replay().unwrap();
        let operations: Vec<_> = entries.into_iter().map(|e| e.operation).collect();
        assert_eq!(operations, [delete("key1"), delete("key3")]);

        // The disk failed for a while, so what the failed commit has written is still there.
        journal.before_failed_commit = journal.before_last_commit;
        journal.append(delete("key4")).unwrap();
        journal.commit().unwrap();
        journal.append(delete("key5")).unwrap();
        journal.commit().unwrap();
        let entries = journal.replay().unwrap();
        let operations: Vec<_> = entries.into_iter().map(|e| e.operation).collect();
        assert_eq!(operations, [delete("key1"), delete("key4"), delete("key5")]);
    }

    #[test]
    fn test_journal_in_the_current_folder() {
        let journal = WriteAheadLog::new(PathBuf::from("wal.log")).unwrap();
        assert_eq!(journal.folder(), Path::new("."));
    }
}

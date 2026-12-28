//! The log on disk, with the chain, the tree and the checkpoint that vouch for it.
//!
//! Both loggers write and open their log through a [`Ledger`].
//!
//! ## Opening a log
//!
//! Every event of every kept file is read and checked: it must be the next one,
//! link to the one before and match its own hash. This alone cannot tell whether
//! somebody changed an event and then computed all later hashes again, or removed
//! the latest events. The checkpoint can: the log must reach the checkpoint's
//! event, with the same Merkle root. A log that fails any of this is refused.
//!
//! A checkpoint follows each event, and there is no next event without it. So
//! the log can be one event ahead of its checkpoint, if the server was stopped
//! between the two, but not more.
//!
//! ## Rotation
//!
//! Rotation keeps a limited number of files, so the log can begin after its first
//! event. The checkpoint records where, and says so before the oldest file is
//! deleted.

use crate::checkpoint::{Checkpoint, CheckpointError, LogPosition};
use crate::event::AuditEventBuilder;
use crate::hash_chain::HashChain;
use crate::logger::AuditError;
use crate::merkle_tree::MerkleTree;
use crate::storage::{AuditStorage, StorageConfig};
use hsm_time::Timestamp;
use parking_lot::{Mutex, RwLock};
use secrecy::{ExposeSecret, SecretSlice};
use std::collections::VecDeque;
use std::path::Path;
use std::sync::Arc;

/// How many events a logger holds in memory. The log on disk can be much larger.
pub(crate) const EVENTS_IN_MEMORY: usize = 100_000;

pub(crate) struct Ledger {
    pub(crate) hash_chain: Arc<HashChain>,
    pub(crate) merkle_tree: Arc<RwLock<MerkleTree>>,
    pub(crate) storage: Arc<AuditStorage>,
    checkpoint_key: Option<SecretSlice<u8>>,
    events_in_memory: usize,
    /// Locked while an event is logged, so that there is one writer at a time
    files: Mutex<LogFiles>,
}

/// The files that make up the log.
#[derive(Clone, Default)]
struct LogFiles {
    /// Where the oldest file begins, unless it holds the first event ever logged
    start: Option<LogPosition>,
    /// Where each rotated file ends, oldest first
    rotated: VecDeque<LogPosition>,
    /// Sequence number of the event that the latest checkpoint covers
    checkpoint: u64,
}

impl Ledger {
    /// Open a log, reading back what it holds if `restore` is set.
    pub(crate) fn open(
        storage: StorageConfig,
        checkpoint_key: Option<SecretSlice<u8>>,
        restore: bool,
        events_in_memory: usize,
    ) -> Result<Self, AuditError> {
        let mut ledger = Self {
            hash_chain: Arc::new(HashChain::new()),
            merkle_tree: Arc::new(RwLock::new(MerkleTree::new())),
            storage: Arc::new(AuditStorage::new(storage)?),
            checkpoint_key,
            events_in_memory,
            files: Mutex::default(),
        };
        if restore {
            ledger.restore()?;
        }
        Ok(ledger)
    }

    /// Read the log back, refusing it if an event was changed or removed.
    fn restore(&mut self) -> Result<(), AuditError> {
        let checkpoint = self.storage.read_checkpoint()?;
        let mut files = LogFiles::default();

        if let Some(checkpoint) = &checkpoint {
            checkpoint.verify_integrity(self.checkpoint_key())?;
            if let Some(start) = &checkpoint.log_start {
                let tree = MerkleTree::resume(start.sequence, &start.merkle_peaks)
                    .map_err(CheckpointError::from)?;
                self.merkle_tree = Arc::new(RwLock::new(tree));
                self.hash_chain = Arc::new(HashChain::resume(start.sequence, start.hash.clone()));
                files.start = Some(start.clone());
            }
            self.verify_root_at(checkpoint)?;
        }

        for path in self.storage.rotated_log_paths()? {
            if self.restore_file(&path, files.start.as_ref(), checkpoint.as_ref())? {
                files.rotated.push_back(self.position());
            }
        }
        let current = self.storage.current_log_path();
        self.restore_file(&current, files.start.as_ref(), checkpoint.as_ref())?;

        let live = self.hash_chain.current_sequence();
        if let Some(checkpoint) = &checkpoint {
            checkpoint.verify_against_live(live, None, self.checkpoint_key())?;
            files.checkpoint = checkpoint.sequence;
        }
        if live > files.checkpoint + 1 {
            return Err(CheckpointError::TipAheadOfCheckpoint {
                checkpoint: files.checkpoint,
                live,
            }
            .into());
        }
        if live > files.checkpoint {
            tracing::warn!(
                sequence = live,
                "The latest audit event has no checkpoint. Either the server was \
                 stopped while logging it, or someone added it."
            );
        }

        *self.files.get_mut() = files;
        Ok(())
    }

    /// Read back one file of the log. Returns `false` if the log begins after
    /// it, which happens when a rotation was stopped before deleting the file.
    fn restore_file(
        &self,
        path: &Path,
        start: Option<&LogPosition>,
        checkpoint: Option<&Checkpoint>,
    ) -> Result<bool, AuditError> {
        let mut events = self.storage.iter_events(path)?.peekable();
        if let (Some(start), Some(Ok(first))) = (start, events.peek()) {
            if first.sequence <= start.sequence {
                return Ok(false);
            }
        }

        for event in events {
            let event = event?;
            let hash = event.current_hash.clone();
            self.hash_chain.restore(event)?;
            self.merkle_tree.write().update(&hash);
            self.forget_old_events();
            if let Some(checkpoint) = checkpoint {
                self.verify_root_at(checkpoint)?;
            }
        }
        Ok(true)
    }

    /// If the log has come to the event of the checkpoint, compare the two.
    fn verify_root_at(&self, checkpoint: &Checkpoint) -> Result<(), CheckpointError> {
        if self.hash_chain.current_sequence() != checkpoint.sequence {
            return Ok(());
        }
        let root = self.merkle_tree.read().get_root().ok();
        checkpoint.verify_against_live(checkpoint.sequence, root.as_deref(), self.checkpoint_key())
    }

    /// Log an event and return its sequence number.
    pub(crate) fn append(&self, builder: AuditEventBuilder) -> Result<u64, AuditError> {
        let mut files = self.files.lock();
        if files.checkpoint < self.hash_chain.current_sequence() {
            self.write_checkpoint(&mut files)?;
        }
        if self.storage.needs_rotation() {
            self.rotate_files(&mut files)?;
        }

        // The chain cannot change between here and the append below, so the
        // event that is stored is identical to the one the chain holds.
        let sequence = self.hash_chain.current_sequence() + 1;
        let event = builder
            .sequence(sequence)
            .prev_hash(self.hash_chain.last_hash())
            .timestamp(Timestamp::now())
            .build()
            .map_err(AuditError::EventBuild)?;

        // Durability first: persist to storage BEFORE advancing any in-memory
        // state. If the write fails, the chain and the tree stay as they are and
        // the next event reuses the sequence number.
        self.storage.write_event(&event)?;

        let hash = self.hash_chain.append(event)?;
        self.merkle_tree.write().update(&hash);
        self.forget_old_events();

        // The event itself is already durable, so a checkpoint write failure
        // does not lose it; the caller learns that the tamper-evidence
        // commitment did not land.
        self.write_checkpoint(&mut files)?;

        Ok(sequence)
    }

    /// Start a new log file.
    pub(crate) fn rotate(&self) -> Result<(), AuditError> {
        self.rotate_files(&mut self.files.lock())
    }

    fn rotate_files(&self, files: &mut LogFiles) -> Result<(), AuditError> {
        if self.storage.current_size() == 0 {
            return Ok(());
        }

        // After a failed attempt this has been done already.
        let end = self.position();
        if files.rotated.back() != Some(&end) {
            let mut after = files.clone();
            after.rotated.push_back(end);
            while after.rotated.len() > self.storage.config().max_files {
                after.start = after.rotated.pop_front();
            }
            if after.start != files.start {
                // This must come before the oldest file is deleted. A crash in
                // between leaves a file too many, which is recognized. The other
                // way round, the log would look as if somebody had removed one.
                self.write_checkpoint(&mut after)?;
            }
            *files = after;
        }

        self.storage.force_rotation()?;
        Ok(())
    }

    /// Commit to the events logged so far.
    fn write_checkpoint(&self, files: &mut LogFiles) -> Result<(), AuditError> {
        let checkpoint = Checkpoint::with_log_start(
            self.hash_chain.current_sequence(),
            self.merkle_root()?,
            files.start.clone(),
            self.checkpoint_key(),
        );
        self.storage.write_checkpoint(&checkpoint)?;
        files.checkpoint = checkpoint.sequence;
        Ok(())
    }

    pub(crate) fn merkle_root(&self) -> Result<String, AuditError> {
        self.merkle_tree
            .read()
            .get_root()
            .map_err(|_| AuditError::EventBuild("Merkle tree is empty"))
    }

    fn checkpoint_key(&self) -> Option<&[u8]> {
        self.checkpoint_key.as_ref().map(|key| key.expose_secret())
    }

    /// The place after the latest event.
    fn position(&self) -> LogPosition {
        LogPosition {
            sequence: self.hash_chain.current_sequence(),
            hash: self.hash_chain.last_hash(),
            merkle_peaks: self.merkle_tree.read().peaks(),
        }
    }

    fn forget_old_events(&self) {
        self.hash_chain.forget_oldest(self.events_in_memory);
        self.merkle_tree
            .write()
            .forget_oldest(self.events_in_memory);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{AuditEvent, EventType};
    use tempfile::TempDir;

    const IN_MEMORY: usize = 10;

    fn open(dir: &TempDir) -> Result<Ledger, AuditError> {
        let storage = StorageConfig {
            base_dir: dir.path().to_path_buf(),
            // About five events per file
            max_file_size: 1_500,
            max_files: 3,
            sync_writes: true,
        };
        Ledger::open(storage, None, true, IN_MEMORY)
    }

    fn append(ledger: &Ledger) -> Result<u64, AuditError> {
        ledger.append(
            AuditEvent::builder()
                .event_type(EventType::Sign)
                .operation("sign")
                .namespace("default")
                .client_id("client_1")
                .success(),
        )
    }

    fn stored_sequences(ledger: &Ledger) -> Vec<u64> {
        let events = ledger.storage.read_all_events().unwrap();
        events.iter().map(|event| event.sequence).collect()
    }

    #[test]
    fn test_memory_holds_only_the_newest_events() {
        let dir = TempDir::new().unwrap();
        let ledger = open(&dir).unwrap();
        for _ in 0..42 {
            append(&ledger).unwrap();
        }

        let restored = open(&dir).unwrap();
        for ledger in [&ledger, &restored] {
            assert_eq!(ledger.hash_chain.current_sequence(), 42);
            assert_eq!(ledger.hash_chain.len(), IN_MEMORY);
            ledger.hash_chain.verify_all().unwrap();

            let tree = ledger.merkle_tree.read();
            assert_eq!(tree.len(), 42);
            for event in ledger.hash_chain.get_all_events() {
                let proof = tree.generate_proof(&event.current_hash).unwrap();
                assert!(tree.verify_proof(&proof).unwrap());
            }
        }
        assert_eq!(
            ledger.merkle_root().unwrap(),
            restored.merkle_root().unwrap()
        );
        assert!(stored_sequences(&restored).len() > IN_MEMORY);
    }

    /// Whatever step of a rotation fails, the event is refused, the next one is
    /// logged, and no more events are gone than rotation is meant to drop.
    #[test]
    fn test_failed_rotation_can_be_repeated() {
        for step in 1..=AuditStorage::ROTATION_STEPS {
            let dir = TempDir::new().unwrap();
            let ledger = open(&dir).unwrap();
            let mut logged = 0;
            let mut failed = 0;
            while logged < 60 {
                // Fail every other rotation
                if ledger.storage.needs_rotation() && logged % 2 == 0 {
                    ledger.storage.fail_rotation_at(step);
                    append(&ledger).unwrap_err();
                    failed += 1;
                }
                logged = append(&ledger).unwrap();
                let restored = open(&dir)
                    .unwrap_or_else(|error| panic!("step {step}, after event {logged}: {error}"));
                assert_eq!(restored.hash_chain.current_sequence(), logged);
            }
            assert!(failed > 2);

            let kept = stored_sequences(&ledger);
            assert_eq!(kept, (kept[0]..=60).collect::<Vec<_>>());
            assert!(kept.len() > 15, "step {step}: only {} kept", kept.len());
        }
    }

    /// The same, but the process is stopped at that step.
    #[test]
    fn test_crash_during_rotation() {
        for step in 1..=AuditStorage::ROTATION_STEPS {
            let dir = TempDir::new().unwrap();
            let mut ledger = open(&dir).unwrap();
            let mut logged = 0;
            while logged < 60 {
                if ledger.storage.needs_rotation() && logged % 2 == 0 {
                    ledger.storage.fail_rotation_at(step);
                    append(&ledger).unwrap_err();
                    ledger = open(&dir).unwrap_or_else(|error| {
                        panic!("step {step}, after event {logged}: {error}")
                    });
                }
                logged = append(&ledger).unwrap();
            }

            let kept = stored_sequences(&open(&dir).unwrap());
            assert_eq!(kept, (kept[0]..=60).collect::<Vec<_>>());
            assert!(kept.len() > 15, "step {step}: only {} kept", kept.len());
        }
    }

    /// A write that fails can leave a part of the event in the file.
    #[test]
    fn test_failed_write_leaves_nothing_behind() {
        let dir = TempDir::new().unwrap();
        let ledger = open(&dir).unwrap();
        append(&ledger).unwrap();

        ledger.storage.set_fail_writes(true);
        append(&ledger).unwrap_err();
        assert_eq!(open(&dir).unwrap().hash_chain.current_sequence(), 1);
        append(&ledger).unwrap_err();
        ledger.storage.set_fail_writes(false);

        assert_eq!(append(&ledger).unwrap(), 2);
        assert_eq!(open(&dir).unwrap().hash_chain.current_sequence(), 2);

        // Nor in a file that is rotated right after it.
        ledger.storage.set_fail_writes(true);
        append(&ledger).unwrap_err();
        ledger.storage.set_fail_writes(false);
        ledger.rotate().unwrap();
        assert_eq!(append(&ledger).unwrap(), 3);
        assert_eq!(open(&dir).unwrap().hash_chain.current_sequence(), 3);
    }

    #[test]
    fn test_no_event_follows_one_without_checkpoint() {
        let dir = TempDir::new().unwrap();
        let ledger = open(&dir).unwrap();

        // The checkpoint cannot be written while a directory has its place.
        let blocked = dir.path().join("checkpoint.json.tmp");
        std::fs::create_dir(&blocked).unwrap();
        for _ in 0..3 {
            append(&ledger).unwrap_err();
            assert_eq!(stored_sequences(&ledger), [1]);
        }
        let restored = open(&dir).unwrap();
        append(&restored).unwrap_err();
        assert_eq!(stored_sequences(&restored), [1]);

        std::fs::remove_dir(&blocked).unwrap();
        assert_eq!(append(&restored).unwrap(), 2);
        assert_eq!(open(&dir).unwrap().hash_chain.current_sequence(), 2);
    }

    #[test]
    fn test_fewer_files_than_before() {
        let dir = TempDir::new().unwrap();
        let mut storage = StorageConfig {
            base_dir: dir.path().to_path_buf(),
            max_file_size: 1_500,
            max_files: 8,
            sync_writes: true,
        };
        for max_files in [8, 2, 1] {
            storage.max_files = max_files;
            for _ in 0..2 {
                let ledger = Ledger::open(storage.clone(), None, true, IN_MEMORY).unwrap();
                for _ in 0..50 {
                    append(&ledger).unwrap();
                }
                let rotated = ledger.storage.rotated_log_paths().unwrap();
                assert_eq!(rotated.len(), max_files);
            }
        }
        let ledger = Ledger::open(storage, None, true, IN_MEMORY).unwrap();
        assert_eq!(ledger.hash_chain.current_sequence(), 300);
    }
}

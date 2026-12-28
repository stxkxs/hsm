use crate::checkpoint::CheckpointError;
use crate::event::{AuditEvent, AuditEventBuilder, EventType};
use crate::hash_chain::{HashChain, HashChainError};
use crate::ledger::{Ledger, EVENTS_IN_MEMORY};
use crate::merkle_tree::MerkleTree;
use crate::storage::{AuditStorage, StorageConfig, StorageError};
use parking_lot::RwLock;
use secrecy::SecretSlice;
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("Hash chain error: {0}")]
    HashChain(#[from] HashChainError),

    #[error("Storage error: {0}")]
    Storage(#[from] StorageError),

    #[error("Event build error: {0}")]
    EventBuild(&'static str),

    #[error("Logger is disabled")]
    Disabled,

    #[error("Checkpoint verification failed: {0}")]
    Checkpoint(#[from] CheckpointError),
}

/// Configuration for the audit logger
#[derive(Debug, Clone)]
pub struct AuditConfig {
    /// Storage configuration
    pub storage: StorageConfig,

    /// Whether the logger is enabled
    pub enabled: bool,

    /// Whether to read an existing log back on startup, refusing it if an event
    /// was changed or removed. Only a new log can go without.
    pub rebuild_merkle_on_start: bool,

    /// Optional key for checkpoint integrity tags (HMAC-SHA256). When `None`,
    /// checkpoints use a plain keyless hash that detects accidental corruption
    /// and naive truncation but is not secure against an attacker who can
    /// rewrite the checkpoint file. Provision a key (e.g. derived from the HSM
    /// master key) for any deployment with a real threat model.
    pub checkpoint_key: Option<SecretSlice<u8>>,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            storage: StorageConfig::default(),
            enabled: true,
            rebuild_merkle_on_start: true,
            checkpoint_key: None,
        }
    }
}

/// Main audit logger combining hash chain, Merkle tree, and storage
pub struct AuditLogger {
    enabled: bool,
    ledger: Ledger,
}

impl AuditLogger {
    /// Create a new audit logger
    pub fn new(config: AuditConfig) -> Result<Self, AuditError> {
        Ok(Self {
            enabled: config.enabled,
            ledger: Ledger::open(
                config.storage,
                config.checkpoint_key,
                config.rebuild_merkle_on_start,
                EVENTS_IN_MEMORY,
            )?,
        })
    }

    /// Log an audit event
    pub fn log(&self, builder: AuditEventBuilder) -> Result<u64, AuditError> {
        if !self.enabled {
            return Err(AuditError::Disabled);
        }
        self.ledger.append(builder)
    }

    /// Log a successful operation
    pub fn log_success(
        &self,
        event_type: EventType,
        operation: impl Into<String>,
        namespace: impl Into<String>,
        client_id: impl Into<String>,
        key_id: Option<String>,
    ) -> Result<u64, AuditError> {
        let mut builder = AuditEvent::builder()
            .event_type(event_type)
            .operation(operation)
            .namespace(namespace)
            .client_id(client_id)
            .success();

        if let Some(kid) = key_id {
            builder = builder.key_id(kid);
        }

        self.log(builder)
    }

    /// Log a failed operation
    pub fn log_failure(
        &self,
        event_type: EventType,
        operation: impl Into<String>,
        namespace: impl Into<String>,
        client_id: impl Into<String>,
        key_id: Option<String>,
        reason: impl Into<String>,
    ) -> Result<u64, AuditError> {
        let mut builder = AuditEvent::builder()
            .event_type(event_type)
            .operation(operation)
            .namespace(namespace)
            .client_id(client_id)
            .failure(reason);

        if let Some(kid) = key_id {
            builder = builder.key_id(kid);
        }

        self.log(builder)
    }

    /// Verify the integrity of the events held in memory
    pub fn verify_integrity(&self) -> Result<(), AuditError> {
        self.ledger.hash_chain.verify_all()?;
        Ok(())
    }

    /// Verify a range of events
    pub fn verify_range(&self, from: u64, to: u64) -> Result<(), AuditError> {
        self.ledger.hash_chain.verify(from, to)?;
        Ok(())
    }

    /// Get the Merkle root hash
    pub fn get_merkle_root(&self) -> Result<String, AuditError> {
        self.ledger.merkle_root()
    }

    /// Get an event by sequence number
    pub fn get_event(&self, sequence: u64) -> Result<AuditEvent, AuditError> {
        Ok(self.ledger.hash_chain.get_event(sequence)?)
    }

    /// Get events in a range
    pub fn get_events_range(&self, from: u64, to: u64) -> Result<Vec<AuditEvent>, AuditError> {
        Ok(self.ledger.hash_chain.get_events_range(from, to)?)
    }

    /// Get the current sequence number
    pub fn current_sequence(&self) -> u64 {
        self.ledger.hash_chain.current_sequence()
    }

    /// Get the number of events held in memory
    pub fn event_count(&self) -> usize {
        self.ledger.hash_chain.len()
    }

    /// Sync the events to disk that are not there yet
    pub fn flush(&self) -> Result<(), AuditError> {
        self.ledger.storage.flush()?;
        Ok(())
    }

    /// Force a log rotation
    pub fn rotate(&self) -> Result<(), AuditError> {
        self.ledger.rotate()
    }

    /// Get all events from storage (including rotated files)
    pub fn get_all_events_from_storage(&self) -> Result<Vec<AuditEvent>, AuditError> {
        Ok(self.ledger.storage.read_all_events()?)
    }

    /// Get reference to hash chain for advanced operations
    pub fn hash_chain(&self) -> &Arc<HashChain> {
        &self.ledger.hash_chain
    }

    /// Get reference to Merkle tree for advanced operations
    pub fn merkle_tree(&self) -> &Arc<RwLock<MerkleTree>> {
        &self.ledger.merkle_tree
    }

    /// Get reference to storage for advanced operations
    pub fn storage(&self) -> &Arc<AuditStorage> {
        &self.ledger.storage
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OperationResult;
    use tempfile::TempDir;

    fn create_test_config() -> AuditConfig {
        let temp_dir = TempDir::new().unwrap();
        AuditConfig {
            storage: StorageConfig {
                base_dir: temp_dir.path().to_path_buf(),
                ..Default::default()
            },
            enabled: true,
            rebuild_merkle_on_start: false,
            checkpoint_key: None,
        }
    }

    #[test]
    fn test_logger_creation() {
        let config = create_test_config();
        let logger = AuditLogger::new(config).unwrap();
        assert_eq!(logger.current_sequence(), 0);
        assert_eq!(logger.event_count(), 0);
    }

    #[test]
    fn test_log_success() {
        let config = create_test_config();
        let logger = AuditLogger::new(config).unwrap();

        let seq = logger
            .log_success(
                EventType::KeyGeneration,
                "generate_key",
                "default",
                "client_1",
                Some("key_123".to_string()),
            )
            .unwrap();

        assert_eq!(seq, 1);
        assert_eq!(logger.current_sequence(), 1);
        assert_eq!(logger.event_count(), 1);
    }

    #[test]
    fn test_log_failure() {
        let config = create_test_config();
        let logger = AuditLogger::new(config).unwrap();

        let seq = logger
            .log_failure(
                EventType::Sign,
                "sign_data",
                "default",
                "client_1",
                None,
                "Invalid key",
            )
            .unwrap();

        assert_eq!(seq, 1);

        let event = logger.get_event(1).unwrap();
        assert_eq!(
            event.result,
            OperationResult::Failure {
                reason: "Invalid key".to_string()
            }
        );
    }

    #[test]
    fn test_log_multiple_events() {
        let config = create_test_config();
        let logger = AuditLogger::new(config).unwrap();

        for i in 1..=10 {
            logger
                .log_success(
                    EventType::Sign,
                    format!("operation_{}", i),
                    "default",
                    "client_1",
                    None,
                )
                .unwrap();
        }

        assert_eq!(logger.current_sequence(), 10);
        assert_eq!(logger.event_count(), 10);
    }

    #[test]
    fn test_verify_integrity() {
        let config = create_test_config();
        let logger = AuditLogger::new(config).unwrap();

        for i in 1..=5 {
            logger
                .log_success(
                    EventType::Encrypt,
                    format!("op_{}", i),
                    "default",
                    "client_1",
                    None,
                )
                .unwrap();
        }

        assert!(logger.verify_integrity().is_ok());
    }

    #[test]
    fn test_verify_range() {
        let config = create_test_config();
        let logger = AuditLogger::new(config).unwrap();

        for i in 1..=10 {
            logger
                .log_success(
                    EventType::Sign,
                    format!("op_{}", i),
                    "default",
                    "client_1",
                    None,
                )
                .unwrap();
        }

        assert!(logger.verify_range(1, 5).is_ok());
        assert!(logger.verify_range(5, 10).is_ok());
        assert!(logger.verify_range(1, 10).is_ok());
    }

    #[test]
    fn test_get_event() {
        let config = create_test_config();
        let logger = AuditLogger::new(config).unwrap();

        logger
            .log_success(
                EventType::KeyGeneration,
                "test_op",
                "default",
                "client_1",
                None,
            )
            .unwrap();

        let event = logger.get_event(1).unwrap();
        assert_eq!(event.sequence, 1);
        assert_eq!(event.operation, "test_op");
    }

    #[test]
    fn test_get_events_range() {
        let config = create_test_config();
        let logger = AuditLogger::new(config).unwrap();

        for i in 1..=10 {
            logger
                .log_success(
                    EventType::Sign,
                    format!("op_{}", i),
                    "default",
                    "client_1",
                    None,
                )
                .unwrap();
        }

        let events = logger.get_events_range(3, 7).unwrap();
        assert_eq!(events.len(), 5);
        assert_eq!(events[0].sequence, 3);
        assert_eq!(events[4].sequence, 7);
    }

    #[test]
    fn test_merkle_root() {
        let config = create_test_config();
        let logger = AuditLogger::new(config).unwrap();

        logger
            .log_success(EventType::Sign, "op_1", "default", "client_1", None)
            .unwrap();

        let root1 = logger.get_merkle_root().unwrap();
        assert!(!root1.is_empty());

        logger
            .log_success(EventType::Sign, "op_2", "default", "client_1", None)
            .unwrap();

        let root2 = logger.get_merkle_root().unwrap();
        assert_ne!(root1, root2);
    }

    #[test]
    fn test_startup_rejects_truncated_tail_via_checkpoint() {
        use std::io::Write as _;

        let temp_dir = TempDir::new().unwrap();
        let base_dir = temp_dir.path().to_path_buf();
        let key = b"unit-test-checkpoint-key".to_vec();

        // Write 10 events with a keyed checkpoint.
        {
            let config = AuditConfig {
                storage: StorageConfig {
                    base_dir: base_dir.clone(),
                    ..Default::default()
                },
                enabled: true,
                rebuild_merkle_on_start: false,
                checkpoint_key: Some(key.clone().into()),
            };
            let logger = AuditLogger::new(config).unwrap();
            for i in 1..=10 {
                logger
                    .log_success(EventType::Sign, format!("op_{i}"), "default", "c", None)
                    .unwrap();
            }
            logger.flush().unwrap();
        }

        // Attacker truncates the on-disk log to the first 6 events but cannot
        // forge the checkpoint (no key). The remaining prefix is a valid hash
        // chain on its own.
        let log_path = base_dir.join("audit.log");
        let contents = std::fs::read_to_string(&log_path).unwrap();
        let kept: Vec<&str> = contents.lines().take(6).collect();
        let mut f = std::fs::File::create(&log_path).unwrap();
        for line in &kept {
            writeln!(f, "{line}").unwrap();
        }
        f.flush().unwrap();
        drop(f);

        // Reopening with rebuild must FAIL closed: the checkpoint commits to
        // sequence 10 but the live tip is only 6.
        let config = AuditConfig {
            storage: StorageConfig {
                base_dir: base_dir.clone(),
                ..Default::default()
            },
            enabled: true,
            rebuild_merkle_on_start: true,
            checkpoint_key: Some(key.into()),
        };
        let result = AuditLogger::new(config);
        assert!(
            result.is_err(),
            "startup must reject a log whose tip is behind the signed checkpoint"
        );
        match result.err().unwrap() {
            AuditError::Checkpoint(CheckpointError::TipBehindCheckpoint { checkpoint, live }) => {
                assert_eq!(checkpoint, 10);
                assert_eq!(live, 6);
            }
            other => panic!("expected TipBehindCheckpoint, got {other:?}"),
        }
    }

    #[test]
    fn test_disabled_logger() {
        let temp_dir = TempDir::new().unwrap();
        let config = AuditConfig {
            storage: StorageConfig {
                base_dir: temp_dir.path().to_path_buf(),
                ..Default::default()
            },
            enabled: false,
            rebuild_merkle_on_start: false,
            checkpoint_key: None,
        };

        let logger = AuditLogger::new(config).unwrap();

        let result = logger.log_success(EventType::Sign, "op", "default", "client_1", None);
        assert!(result.is_err());
    }

    #[test]
    fn test_persistence() {
        let temp_dir = TempDir::new().unwrap();
        let base_dir = temp_dir.path().to_path_buf();

        // Create logger and write events
        {
            let config = AuditConfig {
                storage: StorageConfig {
                    base_dir: base_dir.clone(),
                    ..Default::default()
                },
                enabled: true,
                rebuild_merkle_on_start: false,
                checkpoint_key: None,
            };

            let logger = AuditLogger::new(config).unwrap();

            for i in 1..=5 {
                logger
                    .log_success(
                        EventType::Sign,
                        format!("op_{}", i),
                        "default",
                        "client_1",
                        None,
                    )
                    .unwrap();
            }

            logger.flush().unwrap();
        }

        // Create new logger and verify it can rebuild state
        {
            let config = AuditConfig {
                storage: StorageConfig {
                    base_dir: base_dir.clone(),
                    ..Default::default()
                },
                enabled: true,
                rebuild_merkle_on_start: true,
                checkpoint_key: None,
            };

            let logger = AuditLogger::new(config).unwrap();

            assert_eq!(logger.current_sequence(), 5);
            assert_eq!(logger.event_count(), 5);
            assert!(logger.verify_integrity().is_ok());
        }
    }

    #[test]
    fn test_custom_event() {
        let config = create_test_config();
        let logger = AuditLogger::new(config).unwrap();

        let builder = AuditEvent::builder()
            .event_type(EventType::ConfigChange)
            .operation("update_config")
            .namespace("system")
            .client_id("admin")
            .success()
            .metadata(serde_json::json!({
                "setting": "max_connections",
                "old_value": 100,
                "new_value": 200
            }));

        let seq = logger.log(builder).unwrap();
        assert_eq!(seq, 1);

        let event = logger.get_event(1).unwrap();
        assert!(event.metadata.is_some());
    }

    #[test]
    fn test_storage_write_failure_does_not_advance_chain() {
        let config = create_test_config();
        let logger = AuditLogger::new(config).unwrap();

        // First event succeeds.
        let seq1 = logger
            .log_success(EventType::Sign, "op_1", "default", "client_1", None)
            .unwrap();
        assert_eq!(seq1, 1);
        assert_eq!(logger.current_sequence(), 1);
        let last_hash_before = logger.hash_chain().last_hash();

        // Inject a storage write failure: the next log must fail and must NOT
        // advance the in-memory hash chain or Merkle tree.
        logger.storage().set_fail_writes(true);
        let result = logger.log_success(EventType::Sign, "op_2", "default", "client_1", None);
        assert!(result.is_err(), "log must fail when storage write fails");

        // Chain tip unchanged - no persisted gap, no phantom in-memory entry.
        assert_eq!(logger.current_sequence(), 1);
        assert_eq!(logger.event_count(), 1);
        assert_eq!(logger.hash_chain().last_hash(), last_hash_before);

        // Recovery: re-enable writes; the next event reuses sequence 2 and the
        // chain stays continuous and verifiable.
        logger.storage().set_fail_writes(false);
        let seq2 = logger
            .log_success(EventType::Sign, "op_2", "default", "client_1", None)
            .unwrap();
        assert_eq!(seq2, 2);
        assert_eq!(logger.current_sequence(), 2);
        assert!(logger.verify_integrity().is_ok());

        // The persisted log must contain exactly the two successful events,
        // with no gap from the failed write.
        let persisted = logger.storage().read_current_events().unwrap();
        assert_eq!(persisted.len(), 2);
        assert_eq!(persisted[0].sequence, 1);
        assert_eq!(persisted[1].sequence, 2);
    }

    #[test]
    fn test_high_throughput() {
        let config = create_test_config();
        let logger = AuditLogger::new(config).unwrap();

        let start = std::time::Instant::now();
        let count = 1000;

        for i in 1..=count {
            logger
                .log_success(
                    EventType::Sign,
                    format!("op_{}", i),
                    "default",
                    "client_1",
                    None,
                )
                .unwrap();
        }

        let duration = start.elapsed();
        let ops_per_sec = count as f64 / duration.as_secs_f64();

        println!("Throughput: {:.0} ops/sec", ops_per_sec);

        assert_eq!(logger.current_sequence(), count);
        assert!(logger.verify_integrity().is_ok());
    }
}

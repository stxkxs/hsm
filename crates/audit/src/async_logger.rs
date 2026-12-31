//! Asynchronous audit logger with batching and backpressure
//!
//! This module provides high-performance asynchronous logging with:
//! - Non-blocking event submission via bounded channels
//! - Automatic batching for improved throughput
//! - Backpressure handling when queue is full
//! - Background writer task for I/O operations

use crate::checkpoint::CheckpointError;
use crate::event::{AuditEvent, AuditEventBuilder, EventType};
use crate::hash_chain::{HashChain, HashChainError};
use crate::ledger::{Ledger, EVENTS_IN_MEMORY};
use crate::logger::AuditError;
use crate::merkle_tree::MerkleTree;
use crate::storage::{AuditStorage, StorageConfig, StorageError};
use parking_lot::RwLock;
use secrecy::SecretSlice;
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

#[derive(Debug, Error)]
pub enum AsyncAuditError {
    #[error("Storage error: {0}")]
    Storage(#[from] StorageError),

    #[error("Event build error: {0}")]
    EventBuild(&'static str),

    #[error("Logger is disabled")]
    Disabled,

    #[error("Queue full - backpressure applied")]
    QueueFull,

    #[error("Logger shutdown")]
    Shutdown,

    #[error("Channel send error")]
    ChannelSend,

    #[error("Checkpoint verification failed: {0}")]
    Checkpoint(#[from] CheckpointError),

    #[error("Hash chain error: {0}")]
    HashChain(#[from] HashChainError),
}

impl From<AuditError> for AsyncAuditError {
    fn from(error: AuditError) -> Self {
        match error {
            AuditError::HashChain(error) => Self::HashChain(error),
            AuditError::Storage(error) => Self::Storage(error),
            AuditError::EventBuild(reason) => Self::EventBuild(reason),
            AuditError::Disabled => Self::Disabled,
            AuditError::Checkpoint(error) => Self::Checkpoint(error),
        }
    }
}

/// Configuration for async audit logger
#[derive(Debug, Clone)]
pub struct AsyncAuditConfig {
    /// Storage configuration
    pub storage: StorageConfig,

    /// Whether the logger is enabled
    pub enabled: bool,

    /// Whether to read an existing log back on startup, refusing it if an event
    /// was changed or removed. Only a new log can go without.
    pub rebuild_merkle_on_start: bool,

    /// Channel capacity (max events in queue)
    pub channel_capacity: usize,

    /// Batch size for writing events
    pub batch_size: usize,

    /// Batch timeout in milliseconds (flush if no new events)
    pub batch_timeout_ms: u64,

    /// Optional key for checkpoint integrity tags (HMAC-SHA256). See
    /// [`crate::checkpoint`] for the tamper-evidence model. `None` falls back
    /// to a keyless hash usable only for dev/test.
    pub checkpoint_key: Option<SecretSlice<u8>>,
}

impl Default for AsyncAuditConfig {
    fn default() -> Self {
        Self {
            storage: StorageConfig::default(),
            enabled: true,
            rebuild_merkle_on_start: true,
            channel_capacity: 10000,
            batch_size: 100,
            batch_timeout_ms: 100,
            checkpoint_key: None,
        }
    }
}

/// Event to be logged asynchronously
struct LogRequest {
    builder: AuditEventBuilder,
    response: tokio::sync::oneshot::Sender<Result<u64, AsyncAuditError>>,
}

/// Asynchronous audit logger
pub struct AsyncAuditLogger {
    enabled: bool,
    tx: Arc<RwLock<Option<mpsc::Sender<LogRequest>>>>,
    writer_handle: Arc<RwLock<Option<JoinHandle<()>>>>,
    ledger: Arc<Ledger>,
}

impl AsyncAuditLogger {
    /// Create a new async audit logger with background writer task
    pub fn new(config: AsyncAuditConfig) -> Result<Self, AsyncAuditError> {
        let ledger = Arc::new(Ledger::open(
            config.storage,
            config.checkpoint_key,
            config.rebuild_merkle_on_start,
            EVENTS_IN_MEMORY,
        )?);

        // Create channel for log requests
        let (tx, rx) = mpsc::channel(config.channel_capacity);

        // Spawn background writer task
        let writer_handle = Self::spawn_writer_task(
            rx,
            Arc::clone(&ledger),
            config.batch_size,
            tokio::time::Duration::from_millis(config.batch_timeout_ms),
        );

        Ok(Self {
            enabled: config.enabled,
            tx: Arc::new(RwLock::new(Some(tx))),
            writer_handle: Arc::new(RwLock::new(Some(writer_handle))),
            ledger,
        })
    }

    /// Spawn the background writer task
    fn spawn_writer_task(
        mut rx: mpsc::Receiver<LogRequest>,
        ledger: Arc<Ledger>,
        batch_size: usize,
        timeout: tokio::time::Duration,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut batch: Vec<LogRequest> = Vec::with_capacity(batch_size);

            loop {
                batch.clear();

                // Wait for first event with timeout
                let first_event = tokio::time::timeout(timeout, rx.recv()).await;

                match first_event {
                    Ok(Some(request)) => {
                        batch.push(request);
                    }
                    Ok(None) => {
                        // Channel closed, exit loop
                        break;
                    }
                    Err(_) => {
                        // Timeout, continue to check for shutdown
                        continue;
                    }
                }

                // Collect more events without blocking (up to batch size)
                while batch.len() < batch_size {
                    match rx.try_recv() {
                        Ok(request) => batch.push(request),
                        Err(_) => break,
                    }
                }

                // Process batch (take ownership for processing)
                let batch_to_process = std::mem::take(&mut batch);
                Self::process_batch(batch_to_process, &ledger).await;
            }
        })
    }

    /// Process a batch of log requests
    async fn process_batch(batch: Vec<LogRequest>, ledger: &Ledger) {
        for request in batch {
            let result = ledger.append(request.builder).map_err(Into::into);

            // Send response back to caller
            let _ = request.response.send(result);
        }

        // Flush to storage
        if let Err(e) = ledger.storage.flush() {
            eprintln!("Failed to flush audit batch: {:?}", e);
        }
    }

    /// Log an audit event asynchronously
    pub async fn log(&self, builder: AuditEventBuilder) -> Result<u64, AsyncAuditError> {
        if !self.enabled {
            return Err(AsyncAuditError::Disabled);
        }

        let (response_tx, response_rx) = tokio::sync::oneshot::channel();

        let request = LogRequest {
            builder,
            response: response_tx,
        };

        // Try to send without blocking
        let tx = self.tx.read().clone();
        if let Some(sender) = tx {
            sender
                .send(request)
                .await
                .map_err(|_| AsyncAuditError::ChannelSend)?;
        } else {
            return Err(AsyncAuditError::Shutdown);
        }

        // Wait for response from writer task
        response_rx.await.map_err(|_| AsyncAuditError::Shutdown)?
    }

    /// Log a successful operation
    pub async fn log_success(
        &self,
        event_type: EventType,
        operation: impl Into<String>,
        namespace: impl Into<String>,
        client_id: impl Into<String>,
        key_id: Option<String>,
    ) -> Result<u64, AsyncAuditError> {
        let mut builder = AuditEvent::builder()
            .event_type(event_type)
            .operation(operation)
            .namespace(namespace)
            .client_id(client_id)
            .success();

        if let Some(kid) = key_id {
            builder = builder.key_id(kid);
        }

        self.log(builder).await
    }

    /// Log a failed operation
    pub async fn log_failure(
        &self,
        event_type: EventType,
        operation: impl Into<String>,
        namespace: impl Into<String>,
        client_id: impl Into<String>,
        key_id: Option<String>,
        reason: impl Into<String>,
    ) -> Result<u64, AsyncAuditError> {
        let mut builder = AuditEvent::builder()
            .event_type(event_type)
            .operation(operation)
            .namespace(namespace)
            .client_id(client_id)
            .failure(reason);

        if let Some(kid) = key_id {
            builder = builder.key_id(kid);
        }

        self.log(builder).await
    }

    /// Verify the integrity of the events held in memory
    pub fn verify_integrity(&self) -> Result<(), AsyncAuditError> {
        self.ledger
            .hash_chain
            .verify_all()
            .map_err(|_| AsyncAuditError::EventBuild("Verification failed"))
    }

    /// Get the Merkle root hash
    pub fn get_merkle_root(&self) -> Result<String, AsyncAuditError> {
        Ok(self.ledger.merkle_root()?)
    }

    /// Get an event by sequence number
    pub fn get_event(&self, sequence: u64) -> Result<AuditEvent, AsyncAuditError> {
        self.ledger
            .hash_chain
            .get_event(sequence)
            .map_err(|_| AsyncAuditError::EventBuild("Event not found"))
    }

    /// Get events in a range
    pub fn get_events_range(&self, from: u64, to: u64) -> Result<Vec<AuditEvent>, AsyncAuditError> {
        self.ledger
            .hash_chain
            .get_events_range(from, to)
            .map_err(|_| AsyncAuditError::EventBuild("Invalid range"))
    }

    /// Search the events held in memory, which are the newest 100,000.
    ///
    /// Returns the `limit` oldest events that match, and how many match in all.
    pub fn find_events(
        &self,
        limit: usize,
        matches: impl Fn(&AuditEvent) -> bool,
    ) -> (Vec<AuditEvent>, usize) {
        self.ledger.hash_chain.find_events(limit, matches)
    }

    /// Search the events held in memory, beginning with the newest.
    ///
    /// Returns the `limit` newest events that match, and how many match in all.
    pub fn find_newest_events(
        &self,
        limit: usize,
        matches: impl Fn(&AuditEvent) -> bool,
    ) -> (Vec<AuditEvent>, usize) {
        self.ledger.hash_chain.find_newest_events(limit, matches)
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
    pub async fn flush(&self) -> Result<(), AsyncAuditError> {
        self.ledger.storage.flush()?;
        Ok(())
    }

    /// Force a log rotation
    pub async fn rotate(&self) -> Result<(), AsyncAuditError> {
        Ok(self.ledger.rotate()?)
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

    /// Shutdown the logger gracefully
    pub async fn shutdown(&self) {
        // Drop the sender to signal shutdown
        let _ = self.tx.write().take();

        // Take the handle first, releasing the lock before awaiting
        let handle = self.writer_handle.write().take();

        // Wait for writer task to complete (outside of lock scope)
        if let Some(handle) = handle {
            let _ = handle.await;
        }

        // Final flush
        let _ = self.ledger.storage.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_async_logger_creation() {
        let temp_dir = TempDir::new().unwrap();
        let config = AsyncAuditConfig {
            storage: StorageConfig {
                base_dir: temp_dir.path().to_path_buf(),
                ..Default::default()
            },
            enabled: true,
            rebuild_merkle_on_start: false,
            ..Default::default()
        };

        let logger = AsyncAuditLogger::new(config).unwrap();
        assert_eq!(logger.current_sequence(), 0);
    }

    #[tokio::test]
    async fn test_async_log_success() {
        let temp_dir = TempDir::new().unwrap();
        let config = AsyncAuditConfig {
            storage: StorageConfig {
                base_dir: temp_dir.path().to_path_buf(),
                ..Default::default()
            },
            enabled: true,
            rebuild_merkle_on_start: false,
            ..Default::default()
        };

        let logger = AsyncAuditLogger::new(config).unwrap();

        let seq = logger
            .log_success(
                EventType::KeyGeneration,
                "generate_key",
                "default",
                "client_1",
                Some("key_123".to_string()),
            )
            .await
            .unwrap();

        assert_eq!(seq, 1);

        // Wait a bit for background task to process
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        assert_eq!(logger.current_sequence(), 1);
    }

    #[tokio::test]
    async fn test_async_high_throughput() {
        let temp_dir = TempDir::new().unwrap();
        let config = AsyncAuditConfig {
            storage: StorageConfig {
                base_dir: temp_dir.path().to_path_buf(),
                sync_writes: false,
                ..Default::default()
            },
            enabled: true,
            rebuild_merkle_on_start: false,
            batch_size: 100,
            ..Default::default()
        };

        let logger = AsyncAuditLogger::new(config).unwrap();

        let start = std::time::Instant::now();
        let count = 1000;

        for i in 1..=count {
            logger
                .log_success(
                    EventType::Sign,
                    format!("operation_{}", i),
                    "default",
                    "client_1",
                    None,
                )
                .await
                .unwrap();
        }

        let duration = start.elapsed();
        let ops_per_sec = count as f64 / duration.as_secs_f64();

        println!(
            "Async throughput: {:.2}ms total, {:.0} ops/sec",
            duration.as_millis(),
            ops_per_sec
        );

        // Note: Performance varies by machine, so we just verify it completed
        // Expected: >100 ops/sec on modern hardware, but depends on CPU/disk

        // Wait for background processing
        tokio::time::sleep(tokio::time::Duration::from_millis(200)).await;

        assert_eq!(logger.current_sequence(), count);
        assert!(logger.verify_integrity().is_ok());
    }

    #[tokio::test]
    async fn test_async_batch_processing() {
        let temp_dir = TempDir::new().unwrap();
        let config = AsyncAuditConfig {
            storage: StorageConfig {
                base_dir: temp_dir.path().to_path_buf(),
                sync_writes: false,
                ..Default::default()
            },
            enabled: true,
            rebuild_merkle_on_start: false,
            batch_size: 50,
            batch_timeout_ms: 50,
            ..Default::default()
        };

        let logger = AsyncAuditLogger::new(config).unwrap();

        // Log 100 events (2 batches)
        for i in 1..=100 {
            logger
                .log_success(
                    EventType::Sign,
                    format!("op_{}", i),
                    "default",
                    "client_1",
                    None,
                )
                .await
                .unwrap();
        }

        // Wait for batches to process
        tokio::time::sleep(tokio::time::Duration::from_millis(150)).await;

        assert_eq!(logger.current_sequence(), 100);
        assert!(logger.verify_integrity().is_ok());
    }

    #[tokio::test]
    async fn test_async_shutdown() {
        let temp_dir = TempDir::new().unwrap();
        let config = AsyncAuditConfig {
            storage: StorageConfig {
                base_dir: temp_dir.path().to_path_buf(),
                ..Default::default()
            },
            enabled: true,
            rebuild_merkle_on_start: false,
            ..Default::default()
        };

        let logger = AsyncAuditLogger::new(config).unwrap();

        for i in 1..=10 {
            logger
                .log_success(
                    EventType::Sign,
                    format!("op_{}", i),
                    "default",
                    "client_1",
                    None,
                )
                .await
                .unwrap();
        }

        logger.shutdown().await;

        // Verify all events were persisted
        assert_eq!(logger.current_sequence(), 10);
    }
}

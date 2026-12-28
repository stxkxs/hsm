use crate::checkpoint::{Checkpoint, CheckpointError};
use crate::event::AuditEvent;
use parking_lot::RwLock;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("File rotation failed: {0}")]
    RotationFailed(String),

    #[error("Invalid log file format")]
    InvalidFormat,

    #[error("{}, line {line} is not an audit event: {source}", .path.display())]
    InvalidEvent {
        path: PathBuf,
        line: usize,
        source: serde_json::Error,
    },

    #[error("Checkpoint error: {0}")]
    Checkpoint(#[from] CheckpointError),
}

/// Configuration for log storage
#[derive(Debug, Clone)]
pub struct StorageConfig {
    /// Base directory for log files
    pub base_dir: PathBuf,

    /// Maximum size of a log file before rotation (bytes)
    pub max_file_size: u64,

    /// Maximum number of rotated log files to keep. At least one is kept.
    pub max_files: usize,

    /// Whether each event is synced to disk before it counts as logged. Without
    /// this, a power failure can lose events that the checkpoint already covers,
    /// and the log is then refused.
    pub sync_writes: bool,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            base_dir: PathBuf::from("./audit_logs"),
            max_file_size: 100 * 1024 * 1024, // 100 MB
            max_files: 10,
            sync_writes: true,
        }
    }
}

/// Storage backend for audit logs
pub struct AuditStorage {
    config: StorageConfig,
    /// Closed after a write that failed
    current_file: Arc<RwLock<Option<File>>>,
    current_path: Arc<RwLock<PathBuf>>,
    /// Size of the complete events in the current file. What follows them is a
    /// part of an event whose write did not finish. It does not count, and the
    /// next event takes its place.
    current_size: Arc<RwLock<u64>>,
    /// Test-only fault injection: when set, `write_event` returns an IO error
    /// after writing half of the event. Used to exercise the durable-write-first
    /// ordering in the loggers.
    #[cfg(test)]
    fail_writes: Arc<std::sync::atomic::AtomicBool>,
    /// Test-only fault injection: the step at which the next rotation fails.
    #[cfg(test)]
    fail_rotation_at: std::sync::atomic::AtomicUsize,
}

impl AuditStorage {
    /// Create a new audit storage instance
    pub fn new(mut config: StorageConfig) -> Result<Self, StorageError> {
        config.max_files = config.max_files.max(1);

        // Create base directory if it doesn't exist
        std::fs::create_dir_all(&config.base_dir)?;

        let current_path = Self::get_current_log_path(&config.base_dir);
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&current_path)?;
        let size = Self::size_of_complete_lines(&mut file)?;
        let incomplete = file.metadata()?.len() - size;
        if incomplete > 0 {
            tracing::warn!(
                path = %current_path.display(),
                bytes = incomplete,
                "Ignoring an audit event that was not completely written"
            );
        }

        let storage = Self {
            config,
            current_file: Arc::new(RwLock::new((incomplete == 0).then_some(file))),
            current_path: Arc::new(RwLock::new(current_path)),
            current_size: Arc::new(RwLock::new(size)),
            #[cfg(test)]
            fail_writes: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(test)]
            fail_rotation_at: std::sync::atomic::AtomicUsize::new(0),
        };
        storage.fsync_dir()?;

        Ok(storage)
    }

    /// The configuration in use
    pub(crate) fn config(&self) -> &StorageConfig {
        &self.config
    }

    /// Get the path for the current log file
    fn get_current_log_path(base_dir: &Path) -> PathBuf {
        base_dir.join("audit.log")
    }

    /// Get the path for a rotated log file
    fn get_rotated_log_path(base_dir: &Path, index: usize) -> PathBuf {
        base_dir.join(format!("audit.log.{}", index))
    }

    /// Paths of the rotated log files, oldest first
    pub(crate) fn rotated_log_paths(&self) -> Result<Vec<PathBuf>, StorageError> {
        let mut rotated = Vec::new();
        for entry in std::fs::read_dir(&self.config.base_dir)? {
            let path = entry?.path();
            let index = path
                .extension()
                .and_then(|extension| extension.to_str()?.parse::<usize>().ok())
                .filter(|index| *index > 0);
            if let Some(index) = index {
                if path == Self::get_rotated_log_path(&self.config.base_dir, index) {
                    rotated.push((index, path));
                }
            }
        }
        rotated.sort_by(|a, b| b.cmp(a));
        Ok(rotated.into_iter().map(|(_, path)| path).collect())
    }

    /// Size of a file up to its last line break.
    fn size_of_complete_lines(file: &mut File) -> std::io::Result<u64> {
        let mut buffer = [0; 4096];
        let mut end = file.metadata()?.len();
        while end > 0 {
            let start = end.saturating_sub(buffer.len() as u64);
            let block = &mut buffer[..(end - start) as usize];
            file.seek(SeekFrom::Start(start))?;
            file.read_exact(block)?;
            if let Some(line_break) = block.iter().rposition(|byte| *byte == b'\n') {
                return Ok(start + line_break as u64 + 1);
            }
            end = start;
        }
        Ok(0)
    }

    /// fsync the log directory, so that files created, renamed or deleted in it
    /// stay that way after a crash.
    fn fsync_dir(&self) -> Result<(), StorageError> {
        File::open(&self.config.base_dir)?.sync_all()?;
        Ok(())
    }

    /// Open the current log file to write after its last complete event
    fn open_current_file(&self) -> Result<File, StorageError> {
        let path = self.current_path.read().clone();
        let file = OpenOptions::new().create(true).append(true).open(path)?;

        let length = file.metadata()?.len();
        let mut size = self.current_size.write();
        if length > *size {
            file.set_len(*size)?;
        } else {
            *size = length;
        }

        Ok(file)
    }

    /// Test-only: enable or disable injected write failures.
    #[cfg(test)]
    pub(crate) fn set_fail_writes(&self, fail: bool) {
        self.fail_writes
            .store(fail, std::sync::atomic::Ordering::SeqCst);
    }

    /// Test-only: number of steps at which a rotation can be made to fail.
    #[cfg(test)]
    pub(crate) const ROTATION_STEPS: usize = 5;

    /// Test-only: make the next rotation fail at `step`.
    #[cfg(test)]
    pub(crate) fn fail_rotation_at(&self, step: usize) {
        self.fail_rotation_at
            .store(step, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(test)]
    fn rotation_step(&self, step: usize) -> Result<(), StorageError> {
        use std::sync::atomic::Ordering::SeqCst;
        self.fail_rotation_at
            .compare_exchange(step, 0, SeqCst, SeqCst)
            .map_or(Ok(()), |step| {
                Err(StorageError::RotationFailed(format!("injected at {step}")))
            })
    }

    /// Whether the next event belongs in a new file
    pub(crate) fn needs_rotation(&self) -> bool {
        let size = self.current_size();
        size > 0 && size >= self.config.max_file_size
    }

    /// Write an event to storage
    pub fn write_event(&self, event: &AuditEvent) -> Result<(), StorageError> {
        // Check if rotation is needed
        if self.needs_rotation() {
            self.rotate()?;
        }

        let json = serde_json::to_string(event)?;
        let line = format!("{}\n", json);

        let mut file_guard = self.current_file.write();
        let mut file = match file_guard.take() {
            Some(file) => file,
            None => self.open_current_file()?,
        };
        self.write_line(&mut file, &line)?;
        *self.current_size.write() += line.len() as u64;
        *file_guard = Some(file);

        Ok(())
    }

    fn write_line(&self, file: &mut File, line: &str) -> std::io::Result<()> {
        #[cfg(test)]
        if self.fail_writes.load(std::sync::atomic::Ordering::SeqCst) {
            file.write_all(&line.as_bytes()[..line.len() / 2])?;
            return Err(std::io::Error::other("injected write failure"));
        }

        file.write_all(line.as_bytes())?;
        if self.config.sync_writes {
            file.sync_data()?;
        }
        Ok(())
    }

    /// Rotate log files
    fn rotate(&self) -> Result<(), StorageError> {
        // The checkpoint may just have recorded which events go. That has to
        // last before they do.
        self.fsync_dir()?;

        // Finish and close current file
        let file = match self.current_file.write().take() {
            Some(file) => file,
            None => self.open_current_file()?,
        };
        file.sync_data()?;
        drop(file);
        #[cfg(test)]
        self.rotation_step(1)?;

        // Make room for the current file. After a rotation that failed half-way
        // there can be some already, and the files after it stay where they are.
        let rotated_path = |index| Self::get_rotated_log_path(&self.config.base_dir, index);
        let mut free = 1;
        while rotated_path(free).exists() {
            free += 1;
        }
        for i in (1..free).rev() {
            std::fs::rename(rotated_path(i), rotated_path(i + 1))?;
            #[cfg(test)]
            self.rotation_step(2)?;
        }
        #[cfg(test)]
        self.rotation_step(3)?;

        // Rename current file to .1
        let current_path = self.current_path.read().clone();
        std::fs::rename(&current_path, rotated_path(1))?;
        *self.current_size.write() = 0;
        #[cfg(test)]
        self.rotation_step(4)?;

        // Delete the oldest files
        let rotated = self.rotated_log_paths()?;
        let excess = rotated.len().saturating_sub(self.config.max_files);
        for path in &rotated[..excess] {
            std::fs::remove_file(path)?;
        }
        #[cfg(test)]
        self.rotation_step(5)?;

        // Open new current file
        let file = self.open_current_file()?;
        *self.current_file.write() = Some(file);
        self.fsync_dir()
    }

    /// Iterate over the events of a log file, without holding them all in memory
    pub(crate) fn iter_events(
        &self,
        path: &Path,
    ) -> Result<impl Iterator<Item = Result<AuditEvent, StorageError>>, StorageError> {
        let size = if path == *self.current_path.read() {
            self.current_size()
        } else {
            u64::MAX
        };
        let path = path.to_path_buf();
        let lines = BufReader::new(File::open(&path)?.take(size)).lines();
        Ok(lines
            .enumerate()
            .filter(|(_, line)| !line.as_ref().is_ok_and(|line| line.trim().is_empty()))
            .map(move |(index, line)| {
                serde_json::from_str(&line?).map_err(|source| StorageError::InvalidEvent {
                    path: path.clone(),
                    line: index + 1,
                    source,
                })
            }))
    }

    /// Read all events from a log file
    pub fn read_events(&self, path: &Path) -> Result<Vec<AuditEvent>, StorageError> {
        self.iter_events(path)?.collect()
    }

    /// Read all events from the current log file
    pub fn read_current_events(&self) -> Result<Vec<AuditEvent>, StorageError> {
        let path = self.current_path.read().clone();
        self.read_events(&path)
    }

    /// Read all events from all log files (current + rotated)
    pub fn read_all_events(&self) -> Result<Vec<AuditEvent>, StorageError> {
        let mut all_events = Vec::new();

        for path in self.rotated_log_paths()? {
            all_events.extend(self.read_events(&path)?);
        }

        // Read current file
        let current_events = self.read_current_events()?;
        all_events.extend(current_events);

        Ok(all_events)
    }

    /// Get the current log file path
    pub fn current_log_path(&self) -> PathBuf {
        self.current_path.read().clone()
    }

    /// Get the current log file size
    pub fn current_size(&self) -> u64 {
        *self.current_size.read()
    }

    /// Sync the events to disk that are not there yet. With `sync_writes`, all
    /// of them are.
    pub fn flush(&self) -> Result<(), StorageError> {
        if !self.config.sync_writes {
            if let Some(file) = self.current_file.read().as_ref() {
                file.sync_data()?;
            }
        }
        Ok(())
    }

    /// Force a log rotation.
    ///
    /// The log of a logger is rotated with the logger's own `rotate`, which also
    /// records the events that are dropped. Without that record, the log is
    /// refused when it is opened.
    pub fn force_rotation(&self) -> Result<(), StorageError> {
        self.rotate()
    }

    /// Path to the checkpoint file.
    fn checkpoint_path(&self) -> PathBuf {
        self.config.base_dir.join("checkpoint.json")
    }

    /// Persist a checkpoint atomically (write-temp-then-rename).
    ///
    /// The checkpoint commits to the latest sequence + Merkle root so that a
    /// later restart can detect tail truncation of the log. The write is
    /// atomic: a crash mid-write leaves the previous checkpoint intact rather
    /// than a half-written one.
    pub fn write_checkpoint(&self, checkpoint: &Checkpoint) -> Result<(), StorageError> {
        let path = self.checkpoint_path();
        let tmp = path.with_extension("json.tmp");

        let json = checkpoint.to_json()?;
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp)?;
            f.write_all(json.as_bytes())?;
            f.write_all(b"\n")?;
            f.flush()?;
            f.sync_all()?;
        }
        // If a power failure undoes this, the log is one event ahead of its
        // checkpoint, as if the process had been stopped before writing it. File
        // systems with a journal make it last when the next event is synced.
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Read the latest persisted checkpoint, if any.
    ///
    /// Returns `Ok(None)` when no checkpoint exists yet (fresh log). A present
    /// but unparseable checkpoint is surfaced as an error so the caller can
    /// fail closed rather than silently ignoring it.
    pub fn read_checkpoint(&self) -> Result<Option<Checkpoint>, StorageError> {
        let path = self.checkpoint_path();
        if !path.exists() {
            return Ok(None);
        }
        let contents = std::fs::read_to_string(&path)?;
        let line = contents.trim();
        if line.is_empty() {
            return Ok(None);
        }
        let checkpoint = Checkpoint::from_json(line)?;
        Ok(Some(checkpoint))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{EventType, OperationResult};
    use hsm_time::Timestamp;
    use tempfile::TempDir;

    fn create_test_event(seq: u64) -> AuditEvent {
        AuditEvent::builder()
            .sequence(seq)
            .event_type(EventType::Sign)
            .operation("test_op")
            .namespace("test")
            .client_id("client_1")
            .result(OperationResult::Success)
            .timestamp(Timestamp::now())
            .build()
            .unwrap()
    }

    #[test]
    fn test_storage_creation() {
        let temp_dir = TempDir::new().unwrap();
        let config = StorageConfig {
            base_dir: temp_dir.path().to_path_buf(),
            ..Default::default()
        };

        let storage = AuditStorage::new(config).unwrap();
        assert_eq!(storage.current_size(), 0);
    }

    #[test]
    fn test_write_event() {
        let temp_dir = TempDir::new().unwrap();
        let config = StorageConfig {
            base_dir: temp_dir.path().to_path_buf(),
            ..Default::default()
        };

        let storage = AuditStorage::new(config).unwrap();
        let event = create_test_event(1);

        storage.write_event(&event).unwrap();
        assert!(storage.current_size() > 0);
    }

    #[test]
    fn test_read_events() {
        let temp_dir = TempDir::new().unwrap();
        let config = StorageConfig {
            base_dir: temp_dir.path().to_path_buf(),
            ..Default::default()
        };

        let storage = AuditStorage::new(config).unwrap();

        // Write some events
        for i in 1..=5 {
            let event = create_test_event(i);
            storage.write_event(&event).unwrap();
        }

        storage.flush().unwrap();

        // Read them back
        let events = storage.read_current_events().unwrap();
        assert_eq!(events.len(), 5);
        assert_eq!(events[0].sequence, 1);
        assert_eq!(events[4].sequence, 5);
    }

    #[test]
    fn test_log_rotation() {
        let temp_dir = TempDir::new().unwrap();
        let config = StorageConfig {
            base_dir: temp_dir.path().to_path_buf(),
            max_file_size: 1024, // Small size to trigger rotation
            max_files: 3,
            sync_writes: true,
        };

        let storage = AuditStorage::new(config.clone()).unwrap();

        // Write enough events to trigger rotation
        for i in 1..=100 {
            let event = create_test_event(i);
            storage.write_event(&event).unwrap();
        }

        // Check that rotated files exist
        let rotated_path = AuditStorage::get_rotated_log_path(&config.base_dir, 1);
        assert!(rotated_path.exists());
    }

    #[test]
    fn test_read_all_events() {
        let temp_dir = TempDir::new().unwrap();
        let config = StorageConfig {
            base_dir: temp_dir.path().to_path_buf(),
            max_file_size: 10000, // Larger size to hold all events
            max_files: 10,
            sync_writes: true,
        };

        let storage = AuditStorage::new(config).unwrap();

        // Write events
        for i in 1..=50 {
            let event = create_test_event(i);
            storage.write_event(&event).unwrap();
        }

        storage.flush().unwrap();

        // Read all events
        let all_events = storage.read_all_events().unwrap();
        assert_eq!(all_events.len(), 50);

        // Check sequence order
        for (i, event) in all_events.iter().enumerate() {
            assert_eq!(event.sequence, (i + 1) as u64);
        }
    }

    #[test]
    fn test_force_rotation() {
        let temp_dir = TempDir::new().unwrap();
        let config = StorageConfig {
            base_dir: temp_dir.path().to_path_buf(),
            ..Default::default()
        };

        let storage = AuditStorage::new(config.clone()).unwrap();

        // Write some events
        for i in 1..=5 {
            let event = create_test_event(i);
            storage.write_event(&event).unwrap();
        }

        let size_before = storage.current_size();
        assert!(size_before > 0);

        // Force rotation
        storage.force_rotation().unwrap();

        let size_after = storage.current_size();
        assert_eq!(size_after, 0);

        // Check rotated file exists
        let rotated_path = AuditStorage::get_rotated_log_path(&config.base_dir, 1);
        assert!(rotated_path.exists());
    }

    #[test]
    fn test_max_files_limit() {
        let temp_dir = TempDir::new().unwrap();
        let config = StorageConfig {
            base_dir: temp_dir.path().to_path_buf(),
            max_file_size: 100,
            max_files: 3,
            sync_writes: true,
        };

        let storage = AuditStorage::new(config.clone()).unwrap();

        // Write enough to create multiple rotations
        for i in 1..=200 {
            let event = create_test_event(i);
            storage.write_event(&event).unwrap();
        }

        // Check that we don't exceed max_files
        for i in 1..=config.max_files {
            let path = AuditStorage::get_rotated_log_path(&config.base_dir, i);
            assert!(path.exists() || i > 1); // First might exist
        }

        // Check that older files are deleted
        let old_path = AuditStorage::get_rotated_log_path(&config.base_dir, config.max_files + 1);
        assert!(!old_path.exists());
    }
}

//! What a logger accepts, and refuses, when it opens a log that is already there.

use hsm_audit::{
    AsyncAuditConfig, AsyncAuditLogger, AuditConfig, AuditError, AuditEvent, AuditLogger,
    CheckpointError, EventType, StorageConfig,
};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

/// About five events fit in one file of this size.
const SMALL_FILE: u64 = 1_500;

fn storage(dir: &Path) -> StorageConfig {
    StorageConfig {
        base_dir: dir.to_path_buf(),
        ..Default::default()
    }
}

fn rotating(dir: &Path, max_files: usize) -> StorageConfig {
    StorageConfig {
        max_file_size: SMALL_FILE,
        max_files,
        ..storage(dir)
    }
}

fn open(storage: StorageConfig) -> Result<AuditLogger, AuditError> {
    AuditLogger::new(AuditConfig {
        storage,
        ..Default::default()
    })
}

fn log(logger: &AuditLogger, count: u64) {
    for _ in 0..count {
        let next = logger.current_sequence() + 1;
        let logged = logger
            .log_success(
                EventType::Sign,
                format!("op_{next}"),
                "default",
                "client_1",
                None,
            )
            .unwrap();
        assert_eq!(logged, next);
    }
}

fn write_log(storage: StorageConfig, count: u64) {
    log(&open(storage).unwrap(), count);
}

fn read_events(path: &Path) -> Vec<AuditEvent> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn write_events(path: &Path, events: &[AuditEvent]) {
    let lines: String = events
        .iter()
        .map(|event| serde_json::to_string(event).unwrap() + "\n")
        .collect();
    fs::write(path, lines).unwrap();
}

/// Give every event the hashes that match its content, as someone who edits the
/// log and knows how it is built would.
fn recompute_hashes(events: &mut [AuditEvent]) {
    let mut last_hash = "0".repeat(64);
    for event in events {
        event.prev_hash = last_hash;
        event.current_hash = event.compute_hash();
        last_hash = event.current_hash.clone();
    }
}

#[test]
fn test_changed_event_is_refused() {
    let dir = TempDir::new().unwrap();
    write_log(storage(dir.path()), 10);

    let path = dir.path().join("audit.log");
    let mut events = read_events(&path);
    events[3].client_id = "somebody_else".to_string();
    write_events(&path, &events);

    let error = open(storage(dir.path())).err().expect("log was changed");
    assert!(error.to_string().contains("sequence 4"), "{error}");
}

#[tokio::test]
async fn test_changed_event_is_refused_by_async_logger() {
    let dir = TempDir::new().unwrap();
    write_log(storage(dir.path()), 10);

    let path = dir.path().join("audit.log");
    let mut events = read_events(&path);
    events[3].client_id = "somebody_else".to_string();
    write_events(&path, &events);

    let error = AsyncAuditLogger::new(AsyncAuditConfig {
        storage: storage(dir.path()),
        ..Default::default()
    })
    .err()
    .expect("log was changed");
    assert!(error.to_string().contains("sequence 4"), "{error}");
}

/// Whose key it was must not become unclear by moving a character.
#[test]
fn test_moved_character_is_refused() {
    let dir = TempDir::new().unwrap();
    let key_id = "2f0c1d5e".to_string();
    open(storage(dir.path()))
        .unwrap()
        .log_success(EventType::Sign, "sign", "default", "client_1", Some(key_id))
        .unwrap();

    let path = dir.path().join("audit.log");
    let mut events = read_events(&path);
    events[0].client_id = "client_12".to_string();
    events[0].key_id = Some("f0c1d5e".to_string());
    write_events(&path, &events);

    assert!(open(storage(dir.path())).is_err());
}

#[test]
fn test_removed_event_is_refused() {
    let dir = TempDir::new().unwrap();
    write_log(storage(dir.path()), 10);

    let path = dir.path().join("audit.log");
    let mut events = read_events(&path);
    events.remove(3);
    write_events(&path, &events);

    assert!(open(storage(dir.path())).is_err());
}

/// The chain alone cannot notice a change after which every hash was computed
/// again. The checkpoint can, also when events follow the one it was written for.
#[test]
fn test_changed_event_with_new_hashes_is_refused() {
    for added in [0, 1] {
        let dir = TempDir::new().unwrap();
        write_log(storage(dir.path()), 10);

        let path = dir.path().join("audit.log");
        let mut events = read_events(&path);
        events[3].client_id = "somebody_else".to_string();
        for _ in 0..added {
            let mut event = events.last().unwrap().clone();
            event.sequence += 1;
            events.push(event);
        }
        recompute_hashes(&mut events);
        write_events(&path, &events);

        assert!(
            matches!(
                open(storage(dir.path())),
                Err(AuditError::Checkpoint(CheckpointError::RootMismatch {
                    sequence: 10,
                    ..
                }))
            ),
            "{added} event(s) added"
        );
    }
}

#[test]
fn test_starts_after_rotation() {
    let dir = TempDir::new().unwrap();
    let logger = open(rotating(dir.path(), 100)).unwrap();
    log(&logger, 40);
    let root = logger.get_merkle_root().unwrap();
    drop(logger);
    assert!(dir.path().join("audit.log.3").exists());

    let logger = open(rotating(dir.path(), 100)).unwrap();
    assert_eq!(logger.current_sequence(), 40);
    assert_eq!(logger.get_merkle_root().unwrap(), root);
    logger.verify_integrity().unwrap();

    log(&logger, 40);
    drop(logger);
    assert_eq!(
        open(rotating(dir.path(), 100)).unwrap().current_sequence(),
        80
    );
}

#[tokio::test]
async fn test_async_logger_starts_after_rotation() {
    let dir = TempDir::new().unwrap();
    for start in 0..3 {
        let logger = AsyncAuditLogger::new(AsyncAuditConfig {
            storage: rotating(dir.path(), 2),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(logger.current_sequence(), start * 20);
        for _ in 0..20 {
            logger
                .log_success(EventType::Sign, "sign", "default", "client_1", None)
                .await
                .unwrap();
        }
        logger.shutdown().await;
    }
}

/// Rotation keeps `max_files` files, so an old log no longer starts at its
/// first event.
#[test]
fn test_starts_after_rotation_dropped_events() {
    let dir = TempDir::new().unwrap();
    let mut total = 0;
    for _ in 0..4 {
        let logger = open(rotating(dir.path(), 2)).unwrap();
        assert_eq!(logger.current_sequence(), total);
        log(&logger, 23);
        total += 23;
    }

    let logger = open(rotating(dir.path(), 2)).unwrap();
    let kept = logger.get_all_events_from_storage().unwrap();
    assert!(kept[0].sequence > 1);
    assert_eq!(kept.last().unwrap().sequence, total);
    logger.verify_integrity().unwrap();
}

#[test]
fn test_changed_event_in_rotated_file_is_refused() {
    let dir = TempDir::new().unwrap();
    write_log(rotating(dir.path(), 100), 40);

    let path = dir.path().join("audit.log.3");
    let mut events = read_events(&path);
    events[0].operation = "something_else".to_string();
    write_events(&path, &events);

    assert!(open(rotating(dir.path(), 100)).is_err());
}

#[test]
fn test_missing_rotated_file_is_refused() {
    for (max_files, dropped_by_rotation) in [(100, false), (3, true)] {
        let dir = TempDir::new().unwrap();
        write_log(rotating(dir.path(), max_files), 40);
        let files = (1..)
            .take_while(|i| dir.path().join(format!("audit.log.{i}")).exists())
            .count();
        assert_eq!(files == 3, dropped_by_rotation);

        // The oldest file, then one in the middle.
        for missing in [files, 2] {
            let path = dir.path().join(format!("audit.log.{missing}"));
            let content = fs::read(&path).unwrap();
            fs::remove_file(&path).unwrap();
            assert!(
                open(rotating(dir.path(), max_files)).is_err(),
                "audit.log.{missing} of {files} is missing"
            );
            fs::write(&path, content).unwrap();
        }
        open(rotating(dir.path(), max_files)).unwrap();
    }
}

#[test]
fn test_missing_checkpoint_is_refused() {
    let dir = TempDir::new().unwrap();
    write_log(storage(dir.path()), 10);
    fs::remove_file(dir.path().join("checkpoint.json")).unwrap();

    assert!(open(storage(dir.path())).is_err());
}

/// An older checkpoint does not cover the events that came after it. Whoever puts
/// one back could change them.
#[test]
fn test_older_checkpoint_is_refused() {
    let dir = TempDir::new().unwrap();
    let checkpoint = dir.path().join("checkpoint.json");
    write_log(storage(dir.path()), 5);
    let older = fs::read(&checkpoint).unwrap();
    write_log(storage(dir.path()), 2);
    fs::write(&checkpoint, older).unwrap();

    assert!(open(storage(dir.path())).is_err());
}

/// The checkpoint is written after the event it covers, so the log may be ahead
/// of it when the process was stopped in between.
#[test]
fn test_event_without_its_checkpoint_is_accepted() {
    let dir = TempDir::new().unwrap();
    let checkpoint = dir.path().join("checkpoint.json");

    write_log(storage(dir.path()), 1);
    fs::remove_file(&checkpoint).unwrap();
    assert_eq!(open(storage(dir.path())).unwrap().current_sequence(), 1);

    write_log(storage(dir.path()), 1);
    let behind = fs::read(&checkpoint).unwrap();
    write_log(storage(dir.path()), 1);
    fs::write(&checkpoint, behind).unwrap();
    write_log(storage(dir.path()), 1);
    assert_eq!(open(storage(dir.path())).unwrap().current_sequence(), 4);
}

/// An event is written with its line break. Without one it was never reported
/// as logged, and the next event takes its place.
#[test]
fn test_incomplete_last_event_is_ignored() {
    let dir = TempDir::new().unwrap();
    write_log(storage(dir.path()), 5);
    let path = dir.path().join("audit.log");
    let complete = fs::read_to_string(&path).unwrap();
    let half_a_line = &complete[..complete.find("operation").unwrap()];
    fs::write(&path, format!("{complete}{half_a_line}")).unwrap();

    write_log(storage(dir.path()), 1);
    assert_eq!(open(storage(dir.path())).unwrap().current_sequence(), 6);
}

/// The hash is computed again from what the file says, so writing and reading an
/// event must not change it.
#[test]
fn test_metadata_is_the_same_after_reading() {
    let dir = TempDir::new().unwrap();
    let logger = open(storage(dir.path())).unwrap();
    let numbers: Vec<f64> = (1..1_000).map(|n| 1.0 / f64::from(n)).collect();
    let metadata = [
        serde_json::json!({ "b": [1.0, -0.0, 1e300], "a": { "ü\n": u64::MAX } }),
        serde_json::json!(numbers),
        serde_json::Value::Null,
    ];
    for metadata in metadata {
        let event = AuditEvent::builder()
            .event_type(EventType::Sign)
            .operation("sign")
            .namespace("default")
            .client_id("client_1")
            .success()
            .metadata(metadata);
        logger.log(event).unwrap();
    }
    drop(logger);

    assert_eq!(open(storage(dir.path())).unwrap().current_sequence(), 3);
}

/// A log that is refused may be evidence.
#[test]
fn test_refused_log_is_not_changed() {
    let dir = TempDir::new().unwrap();
    write_log(storage(dir.path()), 5);
    let path = dir.path().join("audit.log");
    let mut log = fs::read(&path).unwrap();
    log.truncate(log.len() - 100);
    fs::write(&path, &log).unwrap();

    assert!(open(storage(dir.path())).is_err());
    assert_eq!(fs::read(&path).unwrap(), log);
}

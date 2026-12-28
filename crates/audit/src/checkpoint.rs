//! # Signed-Root Checkpoints
//!
//! A checkpoint binds the audit log's latest sequence number to the Merkle
//! root that commits to *all* events up to that sequence. Persisting a
//! checkpoint at write time and verifying the live chain tip against the most
//! recent checkpoint closes a tail-truncation gap: a hash chain alone cannot
//! detect that the most recent `k` events were deleted, because the truncated
//! prefix is still internally consistent.
//!
//! ## Tamper-evidence model
//!
//! The checkpoint carries an integrity tag computed over `(sequence ||
//! merkle_root)`, and over the [`LogPosition`] where the log begins if rotation
//! has dropped its oldest events:
//!
//! - When a `checkpoint_key` is configured, the tag is `HMAC-SHA256(key,
//!   domain || sequence || merkle_root)`. An attacker who truncates the log
//!   but does not possess the key cannot forge a checkpoint that points at the
//!   shortened chain, so the truncation is detected. This is the production
//!   posture.
//! - When no key is configured, the tag degrades to a plain
//!   `SHA256(domain || sequence || merkle_root)`. This still detects accidental
//!   corruption and naive truncation (where the attacker forgets to rewrite the
//!   checkpoint), but it is NOT secure against an attacker who can rewrite the
//!   checkpoint file. Operators are expected to provision a key for any
//!   deployment with a meaningful threat model; the keyless mode exists only so
//!   the feature is usable in tests and single-tenant dev setups.
//!
//! Because there is no cryptographic signing key plumbed into the audit crate
//! itself, true non-repudiable signing (e.g. Ed25519 over the root) is left to
//! the caller, who can supply the HMAC key derived from the HSM master key.

use crate::merkle_tree::MerkleError;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// Domain-separation tag for checkpoint integrity computation.
const CHECKPOINT_DOMAIN: &[u8] = b"hsm-audit-checkpoint-v1";

/// Domain-separation tag for checkpoints of a log whose oldest events were dropped.
const ROTATED_CHECKPOINT_DOMAIN: &[u8] = b"hsm-audit-checkpoint-rotated-v1";

#[derive(Debug, Error)]
pub enum CheckpointError {
    #[error("checkpoint integrity tag mismatch (corrupted or forged checkpoint)")]
    IntegrityMismatch,

    #[error("the checkpoint was written without the key that protects it")]
    WithoutKey,

    #[error(
        "log tip is behind the checkpoint: checkpoint sequence {checkpoint}, live tip {live} (possible tail truncation)"
    )]
    TipBehindCheckpoint { checkpoint: u64, live: u64 },

    #[error("merkle root mismatch at sequence {sequence}: checkpoint {checkpoint}, live {live}")]
    RootMismatch {
        sequence: u64,
        checkpoint: String,
        live: String,
    },

    #[error("the latest events are not covered by a checkpoint: it was written after {checkpoint} events, and the log has {live}")]
    TipAheadOfCheckpoint { checkpoint: u64, live: u64 },

    #[error("the checkpoint does not say where the log begins: {0}")]
    InvalidLogStart(#[from] MerkleError),

    #[error("serialization error: {0}")]
    Serialization(String),
}

/// A place in the log, with what it takes to verify the events that follow
/// without the ones before.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogPosition {
    /// Sequence number of the last event before this place.
    pub sequence: u64,
    /// Hash of that event, to which the next one links (hex).
    pub hash: String,
    /// Merkle nodes that stand for the events `1..=sequence` (hex), as returned
    /// by [`MerkleTree::peaks`](crate::MerkleTree::peaks).
    pub merkle_peaks: Vec<String>,
}

/// A persisted commitment to the audit log state at a point in time.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Checkpoint {
    /// Highest sequence number committed by this checkpoint.
    pub sequence: u64,
    /// Merkle root over all event hashes `1..=sequence`.
    pub merkle_root: String,
    /// Integrity tag binding the other fields (hex).
    pub integrity_tag: String,
    /// Where the log begins, if rotation has dropped its oldest events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_start: Option<LogPosition>,
}

impl Checkpoint {
    /// Compute the integrity tag.
    ///
    /// Uses HMAC-SHA256 when `key` is `Some`, otherwise a plain SHA-256 digest
    /// of the same bytes.
    fn compute_tag(&self, key: Option<&[u8]>) -> String {
        let message = self.tagged_bytes();
        match key {
            Some(k) => {
                let mut mac =
                    HmacSha256::new_from_slice(k).expect("HMAC accepts keys of any length");
                mac.update(&message);
                hex::encode(mac.finalize().into_bytes())
            }
            None => hex::encode(Sha256::digest(&message)),
        }
    }

    /// The bytes the integrity tag covers.
    ///
    /// `DOMAIN || sequence_le_bytes || merkle_root_bytes` for a log that still
    /// has all its events. With a `log_start`, the domain is a different one and
    /// each text is preceded by its length, so that no two checkpoints share the
    /// same bytes.
    fn tagged_bytes(&self) -> Vec<u8> {
        let Some(log_start) = &self.log_start else {
            return [
                CHECKPOINT_DOMAIN,
                &self.sequence.to_le_bytes(),
                self.merkle_root.as_bytes(),
            ]
            .concat();
        };

        let mut bytes = ROTATED_CHECKPOINT_DOMAIN.to_vec();
        bytes.extend(self.sequence.to_le_bytes());
        bytes.extend(log_start.sequence.to_le_bytes());
        for text in [&self.merkle_root, &log_start.hash]
            .into_iter()
            .chain(&log_start.merkle_peaks)
        {
            bytes.extend((text.len() as u64).to_le_bytes());
            bytes.extend(text.as_bytes());
        }
        bytes
    }

    /// Create a new checkpoint, computing its integrity tag.
    pub fn new(sequence: u64, merkle_root: impl Into<String>, key: Option<&[u8]>) -> Self {
        Self::with_log_start(sequence, merkle_root, None, key)
    }

    /// Create a new checkpoint for a log that begins at `log_start`, computing
    /// its integrity tag.
    pub fn with_log_start(
        sequence: u64,
        merkle_root: impl Into<String>,
        log_start: Option<LogPosition>,
        key: Option<&[u8]>,
    ) -> Self {
        let mut checkpoint = Self {
            sequence,
            merkle_root: merkle_root.into(),
            integrity_tag: String::new(),
            log_start,
        };
        checkpoint.integrity_tag = checkpoint.compute_tag(key);
        checkpoint
    }

    /// Verify the checkpoint's own integrity tag.
    ///
    /// Uses a constant-time comparison so a corrupted/forged checkpoint cannot
    /// be distinguished by timing. Returns `Err(IntegrityMismatch)` if the tag
    /// does not match the other fields under `key`, or `Err(WithoutKey)` if it
    /// is the one that anybody can compute.
    pub fn verify_integrity(&self, key: Option<&[u8]>) -> Result<(), CheckpointError> {
        // Constant-time-ish comparison via byte-equal length check then fold.
        let has_tag = |key| {
            ct_eq(
                self.compute_tag(key).as_bytes(),
                self.integrity_tag.as_bytes(),
            )
        };
        if has_tag(key) {
            Ok(())
        } else if key.is_some() && has_tag(None) {
            Err(CheckpointError::WithoutKey)
        } else {
            Err(CheckpointError::IntegrityMismatch)
        }
    }

    /// Serialize to a JSON line for persistence.
    pub fn to_json(&self) -> Result<String, CheckpointError> {
        serde_json::to_string(self).map_err(|e| CheckpointError::Serialization(e.to_string()))
    }

    /// Parse from a JSON line.
    pub fn from_json(s: &str) -> Result<Self, CheckpointError> {
        serde_json::from_str(s).map_err(|e| CheckpointError::Serialization(e.to_string()))
    }

    /// Verify a live chain tip against this checkpoint.
    ///
    /// This is the core tail-truncation guard:
    ///
    /// 1. The checkpoint's own integrity tag must validate (rejects a
    ///    corrupted/forged checkpoint under a keyed deployment).
    /// 2. The live sequence must be `>=` the checkpoint sequence. A live tip
    ///    that is *behind* the checkpoint means events committed by the
    ///    checkpoint have been deleted — fail closed.
    /// 3. `live_root`, the live Merkle root over the events up to the
    ///    checkpoint sequence, must match the checkpoint root (rejects in-place
    ///    rewriting of the committed prefix). A live log can be ahead of its
    ///    checkpoint, so this is not always its latest root.
    pub fn verify_against_live(
        &self,
        live_sequence: u64,
        live_root: Option<&str>,
        key: Option<&[u8]>,
    ) -> Result<(), CheckpointError> {
        self.verify_integrity(key)?;

        if live_sequence < self.sequence {
            return Err(CheckpointError::TipBehindCheckpoint {
                checkpoint: self.sequence,
                live: live_sequence,
            });
        }

        if let Some(live_root) = live_root {
            if live_root != self.merkle_root {
                return Err(CheckpointError::RootMismatch {
                    sequence: self.sequence,
                    checkpoint: self.merkle_root.clone(),
                    live: live_root.to_string(),
                });
            }
        }

        Ok(())
    }
}

/// Length-checked, branch-minimized byte comparison for tag verification.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tag_roundtrip_keyed() {
        let key = b"super-secret-key";
        let cp = Checkpoint::new(42, "deadbeef", Some(key));
        assert!(cp.verify_integrity(Some(key)).is_ok());
    }

    #[test]
    fn test_tag_roundtrip_keyless() {
        let cp = Checkpoint::new(42, "deadbeef", None);
        assert!(cp.verify_integrity(None).is_ok());
    }

    #[test]
    fn test_forged_checkpoint_rejected_with_key() {
        let key = b"super-secret-key";
        let mut cp = Checkpoint::new(10, "root10", Some(key));
        // Attacker rewrites the checkpoint to point at a truncated chain but
        // cannot recompute the HMAC tag without the key.
        cp.sequence = 3;
        cp.merkle_root = "root3".to_string();
        assert!(matches!(
            cp.verify_integrity(Some(key)),
            Err(CheckpointError::IntegrityMismatch)
        ));
    }

    #[test]
    fn test_wrong_key_rejected() {
        let cp = Checkpoint::new(10, "root10", Some(b"key-a"));
        assert!(cp.verify_integrity(Some(b"key-b")).is_err());
    }

    #[test]
    fn test_checkpoint_without_key_rejected() {
        let cp = Checkpoint::new(10, "root10", None);
        assert!(matches!(
            cp.verify_integrity(Some(b"key")),
            Err(CheckpointError::WithoutKey)
        ));
    }

    #[test]
    fn test_tip_behind_checkpoint_rejected() {
        let key = b"k";
        let cp = Checkpoint::new(100, "root100", Some(key));
        // Live chain only has 90 events -> tail truncation of 10 events.
        let err = cp.verify_against_live(90, None, Some(key)).unwrap_err();
        assert!(matches!(
            err,
            CheckpointError::TipBehindCheckpoint {
                checkpoint: 100,
                live: 90
            }
        ));
    }

    #[test]
    fn test_tip_at_checkpoint_root_mismatch_rejected() {
        let key = b"k";
        let cp = Checkpoint::new(5, "honest-root", Some(key));
        // Same length but the committed prefix was rewritten in place.
        let err = cp
            .verify_against_live(5, Some("tampered-root"), Some(key))
            .unwrap_err();
        assert!(matches!(err, CheckpointError::RootMismatch { .. }));
    }

    #[test]
    fn test_tip_ahead_of_checkpoint_ok() {
        let key = b"k";
        let cp = Checkpoint::new(5, "root5", Some(key));
        // Live chain has grown past the checkpoint -> fine.
        assert!(cp.verify_against_live(8, None, Some(key)).is_ok());
    }

    fn rotated_checkpoint(key: Option<&[u8]>) -> Checkpoint {
        let log_start = LogPosition {
            sequence: 3,
            hash: "hash3".to_string(),
            merkle_peaks: vec!["peak2".to_string(), "peak1".to_string()],
        };
        Checkpoint::with_log_start(7, "root7", Some(log_start), key)
    }

    /// The checkpoint of a log that has all its events is stored in this form.
    #[test]
    fn test_encoding_of_a_complete_log_is_fixed() {
        let keyless = r#"{"sequence":42,"merkle_root":"deadbeef","integrity_tag":"fca9e18ea5f161ebbf5c9f13ce74cdb586215243323b534027f16e99511b66c3"}"#;
        let keyed = r#"{"sequence":42,"merkle_root":"deadbeef","integrity_tag":"d298b6409655a0700683432253868bd39199a781ed05fc493973a8ea811b5864"}"#;
        for (line, key) in [(keyless, None), (keyed, Some(&b"super-secret-key"[..]))] {
            let checkpoint = Checkpoint::from_json(line).unwrap();
            checkpoint.verify_integrity(key).unwrap();
            assert_eq!(
                Checkpoint::new(42, "deadbeef", key).to_json().unwrap(),
                line
            );
        }
    }

    #[test]
    fn test_log_start_is_covered_by_the_tag() {
        type Change = fn(&mut LogPosition);
        let changes: [Change; 5] = [
            |start| start.sequence = 5,
            |start| start.hash = "hash5".to_string(),
            |start| start.merkle_peaks[0] = "other".to_string(),
            |start| start.merkle_peaks = vec!["peak2peak1".to_string()],
            |start| start.merkle_peaks.clear(),
        ];
        for key in [None, Some(&b"k"[..])] {
            rotated_checkpoint(key).verify_integrity(key).unwrap();
            for change in changes {
                let mut checkpoint = rotated_checkpoint(key);
                change(checkpoint.log_start.as_mut().unwrap());
                assert!(checkpoint.verify_integrity(key).is_err());
            }
            let mut checkpoint = rotated_checkpoint(key);
            checkpoint.log_start = None;
            assert!(checkpoint.verify_integrity(key).is_err());
        }
    }

    #[test]
    fn test_json_roundtrip_with_log_start() {
        let checkpoint = rotated_checkpoint(None);
        let parsed = Checkpoint::from_json(&checkpoint.to_json().unwrap()).unwrap();
        assert_eq!(checkpoint, parsed);
        parsed.verify_integrity(None).unwrap();
    }

    #[test]
    fn test_json_roundtrip() {
        let key = b"k";
        let cp = Checkpoint::new(7, "root7", Some(key));
        let json = cp.to_json().unwrap();
        let parsed = Checkpoint::from_json(&json).unwrap();
        assert_eq!(cp, parsed);
        assert!(parsed.verify_integrity(Some(key)).is_ok());
    }
}

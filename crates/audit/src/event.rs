use hsm_time::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Precedes the fields of an event in its hash.
const HASH_DOMAIN: &[u8] = b"hsm-audit-event-v2";

/// Types of events that can be audited
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    /// Key management operations
    KeyGeneration,
    KeyImport,
    KeyExport,
    KeyDeletion,
    KeyRotation,

    /// Cryptographic operations
    Sign,
    Verify,
    Encrypt,
    Decrypt,

    /// Access control
    Authentication,
    Authorization,
    AccessDenied,

    /// System events
    SystemStartup,
    SystemShutdown,
    ConfigChange,

    /// Audit events
    AuditLogRotation,
    AuditVerification,
}

/// Result of an operation
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OperationResult {
    Success,
    Failure { reason: String },
}

/// Main audit event structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    /// UTC timestamp of when the event occurred
    pub timestamp: Timestamp,

    /// Sequence number (monotonically increasing)
    pub sequence: u64,

    /// Type of event
    pub event_type: EventType,

    /// Specific operation name
    pub operation: String,

    /// Namespace/domain of the operation
    pub namespace: String,

    /// Client identifier
    pub client_id: String,

    /// Key ID if applicable
    pub key_id: Option<String>,

    /// Result of the operation
    pub result: OperationResult,

    /// Hash of the previous event (for chain integrity)
    pub prev_hash: String,

    /// Hash of this event
    pub current_hash: String,

    /// Additional metadata
    pub metadata: Option<serde_json::Value>,
}

impl AuditEvent {
    /// Create a new audit event builder
    pub fn builder() -> AuditEventBuilder {
        AuditEventBuilder::default()
    }

    /// Compute hash of this event (excluding current_hash field)
    ///
    /// It covers a JSON array of the fields. An array shows where each of them
    /// ends, so a character cannot move from one to the next unnoticed.
    pub fn compute_hash(&self) -> String {
        let fields = (
            &self.timestamp,
            self.sequence,
            &self.event_type,
            &self.operation,
            &self.namespace,
            &self.client_id,
            &self.key_id,
            &self.result,
            &self.prev_hash,
            &self.metadata,
        );
        let fields = serde_json::to_vec(&fields).expect("an event can be written as JSON");

        let mut hasher = Sha256::new();
        hasher.update(HASH_DOMAIN);
        hasher.update(fields);
        hex::encode(hasher.finalize())
    }

    /// The hash of events that were logged without [`HASH_DOMAIN`]. It does not
    /// notice when a character moves from one field to the next.
    fn undelimited_hash(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.timestamp.to_rfc3339().as_bytes());
        hasher.update(self.sequence.to_le_bytes());
        hasher.update(
            serde_json::to_string(&self.event_type)
                .unwrap_or_default()
                .as_bytes(),
        );
        hasher.update(self.operation.as_bytes());
        hasher.update(self.namespace.as_bytes());
        hasher.update(self.client_id.as_bytes());

        if let Some(key_id) = &self.key_id {
            hasher.update(key_id.as_bytes());
        }

        hasher.update(
            serde_json::to_string(&self.result)
                .unwrap_or_default()
                .as_bytes(),
        );
        hasher.update(self.prev_hash.as_bytes());

        if let Some(metadata) = &self.metadata {
            hasher.update(
                serde_json::to_string(metadata)
                    .unwrap_or_default()
                    .as_bytes(),
            );
        }

        hex::encode(hasher.finalize())
    }

    /// Verify that the current_hash matches the contents of the event
    ///
    /// For events in older logs, this can be another hash than the one from
    /// [`compute_hash`](Self::compute_hash).
    pub fn verify_hash(&self) -> bool {
        self.current_hash == self.compute_hash() || self.current_hash == self.undelimited_hash()
    }
}

/// Builder for AuditEvent
#[derive(Debug, Default, Clone)]
pub struct AuditEventBuilder {
    timestamp: Option<Timestamp>,
    sequence: Option<u64>,
    event_type: Option<EventType>,
    operation: Option<String>,
    namespace: Option<String>,
    client_id: Option<String>,
    key_id: Option<String>,
    result: Option<OperationResult>,
    prev_hash: Option<String>,
    metadata: Option<serde_json::Value>,
}

impl AuditEventBuilder {
    pub fn timestamp(mut self, timestamp: Timestamp) -> Self {
        self.timestamp = Some(timestamp);
        self
    }

    pub fn sequence(mut self, sequence: u64) -> Self {
        self.sequence = Some(sequence);
        self
    }

    pub fn event_type(mut self, event_type: EventType) -> Self {
        self.event_type = Some(event_type);
        self
    }

    pub fn operation(mut self, operation: impl Into<String>) -> Self {
        self.operation = Some(operation.into());
        self
    }

    pub fn namespace(mut self, namespace: impl Into<String>) -> Self {
        self.namespace = Some(namespace.into());
        self
    }

    pub fn client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    pub fn key_id(mut self, key_id: impl Into<String>) -> Self {
        self.key_id = Some(key_id.into());
        self
    }

    pub fn result(mut self, result: OperationResult) -> Self {
        self.result = Some(result);
        self
    }

    pub fn prev_hash(mut self, prev_hash: impl Into<String>) -> Self {
        self.prev_hash = Some(prev_hash.into());
        self
    }

    pub fn metadata(mut self, metadata: serde_json::Value) -> Self {
        self.metadata = Some(metadata);
        self
    }

    pub fn success(mut self) -> Self {
        self.result = Some(OperationResult::Success);
        self
    }

    pub fn failure(mut self, reason: impl Into<String>) -> Self {
        self.result = Some(OperationResult::Failure {
            reason: reason.into(),
        });
        self
    }

    pub fn build(self) -> Result<AuditEvent, &'static str> {
        let timestamp = self.timestamp.unwrap_or_else(Timestamp::now);
        let sequence = self.sequence.ok_or("sequence is required")?;
        let event_type = self.event_type.ok_or("event_type is required")?;
        let operation = self.operation.ok_or("operation is required")?;
        let namespace = self.namespace.ok_or("namespace is required")?;
        let client_id = self.client_id.ok_or("client_id is required")?;
        let result = self.result.ok_or("result is required")?;
        let prev_hash = self.prev_hash.unwrap_or_else(|| "0".repeat(64));

        let mut event = AuditEvent {
            timestamp,
            sequence,
            event_type,
            operation,
            namespace,
            client_id,
            key_id: self.key_id,
            result,
            prev_hash,
            current_hash: String::new(), // Will be computed
            metadata: self.metadata,
        };

        event.current_hash = event.compute_hash();

        Ok(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_event_creation() {
        let event = AuditEvent::builder()
            .sequence(1)
            .event_type(EventType::KeyGeneration)
            .operation("generate_rsa_key")
            .namespace("default")
            .client_id("client_123")
            .key_id("key_456")
            .success()
            .build()
            .unwrap();

        assert_eq!(event.sequence, 1);
        assert_eq!(event.event_type, EventType::KeyGeneration);
        assert_eq!(event.operation, "generate_rsa_key");
        assert_eq!(event.result, OperationResult::Success);
    }

    #[test]
    fn test_hash_computation() {
        let event = AuditEvent::builder()
            .sequence(1)
            .event_type(EventType::Sign)
            .operation("sign_data")
            .namespace("default")
            .client_id("client_123")
            .success()
            .build()
            .unwrap();

        assert!(event.verify_hash());
        assert_eq!(event.current_hash.len(), 64); // SHA256 hex = 64 chars
    }

    /// A logged event keeps verifying only while its encoding stays as it is.
    #[test]
    fn test_logged_event_encoding_is_fixed() {
        let hash = "bed96261abfcaa60f8f38a49c435682f5c3b5ebbe74f818e522d2e98792f664a";
        let undelimited_hash = "71cf175d8a4092cc578c074eb7fe1758a8168acacdbe2aa7abeddc595a669b36";
        for current_hash in [hash, undelimited_hash] {
            let line = [
                r#"{"timestamp":"2026-01-15T10:30:45.120Z","sequence":7,"event_type":"sign","#,
                r#""operation":"sign_data","namespace":"production","client_id":"client-1","#,
                r#""key_id":"key-1","result":{"failure":{"reason":"denied"}},"#,
                r#""prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","#,
                r#""current_hash":""#,
                current_hash,
                r#"","metadata":{"attempt":2}}"#,
            ]
            .concat();

            let event: AuditEvent = serde_json::from_str(&line).unwrap();

            assert!(event.verify_hash());
            assert_eq!(event.compute_hash(), hash);
            assert_eq!(serde_json::to_string(&event).unwrap(), line);
        }
    }

    /// The same characters in other fields are another event.
    #[test]
    fn test_hash_covers_where_fields_end() {
        let event = AuditEvent::builder()
            .sequence(1)
            .event_type(EventType::Sign)
            .operation("sign")
            .namespace("default")
            .client_id("client_1")
            .key_id("2f")
            .success()
            .build()
            .unwrap();
        assert!(event.verify_hash());

        type Change = fn(&mut AuditEvent);
        let changes: [Change; 5] = [
            |event| {
                event.client_id = "client_12".to_string();
                event.key_id = Some("f".to_string());
            },
            |event| {
                event.client_id = "client_12f".to_string();
                event.key_id = None;
            },
            |event| {
                event.client_id = "client_12f".to_string();
                event.key_id = Some(String::new());
            },
            |event| {
                event.namespace = String::new();
                event.client_id = "defaultclient_1".to_string();
            },
            |event| {
                event.operation = "signdef".to_string();
                event.namespace = "ault".to_string();
            },
        ];
        for change in changes {
            let mut changed = event.clone();
            change(&mut changed);
            assert!(!changed.verify_hash(), "{changed:?}");
        }
    }

    #[test]
    fn test_hash_chain() {
        let event1 = AuditEvent::builder()
            .sequence(1)
            .event_type(EventType::KeyGeneration)
            .operation("generate_key")
            .namespace("default")
            .client_id("client_1")
            .success()
            .build()
            .unwrap();

        let event2 = AuditEvent::builder()
            .sequence(2)
            .event_type(EventType::Sign)
            .operation("sign_data")
            .namespace("default")
            .client_id("client_1")
            .prev_hash(&event1.current_hash)
            .success()
            .build()
            .unwrap();

        assert_eq!(event2.prev_hash, event1.current_hash);
        assert_ne!(event1.current_hash, event2.current_hash);
    }

    #[test]
    fn test_serialization() {
        let event = AuditEvent::builder()
            .sequence(1)
            .event_type(EventType::Encrypt)
            .operation("encrypt_data")
            .namespace("default")
            .client_id("client_123")
            .success()
            .build()
            .unwrap();

        let json = serde_json::to_string(&event).unwrap();
        let deserialized: AuditEvent = serde_json::from_str(&json).unwrap();

        assert_eq!(event.sequence, deserialized.sequence);
        assert_eq!(event.current_hash, deserialized.current_hash);
    }
}

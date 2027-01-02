//! REST API Request and Response Types
//!
//! JSON-serializable types for REST API endpoints.

use serde::{Deserialize, Serialize};

// ============================================================================
// Key Management Types
// ============================================================================

/// Supported key algorithms
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KeyAlgorithm {
    /// Ed25519 (recommended for signatures)
    Ed25519,
    /// ECDSA with P-256 curve
    EcdsaP256,
    /// ECDSA with P-384 curve
    EcdsaP384,
    /// RSA (legacy, not recommended for new keys)
    Rsa2048,
    Rsa3072,
    Rsa4096,
    /// AES for symmetric encryption
    Aes128,
    Aes256,
}

/// Key purpose/usage
///
/// Signing is refused with 403 unless the purpose is `Sign` or `General`. Verification accepts every
/// key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KeyPurpose {
    /// Signing and verification
    Sign,
    /// Encryption and decryption
    Encrypt,
    /// Both signing and encryption
    General,
}

/// Request to generate a new key
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenerateKeyRequest {
    /// Not supported: the server gives each new key its ID, and refuses a request that names one
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,

    /// Key algorithm
    pub algorithm: KeyAlgorithm,

    /// Key purpose
    pub purpose: KeyPurpose,

    /// Namespace for the key (default: the client's own namespace)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,

    /// Not supported: the server refuses a request with labels
    #[serde(default)]
    pub labels: std::collections::HashMap<String, String>,
}

/// Response after generating a key
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenerateKeyResponse {
    /// Generated key ID
    pub key_id: String,

    /// Key algorithm
    pub algorithm: KeyAlgorithm,

    /// Key purpose
    pub purpose: KeyPurpose,

    /// Public key (base64-encoded, for asymmetric keys)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,

    /// Creation timestamp (RFC 3339)
    pub created_at: String,
}

/// Key metadata response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyMetadataResponse {
    /// Key ID
    pub key_id: String,

    /// Key algorithm
    pub algorithm: KeyAlgorithm,

    /// Key purpose
    pub purpose: KeyPurpose,

    /// Namespace
    pub namespace: String,

    /// Public key (base64-encoded, for asymmetric keys)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,

    /// Creation timestamp
    pub created_at: String,

    /// Last used timestamp
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used: Option<String>,

    /// Key labels
    pub labels: std::collections::HashMap<String, String>,

    /// Whether the key is active
    pub active: bool,
}

/// Key state, as a filter for the list of keys
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KeyStateFilter {
    Active,
    /// The old key after a rotation
    Inactive,
    Compromised,
    Destroyed,
}

/// List keys response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListKeysResponse {
    /// List of keys
    pub keys: Vec<KeyMetadataResponse>,

    /// How many keys match, on all pages together
    pub total: u64,

    /// What the request for the next page sends as `cursor`; absent on the last page
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

// ============================================================================
// Cryptographic Operation Types
// ============================================================================

/// Request to sign data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignRequest {
    /// Data to sign (base64-encoded)
    pub data: String,

    /// Hash in the signature, for example `SHA-256`. Each kind of key has its own, and the server
    /// refuses a request that names another one
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash_algorithm: Option<String>,
}

/// Sign response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignResponse {
    /// Signature (base64-encoded)
    pub signature: String,

    /// Algorithm used
    pub algorithm: String,
}

/// Request to verify a signature
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyRequest {
    /// Original data (base64-encoded)
    pub data: String,

    /// Signature to verify (base64-encoded)
    pub signature: String,
}

/// Verify response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyResponse {
    /// Whether the signature is valid
    pub valid: bool,
}

/// Request to encrypt data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptRequest {
    /// Plaintext data (base64-encoded)
    pub plaintext: String,

    /// Optional additional authenticated data (base64-encoded)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aad: Option<String>,
}

/// Encrypt response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptResponse {
    /// Ciphertext (base64-encoded)
    pub ciphertext: String,

    /// Nonce/IV (base64-encoded)
    pub nonce: String,

    /// Authentication tag (base64-encoded, for AEAD)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

/// Request to decrypt data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecryptRequest {
    /// Ciphertext (base64-encoded)
    pub ciphertext: String,

    /// Nonce/IV (base64-encoded)
    pub nonce: String,

    /// Authentication tag (base64-encoded, for AEAD)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,

    /// Optional additional authenticated data (base64-encoded)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aad: Option<String>,
}

/// Decrypt response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecryptResponse {
    /// Decrypted plaintext (base64-encoded)
    pub plaintext: String,
}

// ============================================================================
// Audit Types
// ============================================================================

/// Audit log entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Entry ID
    pub id: String,

    /// Timestamp (RFC 3339)
    pub timestamp: String,

    /// Event type
    pub event_type: String,

    /// Actor (client identity)
    pub actor: String,

    /// Resource (key ID, namespace, etc.)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,

    /// Action performed
    pub action: String,

    /// Result (success/failure)
    pub result: String,

    /// Additional details (sanitized)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

/// Audit log response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogResponse {
    /// Audit entries
    pub entries: Vec<AuditEntry>,

    /// How many entries match, on all pages
    pub total: u64,

    /// Cursor of the next page. The last page has none
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

// ============================================================================
// Authentication Types
// ============================================================================

/// Development login request (for testing only)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevLoginRequest {
    /// Username (for role assignment)
    pub username: String,

    /// Password (for dev mode, use "dev")
    pub password: String,
}

/// Login response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginResponse {
    /// Session token (format: session_id:token)
    pub token: String,

    /// User identity
    pub user: UserInfo,

    /// Token expiration (RFC 3339)
    pub expires_at: String,

    /// Seconds until then. Use this to sign in again in time, because the clock of the
    /// client can differ from the clock of the server.
    pub expires_in: u64,
}

/// User information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    /// Username/common name
    pub username: String,

    /// Roles
    pub roles: Vec<String>,

    /// Namespace
    pub namespace: String,
}

/// Current user response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeResponse {
    /// User identity
    pub user: UserInfo,

    /// Session ID
    pub session_id: String,

    /// Session created at
    pub created_at: String,
}

// ============================================================================
// Health Check Types
// ============================================================================

/// Health check response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    /// Service status
    pub status: String,

    /// Service version
    pub version: String,

    /// Uptime in seconds
    pub uptime_seconds: u64,
}

/// Readiness check response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadyResponse {
    /// Whether the service is ready
    pub ready: bool,

    /// Component status
    pub components: std::collections::HashMap<String, ComponentStatus>,
}

/// Component status for readiness check
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentStatus {
    /// Component status (healthy, degraded, unhealthy)
    pub status: String,

    /// Optional message
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

// ============================================================================
// Namespace management
// ============================================================================

/// A namespace as returned by the `/namespaces` endpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceResponse {
    /// Namespace name.
    pub name: String,
    /// Creation timestamp (RFC 3339), empty if unknown.
    pub created_at: String,
    /// Number of keys currently in the namespace.
    pub key_count: usize,
    /// Attached policy ids (policy attachment is not yet wired; always empty).
    pub policies: Vec<String>,
}

/// Request body for creating a namespace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateNamespaceRequest {
    /// Namespace name.
    pub name: String,
}

// ============================================================================
// Webhook management
// ============================================================================

/// A webhook registration as returned by the `/webhooks` endpoints.
///
/// The signing secret is never returned; `secret_hash` is a SHA-256 digest of it
/// so a client can confirm which secret is configured without exposing it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookResponse {
    /// Webhook id.
    pub id: String,
    /// Delivery URL.
    pub url: String,
    /// Subscribed event types (empty = all events).
    pub events: Vec<String>,
    /// "active" when enabled, "inactive" otherwise.
    pub status: String,
    /// SHA-256 hex digest of the signing secret (never the secret itself).
    pub secret_hash: String,
    /// Creation timestamp (RFC 3339).
    pub created_at: String,
    /// Last delivery attempt timestamp (RFC 3339), if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_triggered: Option<String>,
    /// Number of failed deliveries.
    pub failure_count: u64,
}

/// Request body for creating or updating a webhook.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookCreateRequest {
    /// Delivery URL.
    pub url: String,
    /// Event types to subscribe to (empty = all events).
    #[serde(default)]
    pub events: Vec<String>,
    /// HMAC signing secret. Required on create; optional on update.
    #[serde(default)]
    pub secret: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_key_request_serialization() {
        let request = GenerateKeyRequest {
            key_id: Some("test-key".to_string()),
            algorithm: KeyAlgorithm::Ed25519,
            purpose: KeyPurpose::Sign,
            namespace: None,
            labels: std::collections::HashMap::new(),
        };

        let json = serde_json::to_string(&request).expect("serialization should succeed");
        assert!(json.contains("ED25519"));
    }

    #[test]
    fn test_sign_request_deserialization() {
        let json = r#"{"data": "SGVsbG8gV29ybGQ="}"#;
        let request: SignRequest =
            serde_json::from_str(json).expect("deserialization should succeed");
        assert_eq!(request.data, "SGVsbG8gV29ybGQ=");
    }
}

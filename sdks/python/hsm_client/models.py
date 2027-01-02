"""
HSM Client Models

Pydantic models for request and response types.
"""

from enum import Enum
from typing import Annotated, Any

from pydantic import AwareDatetime, BaseModel, Field, FilePath, model_validator

# ============================================================================
# Key Management Types
# ============================================================================


class KeyAlgorithm(str, Enum):
    """Supported key algorithms."""

    ED25519 = "ED25519"
    ECDSA_P256 = "ECDSA_P256"
    ECDSA_P384 = "ECDSA_P384"
    RSA2048 = "RSA2048"
    RSA3072 = "RSA3072"
    RSA4096 = "RSA4096"
    AES128 = "AES128"
    AES256 = "AES256"


class KeyPurpose(str, Enum):
    """Key purpose/usage."""

    SIGN = "SIGN"
    ENCRYPT = "ENCRYPT"
    GENERAL = "GENERAL"


class KeyState(str, Enum):
    """Key state."""

    ACTIVE = "ACTIVE"
    INACTIVE = "INACTIVE"  # the old key after a rotation
    COMPROMISED = "COMPROMISED"
    DESTROYED = "DESTROYED"


class GenerateKeyRequest(BaseModel):
    """Request to generate a new key."""

    key_id: str | None = Field(
        default=None,
        description="Not supported: the server gives each new key its ID, and refuses this field",
    )
    algorithm: KeyAlgorithm = Field(..., description="Key algorithm")
    purpose: KeyPurpose = Field(default=KeyPurpose.GENERAL, description="Key purpose")
    namespace: str | None = Field(
        default=None, description="Namespace for the key (default: the client's own namespace)"
    )
    labels: dict[str, str] = Field(
        default_factory=dict, description="Not supported: the server refuses a request with labels"
    )


class GenerateKeyResponse(BaseModel):
    """Response after generating a key."""

    key_id: str = Field(..., description="Generated key ID")
    algorithm: KeyAlgorithm = Field(..., description="Key algorithm")
    purpose: KeyPurpose = Field(..., description="Key purpose")
    public_key: str | None = Field(default=None, description="Public key (base64)")
    created_at: str = Field(..., description="Creation timestamp")


class KeyMetadata(BaseModel):
    """Key metadata."""

    key_id: str = Field(..., description="Key ID")
    algorithm: KeyAlgorithm = Field(..., description="Key algorithm")
    purpose: KeyPurpose = Field(..., description="Key purpose")
    namespace: str = Field(..., description="Namespace")
    public_key: str | None = Field(default=None, description="Public key (base64)")
    created_at: str = Field(..., description="Creation timestamp")
    last_used: str | None = Field(default=None, description="Last used timestamp")
    labels: dict[str, str] = Field(default_factory=dict, description="Key labels")
    active: bool = Field(default=True, description="Whether the key is active")


class ListKeysResponse(BaseModel):
    """List keys response."""

    keys: list[KeyMetadata] = Field(..., description="List of keys")
    total: int = Field(..., description="How many keys match, on all pages together")
    next_cursor: str | None = Field(default=None, description="Next page cursor")


class ListKeysOptions(BaseModel):
    """List keys options. Without a filter, all keys match."""

    namespace: str | None = None
    limit: int | None = Field(default=None, description="Maximum number of keys per page")
    cursor: str | None = Field(default=None, description="The next_cursor of the page before")
    state: KeyState | None = Field(default=None, description="Only keys in this state")


# ============================================================================
# Cryptographic Operation Types
# ============================================================================


class SignRequest(BaseModel):
    """Request to sign data."""

    data: str = Field(..., description="Data to sign (base64)")
    hash_algorithm: str | None = Field(
        default=None,
        description="Not needed: each kind of key has its own hash, and the server refuses others",
    )


class SignResponse(BaseModel):
    """Sign response."""

    signature: str = Field(..., description="Signature (base64)")
    algorithm: str = Field(..., description="Algorithm used")


class VerifyRequest(BaseModel):
    """Request to verify a signature."""

    data: str = Field(..., description="Original data (base64)")
    signature: str = Field(..., description="Signature to verify (base64)")


class VerifyResponse(BaseModel):
    """Verify response."""

    valid: bool = Field(..., description="Whether the signature is valid")


class EncryptRequest(BaseModel):
    """Request to encrypt data."""

    plaintext: str = Field(..., description="Plaintext data (base64)")
    aad: str | None = Field(default=None, description="Additional authenticated data")


class EncryptResponse(BaseModel):
    """Encrypt response."""

    ciphertext: str = Field(..., description="Ciphertext (base64)")
    nonce: str = Field(..., description="Nonce (base64)")
    tag: str | None = Field(default=None, description="Authentication tag (base64)")


class DecryptRequest(BaseModel):
    """Request to decrypt data."""

    ciphertext: str = Field(..., description="Ciphertext (base64)")
    nonce: str = Field(..., description="Nonce (base64)")
    tag: str | None = Field(default=None, description="Authentication tag (base64)")
    aad: str | None = Field(default=None, description="Additional authenticated data")


class DecryptResponse(BaseModel):
    """Decrypt response."""

    plaintext: str = Field(..., description="Decrypted plaintext (base64)")


# ============================================================================
# Batch Operation Types
# ============================================================================

# Each batch entry is either the success model or a per-item error object. The union must be
# evaluated left-to-right: under pydantic's default "smart" mode a plain ``dict`` member always
# wins against a model member, so the success model would never be constructed.


class BatchSignItem(BaseModel):
    """Single item in batch sign request."""

    key_id: str
    data: str
    hash_algorithm: str | None = None


class BatchSignRequest(BaseModel):
    """Batch sign request."""

    requests: list[BatchSignItem]


class BatchSignResponse(BaseModel):
    """Batch sign response."""

    results: list[Annotated[SignResponse | dict[str, Any], Field(union_mode="left_to_right")]]


class BatchVerifyItem(BaseModel):
    """Single item in batch verify request."""

    key_id: str
    data: str
    signature: str


class BatchVerifyRequest(BaseModel):
    """Batch verify request."""

    requests: list[BatchVerifyItem]


class BatchVerifyResponse(BaseModel):
    """Batch verify response."""

    results: list[Annotated[VerifyResponse | dict[str, Any], Field(union_mode="left_to_right")]]


class BatchEncryptItem(BaseModel):
    """Single item in batch encrypt request."""

    key_id: str
    plaintext: str
    aad: str | None = None


class BatchEncryptRequest(BaseModel):
    """Batch encrypt request."""

    requests: list[BatchEncryptItem]


class BatchEncryptResponse(BaseModel):
    """Batch encrypt response."""

    results: list[Annotated[EncryptResponse | dict[str, Any], Field(union_mode="left_to_right")]]


class BatchDecryptItem(BaseModel):
    """Single item in batch decrypt request."""

    key_id: str
    ciphertext: str
    nonce: str
    tag: str | None = None
    aad: str | None = None


class BatchDecryptRequest(BaseModel):
    """Batch decrypt request."""

    requests: list[BatchDecryptItem]


class BatchDecryptResponse(BaseModel):
    """Batch decrypt response."""

    results: list[Annotated[DecryptResponse | dict[str, Any], Field(union_mode="left_to_right")]]


# ============================================================================
# Audit Types
# ============================================================================


class AuditEntry(BaseModel):
    """Audit log entry."""

    id: str = Field(..., description="Entry ID")
    timestamp: str = Field(..., description="Timestamp")
    event_type: str = Field(..., description="Event type")
    actor: str = Field(..., description="Actor")
    resource: str | None = Field(default=None, description="Resource")
    action: str = Field(..., description="Action")
    result: str = Field(..., description="Result")
    details: str | None = Field(default=None, description="Details")


class AuditLogResponse(BaseModel):
    """Audit log response."""

    entries: list[AuditEntry] = Field(..., description="Audit entries")
    total: int = Field(..., description="Total count")
    next_cursor: str | None = Field(default=None, description="Next page cursor")


class AuditLogOptions(BaseModel):
    """Audit log query options. Without a filter, all entries match."""

    namespace: str | None = None
    start_time: str | AwareDatetime | None = Field(
        default=None, description="Only entries from this time on (RFC 3339 if it is a string)"
    )
    end_time: str | AwareDatetime | None = Field(
        default=None, description="Only entries up to this time (RFC 3339 if it is a string)"
    )
    user_id: str | None = Field(default=None, description="Only entries with this actor")
    operation: str | None = Field(default=None, description="Only entries with this action")
    limit: int | None = Field(default=None, description="Maximum number of entries per page")
    cursor: str | None = Field(default=None, description="The next_cursor of the page before")


# ============================================================================
# Health Types
# ============================================================================


class HealthResponse(BaseModel):
    """Health check response."""

    status: str = Field(..., description="Service status")
    version: str = Field(..., description="Service version")
    uptime_seconds: int = Field(..., description="Uptime in seconds")


class ComponentStatus(BaseModel):
    """Component status for readiness check."""

    status: str = Field(..., description="Component status")
    message: str | None = Field(default=None, description="Optional message")


class ReadyResponse(BaseModel):
    """Readiness check response."""

    ready: bool = Field(..., description="Whether the service is ready")
    components: dict[str, ComponentStatus] = Field(..., description="Component status")


# ============================================================================
# Configuration Types
# ============================================================================


class RetryConfig(BaseModel):
    """Retry configuration."""

    max_retries: int = Field(default=3, description="Maximum number of retries")
    base_delay: float = Field(default=0.1, description="Base delay in seconds")
    max_delay: float = Field(default=5.0, description="Maximum delay in seconds")
    jitter: float = Field(default=0.1, description="Jitter factor")
    retry_on_status: list[int] = Field(
        default_factory=lambda: [429, 502, 503, 504],
        description="Status codes to retry on",
    )


class SessionScope(BaseModel):
    """Session scope for limiting session capabilities."""

    allowed_operations: list[str] | None = None
    allowed_keys: list[str] | None = None
    max_operations: int | None = None
    rate_limit: int | None = None


class HsmClientConfig(BaseModel):
    """HSM Client configuration.

    With a client certificate, the client signs in by itself.
    """

    base_url: str = Field(..., description="Base URL of the HSM server")
    session_id: str | None = Field(default=None, description="Session ID")
    session_token: str | None = Field(default=None, description="Session token")
    client_cert: FilePath | None = Field(default=None, description="Client certificate (PEM file)")
    client_key: FilePath | None = Field(
        default=None,
        description="Private key of the certificate (PEM file), unless it is in the same file",
    )
    ca_cert: FilePath | None = Field(
        default=None,
        description="Authorities that may issue the server's certificate (PEM file). "
        "Default: the authorities that httpx trusts",
    )
    timeout: float = Field(default=30.0, description="Request timeout in seconds")
    headers: dict[str, str] = Field(default_factory=dict, description="Custom headers")
    retry: RetryConfig | None = None

    @model_validator(mode="after")
    def _check_certificates(self) -> "HsmClientConfig":
        if self.client_key and not self.client_cert:
            raise ValueError("client_key needs client_cert")
        uses_tls = self.base_url.lower().startswith("https://")
        if (self.client_cert or self.ca_cert) and not uses_tls:
            raise ValueError("client_cert and ca_cert need a base_url with https://")
        return self

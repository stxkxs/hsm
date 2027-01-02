# Hardware Security Module (HSM) Specification

## Executive Summary

Build a production-grade, software-based HSM in Rust that runs as a secure service in Kubernetes (EKS). The HSM will provide multi-purpose cryptographic operations with enterprise-grade security, multi-tenancy, comprehensive audit logging, and high performance.

## What the Server Does Today

The requirements, the development plan and the success criteria in this document are goals. This table shows what the server `hsm-server` does today, and what is only in a library, for programs of your own:

| Area | In the server | Only in a library | Doesn't exist |
|---|---|---|---|
| **Interfaces** | REST API and web console on port 8443, metrics and health on port 9090 | gRPC (`grpc-api`), KMIP (`kmip-server`), PKCS#11 with keys of its own (`pkcs11-bridge`) | None |
| **Settings** | Options and environment variables | Configuration files (`config`) | None |
| **Signatures** | Ed25519, ECDSA P-256 and P-384, RSA 2048, 3072 and 4096 with PKCS#1 v1.5 | RSA-PSS, secp256k1, BLS12-381 (`crypto-engine`) | ECDSA P-521, Ed448 |
| **Encryption and hashing** | None | AES-GCM, AES-CBC, hashes, HKDF, PBKDF2, Argon2 (`crypto-engine`) | AES-CTR |
| **Keys** | Create, look up, list, rotate and delete | Import, expiry, limits on use, all states (`key-manager`) | Export over an API |
| **Access** | Client certificates, sessions, four roles, separate namespaces, fixed rate limits | Access lists per key and OpenID Connect (`auth`), WASM policies (`wasm-policy`) | Quotas and allowed algorithms per namespace |
| **Storage** | Encrypted files with a journal, or memory only | A master key file, encrypted with another key (`storage`) | None |
| **Recovery** | Master key from Shamir shares | Encrypted backups with a password (`backup`) | Return to a point in time |
| **Audit log** | Hash chain, Merkle tree, rotation | Experiments with zero-knowledge proofs (`zk-proofs`) | Forwarding to other systems |
| **Metrics** | Operations, errors, durations, keys, sessions | None | TLS handshakes, connections, size of the storage |
| **Webhooks** | Registration and signed test requests | Delivery of real events (`webhooks`) | None |
| **Blockchains** | None | Keys, addresses and signatures (`blockchain`), slashing protection (`validator`) | None |
| **Clusters** | None. Each data folder has one server | Parts without communication between nodes (`cluster`) | Copies of the keys on other nodes, failover |

[README.md](../../README.md) explains how to run the server, [docs/authentication.md](../authentication.md) how clients sign in, and [docs/sdks.md](../sdks.md) what the SDKs offer.

## Requirements

### Functional Requirements

#### Cryptographic Operations
- **Asymmetric Algorithms**
  - RSA: 2048, 3072, 4096-bit (PKCS#1 v1.5 and PSS padding)
  - ECDSA: P-256, P-384, P-521 (NIST curves)
  - Ed25519/Ed448 (EdDSA)
- **Symmetric Algorithms**
  - AES: 128, 256-bit (GCM, CBC, CTR modes)
- **Hashing**
  - SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-512
- **Key Derivation**
  - HKDF, PBKDF2, Argon2

#### Key Management
- Key generation with cryptographically secure randomness
- Key import (wrapped and unwrapped)
- Key export (encrypted only, never plaintext)
- Key rotation with version tracking
- Key deletion (overwrites the stored key, then removes it)
- Key lifecycle states: pending, active, deactivated, compromised, destroyed
- Key attributes: usage policy, expiration, owner namespace

#### Authentication & Authorization
- mTLS for client authentication
- Namespace-based multi-tenancy isolation
- Role-Based Access Control (RBAC):
  - `admin`: Full control within namespace
  - `operator`: Create/use keys, cannot delete
  - `user`: Use existing keys only
  - `auditor`: Read-only access to logs and metadata
- Per-key access control lists (ACLs)

#### Storage & Persistence
- Encrypted key storage on persistent volume
- Master key encryption using envelope encryption
- Storage format: encrypted protobuf or custom binary format
- Atomic write operations with journaling
- Automatic corruption detection via checksums

#### Backup & Recovery
- Encrypted key export to external storage
- Master key escrow/split (Shamir's Secret Sharing)
- Disaster recovery procedures
- Point-in-time recovery support

#### Audit & Compliance
- Comprehensive audit logging:
  - Every cryptographic operation
  - All administrative actions
  - Authentication attempts (success/failure)
  - Key lifecycle events
- Tamper-evident logs using Merkle tree or hash chain
- Structured logging (JSON) for easy parsing
- Log retention policies

#### Monitoring & Observability
- Prometheus metrics:
  - Operation counters (by type, namespace, status)
  - Latency histograms (p50, p95, p99)
  - Key count gauges (by type, namespace, state)
  - Error rates
  - TLS handshake metrics
- Health check endpoints
- Liveness and readiness probes

### Non-Functional Requirements

#### Security
- Keys never exposed in plaintext outside secure boundary
- Sensitive data kept out of logs and wiped from memory (`secrecy` and `zeroize` crates)
- Constant-time operations where possible
- Side-channel attack mitigation
- Regular security dependency updates
- FIPS 140-2 considerations (document deviations)

#### Performance
- Target: 1000+ signing operations/second (Ed25519)
- Target: 500+ RSA-2048 operations/second
- Concurrent request handling (tokio async runtime)
- Connection pooling and keep-alive
- Batch operation support

#### Reliability
- 99.9% availability target
- Graceful degradation
- Circuit breaker for external dependencies
- Automatic recovery from transient failures
- No single point of failure (when clustered)

#### Scalability
- Horizontal scaling via StatefulSet
- Support 10,000+ keys per instance
- Support 100+ concurrent connections
- Namespace isolation for multi-tenancy

## Architecture

### System Components

```
┌───────────────────────────── hsm-server ─────────────────────────────┐
│  REST API and web console (8443)    │    Metrics and health (9090)   │
├──────────────────────────────────────────────────────────────────────┤
│  Client certificates  │  Sessions  │  Roles  │  Rate limits          │
├──────────────────────────────────────────────────────────────────────┤
│  Key manager          │  Crypto engine      │  Audit log             │
│  - Generation         │  - RSA, ECDSA       │  - Hash chain          │
│  - Rotation           │  - Ed25519          │  - Merkle tree         │
├──────────────────────────────────────────────────────────────────────┤
│  Encrypted storage    │  Master key from Shamir shares               │
└──────────────────────────────────────────────────────────────────────┘
┌──────────────── Libraries that the server doesn't use ───────────────┐
│  APIs           gRPC, KMIP, PKCS#11                                  │
│  Access         OpenID Connect, one-time passwords, WASM policies    │
│  Blockchains    BIP-32/39/44, EIP-191/712, signing for many chains   │
│  Validators     Slashing protection for Ethereum and Babylon         │
│  Keys           Encrypted backups, sealing with AWS KMS              │
│  Experiments    Zero-knowledge proofs, Z3 solver, parts of a cluster │
└──────────────────────────────────────────────────────────────────────┘
```

### Data Flow

1. **Request Flow**
   - Client opens an mTLS connection and signs in with its certificate, which gives it a session
   - REST request with the session's token received
   - Session, rate limits, role and namespace checked
   - A change, such as a new key, is written to the audit log before it happens. If that fails, the change doesn't happen
   - Operation performed
   - A signature or a verification is written to the audit log
   - Response returned, and the operation counted in the metrics

2. **Key Storage Flow**
   - Key generated in memory
   - Key encrypted with the master key (AES-256-GCM)
   - Encrypted key and metadata written to the journal, then to their own files
   - Key available to clients

3. **Audit Log Flow**
   - Entry with the operation, client, namespace, key and result
   - Entry hashed and linked to the previous entry (hash chain)
   - Merkle tree updated
   - Entry written to `audit.log`, and its number with the Merkle root to `checkpoint.json`

## Module Breakdown

### Module 1: Core Cryptographic Engine
**Purpose**: Perform all cryptographic operations securely and efficiently

**Responsibilities**:
- Asymmetric operations: sign, verify, encrypt, decrypt
- Symmetric operations: encrypt, decrypt (AES-GCM, AES-CBC)
- Hashing and digest computation
- Key derivation functions
- Secure random number generation

**Dependencies**:
- `ed25519-dalek` for Ed25519
- `p256`, `p384`, `k256` for ECDSA
- `rsa` for RSA
- `aes-gcm`, `aes` and `cbc` for symmetric encryption
- `sha2`, `sha3`, `hkdf`, `pbkdf2` and `argon2` for hashing and key derivation

**In the server**: key generation, signatures and their verification. The rest is for users of the library `crates/crypto-engine`.

**Key Interfaces**:
```rust
pub trait CryptoEngine: Send + Sync {
    fn sign(&self, key: &KeyMaterial, data: &[u8], algorithm: SignAlgorithm) -> Result<Vec<u8>>;
    fn verify(&self, public_key: &[u8], data: &[u8], signature: &[u8], algorithm: SignAlgorithm) -> Result<bool>;
    fn encrypt(&self, key: &KeyMaterial, plaintext: &[u8], algorithm: EncryptAlgorithm, aad: Option<&[u8]>) -> Result<Vec<u8>>;
    fn decrypt(&self, key: &KeyMaterial, ciphertext: &[u8], algorithm: EncryptAlgorithm, aad: Option<&[u8]>) -> Result<Vec<u8>>;
    fn hash(&self, data: &[u8], algorithm: HashAlgorithm) -> Result<Vec<u8>>;
}
```

**Testing**:
- Unit tests for each algorithm
- Known-answer tests (KAT) from NIST
- Fuzz testing with `cargo-fuzz`
- Performance benchmarks

---

### Module 2: Key Management Module
**Purpose**: Manage the complete lifecycle of cryptographic keys

**Responsibilities**:
- Key generation with secure entropy
- Key storage and retrieval
- Key metadata management (creation time, usage policy, expiration)
- Key rotation and versioning
- Key state management (active, deactivated, compromised, destroyed)
- Key deletion with secure memory wiping

**Dependencies**:
- `getrandom` for secure randomness
- `zeroize` for secure memory wiping
- `secrecy` for protecting sensitive data in memory

**Key Interfaces**:
```rust
pub trait KeyManager: Send + Sync {
    fn generate_key(&self, spec: KeySpec) -> Result<KeyId>;
    fn import_key(&self, key_data: Vec<u8>, spec: KeySpec) -> Result<KeyId>;
    fn get_key(&self, key_id: &KeyId, namespace: &str) -> Result<Arc<Key>>;
    fn list_keys(&self, namespace: &str, filter: KeyFilter) -> Result<Vec<KeyMetadata>>;
    fn rotate_key(&self, key_id: &KeyId, namespace: &str) -> Result<KeyId>;
    fn update_state(&self, key_id: &KeyId, namespace: &str, state: KeyState) -> Result<()>;
    fn delete_key(&self, key_id: &KeyId, namespace: &str) -> Result<()>;
    // and functions for several keys at once
}
```

**In the server**: everything except import, expiry, limits on use and changing a state. A rotation makes a new key and deactivates the old one, which can then only verify.

**Testing**:
- Key lifecycle tests
- Concurrent access tests
- Key isolation tests (namespace separation)
- Memory leak tests (valgrind)

---

### Module 3: Authentication & Authorization
**Purpose**: Secure client authentication and fine-grained access control

**Responsibilities**:
- mTLS handshake and certificate validation
- Client identity extraction from certificates
- Namespace mapping and isolation
- RBAC policy enforcement
- Per-key ACL checks
- Session management

**Dependencies**:
- `rustls` for TLS 1.2 and 1.3, and for checking the certificates
- `tokio-rustls` for async TLS
- `x509-parser` for certificate parsing

**Key Types** in `crates/auth`:
- `ClientList`: which name, role and namespaces belong to a certificate
- `MtlsAuthenticator`: checks a certificate
- `SessionManager`: sessions and their end
- `RbacPolicy`: what each role may do
- `NamespaceManager`: who may use a namespace
- `RateLimiter`: limits for each client, each namespace and in total
- `AclManager`: who may use a key. The server checks these lists, but the REST API can't set them

**Testing**:
- Certificate validation tests
- RBAC policy tests
- Namespace isolation tests
- Negative tests (unauthorized access attempts)

---

### Module 4: APIs
**Purpose**: Offer the functions of the HSM to clients

**Responsibilities**:
- Service implementation
- Reading requests and writing responses
- Connection management
- Rate limiting
- Request validation
- Error handling and status codes

**REST API** (`crates/rest-api`): This is the API of the server. It uses `axum` and JSON. The documentation in [`src/lib.rs`](../../crates/rest-api/src/lib.rs) lists its addresses.

**gRPC API** (`crates/grpc-api`): A library with a service of its own, which the server doesn't start. It uses `tonic` and `prost`. [`proto/hsm.proto`](../../crates/grpc-api/proto/hsm.proto) has the messages:
```protobuf
service HSM {
  // Key Management
  rpc GenerateKey(GenerateKeyRequest) returns (GenerateKeyResponse);
  rpc GetKey(GetKeyRequest) returns (GetKeyResponse);
  rpc ListKeys(ListKeysRequest) returns (stream KeyMetadata);
  rpc DeleteKey(DeleteKeyRequest) returns (DeleteKeyResponse);
  rpc RotateKey(RotateKeyRequest) returns (RotateKeyResponse);

  // Cryptographic Operations
  rpc Sign(SignRequest) returns (SignResponse);
  rpc Verify(VerifyRequest) returns (VerifyResponse);
  rpc Encrypt(EncryptRequest) returns (EncryptResponse);
  rpc Decrypt(DecryptRequest) returns (DecryptResponse);

  // Batch Operations
  rpc BatchSign(BatchSignRequest) returns (BatchSignResponse);
  rpc BatchVerify(BatchVerifyRequest) returns (BatchVerifyResponse);
  rpc BatchEncrypt(BatchEncryptRequest) returns (BatchEncryptResponse);
  rpc BatchDecrypt(BatchDecryptRequest) returns (BatchDecryptResponse);

  // Audit
  rpc GetAuditLog(GetAuditLogRequest) returns (GetAuditLogResponse);
  rpc StreamAuditLog(StreamAuditLogRequest) returns (stream AuditLogEntry);
  rpc GenerateZkAuditProof(ZkAuditProofRequest) returns (ZkAuditProofResponse);
  rpc VerifyZkAuditProof(VerifyZkAuditProofRequest) returns (VerifyZkAuditProofResponse);
  rpc GetMerkleRoot(GetMerkleRootRequest) returns (GetMerkleRootResponse);

  // Health
  rpc HealthCheck(HealthCheckRequest) returns (HealthCheckResponse);
}
```

**Testing**:
- Integration tests with clients
- Load tests
- Error handling tests
- Timeout and retry tests

---

### Module 5: Audit & Logging System
**Purpose**: Comprehensive, tamper-evident audit trail of all operations

**Responsibilities**:
- Log all cryptographic operations
- Log authentication/authorization events
- Log key lifecycle events
- Create tamper-evident log chain (Merkle tree)
- Log verification at the start of the server
- Log rotation

To keep the log in another place, copy its files. The server doesn't send them anywhere.

**Dependencies**:
- `tracing` for structured logging
- `tracing-subscriber` for log formatting
- `serde_json` for JSON serialization
- Custom Merkle tree implementation

**Key Interfaces**:
```rust
impl AuditLogger {
    pub fn log(&self, builder: AuditEventBuilder) -> Result<u64, AuditError>;
    pub fn get_events_range(&self, from: u64, to: u64) -> Result<Vec<AuditEvent>, AuditError>;
    pub fn verify_integrity(&self) -> Result<(), AuditError>;
    pub fn get_merkle_root(&self) -> Result<String, AuditError>;
}
```

**Log Format**:
```json
{
  "timestamp": "2026-01-15T10:30:45.123456789Z",
  "sequence": 12345,
  "event_type": "sign",
  "operation": "sign",
  "namespace": "production",
  "client_id": "service-a",
  "key_id": "3a7fed9e-87d2-4984-9922-b67f862cfad6",
  "result": "success",
  "prev_hash": "a1b2c3...",
  "current_hash": "d4e5f6...",
  "metadata": null
}
```

[docs/audit-log.md](../audit-log.md) explains the entries.

**Testing**:
- Log integrity tests
- Tamper detection tests
- Performance tests (high-throughput logging)
- Log verification tests

---

### Module 6: Metrics & Monitoring
**Purpose**: Real-time observability and performance monitoring

**Responsibilities**:
- Expose Prometheus metrics
- Track operation counters, latencies, errors
- Count keys and sessions
- Health check endpoints
- Alerts and a dashboard for Grafana

**Dependencies**:
- `prometheus` crate for metrics
- `axum` for HTTP metrics endpoint

**Metrics**:
```
# Counters
hsm_operations_total{operation="sign",algorithm="ED25519",namespace="prod",status="success"}
hsm_operation_errors_total{operation="sign",error_type="not_found"}

# Histograms
hsm_operation_duration_seconds{operation="sign",algorithm="ED25519"}

# Gauges
hsm_keys_total{namespace="prod",type="ED25519",state="active"}
hsm_active_sessions
```

**Testing**:
- Metrics accuracy tests
- Scraping endpoint tests
- Dashboard validation

---

### Module 7: Storage Backend
**Purpose**: Secure, reliable persistence of encrypted keys

**Responsibilities**:
- Encrypt keys before writing to disk (AES-256-GCM)
- Atomic write operations with journaling
- Corruption detection via checksums
- Concurrent access control
- Namespace-based directory structure
- Automatic compaction and cleanup

**Dependencies**:
- `aes-gcm` for encryption
- `sha2` for checksums

**Storage Layout**:
```
HSM_DATA_DIR, for example /data/hsm/keys
└── namespaces/
    ├── production/
    │   ├── keys/
    │   │   ├── key-3a7fed9e-….enc    # The key, encrypted with the master key
    │   │   └── key-3a7fed9e-….meta   # Checksum and times
    │   └── journal/
    │       └── wal.log               # Changes that are not finished
    └── staging/
        └── …

HSM_AUDIT_DIR, for example /data/hsm/audit
├── audit.log                         # The newest entries
├── audit.log.1 … audit.log.10        # Older entries, 100 MB each
└── checkpoint.json                   # Number and Merkle root of the last entry
```

The server never writes the master key to these folders. Without it, nobody can read the keys.

**Key Interfaces**:
```rust
pub trait StorageBackend: Send + Sync {
    fn store_keys(&mut self, keys: &[(&KeyId, &[u8])], namespace: &str) -> StorageResult<()>;
    fn load_key(&self, key_id: &KeyId, namespace: &str) -> StorageResult<Vec<u8>>;
    fn delete_key(&mut self, key_id: &KeyId, namespace: &str) -> StorageResult<()>;
    fn list_keys(&self, namespace: &str) -> StorageResult<Vec<KeyId>>;
    fn sync(&mut self) -> StorageResult<()>;
    // and functions for namespaces
}
```

**Testing**:
- Encryption/decryption tests
- Corruption recovery tests
- Concurrent access tests
- Performance benchmarks

---

### Module 8: Backup & Recovery
**Purpose**: Disaster recovery and key export/import

**Responsibilities**:
- Encrypted key export (AES-256-GCM with user-provided password or key)
- Key import with validation
- Master key split/recovery (Shamir's Secret Sharing)
- Backup verification

**In the server**: only the master key from its Shamir shares. The server makes no backups, so back up its volume, and keep the master key in another place.

**Dependencies**:
- `sharks` for Shamir's Secret Sharing
- `aes-gcm` for encryption
- `argon2` for key derivation from passwords

**Key Interfaces**:
```rust
pub trait BackupManager {
    fn export_keys(&self, namespace: &str, password: &[u8]) -> Result<Vec<u8>>;
    fn import_keys(&mut self, backup: &[u8], password: &[u8]) -> Result<usize>;
    fn split_master_key(&self, threshold: u8, shares: u8) -> Result<Vec<Vec<u8>>>;
    fn recover_master_key(&mut self, shares: &[Vec<u8>]) -> Result<()>;
}
```

**Testing**:
- Export/import round-trip tests
- Master key recovery tests
- Encryption strength tests

---

### Module 9: Configuration Management
**Purpose**: Settings of the server

**In the server**: options and environment variables, which [README.md](../../README.md#configuration) lists. The server reads no configuration file. It doesn't start with a setting that it doesn't know or can't use.

**Library**: `crates/config` reads settings from YAML, TOML and JSON files, and checks them. The server doesn't use it. [Its README](../../crates/config/README.md) explains the format.

**Testing**:
- Parsing tests
- Validation tests
- Default value tests

---

### Module 10: Blockchain & Web3
**Purpose**: HD key derivation, multi-chain signing, and blockchain-specific transaction support

**In the server**: nothing. This is the library `crates/blockchain`.

**Responsibilities**:
- BIP-32/39/44 hierarchical deterministic key derivation
- Mnemonic phrase generation and recovery (12/24 words)
- Ethereum signing (EIP-191 personal messages, EIP-712 typed data)
- Bitcoin address generation and transaction signing
- Solana Ed25519-based signing
- StarkNet Stark curve ECDSA and SNIP-12 typed data

**Dependencies**:
- `bip32`, `bip39` for HD key derivation
- `alloy-primitives`, `alloy-rlp` for Ethereum types
- `k256` for secp256k1 operations
- `bitcoin` crate for Bitcoin support
- `ed25519-dalek` for Solana
- `starknet-crypto` for StarkNet

**Key Types**:
```rust
pub struct Mnemonic { /* phrase, number of words, language */ }

pub struct ExtendedPrivateKey { /* BIP-32 key */ }

pub struct Eip712TypedData {
    pub domain: Eip712Domain,
    pub primary_type: String,
    pub types: HashMap<String, Vec<TypeField>>,
    pub message: Value,
}
```

**Testing**:
- BIP-32/39/44 test vectors from specifications
- EIP-712 test vectors from Ethereum Foundation
- Cross-chain address derivation tests

---

### Module 11: Transaction Policy Engine
**Purpose**: WASM-based custom transaction authorization policies

**In the server**: nothing. This is the library `crates/wasm-policy`.

**Responsibilities**:
- Load and validate WASM policy modules
- Execute policies in sandboxed environment
- Enforce resource limits (fuel/gas, memory, time)
- Cache compiled policies for performance
- Provide host functions for policy context access

**Dependencies**:
- `wasmtime` for WASM runtime
- `lru` for module caching
- `dashmap` for concurrent policy storage

**Policy Interface**:
```rust
// WASM policies export this function
fn evaluate(context_ptr: i32, context_len: i32) -> i32
// Returns: 0 = deny, 1 = allow, 2 = require_approval

pub struct PolicyContext {
    pub transaction: TransactionContext,  // to, from, value, data
    pub signer: SignerContext,             // key_id, namespace, roles
    pub environment: EnvironmentContext,  // timestamp, chain_id
}
```

**Resource Limits**:
- Fuel-based instruction limiting (gas metering)
- Memory limits per policy execution
- Execution time limits
- Host call limits

**Testing**:
- Policy evaluation with WAT test modules
- Resource limit enforcement tests
- Policy caching performance tests

---

### Module 12: Validator Anti-Slashing
**Purpose**: Protect validator keys from slashable offenses

**In the server**: nothing. This is the library `crates/validator`.

**Responsibilities**:
- Ethereum validator slashing protection
  - Double vote prevention (same target epoch, different root)
  - Surrounding vote detection
  - Surrounded vote detection
  - Double block proposal prevention
- Babylon EOTS (Extractable One-Time Signatures)
  - Height-based double-sign prevention
  - Private key protection (double-sign reveals key)
- EIP-3076 slashing protection interchange format
- Persistent slashing database with atomic operations

**Dependencies**:
- `sled` for persistent storage
- `serde` for serialization

**Key Types**:
```rust
pub struct SlashingProtectionDb {
    validators: Tree,    // pubkey -> ValidatorRecord
    attestations: Tree,  // pubkey:epoch -> AttestationRecord
    blocks: Tree,        // pubkey:slot -> BlockRecord
    // and a lock for each validator
}

pub struct AttestationRecord {
    pub source_epoch: Epoch,
    pub target_epoch: Epoch,
    pub signing_root: SigningRoot,
    pub signed_at: Timestamp,
}
```

**Security Properties**:
- Protection cannot be disabled (no bypass API)
- Atomic check-and-record prevents TOCTOU attacks
- Crash-safe via write-ahead logging
- Survives restarts with persistent storage

**Testing**:
- Double vote detection tests
- Surrounding vote detection tests
- EIP-3076 interchange import/export tests
- Crash recovery tests

---

### Module 13: Webhooks
**Purpose**: Event-driven notifications for external integrations

**Responsibilities**:
- Webhook registration and management
- Async event dispatch with retry logic
- HMAC-SHA256 signature for payload verification
- Event filtering by type and namespace
- Delivery tracking

**In the server**: registration, and a signed test request for each webhook. The server doesn't send the other events.

**Dependencies**:
- `reqwest` for HTTP delivery
- `tokio` for async dispatch

**Event Types**:
- `key.created`, `key.deleted`, `key.rotated`, `key.used`, `key.exported`
- `session.created`, `session.expired`, `session.revoked`
- `policy.violated`, `policy.updated`
- `backup.started`, `backup.completed`, `backup.failed`
- `system.startup`, `system.shutdown`
- `security.auth_failed`, `security.authz_denied`, `security.rate_limited`
- `webhook.test`

**Webhook Request**: `X-Webhook-Event` has the type of the event, `X-Webhook-ID` its ID, `X-Webhook-Timestamp` the time in seconds, and `X-Webhook-Signature` has `sha256=` and the HMAC-SHA256 of `<time>.<body>` in hex. The body of the test request:
```json
{
  "id": "5f0c1a52-6f5e-4a53-9a38-0d2f6e1f3c11",
  "event_type": "Test",
  "timestamp": "2026-01-15T10:30:00.123456789Z",
  "namespace": "production",
  "data": {
    "message": "HSM webhook connectivity test",
    "webhook_id": "0b9d0a1e-3c6f-4a55-8f0c-2d7c5a1b9e42"
  }
}
```

**Testing**:
- Webhook delivery tests with mock server
- Retry logic tests
- Signature verification tests

---

## Parallel Development Plan

The HSM is built using **13 core modules** that can be developed independently with well-defined interfaces. More crates (time, bridge-monitor, cluster, verification, zk-proofs, hardware-backend, pkcs11-bridge, secrets, kmip-server) have special functions.

### Phase 1: Foundation (Weeks 1-2)

**Track 1: Project Setup**
- Initialize Rust workspace with cargo workspaces
- Set up CI/CD pipeline (GitHub Actions)
- Configure linting (clippy, rustfmt)
- Set up security scanning (cargo-audit, cargo-deny)

**Track 2: Core Crypto Engine**
- Implement cryptographic primitives wrapper
- Add RSA, ECDSA, Ed25519, AES support
- Write comprehensive unit tests
- Run KAT tests

**Track 3: Key Management Module**
- Design key data structures
- Implement key generation
- Implement in-memory key store (stub storage)
- Add key lifecycle management

**Track 4: Storage Backend**
- Design storage schema
- Implement encrypted file storage
- Add journaling and atomic writes
- Write persistence tests

### Phase 2: API & Security (Weeks 3-4)

**Track 5: Authentication & Authorization**
- Implement mTLS authenticator
- Build RBAC engine
- Add namespace isolation
- Write security tests

**Track 6: gRPC API Server**
- Define protobuf schemas
- Implement gRPC services
- Add request validation
- Wire up to crypto engine and key manager

**Track 7: Configuration Management**
- Design configuration schema
- Implement config loader
- Add validation logic
- Create default configurations

### Phase 3: Observability & Resilience (Weeks 5-6)

**Track 8: Audit & Logging**
- Implement structured logging
- Build tamper-evident log chain
- Add Merkle tree for log verification
- Create log query interface

**Track 9: Metrics & Monitoring**
- Implement Prometheus exporter
- Add operation metrics
- Create health check endpoints
- Build sample Grafana dashboards

**Track 10: Backup & Recovery**
- Implement key export/import
- Add Shamir secret sharing for master key
- Create backup verification
- Write disaster recovery tests

### Phase 4: Integration & Hardening (Weeks 7-8)

**All Tracks: Integration**
- Integration testing across all modules
- End-to-end testing
- Performance testing and optimization
- Security audit and penetration testing
- Load testing (target: 1000 ops/sec)
- Documentation and runbooks

---

## Security Model

### Threat Model

**Assets**:
1. Cryptographic keys (primary asset)
2. Master encryption key
3. Audit logs
4. Client certificates and credentials

**Threats**:
1. **Key Extraction**: Attacker gains access to keys in plaintext
2. **Unauthorized Operations**: Attacker performs crypto operations without authorization
3. **Log Tampering**: Attacker modifies or deletes audit logs
4. **Denial of Service**: Attacker overwhelms HSM with requests
5. **Side-Channel Attacks**: Attacker infers key material via timing/power analysis
6. **Insider Threats**: Malicious administrator abuses privileges
7. **Supply Chain**: Compromised dependencies

**Mitigations**:
1. **Key Extraction**
   - Keys encrypted at rest (AES-256-GCM)
   - Keys kept out of logs and wiped from memory (`zeroize`)
   - No key export over the API

2. **Unauthorized Operations**
   - mTLS client authentication
   - RBAC with principle of least privilege
   - Namespace isolation

3. **Log Tampering**
   - Tamper-evident logs (hash chain, Merkle tree and a checkpoint with a key)
   - The server doesn't start with a changed log
   - Copies of the log in another place are up to the operator

4. **Denial of Service**
   - Rate limiting per client, per namespace and in total
   - Connection limits
   - Timeouts for handshakes and requests

5. **Side-Channel Attacks**
   - Constant-time crypto operations (where available), see [docs/constant-time-guarantees.md](../constant-time-guarantees.md)
   - No protection from others on the same machine, because this is software

6. **Insider Threats**
   - Principle of least privilege
   - Comprehensive audit logging
   - Master key split (Shamir)
   - Separation of duties

7. **Supply Chain**
   - Dependency pinning
   - Regular security audits (`cargo-audit`)
   - Minimal dependencies

### Security Best Practices

1. **Defense in Depth**: Multiple layers of security
2. **Fail Secure**: Default deny, fail closed
3. **Least Privilege**: Minimum necessary permissions
4. **Separation of Concerns**: Isolate security-critical code
5. **Secure Defaults**: Safe configuration out-of-the-box
6. **Audit Everything**: Complete audit trail
7. **Regular Updates**: Keep dependencies current
8. **Code Reviews**: All security-critical code reviewed

---

## Performance Targets

| Operation                 | Target Throughput | Target Latency (p99) |
|---------------------------|-------------------|----------------------|
| Ed25519 Sign              | 1000+ ops/sec     | < 5ms                |
| Ed25519 Verify            | 500+ ops/sec      | < 10ms               |
| ECDSA-P256 Sign           | 500+ ops/sec      | < 10ms               |
| RSA-2048 Sign             | 300+ ops/sec      | < 20ms               |
| AES-256-GCM Encrypt       | 5000+ ops/sec     | < 2ms                |
| Key Generation (Ed25519)  | 100+ ops/sec      | < 50ms               |
| Key Generation (RSA-2048) | 10+ ops/sec       | < 500ms              |

---

## Testing Strategy

### Unit Tests
- Each module has >80% code coverage
- Focus on edge cases and error paths
- Mock external dependencies

### Integration Tests
- Test module interactions
- Test complete request flows
- Test failure scenarios

### Security Tests
- Penetration testing
- Fuzzing with `cargo-fuzz`
- Static analysis with `cargo-clippy`
- Dependency scanning with `cargo-audit`

### Performance Tests
- Benchmark all crypto operations
- Load testing with `ghz` or custom clients
- Latency profiling
- Memory profiling

### Chaos Engineering
- Random pod termination
- Network partitions
- Disk failures
- Concurrent access stress tests

---

## Deployment

### Kubernetes Deployment

[`deploy/kubernetes`](../../deploy/kubernetes) has the files for one server:

- A StatefulSet with one replica, because each data folder has one server
- A volume for the encrypted keys and the audit log
- The certificate of the server, the authority for client certificates and the master key as secrets
- The list of clients with their roles and namespaces as a ConfigMap
- Probes on the metrics port: `/live` for startup and liveness, `/health` for readiness

---

## Future Enhancements

1. **Hardware Integration**: Support for HSM hardware backends (YubiHSM, AWS CloudHSM)
2. **Clustering**: Active-active replication for high availability
3. **Key Federation**: Cross-cluster key synchronization
4. **Advanced Algorithms**: Post-quantum cryptography in the server. The library `crypto-engine` has ML-KEM and ML-DSA
5. **PKCS#11 Interface**: PKCS#11 with the keys of the server. The library `pkcs11-bridge` has keys of its own
6. **TPM Integration**: Leverage TPM for root of trust
7. **Distributed Key Generation**: MPC-based key generation
8. **Compliance Certifications**: FIPS 140-3, Common Criteria

---

## Success Criteria

1. **Functionality**: All cryptographic operations work correctly with KAT validation
2. **Security**: Pass security audit with no critical vulnerabilities
3. **Performance**: Meet all performance targets under load
4. **Reliability**: 99.9% uptime in test environment over 30 days
5. **Observability**: Complete audit trail and metrics for all operations
6. **Usability**: Clear documentation and easy deployment to EKS
7. **Multi-tenancy**: Proven namespace isolation in testing

---

## Dependencies & Crates

[`Cargo.toml`](../../Cargo.toml) has the versions that the workspace shares, and `Cargo.lock` the exact version of every crate. These are the most important ones:

| For | Crates |
|---|---|
| **Runtime** | `tokio` |
| **APIs** | `axum`, `tower-http`; `tonic` and `prost` for gRPC |
| **Cryptography** | `ed25519-dalek`, `p256`, `p384`, `k256`, `rsa`, `aes-gcm`, `sha2`, `sha3`, `hkdf`, `argon2` |
| **TLS and certificates** | `rustls`, `tokio-rustls`, `x509-parser` |
| **Protection of secrets** | `secrecy`, `zeroize`, `subtle`, `getrandom`, `sharks` |
| **Logs and metrics** | `tracing`, `tracing-subscriber`, `prometheus` |
| **Data formats** | `serde`, `serde_json`, `postcard` |
| **Errors** | `thiserror`, `anyhow` |
| **Tests** | `criterion`, `proptest` |

---

## Build & Run Instructions

### Build
```bash
cargo build --release
```

### Run Tests
```bash
cargo test --all
cargo test --all -- --test-threads=1  # For tests requiring serialization
```

### Run Benchmarks
```bash
cargo bench
```

### Run HSM
```bash
HSM_TLS_CERT=server.crt HSM_TLS_KEY=server.key HSM_TLS_CA=client-ca.crt \
HSM_CLIENTS_FILE=clients.toml ./target/release/hsm-server
```

[README.md](../../README.md#configuration) explains the settings, and how to start a server without certificates for local development.

---

## Documentation Plan

1. **Architecture Documentation**: System design, component interactions
2. **API Documentation**: REST API reference with examples
3. **Security Documentation**: Threat model, security controls, compliance
4. **Operations Runbook**: Deployment, monitoring, troubleshooting
5. **Developer Guide**: How to contribute, coding standards
6. **User Guide**: How to use the HSM from client applications

---

## Conclusion

This specification provides a comprehensive blueprint for building a production-grade HSM in Rust. The modular architecture enables parallel development across 9+ independent tracks, with clear interfaces and responsibilities. The focus on security, performance, and observability ensures the HSM meets enterprise requirements while being deployable in Kubernetes environments like EKS.

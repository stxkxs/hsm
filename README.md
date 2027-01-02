# hsm

[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](LICENSE)
[![Rust Version](https://img.shields.io/badge/rust-1.98%2B-orange.svg)](https://www.rust-lang.org)
[![Build Status](https://img.shields.io/badge/build-passing-brightgreen.svg)]()

A production-grade, software-based Hardware Security Module (HSM) implemented in Rust. Designed for cloud-native deployments with enterprise-grade security, auditability, and performance.

## Overview

This HSM provides cryptographic key management and operations as a service, with features typically found in hardware HSMs but implemented in hardened software for Kubernetes environments. It supports multi-tenancy, provides tamper-evident audit logs, and offers comprehensive key lifecycle management.

**Key Capabilities:**
- Cryptographic operations (sign, verify, encrypt, decrypt, key generation)
- Multi-tenant namespace isolation with RBAC
- Tamper-evident audit trail using hash chains and Merkle trees
- mTLS client authentication
- Web console, with the same certificates
- Prometheus metrics and health checks
- Encrypted key storage with atomic operations
- Disaster recovery via Shamir's Secret Sharing

## Quick Start

### Prerequisites

- Rust 1.98 or later
- Protocol Buffers compiler (`protoc`)
- OpenSSL development libraries

> **📚 Documentation**: After installation, run `cargo doc --workspace --no-deps --open` to view comprehensive API documentation with examples.

### Installation

```bash
# Clone the repository
git clone https://github.com/stxkxs/hsm
cd hsm

# Build the project
cargo build --release

# Run tests
cargo test --workspace

# Start the HSM server (LOCAL DEVELOPMENT — in-memory keys, no TLS).
# The server requires TLS + mTLS client auth by default and refuses to start
# without them; this flag disables that check for development only.
HSM_ALLOW_INSECURE_TRANSPORT=true cargo run --bin hsm-server

# Production: provide a server certificate, key, and a client-auth CA so the
# crypto API is served over mutually-authenticated TLS, and a list of the clients
# that may sign in (see docs/authentication.md):
#   HSM_TLS_CERT=server.crt HSM_TLS_KEY=server.key HSM_TLS_CA=client-ca.crt \
#     HSM_CLIENTS_FILE=clients.toml cargo run --release --bin hsm-server
#
# For encrypted persistent storage that survives restarts, also provide a data
# directory and a master key. The master key also protects the audit log. It may
# be supplied three ways, in decreasing order of security:
#   HSM_MASTER_KEY_SHARES_DIR  Shamir K-of-N shares (full key never at rest)
#   HSM_MASTER_KEY_FILE        hex key in a file (e.g. a KMS-mounted secret)
#   HSM_MASTER_KEY             hex key in the environment (least secure; warns)
# e.g.:
#   HSM_DATA_DIR=/data/hsm HSM_MASTER_KEY=$(openssl rand -hex 32) ...
#
# The server is configured via flags/environment variables; run with --help for
# the full list. There is no config file.
```

### Basic Usage

> The default `hsm-server` binary exposes the **REST API** on port 8443 and
> Prometheus **metrics** on 9090. The gRPC interface shown below is implemented
> in the `hsm-grpc-api` crate (proto package `hsm.v1`, service `HSM`) and is not
> started by the default binary.

```bash
# Generate a signing key (gRPC)
grpcurl -plaintext -d '{
  "namespace": "default",
  "key_id": "signing-key-1",
  "algorithm": "Ed25519"
}' localhost:50051 hsm.v1.HSM/GenerateKey

# Sign data
grpcurl -plaintext -d '{
  "namespace": "default",
  "key_id": "signing-key-1",
  "data": "SGVsbG8gV29ybGQ="
}' localhost:50051 hsm.v1.HSM/Sign

# Verify signature
grpcurl -plaintext -d '{
  "namespace": "default",
  "key_id": "signing-key-1",
  "data": "SGVsbG8gV29ybGQ=",
  "signature": "<base64-signature>"
}' localhost:50051 hsm.v1.HSM/Verify
```

### Web Console

The server can deliver a web console at `/console`. People manage keys, sign data and read the audit log there. They sign in with a client certificate in their browser. [docs/authentication.md](docs/authentication.md#the-web-console) says how to set it up.

To work on the console itself, start the server for local development as shown above, and then the console:

```bash
cd ui
npm ci
npm run dev
```

Open `http://localhost:3000` and sign in as `admin` with the password `dev`. Only debug builds of the server have this login. `HSM_API_URL` is the address of the server, by default `http://localhost:8443`.

## Features

### Cryptographic Operations

**Asymmetric Algorithms:**
- **RSA**: 2048, 3072, 4096-bit keys (PKCS#1, PSS padding)
- **ECDSA**: P-256, P-384, P-521 curves
- **Ed25519**: EdDSA signatures (high performance)

**Symmetric Encryption:**
- **AES-GCM**: 128, 192, 256-bit keys
- **AES-CBC**: PKCS#7 padding

**Key Derivation:**
- **PBKDF2**: Password-based key derivation
- **HKDF**: HMAC-based key derivation
- **Argon2**: Memory-hard password hashing

**Hashing:**
- SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-512

### Blockchain & Web3

**HD Key Derivation:**
- **BIP-32**: Hierarchical deterministic key derivation
- **BIP-39**: Mnemonic phrase generation (12/24 words)
- **BIP-44**: Multi-account hierarchy for multiple chains

**Ethereum Signing:**
- **EIP-191**: Personal message signing (`eth_sign`)
- **EIP-712**: Typed structured data signing (permits, swaps, etc.)
- **Transaction Signing**: RLP-encoded transaction support

**Multi-Chain Support:**
- **Ethereum**: Full signing and address derivation
- **Bitcoin**: Address generation and transaction signing
- **Solana**: Ed25519-based signing
- **StarkNet**: Stark curve ECDSA, SNIP-12 typed data

**Validator Protection:**
- **Ethereum Validators**: Anti-slashing for attestations and proposals
  - Double vote prevention
  - Surrounding/surrounded vote detection
  - EIP-3076 interchange format for client migration
- **Babylon EOTS**: Extractable one-time signatures for Bitcoin staking
  - Height-based double-sign prevention
  - Private key protection (double-sign reveals key)

### Transaction Policies

**WASM Policy Engine:**
- Write custom policies in Rust, AssemblyScript, or any WASM language
- Fuel-based execution limits (gas metering)
- Memory and time limits for sandboxed execution

**Policy Decisions:**
- `Allow`: Transaction approved
- `Deny`: Transaction rejected
- `RequireApproval`: Needs additional authorization

**Policy Context:**
- Transaction details (to, from, value, data)
- Signer information (key ID, namespace, roles)
- Environment (timestamp, chain ID, simulation mode)

### Security Model

#### Authentication
- **mTLS (Mutual TLS)**: All clients must present valid X.509 certificates signed by the HSM's CA
- **Client List**: A file gives each client its namespace and roles, by the name in its certificate. [docs/authentication.md](docs/authentication.md) describes it
- **OIDC/OAuth2**: Integration with identity providers (Okta, Auth0, Azure AD, Google), in the `hsm-auth` library only
- **Session Management**: Time-limited sessions with automatic expiration, which only work with the client's certificate
- **Rate Limiting**: Configurable per-client and per-namespace rate limits

#### Authorization
- **RBAC (Role-Based Access Control)**: Fine-grained permissions system
  - `admin`: Everything in its namespace, such as deleting keys
  - `operator`: Create, rotate and use keys
  - `user`: Use keys
  - `auditor`: Read-only access to the audit log and the metadata of keys
- **ACLs (Access Control Lists)**: Per-key access restrictions
- **Namespace Isolation**: Complete logical separation between tenants

#### Audit Trail
- **Changes**: Each change of a key, a namespace or a webhook over the REST API has an event before it is made and one with its result. Without the first, nothing changes
- **Hash Chain**: Every audit event links to the previous event via cryptographic hash
- **Merkle Tree**: One root covers all events, and a checkpoint on disk keeps it
- **Tamper Detection**: The server checks the whole log on startup and refuses one that was changed. A key derived from the master key protects the checkpoint
- **Log Rotation**: Files of 100 MB, of which the latest ten are kept
- **Sign-ins and Refusals**: Sign-ins, sign-outs and refused requests over the REST API have events too. Failed sign-ins can't push older events out of the log

[docs/audit-log.md](docs/audit-log.md) says what the check finds and what to do when it fails.

### Storage & Durability

#### Encrypted Storage
- **Encryption-at-Rest**: AES-256-GCM for all key material
- **Key Encryption Key (KEK)**: Derived from master password using Argon2
- **Atomic Writes**: Write-ahead logging ensures consistency
- **Journaling**: Crash recovery via journal replay

#### Backup & Recovery
- **Full Backup**: Export all keys and configuration
- **Incremental Backup**: Export only changed keys since last backup
- **Shamir's Secret Sharing**: Split KEK into N shares, require M to recover
- **Encrypted Export**: Backups are encrypted with separate passphrase
- **Integrity Verification**: SHA-256 checksums for all backup artifacts

### Monitoring & Observability

#### Metrics (Prometheus Format)
```
# Operations
hsm_operations_total{operation="sign",algorithm="ED25519",namespace="default",status="success"}
hsm_operation_errors_total{operation="sign",error_type="not_found"}
hsm_operation_duration_seconds_bucket{operation="sign",algorithm="ED25519",le="0.001"}

# Keys
hsm_keys_total{namespace="default",type="ED25519",state="active"}

# Sessions
hsm_active_sessions
```

The server counts every request to the REST API. [crates/metrics](crates/metrics/README.md) explains the metrics, and has alerts and a Grafana dashboard for them.

#### Health Checks
- **Liveness**: `/health/live` - Server is running
- **Readiness**: `/health/ready` - Ready to accept requests
- **Startup**: `/health/startup` - Initialization complete

## Architecture

The HSM is built as a modular monolith with 24 independent crates organized into functional groups:

```
┌─────────────────────────────────────────────────────────────────┐
│                        API Layer                                 │
│         gRPC API (50051)  │  REST API  │  KMIP Server           │
├─────────────────────────────────────────────────────────────────┤
│                     Security & Auth                              │
│     Auth/RBAC/OIDC  │  WASM Policy Engine  │  Webhooks          │
├─────────────────────────────────────────────────────────────────┤
│                    Core Services                                 │
│  Key Manager │ Crypto Engine │ Audit │ Metrics │ Secrets        │
├─────────────────────────────────────────────────────────────────┤
│                   Blockchain & Web3                              │
│   HD Keys (BIP-32/39/44) │ EIP-191/712 │ Validator/Anti-Slash   │
│   Bitcoin │ Solana │ StarkNet                                    │
├─────────────────────────────────────────────────────────────────┤
│                  Storage & Recovery                              │
│     Storage  │  Backup/Shamir  │  Config  │  Hardware Backend   │
├─────────────────────────────────────────────────────────────────┤
│                 Advanced Cryptography                            │
│         ZK Proofs  │  Verification  │  PKCS#11 Bridge           │
└─────────────────────────────────────────────────────────────────┘
```

### Module Responsibilities

**Core HSM:**
| Module | Purpose | Key Types |
|--------|---------|-----------|
| **crypto-engine** | Cryptographic primitives | `Ed25519Signer`, `RsaSigner`, `AesGcm` |
| **key-manager** | Key lifecycle & policies | `KeyStore`, `RotationPolicy` |
| **auth** | Authentication, RBAC, OIDC | `MtlsAuthenticator`, `RbacPolicy`, `OidcProvider` |
| **audit** | Tamper-evident logging | `AuditLogger`, `TamperDetector` |
| **metrics** | Prometheus metrics | `MetricsCollector` |
| **storage** | Encrypted persistence | `EncryptedFileStorage` |
| **backup** | Backup & recovery | `BackupManager`, `ShamirSecretSharing` |
| **config** | Configuration management | `HsmConfig` |
| **time** | Timestamps and durations with fixed encodings | `Timestamp`, `Duration` |

**Blockchain & Web3:**
| Module | Purpose | Key Types |
|--------|---------|-----------|
| **blockchain** | HD keys, chain signing | `HdWallet`, `Eip191Signer`, `Eip712TypedData`, `StarknetKey` |
| **validator** | Anti-slashing protection | `SlashingDb`, `EthereumValidator`, `BabylonEots` |

**Policy & Events:**
| Module | Purpose | Key Types |
|--------|---------|-----------|
| **wasm-policy** | Custom WASM policies | `PolicyEngine`, `PolicyContext`, `PolicyDecision` |
| **webhooks** | Event delivery | `WebhookDispatcher`, `WebhookRegistry` |

**APIs & Protocols:**
| Module | Purpose | Key Types |
|--------|---------|-----------|
| **grpc-api** | gRPC server | `HsmServiceImpl` |
| **rest-api** | REST server | `RestService` |
| **kmip-server** | KMIP protocol | `KmipServer` |
| **pkcs11-bridge** | PKCS#11 interface | `Pkcs11Provider` |

**Advanced:**
| Module | Purpose | Key Types |
|--------|---------|-----------|
| **verification** | Z3 solver experiments, not used by the HSM | `BoundedChecker` |
| **zk-proofs** | Zero-knowledge proofs | `ZkProver`, `ZkVerifier` |
| **hardware-backend** | Seals keys with AWS KMS (library only) | `HardwareBackend` |
| **secrets** | Secret management | `SecretStore` |

## Configuration

Every setting is an environment variable or the option of the same name: `HSM_REST_PORT` is
`--rest-port`. There is no configuration file. `hsm-server --help` describes all settings. The server
doesn't start if a variable asks for something that it can't do: a [cluster](docs/clustering.md), a
[FIPS mode](docs/fips-compliance.md), or a setting of `crates/config` such as `HSM_SERVER__PORT`.

| Environment variable | Meaning | Default |
|---|---|---|
| `HSM_TLS_CERT`, `HSM_TLS_KEY` | Certificate and private key of the server | None, required |
| `HSM_TLS_CA` | Authority that signs the certificates of the clients | None, required |
| `HSM_CLIENTS_FILE` | List of the clients that may sign in ([authentication.md](docs/authentication.md)) | None: nobody can sign in |
| `HSM_CONSOLE_DIR` | Directory with the files of the [web console](docs/authentication.md#the-web-console) | None: there is no console |
| `HSM_DATA_DIR` | Directory of the encrypted keys | None: a restart loses all keys |
| `HSM_MASTER_KEY_SHARES_DIR`, `HSM_MASTER_KEY_FILE` or `HSM_MASTER_KEY` | Source of the master key. `HSM_DATA_DIR` needs one of them | None |
| `HSM_AUDIT_DIR` | Directory of the audit log | `/data/hsm/audit` |
| `HSM_REST_PORT` | Port of the REST API | `8443` |
| `HSM_METRICS_PORT` | Port of the metrics and health checks | `9090` |
| `HSM_SESSION_TIMEOUT` | Lifetime of a session in seconds | `3600` |
| `HSM_MAX_CONNECTIONS` | Most connections at the same time | `1000` |
| `HSM_TLS_HANDSHAKE_TIMEOUT` | Most seconds that a TLS handshake can take | `10` |
| `HSM_LOG_LEVEL` | `trace`, `debug`, `info`, `warn` or `error` | `info` |
| `HSM_JSON_LOGS` | `true` writes the log as JSON | `false` |
| `HSM_ALLOW_INSECURE_TRANSPORT` | `true` lets the server start without certificates, only for development | `false` |

## Documentation

### API Documentation

Comprehensive API documentation is available as Rust documentation (rustdoc):

```bash
# Generate and open documentation for all crates
cargo doc --workspace --no-deps --open

# Or view specific crate documentation
cargo doc -p crypto-engine --no-deps --open
cargo doc -p audit --no-deps --open
cargo doc -p key-manager --no-deps --open
```

**What's Documented:**
- All public APIs with examples and error handling
- Module-level architecture overviews
- Security considerations for cryptographic functions
- Performance characteristics and complexity analysis
- Algorithm explanations (Merkle trees, hash chains, Shamir's Secret Sharing)

**Direct Links** (after building):
- [crypto-engine](target/doc/crypto_engine/index.html) - Cryptographic primitives
- [audit](target/doc/audit/index.html) - Tamper-evident logging
- [key-manager](target/doc/key_manager/index.html) - Key lifecycle management
- [auth](target/doc/auth/index.html) - Authentication & authorization
- [grpc-api](target/doc/grpc_api/index.html) - gRPC service implementation
- [storage](target/doc/storage/index.html) - Encrypted persistence
- [backup](target/doc/backup/index.html) - Backup & recovery
- [config](target/doc/hsm_config/index.html) - Configuration management
- [metrics](target/doc/metrics/index.html) - Prometheus metrics

### gRPC Service Definition

See `crates/grpc-api/proto/hsm.proto` for the complete API specification.

**Core Operations:**
- `GenerateKey(GenerateKeyRequest) -> GenerateKeyResponse`
- `ImportKey(ImportKeyRequest) -> ImportKeyResponse`
- `DeleteKey(DeleteKeyRequest) -> DeleteKeyResponse`
- `ListKeys(ListKeysRequest) -> ListKeysResponse`
- `RotateKey(RotateKeyRequest) -> RotateKeyResponse`

**Cryptographic Operations:**
- `Sign(SignRequest) -> SignResponse`
- `Verify(VerifyRequest) -> VerifyResponse`
- `Encrypt(EncryptRequest) -> EncryptResponse`
- `Decrypt(DecryptRequest) -> DecryptResponse`
- `Hash(HashRequest) -> HashResponse`

**Administrative:**
- `CreateNamespace(CreateNamespaceRequest) -> CreateNamespaceResponse`
- `GetAuditLog(GetAuditLogRequest) -> GetAuditLogResponse`
- `CreateBackup(CreateBackupRequest) -> CreateBackupResponse`
- `RestoreBackup(RestoreBackupRequest) -> RestoreBackupResponse`

### Client Libraries

```rust
// Rust client example
use tonic::transport::Channel;
use hsm_proto::hsm_service_client::HsmServiceClient;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let channel = Channel::from_static("https://hsm.example.com:50051")
        .tls_config(tls_config)?
        .connect()
        .await?;

    let mut client = HsmServiceClient::new(channel);

    let request = tonic::Request::new(GenerateKeyRequest {
        namespace: "production".to_string(),
        key_id: "api-signing-key".to_string(),
        algorithm: Algorithm::Ed25519 as i32,
        ..Default::default()
    });

    let response = client.generate_key(request).await?;
    println!("Generated key: {:?}", response.get_ref());

    Ok(())
}
```

## Deployment

### Kubernetes

[`deploy/kubernetes`](deploy/kubernetes) starts one server that keeps its keys on a volume.

1. Build the image with the `Dockerfile`, and put its name into `statefulset.yaml`.
2. Replace the certificates and the master key in `secret.yaml`.
3. List your clients in `clients.toml` ([authentication.md](docs/authentication.md)).
4. Start the server:

```bash
kubectl apply -k deploy/kubernetes
```

### Docker Compose

```yaml
services:
  hsm:
    build: .
    ports:
      - "8443:8443"
      - "9090:9090"
    volumes:
      - data:/data/hsm
      - ./certs:/etc/hsm/certs:ro
      - ./clients.toml:/etc/hsm/clients.toml:ro
      - ./master-key:/secrets/master-key:ro
    environment:
      HSM_TLS_CERT: /etc/hsm/certs/server.crt
      HSM_TLS_KEY: /etc/hsm/certs/server.key
      HSM_TLS_CA: /etc/hsm/certs/client-ca.crt
      HSM_CLIENTS_FILE: /etc/hsm/clients.toml
      HSM_DATA_DIR: /data/hsm
      HSM_MASTER_KEY_FILE: /secrets/master-key
volumes:
  data:
```

The server runs as user 1000, which has to be able to read these files.

## Performance

### Benchmarks

Measured on Apple M1 Pro (single-threaded):

| Operation                | Throughput        | Latency (p99) |
|--------------------------|-------------------|---------------|
| Ed25519 Sign             | 12,000 ops/sec    | 0.2 ms        |
| Ed25519 Verify           | 8,500 ops/sec     | 0.3 ms        |
| ECDSA P-256 Sign         | 3,200 ops/sec     | 0.8 ms        |
| AES-256-GCM Encrypt      | 850 MB/sec        | 0.1 ms        |
| Key Generation (Ed25519) | 9,000 ops/sec     | 0.3 ms        |

Run benchmarks:
```bash
cargo bench --workspace
```

### Optimization Tips

1. **Batch Operations**: Use batch APIs for multiple operations
2. **Session Reuse**: Keep sessions alive to avoid re-authentication
3. **Connection Pooling**: Maintain persistent gRPC connections

## Development

### Project Structure

```
hsm/
├── crates/
│   ├── crypto-engine/      # Cryptographic primitives
│   ├── key-manager/        # Key lifecycle management
│   ├── auth/               # Authentication, RBAC, OIDC
│   ├── grpc-api/           # gRPC server implementation
│   ├── rest-api/           # REST server implementation
│   ├── audit/              # Audit logging & tamper detection
│   ├── metrics/            # Prometheus metrics
│   ├── storage/            # Encrypted storage backend
│   ├── backup/             # Backup & recovery
│   ├── config/             # Configuration management
│   ├── hsm-server/         # Main binary
│   ├── blockchain/         # HD keys, EIP-191/712, multi-chain
│   ├── validator/          # Anti-slashing for ETH/Babylon
│   ├── wasm-policy/        # WASM policy engine
│   ├── webhooks/           # Event delivery system
│   ├── verification/       # Z3 solver experiments, not used by the HSM
│   ├── zk-proofs/          # Zero-knowledge proofs
│   ├── hardware-backend/   # Seals keys with AWS KMS (library only)
│   ├── pkcs11-bridge/      # PKCS#11 interface
│   ├── secrets/            # Secret management
│   ├── kmip-server/        # KMIP protocol support
│   ├── cluster/            # Parts of a cluster, not used by the server
│   ├── bridge-monitor/     # Cross-chain bridge monitoring
│   └── time/               # Timestamps and durations
├── docs/
│   ├── architecture/       # Design documents
│   └── phases/             # Implementation plans
├── .claude/                # Claude Code configuration
│   ├── skills/             # Custom development skills
│   └── settings.json       # Hooks and preferences
└── config/                 # Example configurations
```

### Running Tests

```bash
# All tests
cargo test --workspace

# Specific module
cargo test -p crypto-engine

# Integration tests
cargo test --test integration_tests

# With output
cargo test -- --nocapture

# Performance tests (with warnings, not failures)
cargo test performance
```

### Code Quality

```bash
# Format code
cargo fmt --all

# Linting
cargo clippy --all -- -D warnings

# Security audit
cargo audit

# Test coverage
cargo install cargo-llvm-cov
cargo llvm-cov --workspace --lib --summary-only

# Generate HTML coverage report
cargo llvm-cov --workspace --lib --html
open target/llvm-cov/html/index.html

# Check for outdated dependencies
cargo outdated

# Fuzzing (crypto-engine only)
cd crates/crypto-engine
cargo fuzz run fuzz_ed25519_sign
```

### Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Make your changes
4. Run tests (`cargo test --workspace`)
5. Run clippy (`cargo clippy --all -- -D warnings`)
6. Commit your changes (`git commit -m 'add amazing feature'`)
7. Push to the branch (`git push origin feature/amazing-feature`)
8. Open a Pull Request

**Code Style:**
- Follow Rust standard formatting (`cargo fmt`)
- Write comprehensive tests for new features
- Update rustdoc documentation for API changes (use `///` for functions, `//!` for modules)
- Include examples in documentation where applicable
- Document security considerations for crypto/auth code
- Remove trivial comments - prefer self-documenting code

## Security Considerations

### Threat Model

**Protected Against:**
- Unauthorized access to key material
- Tampering with audit logs
- Replay attacks
- Session hijacking
- Insider threats (via RBAC and audit)

**Not Protected Against:**
- Memory attacks on running process (use hardware HSM for this)
- Physical access to storage media (encryption at rest mitigates)
- Compromise of CA private key (rotate CA periodically)
- Side-channel attacks (constant-time crypto used where possible)

### Known Vulnerabilities

**RUSTSEC-2024-0398: Shamir Secret Sharing Coefficient Bias**
- **Affected**: Backup and recovery using Shamir's Secret Sharing
- **Issue**: Potential bias in polynomial coefficients during secret splitting
- **Mitigation**: No upstream fix available. Consider additional randomness sources for critical key splits
- **Reference**: https://rustsec.org/advisories/RUSTSEC-2024-0398

The advisories above carry security-relevant mitigations. Every accepted advisory, with the
dependency path that pulls it in and the reason it is accepted, is listed in
[`.cargo/audit.toml`](.cargo/audit.toml). CI runs `cargo audit --deny unsound` against that
list: vulnerabilities and unsound advisories fail the build, and unmaintained notices are
reported as warnings.

### Best Practices

1. **Key Rotation**: Rotate KEK and data keys regularly
2. **Access Control**: Use least-privilege RBAC policies
3. **Audit Review**: Monitor audit logs for suspicious activity
4. **Backup Security**: Store backups in separate, secure location
5. **TLS Configuration**: Use strong cipher suites and TLS 1.3+
6. **Rate Limiting**: Configure appropriate rate limits per namespace
7. **Monitoring**: Set up alerts for metric anomalies

### Compliance

This HSM implementation can help meet requirements for:
- **PCI DSS**: Key management and audit logging
- **HIPAA**: Encryption at rest and access controls
- **SOC 2**: Audit trails and access management
- **GDPR**: Data encryption and access logging

## Troubleshooting

### Common Issues

**HSM fails to start:**
```bash
# The server writes its log to the standard output. Its last line has the reason
docker compose logs hsm

# List the settings
cargo run --bin hsm-server -- --help

# Check permissions: the server has to be able to write here
ls -la "$HSM_DATA_DIR" "$HSM_AUDIT_DIR"
```

**Authentication failures:**
```bash
# Verify certificates
openssl verify -CAfile ca-cert.pem client-cert.pem

# Check certificate dates, and the name (CN), which has to be in the list of clients
openssl x509 -in client-cert.pem -noout -dates -subject

# The audit log has the reasons for refused sign-ins and requests
grep '"event_type":"authentication"' "$HSM_AUDIT_DIR/audit.log" | tail
```

**Performance degradation:**
```bash
# Check metrics
curl http://localhost:9090/metrics | grep hsm_operation_duration

# Monitor resource usage
htop

# Check storage I/O
iostat -x 1
```

## License

Dual-licensed under your choice of:

- MIT License ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)

## Acknowledgments

Built with:
- [RustCrypto](https://github.com/RustCrypto) - Cryptographic implementations
- [Tonic](https://github.com/hyperium/tonic) - gRPC framework
- [Tokio](https://github.com/tokio-rs/tokio) - Async runtime
- [Prometheus](https://prometheus.io/) - Metrics and monitoring

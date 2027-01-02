# hsm

[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
[![Rust Version](https://img.shields.io/badge/rust-1.98%2B-orange.svg)](https://www.rust-lang.org)
[![Build Status](https://img.shields.io/badge/build-passing-brightgreen.svg)]()

A production-grade, software-based Hardware Security Module (HSM) implemented in Rust. Designed for cloud-native deployments with enterprise-grade security, auditability, and performance.

## Overview

This HSM provides cryptographic key management and operations as a service, with features typically found in hardware HSMs but implemented in hardened software for Kubernetes environments. It supports multi-tenancy, provides tamper-evident audit logs, and offers comprehensive key lifecycle management.

**Key Capabilities:**
- Key generation, signatures and their verification
- Multi-tenant namespace isolation with RBAC
- Tamper-evident audit trail using hash chains and Merkle trees
- mTLS client authentication
- Web console, with the same certificates
- Prometheus metrics and health checks
- Encrypted key storage with atomic operations
- Master key from Shamir shares, so that no single place has all of it

Other parts are libraries for programs of your own. This page says which ones the server doesn't use.

## Quick Start

### Prerequisites

- Rust 1.98 or later
- Protocol Buffers compiler (`protobuf-compiler`)
- Development files of Z3 (`libz3-dev`), libclang (`libclang-dev`) and OpenSSL (`libssl-dev`)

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

These commands use the server for local development, as started above. In production, clients sign in with a certificate instead ([docs/authentication.md](docs/authentication.md)).

```bash
# Sign in. Only debug builds of the server have this login
TOKEN=$(curl -s http://localhost:8443/auth/dev-login -H 'Content-Type: application/json' \
  -d '{"username": "admin", "password": "dev"}' | jq -r .token)
hsm() { curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' "$@"; }

# Generate a signing key
KEY=$(hsm http://localhost:8443/keys -d '{"algorithm": "ED25519", "purpose": "SIGN"}' | jq -r .key_id)

# Sign data, which is in base64
SIGNATURE=$(hsm "http://localhost:8443/keys/$KEY/sign" -d '{"data": "SGVsbG8gV29ybGQ="}' | jq -r .signature)

# Verify the signature
hsm "http://localhost:8443/keys/$KEY/verify" \
  -d "{\"data\": \"SGVsbG8gV29ybGQ=\", \"signature\": \"$SIGNATURE\"}"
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

The server creates keys of these types, signs with them, and verifies the signatures:

- **Ed25519**
- **ECDSA**: P-256 and P-384
- **RSA**: 2048, 3072 and 4096 bits, with PKCS#1 v1.5 padding

The library `crates/crypto-engine` has more, which the server doesn't offer:

- **Signatures**: RSA-PSS, ECDSA and Schnorr with secp256k1, BLS12-381
- **Encryption**: AES-GCM and AES-CBC with 128 and 256 bits
- **Key derivation**: HKDF, PBKDF2, Argon2
- **Hashing**: SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-512

### Blockchain & Web3

In the libraries `crates/blockchain` and `crates/validator`. The server doesn't offer this.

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

In the library `crates/wasm-policy`. The server doesn't use it.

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
- **Rate Limiting**: 100 requests per second for each client, 1,000 for each namespace and 10,000 in total

#### Authorization
- **RBAC (Role-Based Access Control)**: Fine-grained permissions system
  - `admin`: Everything in its namespace, such as deleting keys
  - `operator`: Create, rotate and use keys
  - `user`: Use keys
  - `auditor`: Read-only access to the audit log and the metadata of keys
- **ACLs (Access Control Lists)**: The library `hsm-auth` has restrictions for single keys. The REST API can't set them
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
- **Encryption-at-Rest**: AES-256-GCM with the master key for all key material
- **Master Key**: 256 bits from Shamir shares, a file or the environment. The server doesn't store it
- **Atomic Writes**: Write-ahead logging ensures consistency
- **Journaling**: Crash recovery via journal replay

#### Backup & Recovery
The server makes no backups. Back up its volume, for example with snapshots. The keys on it are encrypted, so keep the master key in another place.

- **Shamir's Secret Sharing**: The master key can be split into N shares, of which the server needs M to start
- **Encrypted Export**: The library `crates/backup` has full and incremental backups, encrypted with a password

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
- **Liveness**: `/live` on port 9090 answers as long as the server is running
- **Readiness**: `/health` on port 9090 says whether the server works, and shows its version and the number of sessions
- **For clients**: port 8443 has `/health` and `/ready`. They need a client certificate, like every request to this port

## Architecture

The HSM has 24 crates. One of them is the server, `hsm-server`. It uses `rest-api`, `auth`, `key-manager`, `crypto-engine`, `storage`, `audit`, `metrics`, `webhooks`, `time` and, for the master key, `backup`. The others are libraries for programs of your own:

```
┌───────────────────────────── hsm-server ─────────────────────────────┐
│  REST API and web console (8443)    │    Metrics and health (9090)   │
├──────────────────────────────────────────────────────────────────────┤
│  Client certificates  │  Sessions  │  Roles  │  Rate limits          │
├──────────────────────────────────────────────────────────────────────┤
│  Key manager  │  Crypto engine  │  Audit log  │  Webhooks            │
├──────────────────────────────────────────────────────────────────────┤
│  Encrypted storage  │  Master key from Shamir shares                 │
└──────────────────────────────────────────────────────────────────────┘
┌──────────────── Libraries that the server doesn't use ───────────────┐
│  APIs           gRPC, KMIP, PKCS#11                                  │
│  Access         OpenID Connect, one-time passwords, WASM policies    │
│  Blockchains    HD keys, signing for many chains, validators         │
│  Keys           Encrypted backups, sealing with AWS KMS              │
│  Experiments    Zero-knowledge proofs, Z3 solver, parts of a cluster │
└──────────────────────────────────────────────────────────────────────┘
```

### Module Responsibilities

**Core HSM:**
| Module | Purpose | Key Types |
|--------|---------|-----------|
| **crypto-engine** | Cryptographic primitives | `Ed25519Engine`, `RsaEngine`, `AesGcmEngine` |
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
| **blockchain** | HD keys, chain signing | `ExtendedPrivateKey`, `Eip191Message`, `Eip712TypedData`, `StarkPrivateKey` |
| **validator** | Anti-slashing protection | `SlashingProtectionDb`, `EthereumValidator`, `BabylonValidator` |

**Policy & Events:**
| Module | Purpose | Key Types |
|--------|---------|-----------|
| **wasm-policy** | Custom WASM policies | `PolicyEngine`, `PolicyContext`, `PolicyDecision` |
| **webhooks** | Signed requests to your own addresses. The server sends only test events | `WebhookDispatcher`, `WebhookRegistry` |

**APIs & Protocols:**
| Module | Purpose | Key Types |
|--------|---------|-----------|
| **grpc-api** | gRPC server (library only) | `GrpcServer` |
| **rest-api** | REST server | `RestApiServer` |
| **kmip-server** | KMIP protocol (library only) | `KmipServer` |
| **pkcs11-bridge** | PKCS#11 interface with keys of its own (library only) | `Pkcs11Config`, `Session` |

**Advanced:**
| Module | Purpose | Key Types |
|--------|---------|-----------|
| **verification** | Z3 solver experiments, not used by the HSM | `BoundedChecker` |
| **zk-proofs** | Zero-knowledge proofs | `EventProofSystem`, `MerkleProofSystem` |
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
cargo doc -p hsm-crypto-engine --no-deps --open
cargo doc -p hsm-audit --no-deps --open
cargo doc -p hsm-key-manager --no-deps --open
```

The pages are in `target/doc`.

### REST API

The documentation of [`crates/rest-api`](crates/rest-api/src/lib.rs) lists all addresses, with what the server promises when it changes a key.

There are SDKs for TypeScript, Python, Go and Rust: [docs/sdks.md](docs/sdks.md).

### gRPC API

The library `crates/grpc-api` has a gRPC service with its own functions, which [`hsm.proto`](crates/grpc-api/proto/hsm.proto) defines. The server doesn't start it.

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

1. **Session Reuse**: Keep a session instead of signing in for each request
2. **Connection Reuse**: Keep connections open, because a TLS handshake takes longer than a signature

The [SDKs](docs/sdks.md) do both by themselves.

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
├── deploy/kubernetes/      # Kubernetes files
├── sdks/                   # Client libraries
└── ui/                     # Web console
```

### Running Tests

```bash
# All tests
cargo test --workspace

# Specific module
cargo test -p hsm-crypto-engine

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

# Fuzzing (crypto-engine and auth)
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

1. **Key Rotation**: Rotate the keys regularly. The master key of a store can't be changed
2. **Access Control**: Give each client only the role that it needs
3. **Audit Review**: Monitor audit logs for suspicious activity
4. **Backup Security**: Store backups in separate, secure location
5. **Certificates**: Use an authority that issues certificates only for clients of the HSM
6. **Monitoring**: Set up the [alerts](crates/metrics/README.md#alerts)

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

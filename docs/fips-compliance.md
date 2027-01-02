# FIPS 140-3

FIPS 140-3 is the U.S. government standard for cryptographic modules. The HSM is not validated, and `hsm-server` has no FIPS mode. It doesn't start if `HSM_FIPS_MODE` is on.

The crate `hsm-crypto-engine` has a module `fips` with parts for such a mode: lists of the approved algorithms, self-tests, and a random number generator. A program can ask it whether an algorithm is approved. The other functions of the crate don't ask, so they accept every algorithm. This page describes the module.

## Starting the Module

```rust
use hsm_crypto_engine::fips::FipsMode;

let fips = FipsMode::initialize()?;
assert!(fips.is_enabled());
assert!(fips.self_test_passed());
```

## Approved Algorithms

### Symmetric Encryption

| Algorithm | Key Sizes | Standard |
|-----------|-----------|----------|
| AES-GCM | 128, 192, 256 | SP 800-38D |
| AES-CBC | 128, 192, 256 | SP 800-38A |
| AES-CTR | 128, 192, 256 | SP 800-38A |

### Hash Functions

| Algorithm | Output Size | Standard |
|-----------|-------------|----------|
| SHA-256 | 256 bits | FIPS 180-4 |
| SHA-384 | 384 bits | FIPS 180-4 |
| SHA-512 | 512 bits | FIPS 180-4 |
| SHA-512/256 | 256 bits | FIPS 180-4 |
| SHA3-256 | 256 bits | FIPS 202 |
| SHA3-384 | 384 bits | FIPS 202 |
| SHA3-512 | 512 bits | FIPS 202 |
| SHAKE128 | variable | FIPS 202 |
| SHAKE256 | variable | FIPS 202 |

### Digital Signatures

| Algorithm | Key Sizes | Standard |
|-----------|-----------|----------|
| RSA | 2048, 3072, 4096 | FIPS 186-5 |
| ECDSA P-256 | 256 bits | FIPS 186-5 |
| ECDSA P-384 | 384 bits | FIPS 186-5 |
| ECDSA P-521 | 521 bits | FIPS 186-5 |
| Ed25519 | 256 bits | FIPS 186-5 |
| Ed448 | 448 bits | FIPS 186-5 |

### Message Authentication

| Algorithm | Standard |
|-----------|----------|
| HMAC-SHA256 | FIPS 198-1 |
| HMAC-SHA384 | FIPS 198-1 |
| HMAC-SHA512 | FIPS 198-1 |
| CMAC-AES | SP 800-38B |

### Key Derivation

| Algorithm | Standard |
|-----------|----------|
| HKDF | SP 800-56C |
| PBKDF2 | SP 800-132 |
| SP800-108 KDF | SP 800-108 |

### Key Agreement

| Algorithm | Standard |
|-----------|----------|
| ECDH P-256 | SP 800-56A |
| ECDH P-384 | SP 800-56A |
| ECDH P-521 | SP 800-56A |
| X25519 | SP 800-186 |
| X448 | SP 800-186 |
| DH | SP 800-56A |

### Random Number Generation

| Algorithm | Standard |
|-----------|----------|
| HMAC_DRBG | SP 800-90A |
| CTR_DRBG | SP 800-90A |
| Hash_DRBG | SP 800-90A |

## Non-Approved Algorithms

For these algorithms, `require_approved` returns an error:

- ChaCha20 / ChaCha20-Poly1305
- BLAKE2 / BLAKE3
- secp256k1 (Bitcoin/Ethereum curve)
- BLS12-381
- Argon2 / scrypt
- SHA-1 (except signature verification)

## Verification-Only Algorithms

SHA-1 is approved only for signature verification (legacy compatibility):

```rust
// allowed - verifying old signatures
fips.require_for_operation(Algorithm::Sha1, true)?;  // for_verification = true

// rejected - creating new signatures
fips.require_for_operation(Algorithm::Sha1, false)?; // error!
```

## Self-Tests

### Power-On Self-Tests (POST)

`FipsMode::initialize()` runs them, and returns an error if one fails:

| Test | Description |
|------|-------------|
| AES-256-GCM KAT | encrypt/decrypt round-trip |
| SHA-256 KAT | known answer test |
| SHA-384 KAT | known answer test |
| SHA-512 KAT | known answer test |
| HMAC-SHA256 KAT | mac generation and verification |
| DRBG health | continuous output test |

### Conditional Self-Tests

Triggered on-demand or after errors:

```rust
fips.run_conditional_test()?;
```

### Random Number Generator

- When it starts, the DRBG checks that two outputs in a row differ. Otherwise, `FipsMode::initialize()` returns an error.
- It takes fresh entropy after 2^20 requests.

## Module Integrity

`FipsMode::initialize()` also checks the integrity of the module. If this check fails, it only writes a warning to the log. A program can run the check itself:

```rust
use hsm_crypto_engine::fips::IntegrityChecker;

let checker = IntegrityChecker::new();
let result = checker.verify()?;
assert!(result.passed);
```

For production FIPS validation, embed the expected HMAC at build time:

```rust
let checker = IntegrityChecker::new()
    .with_expected_hmac(EMBEDDED_HMAC);
```

## Audit Logging

A program can keep a log of what it does with the module. Nothing is logged by itself:

```rust
use hsm_crypto_engine::fips::{FipsAuditLog, FipsAuditEventType};

let log = FipsAuditLog::new();

log.log_success(FipsAuditEventType::KeyGeneration, Some("AES-256"));
log.log_failure(FipsAuditEventType::AlgorithmNotApproved, "ChaCha20 rejected");

// export for compliance
let json = log.export_json()?;
```

### Event Types

| Category | Events |
|----------|--------|
| Module Lifecycle | init start/complete/failed, shutdown |
| Self-Tests | start, passed, failed, conditional |
| Integrity | check start/passed/failed |
| DRBG | instantiate, reseed, generate, health failed |
| Crypto Operations | key gen/destroy/import/export, encrypt/decrypt, sign/verify |
| Security | algorithm rejected, key length rejected, access denied, error state |

### Security-Critical Events

These events indicate potential security issues:

- `SelfTestFailed`
- `IntegrityCheckFailed`
- `DrbgHealthFailed`
- `AlgorithmNotApproved`
- `AuthenticationFailure`
- `ErrorStateEntered`

## Error Handling

`FipsMode::initialize()` returns an error if a self-test fails. If one fails later, `run_conditional_test` returns an error, and the status changes to `Error`. From then on, this `FipsMode` allows nothing:

- No algorithm is approved or can be used: `is_approved` and `can_use` return `false`, and every other check returns `FipsError::ErrorState`.
- `generate_random` returns an error and no random numbers.

`enter_error_state` has the same effect, for a fault that the program finds itself.

To start again, make a new `FipsMode`:

```rust
let fips = FipsMode::initialize()?; // runs POST again
```

## API Usage

### Check Algorithm Approval

```rust
use hsm_crypto_engine::fips::{FipsMode, Algorithm};

let fips = FipsMode::initialize()?;

// check if approved
if fips.is_approved(Algorithm::Aes256) {
    // use it
}

// or require it (returns error if not approved)
fips.require_approved(Algorithm::Aes256)?;

// check for specific operation
fips.require_for_operation(Algorithm::Sha1, true)?; // verification only
```

### Validate Key Length

```rust
// ensure key meets FIPS requirements
fips.validate_key_length(Algorithm::Rsa2048, 2048)?; // ok
fips.validate_key_length(Algorithm::Rsa2048, 1024)?; // error!
```

### Generate Random Numbers

```rust
// use FIPS DRBG
let mut random_bytes = [0u8; 32];
fips.generate_random(&mut random_bytes)?;
```

## Certification Status

The module has no certificate. Formal CMVP certification requires:

1. Submission to accredited testing laboratory
2. Cryptographic algorithm validation (CAVP)
3. Module validation testing
4. CMVP review and certificate issuance

Current status: **not yet submitted for validation**

## References

- [FIPS 140-3](https://csrc.nist.gov/publications/detail/fips/140/3/final)
- [SP 800-140C: CMVP Approved Security Functions](https://csrc.nist.gov/publications/detail/sp/800-140c/final)
- [CAVP Algorithm Validation](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program)
- [CMVP Validated Modules](https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules)

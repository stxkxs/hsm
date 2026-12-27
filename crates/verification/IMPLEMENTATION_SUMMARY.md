# Implementation notes

[README.md](README.md) says what the checks mean. This document is for changing them.

## Files

| File | Content |
|---|---|
| `src/bounded_check.rs` | `BoundedChecker`, which asks Z3 a question, and `VerificationResult` |
| `src/smt_encoder.rs` | `FiniteFieldEncoder`, which builds the formulas, and the constants of the Ed25519 and P-256 fields |
| `src/ed25519.rs`, `src/ecdsa.rs`, `src/rsa.rs`, `src/shamir.rs` | The checks |
| `src/lib.rs` | `VerificationContext`, which runs a closure with a time limit of 60 seconds for each question |
| `tests/integration_tests.rs` | Runs every check |
| `benches/verification_benches.rs` | Measures how long the solver takes |

## Asking for every value or for one

- `BoundedChecker::verify_property_forall` asks Z3 for a value that breaks the formula. If there is none, the formula is true for every value.
- `BoundedChecker::verify_property` asks Z3 for a value that makes the formula true. If there is one, the result is `Verified`.

A check that is meant to prove something needs the first one. The checks in `shamir.rs` use the solver directly and ask the second question.

## Simplifications

- `FiniteFieldEncoder::mod_exp` multiplies the base by the exponent instead of calculating a power. No check uses it.
- `FiniteFieldEncoder::bv_from_biguint` returns 0 for a value that needs more than 64 bits. The constants of both fields do. No check uses it.
- `FiniteFieldEncoder::ct_eq` builds a formula for equality. A formula has no running time, so it can't show that a comparison is constant-time.
- `Ed25519Field` and `P256Field` hold the real constants. The checks create them, but use 2^52 instead.
- `verify_encryption_roundtrip`, `verify_signature_soundness` and `verify_collision_resistance` in `bounded_check.rs` take the operation to check as a parameter. No check uses them.
- `Cargo.toml` lists libraries for cryptography, such as `ed25519-dalek`, `p256` and `rsa`. No code in the crate uses them.

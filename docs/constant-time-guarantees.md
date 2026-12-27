# Constant-Time Guarantees

If the time that an operation takes depends on a secret, an attacker who can measure that time can learn the secret. Code is constant-time when no branch, memory address or loop length depends on a secret.

This document says which parts of the crypto engine are tested for this, which are not, and what its libraries say about themselves.

## What is tested

`crates/crypto-engine/tests/timing_tests.rs` times an operation on two classes of input and fails if the time depends on the class.

| Operation | First class | Second class |
|---|---|---|
| `ct_compare` | Equal tags | One random byte differs |
| `ct_compare` | The first byte differs | The last byte differs |
| `ct_compare`, slices of different lengths | The shorter slice matches the start of the longer one | The first byte differs |
| `ct_verify_tag` | One bit differs | Every bit differs |
| `ct_verify_signature` | The first byte differs | The last byte differs |
| `ct_select` | The condition is true | The condition is false |
| AES-256-GCM decryption | Forged tag, first byte wrong | Forged tag, last byte wrong |

The tests are part of `cargo test`, which CI runs. To time release code and see the measurements:

```bash
cargo test --release -p hsm-crypto-engine --test timing_tests -- --nocapture
```

### How a test decides

The method is dudect, from "Dude, is my code constant time?" (see the references). One round takes 100,000 timings, with the two classes in random order. Welch's t-test compares the classes over all timings, and again with the slowest timings cut off at 100 different points. A t value of 4.5 or more, in either direction, counts as a difference.

A busy machine can push one round over the limit by chance. A test fails when three rounds in a row are over it.

A control test times a comparison that stops at the first difference. If the measurement misses that, the control fails, because the other results would mean nothing.

The optimiser can turn constant-time source code into a branch, and does so mostly at level 3. The workspace manifest therefore compiles `hsm-crypto-engine` with `opt-level = 3` in every build, not only in release builds.

### What a pass means

A pass means that 100,000 timings on one machine showed no difference between two classes of input. It is not a proof. A smaller difference, another processor, another compiler or other inputs can still leak.

## What is not tested

- **Operations on keys.** No test varies a key, so none covers signing, RSA decryption, key agreement or key derivation. The HSM relies on its libraries there.
- **Caches, branch prediction and speculative execution.** The tests measure total time only.
- **Other processors.** CI runs on x86-64.
- **Physical attacks and attackers who control the kernel or hypervisor.** Power analysis, electromagnetic emissions and fault injection are out of scope.

## The helpers

`hsm_crypto_engine::constant_time` has these functions. Their timing may depend on lengths, which are public.

| Function | Result |
|---|---|
| `ct_compare(a, b)` | Whether the slices are equal |
| `ct_verify_tag(expected, received)` | The same, for authentication tags |
| `ct_verify_signature(expected, received)` | The same, for the bytes of a signature. It does not verify the signature |
| `ct_select(condition, a, b)` | A copy of `a` if the condition is true, otherwise of `b`. Panics if the lengths differ |
| `ct_zero(data)` | Overwrites the slice with zeros, using `zeroize` so that the compiler keeps the writes |

```rust
use hsm_crypto_engine::constant_time::{ct_compare, ct_select};

let expected = [0x12, 0x34, 0x56, 0x78];
let received = [0x12, 0x34, 0x56, 0x79];
assert!(!ct_compare(&expected, &received));

let chosen = ct_select(true, b"key one", b"key two");
assert_eq!(chosen, b"key one");
```

The comparisons and `ct_select` use the `subtle` crate. AES-GCM decryption does not call `ct_verify_tag`: the `aes-gcm` crate compares the tag itself, also with `subtle`. A valid tag takes longer than a forged one, because the message is then decrypted. The caller learns whether the tag was valid in any case.

## Libraries

These are the libraries' own statements. Apart from the AES-GCM row above, nothing here checks them.

| Library | What it says | Timing advisories |
|---|---|---|
| `aes-gcm` 0.10 with `aes` 0.8 and `polyval` 0.6 | Constant-time, both with CPU instructions and in software. The software version uses no lookup tables | None |
| `ed25519-dalek` 2 with `curve25519-dalek` 4 | Signing is constant-time. Verification is not, and handles only public data | [RUSTSEC-2024-0344](https://rustsec.org/advisories/RUSTSEC-2024-0344.html), fixed in `curve25519-dalek` 4.1.3 |
| `p256`, `p384` and `k256` 0.13 | Designed to be constant-time for secrets. For `p256` and `p384`, the compiled code has not been thoroughly assessed | [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html), **not fixed here** |
| `rsa` 0.10 | Hardened against the Marvin attack | [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html), fixed in 0.10 |

**RUSTSEC-2026-0387 affects ECDSA keys.** `p256`, `p384` and `k256` do scalar arithmetic with `crypto-bigint` 0.5, where some operations can branch on a secret, depending on the compiler and the processor. No 0.5 release fixes this. `.cargo/audit.toml` records why the advisory is accepted and what would remove it.

Prefer Ed25519 for new keys. Where RSA is required, prefer PSS: PKCS#1 v1.5 is a legacy padding scheme.

## Rules for new code

1. Compare secrets with `ct_compare` or `subtle::ConstantTimeEq`, never with `==`.
2. Choose between secrets with `ct_select` or `subtle::ConditionallySelectable`. A hand-written mask is not enough: the optimiser can see that it has two possible values and turn it into a branch.
3. Never let a secret decide an array index or the length of a loop.
4. Wipe secrets with `zeroize`.
5. Give every new helper a timing test. Its two classes are the inputs that an attacker would want to tell apart.

## References

- Reparaz, Balasch and Verbauwhede, ["Dude, is my code constant time?"](https://eprint.iacr.org/2016/1123) (2017)
- Kario, ["The Marvin Attack"](https://people.redhat.com/~hkario/marvin/) (2023)
- [`subtle`](https://docs.rs/subtle/) and [`zeroize`](https://docs.rs/zeroize/)

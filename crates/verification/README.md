# hsm-verification

This crate checks 17 small formulas about signature schemes and secret sharing with the Z3 solver.

**No check runs or models the HSM's own code, and no other crate uses this one.** A passing check says nothing about the HSM's keys, signatures or secret shares. [How the code is checked](../../docs/formal-proofs/security-model.md#how-the-code-is-checked) lists what does test the HSM.

## What a pass means

A check reports `Verified` in one of two cases:

- **Every value:** the formula is true for every value. Only `verify_scalar_mult_properties` asks this.
- **One value:** the formula is true for at least one value. All other checks ask this. Their pass does not prove the property that their name suggests.

## The checks

Numbers are 256 bits wide unless the table says otherwise. The checks use 2^52 in place of the real size of the group.

### Ed25519

| Check | Formula | True for |
|---|---|---|
| `verify_scalar_mult_properties` | `k1 + k2 = k2 + k1` and `k1 * k2 = k2 * k1`, modulo 2^52 | Every value |
| `verify_signature_soundness` | A private key is below 2^52 | One value |
| `verify_hash_properties` | Two variables, `hash1` and `hash2`, are equal. No hash is computed | One value |
| `verify_verification_equation` | `S` and `H` are below 2^52. The equation is not part of the formula | One value |

### ECDSA

| Check | Formula | True for |
|---|---|---|
| `verify_nonce_uniqueness` | If two messages differ, their nonces differ. Nothing connects a nonce to its message | One value |
| `verify_signature_equation` | `r` and `s` are above 0 and below 2^52. The equation is not part of the formula | One value |
| `verify_low_s_requirement` | `s` is at most 2^51 | One value |
| `verify_nonce_reuse_attack_prevention` | Two nonces differ | One value |

### RSA

| Check | Formula | True for |
|---|---|---|
| `verify_rsa_correctness` | The message is below the modulus, and the modulus is above 1 (64 bits). No power is computed | One value |
| `verify_pkcs1v15_padding_format` | The first byte is 0, the second is 2, and the padding is at least 8 long | One value |
| `verify_constant_time_padding_check` | Comparing a number with 2 gives 1 or 0 (8 bits). It says nothing about time | One value |
| `verify_pss_padding_format` | The length of the salt is at most 64 | One value |
| `verify_signature_soundness` | The signature is below the modulus, and the modulus is above 1 (64 bits) | One value |

### Shamir's secret sharing

These checks use whole numbers. The HSM shares secrets with the `sharks` crate, which calculates in GF(256).

| Check | Formula | True for |
|---|---|---|
| `verify_polynomial_construction` | Two variables, the secret and the constant term, are equal | One value |
| `verify_lagrange_interpolation` | On a line, `2 * y1 - y2` is the value at 0, where `y1` and `y2` are the values at 1 and 2 | One value |
| `verify_information_theoretic_security` | The shares (1, 10) and (2, 20) fit one quadratic polynomial with the secret 42 and another with the secret 100 | One value |
| `verify_share_consistency` | On a quadratic polynomial, the shares 1, 2, 3 and the shares 1, 3, 5 give the same secret | One value |

## Running the checks

The crate needs the Z3 library with its header, and `libclang`:

```bash
# macOS
brew install z3 llvm

# Debian, Ubuntu
sudo apt-get install libz3-dev libclang-dev
export Z3_SYS_Z3_HEADER=/usr/include/z3.h

cargo test -p hsm-verification
cargo bench -p hsm-verification
```

`.cargo/config.toml` holds the path that Homebrew uses for `z3.h`. Other systems need `Z3_SYS_Z3_HEADER`.

CI runs the tests as part of `cargo test --all`.

```rust
use hsm_verification::ed25519::Ed25519Verifier;

for (name, result) in Ed25519Verifier::verify_all()? {
    println!("{name}: {result:?}");
}
```

[IMPLEMENTATION_SUMMARY.md](IMPLEMENTATION_SUMMARY.md) has notes on the code.

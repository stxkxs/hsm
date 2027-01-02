# Security model

The formal model in `coq/` describes the HSM as four ideal parts. This document explains the parts, lists where they differ from the code, and says how the code itself is checked.

The model proves nothing about the HSM. [VERIFICATION_STATUS.md](VERIFICATION_STATUS.md) gives the state of every statement.

## The four parts

| Part | File in `coq/` | Operations in the model | Related code |
|---|---|---|---|
| `F_crypto` | `crypto_ideal_functionality.v` | `ideal_sign`, `ideal_verify`, `ideal_encrypt`, `ideal_decrypt`, `ideal_hash` | `crates/crypto-engine` |
| `F_keymgmt` | `keymgmt_ideal_functionality.v` | `ideal_generate_key`, `ideal_get_key`, `ideal_delete_key`, `ideal_rotate_key` | `crates/key-manager`, `crates/storage` |
| `F_auth` | `auth_ideal_functionality.v` | `ideal_authenticate`, `create_session`, `validate_session`, `ideal_authorize` | `crates/auth` |
| `F_audit` | `audit_ideal_functionality.v` | `ideal_log`, `get_logs`, `verify_log_integrity` | `crates/audit` |

The operations are defined. The parts themselves are not: `F_crypto`, `F_keymgmt`, `F_auth` and `F_audit` are names without a definition, and nothing connects them to the operations.

`composition_theorem.v` combines the four names into one:

```
HSM_ideal = F_auth ∘ F_keymgmt ∘ F_crypto ∘ F_audit
```

No statement uses `HSM_ideal`. [proof-sketches/composition-proof.md](proof-sketches/composition-proof.md) describes the argument that a proof would follow.

## Attackers in the model

`uc_framework.v` describes two attackers. `DolevYaoAdversary` controls the network and has no valid certificate. `MaliciousClient` has a valid certificate and no control of the network. No statement uses either of them.

[threat-model.md](threat-model.md) covers the attackers that the code defends against.

## Where the model differs from the HSM

| Subject | In the model | In the HSM |
|---|---|---|
| Checking a signature | Compares lengths with those of earlier signatures | Runs the signature algorithm |
| Who can use a key | Only clients on the key's access list, which starts with the owner | Every client of the namespace whose role allows the operation, unless the key's access list is restricted |
| Who can delete a key | Only its owner | Every client of the namespace whose role allows it, which is `admin` |
| Rotating a key | The old key stays active | The old key is deactivated |
| Expiry | Stored, never checked | Checked each time the key is used |
| Limits on what a key may do | None | Signing, encrypting and the number of operations can be limited |
| Roles | A client has one role. Without a role it counts as `user` | A client can have several roles. Without a role it may do nothing |
| Sessions | Tied to the client's IP address | The REST API checks the session's token, its expiry and the client's certificate, not the address |
| Checking the audit log | Compares the lengths of hashes | `HashChain` and the verifier in `crates/audit` compare the hashes |

## How the code is checked

| Check | In CI | What it covers |
|---|---|---|
| Unit, integration and property tests | Yes | The behaviour of every crate. CI skips the performance and stress tests |
| Timing tests | Yes | Comparisons, selection and AES-GCM tags. See [constant-time-guarantees.md](../constant-time-guarantees.md) |
| `cargo clippy`, `cargo fmt` | Yes | Common mistakes and formatting |
| `cargo audit` | Yes | Dependencies with a known vulnerability, or known to be unsound |
| `npm audit` | Yes | Packages of the web console with a high or critical known vulnerability |
| `crates/verification` | Yes, as part of the tests | Formulas about signature schemes and secret sharing. They don't involve the HSM's code |
| Fuzz targets in `crates/auth/fuzz` and `crates/crypto-engine/fuzz` | No | Parsing, signing, encryption and roles with random input |
| `scripts/valgrind_check.sh` | No | Memory errors and leaks |
| The model in this directory | No | Nothing in the code |

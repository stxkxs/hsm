# Status of every statement in the model

Each statement in `coq/` is in one of three states:

- **Proven**: Rocq has checked a complete proof.
- **Open**: the statement ends in `Admitted`, so Rocq accepts it without a proof.
- **Assumed**: the statement is an `Axiom` or a `Parameter`, which has no proof by design.

| State | Count |
|---|---|
| Proven | 2 |
| Open | 18 (17 theorems and lemmas, 1 definition) |
| Assumed | 37 (10 axioms, 27 parameters) |

No statement says that the HSM, or any part of it, realizes an ideal functionality.

## What the two proofs say

- `authentication_correctness`: if a certificate passes the model's check, the model's sign-in returns an identity. The part of that check that looks at the certificate's signature is an assumption.
- `UCPreservesProperty`: if an ideal functionality has a property, then it has that property. The lemma repeats its own assumption and says nothing about a real protocol.

## Open statements that are false

Rocq 9.1.1 accepts a proof that each of these is wrong:

- `signature_unforgeability`. The model's `ideal_verify` compares the lengths of the message and the signature with those of earlier signatures, and not their content. Once a key has signed one message, any signature of the same length is accepted for any message of the same length.
- `deleted_key_non_recovery`. The statement covers every state, including one where a key is stored and also marked as deleted. The model's `ideal_get_key` returns such a key, because it does not look at the list of deleted keys.

`hash_chain_integrity` cannot be proven as written. `verify_chain` compares the lengths of the hashes and not their content, so there are hash functions for which it accepts a changed log.

Anything can be derived from a false statement. A proof that used one of these would therefore show nothing.

## `uc_framework.v`

| Statement | State | What it says |
|---|---|---|
| `UniversalComposition` | Open | Two protocols that realize their ideal functionalities still do so when they are combined |
| `ParallelComposition` | Open | The same, when they run in parallel |
| `UCPreservesProperty` | Proven | See above |
| `CompositionPreservesCorrectness` | Open | Two correct ideal functionalities combine to a correct one |
| `CompositionPreservesSecurity` | Open | The same for confidentiality and integrity |
| `RealExecution`, `IdealExecution`, `CompIndist` | Assumed | How a protocol runs, and when two runs look the same. They have no definition |
| `ComposeIdeal`, `ComposeProtocol`, `ParallelCompose` | Assumed | The ways to combine parts. They have no definition |
| `Correctness`, `Confidentiality`, `Integrity`, `Authenticity`, `Availability` | Assumed | The security properties. They have no definition |
| `Environment`, `ProtocolState`, `IdealState`, `AdversaryState`, `SimulatorState` | Assumed | Types without content |
| `random_bits` | Assumed | A function from a length to a string of bits. The same length always gives the same bits |

## `crypto_ideal_functionality.v`

| Statement | State | What it says |
|---|---|---|
| `decrypt_encrypt_correctness` | Open | Decrypting a new ciphertext gives the plaintext |
| `verify_sign_correctness` | Open | A new signature is accepted |
| `signature_unforgeability` | Open, false | An accepted signature was made by the signer |
| `encryption_confidentiality` | Open | Plaintexts of the same length give ciphertexts of the same length. It says nothing about what a ciphertext reveals |
| `F_crypto_correct`, `F_crypto_confidential`, `F_crypto_integrity` | Assumed | `F_crypto` has three of the undefined properties |
| `F_crypto` | Assumed | No definition. Nothing connects it to the operations in the file |
| `ideal_keygen`, `random_oracle` | Assumed | Key generation and hashing. They have no definition |

## `keymgmt_ideal_functionality.v`

| Statement | State | What it says |
|---|---|---|
| `namespace_isolation` | Open | A client gets no key from a namespace other than its own |
| `secure_deletion` | Open | After a key is deleted, it can't be found and is on the list of deleted keys |
| `deleted_key_non_recovery` | Open, false | A key on the list of deleted keys can't be found |
| `access_control` | Open | A client that gets a key is on its access list |
| `F_keymgmt_correct`, `F_keymgmt_integrity` | Assumed | `F_keymgmt` has two of the undefined properties |
| `F_keymgmt` | Assumed | No definition. Nothing connects it to the operations in the file |

## `auth_ideal_functionality.v`

| Statement | State | What it says |
|---|---|---|
| `authentication_correctness` | Proven | See above |
| `authorization_soundness` | Open | An allowed operation is allowed for the client's role, in the client's namespace |
| `session_hijacking_prevention` | Open | A session that is valid from one address is not valid from another |
| `namespace_isolation_auth` | Open | An operation on a key in another namespace is not allowed |
| `F_auth_authentic`, `F_auth_integrity` | Assumed | `F_auth` has two of the undefined properties |
| `F_auth` | Assumed | No definition. Nothing connects it to the operations in the file |
| `ideal_verify_cert_signature` | Assumed | Whether a certificate's signature is right. It has no definition |

## `audit_ideal_functionality.v`

| Statement | State | What it says |
|---|---|---|
| `log_completeness` | Open | An entry that was logged is in the log |
| `hash_chain_integrity` | Open, can't be proven | Every entry of a log that passes the check has the right hash |
| `F_audit` | Open definition | Nothing: the definition is missing |
| `hash_entry`, `hash_combine`, `verify_merkle_proof` | Assumed | Hashing. They have no definition |

## `composition_theorem.v`

| Statement | State | What it says |
|---|---|---|
| `composition_authentication`, `composition_authorization`, `composition_audit_trail` | Assumed | Nothing: each one ends in `True` |
| `execute_request` | Assumed | How a request passes through the four parts. It has no definition |

The file also defines `HSM_ideal`, the combination of the four ideal parts. No statement uses it.

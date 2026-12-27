# Composition argument

This document describes how a proof could go from "each part of the HSM is secure" to "the HSM is secure". It is not a proof. Steps 1 to 3 rest on a theorem that the model leaves open, and on four assumptions that nobody has shown.

## The claim

Suppose that each real part of the HSM realizes its ideal functionality (see the [overview](../README.md) for the terms):

```
π_auth    realizes  F_auth
π_keymgmt realizes  F_keymgmt
π_crypto  realizes  F_crypto
π_audit   realizes  F_audit
```

Then the combined HSM realizes the combined ideal functionality:

```
π_auth ⊗ π_keymgmt ⊗ π_crypto ⊗ π_audit   realizes   F_auth ∘ F_keymgmt ∘ F_crypto ∘ F_audit
```

The model does not state this claim. `composition_theorem.v` defines the right-hand side under the name `HSM_ideal` and stops there.

## The steps

The composition theorem says: if `π₁` realizes `F₁` and `π₂` realizes `F₂`, then `π₁ ⊗ π₂` realizes `F₁ ∘ F₂`. Three applications give the claim:

1. Combine `π_crypto` and `π_audit`.
2. Add `π_keymgmt` to the result.
3. Add `π_auth` to the result.

In the model, the theorem is `UniversalComposition`. It is open there. Canetti proves a theorem of this kind for his framework (see the references), but his result carries over only if the definitions agree, and the model leaves execution, indistinguishability and composition undefined.

The theorem also asks that the parts share no state. The HSM's parts do: signing and key management use the same keys. The version of the theorem for shared state (Canetti and Rabin) has conditions of its own, which nobody has checked.

## The four assumptions

For each part, a proof needs a description of the real part, a complete ideal functionality, and a simulator that makes the two look the same. None of the three exists for any part. These are the open questions for each one.

### Signing and encryption

- A signature by a real key does not look random: anyone with the public key can recognise it. An ideal functionality that returns random bits can therefore never look like the real one. The usual way out is an ideal functionality that lets the simulator choose the signature.
- The model's `ideal_verify` accepts signatures that were never made. See [VERIFICATION_STATUS.md](../VERIFICATION_STATUS.md).
- A proof would rest on known results for each algorithm, such as unforgeability for Ed25519 and ECDSA, and authenticated encryption for AES-GCM with nonces that do not repeat.

### Key management

- The separation of namespaces in the HSM comes from checks in the code, not from cryptography. A proof has to show that every path to a key passes the checks.
- Encryption on disk hides keys only from someone who does not have the master key.

### Sign-in and access

- The model ties a session to an IP address. The REST API does not.
- The model turns a certificate into an identity. The server uses the certificate to accept the connection, and a session token to identify the client.

### Audit log

- The model's check of the log compares lengths, so it does not find changes.
- A hash chain without a secret key does not stop someone who can write the whole log, because that person can also compute the hashes again. An ideal log that finds every change cannot be realized by the chain alone.

## What a proof would need

1. Definitions for the parameters in `uc_framework.v`, or a library for the framework instead of them.
2. Definitions of the four ideal functionalities, connected to the operations in the model.
3. Corrections to `ideal_verify`, `ideal_decrypt` and `verify_chain`, which compare lengths.
4. A description of each real part, and an argument that it matches the Rust code.
5. A simulator and a proof for each part.

## References

1. R. Canetti, "Universally Composable Security: A New Paradigm for Cryptographic Protocols", FOCS 2001. Updated version: IACR ePrint 2000/067.
2. R. Canetti and T. Rabin, "Universal Composition with Joint State", CRYPTO 2003.
3. Y. Lindell, "How to Simulate It: A Tutorial on the Simulation Proof Technique", IACR ePrint 2016/046.

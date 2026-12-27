# Formal model of the HSM

This directory holds a small formal model of the HSM, written for the Rocq prover (formerly Coq), and documents about the HSM's security design.

**The model does not prove that the HSM is secure.** Nothing connects it to the Rust code. Of its 19 theorems and lemmas, 2 have a complete proof and 17 are open. At least 2 of the open ones are false as written. No CI job or script compiles the model.

To learn what protects keys in the code, read [threat-model.md](threat-model.md) and [attack-surface-analysis.md](attack-surface-analysis.md).

## Files

| File | Content |
|---|---|
| [VERIFICATION_STATUS.md](VERIFICATION_STATUS.md) | Every statement in the model, and whether it is proven, open or assumed |
| [security-model.md](security-model.md) | What the model describes, where it differs from the HSM, and how the code is checked |
| [proof-sketches/composition-proof.md](proof-sketches/composition-proof.md) | The argument a proof would follow, and what is missing |
| [threat-model.md](threat-model.md) | What the HSM protects, from whom, and with which controls |
| [attack-surface-analysis.md](attack-surface-analysis.md) | Every way into the HSM, and what limits it |
| [compile_status.md](compile_status.md) | What it means that the model compiles |
| [coq/compile_status.md](coq/compile_status.md) | How to compile the model |
| `coq/uc_framework.v` | Basic types, definitions of the framework, composition |
| `coq/crypto_ideal_functionality.v` | Ideal signing, encryption and hashing |
| `coq/keymgmt_ideal_functionality.v` | Ideal key storage |
| `coq/auth_ideal_functionality.v` | Ideal sign-in, roles and sessions |
| `coq/audit_ideal_functionality.v` | Ideal audit log |
| `coq/composition_theorem.v` | The four parts combined |

The other files in `coq/` are output of the compiler.

## The idea

The model follows the Universal Composability (UC) framework, which works in three steps:

1. An **ideal functionality** describes a part of the system that is secure by definition. An ideal signer, for example, keeps a list of every signature it made and accepts only those.
2. A real protocol **realizes** an ideal functionality if no observer can tell the two apart, whatever an attacker does.
3. The **composition theorem** says that protocols that realize their ideal functionalities still do so when they are combined.

A proof for the HSM would show that each real part realizes its ideal version, and then combine the parts. The model describes the ideal versions. It has no description of the real parts, and no proof about them.

## References

1. R. Canetti, "Universally Composable Security: A New Paradigm for Cryptographic Protocols", FOCS 2001. Updated version: IACR ePrint 2000/067.
2. R. Canetti and T. Rabin, "Universal Composition with Joint State", CRYPTO 2003.
3. Y. Lindell, "How to Simulate It: A Tutorial on the Simulation Proof Technique", IACR ePrint 2016/046.
4. M. Patrignani, R. Künnemann and R. Wahby, "Universal Composability is Robust Compilation".

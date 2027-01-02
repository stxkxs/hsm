# Hardware Backend: Notes on the Code

## Files

| File | Content |
|---|---|
| `src/backend.rs` | The trait `HardwareBackend`, and `verify_attestation_report` |
| `src/types.rs` | `SealedKey`, `PlaintextKey`, `AttestationReport`, `TeeMeasurements`, `BackendType` |
| `src/error.rs` | `HardwareError` |
| `src/nitro.rs` | Sealing with AWS KMS |
| `src/sgx.rs`, `src/sev.rs` | The settings, and a type that can't be created |
| `tests/integration_tests.rs` | A key is sealed and unsealed, and everything that isn't implemented is refused |
| `benches/hardware_benches.rs` | Sealing and unsealing with AWS KMS. It needs AWS credentials |

## The format of a sealed key

`SealedKey` is stored in files, so its fields and the order of the variants of `BackendType` can't change. For AWS KMS, the encryption context of the data key is a part of the format too. It is always `enclave_pcr0 = placeholder_pcr0` and `enclave_version = 1.0`, and isn't a measurement.

## What an implementation needs

A function that isn't complete has to return `HardwareError::NotImplemented`. The caller can't see that a result is invented.

| | AWS Nitro | Intel SGX | AMD SEV |
|---|---|---|---|
| Sealing | The attestation document in each request to AWS KMS, and a condition on the PCRs in the key policy | `sgx_seal_data` inside the enclave, with a key from the processor | A key from the security processor, derived from the launch measurement |
| Attestation | A document from the Nitro security module (`/dev/nsm`) | A quote | A report from the security processor |
| Verification | The signature (COSE), up to the root certificate of AWS, then the PCRs and the nonce | The signature, up to the root certificate of Intel, then MRENCLAVE or MRSIGNER, the version, and no debug mode | The signature, up to the root certificate of AMD, then the launch measurement and the firmware version |
| Signing | Inside the enclave, with a signature that the public key verifies | The same | Inside the protected VM |

Tests for each of them:

- Another enclave, or changed data, can't unseal a key.
- A forged report, a repeated one, and one with other measurements are refused.
- The public key verifies each signature.

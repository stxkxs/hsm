# Hardware Backends

The crate `hsm-hardware-backend` is the interface between the storage and the key manager on one side, and a trusted execution environment (TEE) on the other side. Only one part of it is implemented: sealing keys with AWS KMS.

`hsm-server` doesn't use this crate and has no setting for it. It is for programs that use the library crates.

| Feature | Seal and unseal keys | Attest, verify a report, sign inside the TEE |
|---|---|---|
| `aws-nitro` | With AWS KMS | Refused |
| `intel-sgx` | Refused | Refused |
| `amd-sev` | Refused | Refused |

"Refused" means that the function returns `HardwareError::NotImplemented`. `SgxBackend::new` and `SevBackend::new` always do that, so there is no storage and no key manager with them. `NitroEnclaveBackend::new` does it for settings that need attestation: `verify_attestation: true` and `expected_pcrs`.

## What sealing protects

- On disk, each key is encrypted with its own data key (AES-256-GCM). AWS KMS encrypts the data key.
- Everyone whom AWS KMS allows to decrypt with the KMS key can unseal the keys. They aren't bound to an enclave, to a machine or to the measurements (PCRs) of the code.
- Keys are generated in the memory of the process, and unsealed keys are there too. Nothing keeps the operating system or an administrator of the machine from reading them.

## More

- [AWS: the KMS key and its permissions](./aws-nitro-deployment.md)
- [Storage and key manager with a hardware backend](./storage-integration.md)
- [What an implementation of a backend needs](../../crates/hardware-backend/IMPLEMENTATION_SUMMARY.md)

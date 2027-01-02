# HSM Hardware Backend

The interface between the HSM's storage and key manager on one side, and a trusted execution environment (TEE) on the other side.

| Feature | Backend | What it does |
|---|---|---|
| `aws-nitro` | `NitroEnclaveBackend` | Seals and unseals keys with AWS KMS |
| `intel-sgx` | `SgxBackend` | Nothing. It can't be created |
| `amd-sev` | `SevBackend` | Nothing. It can't be created |

No backend attests, verifies an attestation report or signs inside a TEE. Those functions return `HardwareError::NotImplemented`.

A sealed key isn't bound to the code of an enclave. Everyone whom AWS KMS allows to decrypt with the KMS key can unseal it. See [what sealing protects](../../docs/hardware-backends/README.md#what-sealing-protects).

## Use

```toml
[dependencies]
hsm-hardware-backend = { path = "crates/hardware-backend", features = ["aws-nitro"] }
```

The documentation of the crate has an example. [AWS: the KMS key and its permissions](../../docs/hardware-backends/aws-nitro-deployment.md) says what to set up.

## Tests

```bash
cargo test -p hsm-hardware-backend --features all-backends
```

The test that seals a key with AWS KMS ends early if there are no AWS credentials.

## License

MIT OR Apache-2.0

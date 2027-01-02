# Key Manager with a Hardware Backend: Notes on the Code

`HardwareKeyManager` keeps its keys in a `HardwareStorageBackend`. [Storage and key manager with a hardware backend](../../docs/hardware-backends/storage-integration.md) says what this protects.

| File | Content |
|---|---|
| `src/hardware.rs` | `HardwareKeyManager`, and the trait `AsyncKeyManager` |
| `src/config.rs` | `KeyManagerConfig`, and `create_hardware_key_manager`, which makes a key manager from it |
| `tests/hardware_integration_tests.rs` | Tests with a backend that only exists in the tests |

## Functions

| Function | What it does |
|---|---|
| `generate_key_async` | Generates a key in the memory of the process, seals it and stores it |
| `get_key_async` | Returns an unsealed key, if it can be used |
| `get_key_to_decrypt_or_verify_async` | The same, also for a deactivated key |
| `rotate_key_async` | Generates a new key and deactivates the old one. After an error, nothing has changed |
| `update_state_async` | Changes the state of a key |
| `delete_key_async` | Removes the sealed key |
| `remote_sign_async` | Asks the hardware backend to sign. No backend can do that, so it returns an error |

`HardwareKeyManager` also implements the trait `KeyManager`, whose functions aren't async. They use `Handle::block_on`.

## Features

`hardware` builds `HardwareKeyManager`. `aws-nitro`, `intel-sgx` and `amd-sev` add one backend each, and `all-hardware` adds all of them. Only the one for `aws-nitro` can be created.

## Tests

```bash
cargo test -p hsm-key-manager --features hardware
```

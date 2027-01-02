# Storage with a Hardware Backend: Notes on the Code

[Storage and key manager with a hardware backend](../../docs/hardware-backends/storage-integration.md) says how to use it and describes the files.

| File | Content |
|---|---|
| `src/hardware_storage.rs` | `HardwareStorageBackend` |
| `src/storage_config.rs` | `StorageConfig`, and `create_storage_backend`, which makes a storage from it |
| `tests/hardware_integration_tests.rs` | Tests with a backend that only exists in the tests |

## Functions

| Function | What it does |
|---|---|
| `store_key_async` | Seals a key and stores it |
| `store_keys_async` | Stores several keys. After an error, all of them are as they were before |
| `load_key_async` | Loads a key and unseals it |
| `delete_key_async` | Removes the files of a key, without overwriting them |
| `list_keys_async` | Lists the keys of a namespace |
| `create_namespace_async`, `delete_namespace_async`, `list_namespaces_async` | Manage namespaces |
| `get_stats` | Counts the keys and the size of their files |

The functions of the trait `StorageBackend` do the same, but aren't async. They use `Handle::block_on`.

## Features

`hardware` builds `HardwareStorageBackend`. `aws-nitro`, `intel-sgx` and `amd-sev` add the settings of one backend each, and `all-hardware` adds all of them. Only `aws-nitro` has a backend that can be created.

## Tests

```bash
cargo test -p hsm-storage --features hardware
```

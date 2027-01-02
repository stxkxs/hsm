# Storage and Key Manager with a Hardware Backend

`hsm-storage` can seal keys with a [hardware backend](./README.md) instead of encrypting them with a master key. `hsm-server` doesn't use this. It always uses `EncryptedFileStorage`.

| | `EncryptedFileStorage` | `HardwareStorageBackend` |
|---|---|---|
| Feature | None | `hardware`, and `aws-nitro` for AWS KMS |
| Keys are encrypted with | The master key of the storage | What the hardware backend uses |
| Journal | Yes | No |

## Use

```rust
use hsm_hardware_backend::{NitroConfig, NitroEnclaveBackend};
use hsm_storage::{HardwareStorageBackend, KeyId};
use std::path::PathBuf;

let backend = NitroEnclaveBackend::new(NitroConfig {
    region: "us-east-1".to_string(),
    kms_key_arn: "arn:aws:kms:us-east-1:ACCOUNT_ID:key/KEY_ID".to_string(),
    enclave_cid: None,
    verify_attestation: false,
    expected_pcrs: None,
})
.await?;
let storage = HardwareStorageBackend::new(PathBuf::from("/secure/storage"), Box::new(backend)).await?;

storage.create_namespace_async("production").await?;
let key_id = KeyId::new("signing-key-001");
storage.store_key_async(&key_id, b"key material", "production").await?;
let key = storage.load_key_async(&key_id, "production").await?;
```

`create_storage_backend` makes the storage from a `StorageConfig`. `StorageConfig::example_aws_nitro()` is an example. Configurations for Intel SGX and AMD SEV, and with `verify_attestation: true`, are refused.

`HardwareStorageBackend` also implements the trait `StorageBackend`, whose functions aren't async. They wait for the async ones with `Handle::block_on`, so don't call them from async code.

## Files

```text
/secure/storage/
└── namespaces/
    └── production/
        └── keys/
            ├── signing-key-001.sealed
            └── signing-key-001.meta
```

The `.sealed` file is a `SealedKey` in the postcard format:

| Field | Content with AWS KMS |
|---|---|
| `ciphertext` | Nonce (12 bytes), then the key, encrypted with AES-256-GCM |
| `metadata` | Algorithm (`AES-256-GCM + AWS-KMS`), version, time, type of the backend, ARN of the KMS key |
| `backend_data` | The data key, encrypted by AWS KMS |

The `.meta` file contains the type of the backend, the time and the algorithm.

A new key file replaces the old one by a rename. There is no journal: if the system stops while several keys are stored together, only some of them may be stored.

## Key manager

`HardwareKeyManager` in `hsm-key-manager` (feature `hardware`) keeps its keys in a `HardwareStorageBackend`. It generates them in the memory of the process, and then seals them. `remote_sign_async` asks the hardware backend to sign. No backend can do that, so it returns an error. To sign, get the key with `get_key_async` and use the crypto engine.

## Move keys from one storage to another

Load each key from the old storage and store it in the new one:

```rust
for key_id in old.list_keys("production")? {
    let key = old.load_key(&key_id, "production")?;
    new.store_key_async(&key_id, &key, "production").await?;
}
```

`load_key` returns the key in plaintext.

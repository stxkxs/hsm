# AWS: The KMS Key and Its Permissions

`NitroEnclaveBackend` seals keys with AWS KMS. It sends its requests to AWS KMS directly, from the machine on which the program runs. It doesn't talk to an enclave, and this repository has no image for one.

## What you need

1. A symmetric KMS key for encryption.
2. AWS credentials for the program, in one of the places where the AWS SDK looks for them, for example the role of the instance or of the pod.
3. A policy that allows this role to use the key:

```json
{
  "Sid": "Seal and unseal the keys of the HSM",
  "Effect": "Allow",
  "Principal": {
    "AWS": "arn:aws:iam::ACCOUNT_ID:role/HSMRole"
  },
  "Action": [
    "kms:DescribeKey",
    "kms:Encrypt",
    "kms:Decrypt"
  ],
  "Resource": "*"
}
```

Whoever has `kms:Decrypt` for this key and the files of the storage can read all keys. So give it to this role only.

Conditions on the measurements of an enclave, such as `kms:RecipientAttestation:ImageSha384`, don't work. The requests contain no attestation document, so AWS KMS would refuse all of them.

## Use

```toml
[dependencies]
hsm-hardware-backend = { path = "crates/hardware-backend", features = ["aws-nitro"] }
```

```rust
use hsm_hardware_backend::{HardwareBackend, NitroConfig, NitroEnclaveBackend, PlaintextKey};

let config = NitroConfig {
    region: "us-east-1".to_string(),
    kms_key_arn: "arn:aws:kms:us-east-1:ACCOUNT_ID:key/KEY_ID".to_string(),
    enclave_cid: None,         // no effect
    verify_attestation: false, // true is refused
    expected_pcrs: None,       // values are refused
};
let backend = NitroEnclaveBackend::new(config).await?;
let sealed = backend.seal_key(&PlaintextKey::new(key)).await?;
```

`new` asks AWS KMS for the description of the key and returns an error if it doesn't get one.

Each call of `seal_key` and `unseal_key` is one request to AWS KMS. So keys can't be stored or loaded while AWS KMS is unreachable, and the request quota of the account limits both.

## If you delete the KMS key

Then nobody can unseal the keys again. AWS KMS deletes a key only after a waiting period, in which you can still cancel it.

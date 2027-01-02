# HSM Client SDKs

Official client libraries for integrating with HSM in your preferred language.

## Installation

The SDKs aren't in npm, PyPI or crates.io. If you find a package with the same name there, it isn't from this project. Install them from the repository:

### TypeScript / JavaScript

```bash
git clone https://github.com/stxkxs/hsm
(cd hsm/sdks/typescript && npm ci && npm run build)
npm install ./hsm/sdks/typescript
```

### Python

```bash
pip install "hsm-client @ git+https://github.com/stxkxs/hsm#subdirectory=sdks/python"
```

### Go

```bash
go get github.com/stxkxs/hsm/sdks/go
```

### Rust

```toml
[dependencies]
hsm-client = { git = "https://github.com/stxkxs/hsm" }
```

## Quick Start

The server only accepts clients with a certificate, and the client has to be in its [list of clients](authentication.md#client-certificates). Each example needs three files: the certificate of the client, its private key, and the certificate of the authority that issued the certificate of the server.

### TypeScript

```typescript
import { readFileSync } from 'node:fs';
import { createClient } from '@hsm/client';

const client = createClient({
  baseUrl: 'https://hsm.example.com:8443',
  mtls: {
    cert: readFileSync('client.crt'),
    key: readFileSync('client.key'),
    ca: readFileSync('ca.crt'),
  },
});

// generate a key
const key = await client.keys.generateEd25519();

// sign a message
const { signature } = await client.sign(key.key_id, { data: 'hello world' });

// verify
const { valid } = await client.verify(key.key_id, { data: 'hello world', signature });
console.log(valid);
```

### Python

```python
import asyncio

from hsm_client import create_client


async def main() -> None:
    async with create_client(
        "https://hsm.example.com:8443",
        client_cert="client.crt",
        client_key="client.key",
        ca_cert="ca.crt",
    ) as client:
        # generate a key
        key = await client.keys.generate_ed25519()

        # sign a message
        signed = await client.sign(key.key_id, b"hello world")

        # verify
        result = await client.verify(key.key_id, b"hello world", signed.signature)
        print(result.valid)


asyncio.run(main())
```

### Go

```go
package main

import (
	"context"
	"fmt"
	"log"

	hsm "github.com/stxkxs/hsm/sdks/go"
)

func main() {
	tlsConfig, err := hsm.LoadTLSConfig("client.crt", "client.key", "ca.crt")
	if err != nil {
		log.Fatal(err)
	}
	client := hsm.NewClient(hsm.ClientConfig{
		BaseURL: "https://hsm.example.com:8443",
		TLS:     tlsConfig,
	})
	ctx := context.Background()

	// generate a key
	key, err := client.GenerateKey(ctx, hsm.GenerateKeyRequest{
		Algorithm: hsm.KeyAlgorithmEd25519,
		Purpose:   hsm.KeyPurposeSign,
	})
	if err != nil {
		log.Fatal(err)
	}

	// sign a message
	signed, err := client.Sign(ctx, key.KeyID, []byte("hello world"), "")
	if err != nil {
		log.Fatal(err)
	}

	// verify
	result, err := client.Verify(ctx, key.KeyID, []byte("hello world"), signed.Signature)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(result.Valid)
}
```

### Rust

```rust
use hsm_client::{ClientConfig, HsmClient, MtlsConfig};
use std::fs::read;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mtls = MtlsConfig::from_pem(
        &read("client.crt")?,
        &read("client.key")?,
        Some(&read("ca.crt")?),
    )?;
    let client = HsmClient::new(ClientConfig {
        base_url: "https://hsm.example.com:8443".to_string(),
        mtls: Some(mtls),
        ..Default::default()
    });

    // generate a key
    let key = client.keys().generate_ed25519(None, None, None).await?;

    // sign a message
    let signed = client.sign(&key.key_id, b"hello world", None).await?;

    // verify
    let result = client.verify(&key.key_id, b"hello world", &signed.signature).await?;
    println!("{}", result.valid);

    Ok(())
}
```

## Features

All SDKs have:

| Feature | Description |
|---------|-------------|
| Keys | Generate Ed25519, ECDSA (P-256 and P-384) and RSA keys (2048, 3072 and 4096 bits), look them up and delete them |
| Key lists | Read the keys page by page, filtered by state |
| Signatures | Sign data, and verify signatures |
| Audit log | Read the entries page by page, filtered by time, user and operation |
| Sign-in | With a client certificate, renewed by itself |
| Health | Ask whether the server works, and whether it is ready |
| Helpers | Base64, hexadecimal, SHA-256, and the two formats of ECDSA signatures (DER and raw) |

The server doesn't encrypt, and it has no AES keys and no batches. The functions for these, such as `encrypt`, always fail.

## Authentication

With a certificate, the SDKs sign in by themselves: before the first request, before the session ends, and after a restart of the server. They keep the session in memory only.

| | Certificate and private key | Authority of the server |
|---|---|---|
| TypeScript | `mtls.cert` and `mtls.key`, PEM | `mtls.ca`, PEM |
| Python | `client_cert` and `client_key`, paths | `ca_cert`, a path |
| Go | `TLS`, for example from `LoadTLSConfig` | `TLS.RootCAs` |
| Rust | `mtls`, from `MtlsConfig::from_pem` | The third parameter of `from_pem` |

With an authority, the SDKs trust only this one for the server. Without it, they trust those that the system or the SDK trusts.

In TypeScript, `mtls` needs Node.js. A browser sends the certificates that it has by itself, and a page can't choose one.

If you already have a session, for example from the development login, give the SDK its ID and its token instead: the two parts of the token that the server returns, before and after the colon.

## Error Handling

All SDKs use typed errors:

```typescript
import { HsmError, NotFoundError, RateLimitError } from '@hsm/client';

try {
  await client.keys.get('nonexistent');
} catch (e) {
  if (e instanceof NotFoundError) {
    console.log('key does not exist');
  } else if (e instanceof RateLimitError) {
    console.log(`rate limited, retry after ${e.retryAfter}s`);
  } else if (e instanceof HsmError) {
    console.log(`hsm error: ${e.code} - ${e.message}`);
  }
}
```

`keys.exists` only says no if the server answers that it doesn't know the key. If the server can't be reached, or refuses to answer, it returns an error.

## Timeouts and Retries

| | Longest time for a request | Retries |
|---|---|---|
| TypeScript | `timeout`, in milliseconds | `retry` |
| Python | `timeout`, in seconds | `retry`, a `RetryConfig` |
| Go | `Timeout` | `Retry`, a `*RetryConfig` |
| Rust | `timeout` | `retry`, a `RetryConfig` |

A request can take 30 seconds if you set nothing else.

If the server answers 429, 502, 503 or 504, the SDKs send the request again, up to three times and after a growing delay. TypeScript and Python also do this if they can't reach the server.

After five failures in a row, an SDK sends nothing for 30 seconds and returns an error at once. This gives the server time to recover.

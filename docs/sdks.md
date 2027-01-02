# HSM Client SDKs

Official client libraries for integrating with HSM in your preferred language.

## Installation

### TypeScript / JavaScript

```bash
npm install @hsm/client
```

### Python

```bash
pip install hsm-client
```

### Go

```bash
go get github.com/stxkxs/hsm/sdks/go
```

### Rust

```toml
[dependencies]
hsm-client = "0.1"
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

All SDKs support:

| Feature | Description |
|---------|-------------|
| Key Management | create, import, export, rotate, delete keys |
| Key Lists | read keys page by page, filtered by state |
| Signing | ed25519, ecdsa (p-256/p-384/secp256k1), rsa, bls12-381, schnorr |
| Encryption | not available: the rest api answers `encrypt` and `decrypt` with 501 |
| Hashing | sha-256, sha-384, sha-512, sha3 |
| Batch Operations | sign/verify/encrypt multiple items in one request |
| Audit Log | read entries page by page, filtered by time, user and operation |
| Session Management | sign-in with a client certificate, renewed by itself |
| Retry Logic | exponential backoff with jitter |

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
import { HsmError, RateLimitError, KeyNotFoundError } from '@hsm/client';

try {
  await client.keys.get('nonexistent');
} catch (e) {
  if (e instanceof KeyNotFoundError) {
    console.log('key does not exist');
  } else if (e instanceof RateLimitError) {
    console.log(`rate limited, retry after ${e.retryAfter}s`);
  } else if (e instanceof HsmError) {
    console.log(`hsm error: ${e.code} - ${e.message}`);
  }
}
```

`keys.exists` only says no if the server answers that it doesn't know the key. If the server can't be reached, or refuses to answer, it returns an error.

## gRPC Support

Go and Rust SDKs also support gRPC for lower latency:

```go
client := hsm.NewClient(
    hsm.WithGRPC("hsm.example.com:9090"),
    hsm.WithTLS(tlsConfig),
)
```

```rust
let client = HsmClient::new_grpc("https://hsm.example.com:9090", tls_config)?;
```

## Connection Pooling

All SDKs maintain connection pools for performance:

```typescript
const client = new HsmClient({
  baseUrl: 'https://hsm.example.com',
  pool: {
    maxConnections: 100,
    idleTimeout: 30_000,
  },
});
```

## Timeouts

Configure request timeouts:

```python
client = HsmClient(
    base_url="https://hsm.example.com",
    timeout=30.0,  # seconds
    connect_timeout=5.0,
)
```

## Observability

SDKs emit metrics and support tracing:

```go
import "go.opentelemetry.io/otel"

client := hsm.NewClient(
    hsm.WithTracer(otel.Tracer("hsm-client")),
    hsm.WithMetrics(promRegistry),
)
```

# Attack surface

This document lists every way into the HSM and what limits it. [threat-model.md](threat-model.md) looks at the same subject from the side of the attackers. Neither is a list of known defects.

## Overview

| Way in | Address or place | Who can reach it |
|---|---|---|
| REST API | Port 8443, all interfaces | Clients with a certificate from the configured authority |
| Web console | `/console` on the same port | The same clients, with a browser |
| Metrics and health | Port 9090, all interfaces | Anyone who can reach the port |
| Key storage | `HSM_DATA_DIR` | Whoever can read or write the volume |
| Audit log | `HSM_AUDIT_DIR` | Whoever can read or write the volume |
| Settings | Command line, environment and list of clients | Whoever starts the server or can write the list |
| Outgoing requests | Addresses of webhooks | `admin` clients |
| Dependencies | `Cargo.lock`, `ui/package-lock.json` | Authors of the crates and packages |

## REST API

`crates/rest-api/src/routes.rs` has the routes and limits, `middleware.rs` the login and rate limits, and `handlers.rs` the checks for each operation.

| Endpoints | Permission |
|---|---|
| `GET /health`, `GET /ready` | None |
| `GET /`, `GET /console` and everything below it, if `HSM_CONSOLE_DIR` is set | None |
| `POST /auth/login` | A certificate whose name is in the list of clients |
| `POST /auth/dev-login`, in debug builds only | None |
| `GET /auth/me`, `POST /auth/logout` | A session |
| `POST /keys` | `GenerateKey` |
| `GET /keys`, `GET /keys/{key_id}` | `ViewMetadata` |
| `DELETE /keys/{key_id}` | `DeleteKey` |
| `POST /keys/{key_id}/rotate` | `RotateKey` |
| `POST /keys/{key_id}/sign` | `Sign` |
| `POST /keys/{key_id}/verify` | `ViewMetadata` |
| `POST /keys/{key_id}/encrypt`, `POST /keys/{key_id}/decrypt` | `Encrypt`, `Decrypt` |
| `GET /audit` | `ViewAuditLogs` |
| `/namespaces` | `ManageNamespaces`, for the client's own namespace |
| `/webhooks` | `ManageWebhooks` |

**Limits:** 1 MiB per request, 30 seconds per request, 1,000 connections, 10 seconds per TLS handshake, and the rate limits in the threat model.

**Gaps:**

- No check for revoked certificates.
- The rate limits are the same for all operations. Creating an RSA key costs far more than reading metadata.

## Web console

`crates/rest-api/src/console.rs` delivers the files of the web console. The server reads them once, when it starts. So a request can't reach another file, and a change of the files has no effect until the next start. The server does not start if the folder has symbolic links.

A browser sends the client certificate with every request to the server, also if the page of another website makes it. These rules keep such a page from using it:

- `POST /auth/login` refuses a request if the browser says that it comes from another website. Browsers do that with the header `Sec-Fetch-Site`, and older ones with `Origin`.
- Every other request needs the session token in a header. Another website doesn't know the token, and browsers don't let it send this header, because the server has no CORS headers.
- No other website can show the console as a part of its own page.

A page of the console only runs the scripts that were in its files when the server started, and only connects to this server. Browsers don't store the answers of the API.

**Gap:** the browser stores the session token until the person signs out, or until the console learns that the session has ended. The token is useless without the private key of the certificate.

## Metrics and health

`/metrics`, `/health` and `/live` answer over plain HTTP without a login. `/health` shows the version of the server and the number of active sessions. `/metrics` lists the metrics, but nothing updates them yet, so they are all zero. The labels in `crates/metrics` include the names of namespaces, but no key IDs and no client names.

`deploy/kubernetes/networkpolicy.yaml` allows only the `monitoring` namespace of the cluster to reach the port. Other deployments need a rule of their own.

## Key storage

`crates/storage/src/encrypted_fs.rs` writes an encrypted file and a checksum file for each key. `journal.rs` writes a journal, with which the server completes an interrupted write when it starts. Keys are encrypted with AES-256-GCM and a new random nonce each time.

- IDs and namespaces that contain `/`, `\`, `..` or a zero byte are refused, so a name can't lead to another directory.
- The master key comes from Shamir shares (`HSM_MASTER_KEY_SHARES_DIR`), a file (`HSM_MASTER_KEY_FILE`) or an environment variable (`HSM_MASTER_KEY`). The server warns about the last one, because other processes may be able to read it.

**Gap:** nothing changes the master key of an existing store.

## Audit log

`crates/audit/src/storage.rs` appends one line of JSON per entry, and `ledger.rs` checks them when the server starts. [audit-log.md](../audit-log.md) says what it finds and what it can't notice.

## Settings

The server takes its settings from command-line options and environment variables. The formats and checks in `crates/config` are not used by the server. It doesn't start if a variable asks for something that it can't do: a cluster, a FIPS mode or a setting of `crates/config`.

`HSM_CLIENTS_FILE` names the list of clients, a TOML file that gives each one its namespace and roles. The server reads it once, when it starts, and does not start if the list has a mistake. [authentication.md](../authentication.md) describes it.

`HSM_CONSOLE_DIR` names the folder with the web console. Whoever can write to it decides what the console does after the next start. In the container image, the server itself can't change the files.

`HSM_ALLOW_INSECURE_TRANSPORT=true` turns off the requirement for TLS and client certificates. The server logs a warning when it is set.

## Outgoing requests

`POST /webhooks/{id}/test` sends a signed request to the address that an `admin` entered. No other operation sends one: the server does not deliver events yet.

- A webhook belongs to the namespace of the client that registered it. Clients of other namespaces can't see, change or test it.
- The address has to begin with `https://` and lead to the public internet. The server checks this when a webhook is registered or changed, and again for the address that it connects to. So a name can't lead to a private network, to the server itself or to the metadata service of a cloud.
- The server follows no redirects and ignores the proxy settings of its environment.
- The client learns whether the request was accepted, and nothing else about the answer.

`deploy/kubernetes/networkpolicy.yaml` limits outgoing traffic to ports 53 and 443.

## Memory

The HSM is written in Rust. All crates except `crypto-engine`, `pkcs11-bridge` and `hardware-backend` deny `unsafe` code. Keys are wiped when they are dropped. The operating system can still write memory to a swap file or a core dump.

## Dependencies

`Cargo.lock` pins every crate. CI runs `cargo audit`, and Dependabot proposes updates. The versions in use are in `Cargo.lock`, and the exceptions with their reasons in `.cargo/audit.toml`.

`ui/package-lock.json` pins the packages of the web console. CI runs `npm audit`, and Dependabot proposes updates for them too.

## Libraries that the server does not start

These crates have interfaces of their own. They matter only to a program that uses them.

| Crate | Interface | Notes |
|---|---|---|
| `crates/grpc-api` | gRPC | TLS is optional. Clients are identified by the `session-id` header. Without an authentication service, a release build refuses every request and a debug build allows everything. `src/validation.rs` limits the size of the fields |
| `crates/kmip-server` | KMIP | The protocol only. A program has to supply the connection to an HSM |
| `crates/pkcs11-bridge` | PKCS#11 | Has its own keys, in memory. It does not reach the keys of the server |
| `crates/hardware-backend` | AWS KMS | Built only with the feature `aws-nitro`. Everyone whom AWS KMS allows to decrypt can unseal the keys: they are not bound to an enclave. There is no protection by Intel SGX or AMD SEV: those backends cannot be created |

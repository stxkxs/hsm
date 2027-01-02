# Threat model

This document says what the HSM protects, who may attack it, and what the code does against each attacker. It is about the server, `crates/hsm-server`, and its REST API. [attack-surface-analysis.md](attack-surface-analysis.md) looks at the same subject from the side of the entry points.

It describes the design and its limits. It is not a list of known defects. None of the controls is formally proven; see [VERIFICATION_STATUS.md](VERIFICATION_STATUS.md).

## What is protected

| Asset | Where it is | Protection |
|---|---|---|
| Keys in use | Memory of the server | Wiped when they are no longer needed (`KeyMaterial`). No endpoint returns a private key |
| Stored keys | `HSM_DATA_DIR`. Without this setting, keys exist in memory only and are lost at a restart | AES-256-GCM with the master key (`crates/storage`) |
| Master key | Read at start from Shamir shares, a file or an environment variable, then kept in memory | Held in a type that wipes it and keeps it out of debug output |
| Audit log | `HSM_AUDIT_DIR` | Hash chain and checkpoint; see [Someone with access to the disk](#someone-with-access-to-the-disk) |
| Session tokens | Memory of the server, as hashes | Compared in constant time |
| List of clients | The file named by `HSM_CLIENTS_FILE` | The permissions of the file. Whoever can change it decides who may use the keys after the next start |
| Web console | The folder named by `HSM_CONSOLE_DIR` | The permissions of the files. Whoever can change them decides what the console does after the next start |
| Private key of the TLS certificate | The file named by `HSM_TLS_KEY` | The permissions of the file |

## Attackers

### Someone on the network

This attacker can read, change, drop and repeat traffic.

**Controls**

- The REST API runs over TLS 1.2 or 1.3, and a client needs a certificate from the configured authority. The server refuses to start without a certificate, its key and the client authority, unless `HSM_ALLOW_INSECURE_TRANSPORT=true` is set for local development.

**Limits**

- The server does not check whether a certificate was revoked. A stolen one is accepted until it expires, or until its name is removed from the list of clients and the server is restarted. After that, it can open connections but not sign in.
- The server trusts the authority. Whoever gets a certificate with a name in the list of clients from it can sign in as this client.
- Metrics and health checks are plain HTTP without a login, on their own port.

### A client with a valid session

This attacker can send any request and choose the next one by the answers to the last.

**Controls**, in the order in which a request meets them:

1. A limit of 10,000 requests per second for the whole server.
2. The session token, which has to match and must not have expired. It only works over connections with the certificate that the client signed in with.
3. Limits of 100 requests per second for each client and 1,000 for each namespace.
4. The role of the client (`crates/auth/src/rbac`).
5. The namespace: a client can only use the keys and read the audit entries of its own.
6. The access list of the key.
7. The state of the key, its expiry, the number of operations left, and whether it may sign.
8. An audit entry when a key is created, rotated, deleted or used to sign. It is written before the answer is sent, and the request fails if that is not possible.

| Role | May do |
|---|---|
| `admin` | Everything |
| `operator` | Create, import, rotate and use keys, see their metadata, manage access lists, back up keys |
| `user` | Use keys and see their metadata |
| `auditor` | See metadata and the audit log |

The REST API has no endpoint for importing keys, changing access lists or backups.

**Limits**

- A session is not tied to the client's address. Whoever has the token and the private key of the certificate can use it from anywhere.
- A new key's access list is open, so every client of the namespace can use the key if its role allows it.
- Debug builds have a second login, `/auth/dev-login`, with a password that everyone knows. Its sessions work with any certificate that the server accepts. Release builds don't have it.

### Another website

A person with a certificate in their browser can open a page of this attacker. Each request from there to the HSM has the certificate too.

**Controls**

- The page can't sign in: the server refuses a sign-in if the browser says that it comes from another website.
- It can't use the session of the person. It doesn't know the token, and browsers don't let it send one.
- It can't show the web console inside itself, to make the person click on something there.
- If the attacker gets a script into a page of the console, the browser doesn't run it.

**Limits**

- An extension of the browser can do everything that the person can do in the console.

### Someone with access to the disk

This attacker can read and change the files of the server, but not its memory.

**Controls**

- Stored keys can't be read without the master key.
- The server refuses to start with a damaged key file, unless its journal still has a good copy. It then repairs the file. It also refuses a key file that was moved to another namespace.
- The audit log chains its entries with SHA-256, and a checkpoint holds a hash over all of them. A key derived from the master key protects the checkpoint. The server reads the whole log when it starts, and does not start if entries were changed, removed or added. [audit-log.md](../audit-log.md) has the details.

**Limits**

- The server starts with an older copy of the whole audit directory, or with an empty one. To notice that, send the log to a system that this attacker can't reach.
- Without `HSM_DATA_DIR` there is no master key. Someone who can write to the audit directory can then change the log and make the checkpoint match.
- Names of namespaces and IDs of keys are visible as names of directories and files.
- Deleting a key overwrites its files and the journal of the storage, and then removes them. This does not reach older copies of the encrypted key: some file systems and SSDs write to a new place every time, a change that failed can leave its copy in blocks that are free now, and snapshots and backups keep what they have.

### Someone who controls the machine

An attacker who can read the memory of the server gets the master key and all loaded keys. The HSM is software and does not defend against this. It does not lock its memory or disable core dumps.

### Someone who measures time

The code compares secrets in constant time, and tests look for differences. [constant-time-guarantees.md](../constant-time-guarantees.md) says what they cover and what they don't. `.cargo/audit.toml` describes a known timing weakness in a library that ECDSA uses.

### Someone who tries to overload the server

**Controls**

- The rate limits above.
- At most 1,000 connections at a time, and 10 seconds for a TLS handshake. Both are settings.
- At most 1,000 sessions for each client. One more ends the session that the client hasn't used for the longest time.
- 1 MiB per request and 30 seconds until an answer.

**Limits**

- Nothing limits how many keys a namespace can hold.

### Someone who changes a dependency

**Controls**

- `Cargo.lock` pins the version and the checksum of every crate.
- CI runs `cargo audit` and fails on known vulnerabilities and unsound crates. `.cargo/audit.toml` lists the exceptions with their reasons.
- `ui/package-lock.json` pins the version and the checksum of every package of the web console. CI runs `npm audit` and fails on known vulnerabilities that are high or critical.

**Limits**

- `cargo audit` and `npm audit` find only what has been reported.

### Someone with a quantum computer

RSA, ECDSA and Ed25519 are not safe against this attacker. `crates/crypto-engine/src/pqc` has code for ML-KEM and ML-DSA, but no API offers it.

## Examples

| Attempt | Result |
|---|---|
| A client of namespace A names namespace B in a request | 403 |
| It asks for a key of B by its ID | 404, because the HSM looks for the key in A |
| A `user` tries to delete a key | 403 |
| A client signs with a key that was made for encryption | 403, with an entry in the audit log |
| Someone changes one bit of a stored key file | The server repairs it from the journal or refuses to start |
| Someone repeats recorded traffic | TLS rejects it |
| Someone signs in with a certificate that isn't in the list of clients | 401, with the reason in the audit log |
| The page of another website makes the browser of a client sign in | 401, with the reason in the audit log |
| A client uses the session token of another one | 401, with an entry in the audit log |

## Standards

- **FIPS 140.** The HSM is not validated. `crates/crypto-engine/src/fips` has self-tests with known answers, but the server does not run them. It doesn't start with `HSM_FIPS_MODE=true`.
- **Personal data.** Audit entries name the client by the common name of its identity, which can be the name of a person. Those about sign-ins and refused requests also have the address that the connection came from.

#![deny(unsafe_code)]
//! # REST/JSON API of the HSM
//!
//! This is the API that `hsm-server` offers to its clients. It works directly with the
//! key manager, the cryptographic library and the audit log.
//!
//! ## Features
//!
//! - Full key lifecycle management (create, read, delete, rotate)
//! - Cryptographic operations (sign, verify)
//! - Sign-in with client certificates
//! - Pagination for key listing
//! - CORS support for browser clients
//! - Audit log access
//! - Namespaces, and webhooks with test events
//! - The web console
//! - Health and readiness endpoints
//!
//! ## Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────────┐
//! │                     REST API Architecture                            │
//! ├─────────────────────────────────────────────────────────────────────┤
//! │                                                                       │
//! │  ┌──────────────┐     ┌──────────────┐     ┌──────────────┐         │
//! │  │   Client     │────▶│  REST API    │────▶│  Key manager │         │
//! │  │  (Browser,   │     │  (this crate)│     │  Crypto      │         │
//! │  │   cURL, etc) │◀────│              │◀────│  Audit log   │         │
//! │  └──────────────┘     └──────────────┘     └──────────────┘         │
//! │        │                     │                                       │
//! │        │ JSON/HTTP           │ Axum handlers                         │
//! │        │                     │ + middleware                          │
//! │        │                     │                                       │
//! │  ┌─────────────────────────────────────────────────────────────┐    │
//! │  │                     Middleware Stack                         │    │
//! │  ├──────────────┬──────────────┬──────────────┬────────────────┤    │
//! │  │    Auth      │    CORS      │   Logging    │  Rate Limit    │    │
//! │  └──────────────┴──────────────┴──────────────┴────────────────┘    │
//! │                                                                       │
//! └─────────────────────────────────────────────────────────────────────┘
//! ```
//!
//! ## Endpoint Reference
//!
//! | Method | Path              | Description                    | Auth Required |
//! |--------|-------------------|--------------------------------|---------------|
//! | POST   | `/keys`           | Generate a new key             | Yes           |
//! | GET    | `/keys`           | List keys (paginated)          | Yes           |
//! | GET    | `/keys/:id`       | Get key metadata               | Yes           |
//! | DELETE | `/keys/:id`       | Delete a key                   | Yes (Admin)   |
//! | POST   | `/keys/:id/rotate`| Replace a key with a new one   | Yes (Operator)|
//! | POST   | `/keys/:id/sign`  | Sign data with key             | Yes           |
//! | POST   | `/keys/:id/verify`| Verify signature               | Yes           |
//! | POST   | `/keys/:id/encrypt`| Not implemented (501)         | Yes           |
//! | POST   | `/keys/:id/decrypt`| Not implemented (501)         | Yes           |
//! | GET    | `/audit`          | Get audit log entries          | Yes (Auditor) |
//! | GET    | `/namespaces`     | List namespaces                | Yes (Admin)   |
//! | POST   | `/namespaces`     | Create a namespace             | Yes (Admin)   |
//! | GET    | `/namespaces/:name` | Get a namespace              | Yes (Admin)   |
//! | DELETE | `/namespaces/:name` | Delete a namespace           | Yes (Admin)   |
//! | GET    | `/webhooks`       | List webhooks                  | Yes (Admin)   |
//! | POST   | `/webhooks`       | Create a webhook               | Yes (Admin)   |
//! | GET    | `/webhooks/:id`   | Get a webhook                  | Yes (Admin)   |
//! | PUT    | `/webhooks/:id`   | Change a webhook               | Yes (Admin)   |
//! | DELETE | `/webhooks/:id`   | Delete a webhook               | Yes (Admin)   |
//! | POST   | `/webhooks/:id/test` | Send a test event           | Yes (Admin)   |
//! | POST   | `/auth/login`     | Sign in with a certificate     | No            |
//! | POST   | `/auth/logout`    | End the session                | Yes           |
//! | GET    | `/auth/me`        | Who the client is              | Yes           |
//! | GET    | `/health`         | Health check                   | No            |
//! | GET    | `/ready`          | Readiness check                | No            |
//! | GET    | `/console`        | The web console                | No            |
//!
//! ### Lists of keys
//!
//! `GET /keys` begins with the oldest key. All parameters are optional:
//!
//! | Parameter   | Meaning                                                              |
//! |-------------|----------------------------------------------------------------------|
//! | `namespace` | Keys of this namespace; without it, of the client's own one          |
//! | `state`     | Keys in this state: `ACTIVE`, `INACTIVE`, `COMPROMISED`, `DESTROYED` |
//! | `limit`     | At most this many keys in one answer; without it, 100                |
//! | `cursor`    | The `next_cursor` of the page before                                 |
//!
//! A rotation makes the old key `INACTIVE`.
//!
//! `total` says how many keys match. If the answer doesn't have all of them, its
//! `next_cursor` leads to the next page: send the same request again, with this value as
//! `cursor`. The pages have every key once, also if keys come and go in the meantime.
//!
//! The server refuses a parameter that it doesn't know, and a value that it can't read.
//! Otherwise, the client would get keys that it didn't ask for.
//!
//! ### Changes
//!
//! A change of a key, a namespace or a webhook gets an entry in the audit log before it
//! is made, and another one with its result. If the first can't be written, the answer is
//! 500 and nothing has changed. If the change is made and only the second can't be
//! written, the answer is 500 too. While the server stops, it begins no changes, and the
//! answer is 503.
//!
//! Once a change has begun, the server completes it, also if the client closes the
//! connection or gets a timeout (408). So look for the result before you repeat a request.
//!
//! ### Rotation
//!
//! The new key has its own ID. The old key no longer signs, but its ID still
//! verifies the signatures that it made. If a key was stolen, delete it: until
//! then, the signatures of the thief are valid too.
//!
//! If the storage fails, the answer is 500 and nothing has changed: there is no new
//! key, and the old one still signs. A 500 can also come after the rotation is done, so
//! look at the old key before you repeat the request. If it is not `active` any more,
//! the new key is there.
//!
//! ### Deletion
//!
//! If the storage fails or its folder is missing, the answer is 500. Nobody can use
//! the key any more, but it can come back when the server restarts. Once the storage
//! works again, repeat the request until the answer is 204, or 404 if the key is
//! already gone.
//!
//! The server overwrites the files with the encrypted key before it removes them. Older
//! copies can remain on the disk, and in its backups and snapshots.
//!
//! ### Public keys
//!
//! Every answer about a key has its `public_key`, in base64. With it, everybody can check the
//! key's signatures without the server.
//!
//! Each kind of key signs with its own hash. A request to sign needs no `hash_algorithm`, and the
//! server answers 400 if it names another hash. The formats are:
//!
//! | Algorithm                       | Public key                         | Signature                  |
//! |---------------------------------|------------------------------------|----------------------------|
//! | `ED25519`                       | 32 bytes, as in RFC 8032           | 64 bytes, as in RFC 8032   |
//! | `ECDSA_P256`                    | Uncompressed SEC 1 point, 65 bytes | SHA-256; r and s, 64 bytes |
//! | `ECDSA_P384`                    | Uncompressed SEC 1 point, 97 bytes | SHA-384; r and s, 96 bytes |
//! | `RSA2048`, `RSA3072`, `RSA4096` | `RSAPublicKey` of PKCS #1, in DER  | SHA-256; PKCS #1 v1.5      |
//!
//! ### Web console
//!
//! With [`Console`], the server delivers the files that `npm run build` makes in `ui/out`, at
//! `/console` and below it. `/` leads there. Without it, these addresses are unknown.
//!
//! The files are the same for everyone and need no session. The requests that the pages send to
//! the API need one, as from any other client. People begin it with the client certificate of
//! their browser.
//!
//! A browser sends this certificate with every request to the server, also if the page of
//! another website makes it. Such a page can't do anything with it:
//!
//! - `POST /auth/login` refuses requests that come from another website.
//! - All other requests need the token of the session in a header. Another website doesn't know
//!   the token, and browsers don't let it send this header unless CORS allows it, see below.
//! - A page of the console only runs the scripts that belong to it, and no other website can
//!   show it as a part of its own.
//!
//! Browsers don't store the answers of the API.
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use hsm_rest_api::{RestApiServer, RestApiConfig};
//!
//! #[tokio::main]
//! async fn main() {
//!     // Create server with default configuration
//!     let config = RestApiConfig::default();
//!     let server = RestApiServer::new(config);
//!
//!     // Start serving on configured address
//!     server.serve().await.unwrap();
//! }
//! ```
//!
//! ## Authentication
//!
//! A client signs in with the certificate that it uses for the connection:
//!
//! ```text
//! POST /auth/login
//! ```
//!
//! The Common Name in the certificate has to be in the server's list of clients
//! ([`AppState::with_clients`](middleware::AppState::with_clients)), which also has the
//! client's namespace and roles. The answer has the token of the session and the number of
//! seconds until it ends:
//!
//! ```json
//! {
//!   "token": "...",
//!   "user": {"username": "payment-service", "roles": ["Operator"], "namespace": "payments"},
//!   "expires_at": "2027-01-15T11:30:00.123456789+00:00",
//!   "expires_in": 3600
//! }
//! ```
//!
//! All other endpoints, except `/health`, `/ready` and the [web console](#web-console), need
//! this token:
//!
//! ```text
//! POST /keys HTTP/1.1
//! Host: hsm.example.com
//! Authorization: Bearer <token>
//! Content-Type: application/json
//!
//! {"algorithm": "ED25519", "purpose": "SIGN"}
//! ```
//!
//! The session only works with the certificate that the client signed in with, and ends
//! with it at the latest. Without a list, nobody can sign in this way.
//!
//! Debug builds also have `POST /auth/dev-login`, with a name and a password.
//!
//! ## Request/Response Examples
//!
//! ### Generate a Key
//!
//! ```text
//! POST /keys
//! Content-Type: application/json
//!
//! {
//!   "algorithm": "ED25519",
//!   "purpose": "SIGN",
//!   "namespace": "production"
//! }
//!
//! Response 201 Created:
//! {
//!   "key_id": "5f0c...",
//!   "algorithm": "ED25519",
//!   "purpose": "SIGN",
//!   "public_key": "c5hF1XEtq7W1QN/3r6GPMiegAZ+dTTKhVh5EXNowXI8=",
//!   "created_at": "2027-01-15T10:30:00.123456789Z"
//! }
//! ```
//!
//! ### Sign Data
//!
//! ```text
//! POST /keys/5f0c.../sign
//! Content-Type: application/json
//!
//! {
//!   "data": "SGVsbG8gV29ybGQ="   // base64-encoded message
//! }
//!
//! Response 200 OK:
//! {
//!   "signature": "u0b7xQ...",    // base64-encoded signature
//!   "algorithm": "ED25519"
//! }
//! ```
//!
//! ### List Keys with Pagination
//!
//! ```text
//! GET /keys?namespace=production&state=ACTIVE&limit=2
//!
//! Response 200 OK:
//! {
//!   "keys": [
//!     {"key_id": "5f0c...", "algorithm": "ED25519", "active": true, ...},
//!     {"key_id": "b81d...", "algorithm": "ECDSA_P256", "active": true, ...}
//!   ],
//!   "total": 42,
//!   "next_cursor": "2027-01-15T10:30:00.123456789Z_b81d..."
//! }
//!
//! GET /keys?namespace=production&state=ACTIVE&limit=2&cursor=2027-01-15T10:30:00.123456789Z_b81d...
//! ```
//!
//! ## Error Handling
//!
//! Errors are returned as JSON with HTTP status codes:
//!
//! ```text
//! HTTP/1.1 401 Unauthorized
//! Content-Type: application/json
//!
//! {
//!   "error": "UNAUTHORIZED",
//!   "message": "Authentication failed"
//! }
//! ```
//!
//! | Status Code | Description                        |
//! |-------------|------------------------------------|
//! | 400         | Bad request (invalid JSON/params)  |
//! | 401         | Authentication required            |
//! | 403         | Permission denied (insufficient RBAC role) |
//! | 404         | Key or resource not found          |
//! | 429         | Rate limit exceeded                |
//! | 500         | Internal server error              |
//!
//! ## CORS Configuration
//!
//! Enable CORS for browser clients:
//!
//! ```rust,ignore
//! use hsm_rest_api::{create_router_with_cors, RestApiConfig};
//!
//! # async fn example() {
//! let config = RestApiConfig::default();
//! let state = AppState::new(config);
//! let origins = vec!["https://example.com".to_string()];
//! let router = create_router_with_cors(state, origins);
//! // Router now accepts cross-origin requests
//! # }
//! ```
//!
//! ## Security Considerations
//!
//! - Always use HTTPS in production (TLS 1.2+ required)
//! - Rotate session tokens regularly
//! - Use short TTLs for sensitive operations
//! - Enable rate limiting to prevent abuse
//! - Attach an audit logger, as `hsm-server` does. It gets entries about each change, use of
//!   a key, sign-in, sign-out and refused request. Requests that only read have none

pub mod config;
mod console;
pub mod error;
pub mod handlers;
pub(crate) mod measure;
pub mod middleware;
pub(crate) mod refusals;
pub mod routes;
pub mod server;
pub mod types;

pub use config::RestApiConfig;
pub use console::Console;
pub use error::{ApiError, Result};
pub use routes::{create_router, create_router_with_cors};
pub use server::RestApiServer;

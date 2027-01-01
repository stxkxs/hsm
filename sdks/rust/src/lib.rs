//! HSM Rust SDK
//!
//! Official Rust SDK for HSM (Hardware Security Module).
//!
//! # Example
//!
//! ```rust,no_run
//! use hsm_client::{ClientConfig, HsmClient, MtlsConfig};
//! use std::fs::read;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // The certificate of the client, its private key, and the authority of the server
//!     let ca = read("ca.crt")?;
//!     let mtls = MtlsConfig::from_pem(&read("client.crt")?, &read("client.key")?, Some(&ca))?;
//!     let client = HsmClient::new(ClientConfig {
//!         base_url: "https://hsm.example.com:8443".to_string(),
//!         mtls: Some(mtls),
//!         ..Default::default()
//!     });
//!
//!     // Generate a key
//!     let key = client.keys().generate_ed25519(None, None, None).await?;
//!     println!("Generated key: {}", key.key_id);
//!
//!     // Sign data
//!     let signature = client.sign(&key.key_id, b"Hello, World!", None).await?;
//!     println!("Signature: {}", signature.signature);
//!
//!     // Verify signature
//!     let valid = client.verify(&key.key_id, b"Hello, World!", &signature.signature).await?;
//!     println!("Valid: {}", valid.valid);
//!
//!     Ok(())
//! }
//! ```

mod client;
mod crypto;
mod error;
mod mtls;
mod types;

pub use client::{
    CircuitBreaker, CircuitState, HsmClient, KeyManager, RetryStrategy, TokenManager,
};
pub use crypto::{
    concat_bytes, constant_time_equal, der_to_raw, from_base64, from_hex, hmac_sha256, is_base64,
    normalize_string_to_base64, normalize_to_base64, random_bytes, raw_to_der, sha256, sha384,
    sha512, to_base64, to_hex,
};
pub use error::{HsmError, Result};
pub use mtls::MtlsConfig;
pub use types::{
    AuditEntry, AuditLogOptions, AuditLogResponse, BatchDecryptItem, BatchDecryptRequest,
    BatchDecryptResponse, BatchEncryptItem, BatchEncryptRequest, BatchEncryptResponse,
    BatchSignItem, BatchSignRequest, BatchSignResponse, BatchVerifyItem, BatchVerifyRequest,
    BatchVerifyResponse, ClientConfig, ComponentStatus, DecryptRequest, DecryptResponse,
    EncryptRequest, EncryptResponse, GenerateKeyRequest, GenerateKeyResponse, HealthResponse,
    KeyAlgorithm, KeyMetadata, KeyPurpose, KeyState, ListKeysOptions, ListKeysResponse,
    ReadyResponse, RetryConfig, SessionScope, SignRequest, SignResponse, VerifyRequest,
    VerifyResponse,
};

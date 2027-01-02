//! Protection of keys by hardware and by AWS KMS
//!
//! [`HardwareBackend`] is the interface between the storage and the key manager on one side, and
//! a trusted execution environment (TEE) on the other side.
//!
//! | Feature     | Backend                 | What it does                                   |
//! |-------------|-------------------------|------------------------------------------------|
//! | `aws-nitro` | `NitroEnclaveBackend`   | Seals and unseals keys with AWS KMS            |
//! | `intel-sgx` | `SgxBackend`            | Nothing. It can't be created                   |
//! | `amd-sev`   | `SevBackend`            | Nothing. It can't be created                   |
//!
//! No backend attests, verifies a report or signs. Those functions return
//! [`HardwareError::NotImplemented`]. A sealed key isn't bound to the code of an enclave: who can
//! unseal it is up to the policy of the KMS key.
//!
//! `hsm-server` doesn't use this crate.
//!
//! # Example
//!
//! ```rust,no_run
//! # #[cfg(feature = "aws-nitro")]
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use hsm_hardware_backend::{HardwareBackend, NitroConfig, NitroEnclaveBackend, PlaintextKey};
//!
//! let config = NitroConfig {
//!     region: "us-east-1".to_string(),
//!     kms_key_arn: "arn:aws:kms:us-east-1:123456789012:key/...".to_string(),
//!     enclave_cid: None,
//!     verify_attestation: false,
//!     expected_pcrs: None,
//! };
//! let backend = NitroEnclaveBackend::new(config).await?;
//!
//! let key = PlaintextKey::new(vec![0u8; 32]);
//! let sealed = backend.seal_key(&key).await?;
//! let unsealed = backend.unseal_key(&sealed).await?;
//! assert_eq!(unsealed.as_bytes(), key.as_bytes());
//! # Ok(())
//! # }
//! ```

pub mod backend;
pub mod error;
pub mod types;

// Backend implementations
#[cfg(feature = "aws-nitro")]
pub mod nitro;

#[cfg(feature = "intel-sgx")]
pub mod sgx;

#[cfg(feature = "amd-sev")]
pub mod sev;

// Re-export core types
pub use backend::{verify_attestation_report, HardwareBackend};
pub use error::{HardwareError, HardwareResult};
pub use types::{
    AttestationReport, BackendConfig, BackendType, PlaintextKey, SealedKey, SealedKeyMetadata,
    TeeMeasurements,
};

// Re-export backend types based on features
#[cfg(feature = "aws-nitro")]
pub use nitro::{NitroConfig, NitroEnclaveBackend};

#[cfg(feature = "intel-sgx")]
pub use sgx::{SgxBackend, SgxConfig};

#[cfg(feature = "amd-sev")]
pub use sev::{SevBackend, SevConfig};

// Re-export config types
#[cfg(feature = "aws-nitro")]
pub use types::NitroConfig as NitroConfigType;

#[cfg(feature = "intel-sgx")]
pub use types::SgxConfig as SgxConfigType;

#[cfg(feature = "amd-sev")]
pub use types::SevConfig as SevConfigType;

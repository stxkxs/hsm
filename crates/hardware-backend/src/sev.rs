//! AMD SEV (Secure Encrypted Virtualization) backend
//!
//! It isn't implemented: [`SevBackend::new`] returns an error. An implementation has to get its
//! sealing key from the security processor, so that only a VM with the same launch measurement
//! can unseal a key.

use crate::{
    error::{HardwareError, HardwareResult},
    AttestationReport, BackendType, HardwareBackend, PlaintextKey, SealedKey, TeeMeasurements,
};
use async_trait::async_trait;

/// Configuration for AMD SEV backend
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SevConfig {
    /// Path to SEV device (usually /dev/sev)
    pub device_path: String,

    /// Expected launch measurement
    pub expected_measurement: Option<Vec<u8>>,

    /// Enable remote attestation
    pub enable_remote_attestation: bool,

    /// Use SEV-SNP features
    pub use_snp: bool,
}

impl Default for SevConfig {
    fn default() -> Self {
        Self {
            device_path: "/dev/sev".to_string(),
            expected_measurement: None,
            enable_remote_attestation: false,
            use_snp: false,
        }
    }
}

/// AMD SEV backend. It has no values, because [`SevBackend::new`] always returns an error.
#[derive(Debug)]
pub enum SevBackend {}

impl SevBackend {
    /// Create a new AMD SEV backend
    ///
    /// # Errors
    ///
    /// Always [`HardwareError::NotImplemented`].
    pub async fn new(_config: SevConfig) -> HardwareResult<Self> {
        Err(HardwareError::NotImplemented(
            "there is no AMD SEV backend, so it can't protect keys".to_string(),
        ))
    }
}

#[async_trait]
impl HardwareBackend for SevBackend {
    async fn seal_key(&self, _plaintext: &PlaintextKey) -> HardwareResult<SealedKey> {
        match *self {}
    }

    async fn unseal_key(&self, _sealed: &SealedKey) -> HardwareResult<PlaintextKey> {
        match *self {}
    }

    async fn attest(&self, _nonce: Option<&[u8]>) -> HardwareResult<AttestationReport> {
        match *self {}
    }

    async fn verify_attestation(
        &self,
        _report: &AttestationReport,
        _expected_measurements: &TeeMeasurements,
    ) -> HardwareResult<()> {
        match *self {}
    }

    async fn remote_sign(&self, _key_id: &str, _message: &[u8]) -> HardwareResult<Vec<u8>> {
        match *self {}
    }

    fn backend_type(&self) -> BackendType {
        match *self {}
    }

    async fn is_available(&self) -> bool {
        match *self {}
    }
}

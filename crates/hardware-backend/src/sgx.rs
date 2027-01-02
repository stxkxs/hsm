//! Intel SGX (Software Guard Extensions) backend
//!
//! It isn't implemented: [`SgxBackend::new`] returns an error. An implementation has to get its
//! sealing key from the processor, so that only the same enclave, or an enclave of the same
//! signer, can unseal a key.

use crate::{
    error::{HardwareError, HardwareResult},
    AttestationReport, BackendType, HardwareBackend, PlaintextKey, SealedKey, TeeMeasurements,
};
use async_trait::async_trait;

/// Configuration for Intel SGX backend
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct SgxConfig {
    /// Path to the signed enclave file (.so)
    pub enclave_path: String,

    /// Expected MRENCLAVE (code measurement)
    pub expected_mrenclave: Option<Vec<u8>>,

    /// Expected MRSIGNER (signer measurement)
    pub expected_mrsigner: Option<Vec<u8>>,

    /// Enable remote attestation
    pub enable_remote_attestation: bool,

    /// Intel Attestation Service (IAS) API key
    pub ias_api_key: Option<String>,

    /// Seal to this enclave (MRENCLAVE) instead of to its signer (MRSIGNER)
    pub use_mrenclave_sealing: bool,
}

/// Intel SGX backend. It has no values, because [`SgxBackend::new`] always returns an error.
#[derive(Debug)]
pub enum SgxBackend {}

impl SgxBackend {
    /// Create a new Intel SGX backend
    ///
    /// # Errors
    ///
    /// Always [`HardwareError::NotImplemented`].
    pub async fn new(_config: SgxConfig) -> HardwareResult<Self> {
        Err(HardwareError::NotImplemented(
            "there is no Intel SGX backend, so it can't protect keys".to_string(),
        ))
    }
}

#[async_trait]
impl HardwareBackend for SgxBackend {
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

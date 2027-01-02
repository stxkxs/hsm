//! Hardware backend trait definition
//!
//! This module defines the core `HardwareBackend` trait that all TEE implementations must provide.

use crate::{
    error::{HardwareError, HardwareResult},
    AttestationReport, PlaintextKey, SealedKey, TeeMeasurements,
};
use async_trait::async_trait;

/// Core hardware backend trait for TEE operations
///
/// This trait provides a uniform interface for key sealing, unsealing, attestation,
/// and remote signing across different TEE platforms (AWS Nitro, Intel SGX, AMD SEV).
///
/// # What is implemented
///
/// Only sealing and unsealing with AWS KMS, in the backend for AWS Nitro. Everything else returns
/// [`HardwareError::NotImplemented`]. An implementation must never return an invented result,
/// because the caller relies on it:
///
/// 1. **Sealing**: what the sealed key contains isn't enough to unseal it
/// 2. **Attestation**: the platform has signed the report, and the nonce in it is the caller's
/// 3. **Verification**: the signature leads to the root certificate of the platform's vendor
/// 4. **Signing**: the signature can be verified with the public key of the key
///
/// # Examples
///
/// ```rust,no_run
/// use hsm_hardware_backend::{HardwareBackend, PlaintextKey};
///
/// async fn example(backend: &dyn HardwareBackend) -> Result<(), Box<dyn std::error::Error>> {
///     let plaintext = PlaintextKey::new(vec![0u8; 32]);
///     let sealed = backend.seal_key(&plaintext).await?;
///     let unsealed = backend.unseal_key(&sealed).await?;
///     assert_eq!(unsealed.as_bytes(), plaintext.as_bytes());
///     Ok(())
/// }
/// ```
#[async_trait]
pub trait HardwareBackend: Send + Sync {
    /// Seal (encrypt) a plaintext key
    ///
    /// The backend says who can unseal the sealed key.
    ///
    /// # Errors
    ///
    /// Returns an error if the key can't be sealed
    async fn seal_key(&self, plaintext: &PlaintextKey) -> HardwareResult<SealedKey>;

    /// Unseal (decrypt) a sealed key
    ///
    /// The plaintext key is zeroized when dropped.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The sealed key was sealed by another type of backend
    /// - The sealed key has been changed
    /// - The backend doesn't allow it
    async fn unseal_key(&self, sealed: &SealedKey) -> HardwareResult<PlaintextKey>;

    /// Generate an attestation report proving code is running in a TEE
    ///
    /// Attestation reports provide cryptographic proof of:
    /// - The code running in the TEE (code hash)
    /// - The configuration/data loaded (data hash)
    /// - The TEE platform and version
    ///
    /// # Arguments
    ///
    /// * `nonce` - Optional nonce for freshness (prevents replay)
    ///
    /// # Returns
    ///
    /// An `AttestationReport` with measurements and signature
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The backend can't attest ([`HardwareError::NotImplemented`])
    /// - Attestation service is unavailable
    /// - TEE is not properly initialized
    /// - Signature generation fails
    async fn attest(&self, nonce: Option<&[u8]>) -> HardwareResult<AttestationReport>;

    /// Verify an attestation report from another TEE
    ///
    /// # Arguments
    ///
    /// * `report` - The attestation report to verify
    /// * `expected_measurements` - The expected TEE measurements
    ///
    /// # Returns
    ///
    /// `Ok(())` if verification succeeds
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The backend can't verify reports ([`HardwareError::NotImplemented`])
    /// - Signature verification fails
    /// - Measurements don't match expected values
    /// - Attestation document is malformed
    /// - Attestation has expired or nonce is replayed
    async fn verify_attestation(
        &self,
        report: &AttestationReport,
        expected_measurements: &TeeMeasurements,
    ) -> HardwareResult<()>;

    /// Perform a cryptographic signing operation inside the TEE
    ///
    /// # Arguments
    ///
    /// * `key_id` - Identifier of the key to use for signing
    /// * `message` - The message to sign
    ///
    /// # Returns
    ///
    /// The signature bytes
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The backend can't sign ([`HardwareError::NotImplemented`])
    /// - Key not found
    /// - Signing operation fails
    /// - TEE is not available
    async fn remote_sign(&self, key_id: &str, message: &[u8]) -> HardwareResult<Vec<u8>>;

    /// Get the backend type
    fn backend_type(&self) -> crate::BackendType;

    /// Check if the backend is available and functional
    ///
    /// This can be used for health checks and backend selection.
    async fn is_available(&self) -> bool;
}

/// Verify an attestation report against expected measurements
///
/// # Errors
///
/// Always [`HardwareError::NotImplemented`]: no backend verifies who signed a report, and the
/// measurements in a report prove nothing without that.
pub async fn verify_attestation_report(
    report: &AttestationReport,
    _expected_measurements: &TeeMeasurements,
) -> HardwareResult<()> {
    Err(HardwareError::NotImplemented(format!(
        "verification of an attestation report ({})",
        report.backend_type
    )))
}

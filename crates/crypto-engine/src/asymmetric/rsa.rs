//! RSA digital signatures (legacy support).
//!
//! Provides RSA signing and verification with PKCS#1 v1.5 and PSS padding schemes.
//! `rsa` 0.10 includes the constant-time mitigations for RUSTSEC-2023-0071 (Marvin).
//! PKCS#1 v1.5 remains a legacy padding scheme; prefer PSS, or Ed25519/ECDSA for new keys.
//!
//! # Deprecation Notice
//!
//! RSA usage is deprecated for new applications. All RSA operations emit:
//! - A warning log message recommending Ed25519/ECDSA
//! - Metrics tracking RSA vs modern algorithm usage
//!
//! # Recommendations
//!
//! - **New applications**: Use Ed25519 (fastest, most secure)
//! - **Legacy interop**: Use RSA-PSS if possible (more secure than PKCS#1 v1.5)
//! - **Key size**: Use 2048 bits minimum, 3072+ for long-term security

use crate::{CryptoError, KeyMaterial, Result};
use rsa::pkcs1::{DecodeRsaPublicKey, EncodeRsaPublicKey};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::sha2::Sha256;
use rsa::{PrivateKey, PublicKey};
use std::sync::atomic::{AtomicBool, Ordering};

/// Static flag to control deprecation warning frequency (warn once per session)
static RSA_DEPRECATION_WARNED: AtomicBool = AtomicBool::new(false);

/// Log a deprecation warning for RSA usage (once per session)
fn log_rsa_deprecation_warning(operation: &str) {
    // Only warn once per session to avoid log spam
    if !RSA_DEPRECATION_WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            operation = operation,
            "RSA is a legacy algorithm. Prefer Ed25519 or ECDSA for new key generation."
        );
    }

    // Always increment metrics for monitoring
    metrics::counter!("crypto.rsa.usage", "operation" => operation.to_string()).increment(1);
    metrics::counter!("crypto.algorithm.legacy").increment(1);
}

/// RSA cryptographic engine.
///
/// Provides RSA key generation, signing, and verification with multiple padding schemes.
///
/// # Security
///
/// - **Recommended alternative**: Ed25519 or ECDSA for new applications
/// - **If RSA required**: Use PSS padding over PKCS#1 v1.5
/// - `rsa` 0.10 includes the RUSTSEC-2023-0071 (Marvin) mitigations
///
/// # Performance
///
/// RSA is significantly slower than elliptic curve alternatives:
/// - RSA-2048 sign: ~1,000 ops/sec
/// - RSA-2048 verify: ~20,000 ops/sec
/// - Compare to Ed25519 sign: ~38,000 ops/sec
pub struct RsaEngine;

impl RsaEngine {
    /// Generates an RSA keypair.
    ///
    /// # Arguments
    ///
    /// * `bits` - Key size in bits (minimum 2048, recommended 3072+)
    ///
    /// # Returns
    ///
    /// Tuple of (private key in PKCS#8 DER, public key in PKCS#1 DER)
    ///
    /// # Errors
    ///
    /// Returns error if key generation fails or serialization fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use hsm_crypto_engine::asymmetric::rsa::RsaEngine;
    ///
    /// let (private_key, public_key) = RsaEngine::generate_keypair(2048).unwrap();
    /// assert_eq!(private_key.as_bytes().len() > 0, true);
    /// ```
    ///
    /// # Security
    ///
    /// - Minimum 2048 bits for short-term security
    /// - 3072 bits recommended for long-term security (post-2030)
    /// - 4096 bits for maximum security (performance penalty)
    ///
    /// # Performance
    ///
    /// Key generation is expensive:
    /// - 2048-bit: ~100ms
    /// - 3072-bit: ~500ms
    /// - 4096-bit: ~2000ms
    pub fn generate_keypair(bits: usize) -> Result<(KeyMaterial, Vec<u8>)> {
        log_rsa_deprecation_warning("generate_keypair");

        let private_key = PrivateKey::new(&mut getrandom::SysRng, bits)
            .map_err(|e| CryptoError::Internal(e.to_string()))?;

        let public_key = private_key.to_public_key();

        let private_der = private_key
            .to_pkcs8_der()
            .map_err(|e| CryptoError::Internal(e.to_string()))?;
        let public_der = public_key
            .to_pkcs1_der()
            .map_err(|e| CryptoError::Internal(e.to_string()))?;

        Ok((
            KeyMaterial::from_bytes(private_der.as_bytes().to_vec()),
            public_der.as_bytes().to_vec(),
        ))
    }

    /// Signs a message using RSA PKCS#1 v1.5 with SHA-256.
    ///
    /// # Arguments
    ///
    /// * `key` - RSA private key in PKCS#8 DER format
    /// * `message` - Data to sign
    ///
    /// # Returns
    ///
    /// RSA signature bytes
    ///
    /// # Errors
    ///
    /// Returns error if key cannot be parsed or signing fails.
    ///
    /// # Security Warning
    ///
    /// PKCS#1 v1.5 padding is vulnerable to various attacks. Prefer PSS padding
    /// for new applications via `sign_pss_sha256`.
    ///
    pub fn sign_pkcs1v15_sha256(key: &KeyMaterial, message: &[u8]) -> Result<Vec<u8>> {
        log_rsa_deprecation_warning("sign_pkcs1v15");

        let private_key = PrivateKey::from_pkcs8_der(key.as_bytes())
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;

        private_key
            .pkcs1v15_sign::<Sha256>(message)
            .map_err(|e| CryptoError::Internal(e.to_string()))
    }

    /// Verifies an RSA PKCS#1 v1.5 signature with SHA-256.
    ///
    /// # Arguments
    ///
    /// * `public_key` - RSA public key in PKCS#1 DER format
    /// * `message` - Original data that was signed
    /// * `signature` - Signature bytes to verify
    ///
    /// # Returns
    ///
    /// `true` if signature is valid, error otherwise
    ///
    /// # Errors
    ///
    /// Returns error if key cannot be parsed, signature is invalid, or verification fails.
    pub fn verify_pkcs1v15_sha256(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool> {
        log_rsa_deprecation_warning("verify_pkcs1v15");

        let public_key = PublicKey::from_pkcs1_der(public_key)
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;

        public_key
            .pkcs1v15_verify::<Sha256>(message, signature)
            .map(|_| true)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }

    /// Signs a message using RSA-PSS with SHA-256.
    ///
    /// # Arguments
    ///
    /// * `key` - RSA private key in PKCS#8 DER format
    /// * `message` - Data to sign
    ///
    /// # Returns
    ///
    /// RSA-PSS signature bytes
    ///
    /// # Errors
    ///
    /// Returns error if key cannot be parsed or signing fails.
    ///
    /// # Security
    ///
    /// PSS padding is more secure than PKCS#1 v1.5 and recommended for new RSA applications.
    /// Prefer Ed25519 if possible.
    ///
    /// # Performance
    ///
    /// PSS is slightly slower than PKCS#1 v1.5 due to more complex padding.
    pub fn sign_pss_sha256(key: &KeyMaterial, message: &[u8]) -> Result<Vec<u8>> {
        log_rsa_deprecation_warning("sign_pss");

        let private_key = PrivateKey::from_pkcs8_der(key.as_bytes())
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;

        private_key
            .pss_sign::<Sha256>(message)
            .map_err(|e| CryptoError::Internal(e.to_string()))
    }

    /// Verifies an RSA-PSS signature with SHA-256.
    ///
    /// # Arguments
    ///
    /// * `public_key` - RSA public key in PKCS#1 DER format
    /// * `message` - Original data that was signed
    /// * `signature` - Signature bytes to verify
    ///
    /// # Returns
    ///
    /// `true` if signature is valid, error otherwise
    ///
    /// # Errors
    ///
    /// Returns error if key cannot be parsed, signature is invalid, or verification fails.
    pub fn verify_pss_sha256(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool> {
        log_rsa_deprecation_warning("verify_pss");

        let public_key = PublicKey::from_pkcs1_der(public_key)
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;

        public_key
            .pss_verify::<Sha256>(message, signature)
            .map(|_| true)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rsa_pkcs1v15_sign_verify() {
        let (private_key, public_key) = RsaEngine::generate_keypair(2048).unwrap();
        let message = b"test message";

        let signature = RsaEngine::sign_pkcs1v15_sha256(&private_key, message).unwrap();
        let valid = RsaEngine::verify_pkcs1v15_sha256(&public_key, message, &signature).unwrap();

        assert!(valid);
    }

    #[test]
    fn test_rsa_pss_sign_verify() {
        let (private_key, public_key) = RsaEngine::generate_keypair(2048).unwrap();
        let message = b"test message";

        let signature = RsaEngine::sign_pss_sha256(&private_key, message).unwrap();
        let valid = RsaEngine::verify_pss_sha256(&public_key, message, &signature).unwrap();

        assert!(valid);
    }

    #[test]
    fn test_rsa_invalid_signature() {
        let (_, public_key) = RsaEngine::generate_keypair(2048).unwrap();
        let message = b"test message";
        let bad_signature = vec![0u8; 256];

        let result = RsaEngine::verify_pkcs1v15_sha256(&public_key, message, &bad_signature);
        assert!(result.is_err());
    }
}

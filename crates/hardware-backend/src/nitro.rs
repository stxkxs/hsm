//! AWS Nitro Enclaves backend
//!
//! This backend seals keys with AWS KMS. It doesn't talk to an enclave.
//!
//! # Envelope encryption
//!
//! To seal a key, it
//!
//! 1. encrypts the key with a new random data key (AES-256-GCM),
//! 2. lets AWS KMS encrypt the data key, and
//! 3. returns both ciphertexts and the metadata.
//!
//! To unseal a key, AWS KMS decrypts the data key, which then decrypts the key.
//!
//! # Who can unseal a key
//!
//! Everyone whom the policy of the KMS key allows to decrypt. The sealed key isn't bound to the
//! measurements (PCRs) of an enclave.
//!
//! # What isn't implemented
//!
//! Attestation and signing inside an enclave: those functions return
//! [`HardwareError::NotImplemented`], and so does [`NitroEnclaveBackend::new`] for settings that
//! need attestation.

use crate::{
    error::{HardwareError, HardwareResult},
    verify_attestation_report, AttestationReport, BackendType, HardwareBackend, PlaintextKey,
    SealedKey, SealedKeyMetadata, TeeMeasurements,
};
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::Arc;
use tracing::{debug, info};
use zeroize::Zeroizing;

#[cfg(feature = "aws-nitro")]
use aws_config::BehaviorVersion;
#[cfg(feature = "aws-nitro")]
use aws_sdk_kms::{primitives::Blob, Client as KmsClient};

/// Configuration for AWS Nitro Enclaves backend
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NitroConfig {
    /// AWS region
    pub region: String,

    /// KMS key ARN for envelope encryption
    pub kms_key_arn: String,

    /// Enclave CID (Context ID). It has no effect: this backend doesn't talk to an enclave.
    pub enclave_cid: Option<u32>,

    /// Verify attestation on every operation. It has to be false, because attestation isn't
    /// implemented.
    pub verify_attestation: bool,

    /// Expected PCR values. It has to be None, because attestation isn't implemented.
    pub expected_pcrs: Option<HashMap<u32, Vec<u8>>>,
}

/// AWS Nitro Enclaves backend implementation
///
/// It seals keys with AWS KMS. The [module](self) says what that protects, and what isn't
/// implemented.
pub struct NitroEnclaveBackend {
    #[cfg(feature = "aws-nitro")]
    kms_client: Arc<KmsClient>,

    config: NitroConfig,
}

impl NitroEnclaveBackend {
    /// Create a new Nitro Enclaves backend
    ///
    /// # Arguments
    ///
    /// * `config` - Nitro enclave configuration
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - `config` needs attestation ([`HardwareError::NotImplemented`])
    /// - AWS credentials are not available
    /// - AWS KMS doesn't describe the key
    #[cfg(feature = "aws-nitro")]
    pub async fn new(config: NitroConfig) -> HardwareResult<Self> {
        if config.verify_attestation || config.expected_pcrs.is_some() {
            return Err(HardwareError::NotImplemented(
                "AWS Nitro attestation: set verify_attestation to false, and no expected_pcrs"
                    .to_string(),
            ));
        }

        info!("Initializing AWS Nitro Enclaves backend");
        debug!("Region: {}, KMS Key: {}", config.region, config.kms_key_arn);

        // Initialize AWS SDK
        let sdk_config = aws_config::defaults(BehaviorVersion::latest())
            .region(aws_config::Region::new(config.region.clone()))
            .load()
            .await;

        let kms_client = Arc::new(KmsClient::new(&sdk_config));

        // Verify KMS key is accessible
        kms_client
            .describe_key()
            .key_id(&config.kms_key_arn)
            .send()
            .await
            .map_err(|e| {
                HardwareError::AwsKmsError(format!("Failed to describe KMS key: {}", e))
            })?;

        info!("AWS Nitro Enclaves backend initialized successfully");

        Ok(Self { kms_client, config })
    }

    /// Placeholder for when aws-nitro feature is disabled
    #[cfg(not(feature = "aws-nitro"))]
    pub async fn new(_config: NitroConfig) -> HardwareResult<Self> {
        Err(HardwareError::BackendNotAvailable(
            "AWS Nitro backend not compiled (enable 'aws-nitro' feature)".to_string(),
        ))
    }

    /// Envelope encryption: Encrypt data with DEK, then encrypt DEK with KMS
    #[cfg(feature = "aws-nitro")]
    async fn envelope_encrypt(&self, plaintext: &[u8]) -> HardwareResult<(Vec<u8>, Vec<u8>)> {
        use aes_gcm::{
            aead::{Aead, KeyInit, OsRng},
            Aes256Gcm, Nonce,
        };
        use rand::RngCore;

        // Generate random DEK (Data Encryption Key)
        let key = Aes256Gcm::generate_key(&mut OsRng);
        let cipher = Aes256Gcm::new(&key);

        // Generate random nonce
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        // Encrypt plaintext with DEK
        let mut ciphertext = cipher
            .encrypt(nonce, plaintext)
            .map_err(|e| HardwareError::EncryptionError(e.to_string()))?;

        // Prepend nonce to ciphertext
        let mut encrypted_data = nonce_bytes.to_vec();
        encrypted_data.append(&mut ciphertext);

        // Encrypt DEK with KMS
        let dek_bytes = Zeroizing::new(key.to_vec());
        let encrypted_dek = self.kms_encrypt(&dek_bytes).await?;

        Ok((encrypted_data, encrypted_dek))
    }

    #[cfg(not(feature = "aws-nitro"))]
    async fn envelope_encrypt(&self, _plaintext: &[u8]) -> HardwareResult<(Vec<u8>, Vec<u8>)> {
        Err(HardwareError::BackendNotAvailable(
            "AWS Nitro backend not compiled".to_string(),
        ))
    }

    /// Envelope decryption: Decrypt DEK with KMS, then decrypt data with DEK
    #[cfg(feature = "aws-nitro")]
    async fn envelope_decrypt(
        &self,
        encrypted_data: &[u8],
        encrypted_dek: &[u8],
    ) -> HardwareResult<Vec<u8>> {
        use aes_gcm::{
            aead::{Aead, KeyInit},
            Aes256Gcm, Key, Nonce,
        };

        // Decrypt DEK with KMS
        let dek_bytes = self.kms_decrypt(encrypted_dek).await?;
        let dek = Zeroizing::new(dek_bytes);

        // Extract nonce and ciphertext
        if encrypted_data.len() < 12 {
            return Err(HardwareError::DecryptionError(
                "Invalid ciphertext: too short".to_string(),
            ));
        }

        let nonce = Nonce::from_slice(&encrypted_data[..12]);
        let ciphertext = &encrypted_data[12..];

        // Decrypt data with DEK
        let key = Key::<Aes256Gcm>::from_slice(&dek);
        let cipher = Aes256Gcm::new(key);

        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| HardwareError::DecryptionError(e.to_string()))?;

        Ok(plaintext)
    }

    #[cfg(not(feature = "aws-nitro"))]
    async fn envelope_decrypt(
        &self,
        _encrypted_data: &[u8],
        _encrypted_dek: &[u8],
    ) -> HardwareResult<Vec<u8>> {
        Err(HardwareError::BackendNotAvailable(
            "AWS Nitro backend not compiled".to_string(),
        ))
    }

    /// The encryption context of every data key
    ///
    /// It is a fixed part of the format: AWS KMS decrypts a data key only with the context it was
    /// encrypted with. It isn't a measurement of an enclave.
    #[cfg(feature = "aws-nitro")]
    fn encryption_context() -> HashMap<String, String> {
        HashMap::from([
            ("enclave_pcr0".to_string(), "placeholder_pcr0".to_string()),
            ("enclave_version".to_string(), "1.0".to_string()),
        ])
    }

    /// Encrypt data using AWS KMS
    #[cfg(feature = "aws-nitro")]
    async fn kms_encrypt(&self, plaintext: &[u8]) -> HardwareResult<Vec<u8>> {
        let result = self
            .kms_client
            .encrypt()
            .key_id(&self.config.kms_key_arn)
            .plaintext(Blob::new(plaintext))
            .set_encryption_context(Some(Self::encryption_context()))
            .send()
            .await
            .map_err(|e| HardwareError::AwsKmsError(format!("KMS encrypt failed: {}", e)))?;

        let ciphertext = result.ciphertext_blob().ok_or_else(|| {
            HardwareError::EncryptionError("KMS returned no ciphertext".to_string())
        })?;

        Ok(ciphertext.as_ref().to_vec())
    }

    #[cfg(not(feature = "aws-nitro"))]
    async fn kms_encrypt(&self, _plaintext: &[u8]) -> HardwareResult<Vec<u8>> {
        Err(HardwareError::BackendNotAvailable(
            "AWS Nitro backend not compiled".to_string(),
        ))
    }

    /// Decrypt data using AWS KMS
    #[cfg(feature = "aws-nitro")]
    async fn kms_decrypt(&self, ciphertext: &[u8]) -> HardwareResult<Vec<u8>> {
        let result = self
            .kms_client
            .decrypt()
            .key_id(&self.config.kms_key_arn)
            .ciphertext_blob(Blob::new(ciphertext))
            .set_encryption_context(Some(Self::encryption_context()))
            .send()
            .await
            .map_err(|e| HardwareError::AwsKmsError(format!("KMS decrypt failed: {}", e)))?;

        let plaintext = result.plaintext().ok_or_else(|| {
            HardwareError::DecryptionError("KMS returned no plaintext".to_string())
        })?;

        Ok(plaintext.as_ref().to_vec())
    }

    #[cfg(not(feature = "aws-nitro"))]
    async fn kms_decrypt(&self, _ciphertext: &[u8]) -> HardwareResult<Vec<u8>> {
        Err(HardwareError::BackendNotAvailable(
            "AWS Nitro backend not compiled".to_string(),
        ))
    }
}

#[async_trait]
impl HardwareBackend for NitroEnclaveBackend {
    async fn seal_key(&self, plaintext: &PlaintextKey) -> HardwareResult<SealedKey> {
        debug!("Sealing key with AWS Nitro Enclaves");

        let (encrypted_data, encrypted_dek) = self.envelope_encrypt(plaintext.as_bytes()).await?;

        let metadata = SealedKeyMetadata {
            algorithm: "AES-256-GCM + AWS-KMS".to_string(),
            version: 1,
            sealed_at: hsm_time::Timestamp::now().unix_seconds(),
            backend_type: BackendType::AwsNitro,
            additional: {
                let mut map = HashMap::new();
                map.insert("kms_key_arn".to_string(), self.config.kms_key_arn.clone());
                map
            },
        };

        Ok(SealedKey {
            ciphertext: encrypted_data,
            metadata,
            backend_data: encrypted_dek,
        })
    }

    async fn unseal_key(&self, sealed: &SealedKey) -> HardwareResult<PlaintextKey> {
        debug!("Unsealing key with AWS Nitro Enclaves");

        // Verify backend type
        if sealed.metadata.backend_type != BackendType::AwsNitro {
            return Err(HardwareError::UnsealingFailed(
                "Sealed key is not from AWS Nitro backend".to_string(),
            ));
        }

        let plaintext_bytes = self
            .envelope_decrypt(&sealed.ciphertext, &sealed.backend_data)
            .await?;

        Ok(PlaintextKey::new(plaintext_bytes))
    }

    async fn attest(&self, _nonce: Option<&[u8]>) -> HardwareResult<AttestationReport> {
        Err(HardwareError::NotImplemented(
            "AWS Nitro attestation".to_string(),
        ))
    }

    async fn verify_attestation(
        &self,
        report: &AttestationReport,
        expected_measurements: &TeeMeasurements,
    ) -> HardwareResult<()> {
        verify_attestation_report(report, expected_measurements).await
    }

    async fn remote_sign(&self, _key_id: &str, _message: &[u8]) -> HardwareResult<Vec<u8>> {
        Err(HardwareError::NotImplemented(
            "signing inside an AWS Nitro enclave".to_string(),
        ))
    }

    fn backend_type(&self) -> BackendType {
        BackendType::AwsNitro
    }

    async fn is_available(&self) -> bool {
        #[cfg(feature = "aws-nitro")]
        {
            // Check if we can communicate with KMS
            self.kms_client
                .describe_key()
                .key_id(&self.config.kms_key_arn)
                .send()
                .await
                .is_ok()
        }

        #[cfg(not(feature = "aws-nitro"))]
        false
    }
}

#[cfg(all(test, feature = "aws-nitro"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_nitro_backend_availability() {
        // This test requires AWS credentials and a KMS key
        // In CI, it should be skipped unless credentials are available
        let config = NitroConfig {
            region: "us-east-1".to_string(),
            kms_key_arn: "arn:aws:kms:us-east-1:123456789012:key/test".to_string(),
            enclave_cid: Some(16),
            verify_attestation: false,
            expected_pcrs: None,
        };

        // This will fail without valid AWS credentials
        let _result = NitroEnclaveBackend::new(config).await;
        // Not asserting success since we may not have credentials in test environment
    }
}

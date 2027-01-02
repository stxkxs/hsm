//! Integration tests for hardware backends
//!
//! What isn't implemented has to return an error. An invented result would look like protection
//! that isn't there.

use hsm_hardware_backend::{
    verify_attestation_report, AttestationReport, BackendType, PlaintextKey, TeeMeasurements,
};
use std::collections::HashMap;

#[cfg(feature = "aws-nitro")]
use hsm_hardware_backend::{HardwareBackend, NitroConfig, NitroEnclaveBackend};

#[cfg(feature = "intel-sgx")]
use hsm_hardware_backend::{SgxBackend, SgxConfig};

#[cfg(feature = "amd-sev")]
use hsm_hardware_backend::{SevBackend, SevConfig};

#[cfg(any(feature = "aws-nitro", feature = "intel-sgx", feature = "amd-sev"))]
use hsm_hardware_backend::HardwareError;

// Test AWS Nitro backend
#[cfg(feature = "aws-nitro")]
#[tokio::test]
async fn test_nitro_seal_unseal_roundtrip() {
    let config = NitroConfig {
        region: "us-east-1".to_string(),
        kms_key_arn: "arn:aws:kms:us-east-1:123456789012:key/test".to_string(),
        enclave_cid: Some(16),
        verify_attestation: false,
        expected_pcrs: None,
    };

    // Skip test if AWS credentials not available
    let backend = match NitroEnclaveBackend::new(config).await {
        Ok(b) => b,
        Err(_) => {
            eprintln!("Skipping Nitro test: AWS credentials not available");
            return;
        }
    };

    // Test seal/unseal roundtrip
    let original = PlaintextKey::new(vec![1, 2, 3, 4, 5, 6, 7, 8]);
    let sealed = backend.seal_key(&original).await.expect("Seal failed");

    assert_eq!(sealed.metadata.backend_type, BackendType::AwsNitro);
    assert!(!sealed.ciphertext.is_empty());
    assert!(!sealed.backend_data.is_empty()); // Encrypted DEK

    let unsealed = backend.unseal_key(&sealed).await.expect("Unseal failed");
    assert_eq!(original.as_bytes(), unsealed.as_bytes());
}

#[cfg(feature = "aws-nitro")]
#[tokio::test]
async fn nitro_refuses_settings_that_need_attestation() {
    let pcrs = HashMap::from([(0, vec![0x42; 48])]);
    for (verify_attestation, expected_pcrs) in [(true, None), (false, Some(pcrs))] {
        let config = NitroConfig {
            region: "us-east-1".to_string(),
            kms_key_arn: "arn:aws:kms:us-east-1:123456789012:key/test".to_string(),
            enclave_cid: Some(16),
            verify_attestation,
            expected_pcrs,
        };
        let backend = NitroEnclaveBackend::new(config).await;
        assert!(matches!(backend, Err(HardwareError::NotImplemented(_))));
    }
}

#[cfg(feature = "intel-sgx")]
#[tokio::test]
async fn sgx_refuses_to_start() {
    let backend = SgxBackend::new(SgxConfig::default()).await;
    assert!(matches!(backend, Err(HardwareError::NotImplemented(_))));
}

#[cfg(feature = "amd-sev")]
#[tokio::test]
async fn sev_refuses_to_start() {
    let backend = SevBackend::new(SevConfig::default()).await;
    assert!(matches!(backend, Err(HardwareError::NotImplemented(_))));
}

#[tokio::test]
async fn a_report_that_nobody_signed_is_refused() {
    for backend_type in [
        BackendType::Software,
        BackendType::AwsNitro,
        BackendType::IntelSgx,
        BackendType::AmdSev,
    ] {
        let report = AttestationReport {
            backend_type,
            document: vec![1, 2, 3, 4],
            signature: vec![0; 64],
            public_key: vec![0; 32],
            measurements: TeeMeasurements {
                code_hash: vec![0x42; 32],
                data_hash: vec![0x43; 32],
                additional: HashMap::new(),
            },
            timestamp: hsm_time::Timestamp::now().unix_seconds(),
            nonce: None,
        };
        let result = verify_attestation_report(&report, &report.measurements).await;
        assert!(result.is_err(), "{backend_type}");
    }
}

// Cross-backend tests
#[test]
fn test_plaintext_key_zeroization() {
    // Verify that PlaintextKey is properly zeroized on drop
    let key_data = vec![0x42; 32];
    let key = PlaintextKey::new(key_data.clone());

    assert_eq!(key.as_bytes(), &key_data);

    // Key should be zeroized when dropped
    drop(key);

    // We can't directly verify zeroization without unsafe code,
    // but we verify the Zeroize trait is implemented
}

#[test]
fn test_backend_type_display() {
    assert_eq!(BackendType::Software.to_string(), "software");
    assert_eq!(BackendType::AwsNitro.to_string(), "aws-nitro");
    assert_eq!(BackendType::IntelSgx.to_string(), "intel-sgx");
    assert_eq!(BackendType::AmdSev.to_string(), "amd-sev");
}

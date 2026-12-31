// Simplified handlers for Module 4
// These implement the core HSM operations by delegating to key-manager and crypto-engine.

use crate::circuit_breaker::{CircuitBreaker, CircuitBreakerConfig, CircuitBreakerError};
use crate::error::ApiError;
use crate::middleware::metrics::MetricsCollector;
use crate::proto::hsm::*;
use crate::validation::{
    validate_algorithm, validate_batch_size, validate_data_size, validate_key_id,
    validate_metadata, validate_namespace,
};
use hsm_crypto_engine::{
    asymmetric::{ecdsa, ed25519, rsa},
    symmetric::aes_gcm::AesGcmEngine,
    KeyMaterial,
};
use hsm_key_manager::{
    DefaultKeyManager, Error as KeyManagerError, KeyFilter, KeyId, KeyManager, KeySpec, KeyState,
    KeyType,
};
use hsm_time::Timestamp;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tonic::{Request, Response, Status};
use tracing::info;

/// The breaker around the key manager tolerates transient failures (10 consecutive errors) and
/// recovers quickly (30s), so backend hiccups don't cascade into request floods.
const KEY_MANAGER_BREAKER: CircuitBreakerConfig = CircuitBreakerConfig {
    failure_threshold: 10,
    success_threshold: 2,
    timeout: Duration::from_secs(30),
    half_open_max_requests: 2,
};

pub struct SimpleHsmHandler {
    metrics: MetricsCollector,
    key_manager: Arc<dyn KeyManager>,
    key_manager_breaker: Arc<CircuitBreaker>,
}

impl Default for SimpleHsmHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl SimpleHsmHandler {
    pub fn new() -> Self {
        Self::with_key_manager(Arc::new(DefaultKeyManager::new()))
    }

    pub fn with_key_manager(key_manager: Arc<dyn KeyManager>) -> Self {
        Self {
            metrics: MetricsCollector::new(),
            key_manager,
            key_manager_breaker: Arc::new(CircuitBreaker::new(KEY_MANAGER_BREAKER)),
        }
    }

    /// Run a key-manager operation through the circuit breaker.
    ///
    /// Returns `Status::unavailable` when the breaker is open and `Status::resource_exhausted` when
    /// it is saturated, otherwise propagates the inner Result.
    fn run_km<F, T>(&self, op: F) -> std::result::Result<T, Status>
    where
        F: FnOnce() -> std::result::Result<T, KeyManagerError>,
    {
        match self.key_manager_breaker.call_counting(op, is_backend_fault) {
            Ok(result) => result.map_err(|e| Status::from(ApiError::from(e))),
            Err(CircuitBreakerError::CircuitOpen) => Err(Status::unavailable(
                "key-manager unavailable (circuit breaker open); retry after backoff",
            )),
            Err(CircuitBreakerError::TooManyRequests) => Err(Status::resource_exhausted(
                "key-manager recovering; too many in-flight requests",
            )),
        }
    }

    // ========================================================================
    // Health Check
    // ========================================================================

    pub fn health_check(
        &self,
        _request: Request<HealthCheckRequest>,
    ) -> std::result::Result<Response<HealthCheckResponse>, Status> {
        let timer = self.metrics.record_request();

        let response = HealthCheckResponse {
            status: health_check_response::ServingStatus::Serving as i32,
            message: "Service is healthy".to_string(),
            details: HashMap::new(),
        };

        timer.finish_success();
        Ok(Response::new(response))
    }

    // ========================================================================
    // Key Management
    // ========================================================================

    pub fn generate_key(
        &self,
        request: Request<GenerateKeyRequest>,
    ) -> std::result::Result<Response<GenerateKeyResponse>, Status> {
        let timer = self.metrics.record_request();
        let req = request.into_inner();

        // Validate inputs
        validate_namespace(&req.namespace)?;
        validate_metadata(&req.metadata)?;

        // Convert proto KeyType to key-manager KeyType
        let key_type = proto_key_type_to_km(req.key_type)?;

        // Build usage policy from proto policy (if present)
        let policy = req
            .policy
            .as_ref()
            .map(proto_policy_to_km)
            .transpose()?
            .unwrap_or_default();

        let spec = KeySpec {
            key_type,
            namespace: req.namespace.clone(),
            policy,
            labels: req.metadata.clone(),
        };

        // Generate key
        let key_id = self.run_km(|| self.key_manager.generate_key(spec))?;

        // Retrieve the key to get the public material
        let key = self.run_km(|| self.key_manager.get_key(&key_id, &req.namespace))?;

        let public_key = key.public_material.clone().unwrap_or_default();

        // Build metadata for response
        let metadata = Some(build_key_metadata(
            &key_id,
            &req.namespace,
            key_type,
            KeyState::Active,
            key.version,
        ));

        info!(key_id = %key_id, namespace = %req.namespace, "Key generated");
        timer.finish_success();

        Ok(Response::new(GenerateKeyResponse {
            key_id: key_id.to_string(),
            public_key,
            metadata,
        }))
    }

    pub fn get_key(
        &self,
        request: Request<GetKeyRequest>,
    ) -> std::result::Result<Response<GetKeyResponse>, Status> {
        let timer = self.metrics.record_request();
        let req = request.into_inner();

        // Validate inputs
        validate_key_id(req.key_id.as_bytes())?;
        validate_namespace(&req.namespace)?;

        // Parse key ID
        let key_id = KeyId::from_string(&req.key_id)
            .map_err(|_| Status::invalid_argument("Invalid key ID format"))?;

        // Get key metadata
        let km_metadata = self.run_km(|| self.key_manager.get_metadata(&key_id, &req.namespace))?;

        // Get public key material (best-effort; expired and used-up keys don't allow it).
        // Skip the breaker here: this is a best-effort lookup and we don't want a transient
        // failure to count against the breaker's threshold since we'd return an empty key anyway.
        let public_key = self
            .key_manager
            .get_key_to_decrypt_or_verify(&key_id, &req.namespace)
            .ok()
            .and_then(|k| k.public_material.clone())
            .unwrap_or_default();

        let metadata = Some(build_key_metadata(
            &km_metadata.id,
            &km_metadata.namespace,
            km_metadata.key_type,
            km_metadata.state,
            km_metadata.version,
        ));

        timer.finish_success();

        Ok(Response::new(GetKeyResponse {
            metadata,
            public_key,
        }))
    }

    pub fn delete_key(
        &self,
        request: Request<DeleteKeyRequest>,
    ) -> std::result::Result<Response<DeleteKeyResponse>, Status> {
        let timer = self.metrics.record_request();
        let req = request.into_inner();

        // Validate inputs
        validate_key_id(req.key_id.as_bytes())?;
        validate_namespace(&req.namespace)?;

        // Parse key ID
        let key_id = KeyId::from_string(&req.key_id)
            .map_err(|_| Status::invalid_argument("Invalid key ID format"))?;

        // Delete key
        self.run_km(|| self.key_manager.delete_key(&key_id, &req.namespace))?;

        info!(key_id = %req.key_id, namespace = %req.namespace, "Key deleted");
        timer.finish_success();

        Ok(Response::new(DeleteKeyResponse { success: true }))
    }

    pub fn rotate_key(
        &self,
        request: Request<RotateKeyRequest>,
    ) -> std::result::Result<Response<RotateKeyResponse>, Status> {
        let timer = self.metrics.record_request();
        let req = request.into_inner();

        // Validate inputs
        validate_key_id(req.key_id.as_bytes())?;
        validate_namespace(&req.namespace)?;

        // Parse key ID
        let key_id = KeyId::from_string(&req.key_id)
            .map_err(|_| Status::invalid_argument("Invalid key ID format"))?;

        // Rotate key
        let new_key_id = self.run_km(|| self.key_manager.rotate_key(&key_id, &req.namespace))?;

        // Get new key metadata
        let new_key = self.run_km(|| self.key_manager.get_key(&new_key_id, &req.namespace))?;

        let metadata = Some(build_key_metadata(
            &new_key_id,
            &req.namespace,
            new_key.key_type,
            new_key.state,
            new_key.version,
        ));

        info!(
            old_key_id = %req.key_id,
            new_key_id = %new_key_id,
            namespace = %req.namespace,
            "Key rotated"
        );
        timer.finish_success();

        Ok(Response::new(RotateKeyResponse {
            new_key_id: new_key_id.to_string(),
            metadata,
        }))
    }

    /// List keys in a namespace.
    ///
    /// Note: The proto defines `ListKeys` as a streaming RPC (`returns (stream KeyMetadata)`).
    /// This simplified handler returns a collected `Vec<KeyMetadata>` instead. The full streaming
    /// implementation would live in a `tonic::async_trait` service impl.
    pub fn list_keys_collected(
        &self,
        namespace: &str,
        filter_state: i32,
        max_results: i32,
    ) -> std::result::Result<Vec<KeyMetadata>, Status> {
        let ns = if namespace.is_empty() {
            "default"
        } else {
            validate_namespace(namespace)?;
            namespace
        };

        let filter = KeyFilter {
            state: proto_key_state_to_km(filter_state),
            ..Default::default()
        };

        let metadata_list = self.run_km(|| self.key_manager.list_keys(ns, filter))?;

        let limit = if max_results > 0 {
            max_results as usize
        } else {
            100
        };

        let keys: Vec<KeyMetadata> = metadata_list
            .into_iter()
            .take(limit)
            .map(|m| build_key_metadata(&m.id, &m.namespace, m.key_type, m.state, m.version))
            .collect();

        Ok(keys)
    }

    // ========================================================================
    // Cryptographic Operations
    // ========================================================================

    pub fn sign(
        &self,
        request: Request<SignRequest>,
    ) -> std::result::Result<Response<SignResponse>, Status> {
        let timer = self.metrics.record_request();
        let req = request.into_inner();

        // Validate inputs
        validate_key_id(&req.key_id)?;
        validate_namespace(&req.namespace)?;
        validate_data_size(&req.data, "sign")?;
        if !req.algorithm.is_empty() {
            validate_algorithm(&req.algorithm)?;
        }

        // Parse key ID from bytes
        let key_id_str = String::from_utf8(req.key_id.clone())
            .map_err(|_| Status::invalid_argument("key_id must be valid UTF-8"))?;
        let key_id = KeyId::from_string(&key_id_str)
            .map_err(|_| Status::invalid_argument("Invalid key ID format"))?;

        // Get the key
        let key = self.run_km(|| self.key_manager.get_key(&key_id, &req.namespace))?;
        if !key.policy.can_sign {
            let refusal = format!("Key {key_id} is not allowed to sign");
            return Err(ApiError::PolicyViolation(refusal).into());
        }

        // Get private key material
        let private_key = key.private_material.as_ref().ok_or_else(|| {
            Status::failed_precondition("Key has no private material for signing")
        })?;

        // Sign based on key type
        let (signature, algorithm) = sign_with_key(key.key_type, private_key, &req.data)
            .map_err(|e| Status::from(ApiError::CryptoError(e)))?;

        // Increment operation counter (best-effort)
        let _ = self
            .key_manager
            .increment_operations(&key_id, &req.namespace);

        info!(key_id = %key_id_str, algorithm = %algorithm, "Data signed");
        timer.finish_success();

        Ok(Response::new(SignResponse {
            signature,
            algorithm,
        }))
    }

    pub fn verify(
        &self,
        request: Request<VerifyRequest>,
    ) -> std::result::Result<Response<VerifyResponse>, Status> {
        let timer = self.metrics.record_request();
        let req = request.into_inner();

        // Validate inputs
        validate_key_id(&req.key_id)?;
        validate_namespace(&req.namespace)?;
        validate_data_size(&req.data, "verify")?;
        crate::validation::validate_signature_size(&req.signature)?;

        // Parse key ID from bytes
        let key_id_str = String::from_utf8(req.key_id.clone())
            .map_err(|_| Status::invalid_argument("key_id must be valid UTF-8"))?;
        let key_id = KeyId::from_string(&key_id_str)
            .map_err(|_| Status::invalid_argument("Invalid key ID format"))?;

        // Get the key
        let key = self.run_km(|| {
            self.key_manager
                .get_key_to_decrypt_or_verify(&key_id, &req.namespace)
        })?;

        // Get public key material
        let public_key = key.public_material.as_ref().ok_or_else(|| {
            Status::failed_precondition("Key has no public material for verification")
        })?;

        // Verify based on key type
        let valid = verify_with_key(key.key_type, public_key, &req.data, &req.signature);

        timer.finish_success();

        Ok(Response::new(VerifyResponse { valid }))
    }

    pub fn encrypt(
        &self,
        request: Request<EncryptRequest>,
    ) -> std::result::Result<Response<EncryptResponse>, Status> {
        let timer = self.metrics.record_request();
        let req = request.into_inner();

        // Validate inputs
        validate_key_id(&req.key_id)?;
        validate_namespace(&req.namespace)?;
        crate::validation::validate_plaintext_size(&req.plaintext)?;

        // Parse key ID from bytes
        let key_id_str = String::from_utf8(req.key_id.clone())
            .map_err(|_| Status::invalid_argument("key_id must be valid UTF-8"))?;
        let key_id = KeyId::from_string(&key_id_str)
            .map_err(|_| Status::invalid_argument("Invalid key ID format"))?;

        // Get the key
        let key = self.run_km(|| self.key_manager.get_key(&key_id, &req.namespace))?;
        if !key.policy.can_encrypt {
            let refusal = format!("Key {key_id} is not allowed to encrypt");
            return Err(ApiError::PolicyViolation(refusal).into());
        }

        // Get key material for encryption
        let key_material = key
            .private_material
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("Key has no material for encryption"))?;

        // Determine AAD
        let aad = if req.associated_data.is_empty() {
            None
        } else {
            Some(req.associated_data.as_slice())
        };

        // Derive an AES-256 key from the key material
        if !starts_with_secret_bytes(key.key_type) {
            return Err(Status::invalid_argument(
                "RSA keys cannot encrypt data; use a key of another type",
            ));
        }
        let encryption_key = derive_aes_key(key.key_type, key_material);

        let ciphertext_with_nonce =
            AesGcmEngine::encrypt_aes256(&encryption_key, &req.plaintext, aad)
                .map_err(|e| Status::from(ApiError::CryptoError(e.to_string())))?;

        // The AES-GCM engine prepends a 12-byte nonce to the ciphertext
        let nonce = ciphertext_with_nonce[..12].to_vec();
        let ciphertext = ciphertext_with_nonce[12..].to_vec();

        // Increment operation counter (best-effort)
        let _ = self
            .key_manager
            .increment_operations(&key_id, &req.namespace);

        info!(key_id = %key_id_str, "Data encrypted");
        timer.finish_success();

        Ok(Response::new(EncryptResponse { ciphertext, nonce }))
    }

    pub fn decrypt(
        &self,
        request: Request<DecryptRequest>,
    ) -> std::result::Result<Response<DecryptResponse>, Status> {
        let timer = self.metrics.record_request();
        let req = request.into_inner();

        // Validate inputs
        validate_key_id(&req.key_id)?;
        validate_namespace(&req.namespace)?;
        crate::validation::validate_ciphertext_size(&req.ciphertext)?;

        if req.nonce.is_empty() {
            return Err(Status::invalid_argument("nonce is required for decryption"));
        }

        // Parse key ID from bytes
        let key_id_str = String::from_utf8(req.key_id.clone())
            .map_err(|_| Status::invalid_argument("key_id must be valid UTF-8"))?;
        let key_id = KeyId::from_string(&key_id_str)
            .map_err(|_| Status::invalid_argument("Invalid key ID format"))?;

        // Get the key
        let key = self.run_km(|| {
            self.key_manager
                .get_key_to_decrypt_or_verify(&key_id, &req.namespace)
        })?;

        // Get key material for decryption
        let key_material = key
            .private_material
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("Key has no material for decryption"))?;

        // Determine AAD
        let aad = if req.associated_data.is_empty() {
            None
        } else {
            Some(req.associated_data.as_slice())
        };

        // Reconstruct the nonce || ciphertext format expected by the engine
        let mut combined = Vec::with_capacity(req.nonce.len() + req.ciphertext.len());
        combined.extend_from_slice(&req.nonce);
        combined.extend_from_slice(&req.ciphertext);

        // Derive AES key (same logic as encrypt). RSA keys are accepted here, so that data encrypted
        // with one can be recovered.
        let decryption_key = derive_aes_key(key.key_type, key_material);

        let plaintext = AesGcmEngine::decrypt_aes256(&decryption_key, &combined, aad)
            .map_err(|e| Status::from(ApiError::CryptoError(e.to_string())))?;

        // Increment operation counter (best-effort)
        let _ = self
            .key_manager
            .increment_operations(&key_id, &req.namespace);

        info!(key_id = %key_id_str, "Data decrypted");
        timer.finish_success();

        Ok(Response::new(DecryptResponse { plaintext }))
    }

    // ========================================================================
    // Batch Operations
    // ========================================================================

    pub fn batch_sign(
        &self,
        request: Request<BatchSignRequest>,
    ) -> std::result::Result<Response<BatchSignResponse>, Status> {
        let timer = self.metrics.record_request();
        let req = request.into_inner();

        validate_batch_size(req.requests.len(), "sign")?;

        let mut responses = Vec::with_capacity(req.requests.len());
        let mut errors = Vec::with_capacity(req.requests.len());

        for sign_req in &req.requests {
            match self.sign(Request::new(sign_req.clone())) {
                Ok(resp) => {
                    responses.push(resp.into_inner());
                    errors.push(String::new());
                }
                Err(status) => {
                    responses.push(SignResponse {
                        signature: Vec::new(),
                        algorithm: String::new(),
                    });
                    errors.push(status.message().to_string());
                }
            }
        }

        timer.finish_success();
        Ok(Response::new(BatchSignResponse { responses, errors }))
    }

    pub fn batch_verify(
        &self,
        request: Request<BatchVerifyRequest>,
    ) -> std::result::Result<Response<BatchVerifyResponse>, Status> {
        let timer = self.metrics.record_request();
        let req = request.into_inner();

        validate_batch_size(req.requests.len(), "verify")?;

        let mut responses = Vec::with_capacity(req.requests.len());
        let mut errors = Vec::with_capacity(req.requests.len());

        for verify_req in &req.requests {
            match self.verify(Request::new(verify_req.clone())) {
                Ok(resp) => {
                    responses.push(resp.into_inner());
                    errors.push(String::new());
                }
                Err(status) => {
                    responses.push(VerifyResponse { valid: false });
                    errors.push(status.message().to_string());
                }
            }
        }

        timer.finish_success();
        Ok(Response::new(BatchVerifyResponse { responses, errors }))
    }

    pub fn batch_encrypt(
        &self,
        request: Request<BatchEncryptRequest>,
    ) -> std::result::Result<Response<BatchEncryptResponse>, Status> {
        let timer = self.metrics.record_request();
        let req = request.into_inner();

        validate_batch_size(req.requests.len(), "encrypt")?;

        let mut responses = Vec::with_capacity(req.requests.len());
        let mut errors = Vec::with_capacity(req.requests.len());

        for encrypt_req in &req.requests {
            match self.encrypt(Request::new(encrypt_req.clone())) {
                Ok(resp) => {
                    responses.push(resp.into_inner());
                    errors.push(String::new());
                }
                Err(status) => {
                    responses.push(EncryptResponse {
                        ciphertext: Vec::new(),
                        nonce: Vec::new(),
                    });
                    errors.push(status.message().to_string());
                }
            }
        }

        timer.finish_success();
        Ok(Response::new(BatchEncryptResponse { responses, errors }))
    }

    pub fn batch_decrypt(
        &self,
        request: Request<BatchDecryptRequest>,
    ) -> std::result::Result<Response<BatchDecryptResponse>, Status> {
        let timer = self.metrics.record_request();
        let req = request.into_inner();

        validate_batch_size(req.requests.len(), "decrypt")?;

        let mut responses = Vec::with_capacity(req.requests.len());
        let mut errors = Vec::with_capacity(req.requests.len());

        for decrypt_req in &req.requests {
            match self.decrypt(Request::new(decrypt_req.clone())) {
                Ok(resp) => {
                    responses.push(resp.into_inner());
                    errors.push(String::new());
                }
                Err(status) => {
                    responses.push(DecryptResponse {
                        plaintext: Vec::new(),
                    });
                    errors.push(status.message().to_string());
                }
            }
        }

        timer.finish_success();
        Ok(Response::new(BatchDecryptResponse { responses, errors }))
    }

    // ========================================================================
    // Audit
    // ========================================================================

    pub fn get_audit_log(
        &self,
        request: Request<GetAuditLogRequest>,
    ) -> std::result::Result<Response<GetAuditLogResponse>, Status> {
        let timer = self.metrics.record_request();
        let req = request.into_inner();

        // Validate namespace if provided
        if !req.namespace.is_empty() {
            validate_namespace(&req.namespace)?;
        }

        // Note: Full audit integration requires the audit module to be wired in.
        // For now, return an empty log with the correct response structure.
        info!(
            namespace = %req.namespace,
            "Audit log requested (returning empty; audit module not yet wired)"
        );

        timer.finish_success();

        Ok(Response::new(GetAuditLogResponse {
            entries: vec![],
            next_page_token: String::new(),
            total_count: 0,
        }))
    }
}

// ============================================================================
// Helper functions
// ============================================================================

/// Whether an error means that the key manager is failing, and not that it refused the request.
///
/// Only a fault may count for the circuit breaker. If a refusal did, a client that keeps asking for a
/// deleted key would open the breaker for every other client.
fn is_backend_fault(error: &KeyManagerError) -> bool {
    match error {
        KeyManagerError::KeyNotFound(_)
        | KeyManagerError::KeyAlreadyExists(_)
        | KeyManagerError::NamespaceNotFound(_)
        | KeyManagerError::NamespaceViolation { .. }
        | KeyManagerError::KeyNotUsable(_)
        | KeyManagerError::MaxOperationsReached(_)
        | KeyManagerError::UnsupportedKeyType(_)
        | KeyManagerError::InvalidKeyData(_)
        | KeyManagerError::NotImplemented(_) => false,
        KeyManagerError::KeyGenerationFailed(_)
        | KeyManagerError::CryptoEngine(_)
        | KeyManagerError::StorageError(_)
        | KeyManagerError::HardwareNotAvailable
        | KeyManagerError::HardwareError(_) => true,
    }
}

/// Get current timestamp as seconds since UNIX epoch.
fn now_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Convert a proto KeyType enum value (i32) to key-manager KeyType.
fn proto_key_type_to_km(proto_kt: i32) -> std::result::Result<KeyType, Status> {
    match proto_kt {
        1 => Ok(KeyType::Rsa2048),
        2 => Ok(KeyType::Rsa4096),
        3 => Ok(KeyType::EcdsaP256),
        4 => Ok(KeyType::EcdsaP384),
        5 => Ok(KeyType::Ed25519),
        6 => Ok(KeyType::Aes256),
        _ => Err(Status::invalid_argument(format!(
            "Invalid or unsupported key type: {}",
            proto_kt
        ))),
    }
}

/// Convert a key-manager KeyType to proto KeyType i32 value.
fn km_key_type_to_proto(km_kt: KeyType) -> i32 {
    match km_kt {
        KeyType::Rsa2048 => 1,
        KeyType::Rsa4096 => 2,
        KeyType::EcdsaP256 => 3,
        KeyType::EcdsaP384 => 4,
        KeyType::Ed25519 => 5,
        KeyType::Aes256 => 6,
        KeyType::Rsa3072 => 1, // Map to RSA_2048 as closest available
        KeyType::Aes128 => 6,  // Map to AES_256 as closest available
        _ => 0,                // Unspecified for types not in proto
    }
}

/// Convert a proto KeyState enum value (i32) to key-manager KeyState Option.
fn proto_key_state_to_km(proto_ks: i32) -> Option<KeyState> {
    match proto_ks {
        1 => Some(KeyState::Active),
        2 => Some(KeyState::Deactivated),
        3 => Some(KeyState::Compromised),
        4 => Some(KeyState::Destroyed),
        _ => None, // Unspecified means no filter
    }
}

/// Convert a key-manager KeyState to proto KeyState i32 value.
fn km_key_state_to_proto(km_ks: KeyState) -> i32 {
    match km_ks {
        KeyState::Pending => 0,
        KeyState::Active => 1,
        KeyState::Deactivated => 2,
        KeyState::Compromised => 3,
        KeyState::Destroyed => 4,
    }
}

/// Convert a proto KeyUsagePolicy to key-manager KeyUsagePolicy.
fn proto_policy_to_km(
    proto_policy: &crate::proto::hsm::KeyUsagePolicy,
) -> std::result::Result<hsm_key_manager::KeyUsagePolicy, Status> {
    let mut can_sign = false;
    let mut can_encrypt = false;
    let mut can_derive = false;
    let can_export = proto_policy.exportable;

    for usage in &proto_policy.allowed_usages {
        match *usage {
            1 => can_sign = true,       // KEY_USAGE_SIGN
            2 => {}                     // KEY_USAGE_VERIFY (implicit with sign)
            3 => can_encrypt = true,    // KEY_USAGE_ENCRYPT
            4 => {}                     // KEY_USAGE_DECRYPT (implicit with encrypt)
            5 | 6 => can_derive = true, // KEY_USAGE_WRAP / KEY_USAGE_UNWRAP
            _ => {}
        }
    }

    // If no usages specified, default to sign + encrypt
    if proto_policy.allowed_usages.is_empty() {
        can_sign = true;
        can_encrypt = true;
    }

    let max_operations = if proto_policy.max_uses > 0 {
        Some(proto_policy.max_uses as u64)
    } else {
        None
    };

    // A time in the past is refused here: the key would be stored but never usable.
    let expires_at = match proto_policy.expiry_time {
        0 => None,
        seconds => Some(
            Timestamp::from_unix_seconds(seconds)
                .filter(|expires_at| *expires_at > Timestamp::now())
                .ok_or_else(|| {
                    Status::invalid_argument(
                        "Expiry time must be in the future, or 0 for a key that does not expire",
                    )
                })?,
        ),
    };

    Ok(hsm_key_manager::KeyUsagePolicy {
        can_sign,
        can_encrypt,
        can_derive,
        can_export,
        max_operations,
        expires_at,
    })
}

/// Build a proto KeyMetadata message from key-manager data.
fn build_key_metadata(
    key_id: &KeyId,
    namespace: &str,
    key_type: KeyType,
    state: KeyState,
    version: u32,
) -> KeyMetadata {
    let now = now_timestamp();

    KeyMetadata {
        key_id: key_id.to_string(),
        namespace: namespace.to_string(),
        key_type: km_key_type_to_proto(key_type),
        state: km_key_state_to_proto(state),
        policy: None,
        created_at: now,
        updated_at: now,
        version: version.to_string(),
    }
}

/// Sign data using the appropriate algorithm for the key type.
fn sign_with_key(
    key_type: KeyType,
    private_key: &KeyMaterial,
    data: &[u8],
) -> std::result::Result<(Vec<u8>, String), String> {
    match key_type {
        KeyType::Ed25519 => {
            let sig = ed25519::Ed25519Engine::sign(private_key, data).map_err(|e| e.to_string())?;
            Ok((sig, "ED25519".to_string()))
        }
        KeyType::EcdsaP256 => {
            let sig =
                ecdsa::EcdsaEngine::sign_p256(private_key, data).map_err(|e| e.to_string())?;
            Ok((sig, "ECDSA_P256".to_string()))
        }
        KeyType::EcdsaP384 => {
            let sig =
                ecdsa::EcdsaEngine::sign_p384(private_key, data).map_err(|e| e.to_string())?;
            Ok((sig, "ECDSA_P384".to_string()))
        }
        KeyType::Rsa2048 | KeyType::Rsa3072 | KeyType::Rsa4096 => {
            let sig = rsa::RsaEngine::sign_pkcs1v15_sha256(private_key, data)
                .map_err(|e| e.to_string())?;
            Ok((sig, "RSA_PKCS1_V15".to_string()))
        }
        _ => Err(format!("Key type {:?} does not support signing", key_type)),
    }
}

/// Verify a signature using the appropriate algorithm for the key type.
/// Returns false for invalid signatures (rather than error) to match the REST handler pattern.
fn verify_with_key(key_type: KeyType, public_key: &[u8], data: &[u8], signature: &[u8]) -> bool {
    match key_type {
        KeyType::Ed25519 => {
            ed25519::Ed25519Engine::verify(public_key, data, signature).unwrap_or(false)
        }
        KeyType::EcdsaP256 => {
            ecdsa::EcdsaEngine::verify_p256(public_key, data, signature).unwrap_or(false)
        }
        KeyType::EcdsaP384 => {
            ecdsa::EcdsaEngine::verify_p384(public_key, data, signature).unwrap_or(false)
        }
        KeyType::Rsa2048 | KeyType::Rsa3072 | KeyType::Rsa4096 => {
            rsa::RsaEngine::verify_pkcs1v15_sha256(public_key, data, signature).unwrap_or(false)
        }
        _ => false,
    }
}

/// Whether the stored private key of this type starts with secret bytes, which [`derive_aes_key`]
/// needs.
///
/// An RSA key is stored as DER. It starts with format and length fields and, for an imported key,
/// the public modulus, so an AES key made from its first 32 bytes is not a secret.
fn starts_with_secret_bytes(key_type: KeyType) -> bool {
    match key_type {
        KeyType::Rsa2048 | KeyType::Rsa3072 | KeyType::Rsa4096 => false,
        KeyType::EcdsaP256
        | KeyType::EcdsaP384
        | KeyType::EcdsaP521
        | KeyType::Secp256k1
        | KeyType::Bls12381
        | KeyType::Ed25519
        | KeyType::Ed448
        | KeyType::Aes128
        | KeyType::Aes256
        | KeyType::HdMaster
        | KeyType::HdDerived => true,
    }
}

/// Derive an AES-256 key from the given key material.
/// For symmetric keys (Aes256, Aes128), the key material is used directly.
/// For asymmetric keys, the first 32 bytes of private key material are used. Only encrypt with the
/// result if [`starts_with_secret_bytes`] holds for the key type.
fn derive_aes_key(key_type: KeyType, key_material: &KeyMaterial) -> KeyMaterial {
    match key_type {
        KeyType::Aes256 | KeyType::Aes128 => key_material.clone(),
        _ => {
            let key_bytes = key_material.as_bytes();
            let aes_key_bytes = if key_bytes.len() >= 32 {
                key_bytes[..32].to_vec()
            } else {
                let mut padded = key_bytes.to_vec();
                padded.resize(32, 0);
                padded
            };
            KeyMaterial::from_bytes(aes_key_bytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_health_check() {
        let handler = SimpleHsmHandler::new();
        let request = Request::new(HealthCheckRequest {
            service: String::new(),
        });
        let response = handler.health_check(request);
        assert!(response.is_ok());
        let resp = response.unwrap().into_inner();
        assert_eq!(
            resp.status,
            health_check_response::ServingStatus::Serving as i32
        );
        assert_eq!(resp.message, "Service is healthy");
    }

    #[test]
    fn test_generate_and_get_key() {
        let handler = SimpleHsmHandler::new();

        // Generate a key
        let gen_request = Request::new(GenerateKeyRequest {
            namespace: "test-ns".to_string(),
            key_type: 5, // ED25519
            policy: None,
            metadata: HashMap::new(),
        });
        let gen_response = handler.generate_key(gen_request);
        assert!(
            gen_response.is_ok(),
            "generate_key failed: {:?}",
            gen_response.err()
        );

        let gen_resp = gen_response.unwrap().into_inner();
        assert!(!gen_resp.key_id.is_empty());
        assert!(!gen_resp.public_key.is_empty());

        // Get the key
        let get_request = Request::new(GetKeyRequest {
            key_id: gen_resp.key_id.clone(),
            namespace: "test-ns".to_string(),
        });
        let get_response = handler.get_key(get_request);
        assert!(
            get_response.is_ok(),
            "get_key failed: {:?}",
            get_response.err()
        );

        let get_resp = get_response.unwrap().into_inner();
        assert!(get_resp.metadata.is_some());
        let meta = get_resp.metadata.unwrap();
        assert_eq!(meta.key_id, gen_resp.key_id);
    }

    #[test]
    fn test_delete_key() {
        let handler = SimpleHsmHandler::new();

        // Generate a key first
        let gen_request = Request::new(GenerateKeyRequest {
            namespace: "test-ns".to_string(),
            key_type: 5, // ED25519
            policy: None,
            metadata: HashMap::new(),
        });
        let gen_resp = handler.generate_key(gen_request).unwrap().into_inner();

        // Delete it
        let del_request = Request::new(DeleteKeyRequest {
            key_id: gen_resp.key_id.clone(),
            namespace: "test-ns".to_string(),
        });
        let del_response = handler.delete_key(del_request);
        assert!(del_response.is_ok());
        assert!(del_response.unwrap().into_inner().success);
    }

    #[test]
    fn test_rotate_key() {
        let handler = SimpleHsmHandler::new();

        // Generate a key first
        let gen_request = Request::new(GenerateKeyRequest {
            namespace: "test-ns".to_string(),
            key_type: 5, // ED25519
            policy: None,
            metadata: HashMap::new(),
        });
        let gen_resp = handler.generate_key(gen_request).unwrap().into_inner();

        // Rotate it
        let rot_request = Request::new(RotateKeyRequest {
            key_id: gen_resp.key_id.clone(),
            namespace: "test-ns".to_string(),
        });
        let rot_response = handler.rotate_key(rot_request);
        assert!(
            rot_response.is_ok(),
            "rotate_key failed: {:?}",
            rot_response.err()
        );

        let rot_resp = rot_response.unwrap().into_inner();
        assert!(!rot_resp.new_key_id.is_empty());
        assert_ne!(rot_resp.new_key_id, gen_resp.key_id);
    }

    #[test]
    fn test_sign_and_verify() {
        let handler = SimpleHsmHandler::new();

        // Generate a key
        let gen_request = Request::new(GenerateKeyRequest {
            namespace: "test-ns".to_string(),
            key_type: 5, // ED25519
            policy: None,
            metadata: HashMap::new(),
        });
        let gen_resp = handler.generate_key(gen_request).unwrap().into_inner();

        let key_id_bytes = gen_resp.key_id.as_bytes().to_vec();
        let data = b"Hello, HSM!".to_vec();

        // Sign
        let sign_request = Request::new(SignRequest {
            key_id: key_id_bytes.clone(),
            namespace: "test-ns".to_string(),
            data: data.clone(),
            algorithm: String::new(),
        });
        let sign_response = handler.sign(sign_request);
        assert!(
            sign_response.is_ok(),
            "sign failed: {:?}",
            sign_response.err()
        );

        let sign_resp = sign_response.unwrap().into_inner();
        assert!(!sign_resp.signature.is_empty());
        assert_eq!(sign_resp.algorithm, "ED25519");

        // Verify valid signature
        let verify_request = Request::new(VerifyRequest {
            key_id: key_id_bytes.clone(),
            namespace: "test-ns".to_string(),
            data: data.clone(),
            signature: sign_resp.signature.clone(),
            algorithm: "ED25519".to_string(),
        });
        let verify_response = handler.verify(verify_request);
        assert!(
            verify_response.is_ok(),
            "verify failed: {:?}",
            verify_response.err()
        );
        assert!(verify_response.unwrap().into_inner().valid);

        // Verify with wrong data should return valid=false
        let verify_wrong = Request::new(VerifyRequest {
            key_id: key_id_bytes,
            namespace: "test-ns".to_string(),
            data: b"Wrong data".to_vec(),
            signature: sign_resp.signature,
            algorithm: "ED25519".to_string(),
        });
        let verify_wrong_resp = handler.verify(verify_wrong);
        assert!(verify_wrong_resp.is_ok());
        assert!(!verify_wrong_resp.unwrap().into_inner().valid);
    }

    #[test]
    fn test_encrypt_and_decrypt() {
        let handler = SimpleHsmHandler::new();

        // Generate an Ed25519 key (we derive an AES key from its private material)
        let gen_request = Request::new(GenerateKeyRequest {
            namespace: "test-ns".to_string(),
            key_type: 5, // ED25519
            policy: None,
            metadata: HashMap::new(),
        });
        let gen_resp = handler.generate_key(gen_request).unwrap().into_inner();
        let key_id_bytes = gen_resp.key_id.as_bytes().to_vec();

        let plaintext = b"Secret message for encryption".to_vec();

        // Encrypt
        let enc_request = Request::new(EncryptRequest {
            key_id: key_id_bytes.clone(),
            namespace: "test-ns".to_string(),
            plaintext: plaintext.clone(),
            associated_data: Vec::new(),
        });
        let enc_response = handler.encrypt(enc_request);
        assert!(
            enc_response.is_ok(),
            "encrypt failed: {:?}",
            enc_response.err()
        );

        let enc_resp = enc_response.unwrap().into_inner();
        assert!(!enc_resp.ciphertext.is_empty());
        assert!(!enc_resp.nonce.is_empty());

        // Decrypt
        let dec_request = Request::new(DecryptRequest {
            key_id: key_id_bytes,
            namespace: "test-ns".to_string(),
            ciphertext: enc_resp.ciphertext,
            nonce: enc_resp.nonce,
            associated_data: Vec::new(),
        });
        let dec_response = handler.decrypt(dec_request);
        assert!(
            dec_response.is_ok(),
            "decrypt failed: {:?}",
            dec_response.err()
        );

        let dec_resp = dec_response.unwrap().into_inner();
        assert_eq!(dec_resp.plaintext, plaintext);
    }

    #[test]
    fn test_batch_sign() {
        let handler = SimpleHsmHandler::new();

        // Generate a key
        let gen_request = Request::new(GenerateKeyRequest {
            namespace: "test-ns".to_string(),
            key_type: 5, // ED25519
            policy: None,
            metadata: HashMap::new(),
        });
        let gen_resp = handler.generate_key(gen_request).unwrap().into_inner();
        let key_id_bytes = gen_resp.key_id.as_bytes().to_vec();

        // Create batch sign request
        let requests = vec![
            SignRequest {
                key_id: key_id_bytes.clone(),
                namespace: "test-ns".to_string(),
                data: b"message 1".to_vec(),
                algorithm: String::new(),
            },
            SignRequest {
                key_id: key_id_bytes,
                namespace: "test-ns".to_string(),
                data: b"message 2".to_vec(),
                algorithm: String::new(),
            },
        ];

        let batch_request = Request::new(BatchSignRequest {
            requests,
            parallel: false,
        });
        let batch_response = handler.batch_sign(batch_request);
        assert!(batch_response.is_ok());

        let batch_resp = batch_response.unwrap().into_inner();
        assert_eq!(batch_resp.responses.len(), 2);
        assert_eq!(batch_resp.errors.len(), 2);
        // Both should succeed
        assert!(batch_resp.errors[0].is_empty());
        assert!(batch_resp.errors[1].is_empty());
        assert!(!batch_resp.responses[0].signature.is_empty());
        assert!(!batch_resp.responses[1].signature.is_empty());
    }

    #[test]
    fn test_get_audit_log() {
        let handler = SimpleHsmHandler::new();
        let request = Request::new(GetAuditLogRequest {
            namespace: "test-ns".to_string(),
            start_time: 0,
            end_time: 0,
            user_id: String::new(),
            operation: String::new(),
            page_size: 10,
            page_token: String::new(),
        });
        let response = handler.get_audit_log(request);
        assert!(response.is_ok());
        let resp = response.unwrap().into_inner();
        assert_eq!(resp.total_count, 0);
        assert!(resp.entries.is_empty());
    }

    #[test]
    fn test_list_keys_collected() {
        let handler = SimpleHsmHandler::new();

        // Generate two keys
        for _ in 0..2 {
            let gen_request = Request::new(GenerateKeyRequest {
                namespace: "list-ns".to_string(),
                key_type: 5, // ED25519
                policy: None,
                metadata: HashMap::new(),
            });
            handler.generate_key(gen_request).unwrap();
        }

        // List them
        let result = handler.list_keys_collected("list-ns", 0, 10);
        assert!(result.is_ok());
        let keys = result.unwrap();
        assert_eq!(keys.len(), 2);
    }

    #[test]
    fn test_invalid_key_id() {
        let handler = SimpleHsmHandler::new();
        let request = Request::new(GetKeyRequest {
            key_id: String::new(), // Empty key ID
            namespace: "test-ns".to_string(),
        });
        let response = handler.get_key(request);
        assert!(response.is_err());
        assert_eq!(response.unwrap_err().code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn test_invalid_namespace() {
        let handler = SimpleHsmHandler::new();
        let request = Request::new(GenerateKeyRequest {
            namespace: "invalid namespace!".to_string(), // Invalid chars
            key_type: 5,
            policy: None,
            metadata: HashMap::new(),
        });
        let response = handler.generate_key(request);
        assert!(response.is_err());
        assert_eq!(response.unwrap_err().code(), tonic::Code::InvalidArgument);
    }

    fn generate_with_expiry(
        handler: &SimpleHsmHandler,
        expiry_time: i64,
    ) -> std::result::Result<GenerateKeyResponse, Status> {
        handler
            .generate_key(Request::new(GenerateKeyRequest {
                namespace: "test-ns".to_string(),
                key_type: 5, // ED25519
                policy: Some(KeyUsagePolicy {
                    expiry_time,
                    ..Default::default()
                }),
                metadata: HashMap::new(),
            }))
            .map(Response::into_inner)
    }

    fn sign_with(
        handler: &SimpleHsmHandler,
        key_id: &str,
    ) -> std::result::Result<Response<SignResponse>, Status> {
        handler.sign(Request::new(sign_request(key_id)))
    }

    fn sign_request(key_id: &str) -> SignRequest {
        SignRequest {
            key_id: key_id.as_bytes().to_vec(),
            namespace: "test-ns".to_string(),
            data: b"message".to_vec(),
            algorithm: String::new(),
        }
    }

    /// Creates a key that has already expired, which the gRPC API itself refuses to do.
    fn expired_key(key_manager: &DefaultKeyManager) -> String {
        key_manager
            .generate_key(KeySpec {
                key_type: KeyType::Ed25519,
                namespace: "test-ns".to_string(),
                policy: hsm_key_manager::KeyUsagePolicy {
                    expires_at: Some(Timestamp::now() - hsm_time::Duration::seconds(1)),
                    ..Default::default()
                },
                labels: HashMap::new(),
            })
            .expect("generate")
            .to_string()
    }

    #[test]
    fn test_expiry_time_applies_to_the_key() {
        let key_manager = Arc::new(DefaultKeyManager::new());
        let handler = SimpleHsmHandler::with_key_manager(key_manager.clone());
        let in_an_hour = Timestamp::now().unix_seconds() + 3600;

        for (expiry_time, expected) in [
            (in_an_hour, Timestamp::from_unix_seconds(in_an_hour)),
            (0, None),
        ] {
            let key_id = generate_with_expiry(&handler, expiry_time)
                .expect("generate")
                .key_id;
            let key = key_manager
                .get_key(&KeyId::from_string(&key_id).unwrap(), "test-ns")
                .expect("usable until it expires");
            assert_eq!(key.policy.expires_at, expected);
            assert!(sign_with(&handler, &key_id).is_ok());
        }
    }

    #[test]
    fn test_unusable_expiry_time_is_refused() {
        let key_manager = Arc::new(DefaultKeyManager::new());
        let handler = SimpleHsmHandler::with_key_manager(key_manager.clone());
        let now = Timestamp::now().unix_seconds();
        let year_10000 = 253_402_300_800;

        for expiry_time in [i64::MIN, -1, 1, now, year_10000, i64::MAX] {
            let status = generate_with_expiry(&handler, expiry_time).expect_err("refused");
            assert_eq!(status.code(), tonic::Code::InvalidArgument, "{expiry_time}");
        }
        let keys = key_manager.list_keys("test-ns", KeyFilter::default());
        assert!(keys.map_or(true, |keys| keys.is_empty()));
    }

    #[test]
    fn test_expired_key_is_refused_by_every_operation() {
        let key_manager = Arc::new(DefaultKeyManager::new());
        let handler = SimpleHsmHandler::with_key_manager(key_manager.clone());
        let expired = expired_key(&key_manager);
        let key_id = expired.as_bytes().to_vec();
        let namespace = "test-ns".to_string();

        let sign = sign_request(&expired);
        let verify = VerifyRequest {
            key_id: key_id.clone(),
            namespace: namespace.clone(),
            data: b"message".to_vec(),
            signature: vec![0; 64],
            algorithm: String::new(),
        };
        let encrypt = EncryptRequest {
            key_id: key_id.clone(),
            namespace: namespace.clone(),
            plaintext: b"message".to_vec(),
            associated_data: Vec::new(),
        };
        let decrypt = DecryptRequest {
            key_id,
            namespace: namespace.clone(),
            ciphertext: vec![0; 32],
            nonce: vec![0; 12],
            associated_data: Vec::new(),
        };
        let rotate = RotateKeyRequest {
            key_id: expired.clone(),
            namespace: namespace.clone(),
        };

        for (operation, status) in [
            ("sign", handler.sign(Request::new(sign.clone())).err()),
            ("verify", handler.verify(Request::new(verify.clone())).err()),
            (
                "encrypt",
                handler.encrypt(Request::new(encrypt.clone())).err(),
            ),
            (
                "decrypt",
                handler.decrypt(Request::new(decrypt.clone())).err(),
            ),
            ("rotate", handler.rotate_key(Request::new(rotate)).err()),
        ] {
            assert_eq!(
                status.map(|status| status.code()),
                Some(tonic::Code::PermissionDenied),
                "{operation}"
            );
        }

        let refused = vec!["Operation not permitted".to_string()];
        let requests = vec![sign];
        let response = handler.batch_sign(Request::new(BatchSignRequest {
            requests,
            parallel: false,
        }));
        assert_eq!(response.unwrap().into_inner().errors, refused);
        let requests = vec![verify];
        let response = handler.batch_verify(Request::new(BatchVerifyRequest {
            requests,
            parallel: false,
        }));
        assert_eq!(response.unwrap().into_inner().errors, refused);
        let requests = vec![encrypt];
        let response = handler.batch_encrypt(Request::new(BatchEncryptRequest {
            requests,
            parallel: false,
        }));
        assert_eq!(response.unwrap().into_inner().errors, refused);
        let requests = vec![decrypt];
        let response = handler.batch_decrypt(Request::new(BatchDecryptRequest {
            requests,
            parallel: false,
        }));
        assert_eq!(response.unwrap().into_inner().errors, refused);

        // Deleting it still works.
        let key_id = expired;
        let response = handler.delete_key(Request::new(DeleteKeyRequest { key_id, namespace }));
        assert!(response.is_ok());
    }

    #[test]
    fn test_expired_key_does_not_block_other_keys() {
        let key_manager = Arc::new(DefaultKeyManager::new());
        let handler = SimpleHsmHandler::with_key_manager(key_manager.clone());
        let expired = expired_key(&key_manager);
        let usable = generate_with_expiry(&handler, 0).expect("generate").key_id;

        // Ten failures in a row open the circuit breaker.
        for _ in 0..20 {
            assert!(sign_with(&handler, &expired).is_err());
        }
        assert!(sign_with(&handler, &usable).is_ok());
    }

    /// Stores a fixed secret as a key that has only `usages`. Keys made this way can verify what
    /// another one signed and decrypt what another one encrypted.
    fn key_with_usages(key_manager: &DefaultKeyManager, usages: &[KeyUsage]) -> String {
        let policy = KeyUsagePolicy {
            allowed_usages: usages.iter().map(|usage| *usage as i32).collect(),
            ..Default::default()
        };
        let spec = KeySpec {
            key_type: KeyType::Ed25519,
            namespace: "test-ns".to_string(),
            policy: proto_policy_to_km(&policy).expect("policy"),
            labels: HashMap::new(),
        };
        let key_id = key_manager.import_key(vec![7; 32], spec);
        key_id.expect("import").to_string()
    }

    fn message_to_encrypt(key_id: &str) -> EncryptRequest {
        EncryptRequest {
            key_id: key_id.as_bytes().to_vec(),
            namespace: "test-ns".to_string(),
            plaintext: b"message".to_vec(),
            associated_data: Vec::new(),
        }
    }

    #[test]
    fn test_usage_limits_apply_to_sign_and_encrypt() {
        use KeyUsage::{Decrypt, Encrypt, Sign, Unwrap, Verify, Wrap};

        let key_manager = Arc::new(DefaultKeyManager::new());
        let handler = SimpleHsmHandler::with_key_manager(key_manager.clone());
        let unlimited = key_with_usages(&key_manager, &[]);
        let signed = sign_with(&handler, &unlimited).expect("sign").into_inner();
        let encrypted = handler.encrypt(Request::new(message_to_encrypt(&unlimited)));
        let encrypted = encrypted.expect("encrypt").into_inner();

        for (usages, may_sign, may_encrypt) in [
            (&[Sign, Encrypt][..], true, true),
            (&[Sign, Verify], true, false),
            (&[Encrypt, Decrypt], false, true),
            (&[Verify], false, false),
            (&[Decrypt], false, false),
            (&[Wrap, Unwrap], false, false),
        ] {
            let key_id = key_with_usages(&key_manager, usages);
            let sign = sign_with(&handler, &key_id).err();
            let encrypt = handler.encrypt(Request::new(message_to_encrypt(&key_id)));
            for (operation, allowed, refusal) in [
                ("sign", may_sign, sign),
                ("encrypt", may_encrypt, encrypt.err()),
            ] {
                let expected = (!allowed).then_some(tonic::Code::PermissionDenied);
                let code = refusal.map(|status| status.code());
                assert_eq!(code, expected, "{operation} with {usages:?}");
            }

            // Signatures and ciphertexts that already exist stay usable, whatever the limits.
            let verified = handler.verify(Request::new(VerifyRequest {
                key_id: key_id.as_bytes().to_vec(),
                namespace: "test-ns".to_string(),
                data: b"message".to_vec(),
                signature: signed.signature.clone(),
                algorithm: String::new(),
            }));
            assert!(verified.unwrap().into_inner().valid, "{usages:?}");
            let decrypted = handler.decrypt(Request::new(DecryptRequest {
                key_id: key_id.as_bytes().to_vec(),
                namespace: "test-ns".to_string(),
                ciphertext: encrypted.ciphertext.clone(),
                nonce: encrypted.nonce.clone(),
                associated_data: Vec::new(),
            }));
            assert_eq!(decrypted.unwrap().into_inner().plaintext, b"message");
        }
    }

    #[test]
    fn test_usage_limits_affect_only_the_limited_key() {
        let key_manager = Arc::new(DefaultKeyManager::new());
        let handler = SimpleHsmHandler::with_key_manager(key_manager.clone());
        let signs = key_with_usages(&key_manager, &[KeyUsage::Sign]);
        let encrypts = key_with_usages(&key_manager, &[KeyUsage::Encrypt]);
        let refused = "Operation not permitted".to_string();

        let response = handler.batch_sign(Request::new(BatchSignRequest {
            requests: vec![sign_request(&signs), sign_request(&encrypts)],
            parallel: false,
        }));
        let errors = response.unwrap().into_inner().errors;
        assert_eq!(errors, [String::new(), refused.clone()]);
        let response = handler.batch_encrypt(Request::new(BatchEncryptRequest {
            requests: vec![message_to_encrypt(&signs), message_to_encrypt(&encrypts)],
            parallel: false,
        }));
        let errors = response.unwrap().into_inner().errors;
        assert_eq!(errors, [refused, String::new()]);

        // Ten failures in a row open the circuit breaker. Refusals are not failures.
        for _ in 0..20 {
            assert!(sign_with(&handler, &encrypts).is_err());
        }
        assert!(sign_with(&handler, &signs).is_ok());
    }

    fn rotate(handler: &SimpleHsmHandler, key_id: &str) -> String {
        let response = handler.rotate_key(Request::new(RotateKeyRequest {
            key_id: key_id.to_string(),
            namespace: "test-ns".to_string(),
        }));
        response.expect("rotate").into_inner().new_key_id
    }

    fn verify_request(key_id: &str, signature: &[u8]) -> VerifyRequest {
        VerifyRequest {
            key_id: key_id.as_bytes().to_vec(),
            namespace: "test-ns".to_string(),
            data: b"message".to_vec(),
            signature: signature.to_vec(),
            algorithm: String::new(),
        }
    }

    fn decrypt_request(key_id: &str, encrypted: &EncryptResponse) -> DecryptRequest {
        DecryptRequest {
            key_id: key_id.as_bytes().to_vec(),
            namespace: "test-ns".to_string(),
            ciphertext: encrypted.ciphertext.clone(),
            nonce: encrypted.nonce.clone(),
            associated_data: Vec::new(),
        }
    }

    #[test]
    fn test_rotated_key_still_decrypts_and_verifies() {
        let handler = SimpleHsmHandler::new();
        let created = generate_with_expiry(&handler, 0).expect("generate");
        let first = created.key_id;
        let signed = sign_with(&handler, &first).expect("sign").into_inner();
        let encrypted = handler.encrypt(Request::new(message_to_encrypt(&first)));
        let encrypted = encrypted.expect("encrypt").into_inner();

        // The key stays readable after a second rotation, when it is no longer the previous version.
        let second = rotate(&handler, &first);
        let current = rotate(&handler, &second);

        let decrypt = decrypt_request(&first, &encrypted);
        let decrypted = handler.decrypt(Request::new(decrypt.clone()));
        assert_eq!(
            decrypted.expect("decrypt").into_inner().plaintext,
            b"message"
        );
        let batch = handler.batch_decrypt(Request::new(BatchDecryptRequest {
            requests: vec![decrypt],
            parallel: false,
        }));
        let batch = batch.expect("batch decrypt").into_inner();
        assert_eq!(batch.responses[0].plaintext, b"message");

        let verify = verify_request(&first, &signed.signature);
        let verified = handler.verify(Request::new(verify.clone()));
        assert!(verified.expect("verify").into_inner().valid);
        let batch = handler.batch_verify(Request::new(BatchVerifyRequest {
            requests: vec![verify],
            parallel: false,
        }));
        assert!(batch.expect("batch verify").into_inner().responses[0].valid);

        let shown = handler.get_key(Request::new(GetKeyRequest {
            key_id: first.clone(),
            namespace: "test-ns".to_string(),
        }));
        let shown = shown.expect("get").into_inner();
        assert_eq!(shown.public_key, created.public_key);
        assert_eq!(
            shown.metadata.unwrap().state(),
            crate::proto::hsm::KeyState::Inactive
        );

        // Only the current version signs and encrypts.
        for (key_id, expected) in [
            (&first, Some(tonic::Code::PermissionDenied)),
            (&second, Some(tonic::Code::PermissionDenied)),
            (&current, None),
        ] {
            let sign = sign_with(&handler, key_id).err();
            assert_eq!(sign.map(|status| status.code()), expected);
            let encrypt = handler.encrypt(Request::new(message_to_encrypt(key_id)));
            assert_eq!(encrypt.err().map(|status| status.code()), expected);
        }
    }

    #[test]
    fn test_usage_limits_hold_for_every_version_of_a_key() {
        let key_manager = Arc::new(DefaultKeyManager::new());
        let handler = SimpleHsmHandler::with_key_manager(key_manager.clone());

        for (usages, may_sign, may_encrypt) in [
            (&[KeyUsage::Sign][..], true, false),
            (&[KeyUsage::Encrypt], false, true),
            (&[KeyUsage::Decrypt], false, false),
        ] {
            let old = key_with_usages(&key_manager, usages);
            let new = rotate(&handler, &old);
            for (key_id, may_sign, may_encrypt) in
                [(&old, false, false), (&new, may_sign, may_encrypt)]
            {
                let sign = sign_with(&handler, key_id).err();
                let encrypt = handler.encrypt(Request::new(message_to_encrypt(key_id)));
                for (allowed, refusal) in [(may_sign, sign), (may_encrypt, encrypt.err())] {
                    let expected = (!allowed).then_some(tonic::Code::PermissionDenied);
                    assert_eq!(refusal.map(|status| status.code()), expected, "{usages:?}");
                }
            }
        }
    }

    fn generate_with_max_uses(handler: &SimpleHsmHandler, max_uses: i64) -> String {
        let response = handler.generate_key(Request::new(GenerateKeyRequest {
            namespace: "test-ns".to_string(),
            key_type: 5, // ED25519
            policy: Some(KeyUsagePolicy {
                max_uses,
                ..Default::default()
            }),
            metadata: HashMap::new(),
        }));
        response.expect("generate").into_inner().key_id
    }

    #[test]
    fn test_max_uses_holds_for_every_version_of_a_key() {
        let handler = SimpleHsmHandler::new();
        let used_up = Some(tonic::Code::PermissionDenied);

        let old = generate_with_max_uses(&handler, 3);
        let encrypted = handler.encrypt(Request::new(message_to_encrypt(&old)));
        let encrypted = encrypted.expect("encrypt").into_inner();
        let decrypt = || {
            let response = handler.decrypt(Request::new(decrypt_request(&old, &encrypted)));
            response.err().map(|status| status.code())
        };

        // The old key keeps the uses that it has left, and gets no new ones.
        let new = rotate(&handler, &old);
        assert_eq!([decrypt(), decrypt(), decrypt()], [None, None, used_up]);
        rotate(&handler, &old);
        assert_eq!(decrypt(), used_up);

        // The new key has the same limit.
        for expected in [None, None, None, used_up] {
            let sign = sign_with(&handler, &new).err();
            assert_eq!(sign.map(|status| status.code()), expected);
        }
    }

    /// Sends a request 20 times that is refused with `code`, then uses another key. Ten failures in a
    /// row open the circuit breaker.
    fn assert_refused_without_blocking<T>(
        handler: &SimpleHsmHandler,
        code: tonic::Code,
        request: impl Fn() -> std::result::Result<T, Status>,
    ) {
        for _ in 0..20 {
            assert_eq!(request().err().map(|status| status.code()), Some(code));
        }
        let usable = generate_with_expiry(handler, 0).expect("generate").key_id;
        assert!(sign_with(handler, &usable).is_ok());
    }

    #[test]
    fn test_deleted_key_does_not_block_other_keys() {
        let handler = SimpleHsmHandler::new();
        let deleted = generate_with_expiry(&handler, 0).expect("generate").key_id;
        let delete = || {
            handler.delete_key(Request::new(DeleteKeyRequest {
                key_id: deleted.clone(),
                namespace: "test-ns".to_string(),
            }))
        };
        assert!(delete().is_ok());

        let not_found = tonic::Code::NotFound;
        assert_refused_without_blocking(&handler, not_found, || sign_with(&handler, &deleted));
        assert_refused_without_blocking(&handler, not_found, delete);
    }

    #[test]
    fn test_used_up_key_does_not_block_other_keys() {
        let handler = SimpleHsmHandler::new();
        let used_up = generate_with_max_uses(&handler, 1);
        assert!(sign_with(&handler, &used_up).is_ok());

        let refused = tonic::Code::PermissionDenied;
        assert_refused_without_blocking(&handler, refused, || sign_with(&handler, &used_up));
    }

    #[test]
    fn test_unsupported_key_type_does_not_block_other_keys() {
        let handler = SimpleHsmHandler::new();
        let request = GenerateKeyRequest {
            namespace: "test-ns".to_string(),
            key_type: 6, // AES_256, which the key manager cannot generate
            policy: None,
            metadata: HashMap::new(),
        };

        assert_refused_without_blocking(&handler, tonic::Code::InvalidArgument, || {
            handler.generate_key(Request::new(request.clone()))
        });
    }

    fn handler_with_storage(directory: &std::path::Path) -> SimpleHsmHandler {
        use hsm_storage::{EncryptedFileStorage, MasterKey};

        let master_key = MasterKey::from_bytes(vec![7; 32]).expect("master key");
        let storage = EncryptedFileStorage::new(directory.to_path_buf(), master_key);
        let storage = Arc::new(std::sync::Mutex::new(storage.expect("storage")));
        SimpleHsmHandler::with_key_manager(Arc::new(DefaultKeyManager::with_storage(storage)))
    }

    #[test]
    fn test_long_namespace_does_not_block_other_keys() {
        let directory = tempfile::tempdir().expect("tempdir");
        let handler = handler_with_storage(directory.path());
        let request = |length| GenerateKeyRequest {
            namespace: "n".repeat(length),
            key_type: 5, // ED25519
            policy: None,
            metadata: HashMap::new(),
        };

        let longest = crate::validation::MAX_NAMESPACE_SIZE;
        assert!(handler.generate_key(Request::new(request(longest))).is_ok());
        assert_refused_without_blocking(&handler, tonic::Code::InvalidArgument, || {
            handler.generate_key(Request::new(request(longest + 1)))
        });
    }

    #[test]
    fn test_failed_delete_is_reported_and_can_be_repeated() {
        let directory = tempfile::tempdir().expect("tempdir");
        let handler = handler_with_storage(directory.path());
        let key_id = generate_with_expiry(&handler, 0).expect("generate").key_id;
        let delete = || {
            let deleted = handler.delete_key(Request::new(DeleteKeyRequest {
                key_id: key_id.clone(),
                namespace: "test-ns".to_string(),
            }));
            deleted.map(drop).map_err(|status| status.code())
        };

        let keys = directory.path().join("namespaces");
        let moved = directory.path().join("moved");
        std::fs::rename(&keys, &moved).expect("move the keys away");
        std::fs::write(&keys, b"").expect("put a file there");
        assert_eq!(delete(), Err(tonic::Code::Internal));

        std::fs::remove_file(&keys).expect("remove the file");
        std::fs::rename(&moved, &keys).expect("move the keys back");
        assert_eq!(delete(), Ok(()));
        assert_eq!(delete(), Err(tonic::Code::NotFound));
    }

    #[test]
    fn test_storage_failure_blocks_requests_until_it_is_over() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut handler = handler_with_storage(directory.path());
        let timeout = Duration::from_millis(500);
        handler.key_manager_breaker = Arc::new(CircuitBreaker::new(CircuitBreakerConfig {
            timeout,
            ..KEY_MANAGER_BREAKER
        }));
        let usable = generate_with_expiry(&handler, 0).expect("generate").key_id;
        let unknown = KeyId::new().to_string();

        // Keys cannot be written while a file is in the place of their directory.
        let keys = directory.path().join("namespaces");
        let moved = directory.path().join("moved");
        std::fs::rename(&keys, &moved).expect("move the keys away");
        std::fs::write(&keys, b"").expect("put a file there");
        for _ in 0..10 {
            // A request that is refused does not hide the failure.
            let refused = sign_with(&handler, &unknown).expect_err("refused");
            assert_eq!(refused.code(), tonic::Code::NotFound);
            let failed = generate_with_expiry(&handler, 0).expect_err("cannot be stored");
            assert_eq!(failed.code(), tonic::Code::Internal);
        }
        for key_id in [&usable, &unknown] {
            let blocked = sign_with(&handler, key_id).expect_err("blocked");
            assert_eq!(blocked.code(), tonic::Code::Unavailable);
        }

        std::fs::remove_file(&keys).expect("remove the file");
        std::fs::rename(&moved, &keys).expect("move the keys back");
        std::thread::sleep(timeout);
        for _ in 0..5 {
            assert!(generate_with_expiry(&handler, 0).is_ok());
            assert!(sign_with(&handler, &usable).is_ok());
        }
    }

    #[test]
    fn test_proto_key_type_conversion() {
        assert!(matches!(proto_key_type_to_km(1), Ok(KeyType::Rsa2048)));
        assert!(matches!(proto_key_type_to_km(5), Ok(KeyType::Ed25519)));
        assert!(proto_key_type_to_km(99).is_err());
    }

    #[test]
    fn test_km_key_state_conversion() {
        assert_eq!(km_key_state_to_proto(KeyState::Active), 1);
        assert_eq!(km_key_state_to_proto(KeyState::Destroyed), 4);
    }

    #[test]
    fn test_encrypt_with_aad() {
        let handler = SimpleHsmHandler::new();

        let gen_request = Request::new(GenerateKeyRequest {
            namespace: "test-ns".to_string(),
            key_type: 5, // ED25519
            policy: None,
            metadata: HashMap::new(),
        });
        let gen_resp = handler.generate_key(gen_request).unwrap().into_inner();
        let key_id_bytes = gen_resp.key_id.as_bytes().to_vec();

        let plaintext = b"data with AAD".to_vec();
        let aad = b"additional authenticated data".to_vec();

        // Encrypt with AAD
        let enc_request = Request::new(EncryptRequest {
            key_id: key_id_bytes.clone(),
            namespace: "test-ns".to_string(),
            plaintext: plaintext.clone(),
            associated_data: aad.clone(),
        });
        let enc_resp = handler.encrypt(enc_request).unwrap().into_inner();

        // Decrypt with correct AAD
        let dec_request = Request::new(DecryptRequest {
            key_id: key_id_bytes.clone(),
            namespace: "test-ns".to_string(),
            ciphertext: enc_resp.ciphertext.clone(),
            nonce: enc_resp.nonce.clone(),
            associated_data: aad,
        });
        let dec_resp = handler.decrypt(dec_request).unwrap().into_inner();
        assert_eq!(dec_resp.plaintext, plaintext);

        // Decrypt with wrong AAD should fail
        let dec_wrong = Request::new(DecryptRequest {
            key_id: key_id_bytes,
            namespace: "test-ns".to_string(),
            ciphertext: enc_resp.ciphertext,
            nonce: enc_resp.nonce,
            associated_data: b"wrong aad".to_vec(),
        });
        assert!(handler.decrypt(dec_wrong).is_err());
    }

    #[test]
    fn test_decrypt_missing_nonce() {
        let handler = SimpleHsmHandler::new();

        let gen_request = Request::new(GenerateKeyRequest {
            namespace: "test-ns".to_string(),
            key_type: 5,
            policy: None,
            metadata: HashMap::new(),
        });
        let gen_resp = handler.generate_key(gen_request).unwrap().into_inner();
        let key_id_bytes = gen_resp.key_id.as_bytes().to_vec();

        let dec_request = Request::new(DecryptRequest {
            key_id: key_id_bytes,
            namespace: "test-ns".to_string(),
            ciphertext: b"some ciphertext".to_vec(),
            nonce: Vec::new(), // Missing nonce
            associated_data: Vec::new(),
        });
        let result = handler.decrypt(dec_request);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code(), tonic::Code::InvalidArgument);
    }

    fn generate_of_type(handler: &SimpleHsmHandler, key_type: i32) -> Vec<u8> {
        let request = Request::new(GenerateKeyRequest {
            namespace: "test-ns".to_string(),
            key_type,
            policy: None,
            metadata: HashMap::new(),
        });
        let response = handler.generate_key(request).expect("generate");
        response.into_inner().key_id.into_bytes()
    }

    fn encrypt_request(key_id: &[u8]) -> EncryptRequest {
        EncryptRequest {
            key_id: key_id.to_vec(),
            namespace: "test-ns".to_string(),
            plaintext: b"message".to_vec(),
            associated_data: Vec::new(),
        }
    }

    #[test]
    fn test_rsa_keys_cannot_encrypt() {
        let handler = SimpleHsmHandler::new();
        let rsa_key = generate_of_type(&handler, 1); // RSA_2048
        let other_key = generate_of_type(&handler, 5); // ED25519

        let status = handler
            .encrypt(Request::new(encrypt_request(&rsa_key)))
            .expect_err("refused");
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert!(status.message().contains("RSA"), "{}", status.message());

        let batch = handler
            .batch_encrypt(Request::new(BatchEncryptRequest {
                requests: vec![encrypt_request(&rsa_key), encrypt_request(&other_key)],
                parallel: false,
            }))
            .expect("batch")
            .into_inner();
        assert_eq!(batch.errors, [status.message(), ""]);
        assert!(batch.responses[0].ciphertext.is_empty());
        assert!(!batch.responses[1].ciphertext.is_empty());
    }

    #[test]
    fn test_data_encrypted_with_an_rsa_key_can_be_decrypted() {
        let key_manager = Arc::new(DefaultKeyManager::new());
        let handler = SimpleHsmHandler::with_key_manager(key_manager.clone());
        let key_id = generate_of_type(&handler, 1); // RSA_2048

        // The AES key is the first 32 bytes of the stored key.
        let id = KeyId::from_string(std::str::from_utf8(&key_id).unwrap()).unwrap();
        let key = key_manager.get_key(&id, "test-ns").expect("get");
        let stored = key.private_material.as_ref().expect("private key");
        let aes_key = KeyMaterial::from_bytes(stored.as_bytes()[..32].to_vec());
        let sealed = AesGcmEngine::encrypt_aes256(&aes_key, b"message", Some(b"context")).unwrap();
        let (nonce, ciphertext) = sealed.split_at(12);
        let request = DecryptRequest {
            key_id,
            namespace: "test-ns".to_string(),
            ciphertext: ciphertext.to_vec(),
            nonce: nonce.to_vec(),
            associated_data: b"context".to_vec(),
        };

        let response = handler.decrypt(Request::new(request.clone()));
        assert_eq!(
            response.expect("decrypt").into_inner().plaintext,
            b"message"
        );
        let batch = handler
            .batch_decrypt(Request::new(BatchDecryptRequest {
                requests: vec![request],
                parallel: false,
            }))
            .expect("batch")
            .into_inner();
        assert_eq!(batch.responses[0].plaintext, b"message");
    }
}

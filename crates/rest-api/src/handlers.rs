//! REST API Request Handlers
//!
//! Handler functions for each REST endpoint.

use crate::error::{ApiError, Result};
use crate::middleware::{check_client_rate, AppState, CurrentSession};
use crate::refusals::{log_failed_sign_in, origin};
use crate::types::{
    AuditEntry, AuditLogResponse, ComponentStatus, CreateNamespaceRequest, DecryptRequest,
    DecryptResponse, DevLoginRequest, EncryptRequest, EncryptResponse, GenerateKeyRequest,
    GenerateKeyResponse, HealthResponse, KeyAlgorithm, KeyMetadataResponse, KeyPurpose,
    KeyStateFilter, ListKeysResponse, LoginResponse, MeResponse, NamespaceResponse, ReadyResponse,
    SignRequest, SignResponse, UserInfo, VerifyRequest, VerifyResponse, WebhookCreateRequest,
    WebhookResponse,
};
use axum::{
    extract::{rejection::QueryRejection, Path, Query, State},
    http::{header, request::Parts, HeaderMap, StatusCode},
    Extension, Json,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use hsm_audit::{AuditEvent, AuditEventBuilder, EventType};
use hsm_auth::{ClientCertificate, ClientIdentity, Permission, SessionCreationResult};
use hsm_crypto_engine::asymmetric::{ecdsa, ed25519, rsa};
use hsm_key_manager::{
    Error as KeyManagerError, KeyFilter, KeyId, KeyMetadata, KeySpec, KeyState, KeyType,
    KeyUsagePolicy,
};
use hsm_time::Timestamp;
use hsm_webhooks::delivery::WebhookDeliverer;
use hsm_webhooks::{
    EventFilter, Webhook, WebhookConfig, WebhookEvent, WebhookEventType, WebhookSigner,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

// ============================================================================
// Authorization & Audit Helpers
//
// These tie the REST handlers into the three authorization layers implemented
// in `hsm_auth` (RBAC, namespace isolation, per-key ACLs) and the
// tamper-evident audit log in `hsm_audit`. Prior to this wiring the REST API
// enforced authentication ONLY — any authenticated client could perform any
// operation in any namespace on any key, and nothing was audited.
// ============================================================================

/// Enforce that at least one of the caller's roles grants `permission`.
///
/// Returns `ApiError::Forbidden` (HTTP 403) on denial. This is authorization
/// layer 2 (RBAC).
fn require_rbac(state: &AppState, identity: &ClientIdentity, permission: Permission) -> Result<()> {
    state
        .rbac
        .require_any(&identity.roles, &permission)
        .map_err(|_| {
            ApiError::Forbidden(format!(
                "role(s) {:?} lack permission {}",
                identity.roles, permission
            ))
        })
}

/// Resolve the namespace an operation runs in and enforce namespace isolation
/// (authorization layer 1).
///
/// The operating namespace is NEVER taken at face value from the request: a
/// caller may only act in a namespace they have access to. When the request
/// omits a namespace, the caller's own `identity.namespace` is used. When the
/// request names a namespace, `NamespaceManager::require_access` must pass
/// (which, for the default manager, requires it to equal the identity's
/// namespace unless explicit cross-namespace grants exist).
fn resolve_namespace(
    state: &AppState,
    identity: &ClientIdentity,
    requested: Option<&str>,
) -> Result<String> {
    let ns = requested.unwrap_or(identity.namespace.as_str());
    state
        .namespaces
        .require_access(identity, ns)
        .map_err(|_| ApiError::Forbidden(format!("no access to namespace {}", ns)))?;
    Ok(ns.to_string())
}

/// Enforce the per-key ACL for `permission` (authorization layer 3).
///
/// Keys with no ACL row are unrestricted; restricted keys default-deny.
fn require_acl(
    state: &AppState,
    identity: &ClientIdentity,
    key_id: &str,
    permission: Permission,
) -> Result<()> {
    state
        .acls
        .require_access_with_permission(key_id, identity, &permission)
        .map_err(|_| ApiError::Forbidden(format!("ACL denies access to key {}", key_id)))
}

/// Record an audit event fail-closed.
///
/// If an audit logger is attached and the write fails, the operation is failed
/// (`ApiError::Internal`) so that no signature is returned without a durable,
/// tamper-evident record. When no logger is attached (unit tests), this is a
/// no-op. A change needs more than this, see [`audited_change`].
async fn audit_success(
    state: &AppState,
    event_type: EventType,
    operation: &str,
    namespace: &str,
    client_id: &str,
    key_id: Option<String>,
) -> Result<()> {
    if let Some(audit) = state.audit.as_ref() {
        audit
            .log_success(
                event_type,
                operation.to_string(),
                namespace.to_string(),
                client_id.to_string(),
                key_id,
            )
            .await
            .map_err(|e| ApiError::Internal(format!("audit write failed: {}", e)))?;
    }
    Ok(())
}

/// Record a failed-operation audit event (best-effort).
///
/// Failures here are logged but do not mask the original error returned to the
/// caller.
async fn audit_failure(
    state: &AppState,
    event_type: EventType,
    operation: &str,
    namespace: &str,
    client_id: &str,
    key_id: Option<String>,
    reason: &str,
) {
    if let Some(audit) = state.audit.as_ref() {
        if let Err(e) = audit
            .log_failure(
                event_type,
                operation.to_string(),
                namespace.to_string(),
                client_id.to_string(),
                key_id,
                reason.to_string(),
            )
            .await
        {
            tracing::error!(error = %e, "failed to write failure audit event");
        }
    }
}

/// A change of a key, a namespace or a webhook, as the audit log names it.
struct Change {
    event_type: EventType,
    operation: &'static str,
    /// Who makes the change, and what is changed
    entry: AuditEventBuilder,
}

impl Change {
    /// `id` is what is changed, or `None` if the change creates it.
    fn new(
        event_type: EventType,
        operation: &'static str,
        namespace: &str,
        identity: &ClientIdentity,
        id: Option<String>,
    ) -> Self {
        let entry = AuditEvent::builder()
            .namespace(namespace)
            .client_id(&identity.common_name);
        let entry = match id {
            Some(id) => entry.key_id(id),
            None => entry,
        };
        Self {
            event_type,
            operation,
            entry,
        }
    }
}

/// Make a change that must not be missing in the audit log.
///
/// An `authorization` entry comes first. If it cannot be written, the request
/// fails and nothing changes. An entry with the result follows the change. Its
/// metadata has the number of the first one, and its ID is the one that `new_id`
/// returns, if the change made something new.
///
/// The `Result` of `make` is returned as it is, with one exception: if the change
/// is made but its result cannot be logged, that is an error.
///
/// All of this runs in a task of its own, which goes on if the client closes the
/// connection or the request takes too long. `make` runs on the blocking thread
/// pool. Key generation is CPU-bound (RSA can take hundreds of ms) and persistence
/// does blocking disk I/O, which would stall every other request on the same
/// runtime worker.
async fn audited_change<T, E>(
    state: &AppState,
    change: Change,
    make: impl FnOnce() -> std::result::Result<T, E> + Send + 'static,
    new_id: fn(&T) -> Option<String>,
) -> Result<std::result::Result<T, E>>
where
    T: Send + 'static,
    E: std::fmt::Display + Send + 'static,
{
    let running = state.begin_change()?;
    let audit = state.audit.clone();
    let task = tokio::spawn(async move {
        let _running = running;
        let log = async |entry: AuditEventBuilder| match &audit {
            Some(audit) => audit.log(entry).await.map(Some),
            None => Ok(None),
        };
        let audit_error = |e| ApiError::Internal(format!("audit write failed: {}", e));

        let authorization = change.entry.clone();
        let authorization = authorization
            .event_type(EventType::Authorization)
            .operation(format!("authorize_{}", change.operation))
            .success();
        let number = log(authorization).await.map_err(audit_error)?;

        let made = tokio::task::spawn_blocking(make).await;
        let new_id = match &made {
            Ok(Ok(made)) => new_id(made),
            _ => None,
        };
        let result = match &new_id {
            Some(id) => change.entry.key_id(id),
            None => change.entry,
        };
        let result = match &made {
            Ok(Ok(_)) => result.success(),
            Ok(Err(e)) => result.failure(e.to_string()),
            Err(_) => result.failure("internal error, the change may have been made"),
        };
        let result = result
            .event_type(change.event_type)
            .operation(change.operation)
            .metadata(serde_json::json!({ "authorization": number }));
        let logged = log(result).await;
        if let Err(e) = &logged {
            tracing::error!(
                error = %e,
                authorization = number,
                operation = change.operation,
                made = matches!(made, Ok(Ok(_))),
                new_id,
                "The audit log may have no result of this change"
            );
        }

        let made = made.map_err(|e| ApiError::Internal(format!("the change panicked: {}", e)))?;
        if made.is_ok() {
            logged.map_err(audit_error)?;
        }
        Ok(made)
    });
    task.await
        .map_err(|e| ApiError::Internal(format!("the task of a change panicked: {}", e)))?
}

// ============================================================================
// Type Conversions
// ============================================================================

/// Convert REST API KeyAlgorithm to key-manager KeyType
fn to_key_type(algo: &KeyAlgorithm) -> Result<KeyType> {
    match algo {
        KeyAlgorithm::Ed25519 => Ok(KeyType::Ed25519),
        KeyAlgorithm::EcdsaP256 => Ok(KeyType::EcdsaP256),
        KeyAlgorithm::EcdsaP384 => Ok(KeyType::EcdsaP384),
        KeyAlgorithm::Rsa2048 => Ok(KeyType::Rsa2048),
        KeyAlgorithm::Rsa3072 => Ok(KeyType::Rsa3072),
        KeyAlgorithm::Rsa4096 => Ok(KeyType::Rsa4096),
        KeyAlgorithm::Aes128 | KeyAlgorithm::Aes256 => Err(ApiError::BadRequest(
            "Symmetric key generation is not supported via REST API. Use the gRPC API instead."
                .to_string(),
        )),
    }
}

/// Convert key-manager KeyType to REST API KeyAlgorithm
fn to_key_algorithm(key_type: KeyType) -> KeyAlgorithm {
    match key_type {
        KeyType::Ed25519 => KeyAlgorithm::Ed25519,
        KeyType::EcdsaP256 => KeyAlgorithm::EcdsaP256,
        KeyType::EcdsaP384 => KeyAlgorithm::EcdsaP384,
        KeyType::Rsa2048 => KeyAlgorithm::Rsa2048,
        KeyType::Rsa3072 => KeyAlgorithm::Rsa3072,
        KeyType::Rsa4096 => KeyAlgorithm::Rsa4096,
        _ => KeyAlgorithm::Ed25519, // Default fallback
    }
}

/// Convert KeyPurpose to KeyUsagePolicy
fn to_usage_policy(purpose: &KeyPurpose) -> KeyUsagePolicy {
    match purpose {
        KeyPurpose::Sign => KeyUsagePolicy {
            can_sign: true,
            can_encrypt: false,
            can_derive: false,
            can_export: false,
            max_operations: None,
            expires_at: None,
        },
        KeyPurpose::Encrypt => KeyUsagePolicy {
            can_sign: false,
            can_encrypt: true,
            can_derive: false,
            can_export: false,
            max_operations: None,
            expires_at: None,
        },
        KeyPurpose::General => KeyUsagePolicy {
            can_sign: true,
            can_encrypt: true,
            can_derive: false,
            can_export: false,
            max_operations: None,
            expires_at: None,
        },
    }
}

/// Convert KeyUsagePolicy to KeyPurpose
///
/// No purpose stands for a key that may neither sign nor encrypt. It is reported as `Encrypt`
/// because it cannot sign.
fn to_key_purpose(policy: &KeyUsagePolicy) -> KeyPurpose {
    match (policy.can_sign, policy.can_encrypt) {
        (true, true) => KeyPurpose::General,
        (true, false) => KeyPurpose::Sign,
        (false, _) => KeyPurpose::Encrypt,
    }
}

/// Convert the state filter of a request to a KeyState
fn to_key_state(state: KeyStateFilter) -> KeyState {
    match state {
        KeyStateFilter::Active => KeyState::Active,
        KeyStateFilter::Inactive => KeyState::Deactivated,
        KeyStateFilter::Compromised => KeyState::Compromised,
        KeyStateFilter::Destroyed => KeyState::Destroyed,
    }
}

// ============================================================================
// Authentication Endpoints
// ============================================================================

/// `POST /auth/login` — sign in with the client certificate of the connection.
///
/// The TLS handshake has already proven that the client has this certificate, so the request
/// has no body. [`AppState::clients`] says what the client may do.
///
/// A browser sends the certificate with each request, also if the page of another website
/// makes it. Such a page can't read the answer, but it must not begin sessions either.
pub async fn login(State(state): State<AppState>, parts: Parts) -> Result<Json<LoginResponse>> {
    let certificate = parts.extensions.get::<ClientCertificate>().cloned();
    let identity = match &certificate {
        _ if is_from_another_website(&parts.headers) => {
            Err("The request comes from another website".to_string())
        }
        Some(certificate) => state
            .clients
            .identify(certificate)
            .map_err(|e| e.to_string()),
        None => Err("No client certificate".to_string()),
    };
    let identity = match identity {
        Ok(identity) => identity,
        Err(reason) => {
            let name = certificate.and_then(|certificate| certificate.common_name);
            let name = name.unwrap_or_default();
            log_failed_sign_in(&state, "login", "", &name, &reason, &parts).await?;
            return Err(ApiError::Unauthorized(reason));
        }
    };
    check_client_rate(&state, &identity)?;

    let response = begin_session(&state, identity, certificate, &parts).await?;
    metrics::counter!("rest_api.auth.login").increment(1);

    Ok(response)
}

/// Whether the page of another website makes this request. Browsers say that in headers, which
/// no page can change.
fn is_from_another_website(headers: &HeaderMap) -> bool {
    if let Some(site) = headers.get("sec-fetch-site") {
        return site != "same-origin" && site != "none";
    }
    // Older browsers only say which website it is. Clients that are not browsers send neither.
    headers.get(header::ORIGIN).is_some_and(|origin| {
        let website = origin.to_str().ok().and_then(|o| o.split_once("://"));
        let server = headers.get(header::HOST).and_then(|h| h.to_str().ok());
        !matches!((website, server), (Some((_, host)), Some(server)) if host == server)
    })
}

/// Development login endpoint (for testing only)
///
/// This endpoint is only available in development/debug builds.
/// Username determines the role:
/// - "admin" → Admin role
/// - "operator" → Operator role
/// - "auditor" → Auditor role
/// - anything else → User role
///
/// Password must be "dev" for development mode.
///
/// # Safety
/// This endpoint is gated behind `#[cfg(debug_assertions)]` and will
/// not be compiled into release builds.
#[cfg(debug_assertions)]
pub async fn dev_login(
    State(state): State<AppState>,
    parts: Parts,
    Json(request): Json<DevLoginRequest>,
) -> Result<Json<LoginResponse>> {
    // Only allow "dev" password in development mode
    if request.password != "dev" {
        let reason = "Invalid credentials";
        let name = &request.username;
        log_failed_sign_in(&state, "login", "default", name, reason, &parts).await?;
        return Err(ApiError::Unauthorized(reason.to_string()));
    }

    tracing::info!(username = %request.username, "Development login attempt");

    // Determine roles based on username
    let roles = if request.username.contains("admin") {
        vec![hsm_auth::Role::Admin]
    } else if request.username.contains("operator") {
        vec![hsm_auth::Role::Operator]
    } else if request.username.contains("auditor") {
        vec![hsm_auth::Role::Auditor]
    } else {
        vec![hsm_auth::Role::User]
    };

    // Create client identity
    let identity = ClientIdentity::new(
        request.username.clone(),
        Some("Development".to_string()),
        "default".to_string(),
        roles,
        format!("dev-{}", uuid::Uuid::new_v4()),
    );

    let response = begin_session(&state, identity, None, &parts).await?;
    metrics::counter!("rest_api.auth.dev_login").increment(1);

    Ok(response)
}

/// Begin the session of a client that has proven who it is.
///
/// Without an entry in the audit log, there is no session.
async fn begin_session(
    state: &AppState,
    identity: ClientIdentity,
    certificate: Option<ClientCertificate>,
    request: &Parts,
) -> Result<Json<LoginResponse>> {
    if let Some(audit) = &state.audit {
        let entry = AuditEvent::builder()
            .event_type(EventType::Authentication)
            .operation("login")
            .namespace(&identity.namespace)
            .client_id(&identity.common_name)
            .metadata(origin(request))
            .success();
        audit
            .log(entry)
            .await
            .map_err(|e| ApiError::Internal(format!("audit write failed: {}", e)))?;
    }

    let SessionCreationResult { session, token } = match certificate {
        Some(certificate) => state
            .sessions
            .create_session_for_certificate(identity, certificate),
        None => state.sessions.create_session(identity),
    };
    let lifetime = session.expires_at - session.created_at;
    Ok(Json(LoginResponse {
        // Format token as session_id:token
        token: format!("{}:{}", session.id, token.as_str()),
        user: user_info(&session.identity),
        expires_at: session.expires_at.to_rfc3339(),
        expires_in: u64::try_from(lifetime.whole_seconds()).unwrap_or(0),
    }))
}

fn user_info(identity: &ClientIdentity) -> UserInfo {
    UserInfo {
        username: identity.common_name.clone(),
        roles: identity.roles.iter().map(|r| format!("{:?}", r)).collect(),
        namespace: identity.namespace.clone(),
    }
}

/// Get current user endpoint
pub async fn me(
    State(_state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Extension(session): Extension<CurrentSession>,
) -> Result<Json<MeResponse>> {
    let response = MeResponse {
        user: user_info(&identity),
        session_id: session.id,
        created_at: session.created_at.to_rfc3339(),
    };

    Ok(Json(response))
}

/// Logout endpoint
pub async fn logout(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Extension(session): Extension<CurrentSession>,
) -> Result<StatusCode> {
    tracing::info!(client = %identity.common_name, "Logout");

    // The session ends even if the audit log can't be written.
    if let Err(e) = state.sessions.delete_session(&session.id) {
        tracing::warn!(error = %e, client = %identity.common_name, "Another request has ended the session");
    }
    audit_success(
        &state,
        EventType::Authentication,
        "logout",
        &identity.namespace,
        &identity.common_name,
        None,
    )
    .await?;

    metrics::counter!("rest_api.auth.logout").increment(1);

    Ok(StatusCode::NO_CONTENT)
}

// ============================================================================
// Health Endpoints
// ============================================================================

/// Health check endpoint (no auth required)
pub async fn health_check(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "healthy".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        uptime_seconds: state.start_time.elapsed().as_secs(),
    })
}

/// Readiness check endpoint (no auth required)
pub async fn ready_check(State(state): State<AppState>) -> Json<ReadyResponse> {
    let mut components = HashMap::new();

    // Check session manager
    components.insert(
        "session_manager".to_string(),
        ComponentStatus {
            status: "healthy".to_string(),
            message: Some(format!(
                "{} active sessions",
                state.sessions.active_session_count()
            )),
        },
    );

    // Check key manager by listing keys in default namespace
    let key_manager_status = match state.key_manager.list_keys("default", KeyFilter::default()) {
        Ok(_) => ComponentStatus {
            status: "healthy".to_string(),
            message: Some("Key manager operational".to_string()),
        },
        Err(e) => ComponentStatus {
            status: "degraded".to_string(),
            message: Some(format!("Key manager error: {}", e)),
        },
    };
    components.insert("key_manager".to_string(), key_manager_status);

    Json(ReadyResponse {
        ready: true,
        components,
    })
}

// ============================================================================
// Key Management Endpoints
// ============================================================================

/// Generate a new key
pub async fn generate_key(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Json(request): Json<GenerateKeyRequest>,
) -> Result<(StatusCode, Json<GenerateKeyResponse>)> {
    // Authorization: RBAC (layer 2) + namespace isolation (layer 1).
    require_rbac(&state, &identity, Permission::GenerateKey)?;
    let namespace = resolve_namespace(&state, &identity, request.namespace.as_deref())?;
    refuse_unsupported(&request)?;

    tracing::info!(
        client = %identity.common_name,
        algorithm = ?request.algorithm,
        namespace = %namespace,
        "Generating new key"
    );

    // Convert to key-manager types
    let key_type = to_key_type(&request.algorithm)?;
    let policy = to_usage_policy(&request.purpose);

    // Create key spec
    let spec = KeySpec {
        key_type,
        namespace: namespace.clone(),
        policy,
        labels: HashMap::new(),
    };

    let change = Change::new(
        EventType::KeyGeneration,
        "generate_key",
        &namespace,
        &identity,
        None,
    );
    let km = state.key_manager.clone();
    let acls = state.acls.clone();
    let generate = move || {
        let key_id = km.generate_key(spec)?;
        // Create a per-key ACL row so subsequent operations are governed by layer 3.
        // Created unrestricted (any client with the right RBAC permission and
        // namespace access may use it); operators can later restrict it.
        acls.create_acl(key_id.to_string(), false);
        Ok(key_id)
    };
    let key_id = audited_change(&state, change, generate, |key_id| Some(key_id.to_string()))
        .await?
        .map_err(|e: KeyManagerError| {
            ApiError::Internal(format!("Key generation failed: {}", e))
        })?;

    // Get the key to retrieve public key
    let key = state
        .key_manager
        .get_key(&key_id, &namespace)
        .map_err(|e| ApiError::Internal(format!("Failed to retrieve key: {}", e)))?;

    // Encode public key
    let public_key = key.public_material.as_ref().map(|pk| BASE64.encode(pk));

    let response = GenerateKeyResponse {
        key_id: key_id.to_string(),
        algorithm: request.algorithm,
        purpose: request.purpose,
        public_key,
        created_at: hsm_time::Timestamp::now().to_rfc3339(),
    };

    metrics::counter!("rest_api.keys.generated").increment(1);

    Ok((StatusCode::CREATED, Json(response)))
}

/// Refuse what the HSM can't do for a new key. Otherwise, the client would only notice later
/// that its key has another ID, or no labels.
fn refuse_unsupported(request: &GenerateKeyRequest) -> Result<()> {
    let reason = if request.key_id.is_some() {
        "key_id can't be chosen: the server gives each new key its ID"
    } else if !request.labels.is_empty() {
        "labels are not supported"
    } else {
        return Ok(());
    };
    Err(ApiError::BadRequest(reason.to_string()))
}

/// Get key metadata
pub async fn get_key(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Path(key_id): Path<String>,
) -> Result<Json<KeyMetadataResponse>> {
    tracing::info!(
        client = %identity.common_name,
        key_id = %key_id,
        "Getting key metadata"
    );

    // Authorization: RBAC ViewMetadata + namespace isolation (caller's own ns).
    require_rbac(&state, &identity, Permission::ViewMetadata)?;
    let namespace = resolve_namespace(&state, &identity, None)?;

    // Parse key ID
    let key_id = KeyId::from_string(&key_id)
        .map_err(|_| ApiError::BadRequest("Invalid key ID format".to_string()))?;

    // Per-key ACL (layer 3).
    require_acl(
        &state,
        &identity,
        &key_id.to_string(),
        Permission::ViewMetadata,
    )?;

    // Look up metadata strictly within the caller's namespace — never a
    // cross-tenant "default" fallback.
    let metadata = state
        .key_manager
        .get_metadata(&key_id, &namespace)
        .map_err(|e| ApiError::NotFound(format!("Key not found: {}", e)))?;

    let response = KeyMetadataResponse {
        key_id: metadata.id.to_string(),
        algorithm: to_key_algorithm(metadata.key_type),
        purpose: to_key_purpose(&metadata.policy),
        namespace: metadata.namespace,
        public_key: metadata.public_material.map(|pk| BASE64.encode(pk)),
        created_at: metadata.created_at.to_rfc3339(),
        last_used: None,
        labels: metadata.labels,
        active: metadata.state == KeyState::Active,
    };

    Ok(Json(response))
}

/// Delete a key
///
/// The answer is 404 only if there is no such key. If the storage fails, the key
/// can come back at the next start, so the client must learn about it.
pub async fn delete_key(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Path(key_id): Path<String>,
) -> Result<StatusCode> {
    tracing::info!(
        client = %identity.common_name,
        key_id = %key_id,
        "Deleting key"
    );

    // Authorization: DeleteKey is privileged (Admin only) + namespace isolation.
    require_rbac(&state, &identity, Permission::DeleteKey)?;
    let namespace = resolve_namespace(&state, &identity, None)?;

    // Parse key ID
    let key_id = KeyId::from_string(&key_id)
        .map_err(|_| ApiError::BadRequest("Invalid key ID format".to_string()))?;

    // Per-key ACL (layer 3).
    require_acl(
        &state,
        &identity,
        &key_id.to_string(),
        Permission::DeleteKey,
    )?;

    // Delete strictly within the caller's namespace.
    let change = Change::new(
        EventType::KeyDeletion,
        "delete_key",
        &namespace,
        &identity,
        Some(key_id.to_string()),
    );
    let km = state.key_manager.clone();
    let acls = state.acls.clone();
    let delete = move || {
        km.delete_key(&key_id, &namespace)?;
        // Drop the per-key ACL row now that the key is gone.
        acls.delete_acl(&key_id.to_string());
        Ok(())
    };
    audited_change(&state, change, delete, |_| None)
        .await?
        .map_err(|e| match e {
            KeyManagerError::KeyNotFound(_)
            | KeyManagerError::NamespaceNotFound(_)
            | KeyManagerError::NamespaceViolation { .. } => {
                ApiError::NotFound(format!("Key not found: {}", e))
            }
            _ => ApiError::Internal(format!("Key deletion failed: {}", e)),
        })?;

    metrics::counter!("rest_api.keys.deleted").increment(1);

    Ok(StatusCode::NO_CONTENT)
}

/// Rotate a key (creates new version, deactivates old)
pub async fn rotate_key(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Path(key_id): Path<String>,
) -> Result<Json<GenerateKeyResponse>> {
    tracing::info!(
        client = %identity.common_name,
        key_id = %key_id,
        "Rotating key"
    );

    // Authorization: RBAC RotateKey + namespace isolation (caller's own ns).
    require_rbac(&state, &identity, Permission::RotateKey)?;
    let namespace = resolve_namespace(&state, &identity, None)?;

    // Parse key ID
    let key_id_parsed = KeyId::from_string(&key_id)
        .map_err(|_| ApiError::BadRequest("Invalid key ID format".to_string()))?;

    // Per-key ACL (layer 3).
    require_acl(
        &state,
        &identity,
        &key_id_parsed.to_string(),
        Permission::RotateKey,
    )?;

    // Look up original key metadata strictly within the caller's namespace.
    state
        .key_manager
        .get_metadata(&key_id_parsed, &namespace)
        .map_err(|e| ApiError::NotFound(format!("Key not found: {}", e)))?;

    let change = Change::new(
        EventType::KeyRotation,
        "rotate_key",
        &namespace,
        &identity,
        Some(key_id_parsed.to_string()),
    );
    let km = state.key_manager.clone();
    let acls = state.acls.clone();
    let rotate_ns = namespace.clone();
    let rotate = move || {
        let new_key_id = km.rotate_key(&key_id_parsed, &rotate_ns)?;
        // Provision an ACL row for the new key version.
        acls.create_acl(new_key_id.to_string(), false);
        Ok(new_key_id)
    };
    let new_key_id = audited_change(&state, change, rotate, |key_id| Some(key_id.to_string()))
        .await?
        .map_err(|e: KeyManagerError| ApiError::Internal(format!("Key rotation failed: {}", e)))?;

    // Get the new key
    let new_key = state
        .key_manager
        .get_key(&new_key_id, &namespace)
        .map_err(|e| ApiError::Internal(format!("Failed to retrieve rotated key: {}", e)))?;

    let public_key = new_key.public_material.as_ref().map(|pk| BASE64.encode(pk));

    let response = GenerateKeyResponse {
        key_id: new_key_id.to_string(),
        algorithm: to_key_algorithm(new_key.key_type),
        purpose: to_key_purpose(&new_key.policy),
        public_key,
        created_at: hsm_time::Timestamp::now().to_rfc3339(),
    };

    metrics::counter!("rest_api.keys.rotated").increment(1);

    Ok(Json(response))
}

/// Query parameters for listing keys
///
/// An unknown parameter is an error. If the server ignored it, the client would get keys that it
/// didn't ask for.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListKeysQuery {
    /// Namespace to read; the caller's own if absent
    pub namespace: Option<String>,
    /// State filter
    pub state: Option<KeyStateFilter>,
    /// Maximum results per page
    pub limit: Option<u32>,
    /// The `next_cursor` of the page before
    pub cursor: Option<KeyPosition>,
}

/// Where a key stands in the list: by its creation time, and then by its ID
///
/// Neither ever changes. So a page can begin after this position even if its key is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub struct KeyPosition(Timestamp, KeyId);

impl KeyPosition {
    fn of(key: &KeyMetadata) -> Self {
        Self(key.created_at, key.id)
    }
}

impl std::fmt::Display for KeyPosition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}_{}", self.0, self.1)
    }
}

impl TryFrom<String> for KeyPosition {
    type Error = &'static str;

    fn try_from(text: String) -> std::result::Result<Self, Self::Error> {
        let parts = text.split_once('_').and_then(|(created_at, key_id)| {
            Some(Self(
                created_at.parse().ok()?,
                KeyId::from_string(key_id).ok()?,
            ))
        });
        parts.ok_or("expected the next_cursor of the page before")
    }
}

/// List keys, beginning with the oldest
pub async fn list_keys(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    query: std::result::Result<Query<ListKeysQuery>, QueryRejection>,
) -> Result<Json<ListKeysResponse>> {
    // Authorization: RBAC ViewMetadata + namespace isolation. The query may
    // name a namespace but the caller must have access to it; otherwise their
    // own namespace is used. A caller can NEVER list another tenant's keys by
    // passing `?namespace=other`.
    require_rbac(&state, &identity, Permission::ViewMetadata)?;
    let Query(query) = query.map_err(|error| ApiError::BadRequest(error.body_text()))?;
    let namespace = resolve_namespace(&state, &identity, query.namespace.as_deref())?;

    tracing::info!(
        client = %identity.common_name,
        namespace = %namespace,
        "Listing keys"
    );

    let filter = KeyFilter {
        state: query.state.map(to_key_state),
        ..KeyFilter::default()
    };
    let mut keys = state
        .key_manager
        .list_keys(&namespace, filter)
        .map_err(|e| ApiError::Internal(format!("Failed to list keys: {}", e)))?;
    let total = keys.len() as u64;

    let limit = query.limit.unwrap_or(100) as usize;
    let next_cursor = take_page(&mut keys, query.cursor, limit);
    let keys = keys
        .into_iter()
        .map(|m| KeyMetadataResponse {
            key_id: m.id.to_string(),
            algorithm: to_key_algorithm(m.key_type),
            purpose: to_key_purpose(&m.policy),
            namespace: m.namespace,
            public_key: m.public_material.map(|pk| BASE64.encode(pk)),
            created_at: m.created_at.to_rfc3339(),
            last_used: None,
            labels: m.labels,
            active: m.state == KeyState::Active,
        })
        .collect();

    Ok(Json(ListKeysResponse {
        keys,
        total,
        next_cursor: next_cursor.map(|next| next.to_string()),
    }))
}

/// Leave only one page of `keys`, the one after `cursor`. Returns the cursor of the page after it.
fn take_page(
    keys: &mut Vec<KeyMetadata>,
    cursor: Option<KeyPosition>,
    limit: usize,
) -> Option<KeyPosition> {
    keys.retain(|key| cursor.is_none_or(|cursor| KeyPosition::of(key) > cursor));
    keys.sort_unstable_by_key(KeyPosition::of);
    let left = keys.len();
    keys.truncate(limit);
    keys.last()
        .filter(|_| keys.len() < left)
        .map(KeyPosition::of)
}

// ============================================================================
// Cryptographic Operation Endpoints
// ============================================================================

/// Sign data
pub async fn sign_data(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Path(key_id): Path<String>,
    Json(request): Json<SignRequest>,
) -> Result<Json<SignResponse>> {
    tracing::info!(
        client = %identity.common_name,
        key_id = %key_id,
        "Signing data"
    );

    // Authorization: RBAC Sign + namespace isolation + per-key ACL.
    require_rbac(&state, &identity, Permission::Sign)?;
    let namespace = resolve_namespace(&state, &identity, None)?;

    // Decode the data
    let data = BASE64
        .decode(&request.data)
        .map_err(|e| ApiError::BadRequest(format!("Invalid base64 data: {}", e)))?;

    // Parse key ID
    let key_id_parsed = KeyId::from_string(&key_id)
        .map_err(|_| ApiError::BadRequest("Invalid key ID format".to_string()))?;

    require_acl(
        &state,
        &identity,
        &key_id_parsed.to_string(),
        Permission::Sign,
    )?;

    // Get the key strictly within the caller's namespace.
    let key = state
        .key_manager
        .get_key(&key_id_parsed, &namespace)
        .map_err(|e| ApiError::NotFound(format!("Key not found: {}", e)))?;

    // Get private key material
    let private_key = key
        .private_material
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("Key has no private material".to_string()))?;

    // Sign based on key type
    let sign_result: std::result::Result<(Vec<u8>, &'static str), ApiError> = match key.key_type {
        _ if !key.policy.can_sign => Err(ApiError::KeyUsage(
            "the key's usage policy does not allow signing".to_string(),
        )),
        key_type if !signs_with(key_type, request.hash_algorithm.as_deref()) => {
            Err(ApiError::BadRequest(
                "hash_algorithm can't be chosen: each kind of key signs with its own hash"
                    .to_string(),
            ))
        }
        KeyType::Ed25519 => ed25519::Ed25519Engine::sign(private_key, &data)
            .map(|sig| (sig, "ED25519"))
            .map_err(|e| ApiError::Internal(format!("Signing failed: {}", e))),
        KeyType::EcdsaP256 => ecdsa::EcdsaEngine::sign_p256(private_key, &data)
            .map(|sig| (sig, "ECDSA_P256"))
            .map_err(|e| ApiError::Internal(format!("Signing failed: {}", e))),
        KeyType::EcdsaP384 => ecdsa::EcdsaEngine::sign_p384(private_key, &data)
            .map(|sig| (sig, "ECDSA_P384"))
            .map_err(|e| ApiError::Internal(format!("Signing failed: {}", e))),
        KeyType::Rsa2048 | KeyType::Rsa3072 | KeyType::Rsa4096 => {
            rsa::RsaEngine::sign_pkcs1v15_sha256(private_key, &data)
                .map(|sig| (sig, "RSA_PKCS1_V15"))
                .map_err(|e| ApiError::Internal(format!("Signing failed: {}", e)))
        }
        _ => Err(ApiError::BadRequest(
            "Key type does not support signing".to_string(),
        )),
    };

    let (signature, algorithm) = match sign_result {
        Ok(v) => v,
        Err(e) => {
            audit_failure(
                &state,
                EventType::Sign,
                "sign",
                &namespace,
                &identity.common_name,
                Some(key_id_parsed.to_string()),
                &e.to_string(),
            )
            .await;
            return Err(e);
        }
    };

    // Increment operation counter
    let _ = state
        .key_manager
        .increment_operations(&key_id_parsed, &namespace);

    // Audit fail-closed before returning the signature.
    audit_success(
        &state,
        EventType::Sign,
        "sign",
        &namespace,
        &identity.common_name,
        Some(key_id_parsed.to_string()),
    )
    .await?;

    metrics::counter!("rest_api.crypto.sign").increment(1);

    Ok(Json(SignResponse {
        signature: BASE64.encode(&signature),
        algorithm: algorithm.to_string(),
    }))
}

/// Whether the signatures of these keys have the hash that the client asks for, if any.
fn signs_with(key_type: KeyType, hash_algorithm: Option<&str>) -> bool {
    let Some(wanted) = hash_algorithm else {
        return true;
    };
    let own = match key_type {
        KeyType::EcdsaP256 | KeyType::Rsa2048 | KeyType::Rsa3072 | KeyType::Rsa4096 => "SHA256",
        KeyType::EcdsaP384 => "SHA384",
        // Its hash is a part of Ed25519, and has no name here.
        _ => return false,
    };
    wanted.replace(['-', '_'], "").eq_ignore_ascii_case(own)
}

/// Verify signature
///
/// The old key of a rotation still verifies the signatures that it made.
pub async fn verify_signature(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Path(key_id): Path<String>,
    Json(request): Json<VerifyRequest>,
) -> Result<Json<VerifyResponse>> {
    tracing::info!(
        client = %identity.common_name,
        key_id = %key_id,
        "Verifying signature"
    );

    // Authorization: verification reads the public key. Require ViewMetadata
    // (read access) + namespace isolation + per-key ACL.
    require_rbac(&state, &identity, Permission::ViewMetadata)?;
    let namespace = resolve_namespace(&state, &identity, None)?;

    // Decode the data and signature
    let data = BASE64
        .decode(&request.data)
        .map_err(|e| ApiError::BadRequest(format!("Invalid base64 data: {}", e)))?;

    let signature = BASE64
        .decode(&request.signature)
        .map_err(|e| ApiError::BadRequest(format!("Invalid base64 signature: {}", e)))?;

    // Parse key ID
    let key_id_parsed = KeyId::from_string(&key_id)
        .map_err(|_| ApiError::BadRequest("Invalid key ID format".to_string()))?;

    require_acl(
        &state,
        &identity,
        &key_id_parsed.to_string(),
        Permission::ViewMetadata,
    )?;

    // Get the key strictly within the caller's namespace.
    let key = state
        .key_manager
        .get_key_to_decrypt_or_verify(&key_id_parsed, &namespace)
        .map_err(|e| ApiError::NotFound(format!("Key not found: {}", e)))?;

    // Get public key material
    let public_key = key
        .public_material
        .as_ref()
        .ok_or_else(|| ApiError::BadRequest("Key has no public material".to_string()))?;

    // Verify based on key type
    // Note: Invalid signatures return Err from the crypto engine, so we convert those to valid=false
    let valid = match key.key_type {
        KeyType::Ed25519 => {
            ed25519::Ed25519Engine::verify(public_key, &data, &signature).unwrap_or(false)
        }
        KeyType::EcdsaP256 => {
            ecdsa::EcdsaEngine::verify_p256(public_key, &data, &signature).unwrap_or(false)
        }
        KeyType::EcdsaP384 => {
            ecdsa::EcdsaEngine::verify_p384(public_key, &data, &signature).unwrap_or(false)
        }
        KeyType::Rsa2048 | KeyType::Rsa3072 | KeyType::Rsa4096 => {
            rsa::RsaEngine::verify_pkcs1v15_sha256(public_key, &data, &signature).unwrap_or(false)
        }
        _ => {
            return Err(ApiError::BadRequest(
                "Key type does not support verification".to_string(),
            ))
        }
    };

    // Verification is read-only; record it best-effort (do not fail the op on
    // an audit-write error for a non-mutating call).
    audit_failure_ignore_ok(
        &state,
        EventType::Verify,
        "verify",
        &namespace,
        &identity.common_name,
        Some(key_id_parsed.to_string()),
        valid,
    )
    .await;

    metrics::counter!("rest_api.crypto.verify").increment(1);

    Ok(Json(VerifyResponse { valid }))
}

/// Record a verify outcome best-effort. Logs success when `valid`, otherwise a
/// failure event noting the signature did not verify. Never fails the request.
async fn audit_failure_ignore_ok(
    state: &AppState,
    event_type: EventType,
    operation: &str,
    namespace: &str,
    client_id: &str,
    key_id: Option<String>,
    valid: bool,
) {
    if state.audit.is_none() {
        return;
    }
    if valid {
        let _ = audit_success(state, event_type, operation, namespace, client_id, key_id).await;
    } else {
        audit_failure(
            state,
            event_type,
            operation,
            namespace,
            client_id,
            key_id,
            "signature did not verify",
        )
        .await;
    }
}

/// Encrypt data
///
/// Note: Encryption requires symmetric key storage, which is not yet implemented
/// in the REST API. Use the gRPC API for encryption operations.
pub async fn encrypt_data(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Path(key_id): Path<String>,
    Json(_request): Json<EncryptRequest>,
) -> Result<Json<EncryptResponse>> {
    tracing::info!(
        client = %identity.common_name,
        key_id = %key_id,
        "Encrypting data"
    );

    // Authorize before doing anything, even though the operation itself is not
    // yet implemented (fail-closed: an unauthorized caller gets 403, not 501).
    require_rbac(&state, &identity, Permission::Encrypt)?;
    let _namespace = resolve_namespace(&state, &identity, None)?;
    let key_id_parsed = KeyId::from_string(&key_id)
        .map_err(|_| ApiError::BadRequest("Invalid key ID format".to_string()))?;
    require_acl(
        &state,
        &identity,
        &key_id_parsed.to_string(),
        Permission::Encrypt,
    )?;

    Err(ApiError::NotImplemented(
        "Encryption is not yet available via REST API. Use the gRPC API for encryption operations."
            .to_string(),
    ))
}

/// Decrypt data
///
/// Note: Decryption requires symmetric key storage, which is not yet implemented
/// in the REST API. Use the gRPC API for decryption operations.
pub async fn decrypt_data(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Path(key_id): Path<String>,
    Json(_request): Json<DecryptRequest>,
) -> Result<Json<DecryptResponse>> {
    tracing::info!(
        client = %identity.common_name,
        key_id = %key_id,
        "Decrypting data"
    );

    // Authorize before doing anything, even though the operation itself is not
    // yet implemented (fail-closed: an unauthorized caller gets 403, not 501).
    require_rbac(&state, &identity, Permission::Decrypt)?;
    let _namespace = resolve_namespace(&state, &identity, None)?;
    let key_id_parsed = KeyId::from_string(&key_id)
        .map_err(|_| ApiError::BadRequest("Invalid key ID format".to_string()))?;
    require_acl(
        &state,
        &identity,
        &key_id_parsed.to_string(),
        Permission::Decrypt,
    )?;

    Err(ApiError::NotImplemented(
        "Decryption is not yet available via REST API. Use the gRPC API for decryption operations."
            .to_string(),
    ))
}

// ============================================================================
// Audit Endpoints
// ============================================================================

/// Query parameters for audit log
///
/// An unknown parameter is an error. If the server ignored it, the client would get entries
/// that it didn't ask for.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditLogQuery {
    /// Namespace to read; the caller's own if absent
    pub namespace: Option<String>,
    /// Only entries from this time on
    pub start: Option<Timestamp>,
    /// Only entries up to this time
    pub end: Option<Timestamp>,
    /// Event type filter
    pub event_type: Option<String>,
    /// Actor filter
    pub actor: Option<String>,
    /// Operation filter
    pub operation: Option<String>,
    /// Which entries come first, and so which are left out if more than `limit` match
    #[serde(default)]
    pub order: AuditLogOrder,
    /// Maximum results per page
    pub limit: Option<u32>,
    /// The `next_cursor` of the page before, which is the ID of its last entry
    pub cursor: Option<u64>,
}

/// The order of audit log entries
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditLogOrder {
    /// The oldest first
    #[default]
    Asc,
    /// The newest first
    Desc,
}

/// Get audit log
///
/// Requires the `ViewAuditLogs` permission (Admin or Auditor roles). Searches
/// the newest 100,000 tamper-evident events recorded by the
/// [`AsyncAuditLogger`](hsm_audit::AsyncAuditLogger) and returns those of the
/// caller's namespace that match the optional query parameters, oldest first
/// unless the query has `order=desc`. Events before them are only in the log
/// files.
pub async fn get_audit_log(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    query: std::result::Result<Query<AuditLogQuery>, QueryRejection>,
) -> Result<Json<AuditLogResponse>> {
    // Authorization: only Auditor/Admin may read the audit trail, and only the
    // part that belongs to their namespace.
    require_rbac(&state, &identity, Permission::ViewAuditLogs)?;
    let Query(query) = query.map_err(|error| ApiError::BadRequest(error.body_text()))?;
    let namespace = resolve_namespace(&state, &identity, query.namespace.as_deref())?;

    tracing::info!(
        client = %identity.common_name,
        event_type = ?query.event_type,
        "Fetching audit log"
    );

    // Without an attached logger there is nothing to read.
    let Some(audit) = state.audit.as_ref() else {
        return Ok(Json(AuditLogResponse {
            entries: vec![],
            total: 0,
            next_cursor: None,
        }));
    };

    let limit = query.limit.unwrap_or(100) as usize;
    let matches = |event: &AuditEvent| {
        event.namespace == namespace
            && query
                .event_type
                .as_ref()
                .is_none_or(|event_type| event_type_name(&event.event_type) == *event_type)
            && query
                .actor
                .as_ref()
                .is_none_or(|actor| event.client_id == *actor)
            && query
                .operation
                .as_ref()
                .is_none_or(|operation| event.operation == *operation)
            && query.start.is_none_or(|start| event.timestamp >= start)
            && query.end.is_none_or(|end| event.timestamp <= end)
    };
    let follows = |event: &AuditEvent| {
        query.cursor.is_none_or(|last| match query.order {
            AuditLogOrder::Asc => event.sequence > last,
            AuditLogOrder::Desc => event.sequence < last,
        }) && matches(event)
    };
    let (events, left) = match query.order {
        AuditLogOrder::Asc => audit.find_events(limit, follows),
        AuditLogOrder::Desc => audit.find_newest_events(limit, follows),
    };
    let next_cursor = events
        .last()
        .filter(|_| events.len() < left)
        .map(|last| last.sequence.to_string());
    let total = match query.cursor {
        None => left,
        Some(_) => audit.find_events(0, matches).1,
    };

    Ok(Json(AuditLogResponse {
        entries: events.into_iter().map(audit_event_to_entry).collect(),
        total: total as u64,
        next_cursor,
    }))
}

/// The name of an event type in requests and responses.
fn event_type_name(event_type: &EventType) -> String {
    serde_json::to_value(event_type)
        .ok()
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .unwrap_or_else(|| "unknown".to_string())
}

/// Convert an `hsm_audit::AuditEvent` into the REST `AuditEntry` shape.
fn audit_event_to_entry(event: hsm_audit::AuditEvent) -> AuditEntry {
    use hsm_audit::OperationResult;

    let (result, details) = match &event.result {
        OperationResult::Success => ("success".to_string(), None),
        OperationResult::Failure { reason } => ("failure".to_string(), Some(reason.clone())),
    };

    AuditEntry {
        id: event.sequence.to_string(),
        timestamp: event.timestamp.to_rfc3339(),
        event_type: event_type_name(&event.event_type),
        actor: event.client_id,
        resource: event.key_id,
        action: event.operation,
        result,
        details,
    }
}

// ============================================================================
// Namespace management handlers
//
// Namespaces are the multi-tenancy isolation boundary. All of this requires the
// privileged ManageNamespaces permission, and reaches only the caller's own
// namespace.
// ============================================================================

/// Build the API view of a namespace, computing the live key count from the key
/// manager. `created_at` is empty when the namespace is not tracked (e.g. the
/// caller's implicit default namespace); policy attachment is not yet wired.
fn namespace_response(state: &AppState, name: &str) -> NamespaceResponse {
    let created_at = state
        .namespaces
        .created_at(name)
        .map(|t| t.to_rfc3339())
        .unwrap_or_default();
    let key_count = state
        .key_manager
        .list_keys(name, KeyFilter::default())
        .map(|keys| keys.len())
        .unwrap_or(0);
    NamespaceResponse {
        name: name.to_string(),
        created_at,
        key_count,
        policies: Vec::new(),
    }
}

/// `GET /namespaces` — list the caller's namespace, if it was created.
pub async fn list_namespaces(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
) -> Result<Json<Vec<NamespaceResponse>>> {
    require_rbac(&state, &identity, Permission::ManageNamespaces)?;
    let name = resolve_namespace(&state, &identity, None)?;
    let created = state.namespaces.created_at(&name).is_some();
    let out = created.then(|| namespace_response(&state, &name));
    Ok(Json(out.into_iter().collect()))
}

/// `POST /namespaces` — create the caller's namespace.
///
/// Its clients can use it without this. Creating it records the date and lists
/// it for its admins.
pub async fn create_namespace(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Json(req): Json<CreateNamespaceRequest>,
) -> Result<(StatusCode, Json<NamespaceResponse>)> {
    require_rbac(&state, &identity, Permission::ManageNamespaces)?;
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest(
            "namespace name cannot be empty".to_string(),
        ));
    }
    let name = resolve_namespace(&state, &identity, Some(name))?;
    let change = Change::new(
        EventType::ConfigChange,
        "create_namespace",
        &name,
        &identity,
        None,
    );
    let namespaces = state.namespaces.clone();
    let new_name = name.clone();
    let create = move || namespaces.create_namespace(&new_name);
    audited_change(&state, change, create, |_| None)
        .await?
        .map_err(|e| ApiError::Conflict(e.to_string()))?;
    Ok((StatusCode::CREATED, Json(namespace_response(&state, &name))))
}

/// `GET /namespaces/{name}` — fetch the caller's namespace.
pub async fn get_namespace(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Path(name): Path<String>,
) -> Result<Json<NamespaceResponse>> {
    require_rbac(&state, &identity, Permission::ManageNamespaces)?;
    let name = resolve_namespace(&state, &identity, Some(&name))?;
    if state.namespaces.created_at(&name).is_none() {
        return Err(ApiError::NotFound(format!("namespace {} not found", name)));
    }
    Ok(Json(namespace_response(&state, &name)))
}

/// `DELETE /namespaces/{name}` — delete the caller's namespace. Its keys stay.
pub async fn delete_namespace(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Path(name): Path<String>,
) -> Result<StatusCode> {
    require_rbac(&state, &identity, Permission::ManageNamespaces)?;
    let name = resolve_namespace(&state, &identity, Some(&name))?;
    let change = Change::new(
        EventType::ConfigChange,
        "delete_namespace",
        &name,
        &identity,
        None,
    );
    let namespaces = state.namespaces.clone();
    let old_name = name.clone();
    let delete = move || namespaces.delete_namespace(&old_name);
    audited_change(&state, change, delete, |_| None)
        .await?
        .map_err(|_| ApiError::NotFound(format!("namespace {} not found", name)))?;
    Ok(StatusCode::NO_CONTENT)
}

// ============================================================================
// Webhook management handlers
//
// All webhook routes require the privileged ManageWebhooks permission, and reach
// only webhooks of the caller's own namespace. The signing secret is never
// returned; responses expose only a SHA-256 digest.
// ============================================================================

/// SHA-256 hex digest of a webhook signing secret (so the secret is never
/// returned to clients).
fn secret_hash(secret: &str) -> String {
    let digest = Sha256::digest(secret.as_bytes());
    hex::encode(digest)
}

/// Map subscribed event-type strings to an [`EventFilter`]. An empty list means
/// "all events"; an unknown event name is a client error.
fn events_to_filter(events: &[String]) -> Result<EventFilter> {
    if events.is_empty() {
        return Ok(EventFilter::all());
    }
    let mut types = Vec::with_capacity(events.len());
    for e in events {
        let ty = WebhookEventType::parse(e)
            .ok_or_else(|| ApiError::BadRequest(format!("unknown event type: {}", e)))?;
        types.push(ty);
    }
    Ok(EventFilter::events(&types))
}

/// Build the API view of a webhook (secret redacted to a hash).
fn webhook_response(w: &Webhook) -> WebhookResponse {
    let mut events: Vec<String> = w
        .filter
        .include_events
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    events.sort();
    WebhookResponse {
        id: w.id.clone(),
        url: w.config.url.clone(),
        events,
        status: if w.config.enabled {
            "active".to_string()
        } else {
            "inactive".to_string()
        },
        secret_hash: secret_hash(&w.config.secret),
        created_at: w.created_at.to_rfc3339(),
        last_triggered: w.last_delivery.map(|t| t.to_rfc3339()),
        failure_count: w.failure_count,
    }
}

/// Find a webhook of the caller's namespace. One of another namespace counts as
/// not found.
fn find_webhook(state: &AppState, identity: &ClientIdentity, id: &str) -> Result<Webhook> {
    let namespace = resolve_namespace(state, identity, None)?;
    state
        .webhooks
        .get(id)
        .filter(|w| w.namespace.as_deref() == Some(namespace.as_str()))
        .ok_or_else(|| ApiError::NotFound(format!("webhook {} not found", id)))
}

/// `GET /webhooks` — list the webhooks of the caller's namespace.
pub async fn list_webhooks(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
) -> Result<Json<Vec<WebhookResponse>>> {
    require_rbac(&state, &identity, Permission::ManageWebhooks)?;
    let namespace = resolve_namespace(&state, &identity, None)?;
    let webhooks = state.webhooks.list_by_namespace(&namespace);
    Ok(Json(webhooks.iter().map(webhook_response).collect()))
}

/// `POST /webhooks` — register a new webhook for the caller's namespace.
pub async fn create_webhook(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Json(req): Json<WebhookCreateRequest>,
) -> Result<(StatusCode, Json<WebhookResponse>)> {
    require_rbac(&state, &identity, Permission::ManageWebhooks)?;
    let namespace = resolve_namespace(&state, &identity, None)?;
    if req.url.trim().is_empty() {
        return Err(ApiError::BadRequest("webhook url is required".to_string()));
    }
    let secret = req
        .secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::BadRequest("webhook secret is required".to_string()))?;
    let filter = events_to_filter(&req.events)?;
    let config = WebhookConfig::new(&req.url, secret);
    config.validate().map_err(ApiError::BadRequest)?;
    let webhook = Webhook::new(&req.url, config, &identity.common_name)
        .with_namespace(&namespace)
        .with_filter(filter);
    let stored = webhook.clone();
    let change = Change::new(
        EventType::ConfigChange,
        "create_webhook",
        &namespace,
        &identity,
        Some(stored.id.clone()),
    );
    let webhooks = state.webhooks.clone();
    let create = move || Ok::<_, ApiError>(webhooks.register(webhook));
    audited_change(&state, change, create, |_| None).await??;
    Ok((StatusCode::CREATED, Json(webhook_response(&stored))))
}

/// `GET /webhooks/{id}` — fetch a single webhook.
pub async fn get_webhook(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Path(id): Path<String>,
) -> Result<Json<WebhookResponse>> {
    require_rbac(&state, &identity, Permission::ManageWebhooks)?;
    let webhook = find_webhook(&state, &identity, &id)?;
    Ok(Json(webhook_response(&webhook)))
}

/// `PUT /webhooks/{id}` — update a webhook's url, events, or secret.
pub async fn update_webhook(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Path(id): Path<String>,
    Json(req): Json<WebhookCreateRequest>,
) -> Result<Json<WebhookResponse>> {
    require_rbac(&state, &identity, Permission::ManageWebhooks)?;
    let mut webhook = find_webhook(&state, &identity, &id)?;
    let filter = events_to_filter(&req.events)?;
    let apply = move |w: &mut Webhook| {
        if !req.url.trim().is_empty() {
            w.config.url = req.url.clone();
        }
        if let Some(secret) = req.secret.as_deref().filter(|s| !s.is_empty()) {
            w.config.secret = secret.to_string();
        }
        if !req.events.is_empty() {
            w.filter = filter.clone();
        }
    };
    // Validate a copy before mutating.
    apply(&mut webhook);
    webhook.config.validate().map_err(ApiError::BadRequest)?;

    let change = Change::new(
        EventType::ConfigChange,
        "update_webhook",
        &identity.namespace,
        &identity,
        Some(id.clone()),
    );
    let webhooks = state.webhooks.clone();
    let update = move || {
        webhooks
            .update(&id, apply)
            .ok_or_else(|| ApiError::NotFound(format!("webhook {} not found", id)))
    };
    let updated = audited_change(&state, change, update, |_| None).await??;
    Ok(Json(webhook_response(&updated)))
}

/// `DELETE /webhooks/{id}` — remove a webhook.
pub async fn delete_webhook(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Path(id): Path<String>,
) -> Result<StatusCode> {
    require_rbac(&state, &identity, Permission::ManageWebhooks)?;
    find_webhook(&state, &identity, &id)?;
    let change = Change::new(
        EventType::ConfigChange,
        "delete_webhook",
        &identity.namespace,
        &identity,
        Some(id.clone()),
    );
    let webhooks = state.webhooks.clone();
    let delete = move || {
        webhooks
            .delete(&id)
            .ok_or_else(|| ApiError::NotFound(format!("webhook {} not found", id)))
    };
    audited_change(&state, change, delete, |_| None).await??;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /webhooks/{id}/test` — deliver a signed `webhook.test` event to the
/// webhook's URL and report whether the endpoint accepted it (HTTP 2xx).
pub async fn test_webhook(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    Path(id): Path<String>,
) -> Result<Json<TestWebhookResponse>> {
    require_rbac(&state, &identity, Permission::ManageWebhooks)?;
    let webhook = find_webhook(&state, &identity, &id)?;

    let event = WebhookEvent::new(
        WebhookEventType::Test,
        &identity.namespace,
        serde_json::json!({
            "message": "HSM webhook connectivity test",
            "webhook_id": id,
        }),
    );
    let signer = WebhookSigner::new(&webhook.config.secret);
    let deliverer = WebhookDeliverer::new();
    let success = match deliverer
        .deliver(
            &webhook.config.url,
            &event,
            &signer,
            &webhook.config.headers,
        )
        .await
    {
        Ok(result) => result
            .http_status
            .map(|s| (200..300).contains(&s))
            .unwrap_or(false),
        Err(_) => false,
    };
    Ok(Json(TestWebhookResponse { success }))
}

/// Result of a webhook connectivity test.
#[derive(serde::Serialize)]
pub struct TestWebhookResponse {
    /// Whether the endpoint accepted the test delivery (HTTP 2xx).
    pub success: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use hsm_audit::{AsyncAuditConfig, AsyncAuditLogger, OperationResult, StorageConfig};

    #[test]
    fn test_health_response_serialization() {
        let response = HealthResponse {
            status: "healthy".to_string(),
            version: "0.1.0".to_string(),
            uptime_seconds: 3600,
        };

        let json = serde_json::to_string(&response).expect("serialization should succeed");
        assert!(json.contains("healthy"));
    }

    /// Many keys can have the same creation time. The pages have each of them once.
    #[test]
    fn test_pages_have_every_key_once() {
        use hsm_key_manager::{DefaultKeyManager, KeyManager};

        let key_manager = DefaultKeyManager::new();
        let spec = KeySpec {
            key_type: KeyType::Ed25519,
            namespace: "default".to_string(),
            policy: KeyUsagePolicy::default(),
            labels: HashMap::new(),
        };
        let key_id = key_manager.generate_key(spec).unwrap();
        let key = key_manager.get_metadata(&key_id, "default").unwrap();
        let times = [Timestamp::MAX, Timestamp::MIN, key.created_at];
        let keys: Vec<_> = (0..30)
            .map(|i| KeyMetadata {
                id: KeyId::new(),
                created_at: times[i % 3],
                ..key.clone()
            })
            .collect();

        let (mut listed, mut cursor) = (Vec::new(), None);
        for _ in 0..5 {
            let mut page = keys.clone();
            let next = take_page(&mut page, cursor, 7);
            listed.extend(page.iter().map(KeyPosition::of));
            // The client sends it back as text.
            cursor = next.map(|next| KeyPosition::try_from(next.to_string()).unwrap());
            assert_eq!(cursor, next);
        }
        assert_eq!(cursor, None);

        let mut expected: Vec<_> = keys.iter().map(KeyPosition::of).collect();
        expected.sort();
        assert_eq!(listed, expected);
    }

    #[test]
    fn test_to_key_type() {
        assert!(matches!(
            to_key_type(&KeyAlgorithm::Ed25519),
            Ok(KeyType::Ed25519)
        ));
        assert!(matches!(
            to_key_type(&KeyAlgorithm::EcdsaP256),
            Ok(KeyType::EcdsaP256)
        ));
        assert!(to_key_type(&KeyAlgorithm::Aes256).is_err());
    }

    fn admin_identity() -> ClientIdentity {
        use hsm_auth::Role;
        ClientIdentity::new(
            "admin".to_string(),
            None,
            "default".to_string(),
            vec![Role::Admin],
            "test-serial".to_string(),
        )
    }

    fn test_state() -> AppState {
        use hsm_auth::SessionManager;
        use std::sync::Arc;
        AppState::new(Arc::new(SessionManager::new(3600)))
    }

    #[tokio::test]
    async fn test_namespace_handlers_roundtrip() {
        let state = test_state();
        let admin = admin_identity();

        let (status, created) = create_namespace(
            State(state.clone()),
            Extension(admin.clone()),
            Json(CreateNamespaceRequest {
                name: "default".to_string(),
            }),
        )
        .await
        .expect("create_namespace should succeed");
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(created.0.name, "default");

        let listed = list_namespaces(State(state.clone()), Extension(admin.clone()))
            .await
            .expect("list_namespaces");
        assert!(listed.0.iter().any(|n| n.name == "default"));

        let got = get_namespace(
            State(state.clone()),
            Extension(admin.clone()),
            Path("default".to_string()),
        )
        .await
        .expect("get_namespace");
        assert_eq!(got.0.name, "default");

        let deleted = delete_namespace(
            State(state.clone()),
            Extension(admin),
            Path("default".to_string()),
        )
        .await
        .expect("delete_namespace");
        assert_eq!(deleted, StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn test_webhook_handlers_roundtrip() {
        let state = test_state();
        let admin = admin_identity();

        let (status, created) = create_webhook(
            State(state.clone()),
            Extension(admin.clone()),
            Json(WebhookCreateRequest {
                url: "https://example.com/hook".to_string(),
                events: vec!["key.created".to_string()],
                secret: Some("a-long-enough-s3cr3t".to_string()),
            }),
        )
        .await
        .expect("create_webhook should succeed");
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(created.0.url, "https://example.com/hook");
        assert_eq!(created.0.events, vec!["key.created".to_string()]);
        // The signing secret must never be returned verbatim.
        assert_ne!(created.0.secret_hash, "a-long-enough-s3cr3t");
        assert!(!created.0.secret_hash.is_empty());
        let id = created.0.id.clone();

        let listed = list_webhooks(State(state.clone()), Extension(admin.clone()))
            .await
            .expect("list_webhooks");
        assert!(listed.0.iter().any(|w| w.id == id));

        // An unknown event type is rejected as a client error.
        let bad = create_webhook(
            State(state.clone()),
            Extension(admin.clone()),
            Json(WebhookCreateRequest {
                url: "https://example.com/x".to_string(),
                events: vec!["not.a.real.event".to_string()],
                secret: Some("a-long-enough-s3cr3t".to_string()),
            }),
        )
        .await;
        assert!(bad.is_err(), "unknown event type must be rejected");

        let deleted = delete_webhook(
            State(state.clone()),
            Extension(admin.clone()),
            Path(id.clone()),
        )
        .await
        .expect("delete_webhook");
        assert_eq!(deleted, StatusCode::NO_CONTENT);

        // The webhook is gone after deletion.
        assert!(get_webhook(State(state), Extension(admin), Path(id))
            .await
            .is_err());
    }

    /// A state with an audit log in a directory of its own.
    fn test_state_with_audit() -> (
        AppState,
        std::sync::Arc<AsyncAuditLogger>,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = AsyncAuditConfig {
            storage: StorageConfig {
                base_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
            ..Default::default()
        };
        let logger = std::sync::Arc::new(AsyncAuditLogger::new(config).expect("audit logger"));
        (test_state().with_audit_logger(logger.clone()), logger, dir)
    }

    fn test_change() -> Change {
        let id = Some("a-key".to_string());
        let admin = admin_identity();
        Change::new(EventType::KeyDeletion, "delete_key", "default", &admin, id)
    }

    #[tokio::test]
    async fn a_change_that_panics_is_logged_as_a_failure() {
        let (state, logger, _dir) = test_state_with_audit();
        let make = || -> Result<()> { panic!("a bug") };
        let made = audited_change(&state, test_change(), make, |_| None).await;

        assert!(matches!(made, Err(ApiError::Internal(_))));
        let entry = logger.get_event(2).expect("the result");
        assert_eq!(entry.event_type, EventType::KeyDeletion);
        assert_eq!(entry.key_id.as_deref(), Some("a-key"));
        assert!(matches!(entry.result, OperationResult::Failure { .. }));
        state.shutdown().await;
    }

    #[tokio::test]
    async fn a_failed_change_says_why_even_if_the_log_has_no_result() {
        let (state, logger, _dir) = test_state_with_audit();
        let (close, closed) = std::sync::mpsc::channel();
        let make = move || -> Result<()> {
            closed.recv().expect("the log is closed");
            Err(ApiError::NotFound("a-key".to_string()))
        };
        let close_the_log = async {
            while logger.current_sequence() < 1 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            logger.shutdown().await;
            close.send(()).expect("the change is under way");
        };
        let made = audited_change(&state, test_change(), make, |_| None);
        let both = async { tokio::join!(made, close_the_log) };
        let limit = std::time::Duration::from_secs(10);
        let (made, ()) = tokio::time::timeout(limit, both).await.expect("in time");

        assert!(matches!(made, Ok(Err(ApiError::NotFound(_)))));
        assert_eq!(logger.current_sequence(), 1);
    }

    #[tokio::test]
    async fn generate_key_handler_succeeds_via_blocking_pool() {
        // Exercises the full generate path, with key generation on the blocking
        // thread pool (RBAC -> namespace -> spawn_blocking generate -> ACL ->
        // audit -> response).
        let state = test_state();
        let admin = admin_identity();

        let (status, response) = generate_key(
            State(state),
            Extension(admin),
            Json(GenerateKeyRequest {
                key_id: None,
                algorithm: KeyAlgorithm::Ed25519,
                purpose: KeyPurpose::Sign,
                namespace: None,
                labels: std::collections::HashMap::new(),
            }),
        )
        .await
        .expect("generate_key should succeed");

        assert_eq!(status, StatusCode::CREATED);
        assert!(!response.0.key_id.is_empty());
        assert!(response.0.public_key.is_some());
    }

    #[tokio::test]
    async fn test_webhook_create_requires_secret_and_url() {
        let state = test_state();
        let admin = admin_identity();

        // Missing secret.
        assert!(create_webhook(
            State(state.clone()),
            Extension(admin.clone()),
            Json(WebhookCreateRequest {
                url: "https://example.com/hook".to_string(),
                events: vec![],
                secret: None,
            }),
        )
        .await
        .is_err());

        // Empty url.
        assert!(create_webhook(
            State(state),
            Extension(admin),
            Json(WebhookCreateRequest {
                url: "".to_string(),
                events: vec![],
                secret: Some("a-long-enough-s3cr3t".to_string()),
            }),
        )
        .await
        .is_err());
    }
}

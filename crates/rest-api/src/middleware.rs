//! REST API Middleware
//!
//! Middleware for authentication, request tracking, and rate limiting.

use crate::console::Console;
use crate::error::ApiError;
use crate::measure::ClientNamespace;
use crate::refusals::{log_all_numbers, log_failed_sign_in, FailedSignIns};
use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue},
    middleware::Next,
    response::Response,
};
use hsm_audit::AsyncAuditLogger;
use hsm_auth::{
    AclManager, ClientCertificate, ClientIdentity, ClientList, NamespaceManager, RateLimiter,
    RbacPolicy, Session, SessionId, SessionManager, SessionToken,
};
use hsm_key_manager::{DefaultKeyManager, KeyManager};
use hsm_metrics::MetricsCollector;
use hsm_time::Timestamp;
use hsm_webhooks::WebhookRegistry;
use std::sync::Arc;
use tokio::sync::{OwnedRwLockReadGuard, RwLock};

/// Application state shared across handlers
#[derive(Clone)]
pub struct AppState {
    /// Session manager for authentication
    pub sessions: Arc<SessionManager>,
    /// The clients that may sign in with a certificate. Nobody may by default.
    pub clients: Arc<ClientList>,
    /// Key manager for key operations
    pub key_manager: Arc<dyn KeyManager>,
    /// Rate limiter for request throttling
    pub rate_limiter: Arc<RateLimiter>,
    /// Failed sign-ins in this hour. Only the first of them have an entry each in the
    /// audit log.
    pub(crate) failed_sign_ins: Arc<FailedSignIns>,
    /// RBAC policy engine — maps roles to permissions (authorization layer 2).
    pub rbac: Arc<RbacPolicy>,
    /// Namespace manager — enforces tenant isolation (authorization layer 1).
    pub namespaces: Arc<NamespaceManager>,
    /// Per-key ACL manager — fine-grained key access control (authorization layer 3).
    pub acls: Arc<AclManager>,
    /// Webhook registry — stores event-notification registrations served by the
    /// `/webhooks` routes and consulted by the dispatcher on lifecycle events.
    pub webhooks: Arc<WebhookRegistry>,
    /// The web console, if this server delivers it
    pub(crate) console: Option<Arc<Console>>,
    /// Tamper-evident audit logger. When present, every change has an entry
    /// before it is made and one with its result, and every signature has one
    /// before it is returned. `None` only in lightweight unit tests that do not
    /// exercise the audit path.
    pub audit: Option<Arc<AsyncAuditLogger>>,
    /// Counts the operations. Whoever shows the metrics has to take them from here.
    pub metrics: MetricsCollector,
    /// Each change holds this for reading until its result is logged.
    changes: Arc<RwLock<()>>,
    /// Start time for uptime calculation
    pub start_time: std::time::Instant,
}

impl AppState {
    /// Create new application state
    pub fn new(sessions: Arc<SessionManager>) -> Self {
        Self {
            sessions,
            clients: Arc::default(),
            key_manager: Arc::new(DefaultKeyManager::new()),
            rate_limiter: Arc::new(RateLimiter::new()),
            failed_sign_ins: Arc::default(),
            rbac: Arc::new(RbacPolicy::new()),
            namespaces: Arc::new(NamespaceManager::new()),
            acls: Arc::new(AclManager::new()),
            webhooks: Arc::new(WebhookRegistry::new()),
            console: None,
            audit: None,
            metrics: MetricsCollector::default(),
            changes: Arc::default(),
            start_time: std::time::Instant::now(),
        }
    }

    /// Create new application state with custom key manager
    pub fn with_key_manager(
        sessions: Arc<SessionManager>,
        key_manager: Arc<dyn KeyManager>,
    ) -> Self {
        Self {
            sessions,
            clients: Arc::default(),
            key_manager,
            rate_limiter: Arc::new(RateLimiter::new()),
            failed_sign_ins: Arc::default(),
            rbac: Arc::new(RbacPolicy::new()),
            namespaces: Arc::new(NamespaceManager::new()),
            acls: Arc::new(AclManager::new()),
            webhooks: Arc::new(WebhookRegistry::new()),
            console: None,
            audit: None,
            metrics: MetricsCollector::default(),
            changes: Arc::default(),
            start_time: std::time::Instant::now(),
        }
    }

    /// Let these clients sign in with their certificates.
    ///
    /// The server has to check the certificates, and to add the [`ClientCertificate`] of a
    /// connection to the extensions of its requests.
    pub fn with_clients(mut self, clients: ClientList) -> Self {
        self.clients = Arc::new(clients);
        self
    }

    /// Deliver this web console to browsers.
    pub fn with_console(mut self, console: Console) -> Self {
        self.console = Some(Arc::new(console));
        self
    }

    /// Attach a tamper-evident audit logger to this state.
    ///
    /// Once attached, mutating and cryptographic handlers log every operation
    /// fail-closed (an audit-write failure fails the request).
    pub fn with_audit_logger(mut self, audit: Arc<AsyncAuditLogger>) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Begin a change. [`Self::shutdown`] waits until the result is dropped.
    pub(crate) fn begin_change(&self) -> Result<OwnedRwLockReadGuard<()>, ApiError> {
        let changes = self.changes.clone();
        changes
            .try_read_owned()
            .map_err(|_| ApiError::ServiceUnavailable)
    }

    /// Complete the running changes, begin no others, and close the audit log.
    pub async fn shutdown(&self) {
        let _no_changes = self.changes.write().await;
        log_all_numbers(self).await;
        if let Some(audit) = &self.audit {
            audit.shutdown().await;
        }
    }
}

/// Extract session token from Authorization header
pub fn extract_bearer_token(auth_header: &str) -> Option<&str> {
    auth_header
        .strip_prefix("Bearer ")
        .or_else(|| auth_header.strip_prefix("bearer "))
}

/// The session that a request belongs to
#[derive(Debug, Clone)]
pub struct CurrentSession {
    /// The session's ID
    pub id: SessionId,
    /// When the client signed in
    pub created_at: Timestamp,
}

/// Authentication middleware
///
/// Validates the session token from the Authorization header. If the client signed in with a
/// certificate, the request also has to come over a connection with this certificate.
pub async fn auth_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    // Skip auth for health endpoints
    let path = request.uri().path();
    if path == "/health" || path == "/ready" {
        return Ok(next.run(request).await);
    }

    let (mut parts, body) = request.into_parts();
    let certificate = parts.extensions.get::<ClientCertificate>();
    let session = match find_session(&state.sessions, &parts.headers, certificate) {
        Ok(session) => session,
        Err(NoSession {
            namespace,
            client,
            reason,
        }) => {
            let operation = "authenticate";
            log_failed_sign_in(&state, operation, &namespace, &client, &reason, &parts).await?;
            return Err(ApiError::Unauthorized(reason));
        }
    };

    // Store identity and session in request extensions for handlers
    let namespace = ClientNamespace(session.identity.namespace.clone());
    parts.extensions.insert(session.identity);
    parts.extensions.insert(CurrentSession {
        id: session.id,
        created_at: session.created_at,
    });

    let mut response = next.run(Request::from_parts(parts, body)).await;
    response.extensions_mut().insert(namespace);
    Ok(response)
}

/// Why a request has no valid session
struct NoSession {
    /// The namespace of the client whose session the request names. Empty if there is none.
    namespace: String,
    /// The name of that client
    client: String,
    reason: String,
}

/// Find the session whose token is in the Authorization header.
fn find_session(
    sessions: &SessionManager,
    headers: &HeaderMap,
    certificate: Option<&ClientCertificate>,
) -> Result<Session, NoSession> {
    let unknown = |reason: &str| NoSession {
        namespace: String::new(),
        client: String::new(),
        reason: reason.to_string(),
    };

    // Extract Authorization header
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| unknown("Missing Authorization header"))?;

    // Extract bearer token
    let token_str = extract_bearer_token(auth_header)
        .ok_or_else(|| unknown("Invalid Authorization header format"))?;

    // Parse token (format: session_id:token)
    let (session_id, token) = token_str
        .split_once(':')
        .ok_or_else(|| unknown("Invalid token format"))?;
    let token = SessionToken::from_string(token.to_string());

    // Validate session with token
    sessions
        .validate_session_with_certificate(session_id, &token, certificate)
        .map_err(|e| match sessions.get_session(session_id) {
            Ok(session) => NoSession {
                namespace: session.identity.namespace,
                client: session.identity.common_name,
                reason: e.to_string(),
            },
            Err(_) => unknown(&e.to_string()),
        })
}

/// Request tracking middleware
///
/// Adds request ID and tracks request duration.
pub async fn request_tracking_middleware(request: Request, next: Next) -> Response {
    let request_id = uuid::Uuid::new_v4().to_string();
    let method = request.method().clone();
    let path = request.uri().path().to_string();

    let start = std::time::Instant::now();

    // Run the request
    let mut response = next.run(request).await;

    let duration = start.elapsed();

    // Add request ID to response headers
    response.headers_mut().insert(
        "X-Request-ID",
        request_id
            .parse()
            .unwrap_or_else(|_| HeaderValue::from_static("unknown")),
    );

    tracing::info!(
        request_id = %request_id,
        method = %method,
        path = %path,
        status = %response.status().as_u16(),
        duration_ms = %duration.as_millis(),
        "Request completed"
    );

    response
}

/// Tell browsers not to store the answers of the API, for example the audit log, on their disk.
///
/// Only the files of the console say themselves how long a browser may keep them.
pub(crate) async fn forbid_storing(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    response
}

/// Rate limiting middleware
///
/// Applies global rate limiting using a token bucket algorithm.
/// Returns 429 Too Many Requests when the limit is exceeded.
pub async fn rate_limit_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    // Skip rate limiting for health/ready endpoints
    let path = request.uri().path();
    if path == "/health" || path == "/ready" {
        return Ok(next.run(request).await);
    }

    state
        .rate_limiter
        .check_global()
        .map_err(|_| ApiError::RateLimitExceeded)?;

    Ok(next.run(request).await)
}

/// Per-identity and per-namespace rate limiting.
///
/// Runs AFTER [`auth_middleware`] so the authenticated [`ClientIdentity`] is
/// available, and applies the per-client and per-namespace token buckets in
/// addition to the global limit enforced pre-auth by [`rate_limit_middleware`].
/// This bounds the blast radius of a single noisy tenant rather than only the
/// aggregate request rate. Returns 429 when either bucket is exhausted.
pub async fn per_client_rate_limit_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    if let Some(identity) = request.extensions().get::<ClientIdentity>() {
        check_client_rate(&state, identity)?;
    }
    Ok(next.run(request).await)
}

/// Count a request for the limits of its client and of its namespace.
pub(crate) fn check_client_rate(
    state: &AppState,
    identity: &ClientIdentity,
) -> Result<(), ApiError> {
    state
        .rate_limiter
        .check_identity(identity)
        .map_err(|_| ApiError::RateLimitExceeded)?;
    state
        .rate_limiter
        .check_namespace(&identity.namespace)
        .map_err(|_| ApiError::RateLimitExceeded)
}

/// Extract client identity from request extensions
pub fn get_identity(request: &Request) -> Option<&ClientIdentity> {
    request.extensions().get::<ClientIdentity>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_bearer_token() {
        assert_eq!(extract_bearer_token("Bearer abc123"), Some("abc123"));
        assert_eq!(extract_bearer_token("bearer abc123"), Some("abc123"));
        assert_eq!(extract_bearer_token("Basic abc123"), None);
        assert_eq!(extract_bearer_token("abc123"), None);
    }
}

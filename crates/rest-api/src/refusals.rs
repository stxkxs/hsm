//! Entries in the audit log about requests that the server refuses, because the client is
//! not signed in or lacks a permission.

use crate::error::{ApiError, Refusal, Result};
use crate::middleware::AppState;
use axum::{
    extract::{ConnectInfo, MatchedPath, RawPathParams, Request, State},
    http::{request::Parts, Method},
    middleware::Next,
    response::{IntoResponse, Response},
    Extension, RequestPartsExt,
};
use hsm_audit::{AuditEvent, AuditEventBuilder, EventType};
use hsm_auth::{ClientCertificate, ClientIdentity};
use hsm_key_manager::KeyId;
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// How many failed sign-ins of the same [`Attempts`] have an entry each, per hour. Clients
/// that are not signed in must not push the older entries out of the log.
const LOGGED_PER_HOUR: u64 = 10;

/// How many characters an entry has at most of a text that a refused client sent
const TEXT_LIMIT: usize = 200;

/// Failed sign-ins that are counted together. Clients cannot make up any of this, or they
/// could avoid the limit. It is not only one for all, or they could hide those of others.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Attempts {
    operation: &'static str,
    /// The client whose session the requests name. Empty if there is none.
    namespace: String,
    client: String,
    /// The common name in the certificate of the connection
    certificate: Option<String>,
}

/// How many failed sign-ins there were since the first one, for up to an hour
#[derive(Debug, Default)]
pub(crate) struct FailedSignIns(Mutex<HashMap<Attempts, u64>>);

impl FailedSignIns {
    /// Count one more, and return its number.
    fn add(&self, attempts: &Attempts) -> u64 {
        let mut numbers = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let number = numbers.entry(attempts.clone()).or_default();
        *number += 1;
        *number
    }

    /// Return the number, and begin again.
    fn take(&self, attempts: &Attempts) -> u64 {
        let mut numbers = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        numbers.remove(attempts).unwrap_or_default()
    }

    fn all(&self) -> Vec<Attempts> {
        let numbers = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        numbers.keys().cloned().collect()
    }
}

/// Log a failed sign-in, or a request without a valid session.
///
/// Above [`LOGGED_PER_HOUR`], one entry has the number of the others. It is written when
/// the hour is over or the server stops.
pub(crate) async fn log_failed_sign_in(
    state: &AppState,
    operation: &'static str,
    namespace: &str,
    client: &str,
    reason: &str,
    request: &Parts,
) -> Result<()> {
    let attempts = Attempts {
        operation,
        namespace: namespace.to_string(),
        // The name in a sign-in is made up.
        client: match operation {
            "login" => String::new(),
            _ => client.to_string(),
        },
        certificate: certificate(request),
    };
    let number = state.failed_sign_ins.add(&attempts);
    if number == 1 {
        let (state, attempts) = (state.clone(), attempts.clone());
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(60 * 60)).await;
            log_number_of_others(&state, attempts).await;
        });
    }
    if number > LOGGED_PER_HOUR {
        return Ok(());
    }
    let entry = AuditEvent::builder()
        .event_type(EventType::Authentication)
        .operation(operation)
        .namespace(namespace)
        .client_id(beginning(client))
        .metadata(origin(request));
    log_failure(state, entry, reason).await
}

/// Log how many failed sign-ins have no entry of their own.
async fn log_number_of_others(state: &AppState, attempts: Attempts) {
    let number = state.failed_sign_ins.take(&attempts);
    let others = number.saturating_sub(LOGGED_PER_HOUR);
    if others > 0 {
        let entry = AuditEvent::builder()
            .event_type(EventType::Authentication)
            .operation(attempts.operation)
            .namespace(attempts.namespace)
            .client_id(attempts.client)
            .metadata(json!({ "certificate": attempts.certificate }));
        // Nobody waits for this. An error is in the output of the server.
        let _ = log_failure(state, entry, &format!("{others} more in the same hour")).await;
    }
}

/// Log the numbers that have no entry yet. The server does this when it stops.
pub(crate) async fn log_all_numbers(state: &AppState) {
    for attempts in state.failed_sign_ins.all() {
        log_number_of_others(state, attempts).await;
    }
}

/// Log each request that is refused because the client lacks a permission.
///
/// Runs after [`auth_middleware`](crate::middleware::auth_middleware), which finds out who
/// the client is.
pub async fn log_refusals(
    State(state): State<AppState>,
    Extension(identity): Extension<ClientIdentity>,
    request: Request,
    next: Next,
) -> Response {
    let (mut parts, body) = request.into_parts();
    let route = parts.extract::<MatchedPath>().await.ok();
    let params = parts.extract::<RawPathParams>().await.ok();
    let route = route.as_ref().map_or("", MatchedPath::as_str);
    let operation = operation(&parts.method, route)
        .map_or_else(|| format!("{} {route}", parts.method), str::to_string);
    let origin = origin(&parts);

    let mut response = next.run(Request::from_parts(parts, body)).await;
    let Some(Refusal(reason)) = response.extensions_mut().remove() else {
        return response;
    };
    let mut entry = AuditEvent::builder()
        .event_type(EventType::AccessDenied)
        .operation(operation)
        .namespace(identity.namespace)
        .client_id(identity.common_name)
        .metadata(origin);
    let mut params = params.iter().flatten();
    let key_id = params.find(|(name, _)| *name == "key_id");
    if let Some(key_id) = key_id.and_then(|(_, id)| KeyId::from_string(id).ok()) {
        entry = entry.key_id(key_id.to_string());
    }
    match log_failure(&state, entry, &beginning(&reason)).await {
        Ok(()) => response,
        Err(e) => e.into_response(),
    }
}

/// Log a failure. If that is not possible, the request must not get its usual answer.
async fn log_failure(state: &AppState, entry: AuditEventBuilder, reason: &str) -> Result<()> {
    let Some(audit) = &state.audit else {
        return Ok(());
    };
    let entry = entry.failure(reason);
    audit.log(entry.clone()).await.map(drop).map_err(|e| {
        tracing::error!(error = %e, ?entry, "failed to write failure audit event");
        ApiError::Internal(format!("audit write failed: {e}"))
    })
}

/// What a client asked for, and where it is
pub(crate) fn origin(request: &Parts) -> serde_json::Value {
    let address = request.extensions.get::<ConnectInfo<SocketAddr>>();
    json!({
        "request": beginning(&format!("{} {}", request.method, request.uri.path())),
        "address": address.map(|ConnectInfo(address)| address.to_string()),
        "certificate": certificate(request),
    })
}

fn certificate(request: &Parts) -> Option<String> {
    let certificate = request.extensions.get::<ClientCertificate>()?;
    certificate.common_name.as_deref().map(beginning)
}

/// The name of an operation, in the audit log and in the metrics. `None` if it is none.
///
/// If the server did not refuse it, its entry in the audit log has the same name.
pub(crate) fn operation(method: &Method, route: &str) -> Option<&'static str> {
    Some(match (method.as_str(), route) {
        ("POST", "/auth/login" | "/auth/dev-login") => "login",
        ("POST", "/auth/logout") => "logout",
        ("GET" | "HEAD", "/auth/me") => "me",
        ("GET" | "HEAD", "/keys") => "list_keys",
        ("GET" | "HEAD", "/keys/{key_id}") => "get_key",
        ("POST", "/keys") => "generate_key",
        ("DELETE", "/keys/{key_id}") => "delete_key",
        ("POST", "/keys/{key_id}/rotate") => "rotate_key",
        ("POST", "/keys/{key_id}/sign") => "sign",
        ("POST", "/keys/{key_id}/verify") => "verify",
        ("POST", "/keys/{key_id}/encrypt") => "encrypt",
        ("POST", "/keys/{key_id}/decrypt") => "decrypt",
        ("GET" | "HEAD", "/audit") => "get_audit_log",
        ("GET" | "HEAD", "/namespaces") => "list_namespaces",
        ("GET" | "HEAD", "/namespaces/{name}") => "get_namespace",
        ("POST", "/namespaces") => "create_namespace",
        ("DELETE", "/namespaces/{name}") => "delete_namespace",
        ("GET" | "HEAD", "/webhooks") => "list_webhooks",
        ("GET" | "HEAD", "/webhooks/{id}") => "get_webhook",
        ("POST", "/webhooks") => "create_webhook",
        ("PUT", "/webhooks/{id}") => "update_webhook",
        ("DELETE", "/webhooks/{id}") => "delete_webhook",
        ("POST", "/webhooks/{id}/test") => "test_webhook",
        _ => return None,
    })
}

/// The first [`TEXT_LIMIT`] characters
fn beginning(text: &str) -> String {
    match text.char_indices().nth(TEXT_LIMIT) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_string(),
    }
}

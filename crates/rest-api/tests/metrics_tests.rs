//! The metrics count each operation of the API, and why it failed.

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use hsm_auth::{ClientIdentity, RateLimitConfig, RateLimiter, Role, SessionManager};
use hsm_rest_api::middleware::AppState;
use hsm_rest_api::{create_router, Console};
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};
use tower::ServiceExt;

const OPERATIONS: &str = "hsm_operations_total";
const ERRORS: &str = "hsm_operation_errors_total";

fn server() -> AppState {
    AppState::new(Arc::new(SessionManager::new(3600)))
}

/// Begin a session in the namespace `team-a`, and return the token for its requests.
fn session(state: &AppState, role: Role) -> String {
    let (name, namespace) = (format!("{role:?}"), "team-a".to_string());
    let identity = ClientIdentity::new(name, None, namespace, vec![role], "serial".to_string());
    let session = state.sessions.create_session(identity);
    format!("{}:{}", session.session.id, session.token.as_str())
}

async fn call(
    state: &AppState,
    token: &str,
    method: &str,
    uri: &str,
    body: Value,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = create_router(state.clone()).oneshot(request).await;
    let (head, body) = response.unwrap().into_parts();
    let body = to_bytes(body, usize::MAX).await.unwrap();
    (
        head.status,
        serde_json::from_slice(&body).unwrap_or_default(),
    )
}

/// The values of a counter, by these labels
fn numbers(state: &AppState, counter: &str, labels: &[&str]) -> BTreeMap<String, u64> {
    let mut numbers = BTreeMap::new();
    let metrics = state.metrics.gather();
    let metrics = metrics.iter().filter(|metric| metric.name() == counter);
    for metric in metrics.flat_map(|metric| metric.get_metric()) {
        let value = |name: &&str| {
            let label = metric.get_label().iter().find(|l| l.name() == *name);
            label.expect("the metric should have this label").value()
        };
        let values: Vec<_> = labels.iter().map(value).collect();
        *numbers.entry(values.join(" ")).or_default() += metric.get_counter().value() as u64;
    }
    numbers
}

#[tokio::test]
async fn operations_are_counted_with_the_type_of_key_and_the_namespace() {
    let state = server();
    let admin = session(&state, Role::Admin);
    for (algorithm, signatures) in [("ED25519", 3), ("ECDSA_P256", 2)] {
        let spec = json!({ "algorithm": algorithm, "purpose": "SIGN" });
        let (status, key) = call(&state, &admin, "POST", "/keys", spec).await;
        assert_eq!(status, StatusCode::CREATED);
        let key = format!("/keys/{}", key["key_id"].as_str().unwrap());
        for _ in 0..signatures {
            let (sign, verify) = (format!("{key}/sign"), format!("{key}/verify"));
            let mut body = json!({ "data": "aGVsbG8=" });
            let (_, answer) = call(&state, &admin, "POST", &sign, body.clone()).await;
            body["signature"] = answer["signature"].clone();
            let (_, answer) = call(&state, &admin, "POST", &verify, body).await;
            assert_eq!(answer["valid"], true);
        }
        let (status, _) = call(&state, &admin, "POST", &format!("{key}/rotate"), json!({})).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call(&state, &admin, "DELETE", &key, json!({})).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }

    let labels = ["operation", "algorithm", "namespace", "status"];
    let expected = [
        ("delete_key  team-a success", 2),
        ("generate_key ECDSA_P256 team-a success", 1),
        ("generate_key ED25519 team-a success", 1),
        ("rotate_key ECDSA_P256 team-a success", 1),
        ("rotate_key ED25519 team-a success", 1),
        ("sign ECDSA_P256 team-a success", 2),
        ("sign ED25519 team-a success", 3),
        ("verify ECDSA_P256 team-a success", 2),
        ("verify ED25519 team-a success", 3),
    ];
    let expected = expected.map(|(labels, number)| (labels.to_string(), number));
    assert_eq!(numbers(&state, OPERATIONS, &labels), expected.into());
    assert_eq!(numbers(&state, ERRORS, &["operation"]), BTreeMap::new());
}

#[tokio::test]
async fn failures_are_counted_with_their_reason() {
    let state = server();
    let (admin, auditor) = (session(&state, Role::Admin), session(&state, Role::Auditor));
    let no_key = "/keys/00000000-0000-4000-8000-000000000000";
    let encrypt = format!("{no_key}/encrypt");
    let spec = json!({ "algorithm": "ED25519", "purpose": "SIGN" });
    for (token, method, uri, body, labels) in [
        ("none", "GET", "/keys", json!({}), "list_keys unauthorized"),
        (
            "none",
            "POST",
            "/auth/login",
            json!({}),
            "login unauthorized",
        ),
        (&*auditor, "POST", "/keys", spec, "generate_key forbidden"),
        (
            &*admin,
            "POST",
            "/keys",
            json!({}),
            "generate_key bad_request",
        ),
        (&*admin, "GET", no_key, json!({}), "get_key not_found"),
        (
            &*admin,
            "POST",
            &*encrypt,
            json!({ "plaintext": "" }),
            "encrypt not_implemented",
        ),
    ] {
        let mut state = state.clone();
        state.metrics = Default::default();
        let (status, _) = call(&state, token, method, uri, body).await;
        assert!(!status.is_success(), "{labels}");
        let expected = BTreeMap::from([(labels.to_string(), 1)]);
        let errors = numbers(&state, ERRORS, &["operation", "error_type"]);
        assert_eq!(errors, expected);
        let statuses = numbers(&state, OPERATIONS, &["status"]);
        assert_eq!(statuses, BTreeMap::from([("failure".to_string(), 1)]));
    }
}

/// The limit is there so that the server does no work for these requests. Even so, somebody has
/// to learn that there are too many.
#[tokio::test]
async fn requests_above_the_limit_are_counted() {
    let mut state = server();
    state.rate_limiter = Arc::new(RateLimiter::with_config(RateLimitConfig {
        global_rps: 1,
        ..Default::default()
    }));
    // With one request per second, this only fails if each takes a second.
    for _ in 0..10 {
        call(&state, "none", "GET", "/keys", json!({})).await;
    }
    let errors = numbers(&state, ERRORS, &["operation", "error_type"]);
    assert!(errors["list_keys rate_limited"] > 0, "{errors:?}");
    assert_eq!(errors.values().sum::<u64>(), 10);
}

/// A client can send any address and any method. If it could make labels of them, the metrics
/// would fill the memory. And health checks, which never fail, would hide failures.
#[tokio::test]
async fn only_operations_are_counted() {
    let dir = tempfile::tempdir().unwrap();
    for page in ["index.html", "404.html"] {
        std::fs::write(dir.path().join(page), "page").unwrap();
    }
    let state = server().with_console(Console::load(dir.path()).unwrap());
    let admin = session(&state, Role::Admin);
    for (method, uri) in [
        ("GET", "/health"),
        ("GET", "/ready"),
        ("GET", "/console"),
        ("GET", "/console/unknown"),
        ("GET", "/unknown"),
        ("UNKNOWN", "/keys"),
    ] {
        call(&state, &admin, method, uri, json!({})).await;
    }
    assert!(state.metrics.gather().is_empty());
}

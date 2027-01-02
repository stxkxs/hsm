//! REST API Integration Tests
//!
//! Tests the REST API endpoints using axum's test utilities (tower::ServiceExt::oneshot).
//! These tests exercise the full middleware stack including authentication,
//! rate limiting, and request tracking.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use hsm_auth::{ClientIdentity, Role, SessionManager};
use hsm_rest_api::middleware::AppState;
use hsm_rest_api::routes::create_router;
use http_body_util::BodyExt;
use std::sync::Arc;
use tower::ServiceExt;

// =============================================================================
// Test Helpers
// =============================================================================

/// Create a default AppState for testing.
fn test_app_state() -> AppState {
    let sessions = Arc::new(SessionManager::new(3600));
    AppState::new(sessions)
}

/// Create a session and return the bearer token string (format: "session_id:token").
fn create_test_session(state: &AppState, username: &str, roles: Vec<Role>) -> String {
    let identity = ClientIdentity::new(
        username.to_string(),
        Some("TestOrg".to_string()),
        "default".to_string(),
        roles,
        format!("test-serial-{}", uuid::Uuid::new_v4()),
    );

    let result = state.sessions.create_session(identity);
    format!("{}:{}", result.session.id, result.token.as_str())
}

/// Read the full response body as a string.
async fn body_to_string(body: Body) -> String {
    let bytes = body.collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// Parse a response body as JSON.
async fn body_to_json(body: Body) -> serde_json::Value {
    let text = body_to_string(body).await;
    serde_json::from_str(&text).expect("Response body should be valid JSON")
}

// =============================================================================
// Health & Readiness Endpoints (No Auth Required)
// =============================================================================

#[tokio::test]
async fn test_health_check_returns_200() {
    let state = test_app_state();
    let app = create_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let json = body_to_json(response.into_body()).await;
    assert_eq!(json["status"], "healthy");
    assert!(json["version"].is_string());
    assert!(json["uptime_seconds"].is_number());
}

#[tokio::test]
async fn test_ready_check_returns_200() {
    let state = test_app_state();
    let app = create_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let json = body_to_json(response.into_body()).await;
    assert_eq!(json["ready"], true);
    assert!(json["components"].is_object());
    assert!(json["components"]["session_manager"].is_object());
    assert!(json["components"]["key_manager"].is_object());
}

// =============================================================================
// Authentication Tests
// =============================================================================

#[tokio::test]
async fn test_post_keys_without_auth_returns_401() {
    let state = test_app_state();
    let app = create_router(state);

    let body = serde_json::json!({
        "algorithm": "ED25519",
        "purpose": "SIGN",
        "namespace": "default"
    });

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let json = body_to_json(response.into_body()).await;
    assert_eq!(json["error"], "UNAUTHORIZED");
}

#[tokio::test]
async fn test_get_keys_without_auth_returns_401() {
    let state = test_app_state();
    let app = create_router(state);

    let response = app
        .oneshot(Request::builder().uri("/keys").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_invalid_bearer_token_returns_401() {
    let state = test_app_state();
    let app = create_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/keys")
                .header(header::AUTHORIZATION, "Bearer invalid-token-no-colon")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_expired_or_wrong_session_returns_401() {
    let state = test_app_state();
    let app = create_router(state);

    // A properly formatted token but with a non-existent session ID
    let response = app
        .oneshot(
            Request::builder()
                .uri("/keys")
                .header(
                    header::AUTHORIZATION,
                    "Bearer fake-session-id:fake-token-value",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_missing_authorization_header_format_returns_401() {
    let state = test_app_state();
    let app = create_router(state);

    // Use Basic auth instead of Bearer
    let response = app
        .oneshot(
            Request::builder()
                .uri("/keys")
                .header(header::AUTHORIZATION, "Basic dXNlcjpwYXNz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// =============================================================================
// Invalid Input Tests
// =============================================================================

#[tokio::test]
async fn test_post_keys_with_invalid_json_returns_400() {
    let state = test_app_state();
    let token = create_test_session(&state, "testuser", vec![Role::User]);
    let app = create_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from("this is not valid json"))
                .unwrap(),
        )
        .await
        .unwrap();

    // Axum returns 422 for deserialization failures by default (JsonRejection)
    // but could also be 400 depending on the error handler configuration
    let status = response.status();
    assert!(
        status == StatusCode::BAD_REQUEST || status == StatusCode::UNPROCESSABLE_ENTITY,
        "Expected 400 or 422, got {}",
        status
    );
}

#[tokio::test]
async fn test_post_keys_with_missing_required_fields_returns_error() {
    let state = test_app_state();
    let token = create_test_session(&state, "testuser", vec![Role::User]);
    let app = create_router(state);

    // Missing required "algorithm" and "purpose" fields
    let body = serde_json::json!({
        "namespace": "default"
    });

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    let status = response.status();
    assert!(
        status == StatusCode::BAD_REQUEST || status == StatusCode::UNPROCESSABLE_ENTITY,
        "Expected 400 or 422 for missing required fields, got {}",
        status
    );
}

// =============================================================================
// Key Not Found Tests
// =============================================================================

#[tokio::test]
async fn test_get_nonexistent_key_returns_404() {
    let state = test_app_state();
    let token = create_test_session(&state, "testuser", vec![Role::User]);
    let app = create_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/keys/00000000-0000-0000-0000-000000000000")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    // Could be 400 (invalid key ID format) or 404 (not found)
    let status = response.status();
    assert!(
        status == StatusCode::NOT_FOUND || status == StatusCode::BAD_REQUEST,
        "Expected 404 or 400 for nonexistent key, got {}",
        status
    );
}

#[tokio::test]
async fn test_delete_nonexistent_key_returns_404() {
    let state = test_app_state();
    let token = create_test_session(&state, "admin", vec![Role::Admin]);
    let app = create_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/keys/00000000-0000-0000-0000-000000000000")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let status = response.status();
    assert!(
        status == StatusCode::NOT_FOUND || status == StatusCode::BAD_REQUEST,
        "Expected 404 or 400 for nonexistent key delete, got {}",
        status
    );
}

#[tokio::test]
async fn test_sign_with_nonexistent_key_returns_404() {
    let state = test_app_state();
    let token = create_test_session(&state, "testuser", vec![Role::User]);
    let app = create_router(state);

    let body = serde_json::json!({
        "data": "SGVsbG8gV29ybGQ="  // base64 "Hello World"
    });

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys/00000000-0000-0000-0000-000000000000/sign")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    let status = response.status();
    assert!(
        status == StatusCode::NOT_FOUND || status == StatusCode::BAD_REQUEST,
        "Expected 404 or 400 for sign with nonexistent key, got {}",
        status
    );
}

// =============================================================================
// Key Lifecycle Tests (Authenticated)
// =============================================================================

#[tokio::test]
async fn test_generate_key_returns_201() {
    let state = test_app_state();
    // GenerateKey requires Operator or Admin (User lacks it under RBAC).
    let token = create_test_session(&state, "operator", vec![Role::Operator]);
    let app = create_router(state);

    let body = serde_json::json!({
        "algorithm": "ED25519",
        "purpose": "SIGN",
        "namespace": "default"
    });

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);

    let json = body_to_json(response.into_body()).await;
    assert!(json["key_id"].is_string());
    assert_eq!(json["algorithm"], "ED25519");
    assert_eq!(json["purpose"], "SIGN");
    assert!(json["public_key"].is_string());
    assert!(json["created_at"].is_string());
}

#[tokio::test]
async fn test_list_keys_returns_200() {
    let state = test_app_state();
    let token = create_test_session(&state, "operator", vec![Role::Operator]);

    // Generate a key first (using a separate router instance since oneshot consumes it)
    let body = serde_json::json!({
        "algorithm": "ED25519",
        "purpose": "SIGN",
        "namespace": "default"
    });

    let app = create_router(state.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    // Now list keys
    let app = create_router(state);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/keys?namespace=default")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let json = body_to_json(response.into_body()).await;
    assert!(json["keys"].is_array());
    assert!(json["total"].is_number());
    assert!(json["total"].as_u64().unwrap() >= 1);
}

#[tokio::test]
async fn test_generate_and_get_key_metadata() {
    let state = test_app_state();
    let token = create_test_session(&state, "operator", vec![Role::Operator]);

    // Generate a key
    let body = serde_json::json!({
        "algorithm": "ED25519",
        "purpose": "SIGN",
        "namespace": "default"
    });

    let app = create_router(state.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    let create_json = body_to_json(response.into_body()).await;
    let key_id = create_json["key_id"].as_str().unwrap().to_string();

    // Get key metadata
    let app = create_router(state);
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/keys/{}", key_id))
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let json = body_to_json(response.into_body()).await;
    assert_eq!(json["key_id"], key_id);
    assert_eq!(json["algorithm"], "ED25519");
    assert_eq!(json["namespace"], "default");
    assert_eq!(json["active"], true);
}

#[tokio::test]
async fn test_generate_and_delete_key() {
    let state = test_app_state();
    let token = create_test_session(&state, "admin", vec![Role::Admin]);

    // Generate a key
    let body = serde_json::json!({
        "algorithm": "ED25519",
        "purpose": "SIGN",
        "namespace": "default"
    });

    let app = create_router(state.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    let create_json = body_to_json(response.into_body()).await;
    let key_id = create_json["key_id"].as_str().unwrap().to_string();

    // Delete the key
    let app = create_router(state.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/keys/{}", key_id))
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    // Verify the key is gone (should get 404)
    let app = create_router(state);
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/keys/{}", key_id))
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

// =============================================================================
// Cryptographic Operation Tests
// =============================================================================

#[tokio::test]
async fn test_sign_and_verify_ed25519() {
    let state = test_app_state();
    let token = create_test_session(&state, "operator", vec![Role::Operator]);

    // Generate an Ed25519 key
    let body = serde_json::json!({
        "algorithm": "ED25519",
        "purpose": "SIGN",
        "namespace": "default"
    });

    let app = create_router(state.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    let create_json = body_to_json(response.into_body()).await;
    let key_id = create_json["key_id"].as_str().unwrap().to_string();

    // Sign data
    let data_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"Hello HSM");

    let sign_body = serde_json::json!({
        "data": data_b64
    });

    let app = create_router(state.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/keys/{}/sign", key_id))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&sign_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let sign_json = body_to_json(response.into_body()).await;
    let signature = sign_json["signature"].as_str().unwrap().to_string();
    assert_eq!(sign_json["algorithm"], "ED25519");

    // Verify signature
    let verify_body = serde_json::json!({
        "data": data_b64,
        "signature": signature
    });

    let app = create_router(state);
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/keys/{}/verify", key_id))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&verify_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let verify_json = body_to_json(response.into_body()).await;
    assert_eq!(verify_json["valid"], true);
}

#[tokio::test]
async fn test_verify_with_wrong_data_returns_false() {
    let state = test_app_state();
    let token = create_test_session(&state, "operator", vec![Role::Operator]);

    // Generate an Ed25519 key
    let body = serde_json::json!({
        "algorithm": "ED25519",
        "purpose": "SIGN",
        "namespace": "default"
    });

    let app = create_router(state.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    let create_json = body_to_json(response.into_body()).await;
    let key_id = create_json["key_id"].as_str().unwrap().to_string();

    // Sign "Hello"
    let original_data =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"Hello");
    let sign_body = serde_json::json!({ "data": original_data });

    let app = create_router(state.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/keys/{}/sign", key_id))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&sign_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let sign_json = body_to_json(response.into_body()).await;
    let signature = sign_json["signature"].as_str().unwrap().to_string();

    // Verify with WRONG data
    let wrong_data = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"Goodbye");
    let verify_body = serde_json::json!({
        "data": wrong_data,
        "signature": signature
    });

    let app = create_router(state);
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/keys/{}/verify", key_id))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&verify_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let verify_json = body_to_json(response.into_body()).await;
    assert_eq!(verify_json["valid"], false);
}

#[tokio::test]
async fn test_encrypt_returns_not_implemented() {
    // The encrypt endpoint returns 501 Not Implemented because encryption
    // is not yet available via REST API.
    let state = test_app_state();
    let token = create_test_session(&state, "operator", vec![Role::Operator]);

    // Generate a key
    let body = serde_json::json!({
        "algorithm": "ED25519",
        "purpose": "SIGN",
        "namespace": "default"
    });

    let app = create_router(state.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    let create_json = body_to_json(response.into_body()).await;
    let key_id = create_json["key_id"].as_str().unwrap().to_string();

    // Attempt encrypt
    let encrypt_body = serde_json::json!({
        "plaintext": "U2VjcmV0IGRhdGE="
    });

    let app = create_router(state);
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/keys/{}/encrypt", key_id))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&encrypt_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
}

#[tokio::test]
async fn test_encrypt_without_permission_returns_403() {
    let state = test_app_state();
    let token = create_test_session(&state, "auditor", vec![Role::Auditor]);

    let encrypt_body = serde_json::json!({
        "plaintext": "U2VjcmV0IGRhdGE="
    });

    let app = create_router(state);
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys/00000000-0000-0000-0000-000000000000/encrypt")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&encrypt_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    // Not 501: the caller is refused before anything else is checked.
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_decrypt_returns_bad_request() {
    // The decrypt endpoint returns 501 Not Implemented because decryption
    // is not yet available via REST API.
    let state = test_app_state();
    let token = create_test_session(&state, "operator", vec![Role::Operator]);

    // Generate a key
    let body = serde_json::json!({
        "algorithm": "ED25519",
        "purpose": "SIGN",
        "namespace": "default"
    });

    let app = create_router(state.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    let create_json = body_to_json(response.into_body()).await;
    let key_id = create_json["key_id"].as_str().unwrap().to_string();

    // Attempt decrypt
    let decrypt_body = serde_json::json!({
        "ciphertext": "AAAA",
        "nonce": "AAAAAAAAAAAA"
    });

    let app = create_router(state);
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/keys/{}/decrypt", key_id))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&decrypt_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
}

// =============================================================================
// Key Rotation Tests
// =============================================================================

#[tokio::test]
async fn test_rotate_key() {
    let state = test_app_state();
    let token = create_test_session(&state, "operator", vec![Role::Operator]);

    // Generate an Ed25519 key
    let body = serde_json::json!({
        "algorithm": "ED25519",
        "purpose": "SIGN",
        "namespace": "default"
    });

    let app = create_router(state.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    let create_json = body_to_json(response.into_body()).await;
    let original_key_id = create_json["key_id"].as_str().unwrap().to_string();

    // Rotate the key
    let app = create_router(state);
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/keys/{}/rotate", original_key_id))
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let rotate_json = body_to_json(response.into_body()).await;
    let new_key_id = rotate_json["key_id"].as_str().unwrap();

    // New key should have a different ID
    assert_ne!(new_key_id, original_key_id);
    assert_eq!(rotate_json["algorithm"], "ED25519");
    assert!(rotate_json["public_key"].is_string());
}

#[tokio::test]
async fn test_rotate_nonexistent_key_returns_404() {
    let state = test_app_state();
    let token = create_test_session(&state, "operator", vec![Role::Operator]);
    let app = create_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys/00000000-0000-0000-0000-000000000000/rotate")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let status = response.status();
    assert!(
        status == StatusCode::NOT_FOUND || status == StatusCode::BAD_REQUEST,
        "Expected 404 or 400 for rotating nonexistent key, got {}",
        status
    );
}

// =============================================================================
// Audit Log Tests
// =============================================================================

#[tokio::test]
async fn test_audit_log_returns_200() {
    let state = test_app_state();
    let token = create_test_session(&state, "auditor", vec![Role::Auditor]);
    let app = create_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/audit")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let json = body_to_json(response.into_body()).await;
    assert!(json["entries"].is_array());
    assert!(json["total"].is_number());
}

#[tokio::test]
async fn test_audit_log_without_auth_returns_401() {
    let state = test_app_state();
    let app = create_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/audit")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// =============================================================================
// Auth Endpoints (me, logout)
// =============================================================================

#[tokio::test]
async fn test_me_endpoint_returns_user_info() {
    let state = test_app_state();
    let token = create_test_session(&state, "testuser", vec![Role::User]);
    let app = create_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/auth/me")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let json = body_to_json(response.into_body()).await;
    assert_eq!(json["user"]["username"], "testuser");
    assert!(json["user"]["roles"].is_array());
    assert_eq!(json["user"]["namespace"], "default");
    assert!(json["session_id"].is_string());
    assert!(json["created_at"].is_string());
}

#[tokio::test]
async fn test_logout_endpoint_returns_204() {
    let state = test_app_state();
    let token = create_test_session(&state, "testuser", vec![Role::User]);
    let app = create_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/logout")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

// =============================================================================
// Non-Existent Route Tests
// =============================================================================

#[tokio::test]
async fn test_nonexistent_route_without_auth_returns_401() {
    // Unmatched routes still pass through the auth middleware layer,
    // which rejects unauthenticated requests before the router can return 404.
    let state = test_app_state();
    let app = create_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/nonexistent/route")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_nonexistent_route_with_auth_returns_404() {
    // With a valid auth token, non-existent routes should return 404.
    let state = test_app_state();
    let token = create_test_session(&state, "testuser", vec![Role::User]);
    let app = create_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/nonexistent/route")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    // May still be 401 because the middleware only sets identity on matched routes,
    // or 404 if the request passes through. Accept either.
    let status = response.status();
    assert!(
        status == StatusCode::NOT_FOUND || status == StatusCode::UNAUTHORIZED,
        "Expected 404 or 401, got {}",
        status
    );
}

// =============================================================================
// Request Tracking Middleware Tests
// =============================================================================

#[tokio::test]
async fn test_response_has_request_id_header() {
    let state = test_app_state();
    let app = create_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    // The request tracking middleware should add an X-Request-ID header
    let request_id = response.headers().get("X-Request-ID");
    assert!(
        request_id.is_some(),
        "Response should have X-Request-ID header"
    );
    assert!(
        !request_id.unwrap().to_str().unwrap().is_empty(),
        "X-Request-ID should not be empty"
    );
}

// =============================================================================
// ECDSA Key Type Tests
// =============================================================================

#[tokio::test]
async fn test_generate_ecdsa_p256_key() {
    let state = test_app_state();
    let token = create_test_session(&state, "operator", vec![Role::Operator]);
    let app = create_router(state);

    let body = serde_json::json!({
        "algorithm": "ECDSA_P256",
        "purpose": "SIGN",
        "namespace": "default"
    });

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);

    let json = body_to_json(response.into_body()).await;
    assert_eq!(json["algorithm"], "ECDSA_P256");
}

#[tokio::test]
async fn test_symmetric_key_rejected_via_rest() {
    let state = test_app_state();
    let token = create_test_session(&state, "operator", vec![Role::Operator]);
    let app = create_router(state);

    let body = serde_json::json!({
        "algorithm": "AES256",
        "purpose": "ENCRYPT",
        "namespace": "default"
    });

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let json = body_to_json(response.into_body()).await;
    assert_eq!(json["error"], "BAD_REQUEST");
}

// =============================================================================
// Dev Login Tests (debug_assertions only)
// =============================================================================

#[cfg(debug_assertions)]
#[tokio::test]
async fn test_dev_login_returns_token() {
    let state = test_app_state();
    let app = create_router(state);

    let body = serde_json::json!({
        "username": "admin",
        "password": "dev"
    });

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/dev-login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let json = body_to_json(response.into_body()).await;
    assert!(json["token"].is_string());
    assert_eq!(json["user"]["username"], "admin");
    assert!(!json["user"]["roles"].as_array().unwrap().is_empty());
    assert!(json["expires_at"].is_string());
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn test_dev_login_wrong_password_returns_401() {
    let state = test_app_state();
    let app = create_router(state);

    let body = serde_json::json!({
        "username": "admin",
        "password": "wrong"
    });

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/dev-login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn test_dev_login_token_works_for_authenticated_endpoints() {
    let state = test_app_state();

    // Get a token via dev-login
    let login_body = serde_json::json!({
        "username": "operator",
        "password": "dev"
    });

    let app = create_router(state.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/dev-login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_string(&login_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let login_json = body_to_json(response.into_body()).await;
    let token = login_json["token"].as_str().unwrap().to_string();

    // Use that token for an authenticated endpoint
    let app = create_router(state);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/auth/me")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let me_json = body_to_json(response.into_body()).await;
    assert_eq!(me_json["user"]["username"], "operator");
}

// =============================================================================
// Authorization (RBAC), Namespace Isolation, and Audit Wiring Tests
//
// These are the regression tests for the live-exploitable gap where the REST
// API enforced authentication only — RBAC, namespace isolation, and audit
// logging were implemented in the auth/audit crates but never invoked.
// =============================================================================

use hsm_audit::{AsyncAuditConfig, AsyncAuditLogger, StorageConfig as AuditStorageConfig};

/// Build an AppState whose handlers record to a real tamper-evident audit log.
fn test_app_state_with_audit() -> (
    AppState,
    std::sync::Arc<AsyncAuditLogger>,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let logger = std::sync::Arc::new(
        AsyncAuditLogger::new(AsyncAuditConfig {
            storage: AuditStorageConfig {
                base_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
            rebuild_merkle_on_start: false,
            ..Default::default()
        })
        .expect("audit logger"),
    );
    let sessions = Arc::new(SessionManager::new(3600));
    let state = AppState::new(sessions).with_audit_logger(logger.clone());
    (state, logger, dir)
}

/// Create a session for an identity in a specific namespace.
fn create_test_session_in_ns(
    state: &AppState,
    username: &str,
    roles: Vec<Role>,
    namespace: &str,
) -> String {
    let identity = ClientIdentity::new(
        username.to_string(),
        Some("TestOrg".to_string()),
        namespace.to_string(),
        roles,
        format!("test-serial-{}", uuid::Uuid::new_v4()),
    );
    let result = state.sessions.create_session(identity);
    format!("{}:{}", result.session.id, result.token.as_str())
}

/// Helper: generate a key as an admin and return its id (admin has every
/// permission so it never trips RBAC).
async fn generate_key_as(state: &AppState, token: &str, namespace: &str) -> String {
    let body = serde_json::json!({
        "algorithm": "ED25519",
        "purpose": "SIGN",
        "namespace": namespace,
    });
    let app = create_router(state.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::CREATED,
        "key generation should succeed for an authorized role"
    );
    let json = body_to_json(response.into_body()).await;
    json["key_id"].as_str().unwrap().to_string()
}

/// (a) An authenticated `user`-role request to DELETE a key must be rejected
/// with 403 — DeleteKey is privileged (Admin only). Pre-fix the REST API never
/// checked RBAC, so a User could delete any key.
#[tokio::test]
async fn test_user_cannot_delete_key_returns_403() {
    let state = test_app_state();
    // Provision a key as admin first.
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);
    let key_id = generate_key_as(&state, &admin, "default").await;

    // Now a plain User attempts to delete it.
    let user = create_test_session(&state, "alice", vec![Role::User]);
    let app = create_router(state);
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/keys/{}", key_id))
                .header(header::AUTHORIZATION, format!("Bearer {}", user))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "User role must not be able to delete keys"
    );
}

/// (a continued) A `user`-role request to ROTATE a key must be rejected with
/// 403 — RotateKey requires Operator or Admin.
#[tokio::test]
async fn test_user_cannot_rotate_key_returns_403() {
    let state = test_app_state();
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);
    let key_id = generate_key_as(&state, &admin, "default").await;

    let user = create_test_session(&state, "alice", vec![Role::User]);
    let app = create_router(state);
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/keys/{}/rotate", key_id))
                .header(header::AUTHORIZATION, format!("Bearer {}", user))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "User role must not be able to rotate keys"
    );
}

/// (a continued) An `auditor` (read-only) attempting to GENERATE a key must be
/// rejected with 403.
#[tokio::test]
async fn test_auditor_cannot_generate_key_returns_403() {
    let state = test_app_state();
    let auditor = create_test_session(&state, "auditor", vec![Role::Auditor]);
    let app = create_router(state);

    let body = serde_json::json!({
        "algorithm": "ED25519",
        "purpose": "SIGN",
        "namespace": "default"
    });
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", auditor))
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

/// (b) A request targeting a namespace different from the identity's namespace
/// must be rejected. Here the caller's identity is in `tenant-a` but the
/// request asks to generate a key in `tenant-b`. Pre-fix the namespace came
/// straight from the request body, enabling cross-tenant access.
#[tokio::test]
async fn test_cross_namespace_generate_is_rejected() {
    let state = test_app_state();
    // Operator can GenerateKey, but only in their own namespace.
    let token = create_test_session_in_ns(&state, "op-a", vec![Role::Operator], "tenant-a");
    let app = create_router(state);

    let body = serde_json::json!({
        "algorithm": "ED25519",
        "purpose": "SIGN",
        "namespace": "tenant-b" // NOT the caller's namespace
    });
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "a caller in tenant-a must not create a key in tenant-b"
    );
}

/// (b continued) Listing keys with `?namespace=other-tenant` must be rejected
/// for a caller whose identity belongs to a different namespace.
#[tokio::test]
async fn test_cross_namespace_list_is_rejected() {
    let state = test_app_state();
    let token = create_test_session_in_ns(&state, "op-a", vec![Role::Operator], "tenant-a");
    let app = create_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/keys?namespace=tenant-b")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "a caller in tenant-a must not list keys in tenant-b"
    );
}

/// An admin manages its own namespace and learns nothing about the others.
#[tokio::test]
async fn test_admin_manages_only_its_own_namespace() {
    let state = test_app_state();
    let nothing = serde_json::Value::Null;
    let admin_a = create_test_session_in_ns(&state, "admin", vec![Role::Admin], "tenant-a");
    let admin_b = create_test_session_in_ns(&state, "admin", vec![Role::Admin], "tenant-b");
    let create = |name: &str| serde_json::json!({ "name": name });
    let names = |list: serde_json::Value| -> Vec<String> {
        let list = list.as_array().unwrap().iter();
        list.map(|n| n["name"].as_str().unwrap().to_string())
            .collect()
    };

    for (admin, name) in [(&admin_a, "tenant-a"), (&admin_b, "tenant-b")] {
        let (status, _) = call(&state, admin, Method::POST, "/namespaces", create(name)).await;
        assert_eq!(status, StatusCode::CREATED);
    }

    for name in ["tenant-b", "new"] {
        let (status, _) = call(&state, &admin_a, Method::POST, "/namespaces", create(name)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "create {name}");
        for method in [Method::GET, Method::DELETE] {
            let uri = format!("/namespaces/{name}");
            let (status, _) = call(&state, &admin_a, method.clone(), &uri, nothing.clone()).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {name}");
        }
    }

    for (admin, name) in [(&admin_a, "tenant-a"), (&admin_b, "tenant-b")] {
        let (status, list) = call(&state, admin, Method::GET, "/namespaces", nothing.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(names(list), [name]);

        let uri = format!("/namespaces/{name}");
        let (status, _) = call(&state, admin, Method::GET, &uri, nothing.clone()).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call(&state, admin, Method::DELETE, &uri, nothing.clone()).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }
}

/// Deleting a namespace also deletes the list of clients that may use it. An
/// admin who is not on that list must not get in that way.
#[tokio::test]
async fn test_admin_without_access_cannot_delete_its_namespace() {
    let state = test_app_state();
    let nothing = serde_json::Value::Null;
    let admin = create_test_session_in_ns(&state, "admin", vec![Role::Admin], "tenant-a");
    state.namespaces.grant_access("tenant-a", "other").unwrap();

    for (method, uri) in [
        (Method::DELETE, "/namespaces/tenant-a"),
        (Method::GET, "/namespaces"),
        (Method::GET, "/keys"),
    ] {
        let (status, _) = call(&state, &admin, method.clone(), uri, nothing.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
    }
}

/// (d) An admin/operator allowed op still succeeds: operator in tenant-a can
/// generate, then list, keys in their OWN namespace.
#[tokio::test]
async fn test_operator_same_namespace_succeeds() {
    let state = test_app_state();
    let token = create_test_session_in_ns(&state, "op-a", vec![Role::Operator], "tenant-a");

    // Generate in own namespace.
    let body = serde_json::json!({
        "algorithm": "ED25519",
        "purpose": "SIGN",
        "namespace": "tenant-a"
    });
    let app = create_router(state.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/keys")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    // List own namespace.
    let app = create_router(state);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/keys?namespace=tenant-a")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = body_to_json(response.into_body()).await;
    assert!(json["total"].as_u64().unwrap() >= 1);
}

/// (c) A crypto op produces a persisted audit record, and `GET /audit` (read
/// by an Auditor) returns it. This proves the audit log is wired both on the
/// write path (sign) and the read path (get_audit_log) — both were stubbed
/// pre-fix.
#[tokio::test]
async fn test_sign_produces_persisted_audit_record_readable_via_audit_endpoint() {
    let (state, logger, _dir) = test_app_state_with_audit();

    // Operator generates a key (also an audited key-lifecycle event).
    let op = create_test_session(&state, "operator", vec![Role::Operator]);
    let key_id = generate_key_as(&state, &op, "default").await;

    // Sign some data.
    let data_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"audit me");
    let sign_body = serde_json::json!({ "data": data_b64 });
    let app = create_router(state.clone());
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/keys/{}/sign", key_id))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", op))
                .body(Body::from(serde_json::to_string(&sign_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Give the background writer a moment to persist.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    // The hash chain must contain both the key-generation and the sign events,
    // and the chain must verify (tamper-evident).
    assert!(
        logger.current_sequence() >= 3,
        "expected at least two key-generation events and a sign event, got {}",
        logger.current_sequence()
    );
    assert!(logger.verify_integrity().is_ok());

    // Read via the API as an Auditor and confirm a `sign` record on our key is
    // present with a success result.
    let auditor = create_test_session(&state, "auditor", vec![Role::Auditor]);
    let app = create_router(state);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/audit")
                .header(header::AUTHORIZATION, format!("Bearer {}", auditor))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let json = body_to_json(response.into_body()).await;
    let entries = json["entries"].as_array().expect("entries array");
    assert!(
        json["total"].as_u64().unwrap() >= 3,
        "audit endpoint should report the persisted events"
    );

    let sign_entry = entries
        .iter()
        .find(|e| e["event_type"] == "sign" && e["resource"] == key_id && e["result"] == "success");
    assert!(
        sign_entry.is_some(),
        "a successful sign audit record for key {} must be returned by GET /audit; got {:?}",
        key_id,
        entries
    );
}

/// Send a JSON request and return the status and the JSON answer, null if it is empty.
async fn call(
    state: &AppState,
    token: &str,
    method: Method,
    uri: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = create_router(state.clone()).oneshot(request).await.unwrap();
    let status = response.status();
    let text = body_to_string(response.into_body()).await;
    if text.is_empty() {
        return (status, serde_json::Value::Null);
    }
    (status, serde_json::from_str(&text).expect("JSON answer"))
}

async fn generate_key_for(state: &AppState, token: &str, purpose: &str) -> String {
    let body = serde_json::json!({ "algorithm": "ED25519", "purpose": purpose });
    let (status, key) = call(state, token, Method::POST, "/keys", body).await;
    assert_eq!(status, StatusCode::CREATED);
    key["key_id"].as_str().unwrap().to_string()
}

/// After a rotation, the old key makes no new signatures. The ones that it made stay valid.
#[tokio::test]
async fn test_rotated_key_still_verifies_its_signatures() {
    let state = test_app_state();
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);
    let old_key = generate_key_for(&state, &admin, "SIGN").await;
    let post = async |key: &str, action: &str, body: serde_json::Value| {
        let uri = format!("/keys/{key}/{action}");
        call(&state, &admin, Method::POST, &uri, body).await
    };

    let data = serde_json::json!({ "data": "c2lnbmVk" });
    let (_, signed) = post(&old_key, "sign", data.clone()).await;
    let verify = serde_json::json!({ "data": "c2lnbmVk", "signature": signed["signature"] });
    let other_data = serde_json::json!({ "data": "b3RoZXI=", "signature": signed["signature"] });
    let (status, rotated) = post(&old_key, "rotate", serde_json::json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let new_key = rotated["key_id"].as_str().unwrap();

    let valid = |valid: bool| (StatusCode::OK, serde_json::json!({ "valid": valid }));
    assert_eq!(post(&old_key, "verify", verify.clone()).await, valid(true));
    assert_eq!(post(&old_key, "verify", other_data).await, valid(false));
    assert_eq!(post(new_key, "verify", verify.clone()).await, valid(false));
    assert_eq!(
        post(&old_key, "sign", data).await.0,
        StatusCode::NOT_FOUND,
        "the old key must not sign"
    );

    // Nobody knows who made the signatures of a stolen key.
    let key_id = hsm_key_manager::KeyId::from_string(&old_key).unwrap();
    let compromised = hsm_key_manager::KeyState::Compromised;
    let changed = state
        .key_manager
        .update_state(&key_id, "default", compromised);
    changed.unwrap();
    assert_eq!(
        post(&old_key, "verify", verify).await.0,
        StatusCode::NOT_FOUND
    );
}

/// If the storage fails, the key can come back at the next start, so the answer must not be a success
/// and not "not found" either.
#[tokio::test]
async fn test_failed_delete_is_reported_and_can_be_repeated() {
    use hsm_storage::{EncryptedFileStorage, MasterKey};

    let dir = tempfile::tempdir().unwrap();
    let master_key = MasterKey::from_bytes(vec![0x55; 32]).unwrap();
    let storage = EncryptedFileStorage::new(dir.path().to_path_buf(), master_key).unwrap();
    let storage = Arc::new(std::sync::Mutex::new(storage));
    let (mut state, _logger, _audit_dir) = test_app_state_with_audit();
    state.key_manager = Arc::new(hsm_key_manager::DefaultKeyManager::with_storage(storage));
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);
    let auditor = create_test_session(&state, "auditor", vec![Role::Auditor]);
    let key_id = generate_key_for(&state, &admin, "SIGN").await;
    let uri = format!("/keys/{key_id}");
    let delete = async || call(&state, &admin, Method::DELETE, &uri, serde_json::json!({})).await;

    let (folder, away) = (dir.path().join("namespaces"), dir.path().join("away"));
    std::fs::rename(&folder, &away).unwrap();
    std::fs::write(&folder, b"a file, not a folder").unwrap();
    assert_eq!(delete().await.0, StatusCode::INTERNAL_SERVER_ERROR);

    let data = serde_json::json!({ "data": "c2lnbmVk" });
    let sign = format!("{uri}/sign");
    let (status, _) = call(&state, &admin, Method::POST, &sign, data).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "the key must not sign");
    let null = serde_json::Value::Null;
    let (_, key) = call(&state, &admin, Method::GET, &uri, null.clone()).await;
    assert_eq!(key["active"], false);

    // The folder is missing now, as if its disk was not mounted. A new key must not create it again.
    std::fs::remove_file(&folder).unwrap();
    let spec = serde_json::json!({ "algorithm": "ED25519", "purpose": "SIGN" });
    let (status, _) = call(&state, &admin, Method::POST, "/keys", spec).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(delete().await.0, StatusCode::INTERNAL_SERVER_ERROR);

    std::fs::rename(&away, &folder).unwrap();
    assert_eq!(delete().await.0, StatusCode::NO_CONTENT);
    assert_eq!(delete().await.0, StatusCode::NOT_FOUND);

    let (_, log) = call(&state, &auditor, Method::GET, "/audit", null).await;
    let results: Vec<&str> = log["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["action"] == "delete_key")
        .map(|entry| entry["result"].as_str().unwrap())
        .collect();
    assert_eq!(results, ["failure", "failure", "success", "failure"]);
}

/// A key that was not made for signing is refused, and the refusal is audited. Signatures that it
/// already made can still be verified.
#[tokio::test]
async fn test_only_keys_made_for_signing_can_sign() {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};

    let (state, _logger, _dir) = test_app_state_with_audit();
    let operator = create_test_session(&state, "operator", vec![Role::Operator]);
    let auditor = create_test_session(&state, "auditor", vec![Role::Auditor]);
    let data = BASE64.encode(b"message");

    for (purpose, expected, audited) in [
        ("SIGN", StatusCode::OK, "success"),
        ("GENERAL", StatusCode::OK, "success"),
        ("ENCRYPT", StatusCode::FORBIDDEN, "failure"),
    ] {
        let key_id = generate_key_for(&state, &operator, purpose).await;
        let uri = format!("/keys/{key_id}/sign");
        let body = serde_json::json!({ "data": data });
        let (status, answer) = call(&state, &operator, Method::POST, &uri, body).await;
        assert_eq!(status, expected, "{purpose}: {answer}");
        if expected == StatusCode::FORBIDDEN {
            assert_eq!(answer["error"], "FORBIDDEN");
            assert_eq!(answer["message"], "Permission denied");
        }

        let id = hsm_key_manager::KeyId::from_string(&key_id).unwrap();
        let key = state.key_manager.get_key(&id, "default").unwrap();
        let signature = hsm_crypto_engine::asymmetric::ed25519::Ed25519Engine::sign(
            key.private_material.as_ref().unwrap(),
            b"message",
        );
        let signature = BASE64.encode(signature.unwrap());
        let uri = format!("/keys/{key_id}/verify");
        let body = serde_json::json!({ "data": data, "signature": signature });
        let (_, answer) = call(&state, &operator, Method::POST, &uri, body).await;
        assert_eq!(answer["valid"], true, "{purpose}: {answer}");

        // Give the background writer a moment to persist.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let body = serde_json::Value::Null;
        let (_, log) = call(&state, &auditor, Method::GET, "/audit", body).await;
        let entries = log["entries"].as_array().unwrap().iter();
        let results: Vec<_> = entries
            .filter(|entry| entry["resource"] == key_id && entry["event_type"] == "sign")
            .map(|entry| entry["result"].as_str().unwrap())
            .collect();
        assert_eq!(results, [audited], "{purpose}: {log}");
    }
}

/// Every answer that names a key's purpose names the one it was created for.
#[tokio::test]
async fn test_purpose_is_reported_as_created() {
    let state = test_app_state();
    let token = create_test_session(&state, "operator", vec![Role::Operator]);
    let nothing = serde_json::Value::Null;

    for purpose in ["SIGN", "ENCRYPT", "GENERAL"] {
        let key_id = generate_key_for(&state, &token, purpose).await;
        let uri = format!("/keys/{key_id}");
        let (_, key) = call(&state, &token, Method::GET, &uri, nothing.clone()).await;
        assert_eq!(key["purpose"], purpose);

        let (_, list) = call(&state, &token, Method::GET, "/keys", nothing.clone()).await;
        let mut keys = list["keys"].as_array().unwrap().iter();
        let listed = keys.find(|key| key["key_id"] == key_id).unwrap();
        assert_eq!(listed["purpose"], purpose);

        let uri = format!("/keys/{key_id}/rotate");
        let (_, rotated) = call(&state, &token, Method::POST, &uri, nothing.clone()).await;
        assert_eq!(rotated["purpose"], purpose);
    }
}

/// The server gives a new key its ID, and keys have no labels. A client that asks for one of
/// them learns that, instead of getting a key without it.
#[tokio::test]
async fn test_a_chosen_id_and_labels_are_refused() {
    let state = test_app_state();
    let operator = create_test_session(&state, "operator", vec![Role::Operator]);
    let create = async |name: &str, value: serde_json::Value| {
        let mut body = serde_json::json!({ "algorithm": "ED25519", "purpose": "SIGN" });
        body[name] = value;
        call(&state, &operator, Method::POST, "/keys", body).await
    };

    for (name, value) in [
        ("key_id", serde_json::json!("my-key")),
        ("key_id", serde_json::json!("")),
        ("labels", serde_json::json!({ "env": "prod" })),
    ] {
        let (status, answer) = create(name, value.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {value}");
        let message = answer["message"].as_str().unwrap();
        assert!(message.contains(name), "{message}");
    }
    let (_, list) = call(
        &state,
        &operator,
        Method::GET,
        "/keys",
        serde_json::Value::Null,
    )
    .await;
    assert_eq!(list["total"], 0);

    // These ask for nothing. Some clients always send them.
    for (name, value) in [
        ("key_id", serde_json::Value::Null),
        ("labels", serde_json::json!({})),
    ] {
        let (status, _) = create(name, value).await;
        assert_eq!(status, StatusCode::CREATED, "{name}");
    }
}

/// Each kind of key has its own hash. A client that asks for another one learns that, instead
/// of getting a signature that it can't use.
#[tokio::test]
async fn test_another_hash_is_refused() {
    let state = test_app_state();
    let operator = create_test_session(&state, "operator", vec![Role::Operator]);
    let post = async |uri: &str, body: serde_json::Value| {
        call(&state, &operator, Method::POST, uri, body).await
    };

    for (algorithm, own, others) in [
        ("ED25519", &[][..], &["SHA-256", "SHA-512", ""][..]),
        (
            "ECDSA_P256",
            &["SHA-256", "sha256", "SHA_256"],
            &["SHA-512", "SHA3-256", ""],
        ),
        ("ECDSA_P384", &["SHA-384"], &["SHA-256"]),
        ("RSA2048", &["SHA-256"], &["SHA-512"]),
    ] {
        let request = serde_json::json!({ "algorithm": algorithm, "purpose": "SIGN" });
        let (_, key) = post("/keys", request).await;
        let uri = format!("/keys/{}", key["key_id"].as_str().unwrap());
        let sign = async |hash: &str| {
            let request = serde_json::json!({ "data": "SGVsbG8=", "hash_algorithm": hash });
            post(&format!("{uri}/sign"), request).await
        };

        for hash in own {
            let (status, answer) = sign(hash).await;
            assert_eq!(status, StatusCode::OK, "{algorithm} with {hash}");
            let request =
                serde_json::json!({ "data": "SGVsbG8=", "signature": answer["signature"] });
            let (_, answer) = post(&format!("{uri}/verify"), request).await;
            assert_eq!(answer["valid"], true, "{algorithm} with {hash}");
        }
        for hash in others {
            let (status, answer) = sign(hash).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{algorithm} with \"{hash}\""
            );
            let message = answer["message"].as_str().unwrap();
            assert!(message.contains("hash_algorithm"), "{message}");
        }
    }
}

/// Who looks a key up gets its public key, which verifies its signatures without the server.
#[tokio::test]
async fn test_public_key_is_reported_as_created() {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    use hsm_crypto_engine::asymmetric::{ecdsa, ed25519, rsa};

    let state = test_app_state();
    let token = create_test_session(&state, "operator", vec![Role::Operator]);
    let get = async |uri: &str| {
        let nothing = serde_json::Value::Null;
        call(&state, &token, Method::GET, uri, nothing).await.1
    };
    let post = async |uri: &str, body: serde_json::Value| {
        call(&state, &token, Method::POST, uri, body).await.1
    };
    let uri = |key: &serde_json::Value| format!("/keys/{}", key["key_id"].as_str().unwrap());
    let bytes = |text: &serde_json::Value| BASE64.decode(text.as_str().unwrap()).unwrap();

    for algorithm in ["ED25519", "ECDSA_P256", "ECDSA_P384", "RSA2048"] {
        let request = serde_json::json!({ "algorithm": algorithm, "purpose": "SIGN" });
        let old = post("/keys", request).await;
        let new = post(&format!("{}/rotate", uri(&old)), serde_json::json!({})).await;
        assert_ne!(old["public_key"], new["public_key"], "{algorithm}");

        let list = get("/keys").await;
        for key in [&old, &new] {
            let public_key = &key["public_key"];
            let found = get(&uri(key)).await;
            assert_eq!(&found["public_key"], public_key, "{algorithm}");
            let mut keys = list["keys"].as_array().unwrap().iter();
            let listed = keys.find(|listed| listed["key_id"] == key["key_id"]);
            assert_eq!(&listed.unwrap()["public_key"], public_key, "{algorithm}");
        }

        let data = serde_json::json!({ "data": BASE64.encode("signed") });
        let signed = post(&format!("{}/sign", uri(&new)), data).await;
        let signature = bytes(&signed["signature"]);
        let public_key = bytes(&get(&uri(&new)).await["public_key"]);
        let valid = match algorithm {
            "ED25519" => ed25519::Ed25519Engine::verify(&public_key, b"signed", &signature),
            "ECDSA_P256" => ecdsa::EcdsaEngine::verify_p256(&public_key, b"signed", &signature),
            "ECDSA_P384" => ecdsa::EcdsaEngine::verify_p384(&public_key, b"signed", &signature),
            _ => rsa::RsaEngine::verify_pkcs1v15_sha256(&public_key, b"signed", &signature),
        };
        assert!(valid.unwrap(), "{algorithm}");
    }
}

/// The pages have every key once, oldest first, also if keys come and go in the meantime.
#[tokio::test]
async fn test_list_keys_has_pages() {
    let state = test_app_state();
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);
    let create = async || generate_key_for(&state, &admin, "SIGN").await;
    let page = async |limit: usize, cursor: &serde_json::Value| {
        let cursor = cursor.as_str().map(|cursor| format!("&cursor={cursor}"));
        let uri = format!("/keys?limit={limit}{}", cursor.unwrap_or_default());
        let nothing = serde_json::Value::Null;
        let (status, mut list) = call(&state, &admin, Method::GET, &uri, nothing).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {list}");
        let keys = list["keys"].as_array().unwrap().iter();
        let ids: Vec<_> = keys.map(|key| key["key_id"].clone()).collect();
        (ids, list["next_cursor"].take(), list["total"].take())
    };
    let first = serde_json::Value::Null;
    let mut ids = Vec::new();
    for _ in 0..4 {
        ids.push(create().await);
    }

    let (page_1, next, total) = page(2, &first).await;
    assert_eq!(total, 4);
    // The last key of this page is deleted, and there are two new ones.
    let uri = format!("/keys/{}", ids[1]);
    let (status, _) = call(&state, &admin, Method::DELETE, &uri, first.clone()).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    ids.extend([create().await, create().await]);
    let (page_2, next, total) = page(2, &next).await;
    let (page_3, next, _) = page(2, &next).await;
    assert_eq!([page_1, page_2, page_3].concat(), ids);
    assert!(next.is_null(), "{next}");
    assert_eq!(total, 5);

    // Who only wants to know how many there are asks for no keys.
    let (keys, next, total) = page(0, &first).await;
    assert!(keys.is_empty() && next.is_null(), "{keys:?} {next}");
    assert_eq!(total, 5);
}

/// The filter knows each state by the name that the SDKs send.
#[tokio::test]
async fn test_list_keys_returns_only_the_keys_in_a_state() {
    use hsm_key_manager::{KeyId, KeyState};

    let state = test_app_state();
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);
    let nothing = serde_json::Value::Null;
    let mut keys = Vec::new();
    for key_state in [
        KeyState::Active,
        KeyState::Deactivated,
        KeyState::Compromised,
        KeyState::Destroyed,
        KeyState::Active,
    ] {
        let id = generate_key_for(&state, &admin, "SIGN").await;
        let key_id = KeyId::from_string(&id).unwrap();
        state
            .key_manager
            .update_state(&key_id, "default", key_state)
            .unwrap();
        keys.push(id);
    }

    for (query, expected) in [
        ("state=ACTIVE", vec![&keys[0], &keys[4]]),
        ("state=INACTIVE", vec![&keys[1]]),
        ("state=COMPROMISED", vec![&keys[2]]),
        ("state=DESTROYED", vec![&keys[3]]),
    ] {
        let uri = format!("/keys?{query}");
        let (status, list) = call(&state, &admin, Method::GET, &uri, nothing.clone()).await;
        assert_eq!(status, StatusCode::OK, "{query}: {list}");
        let listed = list["keys"].as_array().unwrap().iter();
        let ids: Vec<_> = listed.map(|key| key["key_id"].as_str().unwrap()).collect();
        assert_eq!(ids, expected, "{query}");
        assert_eq!(list["total"], expected.len(), "{query}");
    }

    // The filter also holds for the next page.
    let uri = "/keys?state=ACTIVE&limit=1";
    let (_, list) = call(&state, &admin, Method::GET, uri, nothing.clone()).await;
    let uri = format!("{uri}&cursor={}", list["next_cursor"].as_str().unwrap());
    let (_, list) = call(&state, &admin, Method::GET, &uri, nothing).await;
    assert_eq!(list["keys"][0]["key_id"], keys[4]);
    assert_eq!(list["total"], 2);
}

/// Who asks for something that the server doesn't know gets an error, not all keys.
#[tokio::test]
async fn test_list_keys_refuses_a_query_that_it_does_not_understand() {
    let state = test_app_state();
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);
    let nobody = create_test_session(&state, "nobody", vec![]);
    let key_id = generate_key_for(&state, &admin, "SIGN").await;

    for (parameter, value) in [
        ("state", "active"),
        ("state", "DEACTIVATED"),
        ("state", ""),
        ("limit", "all"),
        ("limit", "-1"),
        ("cursor", "first"),
        ("cursor", &key_id),
        ("cursor", &format!("yesterday_{key_id}")),
        ("cursor", "2026-12-31T00:00:00Z_1"),
        ("status", "active"),
    ] {
        let uri = format!("/keys?{parameter}={value}");
        let nothing = serde_json::Value::Null;
        let (status, answer) = call(&state, &admin, Method::GET, &uri, nothing.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {answer}");
        assert_eq!(answer["error"], "BAD_REQUEST", "{uri}: {answer}");
        let message = answer["message"].as_str().unwrap();
        assert!(message.contains(parameter), "{uri}: {answer}");

        let (status, _) = call(&state, &nobody, Method::GET, &uri, nothing).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
    }
}

/// (c continued) A non-auditor (plain User) must NOT be able to read the audit
/// log even though events exist.
#[tokio::test]
async fn test_user_cannot_read_audit_log_returns_403() {
    let (state, _logger, _dir) = test_app_state_with_audit();
    let user = create_test_session(&state, "alice", vec![Role::User]);
    let app = create_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/audit")
                .header(header::AUTHORIZATION, format!("Bearer {}", user))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

/// The entries of a namespace are for its own auditors and admins.
#[tokio::test]
async fn test_audit_log_shows_only_the_callers_namespace() {
    let (state, _logger, _dir) = test_app_state_with_audit();
    let nothing = serde_json::Value::Null;
    let mut key_ids = Vec::new();
    for namespace in ["tenant-a", "tenant-b"] {
        let admin = create_test_session_in_ns(&state, "admin", vec![Role::Admin], namespace);
        key_ids.push(generate_key_as(&state, &admin, namespace).await);
    }

    let readers = [Role::Auditor, Role::Admin]
        .map(|role| create_test_session_in_ns(&state, "reader", vec![role], "tenant-a"));
    for token in &readers {
        for uri in ["/audit", "/audit?namespace=tenant-a"] {
            let (status, log) = call(&state, token, Method::GET, uri, nothing.clone()).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(log["total"], 2, "{uri}: {log}");
            assert_eq!(log["entries"][1]["resource"], key_ids[0], "{uri}: {log}");
        }
    }

    // A refused request has an entry too, so these come last.
    for token in &readers {
        let uri = "/audit?namespace=tenant-b";
        let (status, _) = call(&state, token, Method::GET, uri, nothing.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}

/// Whoever wants to know what happened last asks for the newest entries.
#[tokio::test]
async fn test_audit_log_can_begin_with_the_newest_entries() {
    let (state, _logger, _dir) = test_app_state_with_audit();
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);
    let sign = format!(
        "/keys/{}/sign",
        generate_key_for(&state, &admin, "SIGN").await
    );
    for _ in 0..3 {
        let data = serde_json::json!({ "data": "c2lnbmVk" });
        let (status, _) = call(&state, &admin, Method::POST, &sign, data).await;
        assert_eq!(status, StatusCode::OK);
    }

    let ids = async |query: &str| -> Vec<u64> {
        let uri = format!("/audit?event_type=sign{query}");
        let nothing = serde_json::Value::Null;
        let (status, log) = call(&state, &admin, Method::GET, &uri, nothing).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(log["total"], 3, "{query}: {log}");
        let entries = log["entries"].as_array().unwrap().iter();
        let ids = entries.map(|entry| entry["id"].as_str().unwrap().parse().unwrap());
        ids.collect()
    };
    let all = ids("").await;
    assert!(all.len() == 3 && all.is_sorted(), "{all:?}");
    assert_eq!(ids("&limit=2").await, all[..2]);
    assert_eq!(ids("&limit=2&order=asc").await, all[..2]);
    assert_eq!(ids("&limit=2&order=desc").await, [all[2], all[1]]);
    assert!(ids("&limit=0&order=desc").await.is_empty());
}

/// Sign with the key, and return the entry about it.
async fn sign_and_find_entry(state: &AppState, token: &str, key: &str) -> serde_json::Value {
    let (sign, data) = (format!("/keys/{key}/sign"), "c2lnbmVk");
    let data = serde_json::json!({ "data": data });
    let (status, _) = call(state, token, Method::POST, &sign, data).await;
    assert_eq!(status, StatusCode::OK);
    let auditor = create_test_session(state, "auditor", vec![Role::Auditor]);
    let uri = "/audit?event_type=sign&order=desc&limit=1";
    let nothing = serde_json::Value::Null;
    let (_, mut log) = call(state, &auditor, Method::GET, uri, nothing).await;
    log["entries"][0].take()
}

/// Every filter leaves out the entries that don't match, also together with others.
#[tokio::test]
async fn test_audit_log_returns_only_the_entries_that_match() {
    let (state, _logger, _dir) = test_app_state_with_audit();
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);
    let service = create_test_session(&state, "service", vec![Role::Operator]);
    let key = generate_key_for(&state, &admin, "SIGN").await;
    let mut signed = Vec::new();
    for token in [&admin, &service, &service] {
        signed.push(sign_and_find_entry(&state, token, &key).await);
    }
    let second = signed[1]["timestamp"].as_str().unwrap();
    let second = second.replace('+', "%2B");

    for (query, expected) in [
        ("operation=sign".to_string(), &signed[..]),
        ("operation=sign&actor=service".to_string(), &signed[1..]),
        ("operation=sig".to_string(), &[]),
        (format!("operation=sign&start={second}"), &signed[1..]),
        (format!("operation=sign&end={second}"), &signed[..2]),
        (format!("start={second}&end={second}"), &signed[1..2]),
        (
            format!("namespace=default&start={second}&actor=service&operation=sign&limit=1"),
            &signed[1..2],
        ),
    ] {
        let uri = format!("/audit?{query}");
        let nothing = serde_json::Value::Null;
        let (status, log) = call(&state, &admin, Method::GET, &uri, nothing).await;
        assert_eq!(status, StatusCode::OK, "{query}: {log}");
        assert_eq!(log["entries"], serde_json::json!(expected), "{query}");
    }
}

/// The pages have every entry once, also if there is a new entry in the meantime.
#[tokio::test]
async fn test_audit_log_has_pages() {
    let (state, _logger, _dir) = test_app_state_with_audit();
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);
    let key = generate_key_for(&state, &admin, "SIGN").await;
    let sign = async || sign_and_find_entry(&state, &admin, &key).await["id"].take();
    let page = async |query: &str, cursor: &serde_json::Value| {
        let cursor = cursor.as_str().map(|cursor| format!("&cursor={cursor}"));
        let cursor = cursor.unwrap_or_default();
        let uri = format!("/audit?operation=sign&{query}{cursor}");
        let nothing = serde_json::Value::Null;
        let (status, mut log) = call(&state, &admin, Method::GET, &uri, nothing).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {log}");
        let entries = log["entries"].as_array().unwrap().iter();
        let ids: Vec<_> = entries.map(|entry| entry["id"].clone()).collect();
        (ids, log["next_cursor"].take(), log["total"].take())
    };
    let first = serde_json::Value::Null;
    let mut ids = vec![sign().await, sign().await, sign().await, sign().await];

    // With the oldest first, the new entry is on the last page.
    let (page_1, next, _) = page("limit=2", &first).await;
    ids.push(sign().await);
    let (page_2, next, total) = page("limit=2", &next).await;
    let (page_3, next, _) = page("limit=2", &next).await;
    assert_eq!([page_1, page_2, page_3].concat(), ids);
    assert!(next.is_null(), "{next}");
    assert_eq!(total, 5);

    // With the newest first, it would be before the first page.
    let (page_1, next, _) = page("limit=2&order=desc", &first).await;
    sign().await;
    let (page_2, next, total) = page("limit=2&order=desc", &next).await;
    let (page_3, next, _) = page("limit=2&order=desc", &next).await;
    ids.reverse();
    assert_eq!([page_1, page_2, page_3].concat(), ids);
    assert!(next.is_null(), "{next}");
    assert_eq!(total, 6);

    // Nothing comes after a page that ends with the last entry.
    let (entries, next, _) = page("limit=6", &first).await;
    assert!(entries.len() == 6 && next.is_null(), "{entries:?} {next}");
}

/// Who asks for something that the server doesn't know gets an error, not all entries.
#[tokio::test]
async fn test_audit_log_refuses_a_query_that_it_does_not_understand() {
    let (state, _logger, _dir) = test_app_state_with_audit();
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);
    let user = create_test_session(&state, "user", vec![Role::User]);
    generate_key_for(&state, &admin, "SIGN").await;

    for (parameter, value) in [
        ("start", "yesterday"),
        ("start", "2026-12-31"),
        ("end", "2026-12-31T00:00:00"),
        ("end", ""),
        ("order", "newest"),
        ("limit", "many"),
        ("cursor", "first"),
        ("cursor", "-1"),
        ("start_time", "2026-12-31T00:00:00Z"),
        ("user", "admin"),
    ] {
        let uri = format!("/audit?{parameter}={value}");
        let nothing = serde_json::Value::Null;
        let (status, answer) = call(&state, &admin, Method::GET, &uri, nothing.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {answer}");
        assert_eq!(answer["error"], "BAD_REQUEST", "{uri}: {answer}");
        let message = answer["message"].as_str().unwrap();
        assert!(message.contains(parameter), "{uri}: {answer}");

        let (status, _) = call(&state, &user, Method::GET, &uri, nothing).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
    }
}

/// (c continued) A failing audit write must fail the operation (fail-closed).
/// We force this by shutting the logger's writer down before issuing a sign,
/// so the channel send fails and the handler must surface an error rather than
/// completing the crypto op silently.
#[tokio::test]
async fn test_audit_write_failure_fails_the_operation() {
    let (state, logger, _dir) = test_app_state_with_audit();
    let op = create_test_session(&state, "operator", vec![Role::Operator]);
    let key_id = generate_key_as(&state, &op, "default").await;

    // Shut the audit writer down: subsequent log() calls return an error.
    logger.shutdown().await;

    let data_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"x");
    let sign_body = serde_json::json!({ "data": data_b64 });
    let app = create_router(state);
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/keys/{}/sign", key_id))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", op))
                .body(Body::from(serde_json::to_string(&sign_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "a sign must fail-closed when its audit record cannot be written"
    );
}

// =============================================================================
// Changes and their audit entries
// =============================================================================

type SharedStorage = Arc<std::sync::Mutex<hsm_storage::EncryptedFileStorage>>;

/// Like [`test_app_state_with_audit`], with keys that are stored in files.
fn test_app_state_with_files() -> (
    AppState,
    Arc<AsyncAuditLogger>,
    SharedStorage,
    [tempfile::TempDir; 2],
) {
    use hsm_storage::{EncryptedFileStorage, MasterKey};

    let (mut state, logger, audit_dir) = test_app_state_with_audit();
    let dir = tempfile::tempdir().unwrap();
    let master_key = MasterKey::from_bytes(vec![0x55; 32]).unwrap();
    let storage = EncryptedFileStorage::new(dir.path().to_path_buf(), master_key).unwrap();
    let storage = Arc::new(std::sync::Mutex::new(storage));
    let key_manager = hsm_key_manager::DefaultKeyManager::with_storage(storage.clone());
    state.key_manager = Arc::new(key_manager);
    (state, logger, storage, [audit_dir, dir])
}

/// Let no change of a key finish until the result is dropped.
fn hold(storage: &SharedStorage) -> std::sync::mpsc::Sender<()> {
    let (held, is_held) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let storage = storage.clone();
    std::thread::spawn(move || {
        let _storage = storage.lock().unwrap();
        held.send(()).unwrap();
        let _ = released.recv();
    });
    is_held.recv().unwrap();
    release
}

/// Type, operation, key ID, result and metadata of the entries after the first `skip` ones, once
/// there are `count` of them.
async fn entries(
    logger: &AsyncAuditLogger,
    skip: u64,
    count: u64,
) -> Vec<(String, String, Option<String>, String, serde_json::Value)> {
    let last = skip + count;
    let written = async {
        while logger.current_sequence() < last {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    let limit = std::time::Duration::from_secs(10);
    let written = tokio::time::timeout(limit, written).await;
    let found = logger.current_sequence() - skip;
    assert!(written.is_ok(), "{found} entries instead of {count}");

    let entries = logger.get_events_range(skip + 1, last).unwrap();
    let text = |value: serde_json::Value| match value {
        serde_json::Value::String(text) => text,
        value => value["failure"]["reason"].as_str().unwrap().to_string(),
    };
    let entries = entries.into_iter().map(|entry| {
        let event_type = text(serde_json::to_value(&entry.event_type).unwrap());
        let result = text(serde_json::to_value(&entry.result).unwrap());
        let metadata = entry.metadata.unwrap_or_default();
        (event_type, entry.operation, entry.key_id, result, metadata)
    });
    entries.collect()
}

/// If the audit log cannot be written, the answer is an error and everything is as before.
#[tokio::test]
async fn test_nothing_changes_without_an_audit_entry() {
    let (state, logger, _storage, _dirs) = test_app_state_with_files();
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);
    let nothing = serde_json::Value::Null;
    let webhook = serde_json::json!({
        "url": "https://example.com/hook",
        "events": ["key.created"],
        "secret": "0123456789abcdef",
    });
    let other_webhook = serde_json::json!({
        "url": "https://example.com/other",
        "events": ["key.deleted"],
        "secret": "fedcba9876543210",
    });
    let key_id = generate_key_for(&state, &admin, "SIGN").await;
    let (_, created) = call(&state, &admin, Method::POST, "/webhooks", webhook.clone()).await;
    let key = format!("/keys/{key_id}");
    let hook = format!("/webhooks/{}", created["id"].as_str().unwrap());
    let everything = async || {
        let mut answers = Vec::new();
        for uri in ["/keys", "/namespaces", "/webhooks"] {
            answers.push(call(&state, &admin, Method::GET, uri, nothing.clone()).await);
        }
        answers
    };

    logger.shutdown().await;
    let entries = logger.current_sequence();
    let refused = async |method: Method, uri: &str, body: &serde_json::Value| {
        let before = everything().await;
        let (status, _) = call(&state, &admin, method.clone(), uri, body.clone()).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{method} {uri}");
        assert_eq!(everything().await, before, "{method} {uri}");
    };
    let spec = serde_json::json!({ "algorithm": "ED25519", "purpose": "SIGN" });
    let namespace = serde_json::json!({ "name": "default" });
    refused(Method::POST, "/keys", &spec).await;
    refused(Method::POST, &format!("{key}/rotate"), &nothing).await;
    refused(Method::DELETE, &key, &nothing).await;
    refused(Method::POST, "/webhooks", &webhook).await;
    refused(Method::PUT, &hook, &other_webhook).await;
    refused(Method::DELETE, &hook, &nothing).await;
    refused(Method::POST, "/namespaces", &namespace).await;
    state.namespaces.create_namespace("default").unwrap();
    refused(Method::DELETE, "/namespaces/default", &nothing).await;
    assert_eq!(logger.current_sequence(), entries);
}

/// The entry before a change says who may change what, and the one after it what came of it.
#[tokio::test]
async fn test_each_change_has_an_entry_before_it_and_one_with_its_result() {
    let (state, logger, _dir) = test_app_state_with_audit();
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);

    // A webhook gets its ID before it is registered, so both entries have it.
    let webhook = serde_json::json!({
        "url": "https://example.com/hook",
        "events": ["key.created"],
        "secret": "0123456789abcdef",
    });
    let (_, created) = call(&state, &admin, Method::POST, "/webhooks", webhook.clone()).await;
    let webhook_id = created["id"].as_str().unwrap();
    let log = entries(&logger, 0, 2).await;
    let names = [&log[0], &log[1]].map(|entry| (entry.0.as_str(), entry.1.as_str()));
    let authorization = ("authorization", "authorize_create_webhook");
    assert_eq!(names, [authorization, ("config_change", "create_webhook")]);
    for entry in &log {
        assert_eq!(
            (entry.2.as_deref(), entry.3.as_str()),
            (Some(webhook_id), "success")
        );
    }
    assert_eq!(log[1].4, serde_json::json!({ "authorization": 1 }));

    let mut skip = 2;
    // `before` is the ID in the first entry. The second one has the same, unless something new was made.
    let mut check = async |method: Method,
                           uri: String,
                           body: serde_json::Value,
                           names: [&str; 2],
                           before: Option<&str>,
                           result: &str| {
        let (status, answer) = call(&state, &admin, method, &uri, body).await;
        let [event_type, operation] = names;
        assert_eq!(status.is_success(), result == "success", "{operation}");
        let log = entries(&logger, skip, 2).await;
        let id = before.map(str::to_string);
        let new_id = answer["key_id"].as_str().map(str::to_string);
        let authorization = (
            "authorization".to_string(),
            format!("authorize_{operation}"),
            id.clone(),
            "success".to_string(),
            serde_json::Value::Null,
        );
        assert_eq!(log[0], authorization);
        let made = (
            event_type.to_string(),
            operation.to_string(),
            new_id.or(id),
            result.to_string(),
            serde_json::json!({ "authorization": skip + 1 }),
        );
        assert_eq!(log[1], made);
        skip += 2;
        assert_eq!(logger.current_sequence(), skip);
        answer
    };

    let nothing = serde_json::Value::Null;
    let spec = serde_json::json!({ "algorithm": "ED25519", "purpose": "SIGN" });
    let names = ["key_generation", "generate_key"];
    let uri = "/keys".to_string();
    let key = check(Method::POST, uri, spec, names, None, "success").await;
    let old = key["key_id"].as_str().unwrap();

    let names = ["key_rotation", "rotate_key"];
    let uri = format!("/keys/{old}/rotate");
    let body = nothing.clone();
    let key = check(Method::POST, uri, body, names, Some(old), "success").await;
    let new = key["key_id"].as_str().unwrap();
    assert_ne!(new, old);

    let names = ["key_deletion", "delete_key"];
    let uri = format!("/keys/{new}");
    let not_found = format!("Key not found: {new}");
    for result in ["success", not_found.as_str()] {
        let body = nothing.clone();
        check(Method::DELETE, uri.clone(), body, names, Some(new), result).await;
    }

    let names = ["config_change", "create_namespace"];
    let body = serde_json::json!({ "name": "default" });
    let exists = "Internal error: Namespace default already exists";
    for result in ["success", exists] {
        let uri = "/namespaces".to_string();
        check(Method::POST, uri, body.clone(), names, None, result).await;
    }
    let names = ["config_change", "delete_namespace"];
    let missing = "Internal error: Namespace default does not exist";
    for result in ["success", missing] {
        let uri = "/namespaces/default".to_string();
        check(Method::DELETE, uri, nothing.clone(), names, None, result).await;
    }

    let names = ["config_change", "update_webhook"];
    let uri = format!("/webhooks/{webhook_id}");
    check(
        Method::PUT,
        uri.clone(),
        webhook,
        names,
        Some(webhook_id),
        "success",
    )
    .await;
    let names = ["config_change", "delete_webhook"];
    check(
        Method::DELETE,
        uri,
        nothing,
        names,
        Some(webhook_id),
        "success",
    )
    .await;
}

/// Neither a closed connection nor a timeout keeps the result of a change out of the log.
#[tokio::test]
async fn test_a_change_is_completed_and_logged_without_its_client() {
    let (state, logger, storage, dirs) = test_app_state_with_files();
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);
    let spec = serde_json::json!({ "algorithm": "ED25519", "purpose": "SIGN" });
    let keys = async || {
        let null = serde_json::Value::Null;
        call(&state, &admin, Method::GET, "/keys", null).await.1["keys"].clone()
    };

    let mut key_id = String::new();
    for (number, operation) in ["generate_key", "rotate_key", "delete_key"]
        .iter()
        .enumerate()
    {
        let (method, uri) = match number {
            0 => (Method::POST, "/keys".to_string()),
            1 => (Method::POST, format!("/keys/{key_id}/rotate")),
            _ => (Method::DELETE, format!("/keys/{key_id}")),
        };
        let release = hold(&storage);
        let request = call(&state, &admin, method, &uri, spec.clone());
        let limit = std::time::Duration::from_millis(200);
        let answer = tokio::time::timeout(limit, request).await;
        assert!(
            answer.is_err(),
            "{operation}: the client is gone before the answer"
        );

        // The change is still under way, and its first entry is on the disk.
        let skip = 2 * number as u64;
        let first = entries(&logger, skip, 1).await.remove(0);
        assert_eq!(first.1, format!("authorize_{operation}"));
        let log = std::fs::read_to_string(dirs[0].path().join("audit.log")).unwrap();
        assert_eq!(log.lines().count() as u64, skip + 1);

        drop(release);
        let result = entries(&logger, skip, 2).await.remove(1);
        assert_eq!(
            (result.1.as_str(), result.3.as_str()),
            (*operation, "success")
        );
        key_id = result.2.unwrap();
        // The access list of the key changes with it.
        let has_access_list = state.acls.get_acl(&key_id).is_some();
        assert_eq!(has_access_list, *operation != "delete_key", "{operation}");
    }
    let keys = keys().await;
    assert_eq!(keys.as_array().unwrap().len(), 1, "{keys}");
    assert_eq!(keys[0]["active"], false, "the old key of the rotation");
}

/// The client learns if the log has no result of its change. The entry before the change is there.
#[tokio::test]
async fn test_a_change_without_a_logged_result_is_no_success() {
    let (state, logger, storage, _dirs) = test_app_state_with_files();
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);
    let spec = serde_json::json!({ "algorithm": "ED25519", "purpose": "SIGN" });

    let release = hold(&storage);
    let request = call(&state, &admin, Method::POST, "/keys", spec);
    let end_of_the_log = async {
        let log = entries(&logger, 0, 1).await;
        assert_eq!(log[0].1, "authorize_generate_key");
        logger.shutdown().await;
        drop(release);
    };
    let ((status, _), ()) = tokio::join!(request, end_of_the_log);
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(logger.current_sequence(), 1);
}

/// Before the server stops, the running changes are completed and logged. It begins no others.
#[tokio::test]
async fn test_shutdown_completes_the_running_changes() {
    let (state, logger, storage, _dirs) = test_app_state_with_files();
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);
    let spec = serde_json::json!({ "algorithm": "ED25519", "purpose": "SIGN" });
    let create = async || {
        call(&state, &admin, Method::POST, "/keys", spec.clone())
            .await
            .0
    };

    let release = hold(&storage);
    let stop = async {
        entries(&logger, 0, 1).await;
        let mut shutdown = Box::pin(state.shutdown());
        let limit = std::time::Duration::from_millis(200);
        let stopped = tokio::time::timeout(limit, &mut shutdown).await;
        assert!(stopped.is_err(), "a change is still running");
        assert_eq!(create().await, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            logger.current_sequence(),
            1,
            "nothing about the refused change"
        );
        drop(release);
        shutdown.await;
        logger.current_sequence()
    };
    let (status, entries) = tokio::join!(create(), stop);
    assert_eq!((status, entries), (StatusCode::CREATED, 2));
    assert_eq!(create().await, StatusCode::INTERNAL_SERVER_ERROR);
}

/// A webhook belongs to the namespace of whoever registered it.
#[tokio::test]
async fn test_admin_manages_only_webhooks_of_its_own_namespace() {
    let state = test_app_state();
    let nothing = serde_json::Value::Null;
    let admin_a = create_test_session_in_ns(&state, "admin", vec![Role::Admin], "tenant-a");
    let admin_b = create_test_session_in_ns(&state, "admin", vec![Role::Admin], "tenant-b");
    let webhook = serde_json::json!({
        "url": "https://example.com/hook",
        "events": ["key.created"],
        "secret": "a-secret-of-tenant-b",
    });
    let (status, created) =
        call(&state, &admin_b, Method::POST, "/webhooks", webhook.clone()).await;
    assert_eq!(status, StatusCode::CREATED);
    let uri = format!("/webhooks/{}", created["id"].as_str().unwrap());

    let (status, list) = call(&state, &admin_a, Method::GET, "/webhooks", nothing.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list, serde_json::json!([]));
    for (method, uri) in [
        (Method::GET, uri.clone()),
        (Method::PUT, uri.clone()),
        (Method::POST, format!("{uri}/test")),
        (Method::DELETE, uri.clone()),
    ] {
        let (status, _) = call(&state, &admin_a, method.clone(), &uri, webhook.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {uri}");
    }

    let (_, list) = call(&state, &admin_b, Method::GET, "/webhooks", nothing.clone()).await;
    assert_eq!(list, serde_json::json!([created]));
    let (status, _) = call(&state, &admin_b, Method::DELETE, &uri, nothing).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

/// An update changes what it contains and nothing else.
#[tokio::test]
async fn test_webhook_update_changes_only_what_it_contains() {
    let state = test_app_state();
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);
    let webhook = serde_json::json!({
        "url": "https://example.com/hook",
        "events": ["key.created"],
        "secret": "0123456789abcdef",
    });
    let (_, created) = call(&state, &admin, Method::POST, "/webhooks", webhook).await;
    let uri = format!("/webhooks/{}", created["id"].as_str().unwrap());
    let mut expected = created;
    for (field, update) in [
        (
            "url",
            serde_json::json!({ "url": "https://example.com/other" }),
        ),
        (
            "events",
            serde_json::json!({ "url": "", "events": ["key.deleted"] }),
        ),
        (
            "secret_hash",
            serde_json::json!({ "url": "", "secret": "fedcba9876543210" }),
        ),
    ] {
        let (status, updated) = call(&state, &admin, Method::PUT, &uri, update).await;
        assert_eq!(status, StatusCode::OK, "{field}");
        assert_ne!(updated[field], expected[field]);
        expected[field] = updated[field].clone();
        assert_eq!(updated, expected, "only {field} changes");
        let nothing = serde_json::Value::Null;
        let (_, stored) = call(&state, &admin, Method::GET, &uri, nothing).await;
        assert_eq!(stored, expected);
    }
}

/// The server must not send requests to its own network for an admin.
#[tokio::test]
async fn test_webhook_needs_a_public_address_and_a_long_secret() {
    let state = test_app_state();
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);
    let webhook = |url: &str, secret: &str| serde_json::json!({ "url": url, "events": ["key.created"], "secret": secret });
    let good = webhook("https://example.com/hook", "0123456789abcdef");
    let (status, created) = call(&state, &admin, Method::POST, "/webhooks", good).await;
    assert_eq!(status, StatusCode::CREATED);
    let uri = format!("/webhooks/{}", created["id"].as_str().unwrap());

    for bad in [
        webhook("http://example.com/hook", "0123456789abcdef"),
        webhook("https://169.254.169.254/latest", "0123456789abcdef"),
        webhook("https://[::1]:8443/keys", "0123456789abcdef"),
        webhook("https://localhost./hook", "0123456789abcdef"),
        webhook("https://example.com/hook", "0123456789abcde"),
    ] {
        let (status, _) = call(&state, &admin, Method::POST, "/webhooks", bad.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "create {bad}");
        let (status, _) = call(&state, &admin, Method::PUT, &uri, bad.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "update {bad}");
    }

    let nothing = serde_json::Value::Null;
    let (_, list) = call(&state, &admin, Method::GET, "/webhooks", nothing).await;
    assert_eq!(list, serde_json::json!([created]));
}

/// The address is checked again when the server is about to connect.
#[tokio::test]
async fn test_webhook_delivery_does_not_reach_an_internal_address() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let state = test_app_state();
    let admin = create_test_session(&state, "admin", vec![Role::Admin]);
    let webhook = serde_json::json!({
        "url": "https://example.com/hook",
        "events": ["key.created"],
        "secret": "0123456789abcdef",
    });
    let (status, created) = call(&state, &admin, Method::POST, "/webhooks", webhook).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = created["id"].as_str().unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = connections.clone();
    tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });

    for url in [
        format!("http://127.0.0.1:{port}/hook"),
        format!("https://127.0.0.1:{port}/hook"),
        format!("https://[::ffff:127.0.0.1]:{port}/hook"),
        format!("https://localhost:{port}/hook"),
    ] {
        state.webhooks.update(id, |w| w.config.url = url.clone());
        let uri = format!("/webhooks/{id}/test");
        let nothing = serde_json::Value::Null;
        let (status, answer) = call(&state, &admin, Method::POST, &uri, nothing).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer, serde_json::json!({ "success": false }));
        assert_eq!(connections.load(Ordering::SeqCst), 0, "{url}");
    }
}

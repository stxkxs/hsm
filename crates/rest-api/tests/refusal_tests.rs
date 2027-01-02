//! Entries in the audit log about clients: sign-ins, sign-outs, and requests that the
//! server refuses.

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Method, Request, StatusCode};
use hsm_audit::{
    AsyncAuditConfig, AsyncAuditLogger, AuditEvent, EventType, OperationResult, StorageConfig,
};
use hsm_auth::mtls::cert_validator::CertFingerprint;
use hsm_auth::{ClientCertificate, ClientIdentity, Role, SessionManager};
use hsm_key_manager::KeyId;
use hsm_rest_api::create_router;
use hsm_rest_api::middleware::AppState;
use hsm_time::Timestamp;
use serde_json::{json, Value};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tempfile::TempDir;
use tower::ServiceExt;

const HOUR: Duration = Duration::from_secs(60 * 60);

struct Api {
    state: AppState,
    log: Arc<AsyncAuditLogger>,
    dir: TempDir,
}

impl Api {
    fn new() -> Self {
        Self::with_sessions(SessionManager::new(3600))
    }

    fn with_sessions(sessions: SessionManager) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = AsyncAuditConfig {
            storage: StorageConfig {
                base_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
            // The writer wakes up this often, which takes time if a test skips hours.
            batch_timeout_ms: 60_000,
            ..Default::default()
        };
        let log = Arc::new(AsyncAuditLogger::new(config).unwrap());
        let state = AppState::new(Arc::new(sessions)).with_audit_logger(log.clone());
        Self { state, log, dir }
    }

    /// Begin a session, and return the token for its requests.
    fn session(&self, client: &str, namespace: &str, roles: Vec<Role>) -> String {
        let (client, namespace) = (client.to_string(), namespace.to_string());
        let identity = ClientIdentity::new(client, None, namespace, roles, "serial".to_string());
        let session = self.state.sessions.create_session(identity);
        format!("{}:{}", session.session.id, session.token.as_str())
    }

    async fn call(&self, token: &str, method: &str, uri: &str, body: Value) -> StatusCode {
        self.send(Some(&format!("Bearer {token}")), method, uri, body)
            .await
    }

    async fn send(
        &self,
        authorization: Option<&str>,
        method: &str,
        uri: &str,
        body: Value,
    ) -> StatusCode {
        self.send_as(None, authorization, method, uri, body).await
    }

    /// Send a request over a connection that has this certificate.
    async fn send_as(
        &self,
        certificate: Option<&str>,
        authorization: Option<&str>,
        method: &str,
        uri: &str,
        body: Value,
    ) -> StatusCode {
        let certificate = certificate.map(certificate_of);
        self.answer(certificate.as_ref(), authorization, method, uri, body)
            .await
            .0
    }

    async fn answer(
        &self,
        certificate: Option<&ClientCertificate>,
        authorization: Option<&str>,
        method: &str,
        uri: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(Method::from_bytes(method.as_bytes()).unwrap())
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .extension(ConnectInfo(SocketAddr::from(([192, 0, 2, 7], 4711))));
        if let Some(certificate) = certificate {
            request = request.extension(certificate.clone());
        }
        if let Some(authorization) = authorization {
            request = request.header(header::AUTHORIZATION, authorization);
        }
        let request = request.body(Body::from(body.to_string())).unwrap();
        let router = create_router(self.state.clone());
        let response = router.oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await;
        let body = serde_json::from_slice(&body.unwrap()).unwrap_or_default();
        (status, body)
    }

    fn entries(&self) -> Vec<AuditEvent> {
        self.log.find_events(usize::MAX, |_| true).0
    }

    /// Everything that is in the files
    fn text(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("audit.log")).unwrap()
    }
}

/// A certificate with this common name, which is valid until tomorrow
fn certificate_of(common_name: &str) -> ClientCertificate {
    ClientCertificate {
        common_name: Some(common_name.to_string()),
        organization: None,
        serial_number: "1f2e".to_string(),
        expires_at: Timestamp::now() + hsm_time::Duration::days(1),
        fingerprint: CertFingerprint::from_der(common_name.as_bytes()),
    }
}

/// The namespace, the client, the operation and the reason of an entry about a failure
fn failure(entry: &AuditEvent) -> (&str, &str, &str, &str) {
    let OperationResult::Failure { reason } = &entry.result else {
        panic!("not a failure: {entry:?}");
    };
    (
        &entry.namespace,
        &entry.client_id,
        &entry.operation,
        reason.as_str(),
    )
}

mod login {
    use super::*;
    use hsm_auth::{RateLimitConfig, RateLimiter};
    use hsm_time::Duration;

    /// Where the web console comes from
    const CONSOLE: &str = "https://hsm.example.com:8443";

    impl Api {
        /// A server with a list of clients
        fn with_clients() -> Self {
            let mut api = Self::new();
            let clients = json!({ "client": [
                { "common_name": "service-a", "namespace": "team-a", "roles": ["operator"] },
                { "common_name": "service-b", "namespace": "team-b", "roles": ["auditor", "user"] },
            ] });
            api.state = api
                .state
                .with_clients(serde_json::from_value(clients).unwrap());
            api
        }

        async fn sign_in(&self, certificate: Option<&ClientCertificate>) -> (StatusCode, Value) {
            self.answer(certificate, None, "POST", "/auth/login", Value::Null)
                .await
        }

        /// Sign in, and return the header for the requests of the session.
        async fn authorization(&self, certificate: &ClientCertificate) -> String {
            let (status, answer) = self.sign_in(Some(certificate)).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
            format!("Bearer {}", answer["token"].as_str().unwrap())
        }

        async fn me(
            &self,
            certificate: Option<&ClientCertificate>,
            authorization: &str,
        ) -> (StatusCode, Value) {
            let authorization = Some(authorization);
            self.answer(certificate, authorization, "GET", "/auth/me", Value::Null)
                .await
        }
    }

    #[tokio::test]
    async fn a_client_signs_in_with_its_certificate() {
        let api = Api::with_clients();
        let certificate = certificate_of("service-a");
        let (status, answer) = api.sign_in(Some(&certificate)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let user = json!({
            "username": "service-a", "namespace": "team-a", "roles": ["Operator"]
        });
        assert_eq!(answer["user"], user);
        assert_eq!(answer["expires_in"], 3600);

        let token = answer["token"].as_str().unwrap();
        let session = token.split_once(':').unwrap().0;
        let session = api.state.sessions.get_session(session).unwrap();
        assert_eq!(answer["expires_at"], session.expires_at.to_rfc3339());
        assert_eq!(
            session.expires_at,
            session.created_at + Duration::seconds(3600)
        );

        let entries = api.entries();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].event_type, EventType::Authentication);
        assert_eq!(entries[0].operation, "login");
        assert_eq!(entries[0].client_id, "service-a");
        assert_eq!(entries[0].namespace, "team-a");
        assert_eq!(entries[0].result, OperationResult::Success);
        assert_eq!(
            entries[0].metadata,
            Some(json!({
                "request": "POST /auth/login",
                "address": "192.0.2.7:4711",
                "certificate": "service-a",
            }))
        );
        assert!(!api.text().contains(token.split_once(':').unwrap().1));

        let authorization = format!("Bearer {token}");
        let (status, me) = api.me(Some(&certificate), &authorization).await;
        assert_eq!(status, StatusCode::OK, "{me}");
        assert_eq!(
            me,
            json!({
                "user": user,
                "session_id": session.id,
                "created_at": session.created_at.to_rfc3339(),
            })
        );
    }

    /// A new key belongs to the namespace of its client, unless the request says otherwise.
    #[tokio::test]
    async fn a_new_key_is_in_the_namespace_of_the_client() {
        let api = Api::with_clients();
        let certificate = certificate_of("service-a");
        let authorization = api.authorization(&certificate).await;
        let (certificate, authorization) = (Some(&certificate), Some(authorization.as_str()));
        let key = json!({ "algorithm": "ED25519", "purpose": "SIGN" });
        let (status, key) = api
            .answer(certificate, authorization, "POST", "/keys", key)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{key}");
        let uri = format!("/keys/{}", key["key_id"].as_str().unwrap());
        let (status, key) = api
            .answer(certificate, authorization, "GET", &uri, Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK, "{key}");
        assert_eq!(key["namespace"], "team-a");
    }

    /// The client has the rights from the list, and no others.
    #[tokio::test]
    async fn the_list_says_what_a_client_may_do() {
        let api = Api::with_clients();
        let new_key = |namespace: &str| json!({ "algorithm": "ED25519", "purpose": "SIGN", "namespace": namespace });
        for (name, method, uri, body, expected) in [
            (
                "service-a",
                "POST",
                "/keys",
                new_key("team-a"),
                StatusCode::CREATED,
            ),
            (
                "service-a",
                "POST",
                "/keys",
                new_key("team-b"),
                StatusCode::FORBIDDEN,
            ),
            (
                "service-a",
                "GET",
                "/audit",
                Value::Null,
                StatusCode::FORBIDDEN,
            ),
            (
                "service-b",
                "POST",
                "/keys",
                new_key("team-b"),
                StatusCode::FORBIDDEN,
            ),
            ("service-b", "GET", "/keys", Value::Null, StatusCode::OK),
            ("service-b", "GET", "/audit", Value::Null, StatusCode::OK),
        ] {
            let certificate = certificate_of(name);
            let authorization = api.authorization(&certificate).await;
            let (status, answer) = api
                .answer(Some(&certificate), Some(&authorization), method, uri, body)
                .await;
            assert_eq!(status, expected, "{name} {method} {uri}: {answer}");
        }
    }

    #[tokio::test]
    async fn nobody_else_signs_in() {
        let api = Api::with_clients();
        let mut expired = certificate_of("service-a");
        expired.expires_at = Timestamp::now() - Duration::seconds(1);
        let mut ambiguous = certificate_of("service-a");
        ambiguous.common_name = None;
        for (certificate, name, reason) in [
            (None, "", "No client certificate"),
            (
                Some(certificate_of("admin")),
                "admin",
                "Unauthorized: the client is not in the list",
            ),
            (Some(expired), "service-a", "Certificate expired"),
            (
                Some(ambiguous),
                "",
                "Invalid certificate: it doesn't have exactly one common name",
            ),
        ] {
            let before = api.entries().len();
            let (status, answer) = api.sign_in(certificate.as_ref()).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
            assert_eq!(answer["message"], "Authentication failed", "{answer}");
            let entries = api.entries();
            assert_eq!(entries.len(), before + 1);
            assert_eq!(entries[before].event_type, EventType::Authentication);
            assert_eq!(failure(&entries[before]), ("", name, "login", reason));
        }
        // Without a list, there are no clients.
        let (status, _) = Api::new().sign_in(Some(&certificate_of("service-a"))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(api.state.sessions.active_session_count(), 0);
    }

    /// Browsers send the client certificate with the requests of all websites.
    #[tokio::test]
    async fn another_website_cannot_sign_a_client_in() {
        let api = Api::with_clients();
        let sign_in = async |headers: &[(&str, &str)]| {
            let mut request = Request::post("/auth/login")
                .header("host", "hsm.example.com:8443")
                .extension(certificate_of("service-a"));
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            let request = request.body(Body::empty()).unwrap();
            let router = create_router(api.state.clone());
            router.oneshot(request).await.unwrap().status()
        };

        let others: [&[_]; 9] = [
            &[("sec-fetch-site", "cross-site")],
            &[("sec-fetch-site", "same-site")],
            &[("sec-fetch-site", "")],
            &[("sec-fetch-site", "cross-site"), ("origin", CONSOLE)],
            // Browsers that don't send the first header
            &[("origin", "https://example.net")],
            &[("origin", "https://hsm.example.com")],
            &[("origin", "https://hsm.example.com:8444")],
            &[("origin", "null")],
            &[("origin", "")],
        ];
        for headers in others {
            let status = sign_in(headers).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{headers:?}");
        }
        assert_eq!(api.state.sessions.active_session_count(), 0);
        let entries = api.entries();
        assert_eq!(entries.len(), others.len(), "{entries:?}");
        for entry in &entries {
            let reason = "The request comes from another website";
            assert_eq!(failure(entry), ("", "service-a", "login", reason));
        }

        let own: [&[_]; 4] = [
            &[("sec-fetch-site", "same-origin"), ("origin", CONSOLE)],
            &[("sec-fetch-site", "none")],
            &[("origin", CONSOLE)],
            // Clients that are not browsers
            &[],
        ];
        for headers in own {
            assert_eq!(sign_in(headers).await, StatusCode::OK, "{headers:?}");
        }
    }

    /// The token alone is worthless, also for another client and for the same client with
    /// another certificate.
    #[tokio::test]
    async fn a_session_needs_its_certificate() {
        let api = Api::with_clients();
        let certificate = certificate_of("service-a");
        let authorization = api.authorization(&certificate).await;
        let mut renewed = certificate.clone();
        renewed.fingerprint = CertFingerprint::from_der(b"renewed");
        for other in [None, Some(certificate_of("service-b")), Some(renewed)] {
            let before = api.entries().len();
            let (status, _) = api.me(other.as_ref(), &authorization).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{other:?}");
            let entries = api.entries();
            assert_eq!(entries.len(), before + 1);
            let reason = "Invalid session: The session belongs to another client certificate";
            assert_eq!(
                failure(&entries[before]),
                ("team-a", "service-a", "authenticate", reason)
            );
        }
        let (status, _) = api.me(Some(&certificate), &authorization).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_session_ends_with_the_certificate() {
        let api = Api::with_clients();
        let mut certificate = certificate_of("service-a");
        certificate.expires_at = Timestamp::now() + Duration::minutes(5);
        let (status, answer) = api.sign_in(Some(&certificate)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["expires_at"], certificate.expires_at.to_rfc3339());
        let seconds = answer["expires_in"].as_u64().unwrap();
        assert!((1..300).contains(&seconds), "{seconds}");
    }

    #[tokio::test]
    async fn nobody_signs_in_without_an_entry() {
        let api = Api::with_clients();
        api.log.shutdown().await;
        for name in ["service-a", "mallory"] {
            let (status, _) = api.sign_in(Some(&certificate_of(name))).await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{name}");
        }
        assert_eq!(api.state.sessions.active_session_count(), 0);
    }

    /// A client can't begin as many sessions as it likes.
    #[tokio::test]
    async fn sign_ins_count_for_the_limits_of_a_client() {
        for (per_identity_rps, per_namespace_rps) in [(1, 1000), (1000, 1)] {
            let mut api = Api::with_clients();
            api.state.rate_limiter = Arc::new(RateLimiter::with_config(RateLimitConfig {
                per_identity_rps,
                per_namespace_rps,
                ..Default::default()
            }));
            let certificate = certificate_of("service-a");
            let mut signed_in = 0;
            // With one request per second, this only fails if each takes a second.
            for _ in 0..10 {
                match api.sign_in(Some(&certificate)).await.0 {
                    StatusCode::OK => signed_in += 1,
                    status => assert_eq!(status, StatusCode::TOO_MANY_REQUESTS),
                }
            }
            assert!((1..10).contains(&signed_in), "{signed_in} of 10");
            assert_eq!(api.state.sessions.active_session_count(), signed_in);
        }
    }

    /// Many attempts with one certificate have few entries, and don't hide the others.
    #[tokio::test(start_paused = true)]
    async fn only_the_first_failed_sign_ins_have_an_entry_each() {
        let api = Api::with_clients();
        for name in ["mallory", "trudy"] {
            let certificate = certificate_of(name);
            for _ in 0..30 {
                let (status, _) = api.sign_in(Some(&certificate)).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED);
            }
        }
        let of = |name: &str| {
            let mut entries = api.entries();
            entries.retain(|e| e.metadata.as_ref().unwrap()["certificate"] == json!(name));
            entries
        };
        assert_eq!((of("mallory").len(), of("trudy").len()), (10, 10));
        tokio::time::sleep(2 * HOUR).await;
        for name in ["mallory", "trudy"] {
            let entries = of(name);
            assert_eq!(entries.len(), 11);
            assert_eq!(
                failure(&entries[10]),
                ("", "", "login", "20 more in the same hour")
            );
        }
    }
}

#[cfg(debug_assertions)]
mod dev_login {
    use super::*;

    impl Api {
        async fn login(&self, username: &str, password: &str) -> StatusCode {
            let body = json!({ "username": username, "password": password });
            self.send(None, "POST", "/auth/dev-login", body).await
        }
    }

    #[tokio::test]
    async fn each_sign_in_is_logged() {
        let api = Api::new();
        assert_eq!(api.login("admin", "dev").await, StatusCode::OK);
        assert_eq!(
            api.login("mallory", "guessed-password").await,
            StatusCode::UNAUTHORIZED
        );

        let entries = api.entries();
        assert_eq!(entries.len(), 2, "{entries:?}");
        assert!(entries
            .iter()
            .all(|entry| entry.event_type == EventType::Authentication));
        assert_eq!(entries[0].operation, "login");
        assert_eq!(entries[0].client_id, "admin");
        assert_eq!(entries[0].namespace, "default");
        assert_eq!(entries[0].result, OperationResult::Success);
        assert_eq!(
            failure(&entries[1]),
            ("default", "mallory", "login", "Invalid credentials")
        );
        assert!(!api.text().contains("guessed-password"));
    }

    #[tokio::test]
    async fn nobody_signs_in_without_an_entry() {
        let api = Api::new();
        api.log.shutdown().await;
        for password in ["dev", "x"] {
            assert_eq!(
                api.login("admin", password).await,
                StatusCode::INTERNAL_SERVER_ERROR
            );
        }
        assert_eq!(api.state.sessions.active_session_count(), 0);
    }

    /// Anyone can make up names, so failed sign-ins are counted together. But other
    /// requests do not count, or they could hide an attempt to sign in.
    #[tokio::test(start_paused = true)]
    async fn only_the_first_failed_sign_ins_have_an_entry_each() {
        let api = Api::new();
        for _ in 0..30 {
            api.send(None, "GET", "/keys", json!({})).await;
        }
        let before = api.entries().len();
        for number in 0..30 {
            let name = format!("client-{number}");
            assert_eq!(api.login(&name, "x").await, StatusCode::UNAUTHORIZED);
        }
        let entries = api.entries().split_off(before);
        assert_eq!(entries.len(), 10);
        for (number, entry) in entries.iter().enumerate() {
            assert_eq!(entry.client_id, format!("client-{number}"));
        }

        tokio::time::sleep(2 * HOUR).await;
        let entries = api.entries();
        let number = entries.iter().rfind(|entry| entry.operation == "login");
        assert_eq!(
            failure(number.unwrap()),
            ("default", "", "login", "20 more in the same hour")
        );
    }

    /// Whoever cannot sign in must not decide how large the entry is.
    #[tokio::test]
    async fn a_long_name_is_cut() {
        let api = Api::new();
        let name = "ä".repeat(100_000);
        assert_eq!(api.login(&name, "x").await, StatusCode::UNAUTHORIZED);
        let entries = api.entries();
        assert_eq!(
            entries[0].client_id,
            format!("{}…", "ä".repeat(200)),
            "a name is cut after 200 characters"
        );
    }
}

/// The token of a session is worthless after the sign-out, also if the log cannot be written.
#[tokio::test]
async fn a_sign_out_ends_the_session() {
    let api = Api::new();
    let (first, second) = (
        api.session("alice", "team-a", vec![Role::User]),
        api.session("alice", "team-a", vec![Role::User]),
    );
    let sign_out = async |token: &str| api.call(token, "POST", "/auth/logout", json!({})).await;
    let me = async |token: &str| api.call(token, "GET", "/auth/me", json!({})).await;

    assert_eq!(sign_out(&first).await, StatusCode::NO_CONTENT);
    let entries = api.entries();
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].event_type, EventType::Authentication);
    assert_eq!(entries[0].operation, "logout");
    assert_eq!(entries[0].client_id, "alice");
    assert_eq!(entries[0].namespace, "team-a");
    assert_eq!(entries[0].result, OperationResult::Success);
    assert_eq!(me(&first).await, StatusCode::UNAUTHORIZED);
    assert_eq!(me(&second).await, StatusCode::OK, "it's another session");

    api.log.shutdown().await;
    assert_eq!(sign_out(&second).await, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(api.state.sessions.active_session_count(), 0);
}

/// The entry says whose session it is, if there is one, and never has a token.
#[tokio::test]
async fn a_request_without_a_valid_session_is_logged() {
    let api = Api::new();
    let token = api.session("alice", "team-a", vec![Role::User]);
    let session = token.split_once(':').unwrap().0;
    let unknown = |reason| (String::new(), String::new(), reason);
    let alices = |reason| ("team-a".to_string(), "alice".to_string(), reason);

    for (authorization, (namespace, client, reason)) in [
        (None, unknown("Missing Authorization header")),
        (
            Some("Basic secret-token".to_string()),
            unknown("Invalid Authorization header format"),
        ),
        (
            Some("Bearer secret-token".to_string()),
            unknown("Invalid token format"),
        ),
        (
            Some("Bearer no-session:secret-token".to_string()),
            unknown("Invalid session: Session not found"),
        ),
        (
            Some(format!("Bearer {session}:secret-token")),
            alices("Invalid session: Invalid session token"),
        ),
    ] {
        let before = api.entries().len();
        let status = api.send(authorization.as_deref(), "GET", "/keys", json!({}));
        assert_eq!(status.await, StatusCode::UNAUTHORIZED);
        let entries = api.entries();
        assert_eq!(entries.len(), before + 1, "{authorization:?}");
        assert_eq!(entries[before].event_type, EventType::Authentication);
        assert_eq!(
            failure(&entries[before]),
            (namespace.as_str(), client.as_str(), "authenticate", reason)
        );
    }
    assert!(!api.text().contains("secret-token"));

    // Health checks need no session.
    let before = api.entries().len();
    for uri in ["/health", "/ready"] {
        assert_eq!(api.send(None, "GET", uri, json!({})).await, StatusCode::OK);
    }
    assert_eq!(api.entries().len(), before);

    // An expired session
    let api = Api::with_sessions(SessionManager::new(-1));
    let token = api.session("alice", "team-a", vec![Role::User]);
    let status = api.call(&token, "GET", "/keys", json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        failure(&api.entries()[0]),
        ("team-a", "alice", "authenticate", "Session expired")
    );
    assert!(!api.text().contains(token.split_once(':').unwrap().1));
}

/// Anyone can send requests without a session. They must not push the older entries out of
/// the log.
#[tokio::test(start_paused = true)]
async fn requests_without_a_session_cannot_fill_the_log() {
    let api = Api::new();
    for round in 1..=3 {
        let before = api.entries().len();
        for _ in 0..500 {
            let status = api.send(None, "GET", "/keys", json!({})).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            tokio::time::sleep(HOUR / 600).await;
        }
        assert_eq!(api.entries().len(), before + 10, "round {round}");

        tokio::time::sleep(HOUR / 5).await;
        let entries = api.entries();
        assert_eq!(entries.len(), before + 11, "round {round}");
        let last = entries.last().unwrap();
        assert_eq!(last.event_type, EventType::Authentication);
        assert_eq!(
            failure(last),
            ("", "", "authenticate", "490 more in the same hour")
        );
    }

    // Up to the limit, each has its own entry, and there is nothing to add.
    let before = api.entries().len();
    for _ in 0..10 {
        api.send(None, "GET", "/keys", json!({})).await;
    }
    tokio::time::sleep(2 * HOUR).await;
    assert_eq!(api.entries().len(), before + 10);
}

/// However many requests a client sends, the attempts of others stay visible, and so do
/// those on the sessions of others.
#[tokio::test(start_paused = true)]
async fn failed_requests_cannot_hide_others() {
    let api = Api::new();
    let guess = |client: &str| {
        let token = api.session(client, "team-a", vec![Role::User]);
        Some(format!("Bearer {}:guess", token.split_once(':').unwrap().0))
    };
    let sources: Vec<_> = [None, Some("service-a"), Some("service-b")]
        .into_iter()
        .flat_map(|certificate| {
            let clients = [("", None), ("alice", guess("alice")), ("bob", guess("bob"))];
            clients.map(|(client, authorization)| (certificate, client, authorization))
        })
        .collect();
    for (certificate, _, authorization) in &sources {
        for _ in 0..30 {
            let authorization = authorization.as_deref();
            let status = api.send_as(*certificate, authorization, "GET", "/keys", json!({}));
            assert_eq!(status.await, StatusCode::UNAUTHORIZED);
        }
    }
    let of = |certificate: Option<&str>, client: &str| {
        let mut entries = api.entries();
        entries.retain(|entry| {
            let metadata = entry.metadata.as_ref().unwrap();
            entry.client_id == client && metadata["certificate"] == json!(certificate)
        });
        entries
    };
    for (certificate, client, _) in &sources {
        assert_eq!(of(*certificate, client).len(), 10);
    }

    tokio::time::sleep(2 * HOUR).await;
    for (certificate, client, _) in &sources {
        let entries = of(*certificate, client);
        assert_eq!(entries.len(), 11);
        let namespace = if client.is_empty() { "" } else { "team-a" };
        assert_eq!(
            failure(&entries[10]),
            (
                namespace,
                *client,
                "authenticate",
                "20 more in the same hour"
            )
        );
    }
}

/// When the server stops, it logs what is not logged yet. After that, nobody is refused
/// without an entry.
#[tokio::test]
async fn a_stop_loses_no_refusal() {
    let api = Api::new();
    let nobody = api.session("mallory", "team-a", vec![]);
    for _ in 0..15 {
        api.send(None, "GET", "/keys", json!({})).await;
    }
    assert_eq!(api.entries().len(), 10);
    api.state.shutdown().await;
    let entries = api.entries();
    assert_eq!(entries.len(), 11);
    assert_eq!(failure(&entries[10]).3, "5 more in the same hour");

    for authorization in [None, Some(format!("Bearer {nobody}"))] {
        let status = api.send(authorization.as_deref(), "GET", "/keys", json!({}));
        assert_eq!(status.await, StatusCode::INTERNAL_SERVER_ERROR);
    }
}

/// The entry says what was asked for and from where, but not more than that.
#[tokio::test]
async fn an_entry_says_where_a_request_came_from() {
    let api = Api::new();
    let nobody = format!("Bearer {}", api.session("mallory", "team-a", vec![]));
    let long = "b".repeat(60_000);
    for (authorization, uri, request) in [
        (None, "/keys?token=secret-token", "DELETE /keys"),
        (
            Some(&nobody),
            "/namespaces/team-b?token=secret-token",
            "DELETE /namespaces/team-b",
        ),
        (
            Some(&nobody),
            &format!("/webhooks/{long}"),
            &format!("DELETE /webhooks/{}…", "b".repeat(183)),
        ),
    ] {
        let authorization = authorization.map(String::as_str);
        let certificate = Some(long.as_str());
        api.send_as(certificate, authorization, "DELETE", uri, json!({}))
            .await;
        assert_eq!(
            api.entries().pop().unwrap().metadata,
            Some(json!({
                "request": request,
                "address": "192.0.2.7:4711",
                "certificate": format!("{}…", "b".repeat(200)),
            }))
        );
    }
    assert!(!api.text().contains("secret-token"));
}

/// Every request that needs a permission is refused without it, and has an entry that says
/// what it asked for.
#[tokio::test]
async fn each_refused_request_is_logged() {
    let api = Api::new();
    let nobody = api.session("mallory", "team-a", vec![]);
    let key = KeyId::new().to_string();
    let data = json!({ "data": "", "plaintext": "", "ciphertext": "", "nonce": "", "tag": "", "signature": "" });
    let new_key = json!({ "algorithm": "ED25519", "purpose": "SIGN" });
    let webhook = json!({ "url": "https://example.com", "events": ["key.created"], "secret": "s" });
    let one_key = format!("/keys/{key}");
    let on_key = |action: &str| format!("/keys/{key}/{action}");

    for (method, uri, body, operation, permission) in [
        ("POST", "/keys", &new_key, "generate_key", "generate_key"),
        ("GET", "/keys", &data, "list_keys", "view_metadata"),
        ("HEAD", "/keys", &data, "list_keys", "view_metadata"),
        ("GET", &one_key, &data, "get_key", "view_metadata"),
        ("DELETE", &one_key, &data, "delete_key", "delete_key"),
        ("POST", &on_key("rotate"), &data, "rotate_key", "rotate_key"),
        ("POST", &on_key("sign"), &data, "sign", "sign"),
        ("POST", &on_key("verify"), &data, "verify", "view_metadata"),
        ("POST", &on_key("encrypt"), &data, "encrypt", "encrypt"),
        ("POST", &on_key("decrypt"), &data, "decrypt", "decrypt"),
        ("GET", "/audit", &data, "get_audit_log", "view_audit_logs"),
        (
            "GET",
            "/namespaces",
            &data,
            "list_namespaces",
            "manage_namespaces",
        ),
        (
            "POST",
            "/namespaces",
            &json!({ "name": "team-a" }),
            "create_namespace",
            "manage_namespaces",
        ),
        (
            "GET",
            "/namespaces/team-a",
            &data,
            "get_namespace",
            "manage_namespaces",
        ),
        (
            "DELETE",
            "/namespaces/team-a",
            &data,
            "delete_namespace",
            "manage_namespaces",
        ),
        (
            "GET",
            "/webhooks",
            &data,
            "list_webhooks",
            "manage_webhooks",
        ),
        (
            "POST",
            "/webhooks",
            &webhook,
            "create_webhook",
            "manage_webhooks",
        ),
        (
            "GET",
            "/webhooks/1",
            &data,
            "get_webhook",
            "manage_webhooks",
        ),
        (
            "PUT",
            "/webhooks/1",
            &webhook,
            "update_webhook",
            "manage_webhooks",
        ),
        (
            "DELETE",
            "/webhooks/1",
            &data,
            "delete_webhook",
            "manage_webhooks",
        ),
        (
            "POST",
            "/webhooks/1/test",
            &data,
            "test_webhook",
            "manage_webhooks",
        ),
    ] {
        let before = api.entries().len();
        let status = api.call(&nobody, method, uri, body.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
        let entries = api.entries();
        assert_eq!(entries.len(), before + 1, "{method} {uri}");
        let entry = &entries[before];
        assert_eq!(entry.event_type, EventType::AccessDenied);
        let reason = format!("role(s) [] lack permission {permission}");
        assert_eq!(
            failure(entry),
            ("team-a", "mallory", operation, reason.as_str()),
            "{method} {uri}"
        );
        assert_eq!(
            entry.key_id.as_deref(),
            uri.starts_with(&one_key).then_some(key.as_str()),
            "{method} {uri}"
        );
    }
}

/// A client may also lack the access to a namespace or to a key.
#[tokio::test]
async fn a_refusal_says_what_the_client_may_not_use() {
    let api = Api::new();
    let alice = api.session("alice", "team-a", vec![Role::Admin]);
    let status = api.call(&alice, "GET", "/keys?namespace=team-b", json!({}));
    assert_eq!(status.await, StatusCode::FORBIDDEN);

    let key = KeyId::new().to_string();
    api.state.acls.create_acl(key.clone(), true);
    let sign = format!("/keys/{key}/sign");
    let status = api.call(&alice, "POST", &sign, json!({ "data": "" }));
    assert_eq!(status.await, StatusCode::FORBIDDEN);

    // Only the ID of a key is logged as one.
    let mallory = api.session("mallory", "team-a", vec![]);
    let status = api.call(&mallory, "DELETE", "/keys/not-an-id", json!({}));
    assert_eq!(status.await, StatusCode::FORBIDDEN);
    let entry = api.entries().pop().unwrap();
    assert_eq!(
        (entry.operation.as_str(), entry.key_id),
        ("delete_key", None)
    );

    // Whoever is refused must not decide how large the entry is.
    let name = "b".repeat(100_000);
    let body = json!({ "algorithm": "ED25519", "purpose": "SIGN", "namespace": name });
    let status = api.call(&alice, "POST", "/keys", body);
    assert_eq!(status.await, StatusCode::FORBIDDEN);

    let mut entries = api.entries();
    entries.retain(|entry| entry.client_id == "alice");
    let denied = format!("ACL denies access to key {key}");
    let cut = format!("no access to namespace {}…", "b".repeat(177));
    let expected = [
        ("list_keys", None, "no access to namespace team-b"),
        ("sign", Some(key.as_str()), denied.as_str()),
        ("generate_key", None, cut.as_str()),
    ];
    assert_eq!(entries.len(), expected.len());
    for (entry, (operation, key, reason)) in entries.iter().zip(expected) {
        assert_eq!(entry.event_type, EventType::AccessDenied);
        assert_eq!(failure(entry), ("team-a", "alice", operation, reason));
        assert_eq!(entry.key_id.as_deref(), key);
    }
}

/// Clients read only the entries of their own namespace, so nobody reads those without one.
#[tokio::test]
async fn entries_without_a_namespace_are_only_in_the_files() {
    let api = Api::new();
    let admin = api.session("admin", "default", vec![Role::Admin]);
    api.send(None, "GET", "/keys", json!({})).await;

    let request = Request::builder()
        .uri("/audit")
        .header(header::AUTHORIZATION, format!("Bearer {admin}"))
        .body(Body::empty())
        .unwrap();
    let router = create_router(api.state.clone());
    let body = router.oneshot(request).await.unwrap().into_body();
    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    let log: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(log["total"], 0, "{log}");

    let status = api.call(&admin, "GET", "/audit?namespace=", json!({}));
    assert_eq!(status.await, StatusCode::FORBIDDEN);
    assert!(api.text().contains("Missing Authorization header"));
}

/// A key that was not made for signing already has an entry about the failed signature.
#[tokio::test]
async fn a_failed_signature_has_one_entry() {
    let api = Api::new();
    let operator = api.session("operator", "default", vec![Role::Operator]);
    let body = json!({ "algorithm": "ED25519", "purpose": "ENCRYPT" });
    let status = api.call(&operator, "POST", "/keys", body).await;
    assert_eq!(status, StatusCode::CREATED);
    let key = api.entries().pop().unwrap().key_id.unwrap();
    let sign = format!("/keys/{key}/sign");
    let status = api.call(&operator, "POST", &sign, json!({ "data": "" }));
    assert_eq!(status.await, StatusCode::FORBIDDEN);

    let entries = api.entries();
    let of_sign: Vec<_> = entries.iter().filter(|e| e.operation == "sign").collect();
    assert_eq!(of_sign.len(), 1, "{of_sign:?}");
    assert_eq!(of_sign[0].event_type, EventType::Sign);
}

//! The sign-in with a client certificate, against a server with mutual TLS.

use hsm_client::{ClientConfig, HsmClient, HsmError, MtlsConfig, Result};
use parking_lot::Mutex;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::{self, server::WebPkiClientVerifier, RootCertStore};
use tokio_rustls::TlsAcceptor;

/// A certificate and its private key
struct Credentials {
    certificate: rcgen::Certificate,
    key: KeyPair,
}

impl Credentials {
    fn new(common_name: &str) -> Self {
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        let key = KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key).unwrap();
        Self { certificate, key }
    }

    /// The settings of a client that only trusts this server
    fn mtls(&self, server: &Credentials) -> MtlsConfig {
        let (cert, key) = (self.certificate.pem(), self.key.serialize_pem());
        let ca = server.certificate.pem();
        MtlsConfig::from_pem(cert.as_bytes(), key.as_bytes(), Some(ca.as_bytes())).unwrap()
    }
}

/// What the server has been asked for, and the sessions it knows
struct State {
    requests: Vec<String>,
    sessions: u32,
    valid: HashSet<String>,
    knows_the_client: bool,
    knows_sessions: bool,
    expires_in: u64,
}

/// A server that gives sessions to clients with a certificate that it trusts
struct FakeHsm {
    url: String,
    server: Credentials,
    client: Credentials,
    state: Arc<Mutex<State>>,
}

impl FakeHsm {
    async fn start() -> Self {
        let (server, client) = (Credentials::new("server"), Credentials::new("client"));
        let mut trusted = RootCertStore::empty();
        trusted.add(client.certificate.der().clone()).unwrap();
        // Deprecated because it lacks post-quantum algorithms. A test doesn't need them.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(trusted), provider.clone());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier.build().unwrap())
            .with_single_cert(
                vec![server.certificate.der().clone()],
                server.key.serialize_der().try_into().unwrap(),
            )
            .unwrap();

        let state = Arc::new(Mutex::new(State {
            requests: Vec::new(),
            sessions: 0,
            valid: HashSet::new(),
            knows_the_client: true,
            knows_sessions: true,
            expires_in: 3600,
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let shared = state.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(answer(acceptor.clone(), stream, shared.clone()));
            }
        });
        Self {
            url: format!("https://localhost:{port}"),
            server,
            client,
            state,
        }
    }

    fn client(&self) -> Arc<HsmClient> {
        self.client_with(self.client.mtls(&self.server))
    }

    fn client_with(&self, mtls: MtlsConfig) -> Arc<HsmClient> {
        HsmClient::new(ClientConfig {
            base_url: self.url.clone(),
            mtls: Some(mtls),
            ..Default::default()
        })
    }
}

/// Answer one request. None of them has a body.
async fn answer(acceptor: TlsAcceptor, stream: TcpStream, state: Arc<Mutex<State>>) {
    let Ok(mut stream) = acceptor.accept(stream).await else {
        return;
    };
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        match stream.read_u8().await {
            Ok(byte) => request.push(byte),
            Err(_) => return,
        }
    }
    let request = String::from_utf8(request).unwrap();
    let (status, body) = state.lock().answer(&request);
    let answer = format!(
        "HTTP/1.1 {status} Status\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(answer.as_bytes()).await;
    let _ = stream.shutdown().await;
}

impl State {
    fn answer(&mut self, request: &str) -> (u16, String) {
        let target = request.split(" HTTP/1.1").next().unwrap();
        let session = request
            .lines()
            .find_map(|line| line.strip_prefix("authorization: "))
            .unwrap_or_default();
        self.requests.push(format!("{target} {session}"));
        match target {
            "GET /health" => (
                200,
                r#"{"status": "ok", "version": "1", "uptime_seconds": 1}"#.into(),
            ),
            "POST /auth/login" if self.knows_the_client => {
                self.sessions += 1;
                let token = format!("session-{}:secret", self.sessions);
                if self.knows_sessions {
                    self.valid.insert(format!("Bearer {token}"));
                }
                let expires_in = self.expires_in;
                let body = format!(r#"{{"token": "{token}", "expires_in": {expires_in}}}"#);
                (200, body)
            }
            "GET /keys" if self.valid.contains(session) => {
                (200, r#"{"keys": [], "total": 0}"#.into())
            }
            _ => (401, r#"{"message": "Authentication failed"}"#.into()),
        }
    }
}

async fn list_keys(client: &HsmClient) -> Result<()> {
    client.list_keys(None).await.map(drop)
}

#[tokio::test]
async fn signs_in_before_the_first_request() {
    let hsm = FakeHsm::start().await;
    let client = hsm.client();
    assert!(!client.is_authenticated());
    client.health().await.unwrap();
    list_keys(&client).await.unwrap();
    list_keys(&client).await.unwrap();
    assert!(client.is_authenticated());
    assert_eq!(
        hsm.state.lock().requests,
        [
            "GET /health ",
            "POST /auth/login ",
            "GET /keys Bearer session-1:secret",
            "GET /keys Bearer session-1:secret",
        ]
    );
}

#[tokio::test]
async fn requests_at_the_same_time_share_a_sign_in() {
    let hsm = FakeHsm::start().await;
    let client = hsm.client();
    for round in 1..=2 {
        let requests: Vec<_> = (0..10)
            .map(|_| {
                let client = client.clone();
                tokio::spawn(async move { list_keys(&client).await })
            })
            .collect();
        for request in requests {
            request.await.unwrap().unwrap();
        }
        let mut state = hsm.state.lock();
        assert_eq!(state.sessions, round);
        state.valid.clear();
    }
}

#[tokio::test]
async fn signs_in_again_before_the_session_ends() {
    let hsm = FakeHsm::start().await;
    hsm.state.lock().expires_in = 2;
    let client = hsm.client();
    for sessions in [1, 1, 2] {
        list_keys(&client).await.unwrap();
        assert_eq!(hsm.state.lock().sessions, sessions);
        tokio::time::sleep(Duration::from_millis(950)).await;
    }

    // The end of a session can be further away than the clock reaches.
    hsm.state.lock().expires_in = u64::MAX;
    for _ in 0..2 {
        list_keys(&client).await.unwrap();
        assert_eq!(hsm.state.lock().sessions, 2);
    }
    tokio::time::sleep(Duration::from_millis(1000)).await;
    for _ in 0..2 {
        list_keys(&client).await.unwrap();
        assert_eq!(hsm.state.lock().sessions, 3);
    }
}

#[tokio::test]
async fn signs_in_again_if_the_server_forgets_the_session() {
    let hsm = FakeHsm::start().await;
    let client = hsm.client();
    client.set_credentials("old".into(), "secret".into());
    list_keys(&client).await.unwrap();
    hsm.state.lock().valid.clear();
    list_keys(&client).await.unwrap();
    assert_eq!(
        hsm.state.lock().requests,
        [
            "GET /keys Bearer old:secret",
            "POST /auth/login ",
            "GET /keys Bearer session-1:secret",
            "GET /keys Bearer session-1:secret",
            "POST /auth/login ",
            "GET /keys Bearer session-2:secret",
        ]
    );
}

#[tokio::test]
async fn gives_up_if_a_new_session_is_refused_too() {
    let hsm = FakeHsm::start().await;
    hsm.state.lock().knows_sessions = false;
    let error = list_keys(&hsm.client()).await.unwrap_err();
    assert!(matches!(error, HsmError::Authentication { .. }));
    assert_eq!(
        hsm.state.lock().requests,
        [
            "POST /auth/login ",
            "GET /keys Bearer session-1:secret",
            "POST /auth/login ",
            "GET /keys Bearer session-2:secret",
        ]
    );
}

#[tokio::test]
async fn a_refused_sign_in_fails_the_request() {
    let hsm = FakeHsm::start().await;
    hsm.state.lock().knows_the_client = false;
    let client = hsm.client();
    let error = list_keys(&client).await.unwrap_err();
    assert!(matches!(error, HsmError::Authentication { .. }));
    assert!(!client.is_authenticated());
    assert_eq!(hsm.state.lock().requests, ["POST /auth/login "]);
}

#[tokio::test]
async fn server_and_client_check_each_other() {
    let hsm = FakeHsm::start().await;
    let pem = |credentials: &Credentials| {
        let key = credentials.key.serialize_pem();
        (credentials.certificate.pem(), key)
    };
    let (cert, key) = pem(&hsm.client);
    let without_ca = MtlsConfig::from_pem(cert.as_bytes(), key.as_bytes(), None).unwrap();
    for mtls in [
        hsm.client.mtls(&hsm.client),
        without_ca,
        hsm.server.mtls(&hsm.server),
    ] {
        let error = list_keys(&hsm.client_with(mtls)).await.unwrap_err();
        assert!(matches!(error, HsmError::Network { .. }), "{error}");
    }
    assert!(hsm.state.lock().requests.is_empty());
}

#[tokio::test]
async fn a_certificate_needs_https() {
    let server = wiremock::MockServer::start().await;
    let credentials = Credentials::new("client");
    let client = HsmClient::new(ClientConfig {
        base_url: server.uri(),
        mtls: Some(credentials.mtls(&credentials)),
        ..Default::default()
    });
    assert!(list_keys(&client).await.is_err());
    assert!(client.health().await.is_err());
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[test]
fn a_mistake_in_the_files_is_an_error() {
    let (client, other) = (Credentials::new("client"), Credentials::new("other"));
    let (cert, key) = (client.certificate.pem(), client.key.serialize_pem());
    let other_key = other.key.serialize_pem();
    for (cert, key, ca, message) in [
        (&cert, &other_key, None, "KeyMismatch"),
        (&cert, &cert, None, "private key or certificate not found"),
        (&key, &key, None, "private key or certificate not found"),
        (&cert, &key, Some(&key), "ca has no certificate"),
    ] {
        let ca = ca.map(String::as_bytes);
        let error = MtlsConfig::from_pem(cert.as_bytes(), key.as_bytes(), ca).unwrap_err();
        assert!(matches!(error, HsmError::Validation { .. }));
        assert!(error.to_string().contains(message), "{error}");
    }

    // The settings never show the key.
    let settings = format!("{:?}", client.mtls(&other));
    let expected = "MtlsConfig { identity: Identity, authorities: Some([Certificate]) }";
    assert_eq!(settings, expected);
}
